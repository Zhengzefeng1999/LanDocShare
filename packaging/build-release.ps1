param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "=== [1/4] 清理旧前端产物并构建 React + Tailwind 一体化工作台前端 ===" -ForegroundColor Cyan
$wwwrootAssets = "$root\src\LanDocShare.Server\wwwroot\assets"
if (Test-Path $wwwrootAssets) { Remove-Item $wwwrootAssets -Recurse -Force }
Push-Location "$root\src\LanDocShare.Web"
npm run build
$npmExit = $LASTEXITCODE
Pop-Location
if ($npmExit -ne 0) { throw "前端构建失败（npm run build 退出码 $npmExit），已中止打包！" }
$wwwrootIndex = "$root\src\LanDocShare.Server\wwwroot\index.html"
if (-not (Test-Path $wwwrootIndex)) { throw "前端产物缺失：$wwwrootIndex 不存在，已中止打包！" }

if (-not $SkipTests) {
    Write-Host "=== [2/4] 运行自动化测试套件 ===" -ForegroundColor Cyan
    dotnet test "$root\LanDocShare.sln" -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw "自动化测试未通过，已中止打包！" }
}

Write-Host "=== [3/4] 发布 Windows x64 客户端包 ===" -ForegroundColor Cyan
$pubDir = "$root\publish\LanDocShare"
if (Test-Path $pubDir) { Remove-Item $pubDir -Recurse -Force }
dotnet publish "$root\src\LanDocShare.Desktop\LanDocShare.Desktop.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained false `
    -p:PublishSingleFile=false `
    -o $pubDir `
    --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish 失败！" }

Write-Host "=== [4/4] 生成分发压缩包与 latest.json ===" -ForegroundColor Cyan
$localDefaultsPath = Join-Path $PSScriptRoot "site_defaults.local.json"
if (Test-Path $localDefaultsPath) {
    Copy-Item -LiteralPath $localDefaultsPath -Destination "$pubDir\site_defaults.json" -Force
    Write-Host "已注入本地预置中心信任配置: $localDefaultsPath" -ForegroundColor DarkGray
} else {
    $siteDefaults = @{
        registry_url = ""
        backup_registry_urls = @()
        allow_intranet_http_pairing = $false
    } | ConvertTo-Json -Depth 3
    Set-Content -Path "$pubDir\site_defaults.json" -Value $siteDefaults -Encoding UTF8
}

$distDir = "$root\distribution"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$zipPath = "$distDir\LanDocShare.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path "$pubDir\*" -DestinationPath $zipPath -Force

$sha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
$size = (Get-Item $zipPath).Length
$manifest = @{
    version = "1.2.15"
    file = "LanDocShare.zip"
    sha256 = $sha
    size = $size
    released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    notes = @(
        "修复：联合检索第 2 个库起全部报「未响应 (InvalidOperationException)」——HttpClient 发过请求后再设属性会抛异常",
        "修复：访客页不再提示已停用的「6 位配对码」，改为引导「走本人 LanDocShare 登录页用 Wi-Fi 激活码」或「让库主登记 IP」",
        "修复：/api/v2/auth/pair 端点下线（410），避免把「Wi-Fi 设备激活码」误填进配对框",
        "修复：更换挂载源库后会整体重建旁路索引（此前等长文档会留在旧正文，新词搜不到）",
        "修复：老配置的「自动探测目录」标记会正确迁移，只改库名不再把可读目录换掉",
        "修复：审计分页改用 hasMore 信号、每库取数上限提到 1000，首页不再被禁用「下一页」",
        "修复：更新脚本的备用端口探测也校验进程 PID，避免被同版本其它实例冒充",
        "修复：证书预检要求带私钥，且保存前先验证——无效证书不会写进配置导致重启后中心起不来",
        "修复：AI 助手安装包连自签名 HTTPS 中心时按指纹校验（config.json 带 hub_cert_sha256）",
        "修复：更新脚本的日志改为尽力记录，日志目录不可写不再打断升级与回滚；并加未捕获异常兜底恢复",
        "修复：就绪确认校验进程 PID，避免读到上一次残留的 .landoc-ready",
        "修复：审计多库分页按实际可取行数判断「下一页」，并显示该范围内还有多少条未参与分页",
        "修复：挂载刷新在入口与提交前都检查取消，纯 Markdown 小批次也能停；纯 Markdown 也会上报进度",
        "修复：中心换证书改为「先验证新证书再停旧监听」，填错不会把中心停掉；更正证书后可直接恢复",
        "修复：中心 /skill.zip 导出地址跟随实际监听协议",
        "修复：Markdown 目录来源为「历史未知」时换库会重新探测，不再沿用旧目录",
        "修复：更新脚本先清理就绪标记再启动，避免新版本写得快反被删掉导致健康版本被回滚；且只认本次启动后写的标记",
        "修复：备份目录创建失败也走统一回滚（此前原进程已退出，异常会让旧版再也不被拉起）",
        "修复：回滚只停本次启动的进程，不再按进程名误杀同机的独立登记中心",
        "修复：纯 Markdown 挂载也能「停止扫描」；文件监听刷新改为增量，改一个文件不再全库重读",
        "修复：联合检索折叠键加入库标识，两个库各自都有 reports/draft.md 时不再共用一条正文",
        "修复：审计多库分页总数改为实际可取行数，不再出现点得动却空白的高页码",
        "修复：AI 助手导出地址跟随中心实际协议；HTTPS 换证会按证书指纹重建监听",
        "修复：Markdown 目录来源改为三态（自动/手工/历史未知），手输目录会同步清除自动标记",
        "修复：一键更新脚本的端口变量笔误（`$port` 未赋值）导致健康检查永远失败、正常启动也被回滚",
        "修复：一键更新的目标版本改用发布清单里的版本，不再拿当前运行版本比对",
        "修复：更新脚本统一恢复出口，解包/拷贝/启动/健康检查任一失败都会回滚并清理新增文件",
        "修复：新进程启动后写 .landoc-ready（版本+实际监听地址），更新脚本据此确认就绪，不再猜端口",
        "修复：纯 Markdown 挂载的「立即刷新」也会重读正文（等长替换+保留时间戳此前漏检）",
        "修复：联合检索折叠键保留目录分隔符，不再把 ab/c/draft.md 与 a/bc/draft.md 误并为同一篇；折叠来源可逐个打开表格",
        "修复：Markdown 目录「自动探测」来源随配置持久化，换库后不再保留旧目录",
        "修复：「停止扫描」对进行中的大型挂载生效，界面显示「正在停止…」，且保留上一次完整索引",
        "修复：同端口保存证书后会重建中心监听；独立 --registry 入口也按配置加载证书",
        "修复：README 与 package.json 的 Node 版本要求改为 20+",
        "安全：中心证书口令改为 DPAPI 加密存盘（换机器/换用户解不开，不会再明文躺在 workspace.json）",
        "修复：主备中心花名册版本跨中心递增，不再出现「同版本不同内容」互相替换；快照超过 7 天自动拒收",
        "修复：联合检索不再按文件名把不同项目的同名文档压成一条，折叠时列出全部来源",
        "修复：老工作区升级后自动补齐中心地址与证书指纹（此前换 1.2.0 后可能仍连 http）",
        "修复：中心证书配置了但加载失败时不再静默回退 HTTP，改为不启动中心并显示原因",
        "修复：证书指纹只校验中心地址，不再误杀同事库 / 备用中心的其它证书（跨库检索曾被这一项打断）",
        "安全：账号登录与续期的 loopback 判定需携带本机令牌，防反向代理下全员变本机",
        "安全：旧「仅指定同事」库改为收紧为「仅本机自用」，由库主确认后再开放；新建库默认仅本机自用",
        "修复：批量挂载中断后（含签名未写入的新中断点）正文索引自动重建，不再「篇数正常搜不到」",
        "修复：等长替换 + 保留旧时间戳的 Markdown 改动，手动刷新能重新读取",
        "修复：一键更新健康检查不再写死 8766，改为校验进程活着 + /api/health 的组件名与版本号；回滚同时清理升级新增的文件",
        "安全：证书口令不再随仪表盘配置下发",
        "安全：登记中心启用 HTTPS（自签名证书），客户端按证书 SHA-256 指纹固定校验；一次性激活码不再明文过网",
        "安全：登记中心不再凭「来源 IP」授予管理权限（挂反向代理后所有人变超管的隐患已消除），本机工作台改用专用令牌",
        "安全：协同同步只认中心密钥，管理员个人设备不再是合法同步节点；花名册版本倒退快照一律丢弃",
        "安全：围栏不再自动信任首次连接的中心公钥，必须由安装包预置（site_defaults.json）",
        "修复：批量挂载中断后篇数正常但正文搜不到；现在 FTS 重建成功后才写同步标记，启动时自动检测并修复",
        "修复：只改 Markdown 正文、源 index.db 未变时增量同步会漏更新",
        "修复：单个库扫描异常会拖死整个后台扫描线程；现在按库隔离并继续处理其余库",
        "一键更新支持回滚：升级前整体快照当前版本，拷贝失败或新版本健康检查不通过即自动还原",
        "版本号统一：exe 文件属性与发布清单一致（此前为 1.0.0.0 / 1.1.2 不一致）",
        "升级 SQLitePCLRaw 到 2.1.14，修复 GHSA-2m69-gcr7-jv3q 高危公告",
        "角色体系精简为「管理员 / 普通用户」两级（兼容历史超管账号），统一管理权限与界面口径",
        "移除冗余「工作区共享范围」总闸，统一按单库「部门共享 / 仅本机自用」+ 左上角暂停开关生效，消除歧义",
        "全员共享范围精简为「部门共享（中心名单全员互通）」与「仅本机自用」，彻底移除「仅指定同事」与「单位内网全员」",
        "管理员「共享与同事」与「全院账号与角色」合并为「共享与成员管理」",
        "修复旧中心桥接 doc_count / lib_name 解析与中心首页篇数展示",
        "支持软件内签名校验一键升级、30 天审计多维筛选及联合检索按人员/专业所聚合筛选"
    )
    platform = "windows-x64"
} | ConvertTo-Json -Depth 4
Set-Content -Path "$distDir\latest.json" -Value $manifest -Encoding UTF8

Write-Host "发布完成: $zipPath ($([Math]::Round($size / 1MB, 2)) MB, sha256=$sha)" -ForegroundColor Green
