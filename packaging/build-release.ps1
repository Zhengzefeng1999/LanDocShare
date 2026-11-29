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

Write-Host "=== [4/4] 清理发布目录里的 skill 并生成压缩包与 latest.json ===" -ForegroundColor Cyan
# skill 已作为嵌入资源编进程序集，发布目录不再需要 skill 文件夹（普通用户用不到，徒增困惑）
$pubSkill = Join-Path $pubDir "skill"
if (Test-Path $pubSkill) { Remove-Item $pubSkill -Recurse -Force }
$localDefaultsPath = Join-Path $PSScriptRoot "site_defaults.local.json"
if (Test-Path $localDefaultsPath) {
    Copy-Item -LiteralPath $localDefaultsPath -Destination "$pubDir\site_defaults.json" -Force
    Write-Host "已注入本地预置中心信任配置: $localDefaultsPath" -ForegroundColor DarkGray

    # 发版公钥：优先读同目录 release_public_key.pem，其次读本地预置里的 release_public_key_pem。
    # 拿不到就【不写】这个字段 —— 客户端因此回退用中心公钥验签（阶段1的兼容行为），
    # 绝不能用中心公钥顶替，否则阶段3切签名时全部门会一起卡住。
    $releasePubPath = Join-Path $PSScriptRoot "release_public_key.pem"
    $releasePub = ""
    if (Test-Path $releasePubPath) {
        $releasePub = (Get-Content -LiteralPath $releasePubPath -Raw).Trim()
    }
    if ([string]::IsNullOrWhiteSpace($releasePub)) {
        try {
            $localCfg = Get-Content -LiteralPath $localDefaultsPath -Raw | ConvertFrom-Json
            if ($localCfg.PSObject.Properties.Name -contains 'release_public_key_pem') {
                $releasePub = ([string]$localCfg.release_public_key_pem).Trim()
            }
        } catch { }
    }
    $siteDefaultsAbs = Join-Path $pubDir "site_defaults.json"
    $siteCfg = Get-Content -LiteralPath $siteDefaultsAbs -Raw | ConvertFrom-Json
    if (-not [string]::IsNullOrWhiteSpace($releasePub)) {
        $siteCfg | Add-Member -NotePropertyName release_public_key_pem -NotePropertyValue $releasePub -Force
        Write-Host "已写入更新包发版公钥（阶段2/3 生效）" -ForegroundColor DarkGray
    } else {
        Write-Host "未提供发版公钥：本版客户端将回退用中心公钥验签（阶段1 预期行为）" -ForegroundColor Yellow
    }
    # 5.1 的 Set-Content 不认 utf8BOM（那是 7 的名字），统一用 .NET 写 UTF-8+BOM，两版都稳
    $siteJson = $siteCfg | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($siteDefaultsAbs, $siteJson, (New-Object System.Text.UTF8Encoding($true)))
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
    version = "1.2.21"
    file = "LanDocShare.zip"
    sha256 = $sha
    size = $size
    released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    # 面向普通用户的更新说明：只写「这次修了什么、要不要动」，历史流水在 CHANGELOG.md
    notes = @(
        "审计隐私：普通用户只看得到「别人点名只搜我库」的记录，泛搜记录不显示访问人和查询词",
        "访问人清单与零命中热词榜改为仅管理员可见",
        "更新校验预留两把钥匙：为本机自动升级到「发版专用签名」做准备（本版行为不变）",
        "AI Skill：检索结果里自己的库优先显示（同质量下排前面，别人库的精准命中仍可胜出）",
        "AI Skill：结果会标出「我自己的库」，跨库内容重合时互相提示",
        "安装包不再带调试符号文件（PDB），反编译后变量名与行号信息明显减少",
        "AI Skill 修复：安装配置里中心地址自动跟随 HTTPS 与证书指纹，查得到全院所有库（此前只查到部分库）",
        "AI Skill 改进：同一份文档被多个库收录时，逐条列出每个来源库；不同库内容高度重合会互相提示",
        "安装包精简：不再附带用不到的 skill 文件夹，需要的人从「下载 AI Skill」按需自取"
    )
    platform = "windows-x64"
} | ConvertTo-Json -Depth 4
Set-Content -Path "$distDir\latest.json" -Value $manifest -Encoding UTF8

Write-Host "发布完成: $zipPath ($([Math]::Round($size / 1MB, 2)) MB, sha256=$sha)" -ForegroundColor Green
