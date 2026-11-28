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
Pop-Location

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
    version = "1.1.2"
    file = "LanDocShare.zip"
    sha256 = $sha
    size = $size
    released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    notes = @(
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
