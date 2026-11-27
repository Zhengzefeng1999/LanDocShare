param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "=== [1/4] 构建 React + Tailwind 一体化工作台前端 ===" -ForegroundColor Cyan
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
    version = "1.1.0"
    file = "LanDocShare.zip"
    sha256 = $sha
    size = $size
    released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    notes = @(
        "新增软件内签名校验一键升级（自动对接院内登记中心发布包）",
        "普通成员默认采用部门共享或本机自用，支持新成员毫秒级无感实时同步并隐藏通讯录/IP 隐私",
        "联合检索改为按人员名单聚合筛选，内置「下载 AI Skill」按钮",
        "访问审计自动仅保留近 30 天记录，支持今天/近三天/近7天与多字段筛选（普通成员不显示被拒栏）",
        "内网围栏与中心锚点校验对非超级管理员强制锁定"
    )
    platform = "windows-x64"
} | ConvertTo-Json -Depth 4
Set-Content -Path "$distDir\latest.json" -Value $manifest -Encoding UTF8

Write-Host "发布完成: $zipPath ($([Math]::Round($size / 1MB, 2)) MB, sha256=$sha)" -ForegroundColor Green
