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
    version = "1.2.19"
    file = "LanDocShare.zip"
    sha256 = $sha
    size = $size
    released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    # 面向普通用户的更新说明：只写「这次修了什么、要不要动」，历史流水在 CHANGELOG.md
    notes = @(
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
