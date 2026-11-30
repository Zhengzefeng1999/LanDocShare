param(
    [switch]$SkipTests
)

# 面向「别人下载就能用」的发布包：
# - self-contained：目标机器不需要装 .NET 8
# - 只保留 zh-Hans / zh-Hant / en 语言资源（省 13MB）
# - 附 hub.cer 与服务说明
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "=== [1/5] 构建前端 ===" -ForegroundColor Cyan
$wwwrootAssets = "$root\src\LanDocShare.Server\wwwroot\assets"
if (Test-Path $wwwrootAssets) { Remove-Item $wwwrootAssets -Recurse -Force }
Push-Location "$root\src\LanDocShare.Web"
npm run build
$npmExit = $LASTEXITCODE
Pop-Location
if ($npmExit -ne 0) { throw "前端构建失败（npm run build 退出码 $npmExit）" }
if (-not (Test-Path "$root\src\LanDocShare.Server\wwwroot\index.html")) { throw "前端产物缺失" }

if (-not $SkipTests) {
    Write-Host "=== [2/5] 运行测试 ===" -ForegroundColor Cyan
    dotnet test "$root\LanDocShare.sln" -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw "自动化测试未通过，已中止打包" }
}

Write-Host "=== [3/5] 发布 self-contained 便携版 ===" -ForegroundColor Cyan
$pubDir = "$root\publish\LanDocShare-portable"
if (Test-Path $pubDir) { Remove-Item $pubDir -Recurse -Force }
dotnet publish "$root\src\LanDocShare.Desktop\LanDocShare.Desktop.csproj" `
    -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false `
    -o $pubDir --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish 失败" }
# 第三方原生库（如 SkiaSharp）会自带 .pdb；安装包不带 PDB
Get-ChildItem -LiteralPath $pubDir -Recurse -Filter *.pdb | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }

Write-Host "=== [4/5] 精简语言资源并注入站点配置 ===" -ForegroundColor Cyan
# 只留中文（简/繁）与英文，其余卫星程序集目录删掉。
# 只删「确实存在且是卫星程序集目录」的：此前用的是白名单（不在名单里的子目录全删），
# 名单写于加随包组件之前，tools\ 和 工具\ 刚被它删掉——被出包自检拦下才发现（2026-11-30）。
# 以后发布目录里再添什么都不要再走白名单。
foreach ($d in (Get-ChildItem -Path $pubDir -Directory)) {
    $hasSatellite = Test-Path -LiteralPath (Join-Path $d.FullName 'LanDocShare.resources.dll')
    $isCulture = $d.Name -match '^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$'   # 形如 fr / pt-BR / zh-Hans
    if ($isCulture -and $d.Name -notin @('zh-Hans','zh-Hant','en') -and ($hasSatellite -or $d.GetFiles('*.resources.dll').Count -gt 0)) {
        Remove-Item -LiteralPath $d.FullName -Recurse -Force
    }
}
# skill 模板已作为嵌入资源编进程序集，发布包不再附带 skill 目录
$pubSkill2 = Join-Path $pubDir "skill"
if (Test-Path $pubSkill2) { Remove-Item $pubSkill2 -Recurse -Force }

# 发版公钥（供客户端校验更新包）。复审第十轮 C-2：v1.2.26 起客户端只认发版签名，
# 便携包里没有这把公钥的机器做不了更新——找不到就直接中止，不再静默略过。
$releasePubPath = Join-Path $PSScriptRoot "release_public_key.pem"
if (-not (Test-Path $releasePubPath)) {
    throw "找不到发版公钥：$releasePubPath（v1.2.26 起客户端只认发版签名，便携包必须带公钥）"
}
$releasePubPem = (Get-Content -LiteralPath $releasePubPath -Raw).Trim()
if ([string]::IsNullOrWhiteSpace($releasePubPem)) {
    throw "发版公钥文件是空的：$releasePubPath"
}

$localDefaults = Join-Path $PSScriptRoot "site_defaults.local.json"
if (Test-Path $localDefaults) {
    Copy-Item -LiteralPath $localDefaults -Destination "$pubDir\site_defaults.json" -Force
    Write-Host "已注入 site_defaults.json（含中心地址与证书指纹）" -ForegroundColor DarkGray

    $siteAbs = Join-Path $pubDir "site_defaults.json"
    $siteCfg = Get-Content -LiteralPath $siteAbs -Raw | ConvertFrom-Json
    if (-not [string]::IsNullOrWhiteSpace($releasePubPem)) {
        $siteCfg | Add-Member -NotePropertyName release_public_key_pem -NotePropertyValue $releasePubPem -Force
        Write-Host "已写入更新包发版公钥" -ForegroundColor DarkGray
    }
    $siteJson = $siteCfg | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($siteAbs, $siteJson, (New-Object System.Text.UTF8Encoding($true)))
}

# 证书公钥：供需要用浏览器直接访问中心的同事导入
$cer = "D:\LanDocShare-v1\certs\hub.cer"
if (Test-Path $cer) {
    New-Item -ItemType Directory -Force -Path "$pubDir\certs" | Out-Null
    Copy-Item -LiteralPath $cer -Destination "$pubDir\certs\hub.cer" -Force
    Write-Host "已附带 certs\hub.cer" -ForegroundColor DarkGray
}

# 用户版说明：统一取 packaging\installer\使用说明-免安装版.txt（里面用 {VERSION} 占位）。
# 这份说明会随发布包进安装包，也会出现在给人下载的 zip 里，所以只维护模板这一份。
$readmeTemplate = Join-Path $root (Join-Path 'packaging' (Join-Path 'installer' '使用说明-免安装版.txt'))
if (-not (Test-Path -LiteralPath $readmeTemplate)) { throw "找不到使用说明模板：$readmeTemplate" }
$propsForReadme = Get-Content -LiteralPath (Join-Path $root 'Directory.Build.props') -Raw
$mReadmeVersion = [regex]::Match($propsForReadme, '<VersionPrefix>\s*([0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?)\s*</VersionPrefix>')
if (-not $mReadmeVersion.Success) { throw "读不到版本号：Directory.Build.props 里没有 <VersionPrefix>" }
$readmeText = [System.IO.File]::ReadAllText($readmeTemplate, [System.Text.Encoding]::UTF8).Replace('{VERSION}', $mReadmeVersion.Groups[1].Value)
[System.IO.File]::WriteAllText((Join-Path $pubDir '使用说明.txt'), $readmeText, (New-Object System.Text.UTF8Encoding($true)))

# 随包组件（Tesseract + 中英文模型 + 解密辅助工具）：出包前确认它们在、而且真的能用，缺了就中止
& (Join-Path $PSScriptRoot 'verify-bundled-tools.ps1') -Dir $pubDir

Write-Host "=== [5/5] 打包 ===" -ForegroundColor Cyan
$distDir = "$root\distribution"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$zipName = "LanDocShare-portable-win-x64.zip"
$zipPath = Join-Path $distDir $zipName
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path "$pubDir\*" -DestinationPath $zipPath -CompressionLevel Optimal -Force

$sha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
$size = (Get-Item $zipPath).Length
Write-Host ""
Write-Host ("便携版: " + $zipPath) -ForegroundColor Green
Write-Host ("大小: " + [Math]::Round($size / 1MB, 1) + " MB    sha256: " + $sha) -ForegroundColor Green
