param(
    [switch]$Local,               # 本地/开发构建：不签名、不做版本号防呆，产物放 distribution\local\，不动正式发布文件
    [switch]$SkipTests,           # 跳过自动化测试（只允许与 -Local 一起用）
    [string]$KeyDir = "D:\LanDocShare-release-key",   # 发版私钥目录（DPAPI 副本）
    [string]$KeyFile = "",        # 离线签名：显式指定明文私钥 PEM（例如 U 盘上的文件），优先于 KeyDir
    [switch]$AllowPlain,          # 允许回退使用私钥目录里的明文备份（不建议）
    [string]$PublishStaged = "",  # 不重新构建：把指定暂存目录里【已签名】的包验签后发布
    [string]$NotesFile = "",      # 可选：更新说明文本文件（每行一条，面向普通用户）
    [switch]$NoInstaller,         # 不生成安装包和给人下载的 zip（默认会生成，需要本机装有 Inno Setup）
    [switch]$WithFlavor           # 把发布形态 flavor 写进清单并签进签名。【等全员升到 ≥1.2.26 之后再开启】
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$signTool = Join-Path $PSScriptRoot "release_key_tool.py"
$pubKeyPath = Join-Path $PSScriptRoot "release_public_key.pem"
$distDir = Join-Path $root "distribution"
$stagingRoot = Join-Path $distDir "staging"
$localDefaultsPath = Join-Path $PSScriptRoot "site_defaults.local.json"

# ---- 升级兼容性提醒（2026-11-30 出 v1.2.26 时差点踩到）----
# ≤1.2.25 的老客户端验签时不带 flavor：清单一旦带 flavor，新工具会把 flavor 签进规范串，老客户端全部验不过 → 全员无法一键升级。
# 所以 v1.2.26 不带 flavor（清单与签名都和以前一样）；1.2.26 起的客户端两种签名都认。等确认没有 ≤1.2.25 的机器在用之后，
# 以后的版本再加 -WithFlavor（让便携版不会被依赖运行时的包覆盖）。
if ($WithFlavor) {
    Write-Host "!! -WithFlavor：清单会带发布形态并签进签名。≤1.2.25 的客户端将无法校验这个更新包，确认全员已 ≥1.2.26 再用。" -ForegroundColor Yellow
}

# ---- 版本号：三处必须一致（脚本字面量 / Directory.Build.props / AppConstants.Version）----
# 踩过的坑（2026-11-29）：改完代码忘了升版本号，中心发布的版本号与已装机器相同，
# 结果「已装机器永远看不到更新」，只能手工换包。这里硬拦：同一版本号不允许重新打包。
$newVersion = "1.2.30"
$manifestVersion = "1.2.30"
if ($manifestVersion -ne $newVersion) { throw "脚本内部版本号不一致：`$newVersion=$newVersion，清单 version=$manifestVersion" }
$propsText = Get-Content -LiteralPath (Join-Path $root "Directory.Build.props") -Raw
$mProps = [regex]::Match($propsText, '<VersionPrefix>\s*([0-9]+\.[0-9]+\.[0-9]+)\s*</VersionPrefix>')
if (-not $mProps.Success) { throw "Directory.Build.props 里找不到 <VersionPrefix>" }
$appModelsText = Get-Content -LiteralPath (Join-Path $root "src\LanDocShare.Core\Models\AppModels.cs") -Raw
$mConst = [regex]::Match($appModelsText, 'AppConstants[\s\S]{0,400}?Version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"')
if (-not $mConst.Success) { throw "src/LanDocShare.Core/Models/AppModels.cs 里找不到 AppConstants.Version" }
if ($mProps.Groups[1].Value -ne $newVersion -or $mConst.Groups[1].Value -ne $newVersion) {
    throw ("版本号三处不一致：build-release.ps1=$newVersion，Directory.Build.props={0}，AppConstants.Version={1}" -f $mProps.Groups[1].Value, $mConst.Groups[1].Value)
}

if ($SkipTests -and -not $Local) { throw "-SkipTests 只允许与 -Local 一起用：正式发布必须先跑完自动化测试。" }

# 便携版（self-contained）更新包：与标准包同目录、文件名固定，中心 /api/update 的 portable 字段与 /download-portable 认这两个名字。
# 文件不存在时中心只发标准包（便携版用户会看到「手动更新」提示），不会给一个客户端验不过的清单。
function Publish-Portable-Package {
    $srcZip = Join-Path $distDir "LanDocShare-portable-win-x64.zip"
    if (-not (Test-Path $srcZip)) {
        Write-Host "（distribution 里没有便携版包，这次不发便携版更新；需要的话先跑 build-release-portable.ps1）" -ForegroundColor Yellow
        return
    }
    $dstZip = Join-Path $distDir "LanDocShare-portable.zip"
    $srcManifest = Join-Path $distDir "latest-portable-portable.json"
    $dstManifest = Join-Path $distDir "latest-portable.json"
    Copy-Item -LiteralPath $srcZip -Destination "$dstZip.new" -Force
    Copy-Item -LiteralPath $srcManifest -Destination "$dstManifest.new" -Force
    Move-Item -LiteralPath "$dstZip.new" -Destination $dstZip -Force
    Move-Item -LiteralPath "$dstManifest.new" -Destination $dstManifest -Force
    Write-Host "已发布便携版更新包与清单（$dstZip）" -ForegroundColor Green
}

function Publish-Package([string]$zipSrc, [string]$manifestSrc) {
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $zipDst = Join-Path $distDir "LanDocShare.zip"
    $manifestDst = Join-Path $distDir "latest.json"
    # 保留上一版，便于回退
    if (Test-Path $manifestDst) { Copy-Item -LiteralPath $manifestDst -Destination (Join-Path $distDir "latest.prev.json") -Force }
    if (Test-Path $zipDst) { Copy-Item -LiteralPath $zipDst -Destination (Join-Path $distDir "LanDocShare.prev.zip") -Force }
    # 先落临时名再改名：任何一步失败都不会在正式目录里留下半截文件
    Copy-Item -LiteralPath $zipSrc -Destination "$zipDst.new" -Force
    Copy-Item -LiteralPath $manifestSrc -Destination "$manifestDst.new" -Force
    Move-Item -LiteralPath "$zipDst.new" -Destination $zipDst -Force
    Move-Item -LiteralPath "$manifestDst.new" -Destination $manifestDst -Force
    Write-Host "已发布到 $distDir（上一版保留为 *.prev.*）" -ForegroundColor Green
}

# ---- 只发布：把离线签好名的暂存包校验后切换 ----
if ($PublishStaged) {
    if (-not (Test-Path -LiteralPath $PublishStaged)) { throw "暂存目录不存在：$PublishStaged" }
    $staged = (Resolve-Path -LiteralPath $PublishStaged).Path
    $sZip = Join-Path $staged "LanDocShare.zip"
    $sManifest = Join-Path $staged "latest.json"
    if (-not (Test-Path $sZip) -or -not (Test-Path $sManifest)) { throw "暂存目录里缺 LanDocShare.zip 或 latest.json：$staged" }
    if (-not (Test-Path $pubKeyPath)) { throw "找不到发版公钥：$pubKeyPath" }
    & python $signTool verify $sManifest --zip $sZip
    if ($LASTEXITCODE -ne 0) { throw "暂存包验签失败（exit $LASTEXITCODE）：清单未签名 / 签名不对 / 与安装包不一致，拒绝发布。正式发布目录未被改动。" }
    $sv = ([string]((Get-Content -LiteralPath $sManifest -Raw) | ConvertFrom-Json).version).Trim()
    Publish-Package $sZip $sManifest
    Write-Host "发布完成: v$sv" -ForegroundColor Green
    Write-Host "提示：这种「只发布离线签好名的包」的方式不会重新发布便携版更新包（LanDocShare-portable.zip / latest-portable.json 保持原样）。" -ForegroundColor Yellow
    Write-Host "      便携版更新包要用带发版私钥的机器跑一次完整打包，或单独执行：python packaging\release_key_tool.py --key-file <私钥.pem> sign distribution\latest-portable.json" -ForegroundColor Yellow
    return
}

# ---- 防呆：同一版本号不允许重新打包（-Local 不受限）----
if (-not $Local) {
    $prevManifestPath = Join-Path $distDir "latest.json"
    if (Test-Path $prevManifestPath) {
        $prevVersion = ""
        try { $prevVersion = ([string]((Get-Content -LiteralPath $prevManifestPath -Raw) | ConvertFrom-Json).version).Trim() } catch { $prevVersion = "" }
        if ($prevVersion -eq $newVersion) {
            Write-Host ""
            Write-Host "!! 版本号未递增：distribution\latest.json 里已经是 v$prevVersion" -ForegroundColor Red
            Write-Host "   改了代码就必须升版本号，否则已装好的机器永远看不到「有新版本」。" -ForegroundColor Yellow
            Write-Host "   请同步修改这三处后重跑：" -ForegroundColor Yellow
            Write-Host "     - Directory.Build.props (VersionPrefix / FileVersion / ProductVersion)" -ForegroundColor Yellow
            Write-Host "     - src/LanDocShare.Core/Models/AppModels.cs (AppConstants.Version)" -ForegroundColor Yellow
            Write-Host "     - packaging/build-release.ps1 里的 `$newVersion 与清单 version" -ForegroundColor Yellow
            throw "版本号 $newVersion 与上一次发布相同，已中止打包。"
        }
    }
}

Write-Host "=== [1/5] 清理旧前端产物并构建 React + Tailwind 一体化工作台前端 ===" -ForegroundColor Cyan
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
    Write-Host "=== [2/5] 运行自动化测试套件 ===" -ForegroundColor Cyan
    dotnet test "$root\LanDocShare.sln" -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw "自动化测试未通过，已中止打包！正式发布目录未被改动。" }
} else {
    Write-Host "=== [2/5] -Local -SkipTests：跳过自动化测试（不得用于正式发布）===" -ForegroundColor Yellow
}

Write-Host "=== [3/5] 发布 Windows x64 客户端包（依赖系统 .NET 8 运行时，flavor = fx-dependent）===" -ForegroundColor Cyan
$pubDir = "$root\publish\LanDocShare"
if (Test-Path $pubDir) { Remove-Item $pubDir -Recurse -Force }
dotnet publish "$root\src\LanDocShare.Desktop\LanDocShare.Desktop.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained false `
    -p:PublishSingleFile=false `
    -o $pubDir `
    --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish 失败！正式发布目录未被改动。" }

# 随包组件（Tesseract + 中英文模型 + 解密辅助工具）：出包前确认它们在、而且真的能用。
# 上游踩过的坑：开发机上装着 Tesseract，随包那份缺了 DLL 也借系统里那份顶住，到同事机器上才发现跑不起来。
& (Join-Path $PSScriptRoot 'verify-bundled-tools.ps1') -Dir $pubDir -AllowMissing:$Local
# 第三方原生库（如 SkiaSharp）会自带 .pdb 进发布目录；带着它等于额外奉送符号信息（CHANGELOG v1.2.19 承诺过安装包不带 PDB）
Get-ChildItem -LiteralPath $pubDir -Recurse -Filter *.pdb | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }

# 只保留 zh-Hans / zh-Hant / en 语言资源（省十几 MB）。只删「确实是卫星程序集的文化目录」，
# 不用白名单（v1.2.29 踩过：白名单把随包的 tools\ 和 工具\ 一起删了）。
foreach ($cultureDir in (Get-ChildItem -LiteralPath $pubDir -Directory)) {
    $hasSatellite = Test-Path -LiteralPath (Join-Path $cultureDir.FullName 'LanDocShare.resources.dll')
    $isCulture = $cultureDir.Name -match '^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$'
    if ($isCulture -and $cultureDir.Name -notin @('zh-Hans','zh-Hant','en') -and ($hasSatellite -or $cultureDir.GetFiles('*.resources.dll').Count -gt 0)) {
        Remove-Item -LiteralPath $cultureDir.FullName -Recurse -Force
    }
}

Write-Host "=== [4/5] 预置中心信任配置 + 发版公钥 ===" -ForegroundColor Cyan
# skill 已作为嵌入资源编进程序集，发布目录不再需要 skill 文件夹（普通用户用不到，徒增困惑）
$pubSkill = Join-Path $pubDir "skill"
if (Test-Path $pubSkill) { Remove-Item $pubSkill -Recurse -Force }
$siteDefaultsAbs = Join-Path $pubDir "site_defaults.json"
if (Test-Path $localDefaultsPath) {
    Copy-Item -LiteralPath $localDefaultsPath -Destination $siteDefaultsAbs -Force
    Write-Host "已注入本地预置中心信任配置: $localDefaultsPath" -ForegroundColor DarkGray
} else {
    # 5.1 的 Set-Content 不认 utf8BOM（那是 7 的名字），统一用 .NET 写 UTF-8+BOM，两版都稳
    $siteDefaults = @{ registry_url = ""; backup_registry_urls = @(); allow_intranet_http_pairing = $false } | ConvertTo-Json -Depth 3
    [System.IO.File]::WriteAllText($siteDefaultsAbs, $siteDefaults, (New-Object System.Text.UTF8Encoding($true)))
}
# 发版公钥：有没有 site_defaults.local.json 都必须写（复审第十轮 C-2）。
# 以前它只在「有 site_defaults.local.json」的分支里注入，干净 clone 打出的包就没有发版公钥，
# 客户端因此静默退回「中心公钥验签」——中心被入侵就能推恶意包。
$releasePub = ""
if (Test-Path $pubKeyPath) { $releasePub = (Get-Content -LiteralPath $pubKeyPath -Raw).Trim() }
if ([string]::IsNullOrWhiteSpace($releasePub) -and (Test-Path $localDefaultsPath)) {
    try {
        $localCfg = Get-Content -LiteralPath $localDefaultsPath -Raw | ConvertFrom-Json
        if ($localCfg.PSObject.Properties.Name -contains 'release_public_key_pem') { $releasePub = ([string]$localCfg.release_public_key_pem).Trim() }
    } catch { }
}
if ([string]::IsNullOrWhiteSpace($releasePub)) {
    $msg = "找不到发版公钥（packaging\release_public_key.pem）。v1.2.26 起客户端只认发版签名，没有公钥的包不能对外发布。"
    if ($Local) { Write-Host "$msg（-Local 继续，仅供本机联调）" -ForegroundColor Yellow } else { throw $msg }
}
$siteCfg = Get-Content -LiteralPath $siteDefaultsAbs -Raw | ConvertFrom-Json
if (-not [string]::IsNullOrWhiteSpace($releasePub)) {
    $siteCfg | Add-Member -NotePropertyName release_public_key_pem -NotePropertyValue $releasePub -Force
    Write-Host "已写入更新包发版公钥" -ForegroundColor DarkGray
}
$siteJson = $siteCfg | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($siteDefaultsAbs, $siteJson, (New-Object System.Text.UTF8Encoding($true)))

Write-Host "=== [5/5] 暂存目录里出包 + 签名 + 自检，最后才切换正式发布文件 ===" -ForegroundColor Cyan
# 复审第十轮 R9-3：以前是「先覆盖正式 zip、再写清单、再签名」，签名失败就留下未签名的新清单，
# 重跑又撞同版本号保护。现在整条流水线都在暂存目录里完成，验签通过后才动 distribution\。
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outDir = if ($Local) { Join-Path $distDir "local" } else { Join-Path $stagingRoot ("v$newVersion-$stamp") }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$zipPath = Join-Path $outDir "LanDocShare.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path "$pubDir\*" -DestinationPath $zipPath -Force

$sha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()
$size = (Get-Item $zipPath).Length
$notes = @()
if ($NotesFile -and (Test-Path $NotesFile)) {
    $notes = @(Get-Content -LiteralPath $NotesFile -Encoding UTF8 | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
} else {
    # 面向普通用户的更新说明：只写「这次修了什么、要不要动」，历史流水在 CHANGELOG.md
    $notes = @(
        "修复：便携版（自带运行时）点「立即更新」会报「SHA-256 校验未通过」——更新地址取错，下载到了标准包",
        "改进：更新包校验失败时，提示里会写明实际大小与期望大小，一眼看出是下错包还是传坏了",
        "其余与 1.2.29 相同（扫描件 OCR、坏字体 PDF、重试不牵连其它库、每库「立即更新」、含宏文档等）"
    )
}
$manifestTable = @{
    version = $manifestVersion
    file = "LanDocShare.zip"
    sha256 = $sha
    size = $size
    released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    notes = $notes
    platform = "windows-x64"
}
# 发布形态（第十轮 T9）：依赖系统 .NET 的标准包是 fx-dependent，便携版不进更新通道。
# 只有 -WithFlavor 才写进清单——它会进签名串，老客户端验不过（见文件开头的说明）。
# 必须在转成 JSON 之前写进去：转成字符串以后再按哈希表赋值会直接报错
#（复审 R3：v1.2.26～v1.2.28 期间带 -WithFlavor 一跑就崩，等于这个开关从没可用过）。
if ($WithFlavor) { $manifestTable["flavor"] = "fx-dependent" }
$manifest = $manifestTable | ConvertTo-Json -Depth 4
$manifestPath = Join-Path $outDir "latest.json"
[System.IO.File]::WriteAllText($manifestPath, $manifest, (New-Object System.Text.UTF8Encoding($true)))

if ($Local) {
    Write-Host ""
    Write-Host "本地构建完成（未签名，不得对外发布）: $zipPath" -ForegroundColor Yellow
    Write-Host "  sha256=$sha  size=$size" -ForegroundColor DarkGray
    return
}

# ---- 签名：发版私钥不在本机就中止（1.2.26 起客户端只认发版签名，未签名清单会让所有人升不了）----
$signArgs = @("--keydir", $KeyDir, "sign", $manifestPath)
if ($KeyFile) { $signArgs += @("--key-file", $KeyFile) }
if ($AllowPlain) { $signArgs += "--allow-plain" }
& python $signTool @signArgs
$signExit = $LASTEXITCODE
if ($signExit -ne 0) {
    Write-Host ""
    Write-Host "!! 清单没有签上名，正式发布目录未被改动。两种做法：" -ForegroundColor Red
    Write-Host "   ① 在保管发版私钥的那台机器上构建；或插上存有私钥的介质后加 -KeyFile <私钥.pem> 重跑" -ForegroundColor Yellow
    Write-Host "   ② 两步离线签名：把暂存目录 $outDir 拷到离线机器，执行" -ForegroundColor Yellow
    Write-Host "        python packaging\release_key_tool.py --key-file <私钥.pem> sign latest.json" -ForegroundColor Yellow
    Write-Host "      再把签好的目录拷回来，执行  powershell -ExecutionPolicy Bypass -File packaging\build-release.ps1 -PublishStaged <该目录>" -ForegroundColor Yellow
    throw "清单签名失败（exit $signExit），已中止打包！"
}

# ---- 打包后自检：签名必须能用发版公钥验过，且清单与实际 zip 一致 ----
& python $signTool verify $manifestPath --zip $zipPath
if ($LASTEXITCODE -ne 0) { throw "打包后自检失败（exit $LASTEXITCODE）：签名不正确，或 latest.json 与 LanDocShare.zip 不一致。正式发布目录未被改动。" }
Write-Host "自检通过：清单签名有效，latest.json 与实际安装包一致" -ForegroundColor DarkGray

# ---- 便携版清单（v1.2.28）：单独的 zip + 单独的清单，flavor = self-contained 且进签名串 ----
$portableZip = Join-Path $distDir "LanDocShare-portable-win-x64.zip"
if (Test-Path $portableZip) {
    # 便携包里的程序版本必须就是这次的版本号（复审 R3：否则会把上一次的旧便携包签成新版本）
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $probeDir = Join-Path $outDir 'portable-probe'
    New-Item -ItemType Directory -Force -Path $probeDir | Out-Null
    $probeExe = Join-Path $probeDir 'LanDocShare.exe'
    $probeArchive = [System.IO.Compression.ZipFile]::OpenRead($portableZip)
    try {
        $probeEntry = $probeArchive.GetEntry('LanDocShare.exe')
        if (-not $probeEntry) { throw "便携包里没有 LanDocShare.exe：$portableZip" }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($probeEntry, $probeExe, $true)
    }
    finally { $probeArchive.Dispose() }
    $portableExeVersion = (Get-Item -LiteralPath $probeExe).VersionInfo.FileVersion
    Remove-Item -LiteralPath $probeDir -Recurse -Force
    if (($portableExeVersion -ne "$manifestVersion.0") -and ($portableExeVersion -ne $manifestVersion)) {
        throw "便携包里的程序版本是 $portableExeVersion，不是这次的 $manifestVersion：distribution\LanDocShare-portable-win-x64.zip 是旧的。先跑 packaging\build-release-portable.ps1 重新出便携包。正式发布目录未被改动。"
    }
    $pSha = (Get-FileHash -Path $portableZip -Algorithm SHA256).Hash.ToLower()
    $pSize = (Get-Item $portableZip).Length
    $pManifest = @{
        version = $manifestVersion
        file = "LanDocShare-portable.zip"
        sha256 = $pSha
        size = $pSize
        flavor = "self-contained"
        released_at = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        notes = $notes
        platform = "windows-x64"
    } | ConvertTo-Json -Depth 4
    $pManifestPath = Join-Path $outDir "latest-portable.json"
    [System.IO.File]::WriteAllText($pManifestPath, $pManifest, (New-Object System.Text.UTF8Encoding($true)))
    $pSignArgs = @("--keydir", $KeyDir, "sign", $pManifestPath)
    if ($KeyFile) { $pSignArgs += @("--key-file", $KeyFile) }
    if ($AllowPlain) { $pSignArgs += "--allow-plain" }
    & python $signTool @pSignArgs
    if ($LASTEXITCODE -ne 0) { throw "便携版清单签名失败（exit $LASTEXITCODE），已中止打包！正式发布目录未被改动。" }
    & python $signTool verify $pManifestPath --zip $portableZip
    if ($LASTEXITCODE -ne 0) { throw "便携版清单自检失败（exit $LASTEXITCODE）：签名或包哈希不对。正式发布目录未被改动。" }
    Copy-Item -LiteralPath $pManifestPath -Destination (Join-Path $distDir "latest-portable-portable.json") -Force
    Write-Host "便携版清单已签名并自检通过（$pSha）" -ForegroundColor DarkGray
}

Publish-Package $zipPath $manifestPath
Publish-Portable-Package

# ---- 安装包 + 给人下载的带文件夹 zip（v1.2.28 起）----
# 用刚发布的便携版做；这两个不进更新通道（更新通道还是 LanDocShare.zip 和 LanDocShare-portable.zip）。
# 做不出来只提示：不影响已经发布成功的更新包，装好 Inno Setup 后可以用 build-installer.ps1 单独补。
# -Local 本地构建不出安装包：distribution 里的便携包可能是上一版的，版本号又没变，会把已经发布的安装包和 zip 覆盖掉。
if (-not $NoInstaller -and -not $Local) {
    $installerScript = Join-Path $PSScriptRoot 'build-installer.ps1'
    $installerFailed = $false
    try {
        & $installerScript -PortableZip $portableZip -Version $manifestVersion -OutputDir $distDir
        if ($LASTEXITCODE -ne 0) { $installerFailed = $true }
    }
    catch {
        $installerFailed = $true
        Write-Warning ("安装包和下载用 zip 没有生成：{0}" -f $_.Exception.Message)
    }
    if ($installerFailed) {
        Write-Warning "更新包已发布成功，不受影响。装好 Inno Setup 后可以单独补：packaging\build-installer.ps1 -Version $manifestVersion"
    }
}
Write-Host "发布完成: v$newVersion ($([Math]::Round($size / 1MB, 2)) MB, sha256=$sha)" -ForegroundColor Green
Write-Host "暂存目录: $outDir" -ForegroundColor DarkGray
