<#
.SYNOPSIS
    用「便携版（自带运行时）」发布包做两样东西：
      1. LanDocShare-Setup-<版本>.exe        安装包（Inno Setup）：桌面快捷方式、开始菜单、开机自启、可卸载
      2. LanDocShare-v<版本>-win-x64.zip     给人下载解压用的 zip：解压出来就是一个 LanDocShare 文件夹

.DESCRIPTION
    为什么要单独有这两个东西：
      · 更新通道用的 zip（LanDocShare.zip / LanDocShare-portable.zip）是给程序的更新脚本用的，
        文件直接放在压缩包根目录。老版本的更新脚本认这个结构，所以【不能】改成带文件夹的。
      · 给人手工下载的 zip 与更新通道无关（客户端只从登记中心取包），可以带文件夹，解压不会散一地。
      · 安装包把同一套文件装到 %LOCALAPPDATA%\Programs\LanDocShare：不需要管理员，
        目录可写，所以程序自带的「一键更新」照常可用。

    装进安装目录的文件与发布包逐字节一致，不多也不少（见 LanDocShare.iss 开头的说明）。

.PARAMETER PortableZip
    便携版发布包。默认 distribution\LanDocShare-portable-win-x64.zip（build-release-portable.ps1 的产物）。
.PARAMETER Version
    版本号。不填则读 Directory.Build.props 的 VersionPrefix。
    包里程序的文件版本必须与它一致，否则中止（防止把旧包打成新版本）。
.PARAMETER OutputDir
    输出目录，默认 distribution。
.PARAMETER Iscc
    Inno Setup 编译器 ISCC.exe 的路径。不填则依次找：环境变量 INNO_SETUP_DIR、
    Program Files (x86)\Inno Setup 6、Program Files\Inno Setup 6、D:\Tools\InnoSetup6。
.PARAMETER SkipSelfTest
    跳过自检。自检会把安装包静默装到一个临时目录、逐文件与发布包比对哈希、再静默卸载，
    全程不启动程序、不建快捷方式、不改开机自启、不碰用户数据。

.EXAMPLE
    .\packaging\build-installer.ps1
    .\packaging\build-installer.ps1 -Version 1.2.29 -SkipSelfTest
#>
param(
    [string]$PortableZip = "",
    [string]$Version = "",
    [string]$OutputDir = "",
    [string]$Iscc = "",
    [switch]$SkipSelfTest
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$distDir = Join-Path $root 'distribution'
$workRoot = Join-Path $root (Join-Path 'publish' 'installer-work')
$issPath = Join-Path $PSScriptRoot (Join-Path 'installer' 'LanDocShare.iss')
$readmeTemplate = Join-Path $PSScriptRoot (Join-Path 'installer' '使用说明-免安装版.txt')
# 必须与 LanDocShare.iss 里的 AppId 一致
$uninstallKeyName = '{2D47CDC9-8C80-4FF9-AA73-37A7C1E9C914}_is1'

function Fail([string]$message) {
    # 报错时带上调用 Fail 的那一行，而不是 Fail 函数自己所在的行
    $caller = (Get-PSCallStack)[1]
    if ($caller -and $caller.ScriptLineNumber) { throw ('[第 {0} 行] {1}' -f $caller.ScriptLineNumber, $message) }
    throw $message
}
# 用 powershell -File 跑脚本时，未处理的异常不一定变成非零退出码；这里统一兜住并显式 exit 1
trap {
    $line = $_.InvocationInfo.ScriptLineNumber
    if ($line) { Write-Host ("失败（脚本第 {0} 行）：{1}" -f $line, $_.Exception.Message) -ForegroundColor Red }
    else { Write-Host ("失败：" + $_.Exception.Message) -ForegroundColor Red }
    exit 1
}
function StripSlash([string]$path) { return $path.TrimEnd([char[]]@('\', '/')) }
function ReadSha256([string]$path) { return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }

# ---------------------------------------------------------------- 版本号
if ([string]::IsNullOrWhiteSpace($Version)) {
    $propsText = Get-Content -LiteralPath (Join-Path $root 'Directory.Build.props') -Raw
    $mVersion = [regex]::Match($propsText, '<VersionPrefix>\s*([0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?)\s*</VersionPrefix>')
    if (-not $mVersion.Success) { Fail '读不到版本号：Directory.Build.props 里没有 <VersionPrefix>，或用 -Version 指定。' }
    $Version = $mVersion.Groups[1].Value
}
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$') { Fail "版本号格式不对：'$Version'" }
if ([string]::IsNullOrWhiteSpace($OutputDir)) { $OutputDir = $distDir }
if ([string]::IsNullOrWhiteSpace($PortableZip)) { $PortableZip = Join-Path $distDir 'LanDocShare.zip' }   # v1.2.30 起只有这一种包
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
if (-not (Test-Path -LiteralPath $PortableZip)) { Fail "找不到发布包：$PortableZip（先跑 packaging\build-release.ps1）" }
foreach ($must in @($issPath, $readmeTemplate, (Join-Path $PSScriptRoot (Join-Path 'installer' 'ChineseSimplified.isl')))) {
    if (-not (Test-Path -LiteralPath $must)) { Fail "安装包脚本缺文件：$must" }
}

Write-Host "=== LanDocShare 安装包 v$Version ===" -ForegroundColor Cyan
$zipSha = ReadSha256 $PortableZip
Write-Host ("输入：{0}`n      {1} 字节  sha256={2}" -f $PortableZip, (Get-Item -LiteralPath $PortableZip).Length, $zipSha) -ForegroundColor DarkGray

# 同目录的清单如果存在：版本号必须对得上；清单就是给这个 zip 签的（清单里的 file 与 zip 同名）时，SHA-256 也必须一致
# ——说明它确实是正式签过名的那一个包。
# build-release.ps1 传进来的是它自己从发布目录重新打包的 LanDocShare-installer-src.zip：内容相同、字节不同，清单不是给它签的，
# 所以只核对版本号；内容是否一致由下面的安装自检逐文件比对哈希来保证。
#（2026-12-01 发 1.2.33 时踩过：这里的默认清单从早已不存在的 latest-portable.json 改成 latest.json 后，
#  这项检查对主脚本的调用突然生效，把安装包拦掉了。）
$signedManifest = Join-Path (Split-Path -Parent $PortableZip) 'latest.json'
if (Test-Path -LiteralPath $signedManifest) {
    $pm = Get-Content -LiteralPath $signedManifest -Raw -Encoding UTF8 | ConvertFrom-Json
    $zipName = [IO.Path]::GetFileName($PortableZip)
    $manifestIsForThisZip = (-not $pm.file) -or ([string]$pm.file).Equals($zipName, [StringComparison]::OrdinalIgnoreCase)
    if ($pm.version -and [string]$pm.version -ne $Version) { Fail "版本对不上：latest.json 是 v$($pm.version)，要打的版本号是 v$Version。" }
    if ($manifestIsForThisZip -and $pm.sha256 -and ([string]$pm.sha256).ToLowerInvariant() -ne $zipSha) {
        Fail "latest.json 记录的 sha256 与 $zipName 不一致（清单可能是给另一个包签的）。先跑 packaging\build-release.ps1。" }
}

# ---------------------------------------------------------------- 解压发布包
Add-Type -AssemblyName System.IO.Compression.FileSystem
if (Test-Path -LiteralPath $workRoot) { Remove-Item -LiteralPath $workRoot -Recurse -Force }
New-Item -ItemType Directory -Force -Path $workRoot | Out-Null
# 工作目录里的文件夹名就是解压后给人看的那个文件夹名
$payloadDir = Join-Path $workRoot 'LanDocShare'
[System.IO.Compression.ZipFile]::ExtractToDirectory($PortableZip, $payloadDir)

# ---------------------------------------------------------------- 校验发布包
foreach ($must in @('LanDocShare.exe', 'LanDocShare.Core.dll', 'LanDocShare.Server.dll', 'coreclr.dll', 'hostpolicy.dll')) {
    if (-not (Test-Path -LiteralPath (Join-Path $payloadDir $must))) {
        Fail "便携版发布包里缺少 $must。安装包只能用「自带运行时」的便携版来做（build-release-portable.ps1 的产物），否则同事机器上没装 .NET 就跑不起来。"
    }
}
$expectedFileVersion = if ($Version.Contains('.') -and ($Version.Split('.').Count -eq 4)) { $Version } else { "$Version.0" }
foreach ($assembly in @('LanDocShare.exe', 'LanDocShare.Core.dll', 'LanDocShare.Server.dll', 'LanDocShare.Converters.dll')) {
    $fileVersion = (Get-Item -LiteralPath (Join-Path $payloadDir $assembly)).VersionInfo.FileVersion
    if (($fileVersion -ne $expectedFileVersion) -and ($fileVersion -ne $Version)) {
        Fail "发布包里的 $assembly 版本是 $fileVersion，和要打的版本号 $Version 不一致。这多半是把旧包打成了新版本，已中止。"
    }
}
$payloadFiles = @(Get-ChildItem -LiteralPath $payloadDir -Recurse -File)
$payloadBytes = ($payloadFiles | Measure-Object -Property Length -Sum).Sum
Write-Host ("发布包校验通过：{0} 个文件，{1:N1} MB，程序版本 {2}" -f $payloadFiles.Count, ($payloadBytes / 1MB), $expectedFileVersion) -ForegroundColor DarkGray

# ---------------------------------------------------------------- 找编译器
if ([string]::IsNullOrWhiteSpace($Iscc)) {
    $candidates = @()
    if ($env:INNO_SETUP_DIR) { $candidates += (Join-Path $env:INNO_SETUP_DIR 'ISCC.exe') }
    if (${env:ProgramFiles(x86)}) { $candidates += (Join-Path ${env:ProgramFiles(x86)} (Join-Path 'Inno Setup 6' 'ISCC.exe')) }
    if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles (Join-Path 'Inno Setup 6' 'ISCC.exe')) }
    $candidates += 'D:\Tools\InnoSetup6\ISCC.exe'
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { $Iscc = $candidate; break }
    }
}
if ([string]::IsNullOrWhiteSpace($Iscc) -or -not (Test-Path -LiteralPath $Iscc)) {
    Fail '找不到 Inno Setup 编译器 ISCC.exe。安装 Inno Setup 6（https://jrsoftware.org/isdl.php，装完把安装目录设为环境变量 INNO_SETUP_DIR），或用 -Iscc 指定路径。'
}

# ---------------------------------------------------------------- 编译安装包
$setupName = "LanDocShare-Setup-$Version.exe"
$setupPath = Join-Path $OutputDir $setupName
if (Test-Path -LiteralPath $setupPath) { Remove-Item -LiteralPath $setupPath -Force }
$compilerArgs = @(
    '/Q',
    "/DAppVersion=$Version",
    ('/DPayloadDir=' + (StripSlash $payloadDir)),
    ('/DOutputDir=' + (StripSlash $workRoot)),
    $issPath
)
& $Iscc @compilerArgs
if ($LASTEXITCODE -ne 0) { Fail "ISCC 编译安装包失败（exit $LASTEXITCODE）。" }
$builtSetup = Join-Path $workRoot $setupName
if (-not (Test-Path -LiteralPath $builtSetup)) { Fail "ISCC 没有报错，但找不到生成物：$builtSetup" }

# 给人下载的 zip：先生成到工作目录，校验通过后再挪进发布目录（发布目录里不留半截文件）
$humanName = "LanDocShare-v$Version-win-x64.zip"
$humanPath = Join-Path $OutputDir $humanName
$builtHuman = Join-Path $workRoot $humanName
if (Test-Path -LiteralPath $builtHuman) { Remove-Item -LiteralPath $builtHuman -Force }
$compressionTimer = [System.Diagnostics.Stopwatch]::StartNew()
# 逐个文件写条目，路径一律用 /。
# 踩过的坑：.NET Framework 的 ZipFile.CreateFromDirectory 在这台机器上写出来的是反斜杠路径
#（LanDocShare\a.dll），部分解压工具会把它当成一个带反斜杠的文件名，解压出来还是散的。
$readmeText = [System.IO.File]::ReadAllText($readmeTemplate, [System.Text.Encoding]::UTF8).Replace('{VERSION}', $Version)
$readmeTemp = Join-Path $workRoot 'readme.txt'
[System.IO.File]::WriteAllText($readmeTemp, $readmeText, (New-Object System.Text.UTF8Encoding($true)))
$payloadPrefix = (StripSlash $payloadDir) + [System.IO.Path]::DirectorySeparatorChar
$archiveStream = [System.IO.File]::Open($builtHuman, [System.IO.FileMode]::CreateNew)
try {
    $zipWriter = [System.IO.Compression.ZipArchive]::new($archiveStream, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in $payloadFiles) {
            $relativeName = $file.FullName.Substring($payloadPrefix.Length)
            if ($relativeName -eq '使用说明.txt') { continue }   # 发布包里自带的那份不进 zip，统一用模板重新生成（只留一份，避免重名条目）
            $entryName = 'LanDocShare/' + $relativeName.Replace('\', '/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zipWriter, $file.FullName, $entryName, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zipWriter, $readmeTemp, 'LanDocShare/使用说明.txt', [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
    finally { if ($zipWriter) { $zipWriter.Dispose() } }
}
finally { if ($archiveStream) { $archiveStream.Dispose() } }
$compressionTimer.Stop()

# 结构校验：顶层只能有一个 LanDocShare 文件夹，文件数 = 发布包文件数 + 1 份说明
$check = [System.IO.Compression.ZipFile]::OpenRead($builtHuman)
try {
    $topLevel = @($check.Entries | ForEach-Object { ($_.FullName -split '/')[0] } | Sort-Object -Unique)
    $entryCount = $check.Entries.Count
    $fileEntries = @($check.Entries | Where-Object { -not $_.FullName.EndsWith('/') })
    # [char]92 = 反斜杠。不写成 '' 是为了避免多层转义后变成空串
    $backslashEntries = @($check.Entries | Where-Object { $_.FullName.IndexOf([char]92) -ge 0 }).Count
    $duplicateEntries = @($fileEntries | Group-Object -Property FullName | Where-Object { $_.Count -gt 1 })
}
finally { $check.Dispose() }
if ($backslashEntries -ne 0) { Fail '下载用 zip 里有反斜杠路径的条目（解压工具会认错目录）。' }
if ($duplicateEntries.Count -ne 0) { Fail ("下载用 zip 里有重名条目（解压时会被覆盖或重复询问）：{0}" -f (($duplicateEntries | ForEach-Object { $_.Name }) -join ', ')) }
if (-not ($fileEntries | Where-Object { $_.FullName -eq 'LanDocShare/使用说明.txt' })) { Fail '下载用 zip 里没有 LanDocShare/使用说明.txt。' }
if ($topLevel.Count -ne 1 -or $topLevel[0] -ne 'LanDocShare') { Fail "下载用 zip 的结构不对：顶层应当只有 LanDocShare 一个文件夹，实际是 $($topLevel -join ', ')。" }
# 发布包自带的使用说明不进 zip（换成模板生成的那份）：发布包里有它 → 一减一加，总数不变；没有 → 多一份说明
$expectedEntries = $payloadFiles.Count - [int](Test-Path -LiteralPath (Join-Path $payloadDir '使用说明.txt')) + 1
if ($fileEntries.Count -ne $expectedEntries) { Fail "下载用 zip 的文件数不对：应当是 $expectedEntries（发布包 $($payloadFiles.Count) 个文件，使用说明换成模板生成的那份），实际是 $($fileEntries.Count)。" }

# ---------------------------------------------------------------- 自检
#
# 自检在本机真的执行一次静默安装，所以处处设防：
#   · /TASKS="!desktopicon,!autostart" 取消两个默认勾选的任务（注意：/TASKS= 空值【不会】取消默认任务）
#   · 桌面快捷方式受任务控制，取消了就不该出现；开始菜单项是产品固定行为，自检验证「装完有、卸载后没了」
#   · skipifsilent 不启动程序；/DIR 指向全新的临时目录
#   · 卸载前在临时安装目录的子目录里放一个无害的替身进程（ping.exe 复制成 LanDocShare.exe），
#     用来真正走到「关闭安装目录里正在运行的实例」这段代码；它不在安装目录之外，不会碰到本机别的 LanDocShare
#   · 装完先核对「没建桌面快捷方式、没改开机自启」，核对不过也照样卸载
#   · finally 里兜底：卸载 + 把开机自启项和快捷方式恢复成自检前的样子
#
if (-not $SkipSelfTest) {
    Write-Host "--- 自检：静默装到临时目录 → 逐文件比对 → 静默卸载 ---" -ForegroundColor DarkGray
    $testDir = Join-Path $env:TEMP ('LanDocShare-installer-selftest-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $installLog = Join-Path $workRoot 'selftest-install.log'
    $runRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    # 前提：这两个注册表位置必须读得到。
    # 踩过的坑：路径漏写 HKCU: 前缀时，后面几项「没改开机自启」的检查全在查一个不存在的位置，
    # 表面上都通过，实际什么都没查。
    if (-not (Test-Path -LiteralPath $runRegPath)) { Fail ('读不到当前用户的开机自启注册表项（' + $runRegPath + '），自检无法保证不改现场。') }
    if (-not (Test-Path -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall')) { Fail '读不到当前用户的已安装程序注册表项，自检无法验证卸载条目。' }
    $runValueBefore = [string](Get-ItemProperty -LiteralPath $runRegPath -ErrorAction Stop).'LanDocShare'
    $dataDir = Join-Path $env:LOCALAPPDATA 'LanDocShare'
    $dataDirExistedBefore = Test-Path -LiteralPath $dataDir
    $desktopLink = Join-Path ([Environment]::GetFolderPath('Desktop')) 'LanDocShare.lnk'
    $startLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'LanDocShare.lnk'
    $desktopLinkExistedBefore = Test-Path -LiteralPath $desktopLink
    $startLinkExistedBefore = Test-Path -LiteralPath $startLink
    $uninstallRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\' + $uninstallKeyName
    $installed = $false
    $failure = $null
    $dummy = $null

    function Get-TreeHashMap([string]$base) {
        $map = @{}
        $prefix = (StripSlash $base) + [System.IO.Path]::DirectorySeparatorChar
        foreach ($file in Get-ChildItem -LiteralPath $base -Recurse -File) {
            $map[$file.FullName.Substring($prefix.Length).ToLowerInvariant()] = ReadSha256 $file.FullName
        }
        return $map
    }
    function Restore-Surroundings {
        # 卸载程序会自己还原它改过的东西；这里是第二道保险，只在确有出入时才动手
        $runValueNow = [string](Get-ItemProperty -LiteralPath $runRegPath -ErrorAction SilentlyContinue).'LanDocShare'
        if ($runValueNow -ne $runValueBefore) {
            if ([string]::IsNullOrEmpty($runValueBefore)) { Remove-ItemProperty -Path $runRegPath -Name 'LanDocShare' -ErrorAction SilentlyContinue }
            else { Set-ItemProperty -Path $runRegPath -Name 'LanDocShare' -Value $runValueBefore }
        }
        if ((-not $desktopLinkExistedBefore) -and (Test-Path -LiteralPath $desktopLink)) { Remove-Item -LiteralPath $desktopLink -Force -ErrorAction SilentlyContinue }
        if ((-not $startLinkExistedBefore) -and (Test-Path -LiteralPath $startLink)) { Remove-Item -LiteralPath $startLink -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $testDir) { Remove-Item -LiteralPath $testDir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    try {
        $silentArgs = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', ('/DIR="' + $testDir + '"'), '/TASKS="!desktopicon,!autostart"', ('/LOG="' + $installLog + '"'))
        $installProcess = Start-Process -FilePath $builtSetup -ArgumentList $silentArgs -PassThru -Wait
        $installed = Test-Path -LiteralPath $testDir
        if ($installProcess.ExitCode -ne 0) { Fail "静默安装返回 $($installProcess.ExitCode)。日志：$installLog" }

        $expected = Get-TreeHashMap $payloadDir
        $actual = Get-TreeHashMap $testDir
        # Inno 自己放进去的卸载程序不算
        $extra = @($actual.Keys | Where-Object { ($_ -ne 'unins000.exe') -and ($_ -ne 'unins000.dat') -and (-not $expected.ContainsKey($_)) })
        $missing = @($expected.Keys | Where-Object { -not $actual.ContainsKey($_) })
        $different = @($expected.Keys | Where-Object { $actual.ContainsKey($_) -and $actual[$_] -ne $expected[$_] })
        if ($extra.Count -or $missing.Count -or $different.Count) {
            Fail ("安装出来的文件与发布包不一致：少了 {0} 个，多了 {1} 个，内容不同 {2} 个；第一个：{3}" -f $missing.Count, $extra.Count, $different.Count, (@($missing) + @($extra) + @($different) | Select-Object -First 1))
        }
        $uninstallEntry = Get-ItemProperty -LiteralPath $uninstallRegPath -ErrorAction SilentlyContinue
        if (-not $uninstallEntry) { Fail '「应用和功能」里没有出现 LanDocShare 的卸载条目。' }
        if ([string]$uninstallEntry.DisplayVersion -ne $Version) { Fail "卸载条目里的版本是 $($uninstallEntry.DisplayVersion)，应为 $Version。" }
        if ([string](Get-ItemProperty -LiteralPath $runRegPath -ErrorAction SilentlyContinue).'LanDocShare' -ne $runValueBefore) { Fail '取消了任务，却改动了开机自启项。' }
        if (-not $desktopLinkExistedBefore -and (Test-Path -LiteralPath $desktopLink)) { Fail '取消了「桌面快捷方式」任务，却建了桌面快捷方式。' }
        if (-not (Test-Path -LiteralPath $startLink)) { Fail '安装后开始菜单里没有 LanDocShare。' }

        # 替身进程：安装目录的子目录里一个名为 LanDocShare.exe 的 ping。卸载程序应当先礼后兵把它关掉。
        $dummyDir = Join-Path $testDir 'selftest-dummy'
        New-Item -ItemType Directory -Force -Path $dummyDir | Out-Null
        $dummyExe = Join-Path $dummyDir 'LanDocShare.exe'
        Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $dummyExe -Force
        $dummy = Start-Process -FilePath $dummyExe -ArgumentList @('-n', '99999', '127.0.0.1') -WindowStyle Hidden -PassThru
        Start-Sleep -Seconds 1
        if ($dummy.HasExited) { Fail '替身进程没能启动，没法测「关闭正在运行的实例」。' }
        # 用户放进安装目录的东西，卸载绝不能动。
        # v1.2.32 的卸载脚本把 DelTree 的参数写反了，会把整个安装目录清空——而当时的自检把「目录被清空」当成了正确结果。
        $userKeep = Join-Path $testDir 'user-keep.txt'
        $userSubKeep = Join-Path $testDir 'user-docs\notes.docx'
        Set-Content -LiteralPath $userKeep -Value 'user data' -Encoding UTF8
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $userSubKeep) | Out-Null
        Set-Content -LiteralPath $userSubKeep -Value 'user data' -Encoding UTF8
        # 程序运行期自己生成的零星文件：卸载时应当收掉
        Set-Content -LiteralPath (Join-Path $testDir '.landoc-ready') -Value '{}' -Encoding UTF8
        New-Item -ItemType Directory -Force -Path (Join-Path $testDir 'logs') | Out-Null
        Set-Content -LiteralPath (Join-Path $testDir 'logs\macro-documents.log') -Value 'x' -Encoding UTF8
        $keepNames = @('unins000.exe', 'unins000.dat', 'selftest-dummy\LanDocShare.exe', 'user-keep.txt', 'user-docs\notes.docx', '.landoc-ready', 'logs\macro-documents.log')
        $installedNames = @(Get-ChildItem -LiteralPath $testDir -Recurse -File -Force |
            ForEach-Object { $_.FullName.Substring($testDir.Length + 1) } | Where-Object { $keepNames -notcontains $_ })

        $uninstaller = Join-Path $testDir 'unins000.exe'
        if (-not (Test-Path -LiteralPath $uninstaller)) { Fail '安装目录里没有 unins000.exe。' }
        $uninstallProcess = Start-Process -FilePath $uninstaller -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -PassThru -Wait
        if ($uninstallProcess.ExitCode -ne 0) { Fail "静默卸载返回 $($uninstallProcess.ExitCode)。" }
        Start-Sleep -Seconds 2   # 等卸载程序收尾（它自己最后才删掉 unins000.*）

        # ① 用户的东西必须原样保留
        foreach ($keep in $userKeep, $userSubKeep) {
            if (-not (Test-Path -LiteralPath $keep)) { Fail "卸载把用户放在安装目录里的文件删掉了：$keep" }
        }
        # ② 安装包装进去的文件必须都清掉
        $leftoverInstalled = @($installedNames | Where-Object { Test-Path -LiteralPath (Join-Path $testDir $_) })
        if ($leftoverInstalled.Count -gt 0) { Fail ("卸载后安装包的文件还在：{0}" -f (($leftoverInstalled | Select-Object -First 5) -join ', ')) }
        # ③ 程序自己生成的零星文件和目录应当收掉
        if (Test-Path -LiteralPath (Join-Path $testDir '.landoc-ready')) { Fail '卸载后 .landoc-ready 还在。' }
        if (Test-Path -LiteralPath (Join-Path $testDir 'logs')) { Fail '卸载后 logs 目录还在。' }
        if (Get-ItemProperty -LiteralPath $uninstallRegPath -ErrorAction SilentlyContinue) { Fail '卸载后「应用和功能」里的条目还在。' }
        if (-not $dummy.WaitForExit(15000)) { Fail '卸载程序没有关掉安装目录里正在运行的实例（替身进程还活着）。' }
        if ([string](Get-ItemProperty -LiteralPath $runRegPath -ErrorAction SilentlyContinue).'LanDocShare' -ne $runValueBefore) { Fail '卸载改动了开机自启项。' }
        if ((-not $desktopLinkExistedBefore) -and (Test-Path -LiteralPath $desktopLink)) { Fail '卸载后桌面快捷方式还在。' }
        if ((-not $startLinkExistedBefore) -and (Test-Path -LiteralPath $startLink)) { Fail '卸载后开始菜单项还在。' }
        if (Test-Path -LiteralPath $dataDir) {
            if (-not $dataDirExistedBefore) { Fail '安装/卸载凭空建出了用户数据目录。' }
        }
        elseif ($dataDirExistedBefore) { Fail '静默卸载把用户数据目录删掉了（应当保留）。' }
        Write-Host ("自检通过：{0} 个文件逐一比对一致；有开始菜单项、未建桌面快捷方式、未改开机自启；卸载时能关掉正在运行的实例，卸载后安装包的文件清干净、用户放在安装目录里的文件和用户数据都保留。" -f $expected.Count) -ForegroundColor DarkGray
    }
    catch {
        $failure = $_
    }
    finally {
        # 兜底：失败也先把装进去的卸掉，再把周围恢复原样
        if ($installed) {
            $uninstaller = Join-Path $testDir 'unins000.exe'
            if (Test-Path -LiteralPath $uninstaller) {
                try { Start-Process -FilePath $uninstaller -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait | Out-Null } catch { }
            }
        }
        if ($dummy -and -not $dummy.HasExited) { Stop-Process -Id $dummy.Id -Force -ErrorAction SilentlyContinue }   # 替身进程兜底清掉
        Restore-Surroundings
    }
    if ($failure) {
        if (Test-Path -LiteralPath $installLog) { Write-Host "安装日志：$installLog" -ForegroundColor DarkGray }
        Fail ("自检失败：{0}" -f $failure.Exception.Message)
    }
}

# ---------------------------------------------------------------- 交付
Move-Item -LiteralPath $builtSetup -Destination $setupPath -Force
Move-Item -LiteralPath $builtHuman -Destination $humanPath -Force
Remove-Item -LiteralPath $payloadDir -Recurse -Force

$setupSha = ReadSha256 $setupPath
$humanSha = ReadSha256 $humanPath
Write-Host ""
Write-Host "安装包  : $setupPath" -ForegroundColor Green
Write-Host ("          {0:N1} MB  sha256={1}" -f ((Get-Item -LiteralPath $setupPath).Length / 1MB), $setupSha) -ForegroundColor DarkGray
Write-Host "下载 zip: $humanPath" -ForegroundColor Green
Write-Host ("          {0:N1} MB  sha256={1}（解压出来是一个 LanDocShare 文件夹，含使用说明）" -f ((Get-Item -LiteralPath $humanPath).Length / 1MB), $humanSha) -ForegroundColor DarkGray
Write-Host "注意：这两个是给人手工安装/解压用的，不进更新通道。更新通道用的还是 LanDocShare.zip 和 LanDocShare-portable.zip。" -ForegroundColor Yellow
exit 0
