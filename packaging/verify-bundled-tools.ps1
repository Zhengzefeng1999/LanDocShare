<#
.SYNOPSIS
    出包前检查发布目录里的随包组件能不能真的用。

.DESCRIPTION
    为什么要这一道（上游踩过的坑）：开发机上装着 Tesseract，随包那份就算缺了 DLL 也能借系统里那份顶住，
    谁都发现不了；同事机器上没有就跑不起来。所以这里把 PATH 净化到只剩 System32，用随包的模型
    现场识别一张中文图片。解密辅助工具和它必须的 content.INI 也要都在。

    组件不完整时默认中止打包；本地开发构建可以加 -AllowMissing，只提示不中止。

.PARAMETER Dir
    发布目录（dotnet publish 的输出目录，或解压好的便携包目录）。
.PARAMETER AllowMissing
    缺组件时只警告。
#>
param(
    [Parameter(Mandatory = $true)][string]$Dir,
    [switch]$AllowMissing
)

$ErrorActionPreference = 'Stop'
$Dir = [System.IO.Path]::GetFullPath($Dir)
if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { throw "发布目录不存在：$Dir" }

$tess = Join-Path $Dir (Join-Path 'tools' (Join-Path 'tesseract' 'tesseract.exe'))
$tessdata = Join-Path $Dir (Join-Path 'tools' 'tessdata')
$helper = Join-Path $Dir (Join-Path '工具' 'acrobat.exe')
$helperIni = Join-Path $Dir (Join-Path '工具' 'content.INI')

function Note([string]$message) { Write-Host "  [随包组件] $message" -ForegroundColor DarkGray }
function Missing([string]$message) {
    if ($AllowMissing) { Write-Warning "随包组件：$message（-AllowMissing：继续出包）" }
    else { throw "随包组件：$message。打包机的 packaging\vendor\ 里缺文件，见 packaging\vendor-README.md" }
}
function Get-Head4([string]$path) {
    $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { $b = New-Object byte[] 4; [void]$fs.Read($b, 0, 4); return ($b | ForEach-Object { $_.ToString('X2') }) -join '' } finally { $fs.Dispose() }
}

$total = 0L

# ---------------------------------------------------------------- Tesseract
if (-not (Test-Path -LiteralPath $tess)) {
    Missing '缺 tools\tesseract\tesseract.exe（系统没有中文 OCR 的机器上，扫描件将无法识别）'
}
else {
    foreach ($model in @('chi_sim.traineddata', 'eng.traineddata')) {
        if (-not (Test-Path -LiteralPath (Join-Path $tessdata $model))) { Missing "缺 tools\tessdata\$model" }
    }
    # 文件本身不能是透明加密的密文（文件头 17DA5FA0）
    foreach ($file in @($tess) + @(Get-ChildItem -LiteralPath $tessdata -Filter '*.traineddata' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })) {
        if ((Get-Head4 $file) -eq '17DA5FA0') { Missing "$([IO.Path]::GetFileName($file)) 是透明加密的密文，解压它的压缩软件把文件也加密了——换一个方式拷到 packaging\vendor\" }
    }
    $total += (Get-ChildItem -LiteralPath (Split-Path -Parent $tess) -Recurse -File | Measure-Object Length -Sum).Sum
    $total += (Get-ChildItem -LiteralPath $tessdata -File | Measure-Object Length -Sum).Sum

    # 净化 PATH：模拟没装 Tesseract、也没装各种运行库的同事机器
    $savedPath = $env:PATH
    $savedPrefix = $env:TESSDATA_PREFIX
    try {
        $env:PATH = Join-Path $env:SystemRoot 'System32'
        Remove-Item Env:\TESSDATA_PREFIX -ErrorAction SilentlyContinue
        Add-Type -AssemblyName System.Drawing
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('landoc-bundled-ocr-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force -Path $tmp | Out-Null
        try {
            # 现场生成一张中文图片（小四号字、250 dpi，和实际扫描件的字差不多大）
            $png = Join-Path $tmp 'page.png'
            $px = [int](10.5 * 250 / 72)
            $bmp = New-Object System.Drawing.Bitmap(2100, 520)
            $g = [System.Drawing.Graphics]::FromImage($bmp)
            $g.Clear([System.Drawing.Color]::White)
            $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAlias
            $font = New-Object System.Drawing.Font('SimSun', $px, [System.Drawing.GraphicsUnit]::Pixel)
            $g.DrawString('水库调度规程规定防洪高水位为二十点五零米', $font, [System.Drawing.Brushes]::Black, 60, 60)
            $g.DrawString('鄱阳湖蓄滞洪区安全建设工程二零二六年度汛方案', $font, [System.Drawing.Brushes]::Black, 60, (60 + $px * 1.9))
            $bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
            $g.Dispose(); $bmp.Dispose(); $font.Dispose()

            # 和程序里一样：结果写 stdout（不让它落 txt——装在加密软件不信任的目录下时创建 .txt 会被拒）
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $tess
            $psi.Arguments = ('"{0}" stdout -l chi_sim+eng --psm 6 --tessdata-dir "{1}"' -f $png, $tessdata)
            $psi.WorkingDirectory = (Split-Path -Parent $tess)
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
            $proc = [System.Diagnostics.Process]::Start($psi)
            $stdout = $proc.StandardOutput.ReadToEndAsync()
            $stderr = $proc.StandardError.ReadToEndAsync()
            [void]$proc.WaitForExit(60000)
            $text = $stdout.Result
            $flat = ($text -replace '\s', '')
            # 快速模型会有个别错字（实测「鄱阳湖蓄滞洪区」会认错两个字），所以只认这几处稳定的词，命中两处即算通过
            $keys = @('调度规程', '防洪高水位', '度汛方案', '工程')
            $hits = @($keys | Where-Object { $flat.Contains($_) }).Count
            if ($proc.ExitCode -ne 0 -or $hits -lt 2) {
                Missing ("随包的 Tesseract 自检没过：净化 PATH 下用随包模型识别一张中文图片，退出码 {0}，只认出 {1}/4 个词（识别到：{2}）。多半是缺 DLL 或模型文件不对。Tesseract 的报错：{3}" -f $proc.ExitCode, $hits, $flat.Substring(0, [Math]::Min(50, $flat.Length)), $stderr.Result.Trim())
            }
            Note ("Tesseract 自检通过（PATH 只剩 System32、用随包模型）：{0}…  版本 {1}" -f $flat.Substring(0, [Math]::Min(30, $flat.Length)), (& $tess --version 2>$null | Select-Object -First 1))
        }
        finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    finally {
        $env:PATH = $savedPath
        if ($savedPrefix) { $env:TESSDATA_PREFIX = $savedPrefix } else { Remove-Item Env:\TESSDATA_PREFIX -ErrorAction SilentlyContinue }
    }
}

# ---------------------------------------------------------------- 解密辅助工具
if (-not (Test-Path -LiteralPath $helper)) {
    Missing '缺 工具\acrobat.exe（透明加密的 PDF 在没装 Acrobat 的机器上将读不了）'
}
else {
    if (-not (Test-Path -LiteralPath $helperIni)) { Missing '缺 工具\content.INI（空文件即可，但没有它解密工具会静默失败：退出码 0 却什么都没解）' }
    if ((Get-Head4 $helper) -ne '4D5A9000') { Missing '工具\acrobat.exe 不是完好的可执行文件（文件头不对，多半是被透明加密了）' }
    $total += (Get-Item -LiteralPath $helper).Length
    $hash = (Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash.ToLower()
    Note ("解密辅助工具就位：acrobat.exe {0} 字节  sha256={1}…" -f (Get-Item -LiteralPath $helper).Length, $hash.Substring(0, 16))
}

Note ("随包组件合计 {0:N1} MB" -f ($total / 1MB))
Write-Host "随包组件自检通过：$Dir" -ForegroundColor Green
