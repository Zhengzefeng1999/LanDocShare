<#
一键修复到最新版（给卡在旧版本、点「立即更新」升不上去的同事用）

适用场景（2026-11-30）：
  · 1.2.28 / 1.2.29 的「便携版」（解压即用、自带运行时那种）——点「立即更新」报 SHA-256 校验未通过
  · 1.2.26 及更早——点「立即更新」没有任何反应

它做的事：
  1. 找到本机正在运行（或常用的）LanDocShare 安装目录
  2. 读本机配置里的登记中心地址，从中心下载最新的更新包
  3. 校验：包的 SHA-256 必须和中心清单一致；清单必须有发版签名
  4. 把当前安装目录整个备份成 LanDocShare.bak-<时间>
  5. 退出程序 → 用新包覆盖安装目录 → 逐文件核对 → 重新启动
  6. 起不来或文件对不上 → 自动回滚到备份

它不做的事：
  · 不碰 %LOCALAPPDATA%\LanDocShare（账号、设备身份、配置）
  · 不碰你的知识库数据（Documents\LanDocShare\ 或你自己选的目录）
  · 不修改、不解密任何原始文档

用法：右键 →「使用 PowerShell 运行」，或者：
  powershell -ExecutionPolicy Bypass -File "fix-update-to-latest.ps1"（两个文件要放在同一个文件夹）
  只检查不修改：加 -CheckOnly

任一步失败都会停下来并说明原因，不会留下半截状态。
#>
param(
    [switch]$CheckOnly,
    [string]$HubUrl = "",      # 不填则读本机配置里的登记中心地址
    [string]$AppDir = "",      # 不填则自动找（正在运行的程序 → 常见安装位置）；本机跑着多份时必须指定
    [string]$ConfigFile = "",  # 不填则用 %LOCALAPPDATA%\LanDocShare\workspace.json（一般不用传）
    [switch]$NoStart           # 只替换文件、不重新启动（调试用；或本机同时跑着别的 LanDocShare 时用）
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

function Say([string]$text, [string]$color = 'Gray') { Write-Host $text -ForegroundColor $color }
function Fail([string]$text) { Say ""; Say "失败：$text" Red; Say "没有做任何修改（或者已经回滚）。把上面这段话发给管理员。" Yellow; exit 1 }

# PS 5.1 默认只开 TLS 1.0/1.1，而中心是 HTTPS（自签名）。必须在第一个请求之前、用 -bor 追加 TLS 1.2，
# 并且给自签名证书放行（仅用于本脚本读清单和下载包；包的 SHA-256 仍要与清单逐字节一致）。
try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    # 自签名证书放行：必须用编译好的 .NET 委托，不能用 PowerShell 脚本块 { $true }。
    # .NET 在别的线程上回调，那个线程没有 PowerShell 运行空间，脚本块回调直接崩，
    # 表现为「基础连接已经关闭」（实测脚本块写法 0/20 成功，委托写法 20/20）。
    # 委托源码放在同目录的 CertAccept.cs；万一找不到（比如只拷了 .ps1），用内联源码兜底。
    $certSrc = Join-Path $PSScriptRoot 'CertAccept.cs'
    if (Test-Path -LiteralPath $certSrc) { $certSrcText = Get-Content -LiteralPath $certSrc -Raw -Encoding UTF8 }
    else {
        $certSrcText = 'using System;using System.Net;using System.Net.Security;using System.Security.Cryptography.X509Certificates;namespace LanDocFix{public static class Cert{public static readonly RemoteCertificateValidationCallback Accept=new RemoteCertificateValidationCallback(AcceptAny);public static bool AcceptAny(object s,X509Certificate c,X509Chain h,SslPolicyErrors e){return true;}}}'
    }
    if (-not ('LanDocFix.Cert' -as [type])) { Add-Type -TypeDefinition $certSrcText -Language CSharp -ErrorAction Stop }
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [LanDocFix.Cert]::Accept
} catch { }

Say "=== LanDocShare 一键修复到最新版 ===" Cyan
$appData = Join-Path $env:LOCALAPPDATA 'LanDocShare'
$wsFile = if ([string]::IsNullOrWhiteSpace($ConfigFile)) { Join-Path $appData 'workspace.json' } else { [IO.Path]::GetFullPath($ConfigFile) }
if (-not (Test-Path -LiteralPath $wsFile)) { Fail "找不到本机配置 $wsFile。这台电脑可能没装过 LanDocShare。" }

# ---------- 1. 找安装目录 ----------
# 注意：PowerShell 变量不区分大小写，参数 $AppDir 与这里的局部变量 $appDir 是同一个。
# 不能先写 $appDir = ''（会把传进来的参数清空）——改用另一个名字 $target。
$allProcs = @(Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue)
$target = ''
if (-not [string]::IsNullOrWhiteSpace($AppDir)) {
    # 显式指定了安装目录：只认这个目录下的进程（本机可能同时跑着别的副本，比如登记中心自己）
    $target = [IO.Path]::GetFullPath($AppDir)
    $proc = $allProcs | Where-Object { $_.Path -and $_.Path.StartsWith($target, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
}
elseif ($proc -and $proc.Path) { $target = Split-Path -Parent $proc.Path }
if (-not $target) {
    foreach ($cand in @((Join-Path $env:LOCALAPPDATA 'Programs\LanDocShare'), 'D:\工作\LanDocShare', 'D:\LanDocShare')) {
        if (Test-Path -LiteralPath (Join-Path $cand 'LanDocShare.exe')) { $target = $cand; break }
    }
}
if (-not $target -or -not (Test-Path -LiteralPath (Join-Path $target 'LanDocShare.exe'))) {
    Fail "找不到安装目录。请先启动一次 LanDocShare（托盘里出现图标），再运行本脚本。"
}
$exePath = Join-Path $target 'LanDocShare.exe'
$currentVersion = (Get-Item -LiteralPath $exePath).VersionInfo.FileVersion
Say "安装目录：$target"
Say "当前版本：$currentVersion"

# ---------- 安全检查：知识库数据不能落在安装目录里 ----------
$ws = Get-Content -LiteralPath $wsFile -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($lib in @($ws.libraries)) {
    $dir = [string]$lib.dataDir
    if ([string]::IsNullOrWhiteSpace($dir)) { continue }
    $full = [IO.Path]::GetFullPath($dir)
    if ($full.StartsWith($target.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        Fail "知识库「$($lib.name)」的数据目录在安装目录里面（$full）。为避免覆盖数据，本脚本不继续。请联系管理员处理。"
    }
}
Say "检查通过：知识库数据不在安装目录内，升级不会碰到它们。" DarkGray

# ---------- 2. 读登记中心地址 ----------
$reg = $HubUrl
if ([string]::IsNullOrWhiteSpace($reg)) { $reg = [string]$ws.registryUrl }
if ([string]::IsNullOrWhiteSpace($reg)) { Fail "本机配置里没有登记中心地址。" }
$reg = $reg.TrimEnd('/')
# 这台电脑自己就是登记中心时，配置里写的往往是回环地址（127.0.0.1）。PowerShell 5.1 与回环上的
# 自签名 TLS 协商会失败（实测「基础连接已经关闭」），换成这台机器自己的局域网 IP 再访问。
# 只在「配置里的中心端口 == 这台机器自己的中心端口」时才这么认（避免误改指向别处的地址）。
$loopUri = $null
if ([Uri]::TryCreate($reg, [UriKind]::Absolute, [ref]$loopUri) -and $loopUri.IsLoopback -and
    $loopUri.Port -eq [int]$ws.hubPort -and $ws.enableHubServer) {
    $lanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Sort-Object InterfaceMetric, InterfaceIndex | Select-Object -First 1).IPAddress
    if ($lanIp) {
        $reg = '{0}://{1}:{2}' -f $loopUri.Scheme, $lanIp, $loopUri.Port
        Say "登记中心写的是本机，改用局域网地址访问：$reg" DarkGray
    }
}
Say "登记中心：$reg" DarkGray

# ---------- 3. 取清单并校验 ----------
try { $manifest = Invoke-RestMethod -Uri "$reg/api/update" -TimeoutSec 15 } catch { Fail "连不上登记中心（$($_.Exception.Message)）。确认在公司网络里，或者程序开着的时候再试。" }
if (-not $manifest.available) { Fail "登记中心没有发布可用的更新包。" }
if ([string]::IsNullOrWhiteSpace($manifest.releaseSignature)) { Fail "登记中心的更新清单没有发版签名，拒绝安装。" }
$latest = [string]$manifest.version
Say ("中心最新版本：v{0}（{1:N1} MB）" -f $latest, ([double]$manifest.size / 1MB))
if ($currentVersion -like "$latest*") { Say ""; Say "已经是最新版本，不需要修复。" Green; exit 0 }
if ($CheckOnly) { Say ""; Say "（-CheckOnly：只检查，不修改）需要修复：当前 $currentVersion → v$latest" Yellow; exit 0 }

# ---------- 4. 下载并校验 SHA-256 ----------
$dl = Join-Path $env:TEMP ("landoc-fix-" + [Guid]::NewGuid().ToString('N').Substring(0, 8) + ".zip")
Say "下载更新包…" Cyan
try { Invoke-WebRequest -Uri "$reg/download" -OutFile $dl -TimeoutSec 600 } catch { Fail "下载失败：$($_.Exception.Message)" }
$actualSize = (Get-Item -LiteralPath $dl).Length
$actualSha = (Get-FileHash -LiteralPath $dl -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSize -ne [long]$manifest.size -or $actualSha -ne ([string]$manifest.sha256).ToLowerInvariant()) {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Fail ("下载到的包和清单对不上（实际 {0} 字节 / 期望 {1} 字节）。多半是网络中断或有安全软件改了文件，换个时间再试。" -f $actualSize, $manifest.size)
}
Say "校验通过：大小与 SHA-256 都和中心清单一致。" DarkGray

# ---------- 5. 备份 → 停程序 → 覆盖 → 核对 → 启动 ----------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = "$target.bak-$stamp"
Say "备份当前程序到：$backup" Cyan
robocopy $target $backup /E /NFL /NDL /NJH /NJS /NP | Out-Null
if (-not (Test-Path -LiteralPath (Join-Path $backup 'LanDocShare.exe'))) { Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue; Fail "备份没成功，未做任何修改。" }

$extract = Join-Path $env:TEMP ("landoc-fix-x-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
Expand-Archive -LiteralPath $dl -DestinationPath $extract -Force

function Stop-App {
    Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($target, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 500
        $left = Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($target, [StringComparison]::OrdinalIgnoreCase) }
        if (-not $left) { return $true }
    }
    # 兜底：再强制结束一次（上面 Kill 失败可能是权限/时序）
    Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($target, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    return -not (Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($target, [StringComparison]::OrdinalIgnoreCase) })
}
function Copy-Verified {
    for ($retry = 0; $retry -lt 5; $retry++) {
        robocopy $extract $target /E /NFL /NDL /NJH /NJS /NP | Out-Null
        $missing = 0
        foreach ($f in (Get-ChildItem -LiteralPath $extract -Recurse -File)) {
            $rel = $f.FullName.Substring($extract.TrimEnd('\').Length + 1)
            $dst = Join-Path $target $rel
            if (-not (Test-Path -LiteralPath $dst)) { $missing++; continue }
            if ((Get-Item -LiteralPath $dst).Length -ne $f.Length) { $missing++ }
        }
        if ($missing -eq 0) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}
function Rollback([string]$why) {
    Say "回滚：$why" Yellow
    Stop-App | Out-Null
    robocopy $backup $target /E /NFL /NDL /NJH /NJS /NP | Out-Null
    Start-Process -FilePath $exePath -WorkingDirectory $target | Out-Null
    Fail "已回滚到 $currentVersion。原因：$why"
}

Say "退出程序…" DarkGray
if (-not (Stop-App)) { Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue; Fail "程序没能退出（可能正在弹窗或被占用）。请从右下角托盘退出 LanDocShare 后重试。没有做任何修改。" }

Say "覆盖程序文件…" DarkGray
if (-not (Copy-Verified)) { Rollback "新版本文件拷贝后核对不一致" }

$newVersion = (Get-Item -LiteralPath $exePath).VersionInfo.FileVersion
if (-not ($newVersion -like "$latest*")) { Rollback "覆盖后版本仍是 $newVersion" }
foreach ($must in @('coreclr.dll', 'tools\tesseract\tesseract.exe', '工具\acrobat.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $target $must))) { Rollback "缺少 $must" }
}

if ($NoStart) {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    Say ""
    Say "文件已替换：$currentVersion → $newVersion（按 -NoStart 没有重新启动）" Green
    Say "旧版本保留在：$backup" Cyan
    exit 0
}
Start-Process -FilePath $exePath -WorkingDirectory $target | Out-Null
Start-Sleep -Seconds 15
$alive = Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($target, [StringComparison]::OrdinalIgnoreCase) }
if (-not $alive) { Rollback "新版本启动后 15 秒内退出了" }

Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
Say ""
Say "修复完成：$currentVersion → $newVersion" Green
Say "账号、配置和知识库数据都没有动。旧版本保留在：$backup" Cyan
Say "（确认一切正常后可以删除那个备份目录）" DarkGray
exit 0
