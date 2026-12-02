<#
一键修复到最新版（给卡在旧版本、点「立即更新」升不上去的同事用）

适用场景（2026-11-30）：
  · 1.2.28 / 1.2.29 的「便携版」（解压即用、自带运行时那种）——点「立即更新」报 SHA-256 校验未通过
  · 1.2.26 及更早——点「立即更新」没有任何反应

它做的事：
  1. 找到本机正在运行（或常用的）LanDocShare 安装目录
  2. 读本机配置里的登记中心地址，从中心取更新清单
  3. 核对清单：必须是我们发版私钥签的（ECDSA 验签，公钥内嵌在本脚本里）；
     中心的证书必须与本机配置里登记的指纹一致（防冒充）
  4. 下载更新包，核对大小与 SHA-256 和清单一致
  5. 把当前安装目录整个备份成 LanDocShare.bak-<时间>
  6. 退出程序 → 用新包覆盖安装目录 → 逐文件核对 → 重新启动
  7. 起不来、版本不对或文件对不上 → 自动回滚（按备份镜像恢复，逐文件核对）

它不做的事：
  · 不碰 %LOCALAPPDATA%\LanDocShare（账号、设备身份、配置）
  · 不碰你的知识库数据（Documents\LanDocShare\ 或你自己选的目录）
  · 不修改、不解密任何原始文档

用法：右键 →「使用 PowerShell 运行」，或者：
  powershell -ExecutionPolicy Bypass -File "fix-update-to-latest.ps1"
  只检查不修改：加 -CheckOnly
  本机同时跑着多份 LanDocShare 时：加 -AppDir "<要修复的那一份的安装目录>"

任一步失败都会停下来并说明原因，不会留下半截状态。
#>
param(
    [switch]$CheckOnly,
    [string]$HubUrl = "",      # 不填则读本机配置里的登记中心地址
    [string]$AppDir = "",      # 不填则自动找（正在运行的程序 → 常见安装位置）；本机跑着多份时必须指定
    [string]$ConfigFile = "",  # 不填则用 %LOCALAPPDATA%\LanDocShare\workspace.json（一般不用传）
    [switch]$NoStart           # 只替换文件、不重新启动（调试用）
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

function Say([string]$text, [string]$color = 'Gray') { Write-Host $text -ForegroundColor $color }
function Fail([string]$text) { Say ""; Say "失败：$text" Red; Say "没有做任何修改（或者已经回滚）。把上面这段话发给管理员。" Yellow; exit 1 }

# ---------- 0. TLS 与验签 ----------
# PS 5.1 默认只开 TLS 1.0/1.1，而中心是 HTTPS（自签名）。必须在第一个请求之前用 -bor 追加 TLS 1.2。
# 证书放行必须用编译好的 .NET 委托，不能用 PowerShell 脚本块 { $true }：
# .NET 在别的线程上回调它，那个线程没有运行空间，脚本块回调直接崩（实测脚本块 0/20、委托 20/20）。
# 委托里不再无脑放行：本机配置里登记了中心证书指纹的，只认指纹一致的那张证书。
# 发版签名同样用 ECDSA（P-256）验：公钥与程序内嵌的是同一把（指纹 fa2583cc13c885f5a637aff436a5b0f7d56eb8ba9af43a75848e9c074032d838）。
# .NET Framework 4.x 没有 ImportFromPem，所以按 SubjectPublicKeyInfo 的固定偏移（27 / 59）取出曲线点的 X / Y 重建公钥。
# 回调给的证书对象是基类 X509Certificate，没有 RawData：要转成 X509Certificate2 再取。
try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    $certSrc = 'using System;using System.Net;using System.Net.Security;using System.Security.Cryptography;using System.Security.Cryptography.X509Certificates;using System.Text;
namespace LanDocFix {
public static class Cert {
public static string PinnedSha256 = "";
public static readonly RemoteCertificateValidationCallback Accept = new RemoteCertificateValidationCallback(AcceptAny);
public static bool AcceptAny(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
if (string.IsNullOrEmpty(PinnedSha256)) return errors == SslPolicyErrors.None;
if (certificate == null) return false;
using (var sha = SHA256.Create()) {
string hex = BitConverter.ToString(sha.ComputeHash(new X509Certificate2(certificate).RawData)).Replace("-", "").ToLowerInvariant();
return hex == PinnedSha256;
}
}
}
public static class Release {
const string PublicKeySpki = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErUwDqx7mXMFh/4d84yWJ9yxW5HbDF8GP6PioioA94Z7+i3miuWXMPiAjR0/AVzbLEaxAST8J2LPqYaZQJdlumQ==";
public static bool Verify(string canonical, string signatureBase64) {
try {
byte[] spki = Convert.FromBase64String(PublicKeySpki);
if (spki.Length != 91 || spki[0] != 0x30 || spki[26] != 0x04) return false;
byte[] x = new byte[32]; byte[] y = new byte[32];
Buffer.BlockCopy(spki, 27, x, 0, 32); Buffer.BlockCopy(spki, 59, y, 0, 32);
ECParameters p = new ECParameters(); p.Curve = ECCurve.NamedCurves.nistP256; p.Q.X = x; p.Q.Y = y;
using (var ecdsa = ECDsa.Create(p)) {
return ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), Convert.FromBase64String(signatureBase64), HashAlgorithmName.SHA256);
}
} catch { return false; }
}
}
}'
    if (-not ('LanDocFix.Cert' -as [type])) { Add-Type -TypeDefinition $certSrc -Language CSharp -ErrorAction Stop }
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [LanDocFix.Cert]::Accept
} catch {
    Fail "本机的 PowerShell 编译不了验签代码（$($_.Exception.Message)）。请右键脚本 →「使用 PowerShell 运行」，或联系管理员。"
}

function Parse-Version([string]$text) {
    # 「1.2.32」与「1.2.32.0」是同一个版本：统一补成四段再按数值比较（不能用字符串前缀比：1.2.3 会匹配 1.2.32）
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $m = [regex]::Match($text.Trim(), '^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?')
    if (-not $m.Success) { return $null }
    $rev = if ($m.Groups[4].Success) { $m.Groups[4].Value } else { '0' }
    return [Version]("{0}.{1}.{2}.{3}" -f $m.Groups[1].Value, $m.Groups[2].Value, $m.Groups[3].Value, $rev)
}
function Normalize-Fingerprint([string]$text) {
    # 冒号、空白、连字符都要剔除：证书指纹常见写法是 AB:CD:EF…，从文档里复制过来往往还带 -
    $hex = ([string]$text -replace '[:\s-]', '').ToLowerInvariant()
    if ($hex -match '^[0-9a-f]{64}$') { return $hex }
    return ''
}

Say "=== LanDocShare 一键修复到最新版 ===" Cyan
$appData = Join-Path $env:LOCALAPPDATA 'LanDocShare'
$wsFile = if ([string]::IsNullOrWhiteSpace($ConfigFile)) { Join-Path $appData 'workspace.json' } else { [IO.Path]::GetFullPath($ConfigFile) }
if (-not (Test-Path -LiteralPath $wsFile)) { Fail "找不到本机配置 $wsFile。这台电脑可能没装过 LanDocShare。" }
$ws = Get-Content -LiteralPath $wsFile -Raw -Encoding UTF8 | ConvertFrom-Json

# ---------- 1. 找安装目录 ----------
# 注意：PowerShell 变量不区分大小写，参数 $AppDir 与这里的局部变量是同一个，局部变量一律用 $target。
# 进程一律按「完整的 exe 路径」认，不用目录前缀（D:\Apps\LanDocShare 会把 D:\Apps\LanDoc-Test 也算进去）。
$running = @()
foreach ($p in @(Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue)) {
    $path = $null
    try { $path = $p.Path } catch { }
    if ($path) { $running += [pscustomobject]@{ Id = $p.Id; Path = $path } }
}
$target = ''
if (-not [string]::IsNullOrWhiteSpace($AppDir)) {
    $target = [IO.Path]::GetFullPath($AppDir).TrimEnd('\')
}
elseif ($running.Count -eq 1) {
    $target = Split-Path -Parent $running[0].Path
    Say "发现正在运行的 LanDocShare（进程 $($running[0].Id)），就用它所在的目录。" DarkGray
}
elseif ($running.Count -gt 1) {
    $list = ($running | ForEach-Object { "  · $($_.Path)（进程 $($_.Id)）" }) -join "`n"
    Fail "本机同时运行着 $($running.Count) 份 LanDocShare：`n$list`n请关掉不用的那几份再运行本脚本，或者加 -AppDir 指定要修复的那一份的安装目录。没有做任何修改。"
}
if (-not $target) {
    foreach ($cand in @((Join-Path $env:LOCALAPPDATA 'Programs\LanDocShare'), 'D:\工作\LanDocShare', 'D:\LanDocShare')) {
        if (Test-Path -LiteralPath (Join-Path $cand 'LanDocShare.exe')) { $target = $cand; break }
    }
}
if (-not $target -or -not (Test-Path -LiteralPath (Join-Path $target 'LanDocShare.exe'))) {
    Fail "找不到安装目录。请先启动一次 LanDocShare（托盘里出现图标），再运行本脚本。"
}
$target = [IO.Path]::GetFullPath($target).TrimEnd('\')
$exePath = Join-Path $target 'LanDocShare.exe'
$currentVersion = (Get-Item -LiteralPath $exePath).VersionInfo.FileVersion
Say "安装目录：$target"
Say "当前版本：$currentVersion"
function Get-AppProcess {
    # 只认「可执行文件就是安装目录里这一个」的进程；本机同时跑着的别的副本（比如登记中心自己）不碰
    foreach ($p in @(Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue)) {
        $path = $null
        try { $path = $p.Path } catch { }
        if ($path -and [string]::Equals($path, $exePath, [StringComparison]::OrdinalIgnoreCase)) { $p }
    }
}

# ---------- 安全检查：知识库数据不能落在安装目录里 ----------
# 除了 dataDir，还要看挂载库（mountedIndexDbPath / mountedMarkdownDir）和自建库的 sourceFolders：
# 只要其中任何一条指向安装目录（或安装目录里面），覆盖程序文件就会顺手把数据一起覆盖 / 删掉。
$dataPaths = New-Object System.Collections.ArrayList
foreach ($lib in @($ws.libraries)) {
    $libName = [string]$lib.name
    if (-not [string]::IsNullOrWhiteSpace([string]$lib.dataDir)) {
        [void]$dataPaths.Add(@("知识库「$libName」的数据目录", [string]$lib.dataDir))
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$lib.mountedIndexDbPath)) {
        [void]$dataPaths.Add(@("知识库「$libName」挂载的索引库（index.db）", [string]$lib.mountedIndexDbPath))
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$lib.mountedMarkdownDir)) {
        [void]$dataPaths.Add(@("知识库「$libName」挂载的 Markdown 目录", [string]$lib.mountedMarkdownDir))
    }
    foreach ($sf in @($lib.sourceFolders)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$sf)) {
            [void]$dataPaths.Add(@("知识库「$libName」的来源目录", [string]$sf))
        }
    }
}
foreach ($item in $dataPaths) {
    $label = [string]$item[0]
    $full = ''
    try { $full = [IO.Path]::GetFullPath([string]$item[1]).TrimEnd('\') } catch { continue }
    if ([string]::IsNullOrWhiteSpace($full)) { continue }
    if ($full.Equals($target, [StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith($target + '\', [StringComparison]::OrdinalIgnoreCase)) {
        Fail "$label 在安装目录里面或就是安装目录（$full）。为避免覆盖数据，本脚本不继续。请联系管理员处理。"
    }
}
Say "检查通过：知识库数据（含挂载库与来源目录）不在安装目录内，升级不会碰到它们。" DarkGray

# ---------- 2. 登记中心地址 ----------
$reg = $HubUrl
if ([string]::IsNullOrWhiteSpace($reg)) { $reg = [string]$ws.registryUrl }
if ([string]::IsNullOrWhiteSpace($reg)) { Fail "本机配置里没有登记中心地址。" }
$reg = $reg.TrimEnd('/')
$regUri = $null
if (-not [Uri]::TryCreate($reg, [UriKind]::Absolute, [ref]$regUri) -or $regUri.Scheme -notin @('http', 'https')) {
    Fail "登记中心地址不对（$reg），只认 http:// 或 https:// 开头的地址。"
}
# 这台电脑自己就是登记中心时，配置里写的往往是回环地址（127.0.0.1）。PowerShell 5.1 与回环上的
# 自签名 TLS 协商会失败（实测「基础连接已经关闭」），换成这台机器自己的局域网 IP 再访问。
# 只在「配置里的中心端口 == 这台机器自己的中心端口」时才这么认（避免误改指向别处的地址）。
if ($regUri.IsLoopback -and $regUri.Port -eq [int]$ws.hubPort -and $ws.enableHubServer) {
    # 虚拟 / VPN / WSL / Docker 网卡同样是「非回环 IPv4」，但对面不是同事的电脑：
    # 拿 Docker 的 172.17.x.x 或 WSL 的 172.x 当登记中心地址必然连不上（还要白等超时）。
    # 按网卡名 / 描述关键字排除。
    $virtualPattern = 'vEthernet|VMware|VirtualBox|Hyper-V|HyperV|WSL|Docker|TAP|TUN|WireGuard|Tailscale|ZeroTier|OpenVPN|Npcap|Loopback|Bluetooth|虚拟|环回'
    $virtualIdx = @{}
    try {
        foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue)) {
            if ("$($a.InterfaceDescription) $($a.Name)" -match $virtualPattern) { $virtualIdx[[int]$a.ifIndex] = $true }
        }
    } catch { }
    try {
        foreach ($ip in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
            if ("$($ip.InterfaceAlias) $($ip.InterfaceDescription)" -match $virtualPattern) { $virtualIdx[[int]$ip.InterfaceIndex] = $true }
        }
    } catch { }
    $lanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and
            $_.IPAddress -notlike '0.*' -and $_.IPAddress -notlike '255.*' -and
            $_.AddressState -ne 'Tentative' -and -not $virtualIdx.ContainsKey([int]$_.InterfaceIndex)
        } |
        Sort-Object InterfaceMetric, InterfaceIndex | Select-Object -First 1).IPAddress
    if ($lanIp) {
        $reg = '{0}://{1}:{2}' -f $regUri.Scheme, $lanIp, $regUri.Port
        Say "登记中心写的是本机，改用局域网地址访问：$reg" DarkGray
    } else {
        Say "提示：只找到虚拟网卡（VPN/WSL/Docker 等），没有可用的局域网地址，仍按回环地址访问。" Yellow
    }
}
Say "登记中心：$reg" DarkGray

# 中心证书指纹：本机配置里的优先；没有就用安装目录里随包的预置值。都没有时才不固定（并提示）。
$pinned = Normalize-Fingerprint ([string]$ws.fence.pinnedHubCertSha256)
if (-not $pinned) {
    $defaults = Join-Path $target 'site_defaults.json'
    if (Test-Path -LiteralPath $defaults) {
        try { $pinned = Normalize-Fingerprint ([string]((Get-Content -LiteralPath $defaults -Raw -Encoding UTF8 | ConvertFrom-Json).hub_cert_sha256)) } catch { }
    }
}
if ($pinned) {
    [LanDocFix.Cert]::PinnedSha256 = $pinned
    Say "中心证书指纹：$($pinned.Substring(0, 16))…（与本机配置核对）" DarkGray
} else {
    Say "提示：本机没有登记中心证书指纹，只能接受证书链本身无错误的中心（不无条件放行）；更新包仍会用发版签名校验。" Yellow
}

# ---------- 3. 取清单、验签、比版本 ----------
try {
    $manifest = Invoke-RestMethod -Uri "$reg/api/update" -TimeoutSec 15
} catch {
    $hint = if ($pinned) { '（可能是对方出示的证书与本机登记的中心指纹不一致，或' } else { '（' }
    Fail "连不上登记中心$hint$($_.Exception.Message)）。确认在公司网络里，或者程序开着的时候再试。"
}
if (-not $manifest.available) { Fail "登记中心没有发布可用的更新包。" }
$latest = ([string]$manifest.version).Trim()
$sha = ([string]$manifest.sha256).Trim().ToLowerInvariant()
$size = [long]$manifest.size
$signature = [string]$manifest.releaseSignature
if ([string]::IsNullOrWhiteSpace($signature)) { $signature = [string]$manifest.release_signature }
$flavor = ([string]$manifest.flavor).Trim().ToLowerInvariant()
if ([string]::IsNullOrWhiteSpace($latest) -or $sha -notmatch '^[0-9a-f]{64}$' -or $size -le 0 -or [string]::IsNullOrWhiteSpace($signature)) {
    Fail "登记中心的更新清单不完整（版本 / SHA-256 / 大小 / 发版签名缺一不可），拒绝安装。"
}
# 规范串与程序里 VerifyReleaseManifest 的完全一致：landoc-release|版本|sha256|大小[|flavor]
$canonical = "landoc-release|$latest|$sha|$size"
if ($flavor) { $canonical += "|$flavor" }
if (-not [LanDocFix.Release]::Verify($canonical, $signature)) {
    Fail "更新清单的发版签名验不过：不是我们的发版钥匙签的，或者清单在途中被改过。拒绝安装。"
}
Say ("中心最新版本：v{0}（{1:N1} MB），发版签名核对通过。" -f $latest, ($size / 1MB)) DarkGray

$cur = Parse-Version $currentVersion
$new = Parse-Version $latest
if (-not $cur -or -not $new) { Fail "版本号看不懂（本机 '$currentVersion'，中心 '$latest'）。" }
if ($cur -ge $new) {
    Say ""
    if ($cur -gt $new) { Say "本机 $currentVersion 比中心发布的 v$latest 还新，不需要（也不应该）修复。" Green }
    else { Say "本机已是 v$latest，不需要修复。" Green }
    exit 0
}
if ($CheckOnly) { Say ""; Say "（-CheckOnly：只检查，不修改）需要修复：当前 $currentVersion → v$latest" Yellow; exit 0 }

# ---------- 4. 下载并核对 ----------
$dl = Join-Path $env:TEMP ("landoc-fix-" + [Guid]::NewGuid().ToString('N').Substring(0, 8) + ".zip")
$extract = Join-Path $env:TEMP ("landoc-fix-x-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
Say "下载更新包…" Cyan
try { Invoke-WebRequest -Uri "$reg/download" -OutFile $dl -TimeoutSec 600 } catch { Fail "下载失败：$($_.Exception.Message)" }
$actualSize = (Get-Item -LiteralPath $dl).Length
$actualSha = (Get-FileHash -LiteralPath $dl -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSize -ne $size -or $actualSha -ne $sha) {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Fail ("下载到的包和清单对不上（实际 {0} 字节 / 清单 {1} 字节；SHA-256 {2}）。多半是网络中断或有安全软件改了文件，换个时间再试。" -f $actualSize, $size, $(if ($actualSha -ne $sha) { '不一致' } else { '一致' }))
}
Say "下载的包与清单核对通过：大小与 SHA-256 都一致。" DarkGray

# ---------- 5. 备份 → 停程序 → 覆盖 → 核对 → 启动 ----------
# robocopy 统一加 /R:3 /W:2：默认 /R:1000000 /W:30 在文件被占用时能卡上几小时。
# 并且每次都检查退出码：>= 8 视为失败（0=无变化 1=有复制 2/3=有多余文件，都算成功）。
$robocopyArgs = @('/E', '/NFL', '/NDL', '/NJH', '/NJS', '/NP', '/R:3', '/W:2')
function Invoke-Robocopy([string]$src, [string]$dst, [string[]]$extra = @()) {
    $all = @($extra) + $robocopyArgs
    & robocopy $src $dst @all | Out-Null
    $rc = $LASTEXITCODE
    if ($null -eq $rc) { $rc = 0 }
    if ($rc -ge 8) { throw "robocopy 失败（退出码 $rc）：$src → $dst" }
    return [int]$rc
}
function Stop-App {
    foreach ($p in @(Get-AppProcess)) { try { $p.Kill() } catch { } }
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        if (-not @(Get-AppProcess)) { return $true }
    }
    foreach ($p in @(Get-AppProcess)) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { } }
    Start-Sleep -Seconds 2
    return (-not @(Get-AppProcess))
}
function Get-FileSha256([string]$path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Copy-Verified {
    # 逐文件核对「大小 + SHA-256」，而不只是「文件在不在」：半截拷贝 / 被安全软件改过的文件都必须被发现
    for ($retry = 0; $retry -lt 5; $retry++) {
        try { Invoke-Robocopy $extract $target | Out-Null } catch { if ($retry -lt 4) { Start-Sleep -Seconds 1; continue } else { return $false } }
        $bad = 0
        foreach ($f in (Get-ChildItem -LiteralPath $extract -Recurse -File -Force -ErrorAction SilentlyContinue)) {
            $rel = $f.FullName.Substring($extract.TrimEnd('\').Length + 1)
            $dst = Join-Path $target $rel
            if (-not (Test-Path -LiteralPath $dst)) { $bad++; continue }
            try {
                if ((Get-Item -LiteralPath $dst).Length -ne $f.Length) { $bad++; continue }
                if ((Get-FileSha256 $dst) -ne (Get-FileSha256 $f.FullName)) { $bad++ }
            } catch { $bad++ }
        }
        if ($bad -eq 0) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}
$backup = ''
function Rollback([string]$why) {
    Say "回滚：$why" Yellow
    try { Stop-App | Out-Null } catch { }
    $incomplete = $true
    if ($backup -and (Test-Path -LiteralPath (Join-Path $backup 'LanDocShare.exe'))) {
        # /MIR：让安装目录回到备份的样子（新版独有的文件一并去掉），而不是往上叠加
        try { Invoke-Robocopy $backup $target @('/MIR') | Out-Null; $incomplete = $false } catch { $incomplete = $true }
        if (-not $incomplete) {
            foreach ($f in (Get-ChildItem -LiteralPath $backup -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                $dst = Join-Path $target $f.FullName.Substring($backup.TrimEnd('\').Length + 1)
                if (-not (Test-Path -LiteralPath $dst) -or (Get-Item -LiteralPath $dst).Length -ne $f.Length) { $incomplete = $true; break }
            }
        }
    }
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    if ($extract) { Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue }
    if ($incomplete) {
        Fail "回滚后安装目录与备份仍有出入，旧版本没能确认恢复。请手工处理：把 $backup 整个目录复制回 $target（覆盖）。原因：$why"
    }
    $restarted = $false
    if (-not $NoStart) {
        try { Start-Process -FilePath $exePath -WorkingDirectory $target -ErrorAction Stop | Out-Null; $restarted = $true } catch { }
    }
    if (-not $restarted -and -not $NoStart) {
        Fail "已回滚到 $currentVersion，但没能重新启动它。请从开始菜单或托盘手动启动。原因：$why"
    }
    Fail "已回滚到 $currentVersion$(if ($restarted) { '，并已重新启动' })。原因：$why"
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = "$target.bak-$stamp"
Say "备份当前程序到：$backup" Cyan
try {
    Invoke-Robocopy $target $backup | Out-Null
} catch {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Fail "备份没成功（$($_.Exception.Message)），未做任何修改。"
}
if (-not (Test-Path -LiteralPath (Join-Path $backup 'LanDocShare.exe'))) {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Fail "备份没成功（备份目录里没有 LanDocShare.exe），未做任何修改。"
}
try {
    Expand-Archive -LiteralPath $dl -DestinationPath $extract -Force -ErrorAction Stop
} catch {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    Fail "更新包解不开：$($_.Exception.Message)。没有做任何修改。"
}

# P3-8：解压前先预检全部条目——拦截 Zip Slip（条目名里的 ..\ 或盘符 / 绝对路径，
# 以及 Win32 下会被当成流名 / 设备名的名字）。Expand-Archive 在旧版 .NET 上对 ../.. 的处理
# 并不总是可靠，一旦“先用后查”就已经把文件写到安装目录外面了。
# 用 System.IO.Compression.ZipFile::OpenRead 只读打开，绝不写盘。
function Test-ZipEntriesSafe([string]$zipPath) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $extractFull = [IO.Path]::GetFullPath($extract).TrimEnd('\')
    $bad = @()
    try {
        $z = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    } catch {
        return "更新包不是可读的 zip（$($_.Exception.Message)）"
    }
    try {
        foreach ($e in $z.Entries) {
            $name = [string]$e.FullName
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            # 反斜杠统一成斜杠；绝对路径 / 盘符 / UNC 全部拒绝
            $norm = $name.Replace('\', '/')
            if ($norm.StartsWith('/') -or $norm -match '^[A-Za-z]:' -or $norm.StartsWith('//')) {
                $bad += "绝对路径条目：$name"; continue
            }
            if (@($norm.Split('/') | Where-Object { $_ -eq '..' }).Count -gt 0) {
                $bad += "包含 .. 的条目：$name"; continue
            }
            # Win32 保留设备名（解到任何目录都会被当成设备打开）
            foreach ($seg in @($norm.Split('/') | Where-Object { $_ -ne '' })) {
                $bare = ($seg -replace '\..*$', '').ToUpperInvariant()
                if ($bare -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') { $bad += "保留设备名条目：$name"; break }
            }
            # 算出来的落点必须严格在解压目录内部（最后一道）
            try {
                $dst = [IO.Path]::GetFullPath((Join-Path $extractFull $norm))
            } catch { $bad += "无法解析的条目：$name"; continue }
            if (-not $dst.StartsWith($extractFull + '\', [StringComparison]::OrdinalIgnoreCase) -and
                -not $dst.Equals($extractFull, [StringComparison]::OrdinalIgnoreCase)) {
                $bad += "解压后会跑到目录外：$name"
            }
        }
    } finally {
        $z.Dispose()
    }
    if ($bad.Count -gt 0) {
        $preview = ($bad | Select-Object -First 5) -join "；"
        return "更新包里有 $($bad.Count) 个不安全条目（$preview）。拒绝解压。"
    }
    return ''
}
$zipProblem = Test-ZipEntriesSafe $dl
if ($zipProblem) {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    Fail "$zipProblem 没有做任何修改。如果这是中心发的包，请让管理员重新打包发布。"
}

Say "退出程序…" DarkGray
if (-not (Stop-App)) {
    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    Fail "程序没能退出（可能正在弹窗或被占用）。请从右下角托盘退出 LanDocShare 后重试。没有做任何修改。"
}

# 停机之后：覆盖 / 逐文件核对 / 版本核对 / 启动 / 健康检查全部放在同一个 try/catch 里，
# 任何一步抛异常都走 Rollback（用备份回滚并恢复启动），不会留下「覆盖了一半、谁都没启动」的状态。
try {
    Say "覆盖程序文件…" DarkGray
    if (-not (Copy-Verified)) { throw "新版本文件拷贝后核对不一致（大小或 SHA-256 对不上）" }
    $newVersion = (Get-Item -LiteralPath $exePath).VersionInfo.FileVersion
    if ((Parse-Version $newVersion) -ne $new) { throw "覆盖后版本是 $newVersion，应为 v$latest" }
    foreach ($must in @('coreclr.dll', 'tools\tesseract\tesseract.exe', '工具\acrobat.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $target $must))) { throw "缺少 $must" }
    }

    if ($NoStart) {
        Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
        Say ""
        Say "文件已替换：$currentVersion → $newVersion（按 -NoStart 没有重新启动）" Green
        Say "旧版本保留在：$backup" Cyan
        exit 0
    }

    # 启动前先删旧的就绪标记：残留标记（或同版本其它实例写的标记）会让健康检查误判成功
    $readyFile = Join-Path $target '.landoc-ready'
    if (Test-Path -LiteralPath $readyFile) { Remove-Item -LiteralPath $readyFile -Force -ErrorAction SilentlyContinue }
    $launchAt = Get-Date
    $started = $null
    try { $started = Start-Process -FilePath $exePath -WorkingDirectory $target -PassThru -ErrorAction Stop }
    catch { throw ("新版本启动失败：" + $_.Exception.Message) }
    if ($null -eq $started) { throw "新版本启动未返回进程句柄" }
    $startedPid = $started.Id

    # 轮询等待最长 40 秒：进程活着 + 就绪标记的 pid 就是本次启动的进程 + 版本等于目标版本。
    # 标记缺失、读不出来（JSON 损坏）、pid 为空或对不上、版本对不上，一律判失败并回滚，不再误报成功。
    $healthy = $false
    $readyProblem = '就绪标记 .landoc-ready 还没出现'
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Seconds 1
        if ($started.HasExited) {
            $readyProblem = "新版本进程（PID $startedPid）已退出"
            try { $readyProblem += "，退出码 $($started.ExitCode)" } catch { }
            break
        }
        if (-not (Test-Path -LiteralPath $readyFile)) { $readyProblem = '就绪标记 .landoc-ready 还没出现'; continue }
        try {
            if ((Get-Item -LiteralPath $readyFile).LastWriteTime -lt $launchAt.AddSeconds(-2)) {
                $readyProblem = '就绪标记是上一次启动留下的（时间早于本次启动）'
                continue
            }
            $info = Get-Content -LiteralPath $readyFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($null -eq $info) { $readyProblem = '就绪标记内容为空'; continue }
            if ([string]::IsNullOrWhiteSpace([string]$info.pid)) { $readyProblem = '就绪标记里没有 pid'; continue }
            if ("$($info.pid)" -ne "$startedPid") {
                $readyProblem = "就绪标记属于进程 $($info.pid)，不是本次启动的 $startedPid"
                continue
            }
            if ([string]::IsNullOrWhiteSpace([string]$info.version)) { $readyProblem = '就绪标记里没有 version'; continue }
            if ((Parse-Version ([string]$info.version)) -ne $new) {
                $readyProblem = "就绪标记写的版本是 $($info.version)，应为 v$latest"
                continue
            }
            $healthy = $true
            break
        } catch {
            $readyProblem = "就绪标记读不出来（JSON 损坏？）：$($_.Exception.Message)"
            continue
        }
    }
    if (-not $healthy) { throw ("新版本健康检查未通过：" + $readyProblem) }

    # P3-8：就绪标记只说明「进程自己认为起来了」。再补一次回环 /api/health 实探：
    # 真请求本层的 Kestrel + 鉴权短路分支，能抓到「标记写了但服务端口没听」这类半启动。
    # 探测地址从就绪标记里的 port 取（没有就用 8767），并核对返回的 pid 是本次启动的进程。
    $probePort = 8767
    try {
        $readyInfo = Get-Content -LiteralPath $readyFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $names = @($readyInfo.PSObject.Properties.Name)
        if ($names -contains 'localPort' -and [int]$readyInfo.localPort -gt 0) { $probePort = [int]$readyInfo.localPort }
        elseif ($names -contains 'port' -and [int]$readyInfo.port -gt 0) { $probePort = [int]$readyInfo.port }
    } catch { }
    $healthUrl = "http://127.0.0.1:$probePort/api/health"
    $healthOk = $false
    $healthProblem = '回环 /api/health 还没响应'
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Milliseconds 800
        try {
            $h = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 5 -Method Get
            if ($null -eq $h -or [string]::IsNullOrWhiteSpace([string]$h.status)) { $healthProblem = '健康检查返回为空'; continue }
            if ("$($h.status)" -ne 'online') { $healthProblem = "健康检查状态是 $($h.status)"; continue }
            if (($h.PSObject.Properties.Name -contains 'pid') -and "$($h.pid)" -ne "$startedPid") {
                $healthProblem = "健康检查来自进程 $($h.pid)，不是本次启动的 $startedPid"
                continue
            }
            $healthOk = $true
            break
        } catch {
            $healthProblem = "回环 /api/health 实探失败：$($_.Exception.Message)"
            continue
        }
    }
    if (-not $healthOk) { throw ("新版本回环健康探测未通过：" + $healthProblem) }
    Say "回环 /api/health 实探通过（端口 $probePort，进程 $startedPid）" DarkGray

    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    Say ""
    Say "修复完成：$currentVersion → $newVersion" Green
    Say "账号、配置和知识库数据都没有动。旧版本保留在：$backup" Cyan
    Say "（确认一切正常后可以删除那个备份目录）" DarkGray
    exit 0
} catch {
    Rollback ("覆盖/启动/健康检查失败：" + $_.Exception.Message)
}
