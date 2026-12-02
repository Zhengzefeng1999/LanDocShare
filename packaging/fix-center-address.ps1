# 一键修复：把本机 LanDocShare 指定的登记中心地址统一指向管理员给定的 Hub，并停掉本机多余的老中心
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File fix-center-address.ps1 -NewHub https://<中心主机>:<端口>
#   例如：... -NewHub https://10.0.0.10:8769
#
# 做三件事：
#   1) 停掉本机的老登记中心（0.2.31 这类，占用 8767，不支持账号登录）
#   2) 把 LanDocShare 的 registryUrl 改成 -NewHub 指定的地址
#   3) 清空 backupRegistryUrls（它们原先多半指向本机自己的老中心）
#
# 说明：脚本里不写任何真实单位内网地址——中心地址一律由调用方用 -NewHub 传入，
# 这样这个文件进公开仓库也不会泄露院内拓扑。
#
# v1.3.1 P1-7 修复：
#   · workspace.json 存在性、JSON 解析、-HubCertSha256 格式校验全部前置到任何 Stop-Process 之前
#     （校验不过直接退出，绝不先杀服务再发现配置根本没就绪）；
#   · 原子替换改用 [NullString]::Value（PS 5.1 里 $null 会被展开成空字符串，File.Replace 遇空备份路径直接抛异常）；
#   · 写完读回校验 registryUrl == -NewHub，不一致自动从备份恢复；异常路径清理残留 .tmp-*。

param(
    [Parameter(Mandatory = $true)]
    [string]$NewHub,
    # 可选：同时清掉旧会话（账号会话里还记着老中心的公钥/地址，留着会让围栏继续拿老锚点验签）
    [switch]$ClearSession,
    # 可选：新中心 HTTPS 证书的 SHA-256 指纹（十六进制，无分隔符），用于自签名证书校验
    [string]$HubCertSha256 = '',
    # 可选：非交互执行（由管理脚本 / 远程批量调用）。此时不弹任何 Read-Host，
    # 「是否关闭正在运行的 LanDocShare」按「不关」处理并直接中止（绝不擅自杀掉生产实例）。
    [switch]$NonInteractive,
    # 可选：跳过所有停进程动作与关闭确认（调用方保证已自行关闭程序/老中心时使用，如自动化测试）
    [switch]$AssumeClosed
)

$ErrorActionPreference = 'Stop'

# 统一的人机交互入口：非交互模式下 Read-Host 会直接抛错（PowerShell 处于非交互模式），
# 那样脚本会在改配置之前就崩，运维以为「跑过了」。这里统一回默认值。
function Ask-Text([string]$Prompt, [string]$Default = '') {
    if ($NonInteractive -or -not [Environment]::UserInteractive) { return $Default }
    return (Read-Host $Prompt)
}
function Wait-Enter {
    if ($NonInteractive -or -not [Environment]::UserInteractive) { return }
    [void](Read-Host '按回车退出')
}

$NewHub = $NewHub.Trim().TrimEnd('/')
if ($NewHub -notmatch '^https?://[^/\s]+(:\d+)?$') {
    Write-Host ("-NewHub 不是合法的中心地址：{0}" -f $NewHub) -ForegroundColor Red
    Write-Host '  正确示例：https://10.0.0.10:8769' -ForegroundColor Yellow
    exit 1
}
$hubUri = [System.Uri]$NewHub
$hubHost = $hubUri.Host
$hubPort = if ($hubUri.Port -gt 0) { $hubUri.Port } else { if ($hubUri.Scheme -eq 'https') { 443 } else { 80 } }

Write-Host '=== LanDocShare 中心地址修复 ===' -ForegroundColor Cyan

# ---------- 0. 前置校验（P1-7：任何 Stop-Process 之前完成，校验不过直接退出） ----------
Write-Host ''
Write-Host '[0/3] 前置校验（配置文件存在性 / JSON 可解析 / 指纹格式）' -ForegroundColor Cyan

$cfgPath = Join-Path $env:LOCALAPPDATA 'LanDocShare\workspace.json'
if (-not (Test-Path -LiteralPath $cfgPath)) {
    Write-Host ("  找不到配置文件：{0}" -f $cfgPath) -ForegroundColor Yellow
    Write-Host '  说明这台机器还没运行过 LanDocShare，先双击运行一次再执行本脚本。'
    Wait-Enter
    exit 1
}

# -HubCertSha256 格式校验前置（原来在写回阶段才发现，那时服务早被停了）
$cleanFingerprint = ''
if ($HubCertSha256) {
    $cleanFingerprint = ($HubCertSha256 -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    if ($cleanFingerprint.Length -ne 64) {
        Write-Host '  -HubCertSha256 不是合法的 SHA-256 指纹（应为 64 位十六进制）' -ForegroundColor Red
        Wait-Enter
        exit 1
    }
}

# JSON 解析校验前置：配置坏了一开始就说，绝不先停服务
$preJson = $null
try {
    $preJson = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
} catch {
    Write-Host ("  配置文件不是合法 JSON，无法继续：{0}" -f $_.Exception.Message) -ForegroundColor Red
    Wait-Enter
    exit 1
}
if ($null -eq $preJson) {
    Write-Host '  配置文件解析结果为空，无法继续。' -ForegroundColor Red
    Wait-Enter
    exit 1
}
Write-Host '  配置文件存在、JSON 可解析、参数格式正确' -ForegroundColor Green

# ---------- 1. 停掉本机老中心 ----------
if (-not $AssumeClosed) {
    Write-Host ''
    Write-Host '[1/3] 检查本机是否在跑老登记中心（0.2.31，端口 8767）' -ForegroundColor Cyan

    $listening = $false
    try {
        $conn = Get-NetTCPConnection -LocalPort 8767 -State Listen -ErrorAction SilentlyContinue
        if ($conn) { $listening = $true; $ownerPid = ($conn | Select-Object -First 1).OwningProcess }
    } catch { }

    if ($listening) {
        $proc = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
        Write-Host ("  发现 8767 被占用：PID {0} ({1})" -f $ownerPid, $proc.ProcessName) -ForegroundColor Yellow
        if ($proc.ProcessName -match 'LanDocShare') {
            Write-Host '  这是 LanDocShare 老中心，正在停止…' -ForegroundColor Yellow
            try { Stop-Process -Id $ownerPid -Force -ErrorAction Stop; Write-Host '  已停止' -ForegroundColor Green }
            catch { Write-Host ("  停止失败（可能需要管理员权限）：" + $_.Exception.Message) -ForegroundColor Red }
            Start-Sleep -Seconds 2
        } else {
            Write-Host ("  占用者不是 LanDocShare（{0}），不做处理，请人工确认" -f $proc.ProcessName) -ForegroundColor Yellow
        }
    } else {
        Write-Host '  8767 没有监听，无需处理' -ForegroundColor Green
    }

    # 顺便停掉本机其它可能存在的独立 --registry 实例（保留工作台本体）
    Write-Host ''
    Write-Host '  检查是否还有 --registry 独立中心进程…'
    $regProcs = Get-CimInstance Win32_Process -Filter "Name='LanDocShare.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match '--registry' }
    if ($regProcs) {
        foreach ($p in $regProcs) {
            Write-Host ("    停止 PID {0}" -f $p.ProcessId) -ForegroundColor Yellow
            try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch { }
        }
        Start-Sleep -Seconds 2
    } else {
        Write-Host '    没有独立中心进程' -ForegroundColor Green
    }
} else {
    Write-Host ''
    Write-Host '[1/3] -AssumeClosed：跳过停进程动作（调用方保证已自行关闭）' -ForegroundColor DarkGray
}

# ---------- 2. 改配置 ----------
Write-Host ''
Write-Host '[2/3] 修改 LanDocShare 配置里的中心地址' -ForegroundColor Cyan

# 配置正在被运行中的程序持有：它退出时会把内存里的旧配置整体写回，覆盖我们刚改的值
# （现场现象：改完地址重启，中心地址又变回老地址）。
if (-not $AssumeClosed) {
    $running = @(Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        Write-Host ('  LanDocShare 正在运行（PID {0}）。' -f (($running | ForEach-Object { $_.Id }) -join ',')) -ForegroundColor Yellow
        Write-Host '  必须先退出程序再改地址，否则程序退出时会把旧地址写回，改动会丢失。' -ForegroundColor Yellow
        $answer = Ask-Text '  现在关闭它并继续？(Y/N)' 'N'
        if ($answer -notmatch '^[Yy]') {
            Write-Host '  已取消：请先右键托盘图标退出 LanDocShare，然后重新运行本脚本。' -ForegroundColor Red
            Wait-Enter
            exit 1
        }
        foreach ($p in $running) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop; Write-Host ('  已关闭 PID {0}' -f $p.Id) -ForegroundColor Green }
            catch { Write-Host ('  关闭 PID {0} 失败（可能需要管理员权限）：{1}' -f $p.Id, $_.Exception.Message) -ForegroundColor Red }
        }
        # 等它真正退出并写完配置，再把文件读进来（否则读到的是退出前那一版）
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline -and @(Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue).Count -gt 0) {
            Start-Sleep -Milliseconds 300
        }
        Start-Sleep -Milliseconds 500
        if (@(Get-Process -Name 'LanDocShare' -ErrorAction SilentlyContinue).Count -gt 0) {
            Write-Host '  LanDocShare 仍未退出，中止修改以免改动被覆盖。' -ForegroundColor Red
            Wait-Enter
            exit 1
        }
    }
}

$bak = $cfgPath + '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
Copy-Item -LiteralPath $cfgPath -Destination $bak -Force
Write-Host ("  已备份原配置 -> {0}" -f $bak) -ForegroundColor DarkGray

# 程序退出时可能重写过配置，这里重新读取并解析（此时还没动过任何进程）
$json = $null
try {
    $json = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
} catch {
    Write-Host ("  关闭程序后配置文件无法解析，中止：{0}" -f $_.Exception.Message) -ForegroundColor Red
    Wait-Enter
    exit 1
}

$oldHub = $json.registryUrl
$oldBackup = @($json.backupRegistryUrls)
Write-Host ("  原 registryUrl        = {0}" -f $oldHub)
$oldBackupText = '(空)'
if ($oldBackup.Count -gt 0) { $oldBackupText = $oldBackup -join ', ' }
Write-Host ("  原 backupRegistryUrls = {0}" -f $oldBackupText)

$json.registryUrl = $NewHub
$json.backupRegistryUrls = @()

# 本机不是中心：关掉本机 hub，避免它自己占 8767/8769 并对外暴露成第二个中心
if ($json.enableHubServer -eq $true) {
    Write-Host '  enableHubServer 原为 true，改为 false（本机不再充当中心）' -ForegroundColor Yellow
    $json.enableHubServer = $false
}

# 旧会话里的 HubUrl / HubPublicKeyPem 还指着老中心：不清掉的话围栏会继续拿老锚点验签，
# 表现是「地址改了但一直锁着共享」。
if ($ClearSession) {
    if ($null -ne $json.accountSession) {
        $json.accountSession = $null
        Write-Host '  accountSession 已清空（下次启动重新登录新中心）' -ForegroundColor Yellow
    } else {
        Write-Host '  accountSession 本来就是空的，无需清理' -ForegroundColor DarkGray
    }
}

# 新中心如果是自签名 HTTPS，必须同时钉住证书指纹，否则连不上（系统信任链不认自签证书）
if ($cleanFingerprint) {
    if ($null -eq $json.fence) { $json | Add-Member -NotePropertyName fence -NotePropertyValue ([pscustomobject]@{}) -Force }
    $json.fence | Add-Member -NotePropertyName pinnedHubCertSha256 -NotePropertyValue $cleanFingerprint -Force
    Write-Host ("  已钉住中心证书指纹 = {0}" -f $cleanFingerprint) -ForegroundColor Green
}

$out = $json | ConvertTo-Json -Depth 12

# 原子写回（v1.3.1 P1-7）：先写同目录临时文件，再整体替换。直接 WriteAllText 到 workspace.json 时，
# 若此刻断电 / 被杀进程，留下的是半截 JSON —— 下次启动 LoadOrCreate 解析失败会退回「全新配置」，
# 用户的库列表、围栏规则、已绑设备全丢。
# 注意：PS 5.1 里把 $null 传给 .NET 方法会被展开成空字符串，File.Replace 对空 backupPath
# 直接抛「Path cannot be the empty string」—— 必须用 [NullString]::Value 才是真正的 null。
$tmp = $cfgPath + '.tmp-' + [Guid]::NewGuid().ToString('N')
try {
    [System.IO.File]::WriteAllText($tmp, $out, (New-Object System.Text.UTF8Encoding($true)))
    if (Test-Path -LiteralPath $cfgPath) {
        [System.IO.File]::Replace($tmp, $cfgPath, [NullString]::Value)
    } else {
        [System.IO.File]::Move($tmp, $cfgPath)
    }
} catch {
    Write-Host ("  原子替换失败，原配置未动：{0}" -f $_.Exception.Message) -ForegroundColor Red
    try { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } } catch { }
    # 清掉本目录历史残留的 .tmp-*（异常路径也要保证不留下垃圾）
    Get-ChildItem -LiteralPath (Split-Path -Parent $cfgPath) -Filter 'workspace.json.tmp-*' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Write-Host '  如需还原可用备份：把 .bak-时间戳 改回 workspace.json' -ForegroundColor Yellow
    Wait-Enter
    exit 1
}

# 读回校验（v1.3.1 P1-7）：确认落盘的 registryUrl 就是目标地址，否则从备份恢复
$verify = $null
try { $verify = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
if ($null -eq $verify -or "$($verify.registryUrl)" -ne $NewHub) {
    Write-Host '  读回校验失败：落盘的 registryUrl 与目标地址不一致！' -ForegroundColor Red
    try {
        Copy-Item -LiteralPath $bak -Destination $cfgPath -Force
        Write-Host '  已从备份恢复原配置。' -ForegroundColor Yellow
    } catch {
        Write-Host ("  从备份恢复也失败了：{0}" -f $_.Exception.Message) -ForegroundColor Red
    }
    Wait-Enter
    exit 1
}

# 成功后顺手清掉本目录残留的 .tmp-*（含历史遗留）
Get-ChildItem -LiteralPath (Split-Path -Parent $cfgPath) -Filter 'workspace.json.tmp-*' -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host ("  新 registryUrl        = {0}" -f $NewHub) -ForegroundColor Green
Write-Host '  新 backupRegistryUrls = (已清空)' -ForegroundColor Green

# ---------- 3. 验证连通 ----------
Write-Host ''
Write-Host '[3/3] 验证能否连上新中心' -ForegroundColor Cyan

# 端口探测必须有超时：TcpClient.Connect 默认要等系统 SYN 超时（约 21 秒），中心不在时脚本像死机
$reachable = $false
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $iar = $tcp.BeginConnect($hubHost, $hubPort, $null, $null)
    if ($iar.AsyncWaitHandle.WaitOne(3000)) {
        $tcp.EndConnect($iar)
        $reachable = $tcp.Connected
    }
} catch { } finally {
    try { $tcp.Close() } catch { }
}

if ($reachable) {
    Write-Host ("  端口 {0}:{1} 可连通" -f $hubHost, $hubPort) -ForegroundColor Green
} else {
    Write-Host ("  连接失败：请确认这台机器能访问 {0}:{1}，且中心主机已开机" -f $hubHost, $hubPort) -ForegroundColor Red
}

Write-Host ''
Write-Host '完成。现在重新打开 LanDocShare，用本人姓名登录即可。' -ForegroundColor Cyan
Write-Host '（配置已备份，如需还原：把 .bak-时间戳 改回 workspace.json）' -ForegroundColor DarkGray
Write-Host ''
Wait-Enter
