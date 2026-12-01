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

param(
    [Parameter(Mandatory = $true)]
    [string]$NewHub
)

$ErrorActionPreference = 'Stop'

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

# ---------- 1. 停掉本机老中心 ----------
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

# ---------- 2. 改配置 ----------
Write-Host ''
Write-Host '[2/3] 修改 LanDocShare 配置里的中心地址' -ForegroundColor Cyan

$cfgPath = Join-Path $env:LOCALAPPDATA 'LanDocShare\workspace.json'
if (-not (Test-Path $cfgPath)) {
    Write-Host ("  找不到配置文件：{0}" -f $cfgPath) -ForegroundColor Yellow
    Write-Host '  说明这台机器还没运行过 LanDocShare，先双击运行一次再执行本脚本。'
    Read-Host '按回车退出'
    exit 1
}

$bak = $cfgPath + '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
Copy-Item -LiteralPath $cfgPath -Destination $bak -Force
Write-Host ("  已备份原配置 -> {0}" -f $bak) -ForegroundColor DarkGray

$json = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json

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

$out = $json | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText($cfgPath, $out, (New-Object System.Text.UTF8Encoding($true)))

Write-Host ("  新 registryUrl        = {0}" -f $NewHub) -ForegroundColor Green
Write-Host '  新 backupRegistryUrls = (已清空)' -ForegroundColor Green

# ---------- 3. 验证连通 ----------
Write-Host ''
Write-Host '[3/3] 验证能否连上新中心' -ForegroundColor Cyan

$reachable = $false
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect($hubHost, $hubPort)
    $reachable = $tcp.Connected
    $tcp.Close()
} catch { }

if ($reachable) {
    Write-Host ("  端口 {0}:{1} 可连通" -f $hubHost, $hubPort) -ForegroundColor Green
} else {
    Write-Host ("  连接失败：请确认这台机器能访问 {0}:{1}，且中心主机已开机" -f $hubHost, $hubPort) -ForegroundColor Red
}

Write-Host ''
Write-Host '完成。现在重新打开 LanDocShare，用本人姓名登录即可。' -ForegroundColor Cyan
Write-Host '（配置已备份，如需还原：把 .bak-时间戳 改回 workspace.json）' -ForegroundColor DarkGray
Write-Host ''
Read-Host '按回车退出'
