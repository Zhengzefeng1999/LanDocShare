using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LanDocShare.Server;

public sealed record FirewallDiagnosisDto(
    bool PlatformSupported,
    int ListeningPort,
    string ActiveIp,
    string ExecutablePath,
    IReadOnlyList<string> AllowedCidrs,
    string NetworkCategory,
    IReadOnlyList<string> BlockingRuleNames,
    IReadOnlyList<string> AllowRuleNames,
    bool HasBlockingRule,
    bool HasAllowRule,
    string RepairCommand,
    string DiagnosticNote,
    string FirewallProfilesEnabled = "Unknown",
    bool InboundReady = true);

public sealed record FirewallRepairResult(
    bool Ok,
    bool UserCancelled,
    string Message,
    string RepairCommand);

/// <summary>
/// v1.3.9：Windows 防火墙只读诊断与 UAC 提权一键修复。
/// 关键约束：
///   1) Windows 防火墙显式 Block 规则优先于 Allow 规则，因此修复必须「先删除当前程序路径的 Inbound Block 规则，再创建限定内网 CIDR 的 Inbound Allow 规则」；
///   2) 办公有线网络常被 Windows 误识别为 Public，因此 Allow 规则在严格限定 RemoteAddress = AllowedIntranetCidrs 的前提下覆盖 Domain,Private,Public；
///   3) 普通用户无管理员权限时绝不报错崩溃，直接返回可一键复制的 PowerShell 修复命令供管理员执行。
/// </summary>
public static class FirewallDiagnosticService
{
    public const string AllowRuleDisplayName = "LanDocShare-Inbound-Allow";
    private static readonly Regex SafeCidrPattern = new(@"^[0-9a-fA-F:\./]+$", RegexOptions.Compiled);

    /// <summary>测试可注入的本机防火墙诊断实现；生产为空（走真实只读 PowerShell 查询）。</summary>
    internal static Func<string, int, string, IReadOnlyList<string>, CancellationToken, Task<FirewallDiagnosisDto>>? DiagnoseOverrideForTest { get; set; }

    /// <summary>
    /// 只读启发式判断本机入站是否就绪（方案 1 轻量预检用）：
    /// - 三个防火墙配置档全部关闭 → true（无本机防火墙拦截）；
    /// - 存在指向当前程序的显式 Block 规则 → false；
    /// - 防火墙开启且没有任何指向当前程序的 Allow 规则 → false；
    /// - 否则 → true。
    /// </summary>
    public static bool EvaluateInboundReady(IReadOnlyCollection<string> enabledProfiles, bool hasBlockingRule, bool hasAllowRule)
    {
        if (enabledProfiles.Count == 0) return true;
        if (hasBlockingRule) return false;
        return hasAllowRule;
    }

    public static string EscapePsSingleQuoted(string value)
        => (value ?? "").Replace("'", "''");

    public static List<string> SanitizeCidrs(IEnumerable<string>? cidrs)
    {
        var list = new List<string>();
        foreach (var raw in cidrs ?? [])
        {
            var s = (raw ?? "").Trim();
            if (s.Length is > 0 and <= 64 && SafeCidrPattern.IsMatch(s) && !list.Contains(s, StringComparer.OrdinalIgnoreCase))
                list.Add(s);
        }
        return list;
    }

    /// <summary>
    /// 生成可执行的 PowerShell 修复脚本（纯函数，便于测试校验）：
    /// 1) 扫描并删除指向当前程序路径的 Inbound Block 规则；
    /// 2) 清理旧的同名 Allow 规则；
    /// 3) 新增限定单位内网 CIDR + 监听 TCP 端口、覆盖 Domain/Private/Public 的 Inbound Allow 规则。
    /// </summary>
    public static string BuildRepairScript(string executablePath, int port, IEnumerable<string>? allowedCidrs)
    {
        if (port is <= 0 or >= 65536)
            throw new ArgumentOutOfRangeException(nameof(port), "监听端口无效");
        var cleanPath = (executablePath ?? "").Trim();
        if (cleanPath.Length == 0 || cleanPath.IndexOfAny(['\r', '\n']) >= 0)
            throw new ArgumentException("程序路径无效", nameof(executablePath));

        var cidrs = SanitizeCidrs(allowedCidrs);
        var escapedPath = EscapePsSingleQuoted(cleanPath);
        var remoteExpr = cidrs.Count > 0
            ? "@(" + string.Join(", ", cidrs.Select(c => $"'{EscapePsSingleQuoted(c)}'")) + ")"
            : "'LocalSubnet'";

        return string.Join(Environment.NewLine,
            "$ErrorActionPreference = 'Stop'",
            $"$exe = '{escapedPath}'",
            $"$port = {port}",
            $"$cidrs = {remoteExpr}",
            "Get-NetFirewallRule -Direction Inbound -Action Block -ErrorAction SilentlyContinue | ForEach-Object {",
            "    $af = $_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue",
            "    if ($af -and $af.Program -and ([string]::Equals($af.Program.Trim(), $exe, [System.StringComparison]::OrdinalIgnoreCase))) {",
            "        Remove-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue",
            "    }",
            "}",
            $"Get-NetFirewallRule -DisplayName '{AllowRuleDisplayName}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
            $"New-NetFirewallRule -DisplayName '{AllowRuleDisplayName}' -Direction Inbound -Action Allow -Program $exe -Protocol TCP -LocalPort $port -RemoteAddress $cidrs -Profile Domain,Private,Public -Enabled True | Out-Null");
    }

    public static async Task<FirewallDiagnosisDto> DiagnoseAsync(
        string executablePath,
        int port,
        string activeIp,
        IEnumerable<string>? allowedCidrs,
        CancellationToken ct = default)
    {
        var cidrs = SanitizeCidrs(allowedCidrs);
        var cleanPath = string.IsNullOrWhiteSpace(executablePath)
            ? (Environment.ProcessPath ?? "")
            : executablePath.Trim();
        var effectivePort = port is > 0 and < 65536 ? port : 8766;
        if (DiagnoseOverrideForTest is not null)
            return await DiagnoseOverrideForTest(cleanPath, effectivePort, activeIp ?? "", cidrs, ct).ConfigureAwait(false);
        var repairCmd = !string.IsNullOrWhiteSpace(cleanPath)
            ? BuildRepairScript(cleanPath, effectivePort, cidrs)
            : "";

        if (!OperatingSystem.IsWindows())
        {
            return new FirewallDiagnosisDto(
                PlatformSupported: false,
                ListeningPort: effectivePort,
                ActiveIp: activeIp ?? "",
                ExecutablePath: cleanPath,
                AllowedCidrs: cidrs,
                NetworkCategory: "Unknown",
                BlockingRuleNames: [],
                AllowRuleNames: [],
                HasBlockingRule: false,
                HasAllowRule: false,
                RepairCommand: repairCmd,
                DiagnosticNote: "当前系统非 Windows，请检查本机防火墙入站端口策略。",
                FirewallProfilesEnabled: "Unknown",
                InboundReady: true);
        }

        var escapedExe = EscapePsSingleQuoted(cleanPath);
        var queryScript = string.Join(Environment.NewLine,
            "$ErrorActionPreference = 'SilentlyContinue'",
            $"$exe = '{escapedExe}'",
            "$cats = @(Get-NetConnectionProfile | Select-Object -ExpandProperty NetworkCategory | ForEach-Object { $_.ToString() } | Select-Object -Unique)",
            "$fwEnabled = @(Get-NetFirewallProfile | Where-Object { $_.Enabled } | Select-Object -ExpandProperty Name)",
            "$blocks = @()",
            "$allows = @()",
            "Get-NetFirewallRule -Direction Inbound -Enabled True | ForEach-Object {",
            "    $af = $_ | Get-NetFirewallApplicationFilter",
            "    if ($af -and $af.Program -and ([string]::Equals($af.Program.Trim(), $exe, [System.StringComparison]::OrdinalIgnoreCase))) {",
            "        if ($_.Action -eq 'Block') { $blocks += $_.DisplayName }",
            "        elseif ($_.Action -eq 'Allow') { $allows += $_.DisplayName }",
            "    }",
            "}",
            "[PSCustomObject]@{ categories = $cats; fwEnabled = $fwEnabled; blocks = $blocks; allows = $allows } | ConvertTo-Json -Compress");

        try
        {
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(queryScript));
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo("powershell.exe")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    ArgumentList = { "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded }
                }
            };
            proc.Start();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(8));
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            var stdout = (await stdoutTask.ConfigureAwait(false)).Trim();

            var categories = new List<string>();
            var fwEnabled = new List<string>();
            var blocks = new List<string>();
            var allows = new List<string>();
            if (!string.IsNullOrWhiteSpace(stdout))
            {
                using var doc = JsonDocument.Parse(stdout);
                static void ReadList(JsonElement root, string prop, List<string> target)
                {
                    if (!root.TryGetProperty(prop, out var el)) return;
                    if (el.ValueKind == JsonValueKind.String)
                    {
                        var s = (el.GetString() ?? "").Trim();
                        if (s.Length > 0) target.Add(s);
                    }
                    else if (el.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in el.EnumerateArray())
                        {
                            var s = (item.GetString() ?? "").Trim();
                            if (s.Length > 0) target.Add(s);
                        }
                    }
                }
                ReadList(doc.RootElement, "categories", categories);
                ReadList(doc.RootElement, "fwEnabled", fwEnabled);
                ReadList(doc.RootElement, "blocks", blocks);
                ReadList(doc.RootElement, "allows", allows);
            }

            var netCat = categories.Count > 0 ? string.Join(", ", categories) : "Unknown";
            var fwProfileLabel = fwEnabled.Count > 0 ? string.Join(", ", fwEnabled) : "已全部关闭";
            bool inboundReady = EvaluateInboundReady(fwEnabled, blocks.Count > 0, allows.Count > 0);
            var notes = new List<string>();
            if (fwEnabled.Count == 0)
            {
                notes.Add("Windows 防火墙当前已全部关闭，不会拦截本机共享入站连接。");
            }
            else
            {
                if (blocks.Count > 0)
                    notes.Add($"检测到 {blocks.Count} 条阻止 LanDocShare 入站的防火墙规则（曾点击防火墙拒绝/取消时会生成此类规则，需先删除才能放行）。");
                if (netCat.Contains("Public", StringComparison.OrdinalIgnoreCase))
                    notes.Add("当前网络被识别为「公用网络 (Public)」，公用配置默认拦截入站连接。");
                if (blocks.Count == 0 && allows.Count == 0)
                    notes.Add("未发现针对 LanDocShare 的入站允许规则，开启共享后其他同事可能无法访问。");
                if (notes.Count == 0)
                    notes.Add("本机防火墙已有允许规则，如仍无法被访问，请排查单位网段隔离或办公 Wi-Fi 客户端隔离策略。");
            }

            return new FirewallDiagnosisDto(
                PlatformSupported: true,
                ListeningPort: effectivePort,
                ActiveIp: activeIp ?? "",
                ExecutablePath: cleanPath,
                AllowedCidrs: cidrs,
                NetworkCategory: netCat,
                BlockingRuleNames: blocks,
                AllowRuleNames: allows,
                HasBlockingRule: blocks.Count > 0,
                HasAllowRule: allows.Count > 0,
                RepairCommand: repairCmd,
                DiagnosticNote: string.Join(" ", notes),
                FirewallProfilesEnabled: fwProfileLabel,
                InboundReady: inboundReady);
        }
        catch (Exception ex)
        {
            return new FirewallDiagnosisDto(
                PlatformSupported: true,
                ListeningPort: effectivePort,
                ActiveIp: activeIp ?? "",
                ExecutablePath: cleanPath,
                AllowedCidrs: cidrs,
                NetworkCategory: "Unknown",
                BlockingRuleNames: [],
                AllowRuleNames: [],
                HasBlockingRule: false,
                HasAllowRule: false,
                RepairCommand: repairCmd,
                DiagnosticNote: $"自动读取本机防火墙规则失败（{ex.GetType().Name}），可复制下方命令由管理员在 PowerShell 中执行。");
        }
    }

    public static async Task<FirewallRepairResult> TryRepairElevatedAsync(
        string executablePath,
        int port,
        IEnumerable<string>? allowedCidrs,
        CancellationToken ct = default)
    {
        var cleanPath = string.IsNullOrWhiteSpace(executablePath)
            ? (Environment.ProcessPath ?? "")
            : executablePath.Trim();
        var effectivePort = port is > 0 and < 65536 ? port : 8766;
        var script = BuildRepairScript(cleanPath, effectivePort, allowedCidrs);

        if (!OperatingSystem.IsWindows())
            return new FirewallRepairResult(false, false, "当前操作系统不支持 Windows 防火墙自动修复。", script);

        var tempFile = Path.Combine(Path.GetTempPath(), $"landoc-fw-repair-{Guid.NewGuid():N}.ps1");
        try
        {
            // UTF-8 with BOM 确保 Windows PowerShell 5.1 正确解析中文路径
            await File.WriteAllTextAsync(tempFile, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct).ConfigureAwait(false);
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo("powershell.exe")
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden,
                    Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{tempFile}\""
                }
            };
            proc.Start();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(30));
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            if (proc.ExitCode == 0)
                return new FirewallRepairResult(true, false, "已清理阻止规则并添加单位内网入站放行规则。", script);
            return new FirewallRepairResult(false, false, $"防火墙修复脚本退出码为 {proc.ExitCode}，请复制修复命令由管理员手动执行。", script);
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new FirewallRepairResult(false, true, "已取消管理员授权弹窗。若当前账号无管理员权限，可复制下方命令发给管理员处理，或先点击「暂时关闭共享」恢复跨库检索。", script);
        }
        catch (Exception ex)
        {
            return new FirewallRepairResult(false, false, $"未能启动管理员修复流程（{ex.Message}），请复制下方命令由管理员执行。", script);
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
        }
    }
}
