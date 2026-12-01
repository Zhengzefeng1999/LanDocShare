using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;

// 支持命令行无头模式与独立登记中心模式：
// LanDocShare.Server.exe --registry --port 8767
// LanDocShare.Server.exe --headless
if (args.Contains("--registry", StringComparer.OrdinalIgnoreCase))
{
    int port = AppConstants.DefaultRegistryPort;
    int idx = Array.FindIndex(args, a => a.Equals("--port", StringComparison.OrdinalIgnoreCase));
    if (idx >= 0 && idx + 1 < args.Length && int.TryParse(args[idx + 1], out var p))
        port = p;

    var cfg = WorkspaceConfig.LoadOrCreate();
    var id = NodeIdentityStore.LoadOrCreate();
    var store = new RegistryHubStore(Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "hub"), id, () => cfg);
    // 与内嵌中心共用同一套证书加载规则（复审第五轮 #6）
    var hubCert = WorkspaceConfig.TryLoadHubCertificate(cfg);
    var hubApp = RegistryHubServerHost.BuildHubApp(store, () => cfg, port, hubCert);
    Console.WriteLine($"[LanDocShare Hub] 院内登记中心运行于 {(hubCert is null ? "http" : "https")}://0.0.0.0:{port}/ (Ctrl+C 退出)");
    await hubApp.RunAsync();
    return;
}

await using var host = new LanDocRuntimeHost();
await host.StartAsync();
Console.WriteLine($"[LanDocShare] 检索服务已启动: {host.GetShareUrl()}");
// 复审第十轮 T11（E-5）：工作台 URL 查询串里带本机管理令牌，不得原样进 stdout / 日志
Console.WriteLine($"[LanDocShare] 本机管理工作台: {WorkbenchUrlRedactor.StripAdminToken(host.GetWorkbenchUrl())}");
await Task.Delay(Timeout.Infinite);

/// <summary>打印/记录前裁掉 admin_token= 及其之后的内容。</summary>
internal static class WorkbenchUrlRedactor
{
    public static string StripAdminToken(string? url)
    {
        if (string.IsNullOrEmpty(url)) return "";
        var idx = url.IndexOf("admin_token=", StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return url;
        var head = url[..idx].TrimEnd('?', '&');
        return head;
    }
}
