using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;

namespace LanDocShare.Desktop;

internal static class Program
{
    private const string MutexName = @"Local\LanDocShare-Rebuild-SingleInstance";
    private const string ActivateEventName = @"Local\LanDocShare-Rebuild-Activate";

    [STAThread]
    private static int Main(string[] args)
    {
        // 进程级兜底必须排在所有模式分支之前：下面 --registry / --headless 两个分支会提前 return，
        // 排在它们后面就等于「独立登记中心」和「无界面服务」两种模式完全没有兜底（复审 R10）。
        DesktopCrashGuard.InstallProcessWide();
        // 安装版：把「应用和功能」里显示的版本和大小核对成本程序的。放在启动这里而不是只放在更新脚本里，
        // 是因为执行升级的脚本永远是旧版本生成的（2026-12-01 发 1.2.33 时实测）。后台做、失败不影响启动。
        _ = Task.Run(() => InstallerEntry.Sync(AppContext.BaseDirectory, AppConstants.Version));

        // 1) 独立登记中心（Hub）命令行模式：LanDocShare.exe --registry [--port 8767]
        if (args.Contains("--registry", StringComparer.OrdinalIgnoreCase) ||
            (args.Length > 0 && args[0].Equals("registry", StringComparison.OrdinalIgnoreCase)))
        {
            RunStandaloneRegistryAsync(args).GetAwaiter().GetResult();
            return 0;
        }

        // 2) 无界面后台服务模式：LanDocShare.exe --headless
        if (args.Contains("--headless", StringComparer.OrdinalIgnoreCase))
        {
            RunHeadlessAsync().GetAwaiter().GetResult();
            return 0;
        }

        // 未处理异常兜底：UI 线程 / 线程池 / Task 的异常写 desktop-error.log，不让 Kestrel 服务被连带带走
        // （复审第十轮 E-6(j)）。进程级部分已在 Main 开头安装（对所有模式生效）；UI 线程部分只在桌面模式安装，见下。

        // 3) 桌面单实例互斥 + 重复双击唤醒已运行主窗口
        using var mutex = new Mutex(initiallyOwned: true, MutexName, out bool createdNew);
        using var activateSignal = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
        if (!createdNew)
        {
            activateSignal.Set();
            return 0;
        }

        DesktopCrashGuard.InstallUiThread();
        ApplicationConfiguration.Initialize();
        bool isAutostart = args.Contains("--autostart", StringComparer.OrdinalIgnoreCase);

        var runtime = new LanDocRuntimeHost();
        try
        {
            runtime.StartAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            runtime.DisposeAsync().AsTask().GetAwaiter().GetResult();
            MessageBox.Show($"LanDocShare 服务启动失败。\n\n{ex.Message}", "LanDocShare",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }

        using var form = new WorkbenchForm(runtime, activateSignal, startHiddenInTray: isAutostart);
        Application.Run(form);
        return 0;
    }

    private static async Task RunStandaloneRegistryAsync(string[] args)
    {
        int port = AppConstants.DefaultRegistryPort;
        int idx = Array.FindIndex(args, a => a.Equals("--port", StringComparison.OrdinalIgnoreCase));
        if (idx >= 0 && idx + 1 < args.Length && int.TryParse(args[idx + 1], out var p))
            port = p;

        var cfg = WorkspaceConfig.LoadOrCreate();
        var identity = NodeIdentityStore.LoadOrCreate();
        var store = new RegistryHubStore(Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "hub"), identity, () => cfg);
        // 与内嵌中心共用同一套证书加载规则（复审第五轮 #6）
        var hubCert = WorkspaceConfig.TryLoadHubCertificate(cfg);
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => cfg, port, hubCert);
        await hubApp.RunAsync();
    }

    private static async Task RunHeadlessAsync()
    {
        await using var runtime = new LanDocRuntimeHost();
        await runtime.StartAsync();
        await Task.Delay(Timeout.Infinite);
    }
}
