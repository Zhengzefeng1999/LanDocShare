using System.Text;
using LanDocShare.Core.Models;

namespace LanDocShare.Desktop;

/// <summary>
/// 桌面宿主未处理异常兜底（复审第十轮 E-6(j)）。
/// 工作台与库服务（Kestrel）、登记中心同进程：UI 线程上一个未捕获异常不能连带把服务一起带走。
/// 这里把异常追加写入 %LOCALAPPDATA%\LanDocShare\desktop-error.log，并让 WinForms 继续运行。
/// </summary>
public static class DesktopCrashGuard
{
    private static readonly object Gate = new();
    private static string _lastText = "";
    private static DateTime _lastAt = DateTime.MinValue;

    /// <summary>与进程生命周期无关的兜底：任何模式下都记录 AppDomain 级异常与未观察的 Task 异常。</summary>
    public static void InstallProcessWide()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            var ex = e.ExceptionObject as Exception ?? new Exception(e.ExceptionObject?.ToString() ?? "unknown");
            Log("UnhandledException" + (e.IsTerminating ? " (terminating)" : ""), ex);
        };
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Log("UnobservedTaskException", e.Exception);
            // 标记为已观察：.NET 不会因此终止进程，但显式声明避免将来配置变化时出问题
            e.SetObserved();
        };
    }

    /// <summary>WinForms 桌面模式：UI 线程异常转为事件（而不是崩溃），并在创建任何 Form 之前调用。</summary>
    public static void InstallUiThread()
    {
        Application.ThreadException += (_, e) => Log("ThreadException", e.Exception);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
    }

    public static string LogPath => Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "desktop-error.log");

    private static void Log(string source, Exception ex)
    {
        try
        {
            var text = $"{source}: {ex.GetType().FullName}: {ex.Message}";
            lock (Gate)
            {
                // 同一异常在 60 秒内只记一次，避免定时器 / 绘制循环里的异常把日志撑爆
                if (text.Equals(_lastText, StringComparison.Ordinal) &&
                    (DateTime.UtcNow - _lastAt).TotalSeconds < 60)
                    return;
                _lastText = text;
                _lastAt = DateTime.UtcNow;

                // P2-10：轮转与追加写入也放进同一把锁。
                // 原来只有「去重判定」在锁内，轮转（改名 / 删除）与 AppendAllText 都在锁外 ——
                // 两个线程同时命中 5 MB 阈值时，一个正在 MoveTo、另一个正好追加到旧路径，
                // IOException 被最外层 catch 吞掉，日志从此静默中断（恰好发生在崩溃最需要它的时候）。
                var dir = Path.GetDirectoryName(LogPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                // 单文件上限约 5 MB：超过后先改名为 .1（只保留一份历史）
                var path = LogPath;
                try
                {
                    var fi = new FileInfo(path);
                    if (fi.Exists && fi.Length > 5 * 1024 * 1024)
                    {
                        var prev = path + ".1";
                        if (File.Exists(prev)) File.Delete(prev);
                        fi.MoveTo(prev);
                    }
                }
                catch { }
                var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] [pid {Environment.ProcessId}] {source}\n{ex}\n{new string('-', 60)}\n";
                File.AppendAllText(path, line, Encoding.UTF8);
            }
        }
        catch
        {
            // 日志本身失败时不能再抛，否则兜底变成新的崩溃源
        }
    }
}
