using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using Microsoft.CSharp.RuntimeBinder;

namespace LanDocShare.Converters;

public sealed class ConverterUnavailableException(string message) : Exception(message);
public sealed class DocumentConversionTimeoutException(string message) : Exception(message);
public sealed class PasswordProtectedDocumentException(string message) : Exception(message);
/// <summary>
/// v1.3.2 #4：携带结构化诊断的转换失败（出错阶段 / 原因码 / 组件 ProgID / HRESULT）。
/// 落 failures 表的 stage / reason_code / engine_info 列，界面据此展示中文分类徽章。
/// </summary>
public sealed class DocumentConversionDetailException(string message, LanDocShare.Core.Models.DocumentConversionDetail detail, Exception? inner = null)
    : Exception(message, inner)
{
    public LanDocShare.Core.Models.DocumentConversionDetail Detail { get; } = detail;
}
/// <summary>
/// COM 组件兼容性失败的诊断与「单篇切换备选组件」决策（v1.3.2 #4，纯逻辑，便于单测）。
/// </summary>
public static class ComFailureDiagnostics
{
    /// <summary>
    /// 是否是「单篇换一个可用组件重试一次」可以救的 COM 兼容性失败：
    /// 非口令、非超时/卡死、非用户取消、非宏闸拒绝，且异常链里有 COMException（如 WPS「命令失败」0x800A175D）。
    /// 服务进程崩溃（RPC 断开）不算：那要重建会话，而不是换组件。
    /// </summary>
    public static bool IsRetryableComCompatibilityFailure(Exception? ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is OperationCanceledException
                or PasswordProtectedDocumentException
                or DocumentConversionTimeoutException
                or OfficeComStuckException
                or OfficeComCrashedException
                or ConverterUnavailableException
                or DocumentRejectedException
                or OutOfMemoryException
                or StackOverflowException)
                return false;
            if (e is COMException ce && OfficeComHardening.IsServerGone(ce)) return false;
        }
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is COMException) return true;
        }
        return false;
    }

    /// <summary>
    /// 从候选列表里选出「还没试过」的备选 ProgID（保持 WPS 优先顺序）。没有可用的备选返回 null。
    /// </summary>
    public static string? SelectAlternateProgId(IReadOnlyList<string> candidateProgIds, string? failedProgId)
    {
        foreach (var progId in candidateProgIds)
        {
            if (string.IsNullOrWhiteSpace(progId)) continue;
            if (!string.IsNullOrEmpty(failedProgId) && progId.Equals(failedProgId, StringComparison.OrdinalIgnoreCase))
                continue;
            return progId;
        }
        return null;
    }

    /// <summary>把异常翻译成结构化诊断（落表用）。取异常链里最内层的 COMException HRESULT。</summary>
    public static DocumentConversionDetail BuildDetail(Exception ex, string stage, string reasonCode, string progId)
    {
        string hresult = "";
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is COMException ce)
            {
                hresult = $"0x{ce.HResult.ToString("X8")}";
                break;
            }
        }
        return new DocumentConversionDetail(stage, reasonCode, progId ?? "", hresult);
    }
}

/// <summary>
/// v1.3.2 #4 / v1.3.3：Windows 注册表守卫 —— 该 ProgID 是否解析到注册了有效
/// LocalServer32 / InprocServer32 的 CLSID。
/// 只写进注册表、没装程序的「空壳 ProgID」（实测：卸掉 WPS 文字后 KWPS.Application 残留）直接跳过，
/// 不再每次白撞 Activator.CreateInstance（每次白等几秒）。_instanceFactory 的测试路径不受注册表影响。
///
/// v1.3.3 修 32 位 WPS「误报缺失」：64 位进程的原实现只读 Registry.ClassesRoot 的 64 位视图。
/// 32 位 WPS（wps.exe /Automation，LocalServer32）把自注册项写在 WOW6432Node（Registry32 视图）里，
/// 于是 HasServerRegistration 直接返回 false → 明明装了 WPS 也被判「本机未检测到」。
/// Windows 的 COM 激活允许 64 位进程跨位激活 32 位进程外服务器（LocalServer32 就是进程外），
/// 所以两个视图都要查。另外真实安装里 ProgID 常常只有 CurVer（如 KWPS.Application → KWPS.Application.9），
/// CLSID 挂在版本化 ProgID 上，必须顺着 CurVer 再解析一层。
/// </summary>
public static class ComProgIdRegistry
{
    /// <summary>测试缝：非 null 时替代真实注册表查询（返回 false = 视为空壳）。</summary>
    internal static Func<string, bool>? ProbeOverrideForTests { get; set; }

    /// <summary>32 位视图（WOW6432Node）—— 32 位 WPS / Office 注册项常落在这里。</summary>
    internal const Microsoft.Win32.RegistryView View32 = Microsoft.Win32.RegistryView.Registry32;
    /// <summary>64 位视图（不含 WOW6432Node 重定向）。</summary>
    internal const Microsoft.Win32.RegistryView View64 = Microsoft.Win32.RegistryView.Registry64;

    public static bool HasServerRegistration(string progId)
        => HasServerRegistrationCore(progId, probe: null);

    /// <summary>
    /// 纯逻辑读注册表键默认值的抽象：返回 null 表示键不存在。真实实现按视图打开 HKCR 的对应视图；
    /// 测试实现用字典模拟，因此「双视图 + CurVer 链」的组合逻辑可与真实注册表布局解耦地做单测。
    /// </summary>
    internal delegate string? ValueProbe(string path, Microsoft.Win32.RegistryView view);

    /// <summary>
    /// 核心实现（纯逻辑，便于单测）。probe 为 null 时读真实注册表。
    /// 逻辑：
    ///   1) 两个视图（64 / 32）各解析一遍 ProgID → CLSID（直接 {ProgID}\CLSID，或 {ProgID}\CurVer → {curVer}\CLSID）；
    ///   2) 对每个解析到的 CLSID，两个视图下找 LocalServer32 / InprocServer32；
    ///   3) 任一视图有「有效值」（非空、非 @@ MSI 广告值）即算装了。
    /// </summary>
    internal static bool HasServerRegistrationCore(string? progId, ValueProbe? probe)
    {
        if (string.IsNullOrWhiteSpace(progId)) return false;
        if (probe is null && ProbeOverrideForTests is not null) return ProbeOverrideForTests(progId!);
        if (probe is null && !OperatingSystem.IsWindows()) return true;   // 非 Windows 不设防
        try
        {
            var views = new[] { View64, View32 };
            var clsids = new List<string>();
            foreach (var view in views)
            {
                // 1) ProgID 自身可能直接带 CLSID（老式布局）
                var direct = ReadValue($"{progId}\\CLSID", view, probe);
                if (!string.IsNullOrWhiteSpace(direct)) clsids.Add(direct!.Trim());

                // 2) 更常见的布局：ProgID 只有 CurVer，CLSID 挂在版本化 ProgID 上（如 KWPS.Application.9）
                var curVer = ReadValue($"{progId}\\CurVer", view, probe);
                if (!string.IsNullOrWhiteSpace(curVer))
                {
                    var viaCurVer = ReadValue($"{curVer!.Trim()}\\CLSID", view, probe);
                    if (!string.IsNullOrWhiteSpace(viaCurVer)) clsids.Add(viaCurVer!.Trim());
                }
            }

            // 3) 任一视图下任一 CLSID 有有效 LocalServer32 / InprocServer32 即算「装了」。
            foreach (var clsid in clsids.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                foreach (var view in views)
                {
                    if (HasMeaningfulValue(ReadValue($"CLSID\\{clsid}\\LocalServer32", view, probe))) return true;
                    if (HasMeaningfulValue(ReadValue($"CLSID\\{clsid}\\InprocServer32", view, probe))) return true;
                }
            }
            return false;
        }
        catch
        {
            // 注册表读不了（权限/沙箱）：按「存在」处理，让原来的创建流程自己报错，不额外拦人
            return true;
        }
    }

    /// <summary>读某视图下某个 HKCR 子键的默认值；键不存在返回 null（与「键在但默认值为空」区分）。</summary>
    private static string? ReadValue(string path, Microsoft.Win32.RegistryView view, ValueProbe? probe)
    {
        if (probe is not null) return probe(path, view);
        using var baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.ClassesRoot, view);
        using var key = baseKey.OpenSubKey(path);
        if (key is null) return null;
        return key.GetValue(null) as string;
    }

    /// <summary>有效服务器值：非空、且不含 MSI 广告标记 @@（未实际安装的残留）。</summary>
    internal static bool HasMeaningfulValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (value.Contains("@@", StringComparison.Ordinal)) return false;   // MSI advertised（未实际安装）
        return true;
    }
}
/// <summary>
/// Office 实例不是本程序启动的（附着在用户已打开的 WPS / Word 窗口上），而且已经卡住：结束不了它，
/// 后面每一篇都会白等一个超时。协调器收到它后把当前这篇记失败，并提前结束本轮。
/// Message 就是要写进失败清单的原因（office_stuck: …）。
/// </summary>
public sealed class OfficeComStuckException(string message) : Exception(message);
/// <summary>Office/Acrobat 服务进程在调用中途崩溃或断开（RPC 服务器不可用）：会话已置为失效，下一次调用会自动重建实例。</summary>
public sealed class OfficeComCrashedException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Office COM 自动化加固（复审第十轮 D-1）：
/// 被索引目录里的文档是不可信输入，而 Word/WPS/PowerPoint 是执行环境而不是纯转换器。
/// 创建实例后、任何 Documents.Open / Presentations.Open 之前统一调用 <see cref="Apply"/>：
/// - AutomationSecurity = 3（msoAutomationSecurityForceDisable）：宏一律不运行，不再受信任中心「全部启用」/受信任位置影响
/// - Options.UpdateLinksAtOpen = false：不去取远程模板 / 链接字段（防 SMB 出站 + NTLM 泄露 + 模板注入）
/// - Options.ConfirmConversions = false、Options.SaveInterval = 0（Word）：不弹转换确认框、不写自动恢复
/// - WordBasic.DisableMacros(1)：老版本兜底
/// 所有属性/方法都用 try/catch 包住：WPS 等兼容实现没有的属性直接跳过。
/// </summary>
public static class OfficeComHardening
{
    public const int MsoAutomationSecurityForceDisable = 3;
    public const int MsoTriStateTrue = -1;
    public const int MsoTriStateFalse = 0;

    /// <summary>占位口令：Word 对不需要口令的文档会忽略它；对带口令的文档则直接返回错误而不是弹出输入框。</summary>
    public const string DummyPassword = "landoc-no-password";

    /// <summary>「宏已强制禁用」在 <see cref="Apply"/> 返回列表里的标记。只有设置后读回来确认了才会有。</summary>
    public const string MacroDisableKey = "AutomationSecurity=3";

    /// <summary>设「强制禁用宏」并读回确认。</summary>
    public static bool TryDisableMacros(dynamic instance)
    {
        try
        {
            instance.AutomationSecurity = MsoAutomationSecurityForceDisable;
            try { return (int)instance.AutomationSecurity == MsoAutomationSecurityForceDisable; }
            catch { return false; }
        }
        catch { return false; }
    }

    /// <summary>文字 / 演示类组件必须确认宏已禁用，否则不能向它送任何文档。</summary>
    public static bool MacroDisableConfirmed(IReadOnlyList<string> applied) => applied.Contains(MacroDisableKey);

    /// <returns>成功设置的项（供诊断与测试断言）</returns>
    public static List<string> Apply(dynamic instance, bool presentation = false)
    {
        var applied = new List<string>();
        if (instance is null) return applied;

        // 1) 宏：强制禁用（优先级最高，任何 Open 之前必须先设），设完必须读回来确认。
        //    实测 WPS 演示（KWPP 12.0）：设置不报错，读回来还是 1（启用）。只看有没有异常会被它骗过去，
        //    含宏文档就会以宏启用的状态被打开。
        if (TryDisableMacros(instance)) applied.Add(MacroDisableKey);
        // WordBasic.DisableMacros：Word 2000 时代的旧接口。实测 Word 16 / WPS 12 上都已调不通——只留个记录，不能当兜底。
        try { instance.WordBasic.DisableMacros(1); applied.Add("WordBasic.DisableMacros(1)"); } catch { }

        // 2) 选项：不更新链接、不弹确认框、不写自动恢复（Word）
        try
        {
            dynamic options = instance.Options;
            try { options.UpdateLinksAtOpen = false; applied.Add("Options.UpdateLinksAtOpen=false"); } catch { }
            try { options.ConfirmConversions = false; applied.Add("Options.ConfirmConversions=false"); } catch { }
            try { options.SaveInterval = 0; applied.Add("Options.SaveInterval=0"); } catch { }
            try { options.UpdateLinksOnChange = false; applied.Add("Options.UpdateLinksOnChange=false"); } catch { }
        }
        catch { }

        // 3) 提示框全部静音（Word wdAlertsNone=0；PowerPoint ppAlertsNone=1）
        try { instance.DisplayAlerts = presentation ? 1 : 0; applied.Add("DisplayAlerts=" + (presentation ? 1 : 0)); } catch { }
        return applied;
    }

    /// <summary>Word：Documents.Open 显式关闭所有会弹框/联网/写盘的行为，并传占位口令让受口令保护的文档直接报错而不是弹口令框。</summary>
    public static dynamic OpenWordDocument(dynamic app, string fullPath)
    {
        try
        {
            return app.Documents.Open(
                fullPath,
                ConfirmConversions: false,
                ReadOnly: true,
                AddToRecentFiles: false,
                PasswordDocument: DummyPassword,
                PasswordTemplate: DummyPassword,
                Visible: false,
                OpenAndRepair: false,
                NoEncodingDialog: true);
        }
        catch (Exception ex) when (IsUnknownNamedParameter(ex))
        {
            // WPS 等兼容实现可能不认识部分命名参数 → 退回最小参数集（仍保留只读、不进最近列表）
            return app.Documents.Open(fullPath, ReadOnly: true, AddToRecentFiles: false);
        }
    }

    /// <summary>PowerPoint：Presentations.Open(ReadOnly, Untitled, WithWindow) 用正确的 MsoTriState 值（msoTrue = -1）。</summary>
    public static dynamic OpenPresentation(dynamic app, string fullPath)
    {
        return app.Presentations.Open(fullPath, ReadOnly: MsoTriStateTrue, Untitled: MsoTriStateFalse, WithWindow: MsoTriStateFalse);
    }

    private static readonly HashSet<uint> ServerGoneHResults =
    [
        0x80010108, // RPC_E_DISCONNECTED
        0x80010105, // RPC_E_SERVERFAULT
        0x80010006, // RPC_E_SERVER_DIED
        0x80010007, // RPC_E_SERVER_DIED_DNE
        0x800706BA, // RPC_S_SERVER_UNAVAILABLE
        0x800706BE  // RPC_S_CALL_FAILED
    ];

    /// <summary>COM 调用因服务进程崩溃/断开而失败（而不是文档本身的错误）。</summary>
    public static bool IsServerGone(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is InvalidComObjectException) return true;
            if (e is COMException ce && ServerGoneHResults.Contains((uint)ce.HResult)) return true;
        }
        return false;
    }

    /// <summary>命名参数不被 COM 服务端识别（DISP_E_PARAMNOTFOUND 0x80020004 / DISP_E_UNKNOWNNAME 0x80020006 / DISP_E_BADPARAMNAME 0x80020007）。</summary>
    public static bool IsUnknownNamedParameter(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is COMException ce && ((uint)ce.HResult is 0x80020004u or 0x80020006u or 0x80020007u)) return true;
            if (e is RuntimeBinderException && e.InnerException is null) return true;
        }
        return false;
    }

    /// <summary>Word 对带打开口令的文档返回 5408「密码不正确」。</summary>
    public static bool IsPasswordError(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is COMException ce && ((ushort)(uint)ce.HResult == 5408
                                         || ce.Message.Contains("password", StringComparison.OrdinalIgnoreCase)
                                         || ce.Message.Contains("密码")))
                return true;
        }
        return false;
    }
}

/// <summary>
/// 专用 STA 线程 Office / Acrobat COM 会话池：
/// - 复用同一实例批量处理，免除每篇 5~8 秒进程启动开销
/// - 创建实例后立刻记录「本会话自己启动的进程 PID」（优先 app.Hwnd → GetWindowThreadProcessId；取不到时用创建瞬间的进程差集），
///   超时/释放只结束这些 PID，绝不误关用户在扫描期间自己打开的 Word / PPT / Acrobat（复审第十轮 D-6）
/// - 服务进程崩溃（COMException RPC 断开）→ 会话置失效，下一次调用抛 OfficeComCrashedException 由协调器重建
/// </summary>
/// <summary>
/// 等 COM 调用完成时的判定规则（纯逻辑，便于单测）。每隔 <see cref="StaComSession.PollInterval"/> 评估一次。
///   · 有弹窗、且这一拍 Office 没有在计算 → 卡在弹窗上。口令框算「带口令」；别的弹窗过了宽限期就判卡住，不再干等满超时。
///     （Word / WPS 打开大文件时的进度框也是弹窗，但那时 CPU 在走，所以不误判。）
///   · 到了超时：CPU 还在走 → 文档确实大，继续等到硬上限；CPU 没走 → 就是卡住了。
///   · 硬上限到了还在算 → 放弃，原因写明是文档太大。
/// </summary>
public sealed class ComWaitPolicy
{
    public static readonly TimeSpan DialogGrace = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan HardCap = TimeSpan.FromMinutes(10);
    /// <summary>超时不短于这个值的调用才算「文档转换」，才享受「还在算就延长」。</summary>
    public static readonly TimeSpan MinTimeoutToExtend = TimeSpan.FromSeconds(30);

    public enum Outcome { KeepWaiting, PasswordDialog, StuckDialog, Timeout, HardCapReached }

    public sealed record Verdict(Outcome Outcome, string Message);

    private static readonly string[] PasswordHints = ["密码", "口令", "password", "受保护"];

    public Verdict Evaluate(TimeSpan timeout, TimeSpan elapsed, bool busy, string? dialogTitle)
    {
        if (dialogTitle is not null && !busy && elapsed >= DialogGrace)
        {
            if (IsPasswordTitle(dialogTitle))
                return new Verdict(Outcome.PasswordDialog, "文档带有打开口令（检测到密码输入框）");
            string shown = dialogTitle.Trim();
            if (shown.Length == 0) shown = "无标题";
            if (shown.Length > 60) shown = shown[..60] + "…";
            return new Verdict(Outcome.StuckDialog, $"Office 卡在弹窗上（窗口标题「{shown}」）");
        }
        if (elapsed < timeout)
            return new Verdict(Outcome.KeepWaiting, "");
        // 「还在算就延长」只给文档转换用（超时至少 30 秒的调用）；退出 Office 之类的短等待到点就算了
        bool extendable = timeout >= MinTimeoutToExtend;
        if (busy && extendable && elapsed < HardCap)
            return new Verdict(Outcome.KeepWaiting, "");
        if (busy && extendable)
            return new Verdict(Outcome.HardCapReached, $"文档很大，Office 一直在计算，但 {HardCap.TotalMinutes:F0} 分钟内仍没处理完");
        return new Verdict(Outcome.Timeout, $"{timeout.TotalSeconds:F0} 秒内没有处理完（Office " + (busy ? "仍在计算" : "没有在计算") + "）");
    }

    public static bool IsPasswordTitle(string title)
        => PasswordHints.Any(h => title.Contains(h, StringComparison.OrdinalIgnoreCase));
}

public sealed class StaComSession : IDisposable
{
    /// <summary>等待 COM 调用时的巡检间隔。</summary>
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);

    private static readonly Regex AsciiStart = new(@"^[A-Za-z0-9]", RegexOptions.Compiled);
    private static readonly Regex AsciiEnd = new(@"[A-Za-z0-9]$", RegexOptions.Compiled);
    private static readonly string[] PasswordDialogHints = ["密码", "口令", "password", "受保护"];

    private readonly string[] _progIds;
    private readonly string[] _processNames;
    private readonly Func<string, object?>? _instanceFactory;   // 测试缝：不启动真实 Office 也能走「选组件」的逻辑
    private readonly BlockingCollection<Action> _jobs = new();
    private readonly Thread _staThread;
    private readonly HashSet<int> _baselinePids;
    private volatile HashSet<int> _ownedPids = [];
    private dynamic? _app;
    private volatile bool _dead;
    // 实例所在的进程与主窗口：不管这个进程是不是本会话启动的，都要能观察它在干什么（算力、弹窗）
    private volatile int _instancePid;
    private long _instanceMainHwnd;
    private Dictionary<int, TimeSpan> _lastCpuSample = [];
    public int ProcessedCount { get; private set; }
    /// <summary>最终在用的组件（ProgID）。确认不了宏禁用的那个会被换掉。</summary>
    public string? ActiveProgId { get; private set; }
    /// <summary>文字 / 演示类会话：所用组件是否已确认「宏强制禁用」生效。</summary>
    public bool MacroDisableConfirmed { get; private set; }
    /// <summary>候选组件清单（保持 WPS 优先顺序；供单篇切换备选组件的决策用）。</summary>
    public IReadOnlyList<string> ProgIds => _progIds;
    /// <summary>本会话已尝试过的组件（供单篇切换备选组件的决策用）。</summary>
    public IReadOnlyCollection<string> TriedProgIds => _triedProgIds;
    /// <summary>本会话已经尝试过创建的组件（创建失败 / 宏闸拒绝都算）：备选组件决策绝不再选它们。</summary>
    private readonly HashSet<string> _triedProgIds = new(StringComparer.OrdinalIgnoreCase);

    public StaComSession(string[] progIds, string[] processNames)
    {
        _progIds = progIds;
        _processNames = processNames;
        _baselinePids = CaptureProcessIds(_processNames);
        _staThread = new Thread(StaLoop)
        {
            IsBackground = true,
            Name = $"landoc-sta-{processNames.FirstOrDefault() ?? "com"}"
        };
        _staThread.SetApartmentState(ApartmentState.STA);
        _staThread.Start();
    }

    /// <summary>\u7528\u6307\u5b9a\u7684\u5de5\u5382\u521b\u5efa COM \u5b9e\u4f8b\uff08\u6d4b\u8bd5\u7528\uff1a\u4e0d\u542f\u52a8\u771f\u5b9e Office \u4e5f\u80fd\u9a8c\u8bc1\u300c\u6362\u7ec4\u4ef6\u300d\u7684\u903b\u8f91\uff09\u3002</summary>
    public StaComSession(string[] progIds, string[] processNames, Func<string, object?> instanceFactory)
        : this(progIds, processNames)
    {
        _instanceFactory = instanceFactory;
    }

    /// <summary>本会话自己启动、有权结束的进程 PID（供诊断/测试）。</summary>
    public IReadOnlyCollection<int> OwnedProcessIds => _ownedPids;

    /// <summary>会话是否已失效（服务崩溃/超时），需要重建。</summary>
    public bool IsDead => _dead;

    private void StaLoop()
    {
        try
        {
            foreach (var job in _jobs.GetConsumingEnumerable())
            {
                job();
            }
        }
        catch { }
    }

    private bool IsPresentation => _progIds.Any(p =>
        p.Contains("PowerPoint", StringComparison.OrdinalIgnoreCase)
        || p.StartsWith("KWPP", StringComparison.OrdinalIgnoreCase)
        || p.StartsWith("WPP", StringComparison.OrdinalIgnoreCase));

    private dynamic EnsureApp()
    {
        if (_app is not null) return _app;
        Exception? lastErr = null;
        var rejected = new List<string>();
        foreach (var progId in _progIds)
        {
            _triedProgIds.Add(progId);
            var comType = Type.GetTypeFromProgID(progId, throwOnError: false);
            if (comType is null && _instanceFactory is null) continue;
            // v1.3.2 #4：只注册了 CLSID、没装程序的「空壳 ProgID」（如卸掉 WPS 文字后残留的 KWPS.Application）
            // 直接跳过，不再每次白撞 Activator.CreateInstance。_instanceFactory 的测试路径不受注册表影响。
            if (_instanceFactory is null && !ComProgIdRegistry.HasServerRegistration(progId))
                continue;
            // P3-10：每个 ProgID 只试一次。原来写的是 for (attempt < 2)，但循环体里每条路径都是
            // break（创建失败 / 宏禁用确认不了）或 return（成功），attempt++ 永远执行不到 → CS0162。
            dynamic instance;
            try
            {
                instance = _instanceFactory is not null
                    ? _instanceFactory(progId) ?? throw new InvalidOperationException("instance factory returned null")
                    : Activator.CreateInstance(comType!)!;
            }
            catch (Exception ex)
            {
                lastErr = ex;
                continue;   // 这个组件创建不出来，换下一个
            }
            try { instance.Visible = false; } catch { }
            try { instance.Hide(); } catch { }

            // 安全加固必须在任何 Open 之前完成（宏禁用、不更新链接、不弹框）
            var applied = OfficeComHardening.Apply(instance, IsPresentation);
            if (NeedsMacroDisable && !OfficeComHardening.MacroDisableConfirmed(applied))
            {
                // 这个组件设不上「强制禁用宏」（实测 WPS 演示：设置不报错，读回来还是启用）。
                // 往它手里送文档，含宏的就会执行宏。换下一个组件；都换不到就不打开任何文档。
                rejected.Add(progId);
                DiscardFreshInstance(instance);
                continue;
            }
            _app = instance;
            ActiveProgId = progId;
            MacroDisableConfirmed = OfficeComHardening.MacroDisableConfirmed(applied);
            if (TryGetInstanceWindow(instance, out long hwnd, out int instancePid))
            {
                _instanceMainHwnd = hwnd;
                _instancePid = instancePid;
            }
            _ownedPids = ComputeOwnedProcessIds(instance);
            return _app;
        }
        if (rejected.Count > 0 && _app is null)
        {
            // fail-closed：没有一个文字 / 演示组件能确认宏已禁用。宁可这类文档不入库，也不冒执行宏的险。
            _dead = true;
            throw new ConverterUnavailableException(MacroGuardUnavailablePrefix +
                "本机的 WPS / Office 组件设不上「强制禁用宏」（设置后读回来仍是启用），为避免打开文档时执行宏，这类文档暂不入库" +
                (rejected.Count < _progIds.Length ? "" : "；安装 Microsoft Office 后会自动改用它"));
        }
        throw new ConverterUnavailableException($"本机未找到可用的 COM 组件 ({string.Join("/", _progIds)}): {lastErr?.Message}");
    }

    /// <summary>失败清单里的原因码：文字 / 演示组件确认不了宏禁用（前端据此显示中文说明）。</summary>
    public const string MacroGuardUnavailablePrefix = "macro_guard_unavailable: ";

    /// <summary>
    /// 刚创建、还没开始用的实例：自己启动的空白实例收掉。只结束「创建瞬间新增」的进程；
    /// 附着在用户已开的 WPS / Word 窗口上的不碰（ComputeOwnedProcessIds 对这种情况返回空）。
    /// </summary>
    private void DiscardFreshInstance(dynamic instance)
    {
        try
        {
            var owned = ComputeOwnedProcessIds(instance);
            if (owned.Count > 0)
            {
                try { instance.Quit(); } catch { }
                TerminateOwnedProcesses(owned);
            }
        }
        catch { }
        _ownedPids = [];
        _app = instance;
        ReleaseApp();
    }

    /// <summary>文字 / 演示类文档才需要宏禁用；PDF 阅读器（Acrobat）没有这个概念。</summary>
    private bool NeedsMacroDisable => IsPresentation || _progIds.Any(p =>
        p.Contains("Word", StringComparison.OrdinalIgnoreCase) || p.StartsWith("KWPS", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// 归属判定：只认「创建实例瞬间新增」且「正是该实例窗口所属」的进程。
    /// 若 Hwnd 指向的进程在基线里已存在（WPS 单进程多标签：CreateInstance 附着到用户已开的 wps.exe）→ 不拥有任何进程，绝不 Quit/Kill。
    /// </summary>
    private HashSet<int> ComputeOwnedProcessIds(object instance)
    {
        var spawned = CaptureProcessIds(_processNames).Except(_baselinePids).ToHashSet();
        if (TryGetWindowProcessId(instance, out int hwndPid))
            return spawned.Contains(hwndPid) ? [hwndPid] : [];
        return spawned;
    }

    private static bool TryGetWindowProcessId(object instance, out int pid)
        => TryGetInstanceWindow(instance, out _, out pid);

    private static bool TryGetInstanceWindow(object instance, out long hwnd, out int pid)
    {
        hwnd = 0;
        pid = 0;
        try
        {
            dynamic app = instance;
            long hwndValue;
            try { hwndValue = (long)app.Hwnd; }
            catch { hwndValue = (long)app.HWND; }
            if (hwndValue == 0) return false;
            GetWindowThreadProcessId(new IntPtr(hwndValue), out uint p);
            if (p == 0) return false;
            hwnd = hwndValue;
            pid = (int)p;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void ReleaseApp()
    {
        var app = _app;
        _app = null;
        if (app is null) return;
        try
        {
            if (Marshal.IsComObject(app)) Marshal.ReleaseComObject(app);
        }
        catch { }
    }

    public T Invoke<T>(Func<dynamic, T> action, TimeSpan timeout) => Invoke<T>(action, timeout, CancellationToken.None);

    /// <param name="ct">「停止扫描」：等待期间取消 → 不再等这篇（COM 调用本身无法中断，会话连同自己启动的进程一起作废）。</param>
    public T Invoke<T>(Func<dynamic, T> action, TimeSpan timeout, CancellationToken ct)
    {
        if (_dead)
            throw new OfficeComCrashedException("COM 会话已失效，需重建");

        T? result = default;
        Exception? error = null;
        // P2-12：等待信号改用 TaskCompletionSource（无需 Dispose）。旧实现的 ManualResetEventSlim 是 using 释放：
        // 调用方超时 / 取消返回后事件被释放，而后台 STA 线程晚一步完成调 done.Set() 时直接抛
        // ObjectDisposedException（在 STA 线程上的未处理异常，可能把整个进程拖垮）。
        // TCS 用 TrySetResult：超时返回后的迟到完成只是被忽略，绝不抛。RunContinuationsAsynchronously
        // 让完成回调不占用 STA 线程本身。
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        _jobs.Add(() =>
        {
            try
            {
                var app = EnsureApp();
                var r = action(app);
                result = r;                 // 先写结果再发完成信号（TCS 完成建立 happens-before）
                done.TrySetResult(true);
            }
            catch (Exception ex)
            {
                if (OfficeComHardening.IsServerGone(ex))
                {
                    // Office 进程崩溃/断开：会话作废，下一次调用由协调器重建，而不是整轮后续全部 RPC 失败
                    _dead = true;
                    ReleaseApp();
                    error = new OfficeComCrashedException($"Office 服务进程已断开：{ex.Message}", ex);
                }
                else
                {
                    error = ex;
                }
                done.TrySetResult(true);   // 异常也走 TrySetResult：任务永不 fault，等待方读 error 变量
            }
        });

        ProcessedCount++;

        // 带巡检的等待：每 2 秒看一眼 Office 进程在干什么（算力有没有在走、有没有弹窗），而不是只数够不够 timeout。
        // 此前只数时间：卡在弹窗上的文档要白等满 120 秒；文档确实大、还在计算的到 120 秒又被一刀切。
        var policy = new ComWaitPolicy();
        var clock = Stopwatch.StartNew();
        _lastCpuSample = [];
        bool finished;
        bool cancelled = false;
        var verdict = new ComWaitPolicy.Verdict(ComWaitPolicy.Outcome.Timeout, "");
        while (true)
        {
            // Task.Wait(int, CancellationToken)：完成返回 true；取消抛 OperationCanceledException ——
            // 与旧 ManualResetEventSlim.Wait(interval, ct) 语义一致，但没有「Dispose 后 Set 抛异常」的问题。
            try { finished = done.Task.Wait(PollInterval, ct); }
            catch (OperationCanceledException) { finished = false; cancelled = true; break; }
            if (finished) break;

            verdict = policy.Evaluate(timeout, clock.Elapsed, IsOfficeBusy(), FindBlockingDialogTitle());
            if (verdict.Outcome == ComWaitPolicy.Outcome.KeepWaiting) continue;
            break;
        }

        if (!finished)
        {
            var owned = _ownedPids;
            // 「停止扫描」的旧路径：只看得到自己启动的进程里的口令框
            bool hasPwdBox = cancelled ? DetectModalPasswordDialog(owned) : verdict.Outcome == ComWaitPolicy.Outcome.PasswordDialog;
            TerminateOwnedProcesses(owned);
            _dead = true;
            // P2-13：超时 / 取消是在**调用方线程**（MTA）上走到这里的，而 ReleaseComObject 必须回 STA 线程做：
            // COM 的引用计数是进程级的，但在错误的套间里 Release 会让代理与真实对象配对错位，
            // 严重时表现为 RPC_E_WRONG_THREAD 甚至把 Office 进程拖死。
            // 这里改成「投递一个收尾任务给 STA 线程」，由它自己 ReleaseApp()；
            // 若 STA 线程正卡在那个超时的 COM 调用里，任务会等它返回后再执行（那时才真正安全）。
            // 注意不要在这里把 _app 置空：ReleaseApp 是在 STA 线程里读 _app 再释放的，
            // 提前置空等于把 COM 对象直接丢掉（泄漏），而不是释放。
            // _dead 已经为 true，后续 Invoke 会在第一行就抛「会话已失效」，不会有新对象被挂上来。
            try { _jobs.Add(ReleaseApp); } catch { /* 队列已关闭（正在 Dispose）：交给 Dispose 兜底 */ }
            if (cancelled)
                throw new OperationCanceledException("用户停止扫描，已放弃当前文档的 COM 转换", ct);
            if (hasPwdBox)
                throw new PasswordProtectedDocumentException("文档带有打开口令（检测到密码输入框）");

            // 实例不是本会话启动的（附着在用户已打开的 WPS / Word 上）：结束不了它，后面的文档也会一个个卡满超时
            bool attachedToUserWindow = owned.Count == 0;
            if (verdict.Outcome is ComWaitPolicy.Outcome.StuckDialog or ComWaitPolicy.Outcome.Timeout)
            {
                if (attachedToUserWindow)
                    throw new OfficeComStuckException(
                        "office_stuck: " + verdict.Message + "。这个 WPS/Word 窗口不是本程序启动的，没法强制结束，" +
                        "本轮其余需要 Office 的文档先跳过——请关掉那个窗口后点「立即扫描更新索引」");
                throw new DocumentConversionTimeoutException(verdict.Message + "，已结束这个 Office 进程");
            }
            throw new DocumentConversionTimeoutException(verdict.Message + (attachedToUserWindow ? "" : "，已结束这个 Office 进程"));
        }

        if (error is not null)
            throw error;

        return result!;
    }

    /// <summary>要观察的进程：本会话启动的 + 实例所在的（可能重合，也可能实例在用户已开的进程里）。</summary>
    private HashSet<int> WatchedPids()
    {
        var set = new HashSet<int>(_ownedPids);
        if (_instancePid > 0) set.Add(_instancePid);
        return set;
    }

    /// <summary>这一巡检间隔里 Office 进程有没有在算（CPU 时间增加了）。取不到进程就当作没在算。</summary>
    private bool IsOfficeBusy()
    {
        var pids = WatchedPids();
        if (pids.Count == 0) return false;
        var now = new Dictionary<int, TimeSpan>();
        TimeSpan advanced = TimeSpan.Zero;
        foreach (var pid in pids)
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
                now[pid] = proc.TotalProcessorTime;
            }
            catch { continue; }
            if (_lastCpuSample.TryGetValue(pid, out var last))
                advanced += now[pid] - last;
        }
        _lastCpuSample = now;
        return advanced.TotalMilliseconds >= 40;   // 2 秒里至少算了 40 毫秒
    }

    /// <summary>
    /// 找 Office 进程上「挡事的窗口」：可见的顶层窗口、不是主窗口，并且是标准对话框类 / Office 自己的对话框类，
    /// 或者标题里有口令字样。返回它的标题；没有则返回 null。宿主窗口隐藏着的时候，任何可见顶层窗口都算。
    /// </summary>
    private string? FindBlockingDialogTitle()
    {
        var pids = WatchedPids();
        if (pids.Count == 0) return null;
        string? found = null;
        try
        {
            var main = new IntPtr(_instanceMainHwnd);
            // 自己启动的 Word / WPS 实例都是 Visible=false：它冒出可见窗口就说明有弹窗。
            // 必须拿得到主窗口句柄才能这么判——Acrobat 的 COM 对象没有句柄，它的主窗口本来就一直可见，不能当成弹窗。
            bool hostHidden = _ownedPids.Count > 0 && _instanceMainHwnd != 0;
            EnumWindows((hwnd, _) =>
            {
                if (main != IntPtr.Zero && hwnd == main) return true;
                GetWindowThreadProcessId(hwnd, out uint pid);
                if (!pids.Contains((int)pid)) return true;
                if (!IsWindowVisible(hwnd)) return true;

                var clsBuf = new StringBuilder(64);
                GetClassName(hwnd, clsBuf, clsBuf.Capacity);
                var titleBuf = new StringBuilder(256);
                GetWindowText(hwnd, titleBuf, titleBuf.Capacity);
                var cls = clsBuf.ToString();
                var title = titleBuf.ToString();

                if (ComWaitPolicy.IsPasswordTitle(title) || hostHidden ||
                    cls is "#32770" or "NUIDialog" or "bosa_sdm_msword" or "bosa_sdm_sdm" || cls.StartsWith("bosa_sdm", StringComparison.Ordinal))
                {
                    found = title;
                    return false;
                }
                return true;
            }, IntPtr.Zero);
        }
        catch { }
        return found;
    }

    public string ExtractWordFlatOpcXml(string fullPath, TimeSpan timeout, CancellationToken ct = default)
    {
        var xml = Invoke<string>(app =>
        {
            dynamic? doc = null;
            try
            {
                // P2-13：附着在用户已打开的 Word 上时，「宏已强制禁用」是创建会话那一刻的状态。
                // 用户中途在「信任中心」里改回启用、或 WPS 自己重置了 AutomationSecurity，
                // 我们后面每一个 Open 都会以「宏启用」状态打开文档。所以每次 Open 前都复核一遍，
                // 复核不通过就直接放弃这篇（fail-closed），而不是照常打开。
                if (NeedsMacroDisable && !OfficeComHardening.TryDisableMacros(app))
                    throw new ConverterUnavailableException(MacroGuardUnavailablePrefix +
                        "打开文档前复核「强制禁用宏」失败（本机组件把设置重置了），这类文档暂不入库");
                try
                {
                    doc = OfficeComHardening.OpenWordDocument(app, fullPath);
                }
                catch (Exception ex) when (OfficeComHardening.IsPasswordError(ex))
                {
                    throw new PasswordProtectedDocumentException("文档带有打开口令");
                }
                if (doc is null)
                    throw new PasswordProtectedDocumentException("无法打开文档（可能受口令保护）");
                return (string)doc.Content.WordOpenXML;
            }
            finally
            {
                if (doc is not null)
                {
                    try { doc.Close(false); } catch { }
                }
            }
        }, timeout, ct);

        if (string.IsNullOrWhiteSpace(xml) || !xml.Contains("<pkg:package", StringComparison.Ordinal))
            throw new ConverterUnavailableException("WordOpenXML 未返回有效 Flat OPC 内容");

        return xml;
    }

    public string ExtractPresentationMarkdown(string fullPath, TimeSpan timeout, CancellationToken ct = default)
    {
        return Invoke<string>(app =>
        {
            dynamic? pres = null;
            try
            {
                // P2-13：与 Word 同理 —— 每次 Open 前复核宏禁用，复核失败就不打开
                if (NeedsMacroDisable && !OfficeComHardening.TryDisableMacros(app))
                    throw new ConverterUnavailableException(MacroGuardUnavailablePrefix +
                        "打开演示文稿前复核「强制禁用宏」失败（本机组件把设置重置了），这类文档暂不入库");
                try
                {
                    pres = OfficeComHardening.OpenPresentation(app, fullPath);
                }
                catch (Exception ex) when (OfficeComHardening.IsPasswordError(ex))
                {
                    throw new PasswordProtectedDocumentException("演示文稿带有打开口令");
                }
                catch (Exception ex) when (OfficeComHardening.IsUnknownNamedParameter(ex))
                {
                    pres = app.Presentations.Open(fullPath, ReadOnly: true);
                }

                if (pres is null)
                    throw new PasswordProtectedDocumentException("无法打开演示文稿");

                var blocks = new List<string>();
                int slideCount = (int)pres.Slides.Count;
                for (int i = 1; i <= slideCount; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    blocks.Add($"## 第 {i} 页");
                    dynamic slide = pres.Slides.Item(i);
                    int shapeCount = (int)slide.Shapes.Count;
                    for (int j = 1; j <= shapeCount; j++)
                    {
                        dynamic shape = slide.Shapes.Item(j);
                        try
                        {
                            bool hasTable = false;
                            try { hasTable = (int)shape.HasTable != 0; } catch { }
                            if (hasTable)
                            {
                                dynamic table = shape.Table;
                                int rCount = (int)table.Rows.Count;
                                int cCount = (int)table.Columns.Count;
                                var rows = new List<List<string>>();
                                for (int r = 1; r <= rCount; r++)
                                {
                                    var cells = new List<string>();
                                    for (int c = 1; c <= cCount; c++)
                                    {
                                        string val = "";
                                        try { val = (string)table.Cell(r, c).Shape.TextFrame.TextRange.Text; } catch { }
                                        cells.Add((val ?? "").Replace("\r", " ").Replace("\n", " ").Replace("|", "\\|").Trim());
                                    }
                                    rows.Add(cells);
                                }
                                var gfm = OpenXmlConverters.FormatGfmTable(rows);
                                if (!string.IsNullOrEmpty(gfm)) blocks.Add(gfm);
                                continue;
                            }

                            bool hasText = false;
                            try { hasText = (int)shape.HasTextFrame != 0 && (int)shape.TextFrame.HasText != 0; } catch { }
                            if (hasText)
                            {
                                string txt = ((string)shape.TextFrame.TextRange.Text ?? "").Trim();
                                if (!string.IsNullOrEmpty(txt))
                                    blocks.Add(txt);
                            }
                        }
                        catch { }
                    }
                }
                return string.Join("\n\n", blocks);
            }
            finally
            {
                // 严格关闭当前打开的演示文稿，杜绝内存驻留与句柄泄漏
                if (pres is not null)
                {
                    try { pres.Close(); } catch { }
                }
            }
        }, timeout, ct);
    }

    public string ExtractAcrobatPdfText(string fullPath, TimeSpan timeout, CancellationToken ct = default)
    {
        return Invoke<string>(_ =>
        {
            var pdType = Type.GetTypeFromProgID("AcroExch.PDDoc", throwOnError: true)!;
            var rectType = Type.GetTypeFromProgID("AcroExch.Rect", throwOnError: true)!;
            dynamic? pd = null;
            try
            {
                pd = Activator.CreateInstance(pdType)!;
                bool opened = (bool)pd.Open(fullPath);
                if (!opened)
                    throw new InvalidOperationException("Acrobat 无法打开该 PDF 文档");

                int numPages = (int)pd.GetNumPages();
                // P2-13：页数上限与 Pdfium / PdfPig 保持一致。Acrobat 的 COM 每页要 AcquirePage + CreateTextSelect
                // 两次跨进程往返，几千页的 PDF 会把整轮扫描卡在 10 分钟硬上限上，还一直占着 Acrobat 实例。
                if (numPages > PdfAndOcrEngine.MaxPdfPages)
                    throw new DocumentConversionTimeoutException(
                        $"PDF 共 {numPages} 页，超过上限 {PdfAndOcrEngine.MaxPdfPages} 页，跳过 Acrobat 抽取");
                var pageTexts = new List<string>(Math.Min(numPages, 256));
                for (int p = 0; p < numPages; p++)
                {
                    ct.ThrowIfCancellationRequested();
                    dynamic? page = null;
                    dynamic? rect = null;
                    dynamic? sel = null;
                    short width = 0, height = 0;
                    try
                    {
                        page = pd.AcquirePage(p);
                        dynamic sz = page.GetSize();
                        width = (short)sz.x;
                        height = (short)sz.y;

                        rect = Activator.CreateInstance(rectType)!;
                        rect.Left = (short)0;
                        rect.Right = width;
                        rect.Bottom = (short)0;
                        rect.Top = height;

                        sel = pd.CreateTextSelect(p, rect);
                        if (sel is null) continue;
                        int tokenCount = (int)sel.GetNumText();
                        var tokens = new List<string>(tokenCount);
                        for (int t = 0; t < tokenCount; t++)
                            tokens.Add((string)sel.GetText(t) ?? "");

                        var joined = JoinAcrobatTokens(tokens);
                        if (!string.IsNullOrWhiteSpace(joined))
                            pageTexts.Add(joined);
                    }
                    finally
                    {
                        // 页对象 / Rect / TextSelect 都要在每页结束前释放：
                        // 以前 rect / sel 从不释放，几千页下来就是几千个挂在进程里的 COM 对象，
                        // 表现为「转换越跑越慢、最后 Acrobat 直接无响应」。
                        if (sel is not null)
                        {
                            try { Marshal.FinalReleaseComObject(sel); } catch { }
                        }
                        if (rect is not null)
                        {
                            try { Marshal.FinalReleaseComObject(rect); } catch { }
                        }
                        if (page is not null)
                        {
                            try { Marshal.FinalReleaseComObject(page); } catch { }
                        }
                    }
                }

                return string.Join("\n\n", pageTexts);
            }
            finally
            {
                if (pd is not null)
                {
                    try { pd.Close(); } catch { }
                }
            }
        }, timeout, ct);
    }

    /// <summary>拼接 Acrobat 单字碎片：中文间不插空格、ASCII 单词间补空格（继承实测规则）</summary>
    public static string JoinAcrobatTokens(IEnumerable<string> tokens)
    {
        var sb = new StringBuilder();
        bool prevAscii = false;
        foreach (var raw in tokens)
        {
            if (string.IsNullOrEmpty(raw)) continue;
            var piece = raw.Replace("\r\n", "\n").Replace('\r', '\n');
            if (string.IsNullOrWhiteSpace(piece))
            {
                if (piece.Contains('\n') && sb.Length > 0 && sb[^1] != '\n')
                    sb.Append('\n');
                continue;
            }
            piece = piece.Replace('\n', ' ');
            bool startsAscii = AsciiStart.IsMatch(piece);
            if (sb.Length > 0 && sb[^1] != '\n' && prevAscii && startsAscii)
                sb.Append(' ');
            sb.Append(piece);
            prevAscii = AsciiEnd.IsMatch(piece);
        }
        return sb.ToString();
    }

    public void Dispose()
    {
        var owned = _ownedPids;
        // 只有当本会话确实启动了新的独立进程时才调 Quit / Exit，绝不误关用户正打开的窗口！
        if (!_dead && _app is not null && owned.Count > 0)
        {
            try
            {
                Invoke<int>(app =>
                {
                    try { app.Quit(); } catch { try { app.Exit(); } catch { } }
                    return 0;
                }, TimeSpan.FromSeconds(5));
            }
            catch { }
        }

        _jobs.CompleteAdding();
        _staThread.Join(TimeSpan.FromSeconds(3));

        // P2-13：前面超时路径把 ReleaseApp 投递到了 STA 队列；若 STA 线程仍卡在 COM 调用里、
        // 3 秒内没排到那个任务，这里必须在 STA 上补一次释放 —— 但绝不能在 MTA 线程直接 ReleaseComObject。
        // 做法：直接丢弃引用（_dead 已保证不再有调用），进程会在整个转换器被回收时一并消失；
        // 只有在确认 STA 已停（Join 返回 true）且队列已清空时才由这边置空。
        if (_app is not null && !_staThread.IsAlive)
            _app = null;

        if (owned.Count > 0)
        {
            for (int i = 0; i < 4; i++)
            {
                var remaining = CaptureProcessIds(_processNames).Intersect(owned).ToHashSet();
                if (remaining.Count == 0) break;
                Thread.Sleep(350);
            }
            TerminateOwnedProcesses(CaptureProcessIds(_processNames).Intersect(owned).ToHashSet());
        }
    }

    private static HashSet<int> CaptureProcessIds(string[] names)
    {
        var set = new HashSet<int>();
        foreach (var name in names)
        {
            try
            {
                var cleanName = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
                foreach (var proc in Process.GetProcessesByName(cleanName))
                {
                    set.Add(proc.Id);
                    proc.Dispose();
                }
            }
            catch { }
        }
        return set;
    }

    /// <summary>结束进程前再核对一次进程名，防 PID 复用误杀。</summary>
    private void TerminateOwnedProcesses(HashSet<int> pids)
    {
        foreach (var pid in pids)
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
                bool nameMatches = _processNames.Any(n =>
                    proc.ProcessName.Equals(n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? n[..^4] : n, StringComparison.OrdinalIgnoreCase));
                if (!nameMatches) continue;
                proc.Kill(entireProcessTree: true);
            }
            catch { }
        }
    }

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    private static bool DetectModalPasswordDialog(HashSet<int> targetPids)
    {
        if (targetPids.Count == 0) return false;
        bool hit = false;
        try
        {
            EnumWindows((hwnd, _) =>
            {
                GetWindowThreadProcessId(hwnd, out uint pid);
                if (!targetPids.Contains((int)pid)) return true;

                var clsBuf = new StringBuilder(64);
                GetClassName(hwnd, clsBuf, clsBuf.Capacity);
                var titleBuf = new StringBuilder(256);
                GetWindowText(hwnd, titleBuf, titleBuf.Capacity);
                var cls = clsBuf.ToString();
                var title = titleBuf.ToString();

                if (cls == "#32770" || PasswordDialogHints.Any(h => title.Contains(h, StringComparison.OrdinalIgnoreCase)))
                {
                    hit = true;
                    return false;
                }
                return true;
            }, IntPtr.Zero);
        }
        catch { }
        return hit;
    }
}
