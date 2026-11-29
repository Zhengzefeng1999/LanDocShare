using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.CSharp.RuntimeBinder;

namespace LanDocShare.Converters;

public sealed class ConverterUnavailableException(string message) : Exception(message);
public sealed class DocumentConversionTimeoutException(string message) : Exception(message);
public sealed class PasswordProtectedDocumentException(string message) : Exception(message);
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

    /// <returns>成功设置的项（供诊断与测试断言）</returns>
    public static List<string> Apply(dynamic instance, bool presentation = false)
    {
        var applied = new List<string>();
        if (instance is null) return applied;

        // 1) 宏：强制禁用（优先级最高，任何 Open 之前必须先设）
        try { instance.AutomationSecurity = MsoAutomationSecurityForceDisable; applied.Add("AutomationSecurity=3"); } catch { }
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
public sealed class StaComSession : IDisposable
{
    private static readonly Regex AsciiStart = new(@"^[A-Za-z0-9]", RegexOptions.Compiled);
    private static readonly Regex AsciiEnd = new(@"[A-Za-z0-9]$", RegexOptions.Compiled);
    private static readonly string[] PasswordDialogHints = ["密码", "口令", "password", "受保护"];

    private readonly string[] _progIds;
    private readonly string[] _processNames;
    private readonly BlockingCollection<Action> _jobs = new();
    private readonly Thread _staThread;
    private readonly HashSet<int> _baselinePids;
    private volatile HashSet<int> _ownedPids = [];
    private dynamic? _app;
    private volatile bool _dead;
    public int ProcessedCount { get; private set; }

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
        foreach (var progId in _progIds)
        {
            var comType = Type.GetTypeFromProgID(progId, throwOnError: false);
            if (comType is null) continue;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    dynamic instance = Activator.CreateInstance(comType)!;
                    try { instance.Visible = false; } catch { }
                    try { instance.Hide(); } catch { }
                    // 安全加固必须在任何 Open 之前完成（宏禁用、不更新链接、不弹框）
                    OfficeComHardening.Apply(instance, IsPresentation);
                    _app = instance;
                    _ownedPids = ComputeOwnedProcessIds(instance);
                    return _app;
                }
                catch (Exception ex)
                {
                    lastErr = ex;
                    ReleaseApp();
                    if (attempt == 0) Thread.Sleep(800);
                }
            }
        }
        throw new ConverterUnavailableException($"本机未找到可用的 COM 组件 ({string.Join("/", _progIds)}): {lastErr?.Message}");
    }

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
    {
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
        using var done = new ManualResetEventSlim(false);

        _jobs.Add(() =>
        {
            try
            {
                var app = EnsureApp();
                result = action(app);
            }
            catch (Exception ex)
            {
                error = ex;
                if (OfficeComHardening.IsServerGone(ex))
                {
                    // Office 进程崩溃/断开：会话作废，下一次调用由协调器重建，而不是整轮后续全部 RPC 失败
                    _dead = true;
                    ReleaseApp();
                    error = new OfficeComCrashedException($"Office 服务进程已断开：{ex.Message}", ex);
                }
            }
            finally
            {
                done.Set();
            }
        });

        ProcessedCount++;
        bool finished;
        try
        {
            finished = done.Wait(timeout, ct);
        }
        catch (OperationCanceledException)
        {
            finished = false;
        }

        if (!finished)
        {
            bool cancelled = ct.IsCancellationRequested;
            var owned = _ownedPids;
            bool hasPwdBox = DetectModalPasswordDialog(owned);
            TerminateOwnedProcesses(owned);
            _dead = true;
            ReleaseApp();
            if (cancelled)
                throw new OperationCanceledException("用户停止扫描，已放弃当前文档的 COM 转换", ct);
            if (hasPwdBox)
                throw new PasswordProtectedDocumentException("文档带有打开口令（检测到密码输入框）");
            throw new DocumentConversionTimeoutException($"单篇转换超过 {timeout.TotalSeconds:F0} 秒未完成");
        }

        if (error is not null)
            throw error;

        return result!;
    }

    public string ExtractWordFlatOpcXml(string fullPath, TimeSpan timeout, CancellationToken ct = default)
    {
        var xml = Invoke<string>(app =>
        {
            dynamic? doc = null;
            try
            {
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
                var pageTexts = new List<string>(numPages);
                for (int p = 0; p < numPages; p++)
                {
                    ct.ThrowIfCancellationRequested();
                    dynamic? page = null;
                    short width = 0, height = 0;
                    try
                    {
                        page = pd.AcquirePage(p);
                        dynamic sz = page.GetSize();
                        width = (short)sz.x;
                        height = (short)sz.y;
                    }
                    finally
                    {
                        if (page is not null)
                        {
                            try { Marshal.FinalReleaseComObject(page); } catch { }
                        }
                    }

                    dynamic rect = Activator.CreateInstance(rectType)!;
                    rect.Left = (short)0;
                    rect.Right = width;
                    rect.Bottom = (short)0;
                    rect.Top = height;

                    dynamic? sel = pd.CreateTextSelect(p, rect);
                    if (sel is null) continue;
                    int tokenCount = (int)sel.GetNumText();
                    var tokens = new List<string>(tokenCount);
                    for (int t = 0; t < tokenCount; t++)
                        tokens.Add((string)sel.GetText(t) ?? "");

                    var joined = JoinAcrobatTokens(tokens);
                    if (!string.IsNullOrWhiteSpace(joined))
                        pageTexts.Add(joined);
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
