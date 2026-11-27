using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace LanDocShare.Converters;

public sealed class ConverterUnavailableException(string message) : Exception(message);
public sealed class DocumentConversionTimeoutException(string message) : Exception(message);
public sealed class PasswordProtectedDocumentException(string message) : Exception(message);

/// <summary>
/// 专用 STA 线程 Office / Acrobat COM 会话池：
/// - 复用同一实例批量处理，免除每篇 5~8 秒进程启动开销
/// - 严格记录启动前后进程 PID 差集，仅清理本会话新起的隐藏实例，绝不误关用户正打开的 Word / PPT / Acrobat！
/// - PPT 严格执行 pres.Close()，彻底修复原版 1.3 未关闭演示文稿的缺陷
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
    private dynamic? _app;
    private bool _dead;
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
                    try { instance.DisplayAlerts = 0; } catch { }
                    try { instance.Hide(); } catch { }
                    _app = instance;
                    return _app;
                }
                catch (Exception ex)
                {
                    lastErr = ex;
                    if (attempt == 0) Thread.Sleep(800);
                }
            }
        }
        throw new ConverterUnavailableException($"本机未找到可用的 COM 组件 ({string.Join("/", _progIds)}): {lastErr?.Message}");
    }

    public T Invoke<T>(Func<dynamic, T> action, TimeSpan timeout)
    {
        if (_dead)
            throw new ConverterUnavailableException("COM 会话已失效，需重建");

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
            }
            finally
            {
                done.Set();
            }
        });

        ProcessedCount++;
        if (!done.Wait(timeout))
        {
            var spawnedPids = CaptureProcessIds(_processNames).Except(_baselinePids).ToHashSet();
            bool hasPwdBox = DetectModalPasswordDialog(spawnedPids);
            TerminateSpawnedProcesses(spawnedPids);
            _dead = true;
            if (hasPwdBox)
                throw new PasswordProtectedDocumentException("文档带有打开口令（检测到密码输入框）");
            throw new DocumentConversionTimeoutException($"单篇转换超过 {timeout.TotalSeconds:F0} 秒未完成");
        }

        if (error is not null)
            throw error;

        return result!;
    }

    public string ExtractWordFlatOpcXml(string fullPath, TimeSpan timeout)
    {
        var xml = Invoke<string>(app =>
        {
            dynamic? doc = null;
            try
            {
                doc = app.Documents.Open(fullPath, ReadOnly: true, AddToRecentFiles: false);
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
        }, timeout);

        if (string.IsNullOrWhiteSpace(xml) || !xml.Contains("<pkg:package", StringComparison.Ordinal))
            throw new ConverterUnavailableException("WordOpenXML 未返回有效 Flat OPC 内容");

        return xml;
    }

    public string ExtractPresentationMarkdown(string fullPath, TimeSpan timeout)
    {
        return Invoke<string>(app =>
        {
            dynamic? pres = null;
            try
            {
                try
                {
                    pres = app.Presentations.Open(fullPath, ReadOnly: 1, Untitled: 0, WithWindow: 0);
                }
                catch
                {
                    pres = app.Presentations.Open(fullPath, ReadOnly: true);
                }

                if (pres is null)
                    throw new PasswordProtectedDocumentException("无法打开演示文稿");

                var blocks = new List<string>();
                int slideCount = (int)pres.Slides.Count;
                for (int i = 1; i <= slideCount; i++)
                {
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
        }, timeout);
    }

    public string ExtractAcrobatPdfText(string fullPath, TimeSpan timeout)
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
        }, timeout);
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
        var newlySpawned = CaptureProcessIds(_processNames).Except(_baselinePids).ToHashSet();
        // 只有当本会话确实启动了新的独立进程时才调 Quit / Exit，绝不误关用户正打开的单实例窗口！
        if (!_dead && _app is not null && newlySpawned.Count > 0)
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

        if (newlySpawned.Count > 0)
        {
            for (int i = 0; i < 4; i++)
            {
                var remaining = CaptureProcessIds(_processNames).Intersect(newlySpawned).ToHashSet();
                if (remaining.Count == 0) break;
                Thread.Sleep(350);
            }
            TerminateSpawnedProcesses(CaptureProcessIds(_processNames).Intersect(newlySpawned).ToHashSet());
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

    private static void TerminateSpawnedProcesses(HashSet<int> pids)
    {
        foreach (var pid in pids)
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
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
