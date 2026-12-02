using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace LanDocShare.Converters;

/// <summary>
/// 用随包发布的 pdfium.dll 直接取 PDF 的文字层。
///
/// 为什么要它：PdfPig 遇到有问题的内嵌字体就抛异常（2026-11-30 用户实测：WPS 导出的 PDF 里有个字体缺 head 表，
/// 报 InvalidFontFormatException），此前整份文档因此被当成「空白或纯图形」。PDFium 对这类文件耐造得多
/// （上游 Python 版用 MuPDF 也是同理），而且本来就是扫描件 OCR 用的渲染引擎，不需要再带别的原生库。
///
/// 做法：PDFtoImage 只封装了渲染，没封装取字，这里直接调 PDFium 的公开 C 接口（fpdf_text.h）。
///   · 原生库名与 PDFtoImage 的声明一致（"pdfium"），默认探测会绑到同一个模块，不会加载第二份。
///   · 文档句柄存活期间 PDFium 一直引用传入的内存，所以整份文件读进内存后用 GCHandle 钉住，关句柄后再放开。
///   · 只做取字，不落任何临时文件。
/// </summary>
/// <summary>
/// pdfium.dll 不是线程安全的（官方声明），而它有两个使用方：这里的取字（防抖线程给明文 PDF 快速入库时调用）
/// 和 PDFtoImage 的渲染（主循环线程做扫描件 OCR 时调用）。PDFtoImage 只有自己内部的锁，管不到这里。
/// 两边都过这一把锁（2026-12-01 审查 S4）。
/// </summary>
internal static class PdfiumGate
{
    public static readonly object Sync = new();
}

public static class PdfiumText
{
    [DllImport("pdfium", ExactSpelling = true)]
    private static extern IntPtr FPDF_LoadMemDocument64(IntPtr data, nuint size, string? password);

    /// <summary>
    /// v1.3.2 #4：文件路径版打开（FPDF_LoadDocument，file_path 为 UTF-16、password 为 UTF-8，逐参 MarshalAs）。
    /// 大 PDF 不再 File.ReadAllBytes 整文件读进内存：PDFium 自己按需读文件。
    /// </summary>
    [DllImport("pdfium", ExactSpelling = true)]
    private static extern IntPtr FPDF_LoadDocument(
        [MarshalAs(UnmanagedType.LPWStr)] string file_path,
        [MarshalAs(UnmanagedType.LPStr)] string? password);

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern void FPDF_CloseDocument(IntPtr document);

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern int FPDF_GetPageCount(IntPtr document);

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern uint FPDF_GetLastError();

    /// <summary>PDFium 的库级初始化。PDFtoImage 自己的入口会调，但我们可能比它更早用到 pdfium.dll，所以这里也调一次（幂等）。</summary>
    [DllImport("pdfium", ExactSpelling = true)]
    private static extern void FPDF_InitLibrary();

    private static int _initialized;

    private static void EnsureInitialized()
    {
        if (Interlocked.Exchange(ref _initialized, 1) == 0)
        {
            try { FPDF_InitLibrary(); }
            catch (EntryPointNotFoundException) { }
        }
    }

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern IntPtr FPDF_LoadPage(IntPtr document, int page_index);

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern void FPDF_ClosePage(IntPtr page);

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern IntPtr FPDFText_LoadPage(IntPtr page);

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern void FPDFText_ClosePage(IntPtr text_page);

    [DllImport("pdfium", ExactSpelling = true)]
    private static extern int FPDFText_CountChars(IntPtr text_page);

    /// <summary>按 UTF-16LE 写入 result，返回值含结尾的 NUL；失败返回 0。</summary>
    [DllImport("pdfium", ExactSpelling = true)]
    private static extern int FPDFText_GetText(IntPtr text_page, int start_index, int count, [Out] ushort[] result);

    // PDFium 按字形间距插空格，标题类的字间距会把「购买方」拆成「购  买  方」；索引要按连续汉字匹配，所以把汉字之间的空白去掉
    private static readonly Regex SpaceBetweenCjk = new(@"(?<=[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f\uff00-\uffef])[ \t]+(?=[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f\uff00-\uffef])", RegexOptions.Compiled);

    public sealed record Outcome(string Text, int PageCount, string? Error);

    /// <summary>P2-15：单页文字上限。异常 PDF（几百万个重叠字形）不能把内存 / 索引拖垮。</summary>
    public const int MaxCharsPerPage = 200_000;
    /// <summary>P2-15：整份文档文字上限，超限安全截断并停止循环。</summary>
    public const int MaxCharsPerDocument = 5_000_000;

    /// <summary>
    /// 取整份 PDF 的文字。失败时 Text 为空、Error 写可读原因（给失败清单用）。
    /// 页数超过 <paramref name="maxPages"/> 的只取前 maxPages 页（与文字层抽取的页数上限一致）。
    /// v1.3.2 #4：磁盘文件改走 FPDF_LoadDocument（PDFium 按需读文件），不再无条件 ReadAllBytes；
    /// 打不开（文件被占 / 消失）时才退回内存版。
    /// </summary>
    public static Outcome Extract(string filePath, int maxPages, CancellationToken ct)
    {
        EnsureInitialized();
        IntPtr document = IntPtr.Zero;
        try
        {
            document = FPDF_LoadDocument(filePath, null);
        }
        catch
        {
            // 路径编不过（非法字符等）：走内存版
        }
        if (document == IntPtr.Zero)
        {
            uint err = 0;
            try { err = FPDF_GetLastError(); } catch { }
            if (err == 4) return new Outcome("", 0, "password_protected");   // FPDF_ERR_PASSWORD = 4：带打开口令
            byte[] bytes;
            try
            {
                bytes = File.ReadAllBytes(filePath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return new Outcome("", 0, "unreadable");
            }
            return Extract(bytes, maxPages, ct);
        }

        lock (PdfiumGate.Sync)
        {
            var text = new StringBuilder();
            try
            {
                var (pageCount, truncated) = RunPageLoop(text, document, maxPages, ct);
                return new Outcome(text.ToString(), pageCount, truncated
                    ? $"pdfium_text_truncated: 文字超过 {MaxCharsPerDocument:N0} 字符上限，已截断"
                    : null);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                return new Outcome(text.ToString(), 0, $"pdfium_text_failed: PDFium 取字中断（{ex.GetType().Name}）");
            }
            finally
            {
                FPDF_CloseDocument(document);
            }
        }
    }

    /// <summary>取内存里这份 PDF 的文字。整个调用都在 PdfiumGate 里（pdfium 不是线程安全的）。</summary>
    public static Outcome Extract(byte[] bytes, int maxPages, CancellationToken ct)
    {
        lock (PdfiumGate.Sync)
        {
        var text = new StringBuilder();
        bool truncated = false;
        int pageCount;
        EnsureInitialized();
        var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        var document = IntPtr.Zero;
        try
        {
            document = FPDF_LoadMemDocument64(pin.AddrOfPinnedObject(), (nuint)bytes.Length, null);
            if (document == IntPtr.Zero)
            {
                uint err = FPDF_GetLastError();
                // FPDF_ERR_PASSWORD = 4：带打开口令
                return new Outcome("", 0, err == 4
                    ? "password_protected"
                    : $"pdfium_open_failed: PDFium 无法打开（错误码 {err}）");
            }

            (pageCount, truncated) = RunPageLoop(text, document, maxPages, ct);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            // 原生调用把异常码抛成托管异常（SEHException 等）：取到多少算多少，原因留给调用方合并判断
            return new Outcome(text.ToString(), 0, $"pdfium_text_failed: PDFium 取字中断（{ex.GetType().Name}）");
        }
        finally
        {
            if (document != IntPtr.Zero) FPDF_CloseDocument(document);
            pin.Free();
        }
        return new Outcome(text.ToString(), pageCount, truncated
            ? $"pdfium_text_truncated: 文字超过 {MaxCharsPerDocument:N0} 字符上限，已截断"
            : null);
        }
    }

    /// <summary>按已打开的文档句柄逐页取字（调用方负责关句柄与拿锁）。取到多少算多少；返回是否触发整档截断。</summary>
    private static (int PageCount, bool Truncated) RunPageLoop(StringBuilder text, IntPtr document, int maxPages, CancellationToken ct)
    {
        int pageCount = FPDF_GetPageCount(document);
        int limit = Math.Min(pageCount, Math.Max(1, maxPages));
        for (int i = 0; i < limit; i++)
        {
            ct.ThrowIfCancellationRequested();
            // P2-15：整档截断 —— 已到 5,000,000 字符上限就停止循环（后面页不再取）。
            // 说明文字写进错误位，调用方知道这是「截断」而不是「完整提取」。
            if (text.Length >= MaxCharsPerDocument)
            {
                text.Append("\n\n[文档过长，已截断]");
                return (pageCount, true);
            }
            var page = FPDF_LoadPage(document, i);
            if (page == IntPtr.Zero) continue;
            try
            {
                var textPage = FPDFText_LoadPage(page);
                if (textPage == IntPtr.Zero) continue;
                try
                {
                    int count = FPDFText_CountChars(textPage);
                    if (count <= 0) continue;
                    // P2-15：单页截断 —— 一页最多取 200,000 字符
                    if (count > MaxCharsPerPage) count = MaxCharsPerPage;
                    var buffer = new ushort[count + 1];
                    int written = FPDFText_GetText(textPage, 0, count, buffer);
                    if (written <= 1) continue;
                    var pageText = Encoding.Unicode.GetString(MemoryMarshal.AsBytes(buffer.AsSpan(0, written - 1)).ToArray());
                    pageText = Tidy(pageText);
                    if (pageText.Length == 0) continue;
                    // P2-15：追加前再看一眼整档余量，最多截到 MaxCharsPerDocument 为止
                    if (text.Length + pageText.Length > MaxCharsPerDocument)
                        pageText = pageText[..(MaxCharsPerDocument - text.Length)];
                    if (text.Length > 0) text.Append("\n\n");
                    text.Append(pageText);
                }
                finally { FPDFText_ClosePage(textPage); }
            }
            finally { FPDF_ClosePage(page); }
        }
        return (pageCount, false);
    }

    /// <summary>去掉汉字之间的空白、多余空行；ASCII 单词之间保留一个空格。</summary>
    public static string Tidy(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return "";
        var s = raw.Replace("\r\n", "\n").Replace('\r', '\n').Replace('\u00A0', ' ');
        s = s.Replace("\n\n", "\n");
        s = SpaceBetweenCjk.Replace(s, "");
        s = Regex.Replace(s, @"[ \t]+", " ");
        return string.Join("\n", s.Split('\n').Select(l => l.Trim())).Trim();
    }
}
