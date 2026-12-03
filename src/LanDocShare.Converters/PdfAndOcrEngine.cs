using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using PDFtoImage;
using PDFtoImage.Exceptions;
using SkiaSharp;
using UglyToad.PdfPig;
using Windows.Globalization;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;

namespace LanDocShare.Converters;

public sealed record PdfExtractResult(string Text, string Via, string ErrorReason = "");

/// <summary>
/// PDF 提取与纯内存扫描件 OCR 引擎：
/// 1) 明文文字层：PdfPig 直读（毫秒级）
/// 2) 透明加密 PDF：Adobe Acrobat COM 会话优先；可选配置外部辅助阅读器临时副本即删
/// 3) 扫描件 PDF：PDFtoImage（自带 2026 版 PDFium，替代已停更的 Docnet 2023-02 版）内存光栅化
///    -> C# 直调 Windows.Media.Ocr（零临时图片文件落地、零 PowerShell 启动耗时！）+ Tesseract 兜底
///    并严格保持原始 1-based 页码 <!-- page N -->（修复原版 3.1/3.2 缺陷）
/// 复审第十轮 D-2/D-4：文件大小 / 页数 / 渲染尺寸都有硬上限（常量见下），超限在失败清单里给可读原因。
/// </summary>
public static class PdfAndOcrEngine
{
    public const int MinPdfTextChars = 50;
    public const string OcrHeaderNotice = "（扫描件：以下文字由 OCR 识别，可能有错字）";

    /// <summary>渲染引擎版本信息（随包发布的原生组件版本，供「关于/诊断」与 CHANGELOG 引用）。</summary>
    public const string OcrRenderEngine = "PDFtoImage 5.4.0 (bblanchon.PDFium 152.0.7961, Chromium 152)";

    // ---------------- 硬上限（复审第十轮 D-2 / D-4） ----------------
    /// <summary>文字层抽取（PdfPig）输入文件上限。</summary>
    public const long MaxPdfInputBytes = 200L << 20;
    /// <summary>文字层抽取页数上限。</summary>
    public const int MaxPdfPages = 2000;
    /// <summary>OCR 路径输入文件上限（原生渲染器只在不可信输入上跑，越少越安全）。</summary>
    public const long MaxOcrInputBytes = 100L << 20;
    /// <summary>OCR 单页渲染最长边像素上限。</summary>
    public const int MaxOcrRenderDimension = 3600;
    /// <summary>OCR 最低有效 DPI（页太大时自动降 DPI 以满足尺寸上限）。</summary>
    public const int MinOcrDpi = 72;

    private static readonly Regex CjkTrailingSpace = new(@"(?<=[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f\uff00-\uffef])[ \t]+", RegexOptions.Compiled);
    private static readonly Regex CjkLeadingSpace = new(@"[ \t]+(?=[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f\uff00-\uffef])", RegexOptions.Compiled);
    private static readonly Regex DotDigitSpace = new(@"(?<=\.)[ \t]+(?=\d)", RegexOptions.Compiled);

    public static PdfExtractResult ExtractPdf(
        string filePath,
        WorkspaceConfig cfg,
        StaComSession? acrobatSession = null,
        CancellationToken ct = default,
        ConversionLimits? limits = null)
    {
        if (!File.Exists(filePath))
            return new PdfExtractResult("", "skipped", "unreadable");

        var probed = FileProbe.ClassifyDetailed(filePath);
        if (probed.Kind == FileContentKind.Blocked)
            return new PdfExtractResult("", "skipped", "unreadable");
        if (probed.Kind == FileContentKind.UnsupportedHeader)
            return new PdfExtractResult("", "skipped", probed.Reason);

        var kind = probed.Kind;
        if (kind == FileContentKind.Plain)
            return ExtractPlainPdf(filePath, cfg, limits, ct);

        // 透明加密 PDF：优先复用 Acrobat COM 会话（内存取字，不落明文临时文件）
        if (FileProbe.HasAdobeAcrobat())
        {
            try
            {
                string text;
                if (acrobatSession is not null)
                {
                    text = acrobatSession.ExtractAcrobatPdfText(filePath, TimeSpan.FromSeconds(120), ct);
                }
                else
                {
                    using var own = new StaComSession(["AcroExch.App"], ["Acrobat", "AcroRd32"]);
                    text = own.ExtractAcrobatPdfText(filePath, TimeSpan.FromSeconds(120), ct);
                }

                if (text.Trim().Length >= MinPdfTextChars)
                    return new PdfExtractResult(text, "acrobat");
            }
            catch (OperationCanceledException) { throw; }
            catch (OfficeComCrashedException) { throw; }
            catch
            {
                // 回退至可选配置的辅助目录
            }
        }

        var helperExe = FileProbe.FindDisguiseAcrobatTool(cfg.AcrobatToolDir);
        if (helperExe is not null)
        {
            var helperResult = ExtractWithAcrobatHelper(filePath, helperExe, cfg, limits, ct);
            if (helperResult is not null)
                return helperResult;
        }

        // 读不了透明加密的 PDF：把原因和办法说清楚（这台机器没有 Acrobat，管理员也没填解密辅助工具目录）
        return new PdfExtractResult("", "skipped",
            "no_reader: 本机没有 Adobe Acrobat，也没有配置解密辅助工具目录，读不了透明加密的 PDF" +
            (FileProbe.HasAdobeAcrobat() ? "（Acrobat 打不开这份文件，辅助工具也没把它解出来）" : ""));
    }

    /// <summary>
    /// 辅助阅读器（复审第十轮 D-14）：解密后的明文副本只在临时目录存在到本函数返回——finally 里先结束进程再删目录；
    /// 超时直接 Kill 整个进程树，绝不让 120 秒后还挂着一个占用明文副本的进程。
    /// </summary>
    private static PdfExtractResult? ExtractWithAcrobatHelper(string filePath, string helperExe, WorkspaceConfig cfg, ConversionLimits? limits, CancellationToken ct)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"landoc_pdf_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        Process? proc = null;
        try
        {
            var tempCopy = CopyForDecryption(filePath, tempDir);
            proc = Process.Start(new ProcessStartInfo
            {
                FileName = helperExe,
                ArgumentList = { tempCopy },
                WorkingDirectory = Path.GetDirectoryName(helperExe)!,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            if (proc is null)
                return new PdfExtractResult("", "skipped", "helper_failed: 辅助阅读器无法启动");

            // 不能只等它退出（2026-11-30 实测随包的这个工具）：它解完后不退出——把明文另存成「文件名1」、删掉原副本，
            // 然后停在一个提示框上等人点确定。只等退出的话，每份加密 PDF 都会白等满 120 秒，屏幕上还挂着一个提示框。
            // 改成盯着副本目录：明文一出现（原名，或加了 1 的新名）就收工，顺手把它弹的提示框关掉、把它结束掉。
            // 「原地解密、解完自己退出」的别的版本同样适用。
            string? plainCopy = WaitForDecryptedCopy(tempCopy, () => proc.HasExited, () => CloseDialogsOf(proc.Id), HelperTimeout, ct);
            bool exitedByItself;
            try { exitedByItself = proc.HasExited; }
            catch (InvalidOperationException) { exitedByItself = true; }
            KillProcessTree(proc);
            if (plainCopy is null)
            {
                return new PdfExtractResult("", "skipped", exitedByItself
                    ? "helper_no_output: 辅助阅读器未产出可读副本"
                    : $"helper_timeout: 辅助阅读器 {HelperTimeout.TotalSeconds:F0} 秒内没有解出明文，已结束");
            }

            if (FileProbe.Classify(plainCopy) == FileContentKind.Plain)
            {
                // 明文只在这一瞬间落盘：读进内存后立刻把磁盘上的副本截成 0 并删掉，后面的取字 / OCR 都用内存里的字节。
                // 此前明文副本要在临时目录里躺完整个 OCR 周期，可达一两分钟（2026-12-01 审查 M3）。
                byte[] plainBytes;
                try { plainBytes = File.ReadAllBytes(plainCopy); }
                finally { if (!WipeFile(plainCopy)) NotePlaintextLeftover(plainCopy); }
                return ExtractPlainPdf(plainBytes, cfg, limits, ct);
            }
            return new PdfExtractResult("", "skipped", "helper_no_output: 辅助阅读器未产出可读副本");
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            return new PdfExtractResult("", "skipped", "helper_failed: 辅助阅读器执行失败");
        }
        finally
        {
            KillProcessTree(proc);
            proc?.Dispose();
            if (!DeleteDirectoryWithRetry(tempDir)) NotePlaintextLeftover(tempDir);
        }
    }

    /// <summary>
    /// 把待解密的文件复制到工作目录，返回副本路径。**只动副本，源文件一个字节都不改。**
    /// 必须去掉副本的只读属性：共享盘里的文档几乎都是只读的，File.Copy 会把只读属性一起带过去，
    /// 解密工具要往副本里写明文就会「访问被拒绝」，最后什么也不产出——失败清单里就成了
    /// helper_no_output（2026-11-30 实测两份加密 PDF 都是这个原因）。
    /// </summary>
    public static string CopyForDecryption(string source, string workDir)
    {
        Directory.CreateDirectory(workDir);
        var copy = Path.Combine(workDir, Path.GetFileName(source));
        File.Copy(source, copy, overwrite: true);
        try
        {
            var info = new FileInfo(copy);
            if (info.IsReadOnly) info.IsReadOnly = false;   // 只作用于副本
        }
        catch { }
        return copy;
    }

    /// <summary>等解密辅助工具出结果的最长时间。</summary>
    public static readonly TimeSpan HelperTimeout = TimeSpan.FromSeconds(120);

    /// <summary>
    /// 等解密工具产出明文副本，返回明文副本的路径；工具自己退出了却没有明文、或超时，返回 null。
    /// 两种工具都兼容：解完自己退出的；解完不退出、把明文另存成「文件名1」并停在提示框上的。
    /// </summary>
    public static string? WaitForDecryptedCopy(string tempCopy, Func<bool> hasExited, Action closeDialogs, TimeSpan timeout, CancellationToken ct)
    {
        var clock = Stopwatch.StartNew();
        string? candidate = null;
        long candidateSize = -1;
        while (true)
        {
            ct.ThrowIfCancellationRequested();

            bool exited;
            try { exited = hasExited(); }
            catch (InvalidOperationException) { exited = true; }
            if (exited)
                return PickPlainCopy(tempCopy, requireStable: false, ref candidate, ref candidateSize);

            var ready = PickPlainCopy(tempCopy, requireStable: true, ref candidate, ref candidateSize);
            if (ready is not null) return ready;
            if (clock.Elapsed >= timeout) return null;

            try { closeDialogs(); } catch { }
            ct.WaitHandle.WaitOne(250);   // 「停止扫描」能立刻唤醒
        }
    }

    /// <summary>
    /// 找出已经是明文、而且写完了的副本。「文件名1」优先（原名那份在改名完成前还是密文）。
    /// requireStable：工具还在跑的时候，文件能独占打开、且大小和上一次巡检一样，才算写完（避免读到写了一半的）。
    /// </summary>
    private static string? PickPlainCopy(string tempCopy, bool requireStable, ref string? candidate, ref long candidateSize)
    {
        foreach (var path in new[] { tempCopy + "1", tempCopy })
        {
            try
            {
                if (!File.Exists(path)) continue;
                if (FileProbe.Classify(path) != FileContentKind.Plain) continue;
                long size;
                using (var probe = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
                    size = probe.Length;                       // 还被工具占着就打不开：说明没写完
                if (!requireStable) return path;
                if (candidate == path && candidateSize == size) return path;
                candidate = path;
                candidateSize = size;
            }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }
        }
        return null;
    }

    /// <summary>
    /// 把解密工具弹出的提示框关掉。只认「它的进程号 + 标准对话框类名 + 可见」的窗口，不会碰别的。
    /// 这个框是它解完后报的「找不到文件」，点掉就行；它是本程序启动的进程，有权这么做。
    /// </summary>
    internal static void CloseDialogsOf(int pid)
    {
        EnumWindows((hwnd, _) =>
        {
            GetWindowThreadProcessId(hwnd, out uint owner);
            if (owner != pid || !IsWindowVisible(hwnd)) return true;
            var cls = new StringBuilder(64);
            GetClassName(hwnd, cls, cls.Capacity);
            if (cls.ToString() != "#32770") return true;
            PostMessage(hwnd, 0x0010 /* WM_CLOSE */, IntPtr.Zero, IntPtr.Zero);
            return true;
        }, IntPtr.Zero);
    }

    /// <summary>
    /// 随包 / 本机那份识别模型是不是被透明加密了（上游实测踩过：模型文件被透明加密，Tesseract 一跑就错，
    /// 而且报错很难懂）。tessdata 目录不存在时交给 Tesseract 用它自己的默认目录，这里不管。
    /// </summary>
    internal static bool TessdataUnusable(string tessExe, out string reason)
    {
        reason = "";
        try
        {
            var dir = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(tessExe)!, "..", "tessdata"));
            if (!Directory.Exists(dir)) return false;
            // P3-10：stackalloc 不能在循环里（每次迭代都会在栈上再分一块，循环次数多了就是栈溢出）；
            // 提到循环外、只分一次、重复复用。
            Span<byte> head = stackalloc byte[4];
            foreach (var name in new[] { "chi_sim.traineddata", "eng.traineddata" })
            {
                var path = Path.Combine(dir, name);
                if (!File.Exists(path)) continue;
                head.Clear();
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                if (fs.Read(head) < 4) continue;
                if (head.SequenceEqual(new byte[] { 0x17, 0xDA, 0x5F, 0xA0 }))
                {
                    reason = "ocr_setup_broken: 识别模型 " + name + " 被透明加密了（多半是解压时被加密软件一并加密），Tesseract 用不了。" +
                             "请换一个解压工具重新解压，或把 LanDocShare 所在目录加入加密软件的例外";
                    return true;
                }
            }
        }
        catch
        {
            // 读不到就当没问题，交给 Tesseract 自己报
        }
        return false;
    }

    private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);

    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hwnd, StringBuilder className, int maxCount);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hwnd);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);

    private static void KillProcessTree(Process? proc)
    {
        if (proc is null) return;
        try
        {
            if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            proc.WaitForExit(5_000);
        }
        catch { }
    }

    /// <summary>删除临时目录（明文副本）：进程退出后文件句柄可能要几百毫秒才释放，重试几次；仍失败则至少把文件截成 0 字节。</summary>
    public static bool DeleteDirectoryWithRetry(string dir)
    {
        // 只读文件删不掉：先把目录里所有文件的只读属性去掉（解密工具「另存为」出来的副本可能带只读）
        ClearReadOnly(dir);
        for (int attempt = 0; attempt < 6; attempt++)
        {
            try { Directory.Delete(dir, recursive: true); return true; }
            catch { }
            if (attempt == 2)
            {
                foreach (var f in Directory.Exists(dir) ? Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories) : [])
                {
                    try { using var fs = new FileStream(f, FileMode.Truncate, FileAccess.Write, FileShare.ReadWrite); } catch { }
                }
            }
            Thread.Sleep(250);
        }
        return !Directory.Exists(dir);
    }

    private static void ClearReadOnly(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    var info = new FileInfo(f);
                    if (info.Exists && info.IsReadOnly) info.IsReadOnly = false;
                }
                catch { }
            }
        }
        catch { }
    }

    /// <summary>解密出来的明文副本没能擦掉（被别的进程占着之类）：记一行，让运维能发现并手工清理。不再静默。</summary>
    private static void NotePlaintextLeftover(string path)
    {
        try
        {
            var dir = Path.Combine(AppContext.BaseDirectory, "logs");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "plaintext-leftover.log"),
                $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}\t没能擦除的明文副本（请手工删除）\t{path}\r\n", Encoding.UTF8);
        }
        catch { }
    }

    /// <summary>
    /// 擦掉一个文件（解密出来的明文副本）：去掉只读 → 截成 0 → 删除。每一步都尽力，失败不抛；返回文件是否已经不在了。
    /// 只动副本，源文件从不经过这里。
    /// </summary>
    public static bool WipeFile(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return true;
            if (info.IsReadOnly) info.IsReadOnly = false;
        }
        catch { }
        try
        {
            using var fs = new FileStream(path, FileMode.Truncate, FileAccess.Write, FileShare.ReadWrite);
        }
        catch { }
        for (int attempt = 0; attempt < 6; attempt++)
        {
            try { File.Delete(path); return !File.Exists(path); }
            catch { }
            try { System.Threading.Thread.Sleep(150); } catch { }
        }
        return !File.Exists(path);
    }

    /// <summary>
    /// 磁盘上的明文 PDF（没加密、直接读得到的那种）。
    /// v1.3.2 #4：改流式 —— PdfPig 直接开 FileStream、PDFium 走 FPDF_LoadDocument 文件句柄、OCR 本来就是流式渲染，
    /// 不再无条件 File.ReadAllBytes 把 200+ MB 整文件一次性读进内存。页数上限、单页尺寸上限、耗时预算与取消全部保留。
    /// </summary>
    private static PdfExtractResult ExtractPlainPdf(string filePath, WorkspaceConfig cfg, ConversionLimits? limits, CancellationToken ct)
    {
        var max = limits ?? ConversionLimits.FromConfig(cfg);
        var size = new FileInfo(filePath).Length;
        if (size > max.PdfTextBytes)
            return new PdfExtractResult("", "skipped",
                $"too_large: PDF {size / (1024 * 1024)} MB 超过文字层抽取上限 {max.PdfTextBytes / (1024 * 1024)} MB（可在设置「大文件转换上限」里调整，或对这一篇用「提高限额并重试」）");

        PdfPigScan pig;
        using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            pig = ExtractTextWithPdfPig(fs, max.PdfTextBytes, ct);
        }
        return FinishPlainPdf(pig, max,
            // PDFium 文件句柄版：不把整份文件读进内存
            () => PdfiumText.Extract(filePath, MaxPdfPages, ct),
            cfg, ct,
            // OCR 走文件流式渲染（不再整文件读内存）
            () => RunScannedPdfOcrAsync(filePath, cfg.OcrDpi, cfg.OcrMaxPages, ct, hintHasImages: pig.HasImages, maxOcrBytes: max.PdfOcrBytes).GetAwaiter().GetResult());
    }

    /// <summary>内存里的明文 PDF：解密出来的副本读进内存之后，磁盘上就不留了（见 ExtractWithAcrobatHelper）。</summary>
    private static PdfExtractResult ExtractPlainPdf(byte[] pdfBytes, WorkspaceConfig cfg, ConversionLimits? limits, CancellationToken ct)
    {
        var max = limits ?? ConversionLimits.FromConfig(cfg);
        if (pdfBytes.Length > max.PdfTextBytes)
            return new PdfExtractResult("", "skipped",
                $"too_large: PDF {pdfBytes.Length / (1024 * 1024)} MB 超过文字层抽取上限 {max.PdfTextBytes / (1024 * 1024)} MB");

        var pig = ExtractTextWithPdfPig(new MemoryStream(pdfBytes, writable: false), max.PdfTextBytes, ct);
        return FinishPlainPdf(pig, max,
            () => PdfiumText.Extract(pdfBytes, MaxPdfPages, ct),
            cfg, ct,
            () => RunScannedPdfOcrAsync(pdfBytes, cfg.OcrDpi, cfg.OcrMaxPages, ct, hintHasImages: pig.HasImages, maxOcrBytes: max.PdfOcrBytes).GetAwaiter().GetResult());
    }

    /// <summary>明文 PDF 的两段式取字流程（PdfPig → PDFium → OCR）。磁盘 / 内存两个入口共用。</summary>
    private static PdfExtractResult FinishPlainPdf(
        PdfPigScan pig,
        ConversionLimits max,
        Func<PdfiumText.Outcome> runPdfium,
        WorkspaceConfig cfg,
        CancellationToken ct,
        Func<PdfAndOcrEngine.OcrOutcome> runOcr)
    {
        if (pig.LimitReason is not null)
            return new PdfExtractResult("", "skipped", pig.LimitReason);

        string best = pig.Text;
        string via = "pdfpig";
        int pageCount = pig.PageCount;
        string? alternativeError = null;

        if (pig.HadError || pig.Text.Trim().Length < MinPdfTextChars)
        {
            var alternative = runPdfium();
            alternativeError = alternative.Error;
            if (pageCount <= 0 && alternative.PageCount > 0) pageCount = alternative.PageCount;
            if (alternative.Text.Trim().Length > best.Trim().Length)
            {
                best = alternative.Text;
                via = "pdfium";
            }
        }

        if (best.Trim().Length >= MinPdfTextChars)
            return new PdfExtractResult(best, via);

        if (alternativeError == "password_protected")
            return new PdfExtractResult("", "skipped", "password_protected");

        if (cfg.OcrScannedPdfs && pageCount > 0)
        {
            var (ocrText, ocrSkip) = runOcr();
            if (!string.IsNullOrWhiteSpace(ocrText))
                return new PdfExtractResult(ocrText!, "ocr");
            if (ocrSkip is not null)
                return new PdfExtractResult("", "skipped", ocrSkip);
        }

        // 都没取到：把原因说清楚，不再一律叫「空白」
        bool anyOcrAvailable = FileProbe.HasWindowsChineseOcr() || FileProbe.FindTesseractExe() is not null;
        if (pig.HadError)
        {
            string detail = alternativeError ?? "PDFium 同样没有读到文字";
            return new PdfExtractResult("", "skipped", $"pdf_parse_failed: PDF 文字层读不出来（PdfPig 读字体时出错；{detail}）");
        }
        if (cfg.OcrScannedPdfs && !anyOcrAvailable)
            return new PdfExtractResult("", "skipped", "no_ocr");
        return new PdfExtractResult("", "skipped", "no_text_layer");
    }

    /// <summary>把「原因码: 细节」原样交给失败清单。此前包成 InvalidOperationException，超过 60 字的原因在清单里只剩一个类型名。</summary>
    public static Exception ToRejection(string reason)
    {
        int split = reason.IndexOf(": ", StringComparison.Ordinal);
        if (split > 0)
            return new DocumentRejectedException(reason[..split], reason[(split + 2)..]);   // Message 就是原字符串
        return new InvalidOperationException(reason);
    }

    private static string DescribePdfiumFailure(Exception ex)
    {
        if (ex is PdfPasswordProtectedException)
            return "password_protected";
        if (ex is PdfInvalidFormatException)
            return "ocr_render_failed: PDFium 认为这不是有效的 PDF（文件可能已损坏，或解密后的副本仍是密文）";
        if (ex is PdfCannotOpenFileException)
            return "ocr_render_failed: PDFium 无法打开这个文件";
        return $"ocr_render_failed: PDFium 无法打开/渲染（{ex.GetType().Name}）";
    }

    private sealed record PdfPigScan(string Text, bool HasImages, int PageCount, string? LimitReason, bool HadError);

    /// <summary>PdfPig 直接读流（v1.3.2 #4：不再先 ReadAllBytes）。大小门槛由调用方在开流前把关，这里再校一次真实长度。</summary>
    private static PdfPigScan ExtractTextWithPdfPig(Stream pdfStream, long maxInputBytes, CancellationToken ct)
    {
        try
        {
            var size = pdfStream.Length;
            if (size > maxInputBytes)
                return new PdfPigScan("", false, 0, $"too_large: PDF {size / (1024 * 1024)} MB 超过文字层抽取上限 {maxInputBytes / (1024 * 1024)} MB", false);

            pdfStream.Position = 0;
            using var doc = PdfDocument.Open(pdfStream);
            if (doc.NumberOfPages > MaxPdfPages)
                return new PdfPigScan("", false, doc.NumberOfPages, $"too_many_pages: PDF 共 {doc.NumberOfPages} 页，超过上限 {MaxPdfPages} 页", false);

            var pages = new List<string>(doc.NumberOfPages);
            bool hasImages = false;
            bool hadError = false;
            int idx = 0;
            foreach (var page in doc.GetPages())
            {
                if ((idx & 63) == 0) ct.ThrowIfCancellationRequested();
                if (idx < 3 && !hasImages)
                {
                    try { hasImages = page.GetImages().Any(); } catch { }
                }
                // 逐页隔离：WPS / 方正导出的 PDF 常带缺表的子集字体，PdfPig 一抛异常，此前整份文档的文字全丢
                try
                {
                    var t = page.Text;
                    if (!string.IsNullOrWhiteSpace(t))
                        pages.Add(t.Trim());
                }
                catch (OperationCanceledException) { throw; }
                catch { hadError = true; }
                idx++;
            }
            return new PdfPigScan(string.Join("\n\n", pages), hasImages, doc.NumberOfPages, null, hadError);
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            // 打开或遍历就失败：交给后面的 PDFium / OCR 兜底
            return new PdfPigScan("", false, 0, null, true);
        }
    }

    /// <summary>单份扫描件的 OCR 时间预算（秒）。到点就停，已识别的页照常入库；此前没有上限，慢的 OCR 引擎能把一篇拖十几分钟。</summary>
    public static int OcrTimeBudgetSeconds { get; set; } = 100;

    public sealed record OcrOutcome(string? Text, string? SkipReason);

    public static OcrOutcome RunScannedPdfOcr(string pdfPath, int dpi = 250, int maxPages = 60, CancellationToken ct = default)
        => RunScannedPdfOcrAsync(pdfPath, dpi, maxPages, ct).GetAwaiter().GetResult();

    /// <param name="hintHasImages">
    /// 文字层探测时前几页有没有图片。没有图片且前两页都识别不出字，就不再把剩下的页都渲染一遍（多半是空白页或纯线条图）。
    /// </param>
    /// <param name="maxOcrBytes">OCR 输入大小上限（v1.3.2 #4 可配限额）；null 沿用默认常量。</param>
    public static async Task<OcrOutcome> RunScannedPdfOcrAsync(string pdfPath, int dpi = 250, int maxPages = 60, CancellationToken ct = default, bool hintHasImages = true, long? maxOcrBytes = null)
    {
        var limit = Math.Max(1L << 20, maxOcrBytes ?? MaxOcrInputBytes);
        var size = new FileInfo(pdfPath).Length;
        if (size > limit)
            return new OcrOutcome(null, $"ocr_too_large: 扫描件 {size / (1024 * 1024)} MB 超过 OCR 上限 {limit / (1024 * 1024)} MB（可在设置「大文件转换上限」里调整，或对这一篇用「提高限额并重试」）");
        using var fileStream = new FileStream(pdfPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return await RunScannedPdfOcrCoreAsync(fileStream, dpi, maxPages, ct, hintHasImages).ConfigureAwait(false);
    }

    /// <summary>内存里的明文 PDF：解密出来的副本读进内存之后，磁盘上就不留了（见 ExtractWithAcrobatHelper）。</summary>
    public static async Task<OcrOutcome> RunScannedPdfOcrAsync(byte[] pdfBytes, int dpi = 250, int maxPages = 60, CancellationToken ct = default, bool hintHasImages = true, long? maxOcrBytes = null)
    {
        var limit = Math.Max(1L << 20, maxOcrBytes ?? MaxOcrInputBytes);
        if (pdfBytes.Length > limit)
            return new OcrOutcome(null, $"ocr_too_large: 扫描件 {pdfBytes.Length / (1024 * 1024)} MB 超过 OCR 上限 {limit / (1024 * 1024)} MB");
        using var memStream = new MemoryStream(pdfBytes, writable: false);
        return await RunScannedPdfOcrCoreAsync(memStream, dpi, maxPages, ct, hintHasImages).ConfigureAwait(false);
    }

    private static async Task<OcrOutcome> RunScannedPdfOcrCoreAsync(Stream pdfStream, int dpi, int maxPages, CancellationToken ct, bool hintHasImages)
    {
        OcrEngine? winOcr = TryCreateWindowsChineseOcr();
        // v1.3.2 #4：Tesseract 不只是「没有 Windows OCR 时的唯一引擎」，也是 Windows OCR 的退路
        //（某页报 ArgumentException 时按 MaxImageDimension 缩小重试，仍失败就降级 Tesseract）。
        string? tessExe = FileProbe.FindTesseractExe();
        if (winOcr is null && tessExe is null)
            return new OcrOutcome(null, null);
        if (winOcr is null && tessExe is not null && TessdataUnusable(tessExe, out string brokenModels))
            return new OcrOutcome(null, brokenModels);
        string engineName = winOcr is not null ? "Windows OCR" : "Tesseract";

        // 必须用 Stream 重载。PDFtoImage 5.x 的 string 重载要的是 Base64 字符串而不是路径：
        // 1.2.26 把路径传了进去，所有扫描件的 OCR 第一步就抛 FormatException，全部记成 ocr_render_failed。
        IList<System.Drawing.SizeF> sizes;
        try
        {
            pdfStream.Position = 0;
            lock (PdfiumGate.Sync)   // pdfium 不是线程安全的：与 PdfiumText 的取字共用这一把锁
            {
                sizes = PDFtoImage.Conversion.GetPageSizes(pdfStream, leaveOpen: true);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return new OcrOutcome(null, DescribePdfiumFailure(ex));
        }

        int totalPages = sizes.Count;
        int pagesToTry = Math.Min(totalPages, Math.Max(1, maxPages));

        // 每页的有效 DPI 可能不同（大页要降 DPI）：按 DPI 分组，同一组只加载一次文档
        var groups = new Dictionary<int, List<int>>();
        for (int i = 0; i < pagesToTry; i++)
        {
            int dpiEff = ComputeEffectiveDpi(dpi, sizes[i].Width, sizes[i].Height);
            if (!groups.TryGetValue(dpiEff, out var list))
                groups[dpiEff] = list = [];
            list.Add(i);
        }
        // 含第 1 页的那一组先做，这样「前两页都识别不出字就停」的判断是按阅读顺序做的
        var orderedGroups = groups.OrderBy(g => g.Value[0]).ToList();

        var pageTextPairs = new List<(int PageNumber, string Text)>();
        var sw = Stopwatch.StartNew();
        int lastHandledPage = -1;
        bool stoppedEarly = false;
        string? engineError = null;

        foreach (var (groupDpi, pages) in orderedGroups)
        {
            if (stoppedEarly) break;

            IEnumerable<SKBitmap> bitmaps;
            try
            {
                pdfStream.Position = 0;
                bitmaps = PDFtoImage.Conversion.ToImages(pdfStream, pages, leaveOpen: true, password: null, new RenderOptions
                {
                    Dpi = groupDpi,
                    BackgroundColor = SKColors.White,
                    WithAnnotations = false,
                    WithFormFill = false
                });
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                return new OcrOutcome(null, DescribePdfiumFailure(ex));
            }

            int handledInGroup = 0;
            var rendered = bitmaps.GetEnumerator();
            try
            {
                // 惰性序列：某一页渲染失败，要到迭代到那一页时才冒出来。
                // 真正调 pdfium 的是枚举时的 MoveNext：它要过 PdfiumGate（pdfium 不是线程安全的，防抖线程可能正在用
                // PdfiumText 取另一份 PDF 的字）。OCR 在循环体里，不放在锁里——不必让别的线程等一整页的识别时间。
                while (true)
                {
                    SKBitmap? bmp;
                    lock (PdfiumGate.Sync)
                    {
                        if (!rendered.MoveNext()) break;
                        bmp = rendered.Current;
                    }
                    if (bmp is null) break;
                    using (bmp)
                    {
                        int pageIndex = pages[handledInGroup++];
                        ct.ThrowIfCancellationRequested();
                        lastHandledPage = Math.Max(lastHandledPage, pageIndex);

                        if (sw.Elapsed.TotalSeconds > OcrTimeBudgetSeconds)
                        {
                            stoppedEarly = true;
                            break;
                        }
                        if (bmp is null || bmp.Width <= 0 || bmp.Height <= 0)
                            continue;

                        byte[] pngBytes;
                        try { pngBytes = EncodePng(bmp); }
                        catch (Exception ex)
                        {
                            return new OcrOutcome(null, $"ocr_render_failed: 第 {pageIndex + 1} 页编码失败（{ex.GetType().Name}）");
                        }

                        string recognized = "";
                        try
                        {
                            recognized = winOcr is not null
                                ? await RecognizeWithOcrFallbacksAsync(winOcr, pngBytes, bmp, tessExe)
                                : RecognizePngWithTesseract(tessExe!, pngBytes);
                        }
                        catch (OperationCanceledException) { throw; }
                        catch (Exception ex)
                        {
                            // 识别引擎在这一页上出错：记一笔，别的页照常识别
                            engineError ??= $"{engineName} 在第 {pageIndex + 1} 页出错（{ex.GetType().Name}）";
                        }

                        var cleaned = TidyOcrText(recognized);
                        if (!string.IsNullOrWhiteSpace(cleaned))
                        {
                            // 保留原始 1-based 页码，中间空白页跳过但绝不重编错位！
                            pageTextPairs.Add((pageIndex + 1, cleaned));
                        }

                        // 文件里本来就没有图片、前两页又都识别不出字：多半是空白页或纯线条图，不必把剩下的页都渲染一遍
                        if (!hintHasImages && pageIndex >= 1 && pageTextPairs.Count == 0)
                        {
                            stoppedEarly = true;
                            break;
                        }
                    }
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                return new OcrOutcome(null, DescribePdfiumFailure(ex));
            }
            finally
            {
                // pdfium.dll 非线程安全：枚举器 Dispose 会释放原生位图句柄，必须在同一把锁内
                lock (PdfiumGate.Sync) { try { rendered.Dispose(); } catch { } }
            }
        }

        if (pageTextPairs.Count == 0)
        {
            if (stoppedEarly && sw.Elapsed.TotalSeconds > OcrTimeBudgetSeconds)
                return new OcrOutcome(null, $"ocr_render_failed: {engineName} 超过 {OcrTimeBudgetSeconds} 秒仍未识别出第 1 页" + (engineError is null ? "" : "；" + engineError));
            if (engineError is not null)
                return new OcrOutcome(null, "ocr_failed: " + engineError);
            return new OcrOutcome(null, null);
        }

        var joinedBody = string.Join("\n\n", pageTextPairs.OrderBy(p => p.PageNumber).Select(p => $"<!-- page {p.PageNumber} -->\n{p.Text}"));
        if (joinedBody.Length < 20)
            return new OcrOutcome(null, null);

        var header = OcrHeaderNotice;
        if (totalPages > pagesToTry)
            header += $"（只识别了前 {pagesToTry} 页，共 {totalPages} 页）";
        else if (stoppedEarly && lastHandledPage + 1 < pagesToTry)
            header += $"（耗时所限，只识别了前 {lastHandledPage + 1} 页，共 {totalPages} 页）";

        return new OcrOutcome($"{header}\n\n{joinedBody}", null);
    }

    /// <summary>给定页尺寸（point），在 DPI 上限与最长边像素上限之间取较小者；下限 72 dpi。</summary>
    public static int ComputeEffectiveDpi(int dpi, float widthPt, float heightPt)
    {
        int requested = Math.Clamp(dpi, MinOcrDpi, 1200);
        double maxPt = Math.Max(widthPt, heightPt);
        if (maxPt <= 1) return requested;
        double capped = MaxOcrRenderDimension * 72.0 / maxPt;
        return (int)Math.Clamp(Math.Min(requested, capped), MinOcrDpi, requested);
    }

    /// <summary>SKBitmap → PNG（Skia 自己编码，不经 GDI+）；编码失败才退回 GDI+。</summary>
    public static byte[] EncodePng(SKBitmap bmp)
    {
        using var data = bmp.Encode(SKEncodedImageFormat.Png, 100);
        if (data is not null)
            return data.ToArray();
        return RenderBgraOnWhiteToPngBytes(ToTightBgra(bmp), bmp.Width, bmp.Height);
    }

    /// <summary>SKBitmap → 紧凑 BGRA（SkiaSharp 在 Windows 默认 BGRA8888；其它色彩类型先换通道）。</summary>
    public static byte[] ToTightBgra(SKBitmap bmp)
    {
        int w = bmp.Width, h = bmp.Height;
        var pixels = bmp.GetPixelSpan();
        bool bgra = bmp.ColorType == SKColorType.Bgra8888;
        var tight = new byte[w * h * 4];
        for (int y = 0; y < h; y++)
        {
            int srcRow = y * bmp.RowBytes;
            int dstRow = y * w * 4;
            if (bgra)
            {
                pixels.Slice(srcRow, w * 4).CopyTo(tight.AsSpan(dstRow, w * 4));
            }
            else
            {
                for (int x = 0; x < w; x++)
                {
                    int s = srcRow + x * 4, d = dstRow + x * 4;
                    tight[d] = pixels[s + 2];
                    tight[d + 1] = pixels[s + 1];
                    tight[d + 2] = pixels[s];
                    tight[d + 3] = pixels[s + 3];
                }
            }
        }
        return tight;
    }

    private static OcrEngine? TryCreateWindowsChineseOcr()
    {
        try
        {
            foreach (var tag in new[] { "zh-Hans-CN", "zh-Hans", "zh-CN" })
            {
                var lang = new Language(tag);
                if (OcrEngine.IsLanguageSupported(lang))
                    return OcrEngine.TryCreateFromLanguage(lang);
            }
            var zhLang = OcrEngine.AvailableRecognizerLanguages.FirstOrDefault(l =>
                l.LanguageTag.StartsWith("zh", StringComparison.OrdinalIgnoreCase));
            return zhLang is not null ? OcrEngine.TryCreateFromLanguage(zhLang) : null;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<string> RecognizePngWithWinRtAsync(OcrEngine engine, byte[] pngBytes)
    {
        using var ms = new MemoryStream(pngBytes, writable: false);
        using var ras = ms.AsRandomAccessStream();
        var decoder = await BitmapDecoder.CreateAsync(ras);
        using var softwareBitmap = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
        var result = await engine.RecognizeAsync(softwareBitmap);
        if (result?.Lines is null || result.Lines.Count == 0) return "";
        return string.Join("\n", result.Lines.Select(l => l.Text));
    }

    /// <summary>
    /// v1.3.2 #4：Windows OCR 的 ArgumentException 兕底 —— 先按 OcrEngine.MaxImageDimension（静态上限）
    /// 二次缩放重试一次；仍失败且本机可用 Tesseract 时降级 Tesseract。
    /// 此前这一页直接记「引擎出错」，其实只是图片超出识别引擎的尺寸上限，把可识别的大页白白丢掉。
    /// 其余异常类型（非尺寸类错误）不兕底，交给上层记「引擎出错」。
    /// </summary>
    private static async Task<string> RecognizeWithOcrFallbacksAsync(OcrEngine winOcr, byte[] pngBytes, SKBitmap bmp, string? tessExe)
    {
        try
        {
            return await RecognizePngWithWinRtAsync(winOcr, pngBytes);
        }
        catch (ArgumentException)
        {
        }
        catch (OperationCanceledException) { throw; }

        // 二次缩放重试：超过识别引擎尺寸上限的大页缩到 MaxImageDimension 以内再试一次
        try
        {
            int maxDim;
            try { maxDim = unchecked((int)OcrEngine.MaxImageDimension); }
            catch { maxDim = 1800; }   // 取不到属性时用保守值（WinRT 默认约 2064）
            if (maxDim <= 0) maxDim = 1800;
            if (bmp.Width > maxDim || bmp.Height > maxDim)
            {
                using var resized = ResizeForOcr(bmp, maxDim);
                var resizedPng = EncodePng(resized);
                return await RecognizePngWithWinRtAsync(winOcr, resizedPng);
            }
        }
        catch (ArgumentException)
        {
            // 二次缩放后仍报尺寸错：继续走下面的 Tesseract 降级
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            // 缩放 / 二次识别失败：继续走下面的 Tesseract 降级
        }

        if (!string.IsNullOrWhiteSpace(tessExe))
            return RecognizePngWithTesseract(tessExe, pngBytes);

        // 没有 Tesseract 可降级：原样抛出，让上层按「引擎在这一页出错」记录（与旧行为一致）
        throw new ArgumentException("Windows OCR 无法识别该页（含二次缩放重试）");
    }

    /// <summary>按最长边缩放到 maxDim 以内（白底，双线性采样）。</summary>
    internal static SKBitmap ResizeForOcr(SKBitmap src, int maxDim)
    {
        double scale = Math.Min((double)maxDim / Math.Max(1, src.Width), (double)maxDim / Math.Max(1, src.Height));
        if (scale > 1) scale = 1;
        int w = Math.Max(1, (int)Math.Round(src.Width * scale));
        int h = Math.Max(1, (int)Math.Round(src.Height * scale));
        var resized = new SKBitmap(w, h);
        using (var canvas = new SKCanvas(resized))
        {
            canvas.Clear(SKColors.White);
            canvas.DrawBitmap(src, new SKRect(0, 0, w, h), SKSamplingOptions.Default);
            canvas.Flush();
        }
        return resized;
    }

    /// <summary>Tesseract 兜底：结果写 stdout；超时 Kill 进程树；stdout/stderr 异步读空防管道阻塞；临时目录 finally 删除。</summary>
    public static string RecognizePngWithTesseract(string tessExe, byte[] pngBytes)
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"landoc_tess_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        Process? proc = null;
        try
        {
            var imgPath = Path.Combine(tmpDir, "page.png");
            File.WriteAllBytes(imgPath, pngBytes);

            var psi = new ProcessStartInfo
            {
                FileName = tessExe,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                StandardOutputEncoding = Encoding.UTF8     // Tesseract 往 stdout 写的是 UTF-8；不指定的话按控制台代码页（GBK）解码会乱码
            };
            psi.ArgumentList.Add(imgPath);
            // 结果直接写 stdout。以前是让它先落一个临时 txt 再读：实测程序装在加密软件不信任的目录下时，
            // tesseract.exe 创建 .txt 会被拒（Permission denied），而写 stdout 不受影响（2026-11-30）。
            psi.ArgumentList.Add("stdout");
            psi.ArgumentList.Add("-l");
            psi.ArgumentList.Add("chi_sim+eng");
            psi.ArgumentList.Add("--psm");
            psi.ArgumentList.Add("3");

            var bundledData = Path.Combine(Path.GetDirectoryName(tessExe)!, "..", "tessdata");
            if (Directory.Exists(bundledData))
            {
                psi.ArgumentList.Add("--tessdata-dir");
                psi.ArgumentList.Add(Path.GetFullPath(bundledData));
            }

            proc = Process.Start(psi);
            if (proc is null) return "";
            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();
            bool exited;
            try { exited = proc.WaitForExit(30_000); }
            catch (InvalidOperationException) { exited = true; }
            KillProcessTree(proc);
            if (!exited) return "";
            try { Task.WhenAll(outTask, errTask).Wait(TimeSpan.FromSeconds(2)); } catch { }

            return outTask.IsCompletedSuccessfully ? outTask.Result.Trim() : "";
        }
        catch
        {
            return "";
        }
        finally
        {
            KillProcessTree(proc);
            proc?.Dispose();
            DeleteDirectoryWithRetry(tmpDir);
        }
    }

    private static byte[] RenderBgraOnWhiteToPngBytes(byte[] bgraBytes, int width, int height)
    {
        // 透明背景 BGRA 合成到纯白背景以提升文字对比度
        using var fg = new Bitmap(width, height, PixelFormat.Format32bppArgb);
        var rect = new Rectangle(0, 0, width, height);
        var data = fg.LockBits(rect, ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
        try
        {
            Marshal.Copy(bgraBytes, 0, data.Scan0, Math.Min(bgraBytes.Length, Math.Abs(data.Stride) * height));
        }
        finally
        {
            fg.UnlockBits(data);
        }

        using var canvas = new Bitmap(width, height, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(canvas))
        {
            g.Clear(Color.White);
            g.DrawImage(fg, 0, 0, width, height);
        }

        using var ms = new MemoryStream();
        canvas.Save(ms, ImageFormat.Png);
        return ms.ToArray();
    }

    public static string TidyOcrText(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var s = raw.Replace('\u00A0', ' ').Replace("\r\n", "\n").Replace('\r', '\n');
        s = CjkTrailingSpace.Replace(s, "");
        s = CjkLeadingSpace.Replace(s, "");
        s = DotDigitSpace.Replace(s, "");
        s = Regex.Replace(s, @"[ \t]+", " ");
        s = Regex.Replace(s, @"\n{3,}", "\n\n");
        return string.Join("\n", s.Split('\n').Select(l => l.Trim())).Trim();
    }
}
