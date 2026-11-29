using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using PDFtoImage;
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
        CancellationToken ct = default)
    {
        if (!File.Exists(filePath))
            return new PdfExtractResult("", "skipped", "unreadable");

        var kind = FileProbe.Classify(filePath);
        if (kind == FileContentKind.Blocked)
            return new PdfExtractResult("", "skipped", "unreadable");

        if (kind == FileContentKind.Plain)
        {
            var (plainText, hasImages, pageCount, limitReason) = ExtractPlainPdfWithPdfPig(filePath, ct);
            if (limitReason is not null)
                return new PdfExtractResult("", "skipped", limitReason);
            if (plainText.Trim().Length >= MinPdfTextChars)
                return new PdfExtractResult(plainText, "pdfpig");

            if (cfg.OcrScannedPdfs && hasImages && pageCount > 0)
            {
                var (ocrText, ocrSkip) = RunScannedPdfOcrAsync(filePath, cfg.OcrDpi, cfg.OcrMaxPages, ct).GetAwaiter().GetResult();
                if (!string.IsNullOrWhiteSpace(ocrText))
                    return new PdfExtractResult(ocrText!, "ocr");
                if (ocrSkip is not null)
                    return new PdfExtractResult("", "skipped", ocrSkip);
            }

            bool anyOcrAvailable = FileProbe.HasWindowsChineseOcr() || FileProbe.FindTesseractExe() is not null;
            return new PdfExtractResult("", "skipped", anyOcrAvailable ? "no_text_layer" : "no_ocr");
        }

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
            var helperResult = ExtractWithAcrobatHelper(filePath, helperExe, cfg, ct);
            if (helperResult is not null)
                return helperResult;
        }

        return new PdfExtractResult("", "skipped", "no_reader");
    }

    /// <summary>
    /// 辅助阅读器（复审第十轮 D-14）：解密后的明文副本只在临时目录存在到本函数返回——finally 里先结束进程再删目录；
    /// 超时直接 Kill 整个进程树，绝不让 120 秒后还挂着一个占用明文副本的进程。
    /// </summary>
    private static PdfExtractResult? ExtractWithAcrobatHelper(string filePath, string helperExe, WorkspaceConfig cfg, CancellationToken ct)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"landoc_pdf_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        Process? proc = null;
        try
        {
            var tempCopy = Path.Combine(tempDir, Path.GetFileName(filePath));
            File.Copy(filePath, tempCopy, overwrite: true);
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

            bool exited;
            try { exited = proc.WaitForExit(120_000); }
            catch (InvalidOperationException) { exited = true; }
            KillProcessTree(proc);
            if (!exited)
                return new PdfExtractResult("", "skipped", "helper_timeout: 辅助阅读器 120 秒未完成，已结束");

            if (FileProbe.Classify(tempCopy) == FileContentKind.Plain)
            {
                var (plainText, hasImages, pageCount, limitReason) = ExtractPlainPdfWithPdfPig(tempCopy, ct);
                if (limitReason is not null)
                    return new PdfExtractResult("", "skipped", limitReason);
                if (plainText.Trim().Length >= MinPdfTextChars)
                    return new PdfExtractResult(plainText, "pdf_helper");

                if (cfg.OcrScannedPdfs && hasImages && pageCount > 0)
                {
                    var (ocrText, ocrSkip) = RunScannedPdfOcrAsync(tempCopy, cfg.OcrDpi, cfg.OcrMaxPages, ct).GetAwaiter().GetResult();
                    if (!string.IsNullOrWhiteSpace(ocrText))
                        return new PdfExtractResult(ocrText!, "ocr");
                }
                return new PdfExtractResult("", "skipped", "no_text_layer");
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
            DeleteDirectoryWithRetry(tempDir);
        }
    }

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

    private static (string Text, bool HasImagesInEarlyPages, int PageCount, string? LimitReason) ExtractPlainPdfWithPdfPig(string filePath, CancellationToken ct)
    {
        try
        {
            var size = new FileInfo(filePath).Length;
            if (size > MaxPdfInputBytes)
                return ("", false, 0, $"too_large: PDF {size / (1024 * 1024)} MB 超过文字层抽取上限 {MaxPdfInputBytes / (1024 * 1024)} MB");

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var doc = PdfDocument.Open(fs);
            if (doc.NumberOfPages > MaxPdfPages)
                return ("", false, doc.NumberOfPages, $"too_many_pages: PDF 共 {doc.NumberOfPages} 页，超过上限 {MaxPdfPages} 页");

            var pages = new List<string>(doc.NumberOfPages);
            bool hasImages = false;
            int idx = 0;
            foreach (var page in doc.GetPages())
            {
                if ((idx & 63) == 0) ct.ThrowIfCancellationRequested();
                if (idx < 3 && !hasImages)
                {
                    try { hasImages = page.GetImages().Any(); } catch { }
                }
                var t = page.Text;
                if (!string.IsNullOrWhiteSpace(t))
                    pages.Add(t.Trim());
                idx++;
            }
            return (string.Join("\n\n", pages), hasImages, doc.NumberOfPages, null);
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            return ("", false, 0, null);
        }
    }

    public sealed record OcrOutcome(string? Text, string? SkipReason);

    public static OcrOutcome RunScannedPdfOcr(string pdfPath, int dpi = 250, int maxPages = 60, CancellationToken ct = default)
        => RunScannedPdfOcrAsync(pdfPath, dpi, maxPages, ct).GetAwaiter().GetResult();

    public static async Task<OcrOutcome> RunScannedPdfOcrAsync(string pdfPath, int dpi = 250, int maxPages = 60, CancellationToken ct = default)
    {
        var size = new FileInfo(pdfPath).Length;
        if (size > MaxOcrInputBytes)
            return new OcrOutcome(null, $"ocr_too_large: 扫描件 {size / (1024 * 1024)} MB 超过 OCR 上限 {MaxOcrInputBytes / (1024 * 1024)} MB");

        OcrEngine? winOcr = TryCreateWindowsChineseOcr();
        string? tessExe = winOcr is null ? FileProbe.FindTesseractExe() : null;
        if (winOcr is null && tessExe is null)
            return new OcrOutcome(null, null);

        // 先按页数上限截断，再让原生渲染器接触文件
        IList<System.Drawing.SizeF> sizes;
        try
        {
            sizes = PDFtoImage.Conversion.GetPageSizes(pdfPath);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return new OcrOutcome(null, $"ocr_render_failed: PDFium 无法打开/渲染（{ex.GetType().Name}）");
        }

        int totalPages = sizes.Count;
        int pagesToTry = Math.Min(totalPages, Math.Max(1, maxPages));
        var pageTextPairs = new List<(int PageNumber, string Text)>();

        for (int i = 0; i < pagesToTry; i++)
        {
            ct.ThrowIfCancellationRequested();
            byte[] pngBytes;
            try
            {
                var pageSize = sizes[i];
                double maxPt = Math.Max(pageSize.Width, pageSize.Height);
                // 渲染尺寸上限：页太大就降 DPI（PDF 页尺寸以 72 dpi 的 point 计），避免超大位图占满内存
                int dpiEff = ComputeEffectiveDpi(dpi, pageSize.Width, pageSize.Height);
                using var bmp = PDFtoImage.Conversion.ToImage(pdfPath, page: i,
                    options: new RenderOptions
                    {
                        Dpi = dpiEff,
                        BackgroundColor = SKColors.White,
                        WithAnnotations = false,
                        WithFormFill = false
                    });
                if (bmp is null || bmp.Width <= 0 || bmp.Height <= 0)
                    continue;
                pngBytes = EncodePng(bmp);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                return new OcrOutcome(null, $"ocr_render_failed: 第 {i + 1} 页渲染失败（{ex.GetType().Name}）");
            }

            string recognized = "";
            if (winOcr is not null)
            {
                recognized = await RecognizePngWithWinRtAsync(winOcr, pngBytes);
            }
            else if (tessExe is not null)
            {
                recognized = RecognizePngWithTesseract(tessExe, pngBytes);
            }

            var cleaned = TidyOcrText(recognized);
            if (!string.IsNullOrWhiteSpace(cleaned))
            {
                // 保留原始 1-based 页码，中间空白页跳过但绝不重编错位！
                pageTextPairs.Add((i + 1, cleaned));
            }
        }

        var joinedBody = string.Join("\n\n", pageTextPairs.Select(p => $"<!-- page {p.PageNumber} -->\n{p.Text}"));
        if (joinedBody.Length < 20)
            return new OcrOutcome(null, null);

        var header = OcrHeaderNotice;
        if (totalPages > pagesToTry)
            header += $"（只识别了前 {pagesToTry} 页，共 {totalPages} 页）";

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

    /// <summary>Tesseract 兜底：超时 Kill 进程树；stdout/stderr 异步读空防管道阻塞；临时目录 finally 删除。</summary>
    public static string RecognizePngWithTesseract(string tessExe, byte[] pngBytes)
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"landoc_tess_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        Process? proc = null;
        try
        {
            var imgPath = Path.Combine(tmpDir, "page.png");
            var outBase = Path.Combine(tmpDir, "out");
            File.WriteAllBytes(imgPath, pngBytes);

            var psi = new ProcessStartInfo
            {
                FileName = tessExe,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true
            };
            psi.ArgumentList.Add(imgPath);
            psi.ArgumentList.Add(outBase);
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

            var txtFile = outBase + ".txt";
            return File.Exists(txtFile) ? File.ReadAllText(txtFile, Encoding.UTF8) : "";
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
