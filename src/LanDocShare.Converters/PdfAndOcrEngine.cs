using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Docnet.Core;
using Docnet.Core.Models;
using LanDocShare.Core.Models;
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
/// 3) 扫描件 PDF：Docnet 内存光栅化 -> C# 直调 Windows.Media.Ocr（零临时图片文件落地、零 PowerShell 启动耗时！）+ Tesseract 兜底
///    并严格保持原始 1-based 页码 <!-- page N -->（修复原版 3.1/3.2 缺陷）
/// </summary>
public static class PdfAndOcrEngine
{
    public const int MinPdfTextChars = 50;
    public const string OcrHeaderNotice = "（扫描件：以下文字由 OCR 识别，可能有错字）";

    private static readonly Regex CjkTrailingSpace = new(@"(?<=[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f\uff00-\uffef])[ \t]+", RegexOptions.Compiled);
    private static readonly Regex CjkLeadingSpace = new(@"[ \t]+(?=[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f\uff00-\uffef])", RegexOptions.Compiled);
    private static readonly Regex DotDigitSpace = new(@"(?<=\.)[ \t]+(?=\d)", RegexOptions.Compiled);

    public static PdfExtractResult ExtractPdf(
        string filePath,
        WorkspaceConfig cfg,
        StaComSession? acrobatSession = null)
    {
        if (!File.Exists(filePath))
            return new PdfExtractResult("", "skipped", "unreadable");

        var kind = FileProbe.Classify(filePath);
        if (kind == FileContentKind.Blocked)
            return new PdfExtractResult("", "skipped", "unreadable");

        if (kind == FileContentKind.Plain)
        {
            var (plainText, hasImages, pageCount) = ExtractPlainPdfWithPdfPig(filePath);
            if (plainText.Trim().Length >= MinPdfTextChars)
                return new PdfExtractResult(plainText, "pdfpig");

            if (cfg.OcrScannedPdfs && hasImages && pageCount > 0)
            {
                var ocrText = RunScannedPdfOcrAsync(filePath, cfg.OcrDpi, cfg.OcrMaxPages).GetAwaiter().GetResult();
                if (!string.IsNullOrWhiteSpace(ocrText))
                    return new PdfExtractResult(ocrText!, "ocr");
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
                    text = acrobatSession.ExtractAcrobatPdfText(filePath, TimeSpan.FromSeconds(120));
                }
                else
                {
                    using var own = new StaComSession(["AcroExch.App"], ["Acrobat", "AcroRd32"]);
                    text = own.ExtractAcrobatPdfText(filePath, TimeSpan.FromSeconds(120));
                }

                if (text.Trim().Length >= MinPdfTextChars)
                    return new PdfExtractResult(text, "acrobat");
            }
            catch
            {
                // 回退至可选配置的辅助目录
            }
        }

        var helperExe = FileProbe.FindDisguiseAcrobatTool(cfg.AcrobatToolDir);
        if (helperExe is not null)
        {
            var tempDir = Path.Combine(Path.GetTempPath(), $"landoc_pdf_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            try
            {
                var tempCopy = Path.Combine(tempDir, Path.GetFileName(filePath));
                File.Copy(filePath, tempCopy, overwrite: true);
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = helperExe,
                    ArgumentList = { tempCopy },
                    WorkingDirectory = Path.GetDirectoryName(helperExe)!,
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                proc?.WaitForExit(120_000);

                if (FileProbe.Classify(tempCopy) == FileContentKind.Plain)
                {
                    var (plainText, hasImages, pageCount) = ExtractPlainPdfWithPdfPig(tempCopy);
                    if (plainText.Trim().Length >= MinPdfTextChars)
                        return new PdfExtractResult(plainText, "pdf_helper");

                    if (cfg.OcrScannedPdfs && hasImages && pageCount > 0)
                    {
                        var ocrText = RunScannedPdfOcrAsync(tempCopy, cfg.OcrDpi, cfg.OcrMaxPages).GetAwaiter().GetResult();
                        if (!string.IsNullOrWhiteSpace(ocrText))
                            return new PdfExtractResult(ocrText!, "ocr");
                    }
                    return new PdfExtractResult("", "skipped", "no_text_layer");
                }
            }
            catch { }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        return new PdfExtractResult("", "skipped", "no_reader");
    }

    private static (string Text, bool HasImagesInEarlyPages, int PageCount) ExtractPlainPdfWithPdfPig(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var doc = PdfDocument.Open(fs);
            var pages = new List<string>(doc.NumberOfPages);
            bool hasImages = false;
            int idx = 0;
            foreach (var page in doc.GetPages())
            {
                if (idx < 3 && !hasImages)
                {
                    try { hasImages = page.GetImages().Any(); } catch { }
                }
                var t = page.Text;
                if (!string.IsNullOrWhiteSpace(t))
                    pages.Add(t.Trim());
                idx++;
            }
            return (string.Join("\n\n", pages), hasImages, doc.NumberOfPages);
        }
        catch
        {
            return ("", false, 0);
        }
    }

    public static async Task<string?> RunScannedPdfOcrAsync(string pdfPath, int dpi = 250, int maxPages = 60)
    {
        OcrEngine? winOcr = TryCreateWindowsChineseOcr();
        string? tessExe = winOcr is null ? FileProbe.FindTesseractExe() : null;
        if (winOcr is null && tessExe is null)
            return null;

        int scaleWidth = Math.Clamp((int)(8.27 * dpi), 1200, 2600);
        int scaleHeight = Math.Clamp((int)(11.69 * dpi), 1600, 3600);

        int totalPages;
        int pagesToTry;
        var pageTextPairs = new List<(int PageNumber, string Text)>();

        using (var docReader = DocLib.Instance.GetDocReader(pdfPath, new PageDimensions(scaleWidth, scaleHeight)))
        {
            totalPages = docReader.GetPageCount();
            pagesToTry = Math.Min(totalPages, Math.Max(1, maxPages));

            for (int i = 0; i < pagesToTry; i++)
            {
                byte[] pngBytes;
                using (var pageReader = docReader.GetPageReader(i))
                {
                    var rawBgra = pageReader.GetImage();
                    int w = pageReader.GetPageWidth();
                    int h = pageReader.GetPageHeight();
                    if (rawBgra is null || rawBgra.Length == 0 || w <= 0 || h <= 0)
                        continue;
                    pngBytes = RenderBgraOnWhiteToPngBytes(rawBgra, w, h);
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
        }

        var joinedBody = string.Join("\n\n", pageTextPairs.Select(p => $"<!-- page {p.PageNumber} -->\n{p.Text}"));
        if (joinedBody.Length < 20)
            return null;

        var header = OcrHeaderNotice;
        if (totalPages > pagesToTry)
            header += $"（只识别了前 {pagesToTry} 页，共 {totalPages} 页）";

        return $"{header}\n\n{joinedBody}";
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

    private static string RecognizePngWithTesseract(string tessExe, byte[] pngBytes)
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"landoc_tess_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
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

            using var proc = Process.Start(psi);
            proc?.WaitForExit(30_000);
            var txtFile = outBase + ".txt";
            return File.Exists(txtFile) ? File.ReadAllText(txtFile, Encoding.UTF8) : "";
        }
        catch
        {
            return "";
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }

    private static byte[] RenderBgraOnWhiteToPngBytes(byte[] bgraBytes, int width, int height)
    {
        // Docnet 返回透明背景 BGRA，合成到纯白背景以提升文字对比度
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
