using System.Diagnostics;
using System.Reflection;
using LanDocShare.Converters;
using LanDocShare.Core.Models;
using SkiaSharp;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 随包的解密辅助工具怎么等它出结果（2026-11-30）。
/// 实测这个工具解完后不退出、把明文另存成「文件名1」、还停在一个提示框上——
/// 原来那套「等进程退出、最多 120 秒」用它每份都超时。这里把等待规则单独测清楚。
/// </summary>
[Collection("NativeRender")]
public sealed class HelperToolTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-helper-tests-" + Guid.NewGuid().ToString("N")[..8]);

    public HelperToolTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    // 透明加密文件的文件头；明文 PDF 以 %PDF 开头
    private static readonly byte[] CipherHead = { 0x17, 0xDA, 0x5F, 0xA0, 0x16, 0x33, 0xCD, 0x9A, 0x01, 0x02, 0x03, 0x04 };
    private static readonly byte[] PlainHead = "%PDF-1.4\n%fake\n"u8.ToArray();

    private string NewCopy()
    {
        var dir = Path.Combine(_root, Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        var copy = Path.Combine(dir, "扫描件.pdf");
        File.WriteAllBytes(copy, CipherHead);
        return copy;
    }

    [Fact]
    public void ToolWritesRenamedCopyAndKeepsRunning_StillPickedUp()
    {
        var copy = NewCopy();
        int closed = 0;
        var writer = Task.Run(async () =>
        {
            await Task.Delay(500);
            File.WriteAllBytes(copy + "1", PlainHead);     // 工具把明文另存成「文件名1」
        });
        var sw = Stopwatch.StartNew();
        var result = PdfAndOcrEngine.WaitForDecryptedCopy(copy, () => false, () => closed++, TimeSpan.FromSeconds(20), CancellationToken.None);
        Assert.Equal(copy + "1", result);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), "不该等到超时");
        Assert.True(closed >= 1, "等待期间应该顺手去关工具弹的提示框");
    }

    [Fact]
    public void ToolDecryptsInPlaceAndExits_PickedUpImmediately()
    {
        var copy = NewCopy();
        var exited = false;
        var worker = Task.Run(async () =>
        {
            await Task.Delay(300);
            File.WriteAllBytes(copy, PlainHead);
            exited = true;
        });
        var result = PdfAndOcrEngine.WaitForDecryptedCopy(copy, () => exited, () => { }, TimeSpan.FromSeconds(20), CancellationToken.None);
        Assert.Equal(copy, result);
    }

    [Fact]
    public async Task HalfWrittenCopy_IsNotTakenUntilTheToolLetsGo()
    {
        var copy = NewCopy();
        var hold = new TaskCompletionSource<bool>();
        var release = new TaskCompletionSource<bool>();
        var writer = Task.Run(async () =>
        {
            using (var fs = new FileStream(copy + "1", FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(PlainHead);
                fs.Flush();
                hold.SetResult(true);
                await release.Task;                        // 工具还占着这个文件：没写完
            }
        });
        await hold.Task;
        var sw = Stopwatch.StartNew();
        var waiting = Task.Run(() => PdfAndOcrEngine.WaitForDecryptedCopy(copy, () => false, () => { }, TimeSpan.FromSeconds(20), CancellationToken.None));
        await Task.Delay(1200);
        Assert.False(waiting.IsCompleted, "文件还被工具占着，不该当成写完了");
        release.SetResult(true);
        var result = await waiting;
        Assert.Equal(copy + "1", result);
        Assert.True(sw.Elapsed >= TimeSpan.FromMilliseconds(1200));
    }

    [Fact]
    public void TimeoutWithoutPlaintext_ReturnsNull()
    {
        var copy = NewCopy();
        var sw = Stopwatch.StartNew();
        var result = PdfAndOcrEngine.WaitForDecryptedCopy(copy, () => false, () => { }, TimeSpan.FromSeconds(1), CancellationToken.None);
        Assert.Null(result);
        Assert.True(sw.Elapsed >= TimeSpan.FromSeconds(1) && sw.Elapsed < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void ToolExitsWithoutPlaintext_ReturnsNullRightAway()
    {
        var copy = NewCopy();
        var sw = Stopwatch.StartNew();
        var result = PdfAndOcrEngine.WaitForDecryptedCopy(copy, () => true, () => { }, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Null(result);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), "工具自己退了却没有明文：不该接着干等");
    }

    [Fact]
    public void StopScan_CancelsTheWait()
    {
        var copy = NewCopy();
        using var cts = new CancellationTokenSource(400);
        Assert.ThrowsAny<OperationCanceledException>(() =>
            PdfAndOcrEngine.WaitForDecryptedCopy(copy, () => false, () => { }, TimeSpan.FromSeconds(30), cts.Token));
    }

    // 程序自己的 Tesseract 调用（系统没有中文 OCR 时的后备引擎）：结果从 stdout 读，不落临时文件。
    // 2026-11-30 实测：让 Tesseract 写临时 txt 的做法，在程序装于加密软件不信任的目录下会被拒（Permission denied）。
    [Fact]
    public void TesseractFallback_WorksThroughProductCode()
    {
        var tess = FileProbe.FindTesseractExe();
        if (tess is null) return;   // 这台机器没有任何 Tesseract：后备这条路无从验证，主路（Windows OCR）另有测试

        using var bmp = new SKBitmap(2100, 520, SKColorType.Rgb888x, SKAlphaType.Opaque);
        using (var g = new SKCanvas(bmp))
        {
            g.Clear(SKColors.White);
            using var font = new SKFont(TinyPdf.LoadCjkTypeface(), 40);
            using var paint = new SKPaint { Color = SKColors.Black, IsAntialias = true };
            g.DrawText("水库调度规程规定防洪高水位为二十点五零米", 60, 110, SKTextAlign.Left, font, paint);
            g.DrawText("鄱阳湖蓄滞洪区安全工程二零二六年度汛方案", 60, 230, SKTextAlign.Left, font, paint);
        }
        var text = PdfAndOcrEngine.RecognizePngWithTesseract(tess, PdfAndOcrEngine.EncodePng(bmp));
        Assert.Contains("调度规程", text);
        Assert.Contains("防洪高水位", text);
    }

    /// <summary>
    /// 用真实的解密工具走一遍程序的完整路径。需要打包机上有两样东西（没有就跳过，不算失败）：
    ///   · packaging\vendor\工具\acrobat.exe
    ///   · 一份真实的透明加密文件，路径放在环境变量 LANDOC_TEST_ENCRYPTED_SAMPLE 里
    /// 样本是 Office 文档也没关系：这里只验证「副本被解成了明文并被程序认出来」——
    /// 认出来的话后面的失败原因不会是 helper_*；没认出来则是 helper_timeout / helper_no_output。
    /// </summary>
    [Fact]
    public void RealHelperTool_DecryptsTempCopyThroughProductCode()
    {
        string? sample = Environment.GetEnvironmentVariable("LANDOC_TEST_ENCRYPTED_SAMPLE");
        var vendorHelper = FindRepoFile(Path.Combine("packaging", "vendor", "工具", "acrobat.exe"));
        if (string.IsNullOrWhiteSpace(sample) || !File.Exists(sample) || vendorHelper is null) return;

        // 按程序里的布局摆到临时目录：工具目录里必须有 content.INI
        var toolDir = Path.Combine(_root, "工具");
        Directory.CreateDirectory(toolDir);
        var helperExe = Path.Combine(toolDir, "acrobat.exe");
        File.Copy(vendorHelper, helperExe);
        File.WriteAllBytes(Path.Combine(toolDir, "content.INI"), Array.Empty<byte>());

        var method = typeof(PdfAndOcrEngine).GetMethod("ExtractWithAcrobatHelper", BindingFlags.NonPublic | BindingFlags.Static)!;
        var sw = Stopwatch.StartNew();
        var result = Assert.IsType<PdfExtractResult>(method.Invoke(null, new object[]
        {
            sample, helperExe, new WorkspaceConfig { OcrScannedPdfs = false }, CancellationToken.None
        }));
        Assert.False((result.ErrorReason ?? "").StartsWith("helper_", StringComparison.Ordinal),
            $"解密副本没被认出来：{result.ErrorReason}");
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(60), "不该等到 120 秒超时");

        // 工具不能还挂着（它会停在提示框上等人点确定）
        Thread.Sleep(500);
        var leftover = Process.GetProcessesByName("acrobat").Where(p =>
        {
            try { return string.Equals(p.MainModule?.FileName, helperExe, StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }).ToList();
        Assert.Empty(leftover);
    }

    private static string? FindRepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        return null;
    }
}
