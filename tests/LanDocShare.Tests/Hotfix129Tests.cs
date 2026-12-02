using System.Diagnostics;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using LanDocShare.Converters;
using Microsoft.Win32;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 2026-11-30 用户实测反馈的几个问题（版本号未定，先在 fix 分支修）。
/// 每个测试对应一个问题，测试名里写明场景。
/// </summary>
[Collection("NativeRender")]
public sealed class Hotfix129Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-hf129-" + Guid.NewGuid().ToString("N")[..8]);

    public Hotfix129Tests()
    {
        Directory.CreateDirectory(_root);
    }

    private string _rootPath(string name) => Path.Combine(_root, name);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    // ---------------------------------------------------------------- 问题 1
    // 有「挂载的 index.db / Markdown 目录」的库正在同步时，新建或保存任何知识库都卡在「保存中…」直到同步结束。
    // 原因：ReloadLibraries() 对每个库调 UpdateProfile()，而它要拿的写锁被挂载同步从头占到尾。
    [Fact]
    public async Task UpdateProfile_DoesNotWaitForRunningMountSync()
    {
        var mdDir = Path.Combine(_root, "md");
        Directory.CreateDirectory(mdDir);
        // 纯 Markdown 挂载每 100 篇回调一次进度：造 150 篇，保证回调一定触发
        for (int i = 0; i < 150; i++)
            File.WriteAllText(Path.Combine(mdDir, $"d{i:D3}.md"), $"# 文档 {i}\n\n正文 {i}：水库调度规程内容。");

        var profile = new LibraryProfile
        {
            Id = "mounted", Name = "挂载库", Mode = LibraryMode.MountedIndex,
            DataDir = Path.Combine(_root, "data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
            Scope = ShareScope.Department
        };
        using var idx = new LibraryIndex(profile, deferInitialMountSync: true);
        using var syncStarted = new ManualResetEventSlim(false);
        using var releaseSync = new ManualResetEventSlim(false);

        var sync = Task.Run(() => idx.RefreshMountedLibrary((_, _, _) =>
        {
            syncStarted.Set();
            releaseSync.Wait(TimeSpan.FromSeconds(20));   // 在写锁里面停住，模拟一次很慢的挂载同步
        }, force: true));
        // 全量并行、机器很忙时任务会排队：给足时间，不影响这条测试的意义
        Assert.True(syncStarted.Wait(TimeSpan.FromSeconds(30)), "挂载同步没有开始（进度回调未触发）");

        // 同步正占着写锁：这时「新建知识库」触发的 UpdateProfile 必须马上返回
        var updated = new LibraryProfile
        {
            Id = "mounted", Name = "挂载库（改名）", Mode = LibraryMode.MountedIndex,
            DataDir = profile.DataDir, MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
            Scope = ShareScope.Department
        };
        var apply = Task.Run(() => idx.UpdateProfile(updated));
        bool finishedInTime;
        try
        {
            // 判断标准是「没被写锁挡住」，不是「有多快」：同步此刻一直被卡在写锁里（上面还没放行），
            // 所以只要在这段时间里返回了，就说明 UpdateProfile 没去抢那把锁。原来写死 2 秒，机器很忙时会偶发超时
            //（2026-12-01 发 1.2.33 时，Release 全量偶发一次；单独跑和再跑三次全量都没复现）。
            finishedInTime = await Task.WhenAny(apply, Task.Delay(TimeSpan.FromSeconds(10))) == apply;
        }
        finally
        {
            releaseSync.Set();
        }
        Assert.True(await Task.WhenAny(sync, Task.Delay(TimeSpan.FromSeconds(20))) == sync);
        Assert.True(finishedInTime, "UpdateProfile 被正在进行的挂载同步挡住了：保存知识库会一直卡到同步结束");
        Assert.Same(updated, idx.Profile);
    }

    // ---------------------------------------------------------------- 问题 2
    // 有文字的 PDF 被判成「空白或纯图形」。原因：PdfPig 读到有问题的内嵌字体就抛异常，异常被吞掉后当成「没有文字」，
    // 又因为前几页没有图片而不走 OCR。修法：逐页隔离 + 换 PDFium 再读一遍。
    [Fact]
    public void OneBadFontPage_DoesNotDropTheOtherPages()
    {
        var path = TinyPdf.WriteTwoPagePdfWithOneBadFontPage(_rootPath("坏字体.pdf"),
            "水库调度规程", "Reservoir operation rules for the flood season, including water level control and discharge");

        // 前提：PdfPig 读第 1 页确实会抛异常（否则这个测试就没在测要防的情况）
        using (var fs = File.OpenRead(path))
        using (var doc = UglyToad.PdfPig.PdfDocument.Open(fs))
            Assert.ThrowsAny<Exception>(() => _ = doc.GetPage(1).Text);

        var res = PdfAndOcrEngine.ExtractPdf(path, new WorkspaceConfig { OcrScannedPdfs = false });
        Assert.True(string.IsNullOrEmpty(res.ErrorReason), "仍被记成失败：" + res.ErrorReason);
        // 修复前：第 1 页一出异常，整份文档的文字全丢，被判成「空白或纯图形」
        Assert.Contains("Reservoir operation rules", res.Text);
    }

    // 用户实测的那一份（WPS 导出）。别的机器上没有这个文件时直接跳过，不算失败。
    [Fact]
    public void RealWpsPdf_WithBadEmbeddedFont_IsIndexed()
    {
        var path = @"E:\0-综合类工作\蓄洪康山〔2026〕63号关于成立鄱阳湖蓄滞洪区安全建设工程防汛指挥部的通知.pdf";
        if (!File.Exists(path)) return;

        var res = PdfAndOcrEngine.ExtractPdf(path, new WorkspaceConfig { OcrScannedPdfs = false });
        Assert.True(string.IsNullOrEmpty(res.ErrorReason), "仍被记成失败：" + res.ErrorReason);
        Assert.Contains("防汛指挥部", res.Text);
        Assert.Contains("成员", res.Text);
    }

    // ---------------------------------------------------------------- 问题 3
    // 1.2.26 把渲染库换成 PDFtoImage 5.4.0 时，把【文件路径】传给了它的 string 重载——那个重载要的是 Base64。
    // 结果所有扫描件的 OCR 第一步就抛 FormatException，全部记成 ocr_render_failed。
    [Fact]
    public void ScannedPdf_GoesThroughOcr_NotRenderFailed()
    {
        var path = Path.Combine(_root, "扫描件.pdf");
        TinyPdf.WriteScannedImagePdf(path, "水库调度规程", "防洪高水位为二十点零零米", "鄱阳湖蓄滞洪区安全建设工程");

        // 前提：这份文件确实没有文字层
        using (var fs = File.OpenRead(path))
        using (var doc = UglyToad.PdfPig.PdfDocument.Open(fs))
            Assert.Empty(doc.GetPage(1).Text.Trim());

        var res = PdfAndOcrEngine.ExtractPdf(path, new WorkspaceConfig { OcrScannedPdfs = true, OcrDpi = 200, OcrMaxPages = 10 });
        Assert.False((res.ErrorReason ?? "").StartsWith("ocr_render_failed", StringComparison.Ordinal), res.ErrorReason);
        if (!FileProbe.HasWindowsChineseOcr() && FileProbe.FindTesseractExe() is null) return;   // 这台机器没有任何 OCR 引擎：只验证没走错路
        Assert.Equal("ocr", res.Via);
        Assert.Contains("水库", res.Text);
    }
}
