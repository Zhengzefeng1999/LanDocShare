using System.Reflection;
using LanDocShare.Converters;
using LanDocShare.Core.Models;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 2026-11-30 第三轮反馈：
/// ① 点「立即更新」后没有「完成了」的提示；
/// ② 加密 PDF 报 helper_no_output（辅助阅读器未产出可读副本）。
///    实测根因：源文件是只读的（单位共享盘里的文档几乎都是），File.Copy 把只读属性一起复制到临时副本，
///    解密工具要往副本里写明文就直接「访问被拒绝」，于是什么也没产出。
///    修法：复制后去掉副本的只读属性（只动副本，源文件一个字节都不改）。
/// </summary>
public sealed class HotfixRetryFeedbackTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-fb-" + Guid.NewGuid().ToString("N")[..8]);

    public HotfixRetryFeedbackTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void CopyForDecryption_ClearsReadOnlyOnTheCopy_AndLeavesSourceUntouched()
    {
        // 源文件只读（真实共享盘里的常态）
        var source = Path.Combine(_root, "只读的加密文档.pdf");
        File.WriteAllBytes(source, [0x17, 0xDA, 0x5F, 0xA0, 0x16, 0x33, 0xCD, 0x9A, 1, 2, 3, 4]);
        var info = new FileInfo(source);
        info.IsReadOnly = true;
        var sourceWriteTime = info.LastWriteTimeUtc;
        try
        {
            var copy = PdfAndOcrEngine.CopyForDecryption(source, Path.Combine(_root, "work"));
            var copyInfo = new FileInfo(copy);

            Assert.True(copyInfo.Exists);
            Assert.False(copyInfo.IsReadOnly, "副本必须是可写的，否则解密工具写不进去（访问被拒绝）");
            Assert.Equal(new FileInfo(source).Length, copyInfo.Length);

            // 源文件一个字节都不能动
            Assert.True(new FileInfo(source).IsReadOnly, "源文件必须保持只读（我们不能解密、不能改源文件）");
            Assert.Equal(sourceWriteTime, new FileInfo(source).LastWriteTimeUtc);
            Assert.Equal([0x17, 0xDA, 0x5F, 0xA0], File.ReadAllBytes(source).Take(4).ToArray());
        }
        finally
        {
            var again = new FileInfo(source);
            again.IsReadOnly = false;   // 清理时才能删掉
        }
    }

    [Fact]
    public void NormalCopy_IsAlsoWritable_WhenSourceIsNotReadOnly()
    {
        var source = Path.Combine(_root, "普通.pdf");
        File.WriteAllBytes(source, [1, 2, 3, 4]);
        var copy = PdfAndOcrEngine.CopyForDecryption(source, Path.Combine(_root, "work2"));
        Assert.False(new FileInfo(copy).IsReadOnly);
        Assert.True(File.Exists(source));
    }

    [Fact]
    public void Frontend_ReportsCompletionOfPerLibraryScan()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? panel = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "LanDocShare.Web", "src", "components", "LibrariesPanel.tsx");
            if (File.Exists(candidate)) { panel = File.ReadAllText(candidate); break; }
            dir = dir.Parent;
        }
        Assert.NotNull(panel);
        // 单库扫描结束后必须给出「完成」类反馈（此前只有「已开始更新」，没有结束提示）
        Assert.Contains("已完成更新", panel!);
        // 「做完了没有」看后端给的明确信号（scanDoneTick），并用独立的定时器盯着它——
        // 2026-12-01 审查 N3：此前点完立刻拿点击前的旧界面快照判完成（0 秒就报完成），之后又只靠界面刷新来触发判断。
        Assert.Contains("scanDoneTick", panel!);
        Assert.Contains("setInterval(check, 1000)", panel!);
        Assert.Contains("(p.scanDoneTick ?? 0) > w.beforeDone && !running", panel!);
        Assert.DoesNotContain("scanProgress", panel!);          // 旧的「看界面快照」写法已移除
    }
}
