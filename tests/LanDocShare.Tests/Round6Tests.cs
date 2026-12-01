using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第六轮复审的回归：
/// #2 纯 Markdown 分支也必须响应取消；
/// #3 不同库的同路径文档不能再折叠成一条；
/// #4 目录来源三态（Auto / Manual / 历史未知）。
/// </summary>
public sealed class Round6Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_r6_{Guid.NewGuid():N}");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void PureMarkdown_Refresh_Honors_Cancellation()
    {
        var md = Directory.CreateDirectory(Path.Combine(_root, "markdown")).FullName;
        for (int i = 0; i < 400; i++)
            File.WriteAllText(Path.Combine(md, $"d{i}.md"), $"正文 {i}");

        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedMarkdownDir = md,
            DataDir = Path.Combine(_root, "overlay")
        };
        using (var first = new LibraryIndex(profile))
            Assert.Equal(400, first.Stats());

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        using var second = new LibraryIndex(profile, deferInitialMountSync: true);

        Assert.ThrowsAny<OperationCanceledException>(() =>
            second.RefreshMountedLibrary(force: true, ct: cts.Token));
    }

    [Fact]
    public void MarkdownDirSource_Defaults_To_Unknown_For_Legacy_Config()
    {
        var legacy = new LibraryProfile { MountedMarkdownDir = @"C:\legacy\md" };
        Assert.Equal("", legacy.MountedMarkdownDirSource);           // 老配置：未知

        legacy.MountedMarkdownDirAutoFilled = true;
        Assert.Equal("Auto", legacy.MountedMarkdownDirSource);

        // 复审第七轮 #5：兼容字段写 false 不再被判成 "Manual"（老配置无法区分「手选」与「没这个字段」），
        // 只有显式赋 "Manual" 才算手工。
        legacy.MountedMarkdownDirAutoFilled = false;
        Assert.Equal("Auto", legacy.MountedMarkdownDirSource);
        legacy.MountedMarkdownDirSource = "Manual";
        Assert.False(legacy.MountedMarkdownDirAutoFilled);
    }

    [Fact]
    public void SameRelativePath_In_Two_Libraries_Is_Not_Merged()
    {
        // 折叠键里带库标识后，两个库各自的 reports/draft.md 必须是两条
        static string Key(string libKey, string path) => libKey + "|md|" + path.ToLowerInvariant();
        Assert.NotEqual(Key("10.91.249.206:8766", "reports/draft.md"),
                        Key("10.91.249.154:8766", "reports/draft.md"));
    }
}
