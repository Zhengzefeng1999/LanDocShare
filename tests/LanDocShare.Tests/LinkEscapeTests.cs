using System.Diagnostics;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>建目录联接（junction）：不需要管理员权限，也不需要开发者模式。</summary>
internal static class JunctionHelper
{
    public static void Create(string link, string target)
    {
        var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        using var p = Process.Start(psi)!;
        p.WaitForExit(15000);
        Assert.True(p.HasExited && p.ExitCode == 0, "mklink /J 失败（exit=" + (p.HasExited ? p.ExitCode : -1) + "）");
        Assert.True(Directory.Exists(link));
    }
}

/// <summary>
/// 2026-12-01 第三方审查 H9：挂载库同步 .md 目录时会进入目录联接 / 符号链接。
/// 别人共享的目录里混进一个指向库主本机别处的链接，就会把别处的文件索引进来、对外可搜。
/// </summary>
public sealed class LinkEscapeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-link-" + Guid.NewGuid().ToString("N")[..8]);

    public LinkEscapeTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void H9_Mounted_Markdown_Sync_Does_Not_Follow_Directory_Junctions()
    {
        var mdDir = Directory.CreateDirectory(Path.Combine(_root, "md")).FullName;
        File.WriteAllText(Path.Combine(mdDir, "ok.md"), "# 正常\n\n正文正常。");
        var elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
        File.WriteAllText(Path.Combine(elsewhere, "leak.md"), "# 机密\n\n不该被索引进来的内容，机密专有词 QAZWSX。");
        JunctionHelper.Create(Path.Combine(mdDir, "link"), elsewhere);

        var profile = new LibraryProfile
        {
            Id = "m", Name = "挂载库", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_root, "d"),
            MountedIndexDbPath = "", MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile);

        Assert.Equal(1, idx.Stats());                                     // 只有 ok.md，外面的没进来
        Assert.NotNull(idx.SafeResolveMarkdownFile("ok.md"));
        Assert.Null(idx.SafeResolveMarkdownFile("link/leak.md"));          // 经过目录联接的不给解析
        Assert.Null(idx.SafeResolveMarkdownFile("LINK/leak.md"));
    }

    [Fact]
    public void H9_PathPassesThroughLink_Sees_Junctions_But_Not_Ordinary_Folders()
    {
        var root = Directory.CreateDirectory(Path.Combine(_root, "root")).FullName;
        var deep = Directory.CreateDirectory(Path.Combine(root, "a", "b")).FullName;
        var plain = Path.Combine(deep, "c.txt");
        File.WriteAllText(plain, "x");
        Assert.False(LibraryIndex.PathPassesThroughLink(root, plain));          // 普通目录
        Assert.False(LibraryIndex.PathPassesThroughLink(root, root));            // 根自己

        var other = Directory.CreateDirectory(Path.Combine(_root, "other")).FullName;
        JunctionHelper.Create(Path.Combine(root, "a", "j"), other);
        Assert.True(LibraryIndex.PathPassesThroughLink(root, Path.Combine(root, "a", "j", "x.txt")));    // 中途有联接（x.txt 可以不存在）
        Assert.False(LibraryIndex.PathPassesThroughLink(root, plain));           // 别的分支不受影响
    }
}
