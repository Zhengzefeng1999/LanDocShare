using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第五轮复审的回归：
/// #2 纯 Markdown 挂载的强制刷新必须重读正文；
/// #4 Markdown 目录「自动探测」来源随配置持久化；
/// #5 大型挂载进行中可以被取消且不留下半成品。
/// </summary>
public sealed class Round5Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_r5_{Guid.NewGuid():N}");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void PureMarkdown_Forced_Refresh_Rereads_EqualLength_Edit_With_SameMtime()
    {
        var md = Directory.CreateDirectory(Path.Combine(_root, "markdown")).FullName;
        var file = Path.Combine(md, "a.md");
        File.WriteAllText(file, "AAAAAA");
        var oldTime = DateTime.UtcNow.AddHours(-2);
        File.SetLastWriteTimeUtc(file, oldTime);

        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedMarkdownDir = md,
            DataDir = Path.Combine(_root, "overlay")
        };
        using (var first = new LibraryIndex(profile))
            Assert.Single(first.Search("AAAAAA").Results);

        File.WriteAllText(file, "ZZZZZZ");
        File.SetLastWriteTimeUtc(file, oldTime);
        SqliteConnection.ClearAllPools();

        using var second = new LibraryIndex(profile, deferInitialMountSync: true);
        second.RefreshMountedLibrary(force: true);

        Assert.Single(second.Search("ZZZZZZ", includeWithdrawn: true).Results);
    }

    [Fact]
    public void MountedMarkdownAutoFilled_Flag_RoundTrips()
    {
        var cfg = new WorkspaceConfig
        {
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "l1",
                    Name = "挂载库",
                    Mode = LibraryMode.MountedIndex,
                    MountedIndexDbPath = Path.Combine(_root, "index.db"),
                    MountedMarkdownDir = Path.Combine(_root, "markdown"),
                    MountedMarkdownDirAutoFilled = true
                }
            ]
        };
        var path = Path.Combine(_root, "ws.json");
        cfg.Save(path);

        var loaded = WorkspaceConfig.LoadOrCreate(path);
        Assert.True(loaded.Libraries[0].MountedMarkdownDirAutoFilled);
    }

    [Fact]
    public void MountedSync_Can_Be_Cancelled_Midway_And_Keeps_Last_Index()
    {
        Directory.CreateDirectory(_root);
        var src = Path.Combine(_root, "index.db");
        using (var c = new SqliteConnection($"Data Source={src}"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, content TEXT, withdrawn INTEGER DEFAULT 0);";
            cmd.ExecuteNonQuery();
            var sb = new System.Text.StringBuilder("INSERT INTO documents (rel_path,title,content) VALUES ");
            for (int i = 0; i < 401; i++) sb.Append($"('d{i}.md','D{i}','内容 {i}'),");
            cmd.CommandText = sb.ToString().TrimEnd(',') + ";";
            cmd.ExecuteNonQuery();
        }

        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = src,
            DataDir = Path.Combine(_root, "overlay")
        };

        // 同一实例内：先完整建好，再触发一次「建到一半被停止」
        using var index = new LibraryIndex(profile);
        Assert.Equal(401, index.Stats());

        File.SetLastWriteTimeUtc(src, DateTime.UtcNow.AddMinutes(5));
        SqliteConnection.ClearAllPools();
        index.InvalidateMountedSnapshot();

        using var cts = new CancellationTokenSource();
        cts.Cancel();   // 一进循环就取消

        Assert.ThrowsAny<OperationCanceledException>(() =>
            index.RefreshMountedLibrary(force: true, ct: cts.Token));

        // 取消不能把已有索引清空（事务未提交，仍应看到上一次完整结果）
        Assert.Equal(401, index.Stats(includeWithdrawn: true));
    }
}
