using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 挂载库两类实际事故的回归（复审报告第 5、6 项）：
/// 1) 批量挂载在「事务已提交、FTS 尚未重建」之间中断 → 篇数正常但正文搜不到；
/// 2) 只改 markdown 正文、源 index.db 未变 → 增量签名相同导致永远跳过。
/// </summary>
public sealed class MountRepairTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_mount_{Guid.NewGuid():N}");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static void Exec(string db, string sql)
    {
        using var conn = new SqliteConnection($"Data Source={db}");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private string CreateLegacyDb(int docCount)
    {
        Directory.CreateDirectory(_root);
        var src = Path.Combine(_root, "index.db");
        Exec(src, "CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, content TEXT, withdrawn INTEGER DEFAULT 0);");
        var sb = new System.Text.StringBuilder("INSERT INTO documents (rel_path,title,content) VALUES ");
        for (int i = 0; i < docCount; i++)
            sb.Append($"('doc{i}.md','Doc{i}','正文专有词 QWERTY{i}'),");
        Exec(src, sb.ToString().TrimEnd(',') + ";");
        return src;
    }

    [Fact]
    public void InterruptedBulkMount_SelfHealsFts_OnNextStartup()
    {
        // 201 篇触发 bulkRebuildMode（>200）
        var src = CreateLegacyDb(201);
        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = src,
            DataDir = Path.Combine(_root, "overlay")
        };

        using (var first = new LibraryIndex(profile))
            Assert.Equal(201, first.Stats());

        // 模拟「事务已提交、FTS rebuild 前被杀」：清空 FTS，保留 documents 与签名
        var overlay = Path.Combine(_root, "overlay", "mounted_overlay.db");
        Assert.True(File.Exists(overlay));
        SqliteConnection.ClearAllPools();
        // 模拟两种真实的病态库：
        // a) 老版本留下的（没有 fts_ready 键），只能靠计数比对发现
        // b) 新版本在「提交事务后、重建前」被杀（fts_ready=0）
        // 这里按 a 处理：抹掉全部就绪标记，让自愈走「老库兜底」分支。
        Exec(overlay, "INSERT INTO documents_fts(documents_fts) VALUES('delete-all'); " +
                      "DELETE FROM meta WHERE key IN ('fts_doc_count','fts_ready');");
        SqliteConnection.ClearAllPools();

        using var reopened = new LibraryIndex(profile, deferInitialMountSync: true);
        int count = reopened.RefreshMountedLibrary(force: false);

        Assert.Equal(201, count);
        // 关键：自愈后正文可查
        Assert.NotEmpty(reopened.Search("QWERTY").Results);
    }

    [Fact]
    public void MarkdownOnlyEdit_IsPickedUpByRefresh_EvenWhenSourceDbUnchanged()
    {
        var src = CreateLegacyDb(1);
        var md = Directory.CreateDirectory(Path.Combine(_root, "markdown")).FullName;
        File.WriteAllText(Path.Combine(md, "doc0.md"), "旧正文内容");

        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = src,
            MountedMarkdownDir = md,
            DataDir = Path.Combine(_root, "overlay")
        };

        using (var first = new LibraryIndex(profile))
            Assert.Single(first.Search("旧正文").Results);

        // 只改 markdown，源 index.db 完全不动
        File.WriteAllText(Path.Combine(md, "doc0.md"), "全新专有词 ZZZQQQ");
        SqliteConnection.ClearAllPools();

        using var second = new LibraryIndex(profile, deferInitialMountSync: true);
        second.RefreshMountedLibrary(force: false);

        Assert.NotEmpty(second.Search("ZZZQQQ").Results);
        Assert.Empty(second.Search("旧正文").Results);
    }

    [Fact]
    public void FirstRunAfterUpgrade_DoesNotForceFullMarkdownRescan()
    {
        var src = CreateLegacyDb(3);
        var md = Directory.CreateDirectory(Path.Combine(_root, "markdown")).FullName;
        for (int i = 0; i < 3; i++)
            File.WriteAllText(Path.Combine(md, $"doc{i}.md"), $"正文 {i}");

        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = src,
            MountedMarkdownDir = md,
            DataDir = Path.Combine(_root, "overlay")
        };

        using (var first = new LibraryIndex(profile))
            Assert.Equal(3, first.Stats());

        // 模拟「老版本升级上来」：抹掉 mounted_md_sig，只留 db 签名
        var overlay = Path.Combine(_root, "overlay", "mounted_overlay.db");
        SqliteConnection.ClearAllPools();
        Exec(overlay, "DELETE FROM meta WHERE key = 'mounted_md_sig';");
        SqliteConnection.ClearAllPools();

        using var upgraded = new LibraryIndex(profile, deferInitialMountSync: true);
        int progress = 0;
        upgraded.RefreshMountedLibrary((_, _, _) => progress++, force: false);

        // 首次升级不应触发全量重读（进度回调一次都不该有内容遍历）
        Assert.Equal(0, progress);
        Assert.Equal(3, upgraded.Stats());
    }

    [Fact]
    public void InterruptedBulkMount_With_NotReady_Flag_SelfHeals()
    {
        var src = CreateLegacyDb(201);
        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = src,
            DataDir = Path.Combine(_root, "overlay2")
        };

        using (var first = new LibraryIndex(profile))
            Assert.Equal(201, first.Stats());

        var overlay = Path.Combine(_root, "overlay2", "mounted_overlay.db");
        SqliteConnection.ClearAllPools();
        // 新版本的中断点：事务里已写 fts_ready=0，但 FTS 还没重建、签名也还没写
        Exec(overlay, "INSERT INTO documents_fts(documents_fts) VALUES('delete-all'); " +
                      "DELETE FROM meta WHERE key = 'mounted_src_db_sig'; " +
                      "UPDATE meta SET value='0' WHERE key='fts_ready';");
        SqliteConnection.ClearAllPools();

        using var reopened = new LibraryIndex(profile, deferInitialMountSync: true);
        int count = reopened.RefreshMountedLibrary(force: false);

        Assert.Equal(201, count);
        Assert.NotEmpty(reopened.Search("QWERTY").Results);
    }

    [Fact]
    public void EqualLengthEdit_With_Preserved_Mtime_Is_Picked_Up_By_Forced_Refresh()
    {
        var src = CreateLegacyDb(2);
        var md = Directory.CreateDirectory(Path.Combine(_root, "markdown_eq")).FullName;
        var fa = Path.Combine(md, "doc0.md");
        var fb = Path.Combine(md, "doc1.md");
        File.WriteAllText(fa, "AAAAAA");
        File.WriteAllText(fb, "BBBBBB");
        var oldTime = DateTime.UtcNow.AddHours(-2);
        File.SetLastWriteTimeUtc(fa, oldTime);

        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = src,
            MountedMarkdownDir = md,
            DataDir = Path.Combine(_root, "overlay_eq")
        };
        using (var first = new LibraryIndex(profile))
            Assert.Equal(2, first.Stats());

        // 等长替换 + 保留旧时间戳（资料同步工具的常见行为）
        File.WriteAllText(fa, "ZZZZZZ");
        File.SetLastWriteTimeUtc(fa, oldTime);
        SqliteConnection.ClearAllPools();

        using var second = new LibraryIndex(profile, deferInitialMountSync: true);
        second.RefreshMountedLibrary(force: true);

        Assert.NotEmpty(second.Search("ZZZZZZ", includeWithdrawn: true).Results);
    }
}
