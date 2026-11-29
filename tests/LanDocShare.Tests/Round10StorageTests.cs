using System.Collections.Concurrent;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第十轮 storage 部分（LibraryIndex.cs）回归：第九轮 #7a 任一词放宽漏掉目录命中、D-3 词数有界与检索并发闸门、
/// D-4 自建库正文截断、D-5 挂载根目录探测不再上探到上级目录且只读 .md、F-16 片段里字面的 &lt;&lt; &gt;&gt;。
/// </summary>
public sealed class Round10StorageTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_r10_storage_{Guid.NewGuid():N}");

    public Round10StorageTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private LibraryIndex NewSourceIndex(string id)
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, id + "_src")).FullName;
        return new LibraryIndex(new LibraryProfile
        {
            Id = id, Name = id, Mode = LibraryMode.SourceFolders,
            DataDir = Path.Combine(_root, id + "_data"), SourceFolders = [src]
        });
    }

    private static void Execute(string dbPath, string sql)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    // ------------------------------------------------------------------ 第九轮 #7a

    [Fact]
    public void R9_7a_AnyWord_Fallback_Keeps_Directory_Only_Hits()
    {
        using var idx = NewSourceIndex("anyword");
        var src = idx.Profile.SourceFolders[0];
        Assert.True(idx.UpsertDocument("丰城河道整治/年度报告.md", "年度报告", ".md", Path.Combine(src, "a.md"), 10, 1,
            "# 年度报告\n\n正文里没有出现任何查询词。", false));
        Assert.True(idx.UpsertDocument("其它资料/无关.md", "无关", ".md", Path.Combine(src, "b.md"), 10, 1,
            "# 无关\n\n一篇毫不相关的文档。", false));
        Assert.True(idx.UpsertDocument("技术资料/术语表.md", "术语表", ".md", Path.Combine(src, "c.md"), 10, 1,
            "# 术语表\n\n火星术语的解释写在这里。", false));

        // 精确搜「丰城河道」→ 目录命中（词只出现在文件夹路径里，正文刻意不写这四个字）
        Assert.Contains(idx.Search("丰城河道", limit: 10).Results, r => r.Path == "丰城河道整治/年度报告.md");
        // 非精确搜「丰城河道 火星术语」：一个词命中正文（术语表），另一个词命中目录（年度报告）→ 两篇都要回来；
        // 一个词都不含的文档不进来
        var loose = idx.Search("丰城河道 火星术语", limit: 10);
        Assert.Contains(loose.Results, r => r.Path == "丰城河道整治/年度报告.md");
        Assert.Contains(loose.Results, r => r.Path == "技术资料/术语表.md");
        Assert.DoesNotContain(loose.Results, r => r.Path == "其它资料/无关.md");
        // 精确模式（strictAnd）不放宽：两个词没有同时出现在任何一篇里 → 空
        Assert.Empty(idx.Search("丰城河道 火星术语", limit: 10, strictAnd: true).Results);
    }

    // ------------------------------------------------------------------ D-3 / B-9

    [Fact]
    public void D3_Query_Terms_Are_Bounded()
    {
        var many = string.Join(" ", Enumerable.Range(0, 50).Select(i => $"词{i}"));
        var parsed = LibraryIndex.ParseSearchQuery(many + " -" + string.Join(" -", Enumerable.Range(0, 10).Select(i => $"排{i}")) + $" {new string('长', 100)}");
        Assert.Equal(8, parsed.IncludeTerms.Count);      // 200 字以内能塞 ~100 个词，每个词都是一次全表扫描 → 最多 8 个
        Assert.Equal(4, parsed.ExcludeTerms.Count);
        Assert.All(parsed.IncludeTerms, t => Assert.True(t.Length <= 64));
        Assert.All(parsed.ExcludeTerms, t => Assert.True(t.Length <= 64));
        // 正常查询不受影响
        Assert.Equal(3, LibraryIndex.ParseSearchQuery("水库 调洪 演算 -附录").IncludeTerms.Count);
    }

    [Fact]
    public async Task D3_Search_Gate_Lets_Concurrent_Searches_Finish()
    {
        using var idx = NewSourceIndex("gate");
        var src = idx.Profile.SourceFolders[0];
        for (int i = 0; i < 6; i++)
            Assert.True(idx.UpsertDocument($"资料/报告{i}.md", $"报告{i}", ".md", Path.Combine(src, $"{i}.md"), 10, 1, $"# 报告{i}\n\n水库调洪演算正文 {i}。", false));

        var bag = new ConcurrentBag<int>();
        var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            var (rows, _) = idx.Search("调洪", limit: 10);
            bag.Add(rows.Count);
        })).ToArray();
        await Task.WhenAny(Task.WhenAll(tasks), Task.Delay(TimeSpan.FromSeconds(30)));
        Assert.All(tasks, t => Assert.Equal(TaskStatus.RanToCompletion, t.Status));   // 闸门一定会释放，不会把后来的检索饿死
        Assert.Equal(8, bag.Count);
        Assert.All(bag, c => Assert.Equal(6, c));
    }

    // ------------------------------------------------------------------ D-4

    [Fact]
    public void D4_Self_Built_Library_Truncates_Oversized_Body()
    {
        using var idx = NewSourceIndex("big");
        var src = idx.Profile.SourceFolders[0];
        var body = "# 超长文档\n\n" + new string('甲', 260_000) + "\n\n尾部标记 TAILMARKZZ\n";
        Assert.True(idx.UpsertDocument("大文档.md", "大文档", ".md", Path.Combine(src, "big.md"), body.Length, 1, body, false));
        Assert.Empty(idx.Search("TAILMARKZZ").Results);           // 截断点之后的内容不入库
        Assert.Single(idx.Search("超长文档").Results);            // 截断点之前照常
    }

    // ------------------------------------------------------------------ D-5

    [Fact]
    public void D5_Mounted_Root_Detection_Never_Claims_The_Parent_Directory_And_Reads_Markdown_Only()
    {
        // 别有用心的人发来一个 index.db：rel_path 指向库主机器上别的文本文件
        var grand = Directory.CreateDirectory(Path.Combine(_root, "grand")).FullName;       // index.db 所在目录的上级
        var lib = Directory.CreateDirectory(Path.Combine(grand, "lib")).FullName;
        File.WriteAllText(Path.Combine(grand, "notes.md"), "# 库主的私人笔记\n\nPARENTSECRET 不该被索引进库");
        File.WriteAllText(Path.Combine(lib, "passwords.txt"), "TOPSECRET password list");
        var db = Path.Combine(lib, "index.db");
        Execute(db, """
            CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, content TEXT, withdrawn INTEGER DEFAULT 0);
            INSERT INTO documents (rel_path, title, content) VALUES ('notes.md', '笔记', 'DBCONTENT 数据库里的正文'), ('passwords.txt', '口令', 'DBCOLUMN 口令表正文');
            """);

        using var mounted = new LibraryIndex(new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex, MountedIndexDbPath = db, DataDir = Path.Combine(_root, "overlay")
        });
        // 根目录只能是 index.db 的同级（或其下的 markdown/md/docs/articles），不能上探到上级目录
        Assert.Equal(lib, mounted.MarkdownRootDir);
        // 上级目录里的 notes.md 没被读进来；用的是数据库里的正文
        Assert.Empty(mounted.Search("PARENTSECRET").Results);
        Assert.Single(mounted.Search("DBCONTENT").Results);
        // 非 .md 文件（passwords.txt）即使在根目录下也不读
        Assert.Empty(mounted.Search("TOPSECRET").Results);
        Assert.Single(mounted.Search("DBCOLUMN").Results);
    }

    // ------------------------------------------------------------------ F-16

    [Fact]
    public void F16_Literal_Angle_Brackets_In_Snippet_Do_Not_Fake_Highlight_Markers()
    {
        using var idx = NewSourceIndex("hl");
        var src = idx.Profile.SourceFolders[0];
        Assert.True(idx.UpsertDocument("笔记.md", "笔记", ".md", Path.Combine(src, "n.md"), 10, 1,
            "# 笔记\n\n正文里有字面的 <<伪高亮>> 尖括号，以及真正要高亮的目标词 水库调洪。", false));
        var hit = Assert.Single(idx.Search("水库调洪").Results);
        Assert.Contains("<<水库调洪>>", hit.Snippet);          // 真高亮标记还在
        Assert.DoesNotContain("<<伪高亮>>", hit.Snippet);      // 字面的 <<>> 不再冒充定界符
        Assert.Contains("‹‹伪高亮››", hit.Snippet);
    }
}

/// <summary>
/// 第九轮 #1：挂载缓存的三个一致性缺口（换库残留旧正文 / 旧格式库原地等长修改 / 换源后取消首同步）。
/// </summary>
public sealed class Round10MountConsistencyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_r10_mount_{Guid.NewGuid():N}");

    public Round10MountConsistencyTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static void Execute(string dbPath, string sql)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    /// <summary>旧格式（没有 src_mtime / title 之外的元数据列）的源 index.db。</summary>
    private string NewLegacySource(string name, string content)
    {
        var db = Path.Combine(_root, name, "index.db");
        Directory.CreateDirectory(Path.GetDirectoryName(db)!);
        Execute(db, $"""
            CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, content TEXT, withdrawn INTEGER DEFAULT 0);
            INSERT INTO documents (rel_path, title, content) VALUES ('a.md', 'A', '{content}');
            """);
        return db;
    }

    private string OverlayDb(string overlay)
        => Directory.GetFiles(overlay, "*.db", SearchOption.AllDirectories).First(HasMetaTable);

    private static bool HasMetaTable(string db)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db, Mode = SqliteOpenMode.ReadOnly }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='meta'";
        return Convert.ToInt32(cmd.ExecuteScalar()) > 0;
    }

    [Fact]
    public void R9_1a_Old_Cache_Without_Source_Id_Rebuilds_When_Switching_To_Another_Library()
    {
        // A、B 两库有同路径、等长、元数据完全一致的文档，只有正文不同
        var a = NewLegacySource("libA", "AAAA content");
        var b = NewLegacySource("libB", "BBBB content");
        var overlay = Path.Combine(_root, "overlay");
        using (var idxA = new LibraryIndex(new LibraryProfile { Mode = LibraryMode.MountedIndex, MountedIndexDbPath = a, DataDir = overlay }))
        {
            Assert.Single(idxA.Search("AAAA").Results);
        }
        // 模拟老版本建的缓存：没有来源标识
        Execute(OverlayDb(overlay), "DELETE FROM meta WHERE key = 'mounted_src_db_id'");
        SqliteConnection.ClearAllPools();

        using var idxB = new LibraryIndex(new LibraryProfile { Mode = LibraryMode.MountedIndex, MountedIndexDbPath = b, DataDir = overlay }, deferInitialMountSync: true);
        idxB.RefreshMountedLibrary();      // 普通刷新（非强制）
        Assert.Single(idxB.Search("BBBB").Results);     // 新正文
        Assert.Empty(idxB.Search("AAAA").Results);      // 旧正文不残留
    }

    [Fact]
    public void R9_1b_Legacy_Source_Equal_Length_InPlace_Edit_Is_Picked_Up_By_Plain_Refresh()
    {
        var src = NewLegacySource("libC", "ALPHAWORD content");
        var overlay = Path.Combine(_root, "overlay_c");
        using (var first = new LibraryIndex(new LibraryProfile { Mode = LibraryMode.MountedIndex, MountedIndexDbPath = src, DataDir = overlay }))
        {
            Assert.Single(first.Search("ALPHAWORD").Results);
        }
        // 源库原地改成等长正文（没有逐行修改时间，文件修改时间变了）
        Execute(src, "UPDATE documents SET content = 'BRAVEWORD content' WHERE rel_path = 'a.md'");
        SqliteConnection.ClearAllPools();

        using var second = new LibraryIndex(new LibraryProfile { Mode = LibraryMode.MountedIndex, MountedIndexDbPath = src, DataDir = overlay }, deferInitialMountSync: true);
        second.RefreshMountedLibrary();    // 普通刷新
        Assert.Single(second.Search("BRAVEWORD").Results);
        Assert.Empty(second.Search("ALPHAWORD").Results);
    }

    [Fact]
    public void R9_1c_Cancelled_First_Sync_After_Switching_Source_Does_Not_Expose_Old_Snapshot()
    {
        var a = NewLegacySource("libD", "OLDSRC content");
        var b = NewLegacySource("libE", "NEWSRC content");
        var overlay = Path.Combine(_root, "overlay_e");
        using (var idxA = new LibraryIndex(new LibraryProfile { Mode = LibraryMode.MountedIndex, MountedIndexDbPath = a, DataDir = overlay }))
        {
            Assert.Single(idxA.Search("OLDSRC").Results);
        }
        SqliteConnection.ClearAllPools();

        using var idxB = new LibraryIndex(new LibraryProfile { Mode = LibraryMode.MountedIndex, MountedIndexDbPath = b, DataDir = overlay }, deferInitialMountSync: true);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        // 换到 B 后的首次同步在入口就被取消
        Assert.ThrowsAny<OperationCanceledException>(() => idxB.RefreshMountedLibrary(force: true, ct: cts.Token));
        // 磁盘上还是 A 的旧正文：不能被当成 B 的有效快照对外提供
        Assert.Empty(idxB.Search("OLDSRC").Results);
        Assert.True(idxB.NeedsInitialMountSync);

        // 对照：同一个库（没换源）的刷新被取消 → 上一次完整索引仍然可读
        using var idxA2 = new LibraryIndex(new LibraryProfile { Mode = LibraryMode.MountedIndex, MountedIndexDbPath = a, DataDir = overlay }, deferInitialMountSync: true);
        idxA2.RefreshMountedLibrary();     // 先完整同步一次，让快照属于当前源
        using var cts2 = new CancellationTokenSource();
        cts2.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => idxA2.RefreshMountedLibrary(force: true, ct: cts2.Token));
        Assert.Single(idxA2.Search("OLDSRC").Results);
    }
}
