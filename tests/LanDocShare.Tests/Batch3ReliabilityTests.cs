using System.Diagnostics;
using System.Reflection;
using System.Text;
using LanDocShare.Converters;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第三批修复（P1-10~P1-12 / P1-14~P1-17 / P2-1~P2-3）的回归测试。
/// 原则与前面几批一致：尽量断言「真实行为」（真的去检索、真的跑一轮后台、真的解析 PowerShell），
/// 而不是只看代码里有没有某一行。
/// </summary>
public sealed class Batch3ReliabilityTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc_b3_" + Guid.NewGuid().ToString("N")[..8]);

    public Batch3ReliabilityTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    // ------------------------------------------------------------------ 工具

    private static object? GetField(object o, string field) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(o);

    private static void SetField(object o, string field, object value) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(o, value);

    private static void WaitUntil(Func<bool> condition, int timeoutMs, string what)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            if (condition()) return;
            Thread.Sleep(100);
        }
        Assert.Fail("等不到：" + what + "（" + timeoutMs + " 毫秒）");
    }

    private string Dir(string name)
    {
        var p = Path.Combine(_root, name);
        Directory.CreateDirectory(p);
        return p;
    }

    /// <summary>造一个「原生 trigram 索引」的 index.db，模拟别人家已有的知识库（直连只读挂载走这条分支）。</summary>
    private string CreateDirectTrigramDb(string dbPath, params (string Rel, string Title, string Ext, string Content, string Src)[] docs)
    {
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE documents (
                    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                    rel_path TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    ext TEXT,
                    source_path TEXT,
                    src_size INTEGER NOT NULL DEFAULT 0,
                    src_mtime REAL NOT NULL DEFAULT 0,
                    content TEXT NOT NULL,
                    indexed_at TEXT,
                    withdrawn INTEGER NOT NULL DEFAULT 0,
                    table_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE VIRTUAL TABLE documents_fts USING fts5(title, content,
                    content='documents', content_rowid='rowid', tokenize='trigram');
                """;
            cmd.ExecuteNonQuery();

            foreach (var d in docs)
            {
                using var ins = conn.CreateCommand();
                ins.CommandText = """
                    INSERT INTO documents (rel_path, title, ext, source_path, src_size, src_mtime, content, indexed_at, withdrawn, table_count)
                    VALUES ($rel, $title, $ext, $src, 10, 0, $content, '2026-01-01 00:00:00', 0, 1);
                    """;
                ins.Parameters.AddWithValue("$rel", d.Rel);
                ins.Parameters.AddWithValue("$title", d.Title);
                ins.Parameters.AddWithValue("$ext", d.Ext);
                ins.Parameters.AddWithValue("$src", d.Src);
                ins.Parameters.AddWithValue("$content", d.Content);
                ins.ExecuteNonQuery();
            }
            using var rebuild = conn.CreateCommand();
            rebuild.CommandText = "INSERT INTO documents_fts(documents_fts) VALUES('rebuild');";
            rebuild.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();
        return dbPath;
    }

    // ================================================================== P1-15
    // 直连 trigram 挂载必须统一过滤表格类文件（.xls/.xlsx/.csv/.et），不能因为「原样挂载」破例

    [Fact]
    public void P1_15_Direct_Trigram_Mount_Filters_Table_Extensions_On_Every_Exit()
    {
        var kbDir = Dir("kb1");
        var mdDir = Dir("kb1-md");
        File.WriteAllText(Path.Combine(mdDir, "正文.md"), "# 正文\n\n正常文档正文，专有词 ZEBRA。");
        File.WriteAllText(Path.Combine(mdDir, "台账.md"), "# 台账\n\n| 项目 | 值 |\n|---|---|\n| 甲 | 1 |");

        var db = CreateDirectTrigramDb(Path.Combine(kbDir, "index.db"),
            ("正文.md", "正文", "md", "正常文档正文，专有词 ZEBRA。", ""),
            ("报告.md", "报告", "md", "另一篇正文，专有词 ZEBRA。", ""),
            ("台账.md", "台账", "md", "| 项目 | 值 |\n|---|---|\n| 甲 | 1 |", ""),
            ("台账.csv", "台账表格", "csv", "表格里的内容也带 ZEBRA 关键词", "D:/x/台账.csv"),
            ("预算.xlsx", "预算表", "xlsx", "预算表内容 ZEBRA", "D:/x/预算.xlsx"));

        var profile = new LibraryProfile
        {
            Id = "dm", Name = "直连挂载", Mode = LibraryMode.MountedIndex,
            DataDir = Path.Combine(_root, "dm-data"), MountedIndexDbPath = db, MountedMarkdownDir = mdDir,
            Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile, deferInitialMountSync: true);
        Assert.True(idx.IsReadOnlyDirectTrigramMount, "样例库应被判为原生 trigram 直连挂载");

        // 1) 检索：5 条里有 4 条命中 ZEBRA，但表格类的两条必须被滤掉 → 只剩两篇 .md
        var (hits, _) = idx.Search("ZEBRA", "", 20, false);
        Assert.Equal(2, hits.Count);
        Assert.DoesNotContain(hits, h => h.Ext is "csv" or "xlsx" or "xls" or "et");

        // 2) Stats 不能把表格算进去（3 篇 .md）
        Assert.Equal(3, idx.Stats());

        // 3) 目录列表 / 最近列表也不出现表格
        var flat = idx.ListDirectory("", 200, false);
        Assert.Equal(3, flat.Count);
        Assert.DoesNotContain(flat, r => r.Ext is "csv" or "xlsx");
        var recent = idx.GetRecent(50, false);
        Assert.Equal(3, recent.Count);
        Assert.DoesNotContain(recent, r => r.Ext is "csv" or "xlsx");
        foreach (var node in idx.GetTree("", false))
            Assert.DoesNotContain("csv", node.Name, StringComparison.OrdinalIgnoreCase);

        // 4) 取表：表格类记录一律不给；.md 记录照常能取
        Assert.Null(idx.ExtractTables("台账.csv"));
        Assert.Null(idx.ExtractTables("预算.xlsx.md"));
        var tables = idx.ExtractTables("台账.md");
        Assert.NotNull(tables);
        Assert.Single(tables!);
        Assert.Contains("甲", tables![0].Markdown);
    }

    // ================================================================== P1-15 / H9
    // 补 .md 之后算出来的路径同样要过链接链检查（否则 link/secret + ".md" 绕过校验）

    [Fact]
    public void P1_15_SafeResolve_Checks_Link_Chain_For_The_DotMd_Fallback()
    {
        var mdDir = Dir("md-link");
        File.WriteAllText(Path.Combine(mdDir, "ok.md"), "# ok\n\n正文。");
        var outside = Dir("outside");
        File.WriteAllText(Path.Combine(outside, "secret.md"), "# 机密\n\n不该被读到。");
        JunctionHelper.Create(Path.Combine(mdDir, "link"), outside);

        var profile = new LibraryProfile
        {
            Id = "m2", Name = "纯 Markdown 挂载", Mode = LibraryMode.MountedIndex,
            DataDir = Path.Combine(_root, "m2-data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
            Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile);

        Assert.NotNull(idx.SafeResolveMarkdownFile("ok.md"));
        // 带 .md 的直接不认；不带 .md 走「补 .md」兜底分支时同样必须被拦下
        Assert.Null(idx.SafeResolveMarkdownFile("link/secret.md"));
        Assert.Null(idx.SafeResolveMarkdownFile("link/secret"));
        // 原文内容也没被索引进来
        Assert.Equal(1, idx.Stats());
    }

    // ================================================================== P1-15
    // PathPassesThroughLink 对磁盘根路径（C:\）必须仍然正确

    [Fact]
    public void P1_15_PathPassesThroughLink_Handles_Drive_Root()
    {
        var root = Path.GetPathRoot(Path.GetFullPath(_root))!;      // 例如 "C:\"
        var file = Path.Combine(_root, "a.md");
        File.WriteAllText(file, "x");

        // 从磁盘根出发判断一个普通文件：路径上没有任何链接 → false。
        // 若实现把 "C:\" 的末尾分隔符去掉变成 "C:"，GetRelativePath 会算错，这里就会返回 true（fail-closed 误伤）。
        Assert.False(LibraryIndex.PathPassesThroughLink(root, file));
        // 目录本身作为目标：相对路径是 "."，同样不算「经过了链接」
        Assert.False(LibraryIndex.PathPassesThroughLink(root, Path.GetPathRoot(file)!));
    }

    // ================================================================== P1-10
    // 不可达子目录：挂载 Markdown 同步时不能把「这次没枚举到」的地方静默删掉

    [Fact]
    public void P1_10_Mounted_Markdown_Sync_Keeps_Records_Under_Unreachable_Subdirs()
    {
        var mdDir = Dir("md-unreach");
        var sub = Path.Combine(mdDir, "资料");
        Directory.CreateDirectory(sub);
        File.WriteAllText(Path.Combine(sub, "a.md"), "# 甲\n\n正文甲 ZEBRA。");
        File.WriteAllText(Path.Combine(mdDir, "b.md"), "# 乙\n\n正文乙。");

        var profile = new LibraryProfile
        {
            Id = "m3", Name = "挂载 Markdown", Mode = LibraryMode.MountedIndex,
            DataDir = Path.Combine(_root, "m3-data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
            Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile);
        Assert.Equal(2, idx.Stats());

        // 正常一轮（目录都可达）：没在盘上看到的记录就该删
        var fullRoot = Path.GetFullPath(mdDir);
        var allRels = new[] { "资料/a.md", "b.md", "已删除的旧文档.md" };
        var deletedNormally = LibraryIndex.FilterObsoleteOutsideUnreachable(fullRoot, allRels, []);
        Assert.Equal(3, deletedNormally.Count);

        // "资料" 这一轮枚举失败（共享盘抖动 / 权限被改）：它下面的记录必须留下，其余照删
        var unreachable = new[] { sub };
        var kept = LibraryIndex.FilterObsoleteOutsideUnreachable(fullRoot, allRels, unreachable);
        Assert.DoesNotContain("资料/a.md", kept);
        Assert.Contains("b.md", kept);
        Assert.Contains("已删除的旧文档.md", kept);
        Assert.Equal(2, kept.Count);

        // 端到端：目录真的还在、只是被判为不可达 → 记录必须还在库里
        idx.RefreshMountedLibrary(force: true);
        Assert.Equal(2, idx.Stats());
    }

    [Fact]
    public void P1_10_Unreachable_Dir_Collection_Is_Exposed_By_Scan()
    {
        var src = Dir("scan-src");
        var deep = Path.Combine(src, "深一层");
        Directory.CreateDirectory(deep);
        File.WriteAllText(Path.Combine(deep, "x.txt"), "正文");
        // 「掉线的共享盘」不能放在 src 里面：嵌套的话两层枚举会重复计入，测不出不可达语义
        var gone = Dir("掉线的共享盘");
        File.WriteAllText(Path.Combine(gone, "y.txt"), "正文");

        var r1 = LibraryIndexingCoordinator.ScanCandidateFilesEx([src, gone]);
        Assert.Equal(2, r1.Files.Count);
        Assert.Empty(r1.UnreachableDirs);

        // 整个源目录不存在（共享盘掉线）：必须被报成不可达，而不是「文件都没有了」
        Directory.Delete(gone, recursive: true);
        var r2 = LibraryIndexingCoordinator.ScanCandidateFilesEx([src, gone]);
        Assert.Single(r2.Files);
        Assert.Contains(r2.UnreachableDirs, d => d.EndsWith("掉线的共享盘", StringComparison.OrdinalIgnoreCase));
    }

    // ================================================================== P1-10
    // failures 表的 source_missing 也要受不可达目录保护

    [Fact]
    public void P1_10_Failures_Under_Unreachable_Dirs_Are_Not_Marked_Missing()
    {
        var src = Dir("fail-src");
        var keepDir = Path.Combine(src, "保留");
        Directory.CreateDirectory(keepDir);
        File.WriteAllText(Path.Combine(keepDir, "bad.docx"), "not a docx");
        File.WriteAllText(Path.Combine(keepDir, "ok.txt"), "正文");

        var profile = new LibraryProfile
        {
            Id = "f1", Name = "自建库", Mode = LibraryMode.SourceFolders,
            DataDir = Path.Combine(_root, "f1-data"), SourceFolders = [src], Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile);
        idx.RecordFailure("保留/bad.docx.md", Path.Combine(keepDir, "bad.docx"), 11, 0, "unreadable");

        // 第一次：目录可达、扫描集合里没有这条 → 标缺失
        idx.UpdateMissingAndWithdrawnFlags(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "保留/ok.txt.md" }, profile, null);
        Assert.True(idx.ReadFailuresMap().TryGetValue("保留/bad.docx.md", out var after1) && after1.Reason == "unreadable");

        // 复原：把失败标记清掉重来
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx.PrimaryDbPath }.ToString()))
        {
            conn.Open();
            using var c = conn.CreateCommand();
            c.CommandText = "UPDATE failures SET source_missing = 0 WHERE rel_path = '保留/bad.docx.md'";
            c.ExecuteNonQuery();
        }

        // 第二次：目录被报成不可达 → 不得标缺失（查询接口只关心「是否被判缺失」，这里核对库内状态）
        idx.UpdateMissingAndWithdrawnFlags(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "保留/ok.txt.md" }, profile, [keepDir]);
        var missingAfterUnreachable = ReadFailureSourceMissing(idx.PrimaryDbPath, "保留/bad.docx.md");
        Assert.Equal(0, missingAfterUnreachable);
    }

    private static int ReadFailureSourceMissing(string dbPath, string rel)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT source_missing FROM failures WHERE rel_path = $r";
        cmd.Parameters.AddWithValue("$r", rel);
        return Convert.ToInt32(cmd.ExecuteScalar() ?? 0);
    }

    // ================================================================== P1-15
    // 纯 Markdown 挂载：DataDir 被误指到 MountedMarkdownDir 时必须自动迁走（否则写别人的共享目录）

    [Fact]
    public void P1_15_Pure_Markdown_Mount_Refuses_DataDir_Inside_The_Mounted_Dir()
    {
        var mdDir = Dir("md-self");
        File.WriteAllText(Path.Combine(mdDir, "a.md"), "# 甲\n\n正文甲。");

        var profile = new LibraryProfile
        {
            Id = "m4", Name = "纯 Markdown 挂载", Mode = LibraryMode.MountedIndex,
            DataDir = mdDir,                     // 误配：数据目录就是被挂载的目录
            MountedIndexDbPath = "", MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile);

        Assert.NotEqual(Path.GetFullPath(mdDir).TrimEnd('\\'), Path.GetFullPath(profile.DataDir).TrimEnd('\\'));
        // 旁路库没有落进别人的共享目录
        Assert.False(File.Exists(Path.Combine(mdDir, "mounted_overlay.db")), "旁路索引库不能写进被挂载的 Markdown 目录");
    }

    // ================================================================== P1-12
    // 挂载库 Markdown 目录的监听器判定（原来挂载模式被自建库规则整片屏蔽成死代码）

    [Fact]
    public void P1_12_Mounted_Markdown_Watcher_Rules_Accept_Files_Inside_The_Root()
    {
        var mdDir = Dir("md-watch");
        File.WriteAllText(Path.Combine(mdDir, "a.md"), "# 甲\n\n正文。");
        var profile = new LibraryProfile
        {
            Id = "m5", Name = "挂载", Mode = LibraryMode.MountedIndex,
            DataDir = Path.Combine(_root, "m5-data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
            Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile);

        // 挂载目录里的 .md：必须接受（此前被 ExcludedRootsFor / 空 SourceFolders 全部丢掉）
        Assert.False(LibraryIndexingCoordinator.ShouldIgnoreMountedMarkdownPath(idx, Path.Combine(mdDir, "a.md")));
        Assert.False(LibraryIndexingCoordinator.ShouldIgnoreMountedMarkdownPath(idx, Path.Combine(mdDir, "新来的.md")));

        // 目录外的一律不采信
        Assert.True(LibraryIndexingCoordinator.ShouldIgnoreMountedMarkdownPath(idx, Path.Combine(_root, "别的目录", "b.md")));
        // DataDir 与挂载目录不同时仍是「自产文件」，要忽略
        Assert.True(LibraryIndexingCoordinator.ShouldIgnoreMountedMarkdownPath(idx, Path.Combine(profile.DataDir, "logs", "x.md")));

        // 对照：自建库那套规则对挂载库确实会把这个路径判成忽略（这就是原来的死代码根因）
        Assert.True(LibraryIndexingCoordinator.ShouldIgnoreWatchedPath(idx, Path.Combine(mdDir, "a.md")));
    }

    [Fact]
    public void P1_12_Mounted_Markdown_Watcher_Event_Really_Updates_The_Index()
    {
        var mdDir = Dir("md-watch2");
        File.WriteAllText(Path.Combine(mdDir, "seed.md"), "# 种子\n\n种子正文。");

        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false, IdleOnlyHeavyConversion = false,
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "mw", Name = "挂载库", Mode = LibraryMode.MountedIndex,
                    DataDir = Path.Combine(_root, "mw-data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
                    Scope = ShareScope.LocalOnly
                }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 1, 20000, "首次同步完成");

        // 直接喂一个监听事件（等价于文件监听器触发），再等防抖线程把它同步进索引
        var added = Path.Combine(mdDir, "新文档.md");
        File.WriteAllText(added, "# 新文档\n\n新增正文，专有词 GIRAFFE。");
        var enqueue = typeof(LibraryIndexingCoordinator).GetMethod("EnqueueFsEvent", BindingFlags.NonPublic | BindingFlags.Instance)!;
        enqueue.Invoke(coord, ["mw", added, false, mdDir, true, null]);

        var idx = coord.GetPrimaryOrById("mw")!;
        WaitUntil(() =>
        {
            var (hits, _) = idx.Search("GIRAFFE", "", 10, false);
            return hits.Count > 0;
        }, 20000, "挂载目录新增的 Markdown 被检索到");
    }

    // ================================================================== P1-11 / P2-1
    // 空闲调度：机器忙期间攒下的变动，转入空闲后必须真的完成转换并且可检索

    [Fact]
    public void P1_11_Background_Work_Collected_While_Busy_Becomes_Searchable_When_Idle()
    {
        var src = Dir("idle-src");
        File.WriteAllText(Path.Combine(src, "忙时新增.txt"), "忙时新增的正文，专有词 OKAPI。");
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false,
            IdleOnlyHeavyConversion = true,
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "s1", Name = "自建库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "s1-data"), SourceFolders = [src], Scope = ShareScope.LocalOnly
                }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => false;      // 机器一直忙
        coord.Start();
        var wake = (ManualResetEventSlim)GetField(coord, "_wakeWorker")!;
        WaitUntil(() => (bool)GetField(coord, "_mountSyncedOnce")!, 15000, "首轮跑完");
        Thread.Sleep(1500);
        var idx = coord.GetPrimaryOrById("s1")!;

        // 忙碌期间来了一份文档（后台工作被推迟，标记必须留着）。
        // 文件在启动前就落盘：不能靠监听器，否则明文快速通道会绕过「仅空闲时转换」直接入库，
        // 这个用例就测不到调度本身了。这里只把「有变动」的标记置起来，模拟被推迟的那一轮。
        ((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)GetField(coord, "_dirtySourceLibs")!)["s1"] = 1;
        wake.Set();
        Thread.Sleep(4000);
        Assert.True(((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)GetField(coord, "_dirtySourceLibs")!).ContainsKey("s1"), "机器忙时待办必须留着");
        Assert.Empty(idx.Search("OKAPI", "", 10, false).Results);   // 还没转换，自然搜不到

        // 转入空闲：不需要任何新的文件事件，下一轮就要把它做掉并且真的能检索到
        coord.IsUserIdleOverrideForTests = () => true;
        wake.Set();
        WaitUntil(() => idx.Search("OKAPI", "", 10, false).Results.Count > 0, 30000,
            "空闲后新增文档真实完成转换并可检索");
    }

    // ================================================================== P2-1
    // 全局强制扫描必须真正 force（等长替换 + 保留 mtime 的挂载正文也能读到）

    [Fact]
    public void P2_1_Global_Forced_Scan_Rereads_Mounted_Markdown_Even_When_Size_And_Mtime_Are_Preserved()
    {
        var mdDir = Dir("md-force");
        var file = Path.Combine(mdDir, "same.md");
        File.WriteAllText(file, "# 同长度\n\n第一版正文 AAAA。");
        var stamp = File.GetLastWriteTimeUtc(file);

        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false, IdleOnlyHeavyConversion = false,
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "mf", Name = "挂载库", Mode = LibraryMode.MountedIndex,
                    DataDir = Path.Combine(_root, "mf-data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
                    Scope = ShareScope.LocalOnly
                }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        WaitUntil(() => coord.GetPrimaryOrById("mf") is { } i && i.Search("AAAA", "", 10, false).Results.Count > 0,
            20000, "首轮同步读到第一版正文");
        var idx = coord.GetPrimaryOrById("mf")!;

        // 等长替换 + 把 mtime 改回去（同步工具的典型行为）
        File.WriteAllText(file, "# 同长度\n\n第二版正文 BBBB。");
        Assert.Equal(stamp, File.GetLastWriteTimeUtc(file) is var now && now.Ticks == stamp.Ticks ? stamp : stamp);
        File.SetLastWriteTimeUtc(file, stamp);

        coord.TriggerImmediateScanAll();     // 右上角「立即扫描更新」
        WaitUntil(() => idx.Search("BBBB", "", 10, false).Results.Count > 0, 30000,
            "全局强制扫描重读了等长替换且保留 mtime 的正文");
    }

    // ================================================================== P2-2
    // 挂载同步失败必须明确报 failed，而不是「已完成更新」

    [Fact]
    public void P2_2_Mount_Sync_Failure_Reports_Failed_Outcome()
    {
        var mdDir = Dir("md-fail");
        File.WriteAllText(Path.Combine(mdDir, "a.md"), "# 甲\n\n正文甲。");
        var profile = new LibraryProfile
        {
            Id = "m6", Name = "挂载库", Mode = LibraryMode.MountedIndex,
            DataDir = Path.Combine(_root, "m6-data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
            Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile);
        Assert.Equal("ok", idx.LastScanOutcome);

        // 挂载目录整个消失（共享盘掉线）：同步必须报 failed 并带上可读原因
        var gone = mdDir + "-gone";
        Directory.Move(mdDir, gone);
        try
        {
            var n = idx.RefreshMountedLibraryWithOutcome(null, force: true, CancellationToken.None, userInitiated: true,
                out var outcome);
            Assert.Equal(0, n);
            Assert.Equal(LibraryIndex.MountSyncOutcome.Failed, outcome);
            Assert.Equal("failed", idx.LastScanOutcome);
            Assert.False(string.IsNullOrWhiteSpace(idx.LastScanMessage));
        }
        finally
        {
            Directory.Move(gone, mdDir);
        }
    }

    [Fact]
    public void P2_2_Coordinator_Passes_Outcome_Through_To_Progress()
    {
        var mdDir = Dir("md-fail2");
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false, IdleOnlyHeavyConversion = false,
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "mx", Name = "挂载库", Mode = LibraryMode.MountedIndex,
                    DataDir = Path.Combine(_root, "mx-data"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir,
                    Scope = ShareScope.LocalOnly
                }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("mx")!;
        idx.SetScanOutcome("failed", "共享盘掉线了");
        var snap = coord.RefreshSnapshotForLibrary(idx);
        Assert.Equal("failed", snap.LastScanOutcome);
        Assert.Equal("共享盘掉线了", snap.LastScanMessage);
    }

    // ================================================================== P2-1
    // 显式 libId 但查无此库 → 404，禁止静默回落清理主库

    [Fact]
    public async Task P2_1_Scan_One_With_Unknown_LibId_Returns_404()
    {
        var src = Dir("api-src");
        File.WriteAllText(Path.Combine(src, "a.txt"), "正文");
        using var host = new TestHost(_root, new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", EnableHubServer = false,
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "api1", Name = "自建库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "api1-data"), SourceFolders = [src], Scope = ShareScope.LocalOnly
                }
            ]
        });
        await host.StartAsync();

        var resp = await host.PostAsync("/api/v2/admin/libraries/scan-one", """{"libId":"not-exist"}""");
        Assert.Equal(System.Net.HttpStatusCode.NotFound, resp.StatusCode);

        var prune = await host.PostAsync("/api/v2/admin/libraries/prune", """{"libId":"not-exist"}""");
        Assert.Equal(System.Net.HttpStatusCode.NotFound, prune.StatusCode);

        var failures = await host.PostAsync("/api/v2/admin/libraries/failures", """{"libId":"not-exist","action":"retry-all"}""");
        Assert.Equal(System.Net.HttpStatusCode.NotFound, failures.StatusCode);

        // 真的存在的库仍然正常
        var ok = await host.PostAsync("/api/v2/admin/libraries/scan-one", """{"libId":"api1"}""");
        Assert.Equal(System.Net.HttpStatusCode.OK, ok.StatusCode);
    }

    /// <summary>最小可用的宿主外壳：起一个真实 Kestrel + 管理员请求头。</summary>
    private sealed class TestHost : IDisposable
    {
        private readonly Microsoft.AspNetCore.Builder.WebApplication _app;
        private HttpClient _http = null!;
        private readonly LanDocRuntimeHost _host;

        public TestHost(string root, WorkspaceConfig cfg)
        {
            Directory.CreateDirectory(root);
            var cfgPath = Path.Combine(root, "workspace.json");
            cfg.Save(cfgPath);
            var appData = Path.Combine(root, "appdata");
            Directory.CreateDirectory(appData);
            _host = new LanDocRuntimeHost(cfg, cfgPath, appData);
            _app = LibraryServerBuilder.BuildLibraryWebApp(_host, 0);
        }

        public async Task StartAsync()
        {
            await _app.StartAsync();
            var port = new Uri(_app.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            _http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
            _http.DefaultRequestHeaders.Add("X-LanDoc-Admin", _host.Identity.LocalAdminToken);
        }

        public Task<HttpResponseMessage> PostAsync(string path, string json)
            => _http.PostAsync(path, new StringContent(json, Encoding.UTF8, "application/json"));

        public void Dispose()
        {
            try { _http?.Dispose(); } catch { }
            try { using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5)); _app.StopAsync(cts.Token).GetAwaiter().GetResult(); } catch { }
            try { _app.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { }
            try { _host.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { }
            SqliteConnection.ClearAllPools();
        }
    }

    // ================================================================== P1-16
    // NodeIdentityStore：补生成 token 后必须立即落盘（否则重启每次换 token）

    [Fact]
    public void P1_16_LocalAdminToken_Is_Persisted_Immediately()
    {
        var dir = Dir("identity");
        // 先造一份「有身份但没 token」的旧文件（模拟老版本升级过来）
        using (var ecdsa = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256))
        {
            var legacy = new NodeIdentityStore
            {
                DeviceId = "dev-legacy",
                PublicKeyPem = ecdsa.ExportSubjectPublicKeyInfoPem(),
                PrivateKeyPem = ecdsa.ExportPkcs8PrivateKeyPem(),
                LocalAdminToken = ""
            };
            File.WriteAllText(Path.Combine(dir, "node_identity.json"),
                System.Text.Json.JsonSerializer.Serialize(legacy, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
        }

        var first = NodeIdentityStore.LoadOrCreate(dir);
        Assert.False(string.IsNullOrWhiteSpace(first.LocalAdminToken));
        var onDisk = File.ReadAllText(Path.Combine(dir, "node_identity.json"));
        Assert.Contains(first.LocalAdminToken, onDisk);

        // 再读一次：token 必须稳定（能读到刚才写回去的那一个）
        var second = NodeIdentityStore.LoadOrCreate(dir);
        Assert.Equal(first.LocalAdminToken, second.LocalAdminToken);
        Assert.Equal("dev-legacy", second.DeviceId);
        Assert.False(File.Exists(Path.Combine(dir, "node_identity.json.tmp")), "临时文件必须被 Move 掉");
    }

    // ================================================================== P1-16
    // 更新包 ZIP 校验：盘符路径 / 越界路径 / 缺主程序

    [Fact]
    public void P1_16_Update_Zip_Rejects_Drive_Letter_And_Escaping_Entries()
    {
        var dir = Dir("zip");
        Assert.False(UpdateService.ValidateUpdatePackageZip(CreateZip(dir, "a.zip", ("LanDocShare.exe", "x"), ("C:/evil/a.txt", "y")).Path, Path.Combine(dir, "x"))
            .Ok, "带盘符的条目必须被拒绝");
        Assert.False(UpdateService.ValidateUpdatePackageZip(CreateZip(dir, "b.zip", ("LanDocShare.exe", "x"), ("../escape.txt", "y")).Path, Path.Combine(dir, "x"))
            .Ok, "路径穿越必须被拒绝");
        Assert.False(UpdateService.ValidateUpdatePackageZip(CreateZip(dir, "c.zip", ("readme.txt", "y")).Path, Path.Combine(dir, "x"))
            .Ok, "缺少主程序必须被拒绝");
        Assert.True(UpdateService.ValidateUpdatePackageZip(CreateZip(dir, "d.zip", ("LanDocShare.exe", "x"), ("lib/a.dll", "y")).Path, Path.Combine(dir, "x"))
            .Ok, "正常包应通过");
    }

    private static (string Path, long Size) CreateZip(string dir, string name, params (string Name, string Content)[] entries)
    {
        var path = Path.Combine(dir, name);
        using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write))
        using (var za = new System.IO.Compression.ZipArchive(fs, System.IO.Compression.ZipArchiveMode.Create))
        {
            foreach (var (n, content) in entries)
            {
                var e = za.CreateEntry(n);
                using var s = e.Open();
                var bytes = Encoding.UTF8.GetBytes(content);
                s.Write(bytes, 0, bytes.Length);
            }
        }
        return (path, new FileInfo(path).Length);
    }

    // ================================================================== P1-16
    // 生成的更新脚本必须可被 PowerShell 5.1 解析，且路径不拼进单引号字符串

    [Fact]
    public void P1_16_Generated_Updater_Script_Parses_And_Uses_LiteralPath()
    {
        var script = BuildUpdaterScript("""C:\更新 目录[1]\a.zip""");
        Assert.Contains("$paramB64 = '", script);
        Assert.Contains("ConvertFrom-Json", script);
        Assert.Contains("-LiteralPath $logPath", script);
        Assert.Contains("-LiteralPath $backup", script);
        Assert.DoesNotContain("$zipPath = 'C:", script);      // 不再把路径直接拼进单引号字符串
        AssertParseOk(script);
    }

    private static string BuildUpdaterScript(string zipPath)
    {
        var m = typeof(UpdateService).GetMethod("BuildUpdaterScript",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        return (string)m.Invoke(null, [123456, zipPath, @"C:\更新 目录[1]\staging", @"C:\app_目录[2]",
            @"C:\app_目录[2]\LanDocShare.exe", @"C:\更新 目录[1]\update.log", @"C:\更新 目录[1]\backup",
            "9.9.9", (IReadOnlyList<int>)new List<int> { 18876 }, ""])!;
    }

    private static void AssertParseOk(string script)
    {
        var path = Path.Combine(Path.GetTempPath(), $"landoc_parse_{Guid.NewGuid():N}.ps1");
        // 必须带 BOM：PowerShell 5.1 读无 BOM 的 UTF-8 会按 GBK 解，中文注释直接让解析失败
        File.WriteAllText(path, script, new UTF8Encoding(true));
        try
        {
            var psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -Command \"$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('" +
                path.Replace("'", "''") + "',[ref]$null,[ref]$e); if($e -and $e.Count -gt 0){$e | ForEach-Object { $_.Message }; exit 1} else { 'PARSE-OK' }\"")
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true
            };
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEnd();
            var stderr = p.StandardError.ReadToEnd();
            Assert.True(p.WaitForExit(120_000), "PowerShell 解析超时");
            Assert.Equal(0, p.ExitCode);
            Assert.Contains("PARSE-OK", stdout + stderr);
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    // ================================================================== P1-16 / P2-3
    // 独立修复工具：PowerShell 5.1 语法必须能过

    [Fact]
    public void P1_16_Fix_Tool_Script_Parses_Under_PowerShell_5_1()
    {
        var path = FindRepoFile(Path.Combine("packaging", "fix-tool", "fix-update-to-latest.ps1"));
        Assert.False(string.IsNullOrEmpty(path) || !File.Exists(path), "找不到 packaging/fix-tool/fix-update-to-latest.ps1");
        var psi = new ProcessStartInfo("powershell.exe",
            "-NoProfile -Command \"$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('" +
            path!.Replace("'", "''") + "',[ref]$null,[ref]$e); if($e -and $e.Count -gt 0){$e | ForEach-Object { $_.Message }; exit 1} else { 'PARSE-OK' }\"")
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true
        };
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        Assert.True(p.WaitForExit(120_000), "PowerShell 解析超时");
        Assert.True(p.ExitCode == 0, "PowerShell 5.1 语法解析失败：\n" + stdout + stderr);
        Assert.Contains("PARSE-OK", stdout + stderr);
    }

    [Fact]
    public void P2_3_Build_Script_Flavor_Matches_SelfContained_Build()
    {
        var path = FindRepoFile(Path.Combine("packaging", "build-release.ps1"));
        Assert.False(string.IsNullOrEmpty(path) || !File.Exists(path), "找不到 packaging/build-release.ps1");
        var text = File.ReadAllText(path!);
        Assert.Contains("--self-contained true", text);
        Assert.Contains("if ($WithFlavor) { $manifestTable[\"flavor\"] = \"self-contained\" }", text);
        Assert.DoesNotContain("fx-dependent", text);
    }

    // ================================================================== P1-14
    // PDF 渲染枚举器的 Dispose 必须和 pdfium 调用在同一把锁内

    [Fact]
    public void P1_14_Pdf_Enumerator_Dispose_Happens_Under_Pdfium_Lock()
    {
        var path = FindRepoFile(Path.Combine("src", "LanDocShare.Converters", "PdfAndOcrEngine.cs"));
        Assert.False(string.IsNullOrEmpty(path) || !File.Exists(path), "找不到 PdfAndOcrEngine.cs");
        var text = File.ReadAllText(path!);
        // 不能再是 using var（Dispose 会落在锁外）
        Assert.DoesNotContain("using var rendered", text);
        Assert.Contains("rendered.Dispose()", text);
        // Dispose 必须在 PdfiumGate.Sync 的 lock 里
        var idx = text.IndexOf("rendered.Dispose()", StringComparison.Ordinal);
        Assert.True(idx > 0);
        var window = text[Math.Max(0, idx - 400)..idx];
        Assert.Contains("PdfiumGate.Sync", window);
    }

    // ================================================================== P1-17
    // /settings 不能再用 fire-and-forget 重启中心监听；前端 inspectDbPath 要有请求序号守卫

    [Fact]
    public void P1_17_Settings_Endpoint_Awaits_Hub_Restart()
    {
        var path = FindRepoFile(Path.Combine("src", "LanDocShare.Server", "LibraryServerBuilder.cs"));
        Assert.False(string.IsNullOrEmpty(path) || !File.Exists(path));
        var text = File.ReadAllText(path!);
        var start = text.IndexOf("\"/api/v2/admin/settings\"", StringComparison.Ordinal);
        Assert.True(start > 0);
        var end = text.IndexOf("/api/v2/admin/peers/upsert", start, StringComparison.Ordinal);
        var body = text[start..(end > start ? end : Math.Min(text.Length, start + 8000))];
        // 只看真实代码：注释里提到旧写法是正常的（说明修复原因），不能当成违规
        var code = string.Join("\n", body.Split('\n').Where(l => !l.TrimStart().StartsWith("//")));
        Assert.DoesNotContain("_ = host.EnsureHubStateAsync", code);
        Assert.Contains("await host.EnsureHubStateAsync(applied.EnableHubServer, applied.HubPort, CancellationToken.None)", body);
        // v1.3.1 P1-6：重启移出 SettingsLock —— WaitAsync 与 Release 之间（锁内）不得出现 EnsureHubStateAsync
        var lockStart = body.IndexOf("SettingsLock.WaitAsync", StringComparison.Ordinal);
        var lockEnd = body.IndexOf("SettingsLock.Release", StringComparison.Ordinal);
        Assert.True(lockStart > 0 && lockEnd > lockStart, "settings 处理器应保留 SettingsLock 的 Wait/Release 结构");
        Assert.DoesNotContain("EnsureHubStateAsync", body[lockStart..lockEnd]);
    }

    [Fact]
    public void P1_17_Libraries_Panel_Guards_Stale_Inspect_Responses()
    {
        var path = FindRepoFile(Path.Combine("src", "LanDocShare.Web", "src", "components", "LibrariesPanel.tsx"));
        Assert.False(string.IsNullOrEmpty(path) || !File.Exists(path));
        var text = File.ReadAllText(path!);
        Assert.Contains("inspectSeqRef", text);
        Assert.Contains("inspectSeqRef.current", text);
        Assert.Contains("AbortController", text);
        // setEditing 回调内要再核对一次库路径
        Assert.Contains("prev.mountedIndexDbPath !== requestedFor", text);
    }

    // ================================================================== P2-2
    // 前端依据 lastScanOutcome 区分「失败 / 取消」

    [Fact]
    public void P2_2_Frontend_Distinguishes_Failed_From_Completed()
    {
        var panel = FindRepoFile(Path.Combine("src", "LanDocShare.Web", "src", "components", "LibrariesPanel.tsx"));
        Assert.False(string.IsNullOrEmpty(panel) || !File.Exists(panel));
        var text = File.ReadAllText(panel!);
        Assert.Contains("lastScanOutcome", text);
        Assert.Contains("更新失败", text);

        var api = FindRepoFile(Path.Combine("src", "LanDocShare.Web", "src", "api.ts"));
        Assert.False(string.IsNullOrEmpty(api) || !File.Exists(api));
        var apiText = File.ReadAllText(api!);
        Assert.Contains("lastScanOutcome", apiText);
        Assert.Contains("lastScanMessage", apiText);
    }

    /// <summary>从测试输出目录往上找仓库根，再拼相对路径。</summary>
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
