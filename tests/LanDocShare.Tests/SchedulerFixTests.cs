using System.Collections.Concurrent;
using System.Reflection;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using LanDocShare.Converters;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 2026-12-01 第三方审查确认的后台调度三处问题（A3 / A4 / N5）的回归测试。
/// 都是真实启动协调器的后台线程来验证「事情到底有没有做」，而不是只看入队。
/// </summary>
public sealed class SchedulerFixTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-sched-" + Guid.NewGuid().ToString("N")[..8]);

    public SchedulerFixTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static object? Get(object o, string field) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(o);

    private static void Set(object o, string field, object value) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(o, value);

    private static void WaitUntil(Func<bool> condition, int timeoutMs, string what)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            if (condition()) return;
            Thread.Sleep(100);
        }
        Assert.Fail("等不到：" + what + "（" + timeoutMs + " 毫秒）");
    }

    private static WorkspaceConfig BaseConfig => new()
    {
        OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false, IdleOnlyHeavyConversion = false
    };

    // ------------------------------------------------------------------ N5

    [Fact]
    public void N5_MountSyncDue_WithExternalDb_Is_False_While_Source_Is_Unchanged()
    {
        var extDir = Directory.CreateDirectory(Path.Combine(_root, "external")).FullName;
        var extDb = Path.Combine(extDir, "index.db");
        // 库打开时会校验它，所以得是一个真的（空的）SQLite 库；IsMountSyncDue 本身只读文件头算签名
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = extDb, Pooling = false }.ToString()))
        {
            conn.Open();
            using var c = conn.CreateCommand();
            c.CommandText = "CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, content TEXT, withdrawn INTEGER DEFAULT 0)";
            c.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();
        var bytes = File.ReadAllBytes(extDb);
        Assert.True(bytes.Length >= 100);
        var mdDir = Directory.CreateDirectory(Path.Combine(_root, "md")).FullName;

        var profile = new LibraryProfile
        {
            Id = "m", Name = "挂载库", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_root, "d"),
            MountedIndexDbPath = extDb, MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile, deferInitialMountSync: true);
        var compute = typeof(LibraryIndex).GetMethod("ComputeExternalDbSignature", BindingFlags.NonPublic | BindingFlags.Static, [typeof(string)])!;
        var dbSig = (string)compute.Invoke(null, [extDb])!;
        Assert.False(string.IsNullOrEmpty(dbSig));

        // 同步成功后存的是完整签名「index.db 签名|md 目录|md 签名」
        idx.SetMeta("mounted_src_db_sig", dbSig + "|" + mdDir + "|mdsig");
        Assert.False(idx.IsMountSyncDue(TimeSpan.FromMinutes(5)));   // 源没动：不该同步（此前恒真）

        // 老库只存了第一段：也认
        idx.SetMeta("mounted_src_db_sig", dbSig);
        Assert.False(idx.IsMountSyncDue(TimeSpan.FromMinutes(5)));

        // 源 index.db 变了（文件头第 24~27 字节是 change counter）
        bytes[26] ^= 0xFF;
        File.WriteAllBytes(extDb, bytes);
        idx.SetMeta("mounted_src_db_sig", dbSig + "|" + mdDir + "|mdsig");
        Assert.True(idx.IsMountSyncDue(TimeSpan.FromMinutes(5)));
    }

    // ------------------------------------------------------------------ A3

    [Fact]
    public void A3_Scan_One_On_Mounted_Library_Is_Actually_Synced_After_The_First_Sync()
    {
        var mdDir = Directory.CreateDirectory(Path.Combine(_root, "mounted")).FullName;
        File.WriteAllText(Path.Combine(mdDir, "a.md"), "# 甲\n\n正文甲。");
        var cfg = BaseConfig;
        cfg.Libraries =
        [
            new LibraryProfile
            {
                Id = "m", Name = "挂载库", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_root, "d"),
                MountedIndexDbPath = "", MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly
            }
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();

        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 1, 20000, "挂载库首次同步");
        WaitUntil(() => (bool)Get(coord, "_mountSyncedOnce")!, 10000, "「首次同步已完成」标记");

        // 这次要验证的只有「点名」这一条路：把文件监听关掉（否则新文件会经防抖线程同步进来，分不出新旧代码）
        foreach (var w in (List<FileSystemWatcher>)Get(coord, "_watchers")!) w.EnableRaisingEvents = false;
        Thread.Sleep(2500);   // 让防抖队列里已有的事件排空
        Set(coord, "_mountDirty", false);
        ((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!).Clear();

        // 源目录有了新内容，但没有任何文件事件
        File.WriteAllText(Path.Combine(mdDir, "b.md"), "# 乙\n\n正文乙。");
        Thread.Sleep(400);
        Assert.Equal(1, coord.GetWorkspaceSummary().TotalVisibleDocs);   // 确认没被别的路径同步进来

        var pending = (ConcurrentDictionary<string, byte>)Get(coord, "_pendingRetryLibs")!;
        var idx = coord.GetPrimaryOrById("m")!;
        var tickBefore = coord.RefreshSnapshotForLibrary(idx).ScanDoneTick;
        coord.ScanLibrary("m");                                          // 卡片上的「立即更新」
        // 界面等的就是这个信号：这一库「最近一轮处理结束」的时刻变新了
        WaitUntil(() => coord.RefreshSnapshotForLibrary(idx).ScanDoneTick > tickBefore, 15000, "点名后这一库处理结束（scanDoneTick 变新）");
        Assert.False(coord.RefreshSnapshotForLibrary(idx).Phase.Contains("converting"));
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 2, 15000, "点名后挂载库被同步，新文档入库");
        WaitUntil(() => !pending.ContainsKey("m"), 5000, "点名被消费");
    }

    // ------------------------------------------------------------------ A4

    [Fact]
    public void A4_Background_Work_Arriving_While_Busy_Is_Kept_Until_Idle()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        File.WriteAllText(Path.Combine(src, "忙时新增.txt"), "忙时新增的正文，专有词 BUSYHOUR。");
        var cfg = BaseConfig;
        cfg.IdleOnlyHeavyConversion = true;                              // 开了「仅空闲时转换」
        cfg.Libraries =
        [
            new LibraryProfile
            {
                Id = "s", Name = "自建库", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "d"),
                SourceFolders = [src], Scope = ShareScope.LocalOnly
            }
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => false;                  // 机器一直忙
        coord.Start();
        var wake = (ManualResetEventSlim)Get(coord, "_wakeWorker")!;

        WaitUntil(() => (bool)Get(coord, "_mountSyncedOnce")!, 10000, "首轮跑完");
        Thread.Sleep(1500);
        Set(coord, "_mountDirty", false);
        ((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!).Clear();

        // 忙碌期间来了一份需要后台转换的文档（防抖线程的快速通道处理不了时，做的就是「置脏 + 唤醒」）。
        // 文件在 Start() 之前就落盘，避免明文快速通道绕过「仅空闲时转换」直接把正文入库——
        // 那样这条用例就测不到调度本身了。
        ((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!)["s"] = 1;
        wake.Set();
        Thread.Sleep(4000);                                              // 后台至少轮询过一轮
        Assert.True(((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!).ContainsKey("s"), "机器忙、这一轮被跳过，待办必须留着");   // 此前在这里被清掉

        // 机器空闲了：不需要再有任何文件变动，下一次轮询就把它做掉
        coord.IsUserIdleOverrideForTests = () => true;
        wake.Set();
        WaitUntil(() => !((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!).ContainsKey("s"), 10000, "空闲后待办被认领处理");

        // P1-11 回归：不能只断言「标记被清掉」——那只说明这一轮被认领了。
        // 真正要保证的是「忙碌期间攒下的文档，转入空闲后确实完成了转换、并且能被检索到」。
        // （此前逐库筛选条件里漏了 !sourceDirty，标记被清掉却一个库都没跑，文档永远不入库。）
        var idx = coord.GetPrimaryOrById("s")!;
        WaitUntil(() => idx.Search("BUSYHOUR", "", 10, false).Results.Count > 0, 15000,
            "忙碌期间新增的文档在空闲后完成转换并可检索");
        Assert.Contains(idx.Search("BUSYHOUR", "", 10, false).Results, h => h.Title.Contains("忙时新增"));
    }

    /// <summary>跑一轮全量扫描并等它结束。last_scan 只精确到秒：先跨过当前这一秒，免得和上一轮的值相同。</summary>
    private static void Rescan(LibraryIndexingCoordinator coord, LibraryIndex idx, string what)
    {
        var before = idx.GetMeta("last_scan");
        Thread.Sleep(1100);
        coord.TriggerImmediateScanAll();
        WaitUntil(() => idx.GetMeta("last_scan") != before, 15000, what);
        Thread.Sleep(300);
    }

    // ------------------------------------------------------------------ A2

    [Fact]
    public void A2_Source_Folder_Temporarily_Unreachable_Is_Not_Treated_As_Deleted_And_Prune_Is_Refused()
    {
        var srcA = Directory.CreateDirectory(Path.Combine(_root, "A")).FullName;
        var srcB = Directory.CreateDirectory(Path.Combine(_root, "B")).FullName;
        File.WriteAllText(Path.Combine(srcA, "a.txt"), "正文甲。");
        File.WriteAllText(Path.Combine(srcB, "b.txt"), "正文乙。");
        var cfg = BaseConfig;
        cfg.Libraries =
        [
            new LibraryProfile
            {
                Id = "s", Name = "自建库", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "d"),
                SourceFolders = [srcA, srcB], Scope = ShareScope.LocalOnly
            }
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        coord.TriggerImmediateScanAll();   // 文件在启动前就存在，没有文件事件：显式扫一轮
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 2, 20000, "两篇入库");
        var idx = coord.GetPrimaryOrById("s")!;
        foreach (var w in (List<FileSystemWatcher>)Get(coord, "_watchers")!) w.EnableRaisingEvents = false;
        Thread.Sleep(2500);
        Set(coord, "_mountDirty", false);
        ((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!).Clear();

        // B 这个源目录掉线了（用改名模拟）。再跑一次全量扫描
        var bOffline = srcB + "-offline";
        Directory.Move(srcB, bOffline);
        Rescan(coord, idx, "全量扫描完成");

        // 掉线目录里的文档没有被判缺失；卡片上也不会出现「清理缺失源」
        Assert.False(idx.ReadKnownStates()["B/b.txt.md"].SourceMissing);
        Assert.Contains("没访问到", coord.LastScanError ?? "");

        // 这时点「清理」：拒绝，一篇都不删
        Assert.True(idx.HasUnreachableSourceFolder(out var which));
        Assert.Equal(srcB, which);
        Assert.Equal(0, idx.PruneGoneDocuments());
        Assert.Equal(2, idx.Stats());

        // A 里真的删了一篇：照常判缺失（真删的仍然管用）
        File.Delete(Path.Combine(srcA, "a.txt"));
        Rescan(coord, idx, "第二次全量扫描完成");
        Assert.True(idx.ReadKnownStates()["A/a.txt.md"].SourceMissing);
        // B 还掉线：仍然拒绝清理
        Assert.Equal(0, idx.PruneGoneDocuments());
        Assert.Equal(2, idx.Stats());

        // B 恢复了：只清掉真删的那一篇
        Directory.Move(bOffline, srcB);
        Rescan(coord, idx, "第三次全量扫描完成");
        Assert.False(idx.HasUnreachableSourceFolder(out _));
        Assert.Equal(1, idx.PruneGoneDocuments());
        Assert.Equal(1, idx.Stats());
        Assert.True(idx.ReadKnownStates().ContainsKey("B/b.txt.md"));
    }

    [Fact]
    public void A2_Enumeration_Reports_Unreachable_Roots_And_Subdirectories()
    {
        var ok = Directory.CreateDirectory(Path.Combine(_root, "ok")).FullName;
        File.WriteAllText(Path.Combine(ok, "x.txt"), "x");
        var missing = Path.Combine(_root, "not-mounted");
        var scan = LibraryIndexingCoordinator.ScanCandidateFilesEx([ok, missing, "", missing]);
        Assert.Single(scan.Files);
        Assert.Equal([missing], scan.UnreachableDirs);          // 去重；空路径忽略
        // 老入口保持原行为
        Assert.Single(LibraryIndexingCoordinator.ScanCandidateFiles([ok, missing]));
    }

    // ------------------------------------------------------------------ N3 在真实界面里暴露的漏洞（发 1.2.33 后实测）

    [Fact]
    public void N3_Scan_One_On_Source_Library_Without_New_Documents_Still_Signals_Completion()
    {
        // 最常见的情形：库没有变化，用户点了卡片上的「立即更新」。后台几毫秒就处理完（提前返回），
        // 但界面等的是「处理结束」信号——此前这个信号只在「有新文档要转换」时才发，于是界面一直停在「更新中…」。
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        File.WriteAllText(Path.Combine(src, "a.txt"), "正文甲。");
        var cfg = BaseConfig;
        cfg.Libraries =
        [
            new LibraryProfile
            {
                Id = "s", Name = "自建库", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "d"),
                SourceFolders = [src], Scope = ShareScope.LocalOnly
            }
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        coord.TriggerImmediateScanAll();
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 1, 20000, "首轮入库");
        var idx = coord.GetPrimaryOrById("s")!;
        foreach (var w in (List<FileSystemWatcher>)Get(coord, "_watchers")!) w.EnableRaisingEvents = false;
        Thread.Sleep(2500);
        Set(coord, "_mountDirty", false);
        ((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!).Clear();

        var pending = (ConcurrentDictionary<string, byte>)Get(coord, "_pendingRetryLibs")!;
        for (int round = 1; round <= 2; round++)              // 连点两次，每次都要有信号
        {
            // 注意要读界面真正读的那份（GetAllLibraryStates 返回缓存快照）；RefreshSnapshotForLibrary 会顺手重建快照，
            // 正好把这个 bug 掩盖掉（1.2.34 就是这样漏掉的）。
            long Tick() => coord.GetAllLibraryStates().First(x => x.Profile.Id == "s").Progress.ScanDoneTick;
            coord.RefreshSnapshotForLibrary(idx);   // 预热：让缓存里有旧条目（生产上界面早就刷过）
            var tickBefore = Tick();
            coord.ScanLibrary("s");
            WaitUntil(() => Tick() > tickBefore, 15000,
                "第 " + round + " 次：没有新文档时点名也要发「处理结束」信号");
            WaitUntil(() => !pending.ContainsKey("s"), 5000, "第 " + round + " 次：点名被消费");
            Assert.Equal(1, coord.GetWorkspaceSummary().TotalVisibleDocs);
            Thread.Sleep(300);
        }
    }

    [Fact]
    public void N3_User_Initiated_Scan_Is_Not_Postponed_By_IdleOnly_While_The_Machine_Is_Busy()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        File.WriteAllText(Path.Combine(src, "a.txt"), "正文甲。");
        var cfg = BaseConfig;
        cfg.IdleOnlyHeavyConversion = true;                 // 开了「仅空闲时转换」
        cfg.Libraries =
        [
            new LibraryProfile
            {
                Id = "s", Name = "自建库", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "d"),
                SourceFolders = [src], Scope = ShareScope.LocalOnly
            }
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;       // 先空闲，让首轮入库
        coord.Start();
        coord.TriggerImmediateScanAll();
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 1, 20000, "首轮入库");
        var idx = coord.GetPrimaryOrById("s")!;
        foreach (var w in (List<FileSystemWatcher>)Get(coord, "_watchers")!) w.EnableRaisingEvents = false;
        Thread.Sleep(2500);
        Set(coord, "_mountDirty", false);
        ((System.Collections.Concurrent.ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!).Clear();

        coord.IsUserIdleOverrideForTests = () => false;      // 机器正忙
        var pending = (ConcurrentDictionary<string, byte>)Get(coord, "_pendingRetryLibs")!;
        long Tick() => coord.GetAllLibraryStates().First(x => x.Profile.Id == "s").Progress.ScanDoneTick;
        coord.RefreshSnapshotForLibrary(idx);   // 预热：让缓存里有旧条目（生产上界面早就刷过）
        var tickBefore = Tick();
        coord.ScanLibrary("s");                              // 用户明确点的更新：不该等空闲
        WaitUntil(() => Tick() > tickBefore, 15000, "机器忙时用户点的更新也要马上处理");
        WaitUntil(() => !pending.ContainsKey("s"), 5000, "点名被消费");
    }

    // ------------------------------------------------------------------ 运行中新建的挂载库要能自己完成首次同步

    [Fact]
    public void Mounted_Library_Created_At_Runtime_Gets_Its_First_Sync_Without_Pressing_Scan()
    {
        // 2026-12-01 真机实测（笔记本，普通成员第一次用「挂载已有知识库」）：挂载成功，但卡片一直 0 篇、状态停在「等待校验来源」。
        // 原因：11-30 把挂载库从「每 30 秒无条件同步」改成只在「显式扫描 / 启动后首次 / 有变动 / 被点名」时同步之后，
        // 运行中新建的挂载库哪一条都不占——程序早就启动过了，也没人点扫描，新目录上的监听器还没收到过事件。
        var mdDir = Directory.CreateDirectory(Path.Combine(_root, "mounted-later")).FullName;
        File.WriteAllText(Path.Combine(mdDir, "a.md"), "# 甲" + Environment.NewLine + Environment.NewLine + "正文甲。");
        var cfg = BaseConfig;
        cfg.Libraries = [];                                   // 启动时一个库都没有
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        Thread.Sleep(1500);                                   // 让后台先空转几轮：确保不是「启动后首次」那条路救的

        cfg.Libraries =
        [
            new LibraryProfile
            {
                Id = "m2", Name = "后来挂载的库", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_root, "d2"),
                MountedIndexDbPath = "", MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly
            }
        ];
        coord.ReloadLibraries();                              // 等于「保存配置」之后程序做的事
        // 不点「立即扫描更新」、不点卡片「立即更新」——只等
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 1, 20000, "运行中新建的挂载库自己完成首次同步");
        Assert.Equal(1, coord.GetAllLibraryStates().First(x => x.Profile.Id == "m2").Progress.VisibleDocs);
    }
}
