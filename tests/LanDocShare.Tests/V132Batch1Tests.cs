// v1.3.2 第一批实施任务回归测试（院内反馈 #1 / #3 / #6 / #8 / #9 + 本机同名库防撞）。
//
// 覆盖：
//   · #1 忽略=持久跳过直到显式恢复：普通增量、明文快速通道、全局 forced 扫描都持续跳过；
//     restore-retry 清除失败记录（含 size+mtime 指纹）并只把该库排进定向队列；
//   · #1 活跃进度保护：库正在转换时，忽略/重试/ReloadLibraries 触发的快照刷新只更新计数，
//     绝不覆盖 Phase / ConvertedThisRun / PendingDocs / EtaSeconds / CurrentFile / Message；
//   · #1/#8 按库独立队列与单调变更代次：扫描期间新到的文件事件绝不被 Completed 清掉；
//     暂停期间绝不提前消费 _forceImmediateRun / _pendingRetryLibs / _sourceNeedsInitialScan，恢复后自动执行；
//   · #3 保存库按差异精准调度：新建自建库 C 时挂载库 A 与自建库 B 不重扫不重读；仅改名称零扫描；
//     无关配置变更（CloneLibrary 换引用）不中断正在跑的 RunSourceLibraryPass（结构指纹代替引用比较）；
//   · #8 scan-one 返回 taskId/state（running/queued），排队中的库快照 phase="queued"；
//   · #6 手选 Markdown 目录不被自动探测覆盖（即使 DB 父目录也含 .md）；reprobe=true 才切回 Auto；
//   · #9 open-local 按 libId 精准打开、target=source/markdown/auto、原件未登记时回退 Markdown 副本、
//     纯索引无实体 .md 给出明确提示；
//   · 同名库默认 DataDir 恒带 _{id}，两个同名库不落到同一数据目录。
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using LanDocShare.Converters;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V132Batch1Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-v132-" + Guid.NewGuid().ToString("N")[..8]);

    public V132Batch1Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ------------------------------------------------------------------ 夹具

    private static object? Get(object o, string field) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(o);

    private static void Set(object o, string field, object value) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(o, value);

    private static ConcurrentDictionary<string, byte> DirtyMap(object coord) =>
        (ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!;

    private static ConcurrentDictionary<string, long> GenMap(object coord) =>
        (ConcurrentDictionary<string, long>)Get(coord, "_dirtySourceGen")!;

    private static ConcurrentDictionary<string, byte> PendingMap(object coord) =>
        (ConcurrentDictionary<string, byte>)Get(coord, "_pendingRetryLibs")!;

    private static void WaitUntil(Func<bool> condition, int timeoutMs, string what)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            if (condition()) return;
            Thread.Sleep(80);
        }
        Assert.Fail("等不到：" + what + "（" + timeoutMs + " 毫秒）");
    }

    private static WorkspaceConfig BaseConfig => new()
    {
        OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false, IdleOnlyHeavyConversion = false
    };

    private static LibraryProfile SourceLib(string id, string name, string dataDir, params string[] folders) => new()
    {
        Id = id, Name = name, Mode = LibraryMode.SourceFolders, DataDir = dataDir,
        SourceFolders = [.. folders], Scope = ShareScope.LocalOnly
    };

    private static LibraryProfile MountedMdLib(string id, string name, string dataDir, string mdDir) => new()
    {
        Id = id, Name = name, Mode = LibraryMode.MountedIndex, DataDir = dataDir,
        MountedIndexDbPath = "", MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly
    };

    private static void DisableWatchers(object coord)
    {
        foreach (var w in (List<FileSystemWatcher>)Get(coord, "_watchers")!) w.EnableRaisingEvents = false;
    }

    private static string ReadMeta(LibraryIndex idx, string key) => idx.GetMeta(key, "");

    /// <summary>禁用监听器后排空防抖队列，再清掉被动置上的脏/挂载标记，让后续断言只反映我们主动触发的路径。</summary>
    private static void QuietDown(object coord)
    {
        DisableWatchers(coord);
        Thread.Sleep(2500);
        Set(coord, "_mountDirty", false);
        DirtyMap(coord).Clear();
    }

    // ================================================================== #1 持久忽略 + 恢复重试

    [Fact]
    public void A1_Ignore_Is_Persistent_Across_Incremental_Forced_And_FastChannel_RestoreRetry_Requeues_Only_That_Lib()
    {
        var src1 = Directory.CreateDirectory(Path.Combine(_root, "src1", "T")).FullName;
        var src2 = Directory.CreateDirectory(Path.Combine(_root, "src2")).FullName;
        var ignoredFile = Path.Combine(src1, "忽略我.txt");
        var okFile = Path.Combine(src2, "正常文档.txt");
        File.WriteAllText(ignoredFile, "被忽略的正文，关键词 IGNOREKEYWORD。");
        File.WriteAllText(okFile, "正常入库的正文，关键词 OKKEYWORD。");

        // 预先在同一个 index.db 里记一条「已忽略」的失败记录（coordinator 还没建自己的连接）
        var dataDir = Path.Combine(_root, "d");
        var preProfile = SourceLib("s1", "自建一", dataDir, Path.Combine(_root, "src1"));
        // 相对路径必须和真实扫描一致：{顶层文件夹名}/{子路径}.md（TryGetRelPath 就是扫描用的算法）
        var ignoredRel = LibraryIndexingCoordinator.TryGetRelPath(preProfile, ignoredFile)! + ".md";
        using (var preIdx = new LibraryIndex(preProfile, deferInitialMountSync: true))
        {
            var fi = new FileInfo(ignoredFile);
            preIdx.RecordFailure(ignoredRel, ignoredFile, fi.Length,
                new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeSeconds(), "no_office");
            preIdx.SetFailureIgnored(ignoredRel, true);
        }
        SqliteConnection.ClearAllPools();

        var cfg = BaseConfig;
        cfg.Libraries =
        [
            preProfile,
            SourceLib("s2", "自建二", Path.Combine(_root, "d2"), Path.Combine(_root, "src2"))
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();

        var idx = coord.GetPrimaryOrById("s1")!;
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 1, 20000, "首次补扫完成（忽略项被跳过）");
        Thread.Sleep(400);
        Assert.Equal(1, coord.GetWorkspaceSummary().TotalVisibleDocs);   // 忽略项没有入库
        Assert.DoesNotContain(idx.Search("IGNOREKEYWORD", "", 10, false).Results, h => h.Title.Contains("忽略我"));

        QuietDown(coord);

        // 全局 forced 扫描（右上角「立即扫描更新」）也不能把忽略项捞回来
        var tick0 = coord.RefreshSnapshotForLibrary(idx).ScanDoneTick;
        coord.TriggerImmediateScanAll();
        WaitUntil(() => coord.RefreshSnapshotForLibrary(idx).ScanDoneTick > tick0, 15000, "全局扫描结束");
        Assert.Equal(1, coord.GetWorkspaceSummary().TotalVisibleDocs);

        // 明文快速通道同样跳过（v1.3.2 新加的前置检查）
        idx = coord.GetPrimaryOrById("s1")!;
        var fastInvoke = typeof(LibraryIndexingCoordinator).GetMethod("TryFastConvertPlainFile",
            BindingFlags.Instance | BindingFlags.NonPublic)!;
        var fastOk = (bool)fastInvoke.Invoke(coord, [idx, ignoredFile])!;
        Assert.False(fastOk);
        Assert.Equal(1, coord.GetWorkspaceSummary().TotalVisibleDocs);

        // 恢复并重试：暂停后台消费，先验证「只排了这一个库」
        cfg.Paused = true;
        Thread.Sleep(300);
        Assert.True(coord.RestoreAndRetryFailure("s1", ignoredRel), "存在失败记录，应返回 true");
        var pending = PendingMap(coord);
        Assert.True(pending.ContainsKey("s1"));
        Assert.False(pending.ContainsKey("s2"), "只排这一个库，其它库不受影响");
        Assert.False(idx.ReadFailuresMap().ContainsKey(ignoredRel), "失败记录（含指纹与忽略标记）已删除");

        // 恢复后台：只对 s1 跑一轮非强制扫描，被忽略的文档这次入库
        cfg.Paused = false;
        var wake = (ManualResetEventSlim)Get(coord, "_wakeWorker")!;
        wake.Set();
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 2, 20000, "恢复并重试后完成转换");
        Assert.Contains(idx.Search("IGNOREKEYWORD", "", 10, false).Results, h => h.Title.Contains("忽略我"));
        Assert.False(idx.ReadFailuresMap().ContainsKey(ignoredRel));
    }

    // ================================================================== #1 活跃进度保护

    [Fact]
    public void A2_Active_Converting_Snapshot_Survives_Refresh_Counts_Only()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("s1", "自建库", Path.Combine(_root, "d"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("s1")!;

        // 伪造一份「正在转换」的活跃快照，并把该库标记为活跃工作位
        var prev = new LibraryRuntimeProgress("s1", "converting", 99, 99, 3, 7, 42, 5, 1, 2,
            "旧时间戳", "正在转换的文件.docx", "正在解析：第 4 篇",
            ScanDoneTick: 12345, LastScanOutcome: "ok", LastScanMessage: "", IgnoredFailedDocs: 4);
        ((ConcurrentDictionary<string, LibraryRuntimeProgress>)Get(coord, "_progress")!)["s1"] = prev;
        Set(coord, "_activeWorkingLibId", "s1");

        // 默认 preserve=true：只刷新计数，进度字段原样保留
        var snap = coord.RefreshSnapshotForLibrary(idx);
        Assert.Equal("converting", snap.Phase);
        Assert.Equal(3, snap.ConvertedThisRun);
        Assert.Equal(7, snap.PendingDocs);
        Assert.Equal(42, snap.EtaSeconds);
        Assert.Equal("正在转换的文件.docx", snap.CurrentFile);
        Assert.Equal("正在解析：第 4 篇", snap.Message);
        Assert.Equal(12345L, snap.ScanDoneTick);
        Assert.Equal(idx.DetailedCounts().Total, snap.TotalDocs);        // 计数类字段确实被刷新了
        Assert.Equal(idx.DetailedCounts().Visible, snap.VisibleDocs);

        // 只有工作线程一轮真正结束才允许恢复真实状态
        Set(coord, "_activeWorkingLibId", "");
        var done = coord.RefreshSnapshotForLibrary(idx, preserveActiveProgress: false);
        Assert.Equal("serving", done.Phase);
        Assert.Equal(0, done.ConvertedThisRun);
        Assert.Equal(0, done.PendingDocs);
        Assert.Equal("", done.CurrentFile);
    }

    // ================================================================== #1/#8 变更代次：扫描期间的新事件绝不丢

    [Fact]
    public void A3_File_Event_Mid_Scan_Keeps_Dirty_Flag_Via_Monotonic_Generation()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        foreach (var name in new[] { "甲.txt", "乙.txt", "丙.txt" })
            File.WriteAllText(Path.Combine(src, name), $"正文{name}，关键词 GEN{name}。");

        var cfg = BaseConfig;
        cfg.IdleOnlyHeavyConversion = true;   // 让 idle 覆点在扫描循环内被调用，作为确定的注入点
        cfg.Libraries = [SourceLib("s1", "自建库", Path.Combine(_root, "d"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("s1")!;
        DisableWatchers(coord);              // 排除真实文件事件的干扰，事件用反射手工注入
        int idleCalls = 0;
        coord.IsUserIdleOverrideForTests = () =>
        {
            // 前两次调用：一次在 canRunHeavy（进扫描前）、一次在扫描循环第 1 篇转换前 —— 相当于「扫描期间来了新事件」。
            // 注意：这里不能提前 Set wake，否则第一轮结束后马上又跑第二轮，把断言前的“保留”状态消费掉。
            if (Interlocked.Increment(ref idleCalls) <= 2)
                GenMap(coord).AddOrUpdate("s1", 1, (_, v) => v + 1);
            return true;
        };
        DirtyMap(coord)["s1"] = 1;
        GenMap(coord)["s1"] = 1;
        // 构造函数里 ReloadLibraries 已经 Set 过唤醒事件：先把它复位，
        // 否则第一轮结束后底部等待立即返回、马上又跑第二轮，把断言窗口吃掉。
        ((ManualResetEventSlim)Get(coord, "_wakeWorker")!).Reset();
        coord.Start();

        // 第一轮：全部转换完成并报 ok，但代次已变 → 脏标记必须保留（旧实现在这里把它清掉）。
        // 不发 wake：第一轮由启动延时自然开始，结束后工作线程睡 30 秒，给断言留出稳定的窗口。
        WaitUntil(() => idx.LastScanOutcome == "ok" && coord.GetWorkspaceSummary().TotalVisibleDocs >= 3,
            30000, "第一轮扫描完成且 3 篇入库");
        long genAfter = GenMap(coord).GetValueOrDefault("s1");
        bool dirtyAfter = DirtyMap(coord).ContainsKey("s1");
        Assert.True(dirtyAfter,
            $"扫描期间代次被推高：即使本轮 Completed 也不允许清脏标记，否则新事件丢失（idleCalls={idleCalls}, gen={genAfter}）");

        // 代次稳定后的下一轮：正常清理
        coord.IsUserIdleOverrideForTests = () => true;
        ((ManualResetEventSlim)Get(coord, "_wakeWorker")!).Set();
        WaitUntil(() => !DirtyMap(coord).ContainsKey("s1"), 15000, "代次稳定后脏标记被正常清理");
        Assert.Equal(3, coord.GetWorkspaceSummary().TotalVisibleDocs);
    }

    // ================================================================== #8 暂停不吞请求 + 补扫

    [Fact]
    public void A4_Paused_Does_Not_Swarm_Queues_And_Resume_Runs_Them_All()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        File.WriteAllText(Path.Combine(src, "暂停前.txt"), "暂停测试正文，关键词 PAUSEKEY。");
        var cfg = BaseConfig;
        cfg.Paused = true;                   // 暂停状态下启动
        cfg.Libraries = [SourceLib("s1", "自建库", Path.Combine(_root, "d"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();

        // 暂停中触发的「立即扫描更新」与「立即更新」必须原样保留
        coord.TriggerImmediateScanAll();
        var (taskId, state) = coord.ScanLibraryWithState("s1");
        Assert.False(string.IsNullOrWhiteSpace(taskId));
        Assert.Equal("running", state);      // 没有别的库在转换 → 直接可跑（但全局暂停，先排队等着）
        Assert.True(PendingMap(coord).ContainsKey("s1"));
        Assert.True(((ConcurrentDictionary<string, byte>)Get(coord, "_sourceNeedsInitialScan")!).ContainsKey("s1"));

        Thread.Sleep(1200);                  // 让后台至少空转过一轮（暂停分支什么都不消费）
        ((ManualResetEventSlim)Get(coord, "_wakeWorker")!).Set();
        Thread.Sleep(1200);
        Assert.True((bool)Get(coord, "_forceImmediateRun")!, "暂停期间 _forceImmediateRun 绝不能被提前清零");
        Assert.True(PendingMap(coord).ContainsKey("s1"), "暂停期间点名不能被消费");
        Assert.Equal(0, coord.GetWorkspaceSummary().TotalVisibleDocs);

        // 恢复后自动按队列执行：补扫把文档入库
        cfg.Paused = false;
        ((ManualResetEventSlim)Get(coord, "_wakeWorker")!).Set();
        var idx = coord.GetPrimaryOrById("s1")!;
        WaitUntil(() => idx.Search("PAUSEKEY", "", 10, false).Results.Count > 0, 20000, "恢复后自动完成补扫");
        Assert.False(PendingMap(coord).ContainsKey("s1"));
        Assert.False(((ConcurrentDictionary<string, byte>)Get(coord, "_sourceNeedsInitialScan")!).ContainsKey("s1"));

        // 暂停中新建的库，恢复后同样自动补扫
        var src2 = Directory.CreateDirectory(Path.Combine(_root, "src2")).FullName;
        File.WriteAllText(Path.Combine(src2, "暂停中新建.txt"), "暂停中新建的库，关键词 LATEKEY。");
        cfg.Paused = true;
        cfg.Libraries.Add(SourceLib("s2", "二库", Path.Combine(_root, "d2"), src2));
        coord.ReloadLibraries();
        Assert.True(((ConcurrentDictionary<string, byte>)Get(coord, "_sourceNeedsInitialScan")!).ContainsKey("s2"));
        Thread.Sleep(1000);
        ((ManualResetEventSlim)Get(coord, "_wakeWorker")!).Set();
        Thread.Sleep(800);
        Assert.True(((ConcurrentDictionary<string, byte>)Get(coord, "_sourceNeedsInitialScan")!).ContainsKey("s2"),
            "暂停期间补扫待办不能被消费");
        cfg.Paused = false;
        ((ManualResetEventSlim)Get(coord, "_wakeWorker")!).Set();
        var idx2 = coord.GetPrimaryOrById("s2")!;
        WaitUntil(() => idx2.Search("LATEKEY", "", 10, false).Results.Count > 0, 20000, "暂停中新建的库在恢复后完成补扫");
    }

    // ================================================================== #3 新建库精准调度 + 无关变更零扫描 + 结构指纹

    [Fact]
    public void B1_New_Source_Library_Touches_Nothing_Else_And_Name_Change_Runs_Zero_Scan()
    {
        var mdA = Directory.CreateDirectory(Path.Combine(_root, "mdA")).FullName;
        File.WriteAllText(Path.Combine(mdA, "挂载文档.md"), "# 挂载库文档\n\n正文甲 MOUNTA。");
        var srcB = Directory.CreateDirectory(Path.Combine(_root, "srcB")).FullName;
        File.WriteAllText(Path.Combine(srcB, "乙文档.txt"), "自建库正文，关键词 SRCB。");

        var cfg = BaseConfig;
        cfg.Libraries =
        [
            MountedMdLib("mA", "挂载库甲", Path.Combine(_root, "dA"), mdA),
            SourceLib("sB", "自建库乙", Path.Combine(_root, "dB"), srcB)
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 2, 20000, "挂载库首同步 + 自建库补扫完成");
        QuietDown(coord);

        var idxB = coord.GetPrimaryOrById("sB")!;
        var idxA = coord.GetPrimaryOrById("mA")!;
        long tickB0 = coord.RefreshSnapshotForLibrary(idxB, false).ScanDoneTick;
        long tickA0 = coord.RefreshSnapshotForLibrary(idxA, false).ScanDoneTick;
        string lastScanB0 = ReadMeta(idxB, "last_scan");

        // 新建自建库 C：只排 C（补扫待办），A/B 的标记与时间戳都不动
        var srcC = Directory.CreateDirectory(Path.Combine(_root, "srcC")).FullName;
        File.WriteAllText(Path.Combine(srcC, "丙文档.txt"), "新库正文，关键词 SRCC。");
        cfg.Libraries.Add(SourceLib("sC", "自建库丙", Path.Combine(_root, "dC"), srcC));
        coord.ReloadLibraries();

        var initial = (ConcurrentDictionary<string, byte>)Get(coord, "_sourceNeedsInitialScan")!;
        Assert.True(initial.ContainsKey("sC"));
        Assert.False(initial.ContainsKey("sB"));
        Assert.Empty(DirtyMap(coord));
        var mountNeeds = (ConcurrentDictionary<string, byte>)Get(coord, "_mountNeedsFirstSync")!;
        Assert.False(mountNeeds.ContainsKey("mA"), "已有挂载库不因别人新建而重读");

        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 3, 20000, "新库 C 完成补扫");
        var idxC = coord.GetPrimaryOrById("sC")!;
        Assert.Contains(idxC.Search("SRCC", "", 10, false).Results, h => h.Title.Contains("丙文档"));
        Assert.Equal(tickB0, coord.RefreshSnapshotForLibrary(idxB, false).ScanDoneTick);   // B 没被重扫
        Assert.Equal(lastScanB0, ReadMeta(idxB, "last_scan"));
        Assert.Equal(tickA0, coord.RefreshSnapshotForLibrary(idxA, false).ScanDoneTick);   // A 没被重读
        Assert.False(mountNeeds.ContainsKey("mA"));

        // 仅改 B 的名称：零扫描
        Thread.Sleep(1100);
        var renamed = SourceLib("sB", "自建库乙-改名", Path.Combine(_root, "dB"), srcB);
        var posB = cfg.Libraries.FindIndex(l => l.Id == "sB");
        cfg.Libraries[posB] = renamed;
        coord.ReloadLibraries();
        Thread.Sleep(2500);
        Assert.Equal(lastScanB0, ReadMeta(idxB, "last_scan"));
        Assert.Equal(tickB0, coord.RefreshSnapshotForLibrary(idxB, false).ScanDoneTick);
        Assert.Empty(DirtyMap(coord));
        Assert.False(((ConcurrentDictionary<string, byte>)Get(coord, "_sourceNeedsInitialScan")!).ContainsKey("sB"));
    }

    [Fact]
    public void B2_Unrelated_Settings_Save_Does_Not_Abort_Running_Pass_Structure_Fingerprint()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        foreach (var name in new[] { "一.txt", "二.txt", "三.txt" })
            File.WriteAllText(Path.Combine(src, name), $"指纹测试{name}，关键词 FP{name}。");

        var cfg = BaseConfig;
        cfg.IdleOnlyHeavyConversion = true;   // 用 idle 覆点在扫描循环内注入「保存设置」
        cfg.Libraries = [SourceLib("s1", "自建库", Path.Combine(_root, "d"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("s1")!;
        DisableWatchers(coord);
        int idleCalls = 0;
        coord.IsUserIdleOverrideForTests = () =>
        {
            // 扫描循环第 1 篇转换前：模拟「用户保存了设置」——CloneLibrary 换引用 + 只改名称 + ReloadLibraries
            if (Interlocked.Increment(ref idleCalls) == 1)
            {
                var swapped = SourceLib("s1", "自建库-改名了", Path.Combine(_root, "d"), src);
                cfg.Libraries[0] = swapped;
                coord.ReloadLibraries();   // 旧实现：Profile 引用变了 → 正在转换的库被误停
            }
            return true;
        };
        DirtyMap(coord)["s1"] = 1;
        coord.Start();
        var wake = (ManualResetEventSlim)Get(coord, "_wakeWorker")!;
        wake.Set();

        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 3, 30000, "3 篇全部转换完成");
        Assert.Equal("ok", idx.LastScanOutcome);   // 中途换引用没有被误停 → 一轮完整跑完
        Assert.Empty(DirtyMap(coord));
        Assert.Contains(idx.Search("FP三", "", 10, false).Results, h => h.Title.Contains("三"));

        // 反向验证：结构真的变了（源目录清空）才会在下一篇边界停任务
        Assert.NotEqual("", LibraryIndexingCoordinator.ComputeScanStructureFingerprint(idx.Profile));
        var changed = SourceLib("s1", "自建库-改名了", Path.Combine(_root, "d"), Directory.CreateDirectory(Path.Combine(_root, "srcX")).FullName);
        Assert.NotEqual(
            LibraryIndexingCoordinator.ComputeScanStructureFingerprint(idx.Profile),
            LibraryIndexingCoordinator.ComputeScanStructureFingerprint(changed));
    }

    // ================================================================== #8 scan-one 排队状态

    [Fact]
    public void C1_Scan_One_Returns_Running_Or_Queued_And_Both_Libs_Finish()
    {
        var srcA = Directory.CreateDirectory(Path.Combine(_root, "srcA")).FullName;
        var srcB = Directory.CreateDirectory(Path.Combine(_root, "srcB")).FullName;
        File.WriteAllText(Path.Combine(srcA, "甲.txt"), "库甲正文，关键词 QA。");
        File.WriteAllText(Path.Combine(srcB, "乙.txt"), "库乙正文，关键词 QB。");
        var cfg = BaseConfig;
        cfg.Libraries =
        [
            SourceLib("libA", "库甲", Path.Combine(_root, "dA"), srcA),
            SourceLib("libB", "库乙", Path.Combine(_root, "dB"), srcB)
        ];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 2, 20000, "两库就绪");
        QuietDown(coord);

        var idxA = coord.GetPrimaryOrById("libA")!;
        var idxB = coord.GetPrimaryOrById("libB")!;

        // 空闲时点名：running
        var (task1, state1) = coord.ScanLibraryWithState("libA");
        Assert.StartsWith("libA-", task1);
        Assert.Equal("running", state1);

        // 模拟 libA 正在转换：对 libB 点「立即更新」→ queued，且快照标 phase="queued"
        Set(coord, "_activeWorkingLibId", "libA");
        var (task2, state2) = coord.ScanLibraryWithState("libB");
        Assert.StartsWith("libB-", task2);
        Assert.NotEqual(task1, task2);
        Assert.Equal("queued", state2);
        var snapB = coord.GetAllLibraryStates().First(x => x.Profile.Id == "libB").Progress;
        Assert.Equal("queued", snapB.Phase);

        // 释放活跃位：队列里的 libB 自动开跑并完成，两库文档均可检索
        Set(coord, "_activeWorkingLibId", "");
        ((ManualResetEventSlim)Get(coord, "_wakeWorker")!).Set();
        WaitUntil(() => idxB.Search("QB", "", 10, false).Results.Count > 0, 20000, "排队的 libB 完成");
        Assert.Contains(idxA.Search("QA", "", 10, false).Results, h => h.Title.Contains("甲"));
        WaitUntil(() => coord.GetAllLibraryStates().First(x => x.Profile.Id == "libB").Progress.Phase != "queued",
            10000, "排队标牌被摘掉");
        Assert.False(PendingMap(coord).ContainsKey("libB"));
    }

    // ================================================================== HTTP 入口：#6 手选目录 / #3 差异调度 / #9 open-local / 同名防撞 / dashboard 忽略清单

    private sealed class HttpHarness : IAsyncDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), $"landoc_v132h_{Guid.NewGuid():N}");
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }
        public WorkspaceConfig Config { get; private set; } = null!;
        public string MdDir1 { get; private set; } = "";
        public string MdDir2 { get; private set; } = "";
        public string SrcB { get; private set; } = "";

        public static async Task<HttpHarness> StartAsync()
        {
            var h = new HttpHarness();
            try
            {
                Environment.SetEnvironmentVariable("LANDOC_SHARE_CERT_PATH", null);
                Environment.SetEnvironmentVariable("LANDOC_HUB_CERT_PATH", null);
                Directory.CreateDirectory(h.Root);
                h.MdDir1 = Directory.CreateDirectory(Path.Combine(h.Root, "md1")).FullName;
                h.MdDir2 = Directory.CreateDirectory(Path.Combine(h.Root, "md2")).FullName;
                File.WriteAllText(Path.Combine(h.MdDir1, "报告.md"), "# 报告\n\n挂载库一的内容 MKONE。\n");
                File.WriteAllText(Path.Combine(h.MdDir1, "同名.md"), "# 同名文档\n\n库一版本 SAMEKEY-ONE。\n");
                File.WriteAllText(Path.Combine(h.MdDir2, "同名.md"), "# 同名文档\n\n库二版本 SAMEKEY-TWO。\n");
                h.SrcB = Directory.CreateDirectory(Path.Combine(h.Root, "srcB")).FullName;
                File.WriteAllText(Path.Combine(h.SrcB, "自建.txt"), "自建库正文，关键词 SRCBKEY。");

                h.Config = new WorkspaceConfig
                {
                    OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false,
                    Libraries =
                    [
                        MountedMdLib("m1", "挂载库一", Path.Combine(h.Root, "d1"), h.MdDir1),
                        MountedMdLib("m2", "挂载库二", Path.Combine(h.Root, "d2"), h.MdDir2),
                        SourceLib("sB", "自建库", Path.Combine(h.Root, "dB"), h.SrcB)
                    ]
                };
                var cfgPath = Path.Combine(h.Root, "workspace.json");
                h.Config.Save(cfgPath);
                var appData = Path.Combine(h.Root, "appdata");
                Directory.CreateDirectory(appData);
                h.Host = new LanDocRuntimeHost(h.Config, cfgPath, appData);
                h.App = LibraryServerBuilder.BuildLibraryWebApp(h.Host, 0);
                await h.App.StartAsync();
                h.Port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
                h.Host.Coordinator.Start();
                WaitUntilLocal(() => h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 3, 30000, "两个挂载库首同步 + 自建库补扫");
                return h;
            }
            catch
            {
                await h.DisposeAsync();
                throw;
            }
        }

        private static void WaitUntilLocal(Func<bool> cond, int timeoutMs, string what)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (cond()) return;
                Thread.Sleep(120);
            }
            throw new InvalidOperationException("等不到：" + what);
        }

        public HttpClient NewClient()
        {
            var c = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{Port}")
            };
            c.DefaultRequestHeaders.Add("X-LanDoc-Admin", Host.Identity.LocalAdminToken);
            return c;
        }

        public async ValueTask DisposeAsync()
        {
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
            await Task.Delay(200);
            try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
            for (int i = 0; i < 3; i++)
            {
                try { if (Directory.Exists(Root)) Directory.Delete(Root, true); return; } catch { Thread.Sleep(300); }
            }
        }
    }

    [Fact]
    public async Task D1_Open_Local_Targets_LibId_Precision_And_Fallbacks()
    {
        await using var h = await HttpHarness.StartAsync();
        using var http = h.NewClient();
        var coord = h.Host.Coordinator;
        var idx1 = coord.GetPrimaryOrById("m1")!;
        var idx2 = coord.GetPrimaryOrById("m2")!;

        // 纯 md 挂载：documents.source_path 为空。把 m1「报告.md」的原件登记成一个真实存在、
        // 但不在这个库登记根内的文件 —— 模拟「外部原件存在但目录未登记」。
        var outsideDir = Directory.CreateDirectory(Path.Combine(h.Root, "unregistered")).FullName;
        var outsideDoc = Path.Combine(outsideDir, "原件.docx");
        File.WriteAllBytes(outsideDoc, [0x50, 0x4b, 0x03, 0x04]);
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx1.PrimaryDbPath, Pooling = false }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE documents SET source_path = $p WHERE rel_path = '报告.md'";
            cmd.Parameters.AddWithValue("$p", outsideDoc);
            Assert.Equal(1, cmd.ExecuteNonQuery());
        }

        // 库内路径校验器：目标库登记根内放行，跨库 / 库外拒绝
        var prof1 = h.Config.Libraries.First(l => l.Id == "m1");
        var prof2 = h.Config.Libraries.First(l => l.Id == "m2");
        Assert.True(LibraryServerBuilder.ValidateOpenCandidateForLibrary(prof1, idx1, Path.Combine(h.MdDir1, "报告.md"), false).Ok);
        Assert.False(LibraryServerBuilder.ValidateOpenCandidateForLibrary(prof1, idx1, Path.Combine(h.MdDir2, "同名.md"), false).Ok,
            "m1 的校验器不能放行 m2 目录里的文件（跨库同名）");
        Assert.False(LibraryServerBuilder.ValidateOpenCandidateForLibrary(prof1, idx1, outsideDoc, false).Ok,
            "未登记目录里的原件不能被放行");

        // target=markdown：打开 Markdown 副本
        var r1 = await http.PostAsJsonAsync("/api/v2/admin/open-local",
            new { libId = "m1", relPath = "报告.md", target = "markdown", reveal = false, dryRun = true });
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        var body1 = await r1.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body1.GetProperty("ok").GetBoolean());
        Assert.Equal(Path.Combine(h.MdDir1, "报告.md"), body1.GetProperty("fullPath").GetString());
        Assert.Equal("markdown", body1.GetProperty("target").GetString());

        // target=source：原件目录未登记 → 明确错误
        var r2 = await http.PostAsJsonAsync("/api/v2/admin/open-local",
            new { libId = "m1", relPath = "报告.md", target = "source", reveal = false, dryRun = true });
        Assert.Equal(HttpStatusCode.BadRequest, r2.StatusCode);
        var body2 = await r2.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains("原件", body2.GetProperty("error").GetString());

        // target=auto：原件打不开 → 回退到合法的 Markdown 副本
        var r3 = await http.PostAsJsonAsync("/api/v2/admin/open-local",
            new { libId = "m1", relPath = "报告.md", target = "auto", reveal = false, dryRun = true });
        Assert.Equal(HttpStatusCode.OK, r3.StatusCode);
        var body3 = await r3.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(Path.Combine(h.MdDir1, "报告.md"), body3.GetProperty("fullPath").GetString());
        Assert.Equal("auto", body3.GetProperty("target").GetString());

        // 同名同路径跨库：按 libId 精准打开所选库的文件
        var r4 = await http.PostAsJsonAsync("/api/v2/admin/open-local",
            new { libId = "m2", relPath = "同名.md", target = "markdown", reveal = false, dryRun = true });
        var body4 = await r4.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(Path.Combine(h.MdDir2, "同名.md"), body4.GetProperty("fullPath").GetString());
        var r5 = await http.PostAsJsonAsync("/api/v2/admin/open-local",
            new { libId = "m1", relPath = "同名.md", target = "markdown", reveal = false, dryRun = true });
        var body5 = await r5.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(Path.Combine(h.MdDir1, "同名.md"), body5.GetProperty("fullPath").GetString());

        // 纯索引无实体 .md：删掉物理文件后，target=markdown 给出明确提示
        File.Delete(Path.Combine(h.MdDir1, "报告.md"));
        var r6 = await http.PostAsJsonAsync("/api/v2/admin/open-local",
            new { libId = "m1", relPath = "报告.md", target = "markdown", reveal = false, dryRun = true });
        Assert.Equal(HttpStatusCode.BadRequest, r6.StatusCode);
        var body6 = await r6.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains("该库仅包含索引正文，本地无实体 Markdown 副本", body6.GetProperty("error").GetString());

        // auto 的失败原因要区分「原件目录未登记」与「纯索引无本地文件」
        var r7 = await http.PostAsJsonAsync("/api/v2/admin/open-local",
            new { libId = "m1", relPath = "报告.md", target = "auto", reveal = false, dryRun = true });
        Assert.Equal(HttpStatusCode.BadRequest, r7.StatusCode);
        var body7 = await r7.Content.ReadFromJsonAsync<JsonElement>();
        var err7 = body7.GetProperty("error").GetString() ?? "";
        Assert.Contains("原件", err7);
        Assert.Contains("Markdown 副本", err7);
    }

    [Fact]
    public async Task D2_Save_Scheduling_Manual_MdDir_SameName_DataDir_And_Failure_Actions()
    {
        await using var h = await HttpHarness.StartAsync();
        using var http = h.NewClient();
        var coord = h.Host.Coordinator;

        // 手工构造一个「DB 父目录也含 markdown/」的外部库：探测会想填它，但用户手选了另一个目录
        var extDir = Directory.CreateDirectory(Path.Combine(h.Root, "extkb")).FullName;
        var extMd = Directory.CreateDirectory(Path.Combine(extDir, "markdown")).FullName;
        File.WriteAllText(Path.Combine(extMd, "外部.md"), "# 外部库\n\nEXTKEY。\n");
        var extDb = Path.Combine(extDir, "index.db");
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = extDb, Pooling = false }.ToString()))
        {
            conn.Open();
            using var c = conn.CreateCommand();
            c.CommandText = "CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, ext TEXT, content TEXT, source_path TEXT, src_size INTEGER, src_mtime REAL, withdrawn INTEGER DEFAULT 0, source_missing INTEGER DEFAULT 0);" +
                            "INSERT INTO documents(rel_path, title, ext, content) VALUES ('外部.md', '外部', 'md', '# 外部库')";
            c.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();
        var manualDir = Directory.CreateDirectory(Path.Combine(h.Root, "手选md")).FullName;
        File.WriteAllText(Path.Combine(manualDir, "手选.md"), "# 手选\n\nMANUALKEY。\n");

        // 1) 手选 Manual 目录：即使探测结果存在也绝不替换
        var saveResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "",
            name = "挂载测试库",
            mode = "MountedIndex",
            dataDir = Path.Combine(h.Root, "dext"),
            mountedIndexDbPath = extDb,
            mountedMarkdownDir = manualDir,
            mountedMarkdownDirSource = "Manual",
            enabled = true,
            scope = "LocalOnly",
            useCustomAccess = false,
            customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.OK, saveResp.StatusCode);
        var savedId = (await saveResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("library").GetProperty("id").GetString()!;

        var dash1 = await http.GetFromJsonAsync<JsonElement>("/api/v2/admin/dashboard");
        var lib1 = dash1.GetProperty("libraries").EnumerateArray()
            .First(x => x.GetProperty("profile").GetProperty("id").GetString() == savedId);
        Assert.Equal(Path.GetFullPath(manualDir), Path.GetFullPath(lib1.GetProperty("profile").GetProperty("mountedMarkdownDir").GetString()!));
        Assert.Equal("Manual", lib1.GetProperty("profile").GetProperty("mountedMarkdownDirSource").GetString());
        Assert.Equal(Path.GetFullPath(manualDir), Path.GetFullPath(lib1.GetProperty("markdownRootDir").GetString()!));

        // 2) reprobe=true 才切回自动探测（探测结果 = DB 父目录下的 markdown/）
        var reprobeBody = new Dictionary<string, object?>
        {
            ["id"] = savedId, ["name"] = "挂载测试库", ["mode"] = "MountedIndex",
            ["dataDir"] = Path.Combine(h.Root, "dext"), ["mountedIndexDbPath"] = extDb,
            ["mountedMarkdownDir"] = manualDir, ["mountedMarkdownDirSource"] = "Manual",
            ["enabled"] = true, ["scope"] = "LocalOnly", ["useCustomAccess"] = false,
            ["customAllowedPeers"] = Array.Empty<object>(), ["reprobe"] = true
        };
        var reprobeResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", reprobeBody);
        Assert.Equal(HttpStatusCode.OK, reprobeResp.StatusCode);
        var dash2 = await http.GetFromJsonAsync<JsonElement>("/api/v2/admin/dashboard");
        var lib2 = dash2.GetProperty("libraries").EnumerateArray()
            .First(x => x.GetProperty("profile").GetProperty("id").GetString() == savedId);
        Assert.Equal(Path.GetFullPath(extMd), Path.GetFullPath(lib2.GetProperty("profile").GetProperty("mountedMarkdownDir").GetString()!));
        Assert.Equal("Auto", lib2.GetProperty("profile").GetProperty("mountedMarkdownDirSource").GetString());

        // 3) 手选目录不存在 → 400 明确报错，绝不静默替换成探测结果
        var badResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "",
            name = "坏目录库",
            mode = "MountedIndex",
            dataDir = Path.Combine(h.Root, "dbad"),
            mountedIndexDbPath = extDb,
            mountedMarkdownDir = Path.Combine(h.Root, "不存在目录"),
            mountedMarkdownDirSource = "Manual",
            enabled = true,
            scope = "LocalOnly",
            useCustomAccess = false,
            customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, badResp.StatusCode);
        var badBody = await badResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains("手选", badBody.GetProperty("error").GetString());

        // 4) 新建自建库 C：只排这一个库；已有的自建库 scanDoneTick 不动
        var coordB = coord.GetPrimaryOrById("sB")!;
        long tickB = coord.RefreshSnapshotForLibrary(coordB, false).ScanDoneTick;
        var srcC = Directory.CreateDirectory(Path.Combine(h.Root, "srcC")).FullName;
        File.WriteAllText(Path.Combine(srcC, "新库.txt"), "新建库正文，KEYNEWC。");
        // v1.3.3：新建自建库必须显式指定存储位置（不再默认 C 盘 Documents），落到「<总目录>\<库名>_<库ID>」
        var newLibResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "", name = "自建新库", mode = "SourceFolders",
            dataDir = "",
            storageRootDir = Path.Combine(h.Root, "kb"),
            sourceFolders = new[] { srcC },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.OK, newLibResp.StatusCode);
        var newLib = (await newLibResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("library");
        var newLibId = newLib.GetProperty("id").GetString()!;
        var newLibData = newLib.GetProperty("dataDir").GetString()!;
        Assert.EndsWith("_" + newLibId, newLibData);
        Assert.StartsWith(Path.GetFullPath(Path.Combine(h.Root, "kb")), Path.GetFullPath(newLibData));
        WaitUntil(() => coord.GetAllLibraryStates().Any(x => x.Profile.Id == newLibId &&
                x.Index.Search("KEYNEWC", "", 10, false).Results.Count > 0), 25000, "新库只扫自己并完成入库");
        Assert.Equal(tickB, coord.RefreshSnapshotForLibrary(coordB, false).ScanDoneTick);

        // 5) 同名库防撞 + 多库同选一个总目录自动分舱：两个同名新库的 DataDir 必须不同
        var sameKb = Path.Combine(h.Root, "kb-shared");
        var same1 = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "", name = "同名库", mode = "SourceFolders", dataDir = "", storageRootDir = sameKb,
            sourceFolders = new[] { Directory.CreateDirectory(Path.Combine(h.Root, "sameA")).FullName },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        var same2 = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "", name = "同名库", mode = "SourceFolders", dataDir = "", storageRootDir = sameKb,
            sourceFolders = new[] { Directory.CreateDirectory(Path.Combine(h.Root, "sameB")).FullName },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.OK, same1.StatusCode);
        Assert.Equal(HttpStatusCode.OK, same2.StatusCode);
        var dd1 = (await same1.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("library").GetProperty("dataDir").GetString();
        var dd2 = (await same2.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("library").GetProperty("dataDir").GetString();
        Assert.NotEqual(dd1, dd2);

        // 6) 仅改名称：零扫描（scanDoneTick 与 last_scan 不变）
        Thread.Sleep(1100);
        var sbProfile = h.Config.Libraries.First(l => l.Id == "sB");
        var lastScan0 = coordB.GetMeta("last_scan", "");
        var renameResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "sB", name = "自建库-改名", mode = "SourceFolders",
            dataDir = sbProfile.DataDir,
            sourceFolders = sbProfile.SourceFolders,
            enabled = true, scope = sbProfile.Scope.ToString(), useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.OK, renameResp.StatusCode);
        Thread.Sleep(2500);
        Assert.Equal(lastScan0, coordB.GetMeta("last_scan", ""));
        Assert.Equal(tickB, coord.RefreshSnapshotForLibrary(coordB, false).ScanDoneTick);

        // 7) scan-one 返回 { ok, taskId, state }
        long tickBeforeScanOne = coord.RefreshSnapshotForLibrary(coordB, false).ScanDoneTick;
        var scanOneResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/scan-one", new { libId = "sB" });
        Assert.Equal(HttpStatusCode.OK, scanOneResp.StatusCode);
        var scanOne = await scanOneResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(scanOne.GetProperty("ok").GetBoolean());
        Assert.False(string.IsNullOrWhiteSpace(scanOne.GetProperty("taskId").GetString()));
        Assert.True(scanOne.GetProperty("state").GetString() is "running" or "queued");
        // 等点名触发的这一轮彻底结束（点名被消费、活跃位清空、scanDoneTick 变新），
        // 否则工作线程收尾时会把下面伪造的「正在转换」快照覆盖成真实状态。
        WaitUntil(() => !PendingMap(coord).ContainsKey("sB") &&
                        !coord.IsLibraryActivelyWorking("sB") &&
                        coord.RefreshSnapshotForLibrary(coordB, false).ScanDoneTick > tickBeforeScanOne,
            15000, "scan-one 触发的定向扫描结束");
        Thread.Sleep(500);   // 再让工作线程回到底部等待（30 秒轮询周期），制造稳定的观察窗口

        // 8) 失败动作：ignore → dashboard 忽略清单；活跃转换中的进度不被覆盖；unignore / restore-retry
        var srcFile = Path.Combine(h.SrcB, "自建.txt");
        var fi = new FileInfo(srcFile);
        // 相对路径与真实扫描口径一致：{顶层文件夹名}/{文件}.md
        var sbFailRel = LibraryIndexingCoordinator.TryGetRelPath(sbProfile, srcFile)! + ".md";
        coordB.RecordFailure(sbFailRel, srcFile, fi.Length, new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeSeconds(), "no_office");

        // 伪造「sB 正在转换」的活跃快照，忽略操作绝不能抹掉进度
        var prev = new LibraryRuntimeProgress("sB", "converting", 9, 9, 2, 5, 30, 1, 0, 0,
            "ts", "正在转换.docx", "正在解析", ScanDoneTick: 7, LastScanOutcome: "ok", LastScanMessage: "");
        var progressMap = (ConcurrentDictionary<string, LibraryRuntimeProgress>)Get(coord, "_progress")!;
        progressMap["sB"] = prev;
        Set(coord, "_activeWorkingLibId", "sB");

        var igResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/failures",
            new { libId = "sB", action = "ignore", relPath = sbFailRel });
        Assert.Equal(HttpStatusCode.OK, igResp.StatusCode);
        var dash3 = await http.GetFromJsonAsync<JsonElement>("/api/v2/admin/dashboard");
        var lib3 = dash3.GetProperty("libraries").EnumerateArray().First(x => x.GetProperty("profile").GetProperty("id").GetString() == "sB");
        Assert.Equal(1, lib3.GetProperty("ignoredFailedDocs").GetInt32());
        Assert.Equal(sbFailRel, lib3.GetProperty("ignoredFailures").EnumerateArray().First().GetProperty("relPath").GetString());
        Assert.Empty(lib3.GetProperty("failures").EnumerateArray());
        // 进度保护：phase/currentFile/message 原样
        Assert.Equal("converting", lib3.GetProperty("progress").GetProperty("phase").GetString());
        Assert.Equal("正在转换.docx", lib3.GetProperty("progress").GetProperty("currentFile").GetString());
        Assert.Equal(2, lib3.GetProperty("progress").GetProperty("convertedThisRun").GetInt32());

        var unigResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/failures",
            new { libId = "sB", action = "unignore", relPath = sbFailRel });
        Assert.Equal(HttpStatusCode.OK, unigResp.StatusCode);
        Assert.False(coordB.IsFailureIgnored(sbFailRel));
        Assert.True(coordB.ReadFailuresMap().ContainsKey(sbFailRel), "unignore 保留记录");

        Set(coord, "_activeWorkingLibId", "");   // 恢复后台正常调度
        var restoreResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/failures",
            new { libId = "sB", action = "restore-retry", relPath = sbFailRel });
        Assert.Equal(HttpStatusCode.OK, restoreResp.StatusCode);
        Assert.False(coordB.ReadFailuresMap().ContainsKey(sbFailRel), "restore-retry 删除整条失败记录");
        WaitUntil(() => coord.RefreshSnapshotForLibrary(coordB, false).ScanDoneTick > 0 &&
                             !PendingMap(coord).ContainsKey("sB"), 15000, "恢复后的定向扫描被消费");
    }
}
