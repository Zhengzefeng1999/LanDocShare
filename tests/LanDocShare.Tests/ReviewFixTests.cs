using System.Diagnostics;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Converters;
using LanDocShare.Server;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第三方复审（2026-11-30）确认存在的问题 R1～R10 的回归测试。
/// 每个测试对应用户报告里的一个编号；能写成行为测试的写成行为测试，纯源码位置的用源码断言。
/// </summary>
public sealed class ReviewFixTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-review-" + Guid.NewGuid().ToString("N")[..8]);

    public ReviewFixTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    // ---------------------------------------------------------------- R2
    // 联合检索的总预算到点时，Parallel.ForEachAsync 会抛异常——此前没人接，整次检索报错，连已到的结果也丢了。
    [Fact]
    public async Task R2_OverallBudgetExhausted_ReturnsPartialInsteadOfThrowing()
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        var skipped = new List<int>();
        var started = new List<int>();
        var sw = Stopwatch.StartNew();
        var allDone = await DiscoveryAndFederationService.FanOutWithinBudgetAsync(
            new[] { 0, 1, 2, 3 }, budget.Token, CancellationToken.None,
            _ => { }, skipped.Add,
            async (item, token) =>
            {
                lock (started) started.Add(item);
                await Task.Delay(Timeout.Infinite, token);     // 每个目标都「连上了但一直不回」
            },
            maxDegreeOfParallelism: 2);
        Assert.False(allDone);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3), "不该等到各个目标自己的超时");
        // 具体能启动几个取决于线程池启动快慢（Debug 下更慢），所以断言不变式：
        // 启动了的 + 被点名的 = 全部目标，两者不重叠（没轮到的必须被点名，不能凭空消失）。
        var startedSet = started.Distinct().OrderBy(x => x).ToArray();
        var skippedSet = skipped.Distinct().OrderBy(x => x).ToArray();
        Assert.Empty(startedSet.Intersect(skippedSet));
        Assert.Equal(new[] { 0, 1, 2, 3 }, startedSet.Concat(skippedSet).OrderBy(x => x).ToArray());
        Assert.NotEmpty(skippedSet);
    }

    [Fact]
    public async Task R2_AllTargetsFinish_ReportsDone()
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var skipped = new List<int>();
        var allDone = await DiscoveryAndFederationService.FanOutWithinBudgetAsync(
            new[] { 0, 1, 2 }, budget.Token, CancellationToken.None, _ => { }, skipped.Add,
            (item, _) => Task.CompletedTask);
        Assert.True(allDone);
        Assert.Empty(skipped);
    }

    [Fact]
    public async Task R2_UserStop_StillPropagates()
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var user = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        // 用户主动停止不是「预算到点」，必须照常向上抛，让调用方知道这次结果不完整
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            DiscoveryAndFederationService.FanOutWithinBudgetAsync(
                new[] { 0 }, budget.Token, user.Token, _ => { }, _ => { },
                (_, token) => Task.Delay(Timeout.Infinite, token)));
    }

    // ---------------------------------------------------------------- R4
    // 库重启过一次（连不上）之后，哪怕后来全是「超时」，预算也一直被旧的连不上记录压在 1000 ms 以内，
    // 1.2.27 修的「慢库未响应」在这种库上照旧出现。
    [Fact]
    public void R4_TimeoutAfterAConnectFailure_GetsMoreTimeAgain()
    {
        var book = new LatencyBook();
        const string url = "http://10.0.0.8:8766/";
        book.Record(url, 0, ok: false, connectFailed: true);            // 库重启了一次
        var afterConnectFail = book.GetTimeoutFor(url);
        Assert.True(afterConnectFail < TimeSpan.FromMilliseconds(LatencyBook.InitialMs));

        book.Record(url, 2000, ok: false, connectFailed: false);        // 库起来了，但这次没在预算内回
        var afterFirstTimeout = book.GetTimeoutFor(url);
        Assert.True(afterFirstTimeout > afterConnectFail, "超时之后预算应当放宽，而不是继续被连不上记录压着");
        Assert.True(afterFirstTimeout >= TimeSpan.FromMilliseconds(LatencyBook.InitialMs));

        book.Record(url, 2500, ok: false, connectFailed: false);
        Assert.True(book.GetTimeoutFor(url) >= afterFirstTimeout);      // 继续放宽，直到上限

        book.Record(url, 900, ok: true);                                 // 恢复正常后：不再背着失败记录
        var afterRecovery = book.GetTimeoutFor(url);
        book.Record(url, 2000, ok: false, connectFailed: false);        // 又超时一次：从 1 次开始放宽，而不是接着以前的次数
        Assert.True(book.GetTimeoutFor(url) >= afterRecovery);
    }

    // ---------------------------------------------------------------- R5
    [Fact]
    public void R5_NumericBeaconTimestamp_DoesNotThrow()
    {
        // VerifyBeaconSignature 会对 ts 调 GetString()：上面允许 ts 是数字，对数字调它会直接抛异常
        var (f, _, _) = NewFederation("198.51.100.8");
        var beacon = Json(new Dictionary<string, object>
        {
            ["dev"] = "dev1", ["ts"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["sig"] = "x"
        });
        var ex = Record.Exception(() => f.VerifyBeaconSignature(beacon, "同事", "198.51.100.8", 8766, DateTimeOffset.UtcNow));
        Assert.Null(ex);   // 签名对不上会返回 false，但不该抛异常
        Assert.False(f.VerifyBeaconSignature(beacon, "同事", "198.51.100.8", 8766, DateTimeOffset.UtcNow));
    }

    [Fact]
    public void L1_ExtremeBeaconTimestamp_Is_Rejected_Not_Thrown()
    {
        // ts = long.MinValue + now 会让 now - ts 正好等于 long.MinValue，Math.Abs 对它溢出（而且发生在验签之前，谁都能发）
        var (f, _, _) = NewFederation("198.51.100.8");
        var now = DateTimeOffset.UtcNow;
        foreach (var ts in new object[] { long.MinValue + now.ToUnixTimeSeconds(), long.MinValue, long.MaxValue, -1, 0 })
        {
            var beacon = Json(new Dictionary<string, object> { ["dev"] = "dev1", ["ts"] = ts, ["sig"] = "x" });
            var ex = Record.Exception(() => f.VerifyBeaconSignature(beacon, "同事", "198.51.100.8", 8766, now));
            Assert.Null(ex);
            Assert.False(f.VerifyBeaconSignature(beacon, "同事", "198.51.100.8", 8766, now));
        }
    }

    // ---------------------------------------------------------------- R6a
    // 实时监听到删一个文件，只应标这一篇缺失。此前会把「其它所有文档」当成一次完整扫描结果，
    // 那些已经标了缺失的文档因此被当成「在盘上」，缺失标记全被清掉。
    [Fact]
    public void R6a_DeletingOneFile_DoesNotClearOtherFilesMissingFlags()
    {
        var src = Path.Combine(_root, "source");
        Directory.CreateDirectory(src);
        foreach (var n in new[] { "a.md", "b.md", "c.md" }) File.WriteAllText(Path.Combine(src, n), "正文 " + n);
        var profile = new LibraryProfile
        {
            Id = "lib", Name = "资料库", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "data"),
            SourceFolders = [src], Scope = ShareScope.Department
        };
        using var idx = new LibraryIndex(profile);
        // 文档键与扫描时一致：相对路径带「源文件夹名/」，见 LibraryIndexingCoordinator.TryGetRelPath
        string Key(string name) => LibraryIndexingCoordinator.TryGetRelPath(profile, Path.Combine(src, name))!;
        foreach (var n in new[] { "a.md", "b.md", "c.md" })
            Assert.True(idx.UpsertDocument(Key(n), n, "md", Path.Combine(src, n), 10, 1, "正文 " + n));

        Assert.True(LibraryIndexingCoordinator.MarkSourceFileGone(idx, Path.Combine(src, "a.md")));
        Assert.True(idx.ReadKnownStates()[Key("a.md")].SourceMissing);

        Assert.True(LibraryIndexingCoordinator.MarkSourceFileGone(idx, Path.Combine(src, "b.md")));
        var states = idx.ReadKnownStates();
        Assert.True(states[Key("a.md")].SourceMissing);   // 修复前：删 b 的时候 a 的缺失标记被清掉
        Assert.True(states[Key("b.md")].SourceMissing);
        Assert.False(states[Key("c.md")].SourceMissing);
    }

    // ---------------------------------------------------------------- R6b
    [Fact]
    public void R6b_Utf32BeTextFile_IsDecoded()
    {
        const string text = "水库调度规程 2026";
        var be = new UTF32Encoding(bigEndian: true, byteOrderMark: true).GetPreamble()
            .Concat(new UTF32Encoding(true, false).GetBytes(text)).ToArray();
        Assert.Equal(text, LibraryIndexingCoordinator.DecodeTextBytes(be));

        var le = new UTF32Encoding(false, true).GetPreamble()
            .Concat(new UTF32Encoding(false, false).GetBytes(text)).ToArray();
        Assert.Equal(text, LibraryIndexingCoordinator.DecodeTextBytes(le));

        var utf16be = Encoding.BigEndianUnicode.GetPreamble().Concat(Encoding.BigEndianUnicode.GetBytes(text)).ToArray();
        Assert.Equal(text, LibraryIndexingCoordinator.DecodeTextBytes(utf16be));
    }

    // ---------------------------------------------------------------- R7
    // 纯 Markdown 挂载：手动刷新刚点「停止」，整个库就变成不可读，直到再完整刷新一次。
    // 原因：这个分支从不把目录签名写盘，被停止后证明不了磁盘上的快照属于当前目录。
    [Fact]
    public void R7_MarkdownOnlyMount_StoppedRefresh_KeepsLibraryReadable()
    {
        var md = Path.Combine(_root, "md");
        Directory.CreateDirectory(md);
        for (int i = 0; i < 150; i++)
            File.WriteAllText(Path.Combine(md, $"d{i:D3}.md"), $"# 文档 {i}\n\n水库调度规程正文 {i}。");
        var profile = new LibraryProfile
        {
            Id = "m", Name = "挂载", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_root, "data"),
            MountedIndexDbPath = "", MountedMarkdownDir = md, Scope = ShareScope.Department
        };
        using var idx = new LibraryIndex(profile, deferInitialMountSync: true);
        var canRead = typeof(LibraryIndex).GetProperty("CanReadDocuments", BindingFlags.Instance | BindingFlags.NonPublic)!;
        bool Readable() => (bool)canRead.GetValue(idx)!;

        Assert.Equal(150, idx.RefreshMountedLibrary(force: true));
        Assert.True(Readable());

        // 手动刷新，刚开始就被用户停止
        Assert.ThrowsAny<OperationCanceledException>(() =>
            idx.RefreshMountedLibrary((_, _, _) => throw new OperationCanceledException("stop"), force: true));

        Assert.True(Readable(), "停止刷新后库不可读了：磁盘上的快照证明不了属于当前目录");
        Assert.Contains("保留上一次完整索引", idx.MountStatusNote);
    }

    // ---------------------------------------------------------------- R8a
    // 便携版装在只发标准包的中心下：心跳天天带回「有新版本」，横幅提示「立即更新」，点了才被形态校验拒绝。
    [Fact]
    public void R8a_HeartbeatManifestWithMismatchedFlavor_DoesNotAnnounceUpdate()
    {
        var dir = Path.Combine(_root, "id");
        var id = NodeIdentityStore.LoadOrCreate(dir);
        var cfg = new WorkspaceConfig { EnableLanDiscovery = false, RegistryUrl = "http://127.0.0.1:9" };
        const string sha = "abc123";

        // 测试进程依赖框架运行（不是便携版）；清单却说是便携版包
        // P1-5：发版公钥只认二进制内置那把，临时密钥通过 internal 钩子注入
        var svc = new UpdateService(() => cfg) { ReleasePublicKeyOverride = id.PublicKeyPem };
        svc.ObserveFromHeartbeat("9.9.9", sha, 1234, ["n"], null, id.SignReleaseManifest("9.9.9", sha, 1234, "self-contained"), "self-contained");
        Assert.False(svc.CurrentStatus.HasUpdate);
        Assert.Contains("不匹配", svc.CurrentStatus.Error);

        // 形态相符的清单照常提示更新
        var ok = new UpdateService(() => cfg) { ReleasePublicKeyOverride = id.PublicKeyPem };
        ok.ObserveFromHeartbeat("9.9.9", sha, 1234, ["n"], null, id.SignReleaseManifest("9.9.9", sha, 1234, "fx-dependent"), "fx-dependent");
        Assert.True(ok.CurrentStatus.HasUpdate);
        Assert.Equal("", ok.CurrentStatus.Error);
    }

    // ---------------------------------------------------------------- R1
    // 清单写了 flavor 而签名没覆盖它：此前会回退按「不带 flavor」验过。详见 VersionConsistencyTests。
    [Fact]
    public void R1_NoFlavorFallbackLeftInSource()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Server", "UpdateService.cs"));
        Assert.DoesNotContain("VerifyReleaseManifest(key, version, sha256, size, signature, \"\")", src);
    }

    // ---------------------------------------------------------------- R9
    // 顶部横幅上的「立即更新」按钮不在弹窗里：更新失败时只写弹窗里的错误，从横幅点是完全没反应的。
    [Fact]
    public void R9_BannerUpdateFailure_ShowsFeedback_AndModalReopenClearsOldError()
    {
        var app = ReadRepoFile(Path.Combine("src", "LanDocShare.Web", "src", "App.tsx"));
        int handler = app.IndexOf("const handleApplyUpdate = async", StringComparison.Ordinal);
        Assert.True(handler > 0);
        int end = app.IndexOf("const navItems", handler, StringComparison.Ordinal);
        var body = app[handler..end];
        Assert.Contains("setUpdateError(msg);", body);
        Assert.Contains("notify(msg);", body);
        // 每一处「打开更新弹窗」都先把上一次的错误清掉
        Assert.DoesNotContain("() => setUpdateModalOpen(true)", app);
        int opens = app.Split("setUpdateModalOpen(true)").Length - 1;
        int clears = app.Split("setUpdateError('')").Length - 1;
        Assert.True(clears >= opens, $"打开弹窗 {opens} 处，清空旧错误 {clears} 处");
    }

    // ---------------------------------------------------------------- R10
    [Fact]
    public void R10a_CrashGuard_IsInstalledBeforeAnyModeBranch()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Desktop", "Program.cs"));
        int main = src.IndexOf("static int Main(string[] args)", StringComparison.Ordinal);
        int guard = src.IndexOf("DesktopCrashGuard.InstallProcessWide();", main, StringComparison.Ordinal);
        int registry = src.IndexOf("RunStandaloneRegistryAsync(args)", main, StringComparison.Ordinal);
        int headless = src.IndexOf("RunHeadlessAsync()", main, StringComparison.Ordinal);
        Assert.True(guard > main);
        Assert.True(guard < registry, "崩溃兜底装在 --registry 分支之后：独立登记中心模式没有兜底");
        Assert.True(guard < headless, "崩溃兜底装在 --headless 分支之后：无界面服务模式没有兜底");
    }

    [Fact]
    public void R10b_AuditEmptyState_SpansAllColumnsForNonAdmin()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Web", "src", "components", "AuditAndAiAndSettings.tsx"));
        Assert.Contains("colSpan={isAdmin ? 6 : 5}", src);
    }

    // ---------------------------------------------------------------- 辅助
    private static System.Text.Json.JsonElement Json(object dict)
        => System.Text.Json.JsonSerializer.SerializeToElement(dict);

    private (DiscoveryAndFederationService Fed, IntranetFenceService Fence, WorkspaceConfig Cfg) NewFederation(string ip)
    {
        var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "id_" + Guid.NewGuid().ToString("N")[..6]));
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", DefaultScope = ShareScope.Department, EnableLanDiscovery = false, RegistryUrl = "",
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = [ip + "/32"] }
        };
        var fence = new IntranetFenceService(() => cfg);
        return (new DiscoveryAndFederationService(() => cfg, fence, identity, () => (8766, 0, "测试库"), getDeptPeers: () => []), fence, cfg);
    }

    private static string ReadRepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate)) return File.ReadAllText(candidate);
            dir = dir.Parent;
        }
        throw new FileNotFoundException("未找到 " + relative);
    }
}

/// <summary>
/// 「点重试只重试这个库，不牵连别的库」（2026-11-30 用户实测：重试一篇失败的文档，上面 1.4 万篇的挂载库整库重扫）。
/// 根因是重试走 TriggerImmediateScanAll()，而全局扫描第一段就是挂载库、且带 force。
/// </summary>
public sealed class RetryScopeTests : IDisposable
{
    private static string ReadRepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate)) return File.ReadAllText(candidate);
            dir = dir.Parent;
        }
        throw new FileNotFoundException("未找到 " + relative);
    }

    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-retry-" + Guid.NewGuid().ToString("N")[..8]);

    public RetryScopeTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Retry_OnlyQueuesThatLibrary_AndDoesNotArmGlobalScan()
    {
        // 挂载库（纯 Markdown）
        var mdDir = Path.Combine(_root, "mounted");
        Directory.CreateDirectory(mdDir);
        File.WriteAllText(Path.Combine(mdDir, "a.md"), "# 挂载库文档\n\n正文。");
        // 自建库（有源文件夹，能记失败）
        var srcDir = Path.Combine(_root, "source");
        Directory.CreateDirectory(srcDir);
        var doc = Path.Combine(srcDir, "x.docx");
        File.WriteAllBytes(doc, [0x50, 0x4B, 0x03, 0x04]);

        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", DefaultScope = ShareScope.Department, EnableLanDiscovery = false, RegistryUrl = "",
            Libraries =
            [
                new LibraryProfile { Id = "mounted", Name = "挂载库", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_root, "d1"), MountedIndexDbPath = "", MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly },
                new LibraryProfile { Id = "source", Name = "自建库", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "d2"), SourceFolders = [srcDir], Scope = ShareScope.LocalOnly }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var sourceIdx = coord.GetPrimaryOrById("source")!;
        sourceIdx.RecordFailure("source/x.docx.md", doc, 4, 1, "ocr_render_failed: 测试");
        Assert.NotEmpty(sourceIdx.ReadFailuresMap());

        coord.RetryFailures("source", null);

        // 只排了这个库
        var pending = (System.Collections.Concurrent.ConcurrentDictionary<string, byte>)typeof(LibraryIndexingCoordinator)
            .GetField("_pendingRetryLibs", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(coord)!;
        Assert.True(pending.ContainsKey("source"));
        Assert.False(pending.ContainsKey("mounted"));
        // 没有触发「全局立即扫描」（那会把挂载库带上）
        Assert.False((bool)typeof(LibraryIndexingCoordinator)
            .GetField("_forceImmediateRun", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(coord)!);
        // 失败标记已清（下一轮 diff 会自己把它挑出来）
        Assert.Empty(sourceIdx.ReadFailuresMap());
    }

    // 源码级守一道：重试接口不能再退回去触发全局扫描（那会把挂载库带上）
    [Fact]
    public void FailuresEndpoint_DoesNotTriggerGlobalScan()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Server", "LibraryServerBuilder.cs"));
        int ep = src.IndexOf("\"/api/v2/admin/libraries/failures\"", StringComparison.Ordinal);
        Assert.True(ep > 0);
        int end = src.IndexOf("app.MapPost(", ep + 10, StringComparison.Ordinal);
        var body = src[ep..(end > 0 ? end : src.Length)];
        Assert.Contains("RetryFailures", body);
        // 源码注释里也不再写这个函数名，断言不必绕开注释
        Assert.DoesNotContain("TriggerImmediateScanAll", body);
    }

    [Fact]
    public void MountSyncIsThrottled_AndOnlyTriggeredByExplicitScanOrChange()
    {
        var mdDir = Path.Combine(_root, "mounted2");
        Directory.CreateDirectory(mdDir);
        File.WriteAllText(Path.Combine(mdDir, "a.md"), "# 文档\n\n正文。");
        var profile = new LibraryProfile
        {
            Id = "m", Name = "挂载库", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_root, "d"),
            MountedIndexDbPath = "", MountedMarkdownDir = mdDir, Scope = ShareScope.LocalOnly
        };
        using var idx = new LibraryIndex(profile, deferInitialMountSync: true);
        // 从未同步过：没到节流窗口，算「该同步」
        Assert.True(idx.IsMountSyncDue(TimeSpan.FromMinutes(5)));
        idx.RefreshMountedLibrary(force: false);
        // 刚同步过：5 分钟内不再算「该同步」（纯 Markdown 库没有 index.db 看不出变化）
        Assert.False(idx.IsMountSyncDue(TimeSpan.FromMinutes(5)));
        Assert.True(idx.IsMountSyncDue(TimeSpan.Zero));
    }
}

/// <summary>
/// 2026-11-30 第二轮反馈：
/// ① 点「重试」后别的库也不该被扫；② 每张卡片要给「只更新这一个库」的按钮（SCAN_ONE）；
/// ③ 含宏文档不再一律跳过（正文照常提取，绝不执行宏）。
/// </summary>
public sealed class ScopeAndMacroTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-scope-" + Guid.NewGuid().ToString("N")[..8]);

    public ScopeAndMacroTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private string ReadRepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate)) return File.ReadAllText(candidate);
            dir = dir.Parent;
        }
        throw new FileNotFoundException(relative);
    }

    [Fact]
    public void ScanLibrary_QueuesOnlyThatLibrary_AndDoesNotArmGlobalScan()
    {
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "",
            Libraries =
            [
                new LibraryProfile { Id = "a", Name = "库A", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "a"), SourceFolders = [Directory.CreateDirectory(Path.Combine(_root, "sa")).FullName] },
                new LibraryProfile { Id = "b", Name = "库B", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_root, "b"), SourceFolders = [Directory.CreateDirectory(Path.Combine(_root, "sb")).FullName] }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var pending = (System.Collections.Concurrent.ConcurrentDictionary<string, byte>)typeof(LibraryIndexingCoordinator)
            .GetField("_pendingRetryLibs", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(coord)!;
        var forced = typeof(LibraryIndexingCoordinator).GetField("_forceImmediateRun", BindingFlags.Instance | BindingFlags.NonPublic)!;

        coord.ScanLibrary("a");
        Assert.True(pending.ContainsKey("a"));
        Assert.False(pending.ContainsKey("b"));
        Assert.False((bool)forced.GetValue(coord)!);   // 不是全局扫描

        // 「有没点名」的判断：只点 a 时是定向
        var hasNamed = (bool)typeof(LibraryIndexingCoordinator).GetProperty("HasNamedLibraries", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(coord)!;
        Assert.True(hasNamed);
    }

    [Fact]
    public void ScanOneEndpoint_Exists_AndGlobalScanIsSeparate()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Server", "LibraryServerBuilder.cs"));
        Assert.Contains("/api/v2/admin/libraries/scan-one", src);
        // v1.3.2：scan-one 走带受理状态的 ScanLibraryWithState（返回 running/queued），不再是旧的无状态 ScanLibrary
        Assert.Contains("Coordinator.ScanLibraryWithState(", src);
        // 全局扫描端点仍然保留（右上角「立即扫描更新」用它）
        Assert.Contains("/api/v2/admin/libraries/scan\"", src);
    }

    [Fact]
    public void Frontend_HasPerLibraryUpdateButton()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Web", "src", "components", "LibrariesPanel.tsx"));
        Assert.Contains("/api/v2/admin/libraries/scan-one", src);
        Assert.Contains("只更新这个知识库，其它知识库不受影响", src);
    }

    [Fact]
    public void MacroBearingDocument_IsNotRejectedAnyMore()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Converters", "LibraryIndexingCoordinator.cs"));
        // 不再有「含宏即拒绝」的调用（方法已改成只记录）
        Assert.DoesNotContain("RejectIfMacroBearing(fullPath)", src);
        Assert.Contains("NoteMacroBearing(fullPath)", src);
        Assert.Contains("DescribeMacroBearing", src);
        // 宏禁用的关键设置还在（提取正文时绝不执行宏）
        var com = ReadRepoFile(Path.Combine("src", "LanDocShare.Converters", "OfficeComSessions.cs"));
        Assert.Contains("AutomationSecurity = MsoAutomationSecurityForceDisable", com);
        Assert.Contains("ReadOnly: true", com);
    }

    [Fact]
    public void MacroDetection_ReportsWhichStoragesHit()
    {
        var src = ReadRepoFile(Path.Combine("src", "LanDocShare.Converters", "FileProbeAndEnvironment.cs"));
        Assert.Contains("FindVbaStorageNames", src);
    }
}

/// <summary>
/// 2026-11-30 发现的更新通道 bug：中心 /api/update 的 JSON 用下划线字段名（download_url / released_at），
/// 而 ReleaseManifestDto 没有映射 → 便携版的下载地址退化成默认值 /download，
/// 于是拿着便携包的 sha256/size 去下载标准包，必然「SHA-256 校验未通过」。
/// 这里直接用「中心真实返回的 JSON 形状」断言解析结果。
/// </summary>
public sealed class ManifestParsingTests
{
    // 与中心 /api/update 实际返回一致的字段名（下划线）
    private const string HubJson = """
    {
      "ok": true, "available": true,
      "version": "1.2.30", "sha256": "768a4a6de35a7c85", "size": 36277821,
      "released_at": "2026-11-30 17:20:20",
      "notes": ["修复 A"],
      "download_url": "/download",
      "hubDeviceId": "dev-3827747ccd1265a6", "signature": "sig1",
      "releaseSignature": "rsig1", "releaseKeyFingerprint": "fp1", "flavor": "",
      "portable": {
        "ok": true, "available": true,
        "version": "1.2.30", "sha256": "9f17e4d29c51b252", "size": 112161369,
        "released_at": "2026-11-30 17:20:20", "notes": ["修复 A"],
        "download_url": "/download-portable",
        "hubDeviceId": "dev-3827747ccd1265a6", "signature": "sig2",
        "releaseSignature": "rsig2", "releaseKeyFingerprint": "fp1", "flavor": "self-contained"
      }
    }
    """;

    [Fact]
    public void PortableSubManifest_KeepsItsOwnDownloadUrl()
    {
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var root = JsonSerializer.Deserialize<ReleaseManifestDto>(HubJson, options)!;
        Assert.Equal("/download", root.DownloadUrl);
        Assert.Equal("2026-11-30 17:20:20", root.ReleasedAt);

        using var doc = JsonDocument.Parse(HubJson);
        var portable = JsonSerializer.Deserialize<ReleaseManifestDto>(doc.RootElement.GetProperty("portable").GetRawText(), options)!;
        // 修复前：这里会是默认值 "/download"（便携版因此拿错包）
        Assert.Equal("/download-portable", portable.DownloadUrl);
        Assert.Equal(112161369, portable.Size);
    }

    [Fact]
    public void AlternateFieldNames_AreStillReadByFillText()
    {
        // DTO 只映射下划线（中心就是这么发的）；驼峰 / 全小写这类写法由 FillText 兜底。
        foreach (var json in new[]
                 {
                     "{\"downloadUrl\":\"/download-portable\",\"releasedAt\":\"2026-11-30\"}",
                     "{\"downloadurl\":\"/download-portable\",\"releasedat\":\"2026-11-30\"}",
                 })
        {
            using var doc = JsonDocument.Parse(json);
            string url = "", released = "";
            UpdateService.FillText(doc.RootElement, "download_url", v => url = v);
            UpdateService.FillText(doc.RootElement, "released_at", v => released = v);
            Assert.Equal("/download-portable", url);
            Assert.Equal("2026-11-30", released);
        }
    }

    [Fact]
    public void ManifestDto_HasExplicitJsonPropertyNames()
    {
        var t = typeof(ReleaseManifestDto);
        Assert.Equal("download_url", t.GetProperty("DownloadUrl")!.GetCustomAttribute<System.Text.Json.Serialization.JsonPropertyNameAttribute>()!.Name);
        Assert.Equal("released_at", t.GetProperty("ReleasedAt")!.GetCustomAttribute<System.Text.Json.Serialization.JsonPropertyNameAttribute>()!.Name);
    }
}
