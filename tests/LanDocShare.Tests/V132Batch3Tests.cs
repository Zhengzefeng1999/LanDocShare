// v1.3.2 第三批实施任务回归测试（院内反馈 #2 仅标题检索+切页保活 / #5 部门共享库语义 /
// #10 库数统一口径 / #11 联合检索超时优化与"仅补查超时库"）。
//
// 覆盖（对应任务书「全量回归测试与验收」）：
//   #2 仅标题：长词 FTS 列限定、短词只查 title、引号精确短语、-排除词、与全文口径的差异、
//      混跑老节点时 DiscoveryAndFederationService.TitleSatisfiesQuery 的客户端二次过滤；
//   #5 scope=department 过滤（含 Paused / 围栏锁定 → 本机共享库为空）与中心 is_self 验真分组；
//   #10 多状态共享计数统一（启用 + 停用 + 不可用 + 暂停/围栏）；
//   #11 新延迟预算（Initial 2500 / Healthy 2000 下限 / Max 4000 / Min 600 / 总预算 6s）、
//      _searchGate 支持取消、MountedIndex 短词缓存（指纹 + TTL）、补查超时库保持泛搜语义。
using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LanDocShare.Converters;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V132Batch3Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-v132b3-" + Guid.NewGuid().ToString("N")[..8]);

    public V132Batch3Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ------------------------------------------------------------------ 夹具

    private LibraryIndex NewIndex(string name = "b3", IEnumerable<string>? sources = null)
    {
        var src = Path.Combine(_root, name + "-src");
        Directory.CreateDirectory(src);
        var profile = new LibraryProfile
        {
            Id = name,
            Name = name,
            Mode = LibraryMode.SourceFolders,
            DataDir = Path.Combine(_root, name + "-data"),
            SourceFolders = (sources ?? [src]).ToList(),
            Scope = ShareScope.Department,
        };
        return new LibraryIndex(profile);
    }

    /// <summary>插一篇文档：title 与正文分开填，便于验证「仅标题」不会命中正文。</summary>
    private static void Seed(LibraryIndex idx, string rel, string title, string body, string ext = "docx")
        => idx.UpsertDocument(rel, title, ext, Path.Combine(Path.GetTempPath(), rel.Replace('/', '_')), body.Length, 1.0, body);

    private static object? Field(object o, string name) => o.GetType()
        .GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(o);

    // ================================================================== #2 仅标题

    [Fact]
    public void TitleMode_LongTerm_OnlyMatchesTitle_NotBodyOrPath()
    {
        using var idx = NewIndex();
        Seed(idx, "规划/丰城/水安全规划.docx.md", "水安全规划总报告", "正文里完全没有那三个字");
        Seed(idx, "其他/杂项.docx.md", "无关标题", "正文里提到了马斯京根演算方法");
        Seed(idx, "马斯京根专题/说明.docx.md", "无关标题", "正文也没提");

        // 全文：正文命中 + 路径命中都算
        var all = idx.Search("马斯京根", field: "all").Results;
        Assert.Equal(2, all.Count);

        // 仅标题：两篇都不是标题命中 → 0 条
        var title = idx.Search("马斯京根", field: "title").Results;
        Assert.Empty(title);

        // 标题命中才回来
        var titleHit = idx.Search("水安全", field: "title").Results;
        Assert.Single(titleHit);
        Assert.Equal("水安全规划总报告", titleHit[0].Title);

        // 全文这时也能命中（正文里有）
        var bodyHit = idx.Search("马斯京根", field: "all").Results;
        Assert.Contains(bodyHit, h => h.Title == "无关标题");
    }

    [Fact]
    public void TitleMode_ShortTerm_OnlyScansTitle()
    {
        using var idx = NewIndex();
        Seed(idx, "a.docx.md", "水情简报", "正文提到水位三次");
        Seed(idx, "b.docx.md", "无关标题乙", "水位与流量");

        // 1 个字：短词通道（instr 子串）
        var titleOnly = idx.Search("位", field: "title").Results;
        Assert.Empty(titleOnly);
        var all = idx.Search("位", field: "all").Results;
        Assert.Equal(2, all.Count);
    }

    [Fact]
    public void TitleMode_QuotedPhraseAndExclusionTermsAreRespected()
    {
        using var idx = NewIndex();
        Seed(idx, "a.docx.md", "丰城水安全规划", "正文");
        Seed(idx, "b.docx.md", "丰城水安全规划（草稿）", "正文");
        Seed(idx, "c.docx.md", "丰城水安全规划（送审稿）", "正文");

        // 引号精确短语 + 排除词：只在标题上生效
        var rows = idx.Search("\"丰城水安全规划\" -草稿", field: "title").Results;
        Assert.Equal(2, rows.Count);
        Assert.DoesNotContain(rows, r => r.Title.Contains("草稿"));

        // 排除词换成正文里才出现的词 → 标题模式不得因此丢弃（因为它根本不看正文）
        Seed(idx, "d.docx.md", "玉田水库调度规程", "这段正文里有敏感词");
        var keep = idx.Search("玉田水库 -敏感词", field: "title");
        Assert.Single(keep.Results);
        // 同一查询在全文口径下会被排除词干掉
        var drop = idx.Search("玉田水库 -敏感词", field: "all");
        Assert.Empty(drop.Results);
    }

    [Fact]
    public void TitleMode_IsCaseInsensitiveAndSupportsMultipleTerms()
    {
        using var idx = NewIndex();
        Seed(idx, "a.docx.md", "FLOOD Routing Handbook", "正文");
        Seed(idx, "b.docx.md", "Flood Study", "正文");

        Assert.Single(idx.Search("flood routing", field: "title").Results);
        Assert.Equal(2, idx.Search("flood", field: "title").Results.Count);
        // strict=false 时允许多词放宽为任一词（仍只作用于标题）
        Assert.Equal(2, idx.Search("flood 不存在词", field: "title", strictAnd: false).Results.Count);
    }

    [Fact]
    public void NormalizeSearchField_FallsBackToAllForUnknownValues()
    {
        Assert.Equal("title", LibraryIndex.NormalizeSearchField("title"));
        Assert.Equal("title", LibraryIndex.NormalizeSearchField("TITLE"));
        Assert.Equal("title", LibraryIndex.NormalizeSearchField(" title "));
        Assert.Equal("all", LibraryIndex.NormalizeSearchField("all"));
        Assert.Equal("all", LibraryIndex.NormalizeSearchField("body"));
        Assert.Equal("all", LibraryIndex.NormalizeSearchField(null));
        Assert.Equal("all", LibraryIndex.NormalizeSearchField(""));
    }

    [Fact]
    public void TitleMode_MixedOldNode_ClientSideRefilterKeepsOnlyTitleHits()
    {
        // 旧节点（v1.2.x）不认识 field=title，会按全文返回 → 本机必须按标题二次过滤。
        var terms = LibraryIndex.ParseSearchQuery("水安全 -草稿");
        Assert.True(DiscoveryAndFederationService.TitleSatisfiesQuery("水安全年度规划", terms));
        Assert.False(DiscoveryAndFederationService.TitleSatisfiesQuery("年度规划", terms), "标题里没有搜索词 → 必须丢掉（哪怕正文命中）");
        Assert.False(DiscoveryAndFederationService.TitleSatisfiesQuery("水安全规划（草稿）", terms), "排除词出现在标题 → 丢掉");
        // 排除词只检查标题：正文里的「草稿」不参与（本机拿不到正文，也不该猜）
        Assert.True(DiscoveryAndFederationService.TitleSatisfiesQuery("水安全规划", terms));
        // 空查询/无词 → 保守判否
        Assert.False(DiscoveryAndFederationService.TitleSatisfiesQuery("任意标题", LibraryIndex.ParseSearchQuery("")));
    }

    [Fact]
    public void TitleMode_ShortWordCacheKeySeparatesTitleFromAll()
    {
        // 缓存键必须带 field，否则「位」的全文结果会被当仅标题结果回放。
        using var idx = NewIndex();
        Seed(idx, "a.docx.md", "水情简报", "正文提到水位三次");

        Assert.Single(idx.Search("位", field: "all").Results);
        Assert.Empty(idx.Search("位", field: "title").Results);
        // 再来一次：两种口径都还各自正确（缓存没串）
        Assert.Single(idx.Search("位", field: "all").Results);
        Assert.Empty(idx.Search("位", field: "title").Results);
    }

    // ================================================================== #11 延迟预算 / 取消 / 缓存

    [Fact]
    public void LatencyBook_UsesNewWiderBudget()
    {
        Assert.Equal(2500, LatencyBook.InitialMs);
        Assert.Equal(7500, LatencyBook.MaxMs);
        Assert.Equal(600, LatencyBook.MinMs);
        Assert.Equal(2000, LatencyBook.HealthyFloorMs);
        Assert.Equal(10_000, LatencyBook.LargeLibraryDocThreshold);
        Assert.Equal(6000, LatencyBook.LargeLibraryFloorMs);

        var book = new LatencyBook();
        const string url = "http://10.0.0.9:8766/";
        Assert.Equal(TimeSpan.FromMilliseconds(2500), book.GetTimeoutFor(url));

        // 健康库：实测 300 ms → 3 倍 = 900 ms，但下限 2000 ms
        book.Record(url, 300, ok: true);
        Assert.Equal(TimeSpan.FromMilliseconds(2000), book.GetTimeoutFor(url));

        // 再测 1500 ms 一次 → EWMA 660 → ×3 = 1980 → 仍被下限抬到 2000
        book.Record(url, 1500, ok: true);
        Assert.Equal(TimeSpan.FromMilliseconds(2000), book.GetTimeoutFor(url));

        // 再测到 4000 ms → EWMA 1662 → ×3 = 4986（未触达 7500 上限）
        book.Record(url, 4000, ok: true);
        Assert.Equal(TimeSpan.FromMilliseconds(1662 * 3.0), book.GetTimeoutFor(url));

        // 连续极慢 → 封顶 7500
        book.Record(url, 10000, ok: true);
        Assert.Equal(TimeSpan.FromMilliseconds(7500), book.GetTimeoutFor(url));

        // 连不上：压到 600 ms 下限
        const string dead = "http://10.0.0.10:8766/";
        for (int i = 0; i < 4; i++) book.Record(dead, 5, ok: false, connectFailed: true);
        Assert.Equal(TimeSpan.FromMilliseconds(600), book.GetTimeoutFor(dead));

        // 总预算必须大于单库上限（否则慢库全被记成「总预算用完」）
        Assert.Equal(TimeSpan.FromSeconds(9), DiscoveryAndFederationService.OverallSearchBudget);
        Assert.True(DiscoveryAndFederationService.OverallSearchBudget > TimeSpan.FromMilliseconds(LatencyBook.MaxMs));
    }

    [Fact]
    public async Task SearchGate_HonoursCancellationInsteadOfBlocking()
    {
        using var idx = NewIndex();
        Seed(idx, "a.docx.md", "标题", "正文");

        // 把并发槽全部占满（2 个），第三个带已取消令牌的检索必须立刻返回空，而不是死等。
        var gate = (SemaphoreSlim)Field(idx, "_searchGate")!;
        Assert.True(gate.Wait(0));
        Assert.True(gate.Wait(0));
        try
        {
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var res = await Task.Run(() => idx.Search("标题", ct: cts.Token));
            sw.Stop();
            Assert.Empty(res.Results);
            Assert.True(sw.ElapsedMilliseconds < 2000, $"取消后应当立刻返回，实际等了 {sw.ElapsedMilliseconds} ms");
        }
        finally
        {
            gate.Release();
            gate.Release();
        }

        // 槽位已释放：不带令牌的检索照常工作
        Assert.Single(idx.Search("标题").Results);
    }

    [Fact]
    public void MountedIndex_ShortWordCacheHitsOnSecondQueryAndInvalidatesWhenSourceChanges()
    {
        // 造一个「别人的」trigram index.db，直接挂载（原位只读）
        var sourceDb = Path.Combine(_root, "shared-index.db");
        CreateTrigramLibrary(sourceDb, [
            ("规划/水安全规划.md", "水安全规划", "正文里有水位与流量"),
            ("规划/调度规程.md", "调度规程", "这一段也讲水位"),
        ]);

        var profile = new LibraryProfile
        {
            Id = "mounted",
            Name = "同事库",
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = sourceDb,
            MountedMarkdownDir = Path.Combine(_root, "md"),
            DataDir = Path.Combine(_root, "mounted-data"),
            Scope = ShareScope.Department,
        };
        using var idx = new LibraryIndex(profile);

        var first = idx.Search("位").Results;
        Assert.Equal(2, first.Count);

        // 缓存是私有泛型字典，这里只关心条目数：按非泛型 ICollection 数
        var cache = (System.Collections.ICollection)Field(idx, "_mountedShortCache")!;
        Assert.Single(cache.Cast<object>());

        // 第二次：命中缓存（结果一致，且缓存条目没变多）
        var second = idx.Search("位").Results;
        Assert.Equal(first.Count, second.Count);
        Assert.Single(cache.Cast<object>());

        // 源库变了（mtime/长度变化）→ 指纹失效，结果按新数据来
        Thread.Sleep(20);
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = sourceDb }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO documents (rel_path, title, ext, content, withdrawn, table_count) VALUES ('新增/水位报告.md','水位报告','md','正文',0,0);";
            cmd.ExecuteNonQuery();
        }
        idx.InvalidateMountedSnapshot();
        idx.RefreshMountedLibrary();
        var third = idx.Search("位").Results;
        Assert.Equal(3, third.Count);
    }

    [Fact]
    public void MountedIndex_TitleModeAlsoCachesPerField()
    {
        var sourceDb = Path.Combine(_root, "shared-title.db");
        CreateTrigramLibrary(sourceDb, [
            ("a.md", "水位报告", "正文"),
            ("b.md", "无关", "正文里有水位"),
        ]);
        var profile = new LibraryProfile
        {
            Id = "mounted2",
            Name = "同事库2",
            Mode = LibraryMode.MountedIndex,
            MountedIndexDbPath = sourceDb,
            MountedMarkdownDir = Path.Combine(_root, "md2"),
            DataDir = Path.Combine(_root, "mounted2-data"),
            Scope = ShareScope.Department,
        };
        using var idx = new LibraryIndex(profile);
        Assert.Equal(2, idx.Search("位", field: "all").Results.Count);
        Assert.Single(idx.Search("位", field: "title").Results);
        // 再查一遍，两种口径仍各自正确（缓存键含 field）
        Assert.Equal(2, idx.Search("位", field: "all").Results.Count);
        Assert.Single(idx.Search("位", field: "title").Results);
    }

    [Fact]
    public void Audit_RecordsElapsedMs()
    {
        using var idx = NewIndex();
        idx.RecordAudit("10.0.0.5", "张三", "/api/search", 200, "水安全", "", 1, false, "", elapsedMs: 123.4);

        var adminDb = Path.Combine(idx.Profile.DataDir, "landoc_meta.db");
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = adminDb }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT elapsed_ms FROM audit_events ORDER BY id DESC LIMIT 1";
        var value = Convert.ToDouble(cmd.ExecuteScalar());
        Assert.InRange(value, 123.0, 124.0);
    }

    // ================================================================== #10 共享计数口径

    [Fact]
    public void SharingSummary_CountsEveryConfiguredLibraryRegardlessOfState()
    {
        var src = Path.Combine(_root, "sum-src");
        Directory.CreateDirectory(src);
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主甲",
            Libraries =
            [
                new LibraryProfile { Id = "dept1", Name = "部门库1", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "d1"), SourceFolders = [src], Scope = ShareScope.Department, Enabled = true },
                new LibraryProfile { Id = "dept2", Name = "部门库2", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "d2"), SourceFolders = [src], Scope = ShareScope.Department, Enabled = true },
                new LibraryProfile { Id = "priv", Name = "私库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "d3"), SourceFolders = [src], Scope = ShareScope.LocalOnly, Enabled = true },
                new LibraryProfile { Id = "off", Name = "停用库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "d4"), SourceFolders = [src], Scope = ShareScope.Department, Enabled = false },
                // 已启用但真打不开：挂载一个不是 SQLite 的文件 → 进 _unavailable
                new LibraryProfile { Id = "bad", Name = "坏库", Mode = LibraryMode.MountedIndex,
                    MountedIndexDbPath = Path.Combine(_root, "corrupt.db"), DataDir = Path.Combine(_root, "d5"),
                    Scope = ShareScope.Department, Enabled = true },
            ]
        };
        // 注意：文件「不存在」不算不可用（那是还没同步过的正常状态），必须是读得进来、但不是有效 SQLite。
        File.WriteAllText(Path.Combine(_root, "corrupt.db"), "this is definitely not a sqlite database", Encoding.UTF8);
        using var coord = new LibraryIndexingCoordinator(() => cfg);

        var normal = coord.GetLibrarySharingSummary(fenceAllowed: true);
        Assert.Equal(2, normal.DeptSharedConfigured);
        Assert.Equal(2, normal.DeptSharedActive);
        Assert.Equal(1, normal.LocalOnlyCount);
        Assert.Equal(1, normal.DisabledCount);
        Assert.Equal(1, normal.UnavailableCount);
        Assert.False(normal.SharingPaused);
        Assert.Equal(5, normal.TotalConfigured);

        // 暂停：配置数保留，对外 0 库
        cfg.Paused = true;
        var paused = coord.GetLibrarySharingSummary(fenceAllowed: true);
        Assert.Equal(2, paused.DeptSharedConfigured);
        Assert.Equal(0, paused.DeptSharedActive);
        Assert.True(paused.SharingPaused);

        // 围栏锁定：同样 0 库
        cfg.Paused = false;
        var fenced = coord.GetLibrarySharingSummary(fenceAllowed: false);
        Assert.Equal(2, fenced.DeptSharedConfigured);
        Assert.Equal(0, fenced.DeptSharedActive);
        Assert.True(fenced.SharingPaused);

        // 停用的库即使 scope=Department 也不算「已配置部门共享」
        Assert.Equal(2, normal.DeptSharedConfigured);
    }

    [Fact]
    public void SharingSummary_EmptyConfigIsAllZero()
    {
        var cfg = new WorkspaceConfig { OwnerName = "空库主", Libraries = [] };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var s = coord.GetLibrarySharingSummary(fenceAllowed: true);
        Assert.Equal(0, s.DeptSharedConfigured);
        Assert.Equal(0, s.DeptSharedActive);
        Assert.Equal(0, s.LocalOnlyCount);
        Assert.Equal(0, s.TotalConfigured);
    }

    // ================================================================== #5 is_self / scope=department

    [Fact]
    public void IsSelfLibraryName_UsesVerifiedNameAndToleratesParentheticalNotes()
    {
        Assert.True(RegistryHubStore.IsSelfLibraryName("张三", "张三"));
        Assert.True(RegistryHubStore.IsSelfLibraryName(" 张三 ", "张三"));
        Assert.True(RegistryHubStore.IsSelfLibraryName("张三（水文所）", "张三"));
        Assert.True(RegistryHubStore.IsSelfLibraryName("zhang.san", "ZHANG.SAN"));
        Assert.False(RegistryHubStore.IsSelfLibraryName("李四", "张三"));
        // 中心没验真出身份 → 一律 false（fail-closed，绝不按客户端自报名判）
        Assert.False(RegistryHubStore.IsSelfLibraryName("张三", ""));
        Assert.False(RegistryHubStore.IsSelfLibraryName("张三", null));
        Assert.False(RegistryHubStore.IsSelfLibraryName("", "张三"));
    }

    // ================================================================== #5 端到端：scope=department + is_self

    [Fact]
    public async Task FederatedSearch_ScopeDepartment_ExcludesLocalPrivateLibraries()
    {
        await using var h = await LibraryHarness.StartAsync(_root);
        // 本机库：一个部门共享 + 一个仅本机自用
        var deptHits = await h.Owner.GetStringAsync($"/api/v2/federated/search?q=水安全&scope=department");
        using var dept = JsonDocument.Parse(deptHits);
        var deptResults = dept.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.All(deptResults, r => Assert.DoesNotContain("私库", r.GetProperty("libName").GetString() ?? ""));
        Assert.Contains(deptResults, r => (r.GetProperty("libName").GetString() ?? "").Contains("部门"));

        // scope=all：私库结果回来
        var allHits = await h.Owner.GetStringAsync("/api/v2/federated/search?q=水安全");
        using var all = JsonDocument.Parse(allHits);
        var allResults = all.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.Contains(allResults, r => (r.GetProperty("libName").GetString() ?? "").Contains("私"));
    }

    [Fact]
    public async Task FederatedSearch_PausedMakesScopeDepartmentReturnNoLocalLibraries()
    {
        await using var h = await LibraryHarness.StartAsync(_root);
        h.Config.Paused = true;
        var body = await h.Owner.GetStringAsync($"/api/v2/federated/search?q=水安全&scope=department");
        using var doc = JsonDocument.Parse(body);
        var results = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.DoesNotContain(results, r => r.GetProperty("isSelf").GetBoolean());
    }

    [Fact]
    public async Task SearchEndpoint_ReportsFieldAndTitleModeSupport()
    {
        await using var h = await LibraryHarness.StartAsync(_root);

        var allBody = await h.Owner.GetStringAsync("/api/search?q=水安全");
        using var allDoc = JsonDocument.Parse(allBody);
        Assert.Equal("all", allDoc.RootElement.GetProperty("field").GetString());
        Assert.True(allDoc.RootElement.GetProperty("title_mode_supported").GetBoolean());

        var titleBody = await h.Owner.GetStringAsync("/api/search?q=水安全&field=title");
        using var titleDoc = JsonDocument.Parse(titleBody);
        Assert.Equal("title", titleDoc.RootElement.GetProperty("field").GetString());
        Assert.True(titleDoc.RootElement.GetProperty("title_mode_supported").GetBoolean());
    }

    [Fact]
    public async Task Dashboard_ExposesUnifiedSharingSummary()
    {
        await using var h = await LibraryHarness.StartAsync(_root);
        var body = await h.Owner.GetStringAsync("/api/v2/admin/dashboard");
        using var doc = JsonDocument.Parse(body);
        var summary = doc.RootElement.GetProperty("sharingSummary");
        Assert.True(summary.GetProperty("deptSharedConfigured").GetInt32() >= 1);
        Assert.True(summary.GetProperty("localOnlyCount").GetInt32() >= 1);
        Assert.False(summary.GetProperty("sharingPaused").GetBoolean());
        Assert.Equal(
            summary.GetProperty("deptSharedConfigured").GetInt32()
            + summary.GetProperty("localOnlyCount").GetInt32()
            + summary.GetProperty("disabledCount").GetInt32()
            + summary.GetProperty("unavailableCount").GetInt32(),
            summary.GetProperty("totalConfigured").GetInt32());
    }

    // ================================================================== #11 补查保持泛搜语义

    [Fact]
    public async Task RetryTimedOut_WithOriginalBroadcast_DoesNotBecomeANamedQuery()
    {
        await using var h = await LibraryHarness.StartAsync(_root);
        // 泛搜 + 补查目标为空 → 服务端应把 retryTimedOut 当作普通查询处理（不 500、不空返）
        var body = await h.Owner.GetStringAsync("/api/v2/federated/search?q=水安全&retryTimedOut=1&retryTargets=&originalBroadcast=1");
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("水安全", doc.RootElement.GetProperty("query").GetString());

        // 有目标但目标不存在：仍要正常返回（只是查询了 0 个远端库），并保留 field 字段
        var body2 = await h.Owner.GetStringAsync("/api/v2/federated/search?q=水安全&retryTimedOut=1&retryTargets=lib-doesnotexist&originalBroadcast=1&field=title");
        using var doc2 = JsonDocument.Parse(body2);
        Assert.Equal("title", doc2.RootElement.GetProperty("field").GetString());
    }

    [Fact]
    public async Task FederatedSearch_ResponseCarriesFieldAndTimedOutTargets()
    {
        await using var h = await LibraryHarness.StartAsync(_root);
        var body = await h.Owner.GetStringAsync("/api/v2/federated/search?q=水安全&field=title");
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("title", doc.RootElement.GetProperty("field").GetString());
        // timedOutTargets 必须存在（可能为空数组），前端据此决定是否显示补查按钮
        Assert.True(doc.RootElement.TryGetProperty("timedOutTargets", out var timedOut));
        Assert.Equal(JsonValueKind.Array, timedOut.ValueKind);
    }

    [Fact]
    public void TimedOutTargets_UsePublicLibKeyNeverRawIpPort()
    {
        // 公开脱敏：lib- + 12 位哈希，绝不能出现 ip:port
        var raw = "10.91.41.41:8768";
        var publicKey = Core.Security.PeerAuthService.MakePublicLibKey(raw);
        Assert.StartsWith("lib-", publicKey);
        Assert.DoesNotContain("10.91", publicKey);
        Assert.DoesNotContain("8768", publicKey);
        Assert.Equal(16, publicKey.Length);
    }


    // ------------------------------------------------------------------ helpers

    private static void CreateTrigramLibrary(string dbPath, IEnumerable<(string RelPath, string Title, string Content)> docs)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString());
        conn.Open();
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                CREATE TABLE documents (
                    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                    rel_path TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    ext TEXT,
                    content TEXT NOT NULL,
                    withdrawn INTEGER NOT NULL DEFAULT 0,
                    table_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE VIRTUAL TABLE documents_fts USING fts5(
                    title, content, content='documents', content_rowid='rowid', tokenize='trigram'
                );
                """;
            cmd.ExecuteNonQuery();
        }
        foreach (var (rel, title, content) in docs)
        {
            using var ins = conn.CreateCommand();
            ins.CommandText = "INSERT INTO documents (rel_path, title, ext, content) VALUES ($r,$t,'md',$c);";
            ins.Parameters.AddWithValue("$r", rel);
            ins.Parameters.AddWithValue("$t", title);
            ins.Parameters.AddWithValue("$c", content);
            ins.ExecuteNonQuery();
            using var fts = conn.CreateCommand();
            fts.CommandText = "INSERT INTO documents_fts (rowid, title, content) SELECT rowid, title, content FROM documents WHERE rel_path = $r;";
            fts.Parameters.AddWithValue("$r", rel);
            fts.ExecuteNonQuery();
        }
    }

    // ------------------------------------------------------------------ 端到端测试宿主

    private sealed class LibraryHarness : IAsyncDisposable
    {
        public string Root { get; }
        public WorkspaceConfig Config { get; }
        public LanDocRuntimeHost Host { get; }
        public WebApplication App { get; }
        public int Port { get; }
        public HttpClient Owner { get; }

        private LibraryHarness(string root, WorkspaceConfig cfg, LanDocRuntimeHost host, WebApplication app, int port, HttpClient owner)
        {
            Root = root; Config = cfg; Host = host; App = app; Port = port; Owner = owner;
        }

        public static async Task<LibraryHarness> StartAsync(string root)
        {
            var srcDept = Directory.CreateDirectory(Path.Combine(root, "src-dept", "规划")).FullName;
            var srcPriv = Directory.CreateDirectory(Path.Combine(root, "src-priv")).FullName;
            File.WriteAllText(Path.Combine(srcDept, "水安全规划.md"),
                "# 水安全规划\n\n部门共享的水安全总体方案。\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(srcPriv, "私库笔记.md"),
                "# 私库笔记\n\n水安全相关的私人草稿。\n", Encoding.UTF8);

            var cfg = new WorkspaceConfig
            {
                OwnerName = "库主甲",
                Department = "示例所",
                EnableLanDiscovery = false,
                RegistryUrl = "",
                Fence = new IntranetFenceConfig
                {
                    EnforceIntranetOnly = false,
                    AllowedIntranetCidrs = ["10.91.0.0/16"],
                    DeniedCidrs = []
                },
                Libraries =
                [
                    new LibraryProfile { Id = "dept1", Name = "部门资料库", Mode = LibraryMode.SourceFolders,
                        DataDir = Path.Combine(root, "data-dept"), SourceFolders = [Path.Combine(root, "src-dept")],
                        Scope = ShareScope.Department },
                    new LibraryProfile { Id = "priv1", Name = "私库", Mode = LibraryMode.SourceFolders,
                        DataDir = Path.Combine(root, "data-priv"), SourceFolders = [Path.Combine(root, "src-priv")],
                        Scope = ShareScope.LocalOnly },
                ]
            };
            var cfgPath = Path.Combine(root, "workspace.json");
            cfg.Save(cfgPath);
            var appData = Path.Combine(root, "appdata");
            Directory.CreateDirectory(appData);
            var host = new LanDocRuntimeHost(cfg, cfgPath, appData);
            var app = LibraryServerBuilder.BuildLibraryWebApp(host, 0);
            await app.StartAsync();
            var port = new Uri(app.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            host.SelfHostPortOverrideForTest = () => $"127.0.0.1:{port}";

            var owner = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}")
            };
            owner.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);

            host.Coordinator.TriggerImmediateScanAll();
            host.Coordinator.Start();
            for (int i = 0; i < 100; i++)
            {
                if (host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 2) break;
                await Task.Delay(120);
            }
            Assert.True(host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 2, "索引未在限时内完成");

            return new LibraryHarness(root, cfg, host, app, port, owner);
        }

        public async ValueTask DisposeAsync()
        {
            try { Owner.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
        }
    }
}
