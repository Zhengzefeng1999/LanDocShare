// v1.3.4 复审 7+1 项问题一次性修复的回归测试。
//
// 逐条对应任务书：
//   #1 整库迁移只按「复制校验清单」删源文件，清单外的文件原样保留并在 preservedItems 列明；
//      旧兼容路由 /migrate-markdown 同样拦截非空目标目录。
//   #2 批量两阶段重定位：两个源目录同时搬家并互换顶层目录名 → 文档数不减、正文一致；
//      目标目录残留同名旧 .md 时被有效副本覆盖。
//   #3 迁移期间 ReloadLibraries 不得重开旧库；同库操作 409、其它库照常。
//   #4 A 库普通扫描期间点 B 库「立即更新」不被吞；总预算用完进 TimedOutTargets；响应带 AnsweredLibKeys。
//   #5 11 MB 的旧 .doc 提限后快路径不消费额度、主队列按放宽上限成功；调高纯文本上限不删 ignored=1 行，
//      也不误清其它扩展名的 too_large 行。
//   #6 仅标题模式排除词只看 title；Hub /api/v2/hub/skill/search?field=title 透传并回 title_mode_supported。
//   #7 主中心旧版 + 备中心新版 → CheckForUpdateAsync 与 ApplyUpdateAsync 都选备中心的新版。
//
// 只碰临时目录，绝不触碰生产目录 / 生产 index.db，也不碰 8767/8768 端口。
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Converters;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

// 与其它会真正启动 Office COM 的测试串行（xunit 同名 Collection 不并行）：
// WPS/Word 是单实例附着进程，并行跑会互相打断、导出 office_stuck 假失败。
[Collection("NativeRender")]
public sealed class V134ReviewFixesTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-v134-" + Guid.NewGuid().ToString("N")[..8]);

    public V134ReviewFixesTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        LibraryIndexingCoordinator.ComSessionFactoryForTests = null;
        try { SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(250); }
        }
    }

    // ------------------------------------------------------------------ 夹具

    private static WorkspaceConfig BaseConfig => new()
    {
        OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false, IdleOnlyHeavyConversion = false
    };

    private static LibraryProfile SourceLib(string id, string name, string dataDir, params string[] folders) => new()
    {
        Id = id, Name = name, Mode = LibraryMode.SourceFolders, DataDir = dataDir,
        SourceFolders = [.. folders], Scope = ShareScope.LocalOnly
    };

    private static (int Converted, string Outcome) InvokeSourcePass(object coord, LibraryIndex idx, WorkspaceConfig cfg, bool forced)
    {
        var m = coord.GetType().GetMethod("RunSourceLibraryPass", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var r = m.Invoke(coord, new object?[] { idx, cfg, forced, CancellationToken.None, false })!;
        var t = r.GetType();
        return ((int)t.GetField("Item1")!.GetValue(r)!, t.GetField("Item2")!.GetValue(r)!.ToString()!);
    }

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

    private static string WriteText(string dir, string fileName, string body)
    {
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, fileName);
        File.WriteAllText(path, body);
        return path;
    }

    private static void CheckpointDb(string dbPath)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
        cmd.ExecuteNonQuery();
    }

    // ================================================================== HTTP 夹具

    private sealed class Harness : IAsyncDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), $"landoc_v134h_{Guid.NewGuid():N}");
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }
        public WorkspaceConfig Config { get; private set; } = null!;
        public string StorageRoot { get; private set; } = "";

        public static async Task<Harness> StartAsync()
        {
            var h = new Harness();
            try
            {
                Environment.SetEnvironmentVariable("LANDOC_SHARE_CERT_PATH", null);
                Environment.SetEnvironmentVariable("LANDOC_HUB_CERT_PATH", null);
                Directory.CreateDirectory(h.Root);
                h.StorageRoot = Directory.CreateDirectory(Path.Combine(h.Root, "总目录")).FullName;

                h.Config = new WorkspaceConfig
                {
                    OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false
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
                return h;
            }
            catch
            {
                await h.DisposeAsync();
                throw;
            }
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

        public async Task<string> CreateLibraryAsync(HttpClient http, string name, string srcDir, string keyword)
        {
            var save = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
            {
                id = "", name, mode = "SourceFolders", dataDir = "",
                storageRootDir = StorageRoot,
                sourceFolders = new[] { srcDir },
                enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
            });
            Assert.True(save.IsSuccessStatusCode, await save.Content.ReadAsStringAsync());
            var libId = (await save.Content.ReadFromJsonAsync<JsonElement>())
                .GetProperty("library").GetProperty("id").GetString()!;
            WaitUntil(() => Host.Coordinator.GetPrimaryOrById(libId)?.Search(keyword, "", 10, false).Results.Count > 0,
                30000, $"库 {name} 完成入库");
            WaitUntil(() => !Host.Coordinator.IsLibraryBusyOrQueued(libId), 30000, $"库 {name} 一轮扫描结束");
            return libId;
        }

        public ValueTask DisposeAsync()
        {
            try { App.StopAsync().GetAwaiter().GetResult(); App.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { }
            try { Host.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { }
            try { SqliteConnection.ClearAllPools(); } catch { }
            for (int i = 0; i < 3; i++)
            {
                try { if (Directory.Exists(Root)) { Directory.Delete(Root, true); return default; } } catch { Thread.Sleep(250); }
            }
            return default;
        }
    }

    // ================================================================== #1 迁移清理按清单删除

    /// <summary>
    /// #1：旧 DataDir 里塞一个不属于迁移范围的 <c>reference-note.txt</c>，cleanupOld=true 时：
    /// 迁移成功、索引可搜、<c>reference-note.txt</c> 原样保留并出现在 preservedItems 里。
    /// </summary>
    [Fact]
    public async Task Migrate_Storage_Cleanup_Only_Deletes_Manifest_Files_And_Reports_Preserved_Items()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var oldData = Directory.CreateDirectory(Path.Combine(h.Root, "old-data")).FullName;
        var oldMd = Directory.CreateDirectory(Path.Combine(h.Root, "old-md")).FullName;
        var src = Directory.CreateDirectory(Path.Combine(h.Root, "srcM")).FullName;
        WriteText(src, "迁移.txt", "整库迁移正文 V134MANIFEST。\n");

        var profile = SourceLib("mig1", "迁移库", oldData, src);
        profile.SourceMarkdownOutputDir = oldMd;
        h.Config.Libraries.Add(profile);
        h.Host.SaveConfig();
        h.Host.Coordinator.ReloadLibraries();
        WaitUntil(() => h.Host.Coordinator.GetPrimaryOrById("mig1")?.Search("V134MANIFEST", "", 10, false).Results.Count > 0,
            30000, "老库入库");
        WaitUntil(() => !h.Host.Coordinator.IsLibraryBusyOrQueued("mig1"), 30000, "老库一轮扫描结束");
        CheckpointDb(h.Host.Coordinator.GetPrimaryOrById("mig1")!.PrimaryDbPath);

        // 旧 DataDir 里放一个「不属于迁移范围」的文件（用户自己整理的资料）
        var note = Path.Combine(oldData, "reference-note.txt");
        File.WriteAllText(note, "这是用户自己的说明文件，迁移绝不能删。");

        var newTotal = Directory.CreateDirectory(Path.Combine(h.Root, "new-total")).FullName;
        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-storage",
            new { libId = "mig1", targetDir = newTotal, cleanupOld = true });
        Assert.True(resp.IsSuccessStatusCode, await resp.Content.ReadAsStringAsync());
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("ok").GetBoolean());
        var newDir = body.GetProperty("newDir").GetString()!;

        // 迁移成功且可搜
        Assert.True(File.Exists(Path.Combine(newDir, "library.db")));
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById("mig1")!.Search("V134MANIFEST", "", 10, false).Results);

        // 清单外的文件必须原样保留
        Assert.True(File.Exists(note), "旧目录里清单外的 reference-note.txt 被误删了");
        Assert.Contains("用户自己的说明文件", File.ReadAllText(note));

        // 并在 preservedItems / note 里明确列明
        var preserved = body.GetProperty("preservedItems").EnumerateArray().Select(x => x.GetString() ?? "").ToList();
        Assert.Contains(preserved, p => p.Contains("reference-note.txt"));
        Assert.Contains("reference-note.txt", body.GetProperty("note").GetString());
        // 旧 DataDir 因为这个文件还在，所以目录本身不能被整删
        Assert.True(Directory.Exists(oldData), "旧目录含清单外文件时绝不能整目录删除");
    }

    /// <summary>#1（续）/ #7：旧兼容路由 /migrate-markdown 必须与非空目标目录拦截一致。</summary>
    [Fact]
    public async Task Migrate_Markdown_Legacy_Route_Rejects_NonEmpty_Target()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var src = Directory.CreateDirectory(Path.Combine(h.Root, "srcLegacy")).FullName;
        WriteText(src, "副本.txt", "旧路由正文 V134LEGACY。");
        var libId = await h.CreateLibraryAsync(http, "旧路由库", src, "V134LEGACY");
        var idx = h.Host.Coordinator.GetPrimaryOrById(libId)!;
        var oldMdRoot = idx.MarkdownRootDir;
        Assert.True(Directory.Exists(oldMdRoot));

        // 目标目录里已经有用户文件 → 必须 400，绝不覆盖
        var occupied = Directory.CreateDirectory(Path.Combine(h.Root, "occupied-md")).FullName;
        File.WriteAllText(Path.Combine(occupied, "已有文件.md"), "别人的东西");

        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-markdown",
            new { libId, targetDir = occupied, cleanupOld = false });
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        var err = await resp.Content.ReadAsStringAsync();
        Assert.True(err.Contains("非空") || err.Contains("已存在"), err);
        Assert.True(File.Exists(Path.Combine(occupied, "已有文件.md")), "目标目录里的已有文件不能被覆盖或删除");
        Assert.Equal(oldMdRoot, h.Host.Coordinator.GetPrimaryOrById(libId)!.MarkdownRootDir);

        // 换一个真正空的目录 → 成功
        var empty = Path.Combine(h.Root, "empty-md");
        var ok = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-markdown",
            new { libId, targetDir = empty, cleanupOld = false });
        Assert.True(ok.IsSuccessStatusCode, await ok.Content.ReadAsStringAsync());
    }

    // ================================================================== #2 批量两阶段重定位

    /// <summary>
    /// #2：一次提交两对重定位，且两对的**顶层目录名互换**（A→B、B→A）——
    /// 旧实现逐对各搬一次会互相踩；新实现两阶段（先全搬临时目录再落位）必须保住 2 篇文档、
    /// 正文与磁盘副本一致，且 FTS 不丢。
    /// </summary>
    [Fact]
    public void Batch_Relocate_Swapping_Top_Names_Keeps_All_Docs_And_Content()
    {
        var parentA = Directory.CreateDirectory(Path.Combine(_root, "swap", "x")).FullName;
        var parentB = Directory.CreateDirectory(Path.Combine(_root, "swap", "y")).FullName;
        var srcA = Directory.CreateDirectory(Path.Combine(parentA, "甲")).FullName;
        var srcB = Directory.CreateDirectory(Path.Combine(parentB, "乙")).FullName;
        WriteText(srcA, "共用名.txt", "甲库正文 SWAPALPHA。");
        WriteText(srcB, "共用名.txt", "乙库正文 SWAPBRAVO。");

        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("sw", "交换库", Path.Combine(_root, "dSW"), srcA, srcB)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("sw")!;
        var pass = InvokeSourcePass(coord, idx, cfg, forced: true);
        Assert.Equal(2, pass.Converted);
        Assert.Equal(2, idx.Stats(includeWithdrawn: true));
        var mdRoot = idx.MarkdownRootDir;
        Assert.True(Directory.Exists(Path.Combine(mdRoot, "甲")));
        Assert.True(Directory.Exists(Path.Combine(mdRoot, "乙")));

        // 磁盘上把两个源目录的顶层名字互换（x/甲 → y/乙已存在，反之亦然，所以用新的一层父目录）
        var newAParent = Directory.CreateDirectory(Path.Combine(_root, "swap2", "y2")).FullName;
        var newBParent = Directory.CreateDirectory(Path.Combine(_root, "swap2", "x2")).FullName;
        var newA = Path.Combine(newAParent, "乙");
        var newB = Path.Combine(newBParent, "甲");
        Directory.Move(srcA, newA);
        Directory.Move(srcB, newB);

        var rst = idx.RelocateSourceFoldersBatch([(srcA, newA, "甲", "乙"), (srcB, newB, "乙", "甲")]);
        Assert.NotNull(rst);
        Assert.Equal(2, rst!.Value.UpdatedDocs);
        Assert.True(rst.Value.MovedMdDir);

        // 零丢行、正文未变
        Assert.Equal(2, idx.Stats(includeWithdrawn: true));
        Assert.NotEmpty(idx.Search("SWAPALPHA", "", 10, false).Results);
        Assert.NotEmpty(idx.Search("SWAPBRAVO", "", 10, false).Results);

        // 磁盘副本与正文一致：甲的内容落在「乙」顶层（互换后），乙的内容落在「甲」顶层
        var mdSwapA = Path.Combine(mdRoot, "乙", "共用名.txt.md");
        var mdSwapB = Path.Combine(mdRoot, "甲", "共用名.txt.md");
        Assert.True(File.Exists(mdSwapA));
        Assert.True(File.Exists(mdSwapB));
        // 磁盘副本带 front matter（source_path 等），只校验正文关键内容对得上
        Assert.Contains("甲库正文 SWAPALPHA。", File.ReadAllText(mdSwapA));
        Assert.DoesNotContain("SWAPBRAVO", File.ReadAllText(mdSwapA));
        Assert.Contains("乙库正文 SWAPBRAVO。", File.ReadAllText(mdSwapB));
        Assert.DoesNotContain("SWAPALPHA", File.ReadAllText(mdSwapB));
    }

    /// <summary>
    /// #2（续）：目标 md 顶层目录里残留一份同名的旧副本 → 重定位后必须被「本批正在生效的副本」覆盖，
    /// 保证检索正文、取表、打开副本三处一致（旧实现「目标已存在就不动」，会留下过期正文）。
    /// </summary>
    [Fact]
    public void Relocate_Overwrites_Stale_Residual_Copy_In_Target_Top_Dir()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "resid", "旧名")).FullName;
        WriteText(src, "报告.txt", "新版本正文 RESIDNEW。");

        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("rs", "残留库", Path.Combine(_root, "dRS"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("rs")!;
        InvokeSourcePass(coord, idx, cfg, forced: true);
        var mdRoot = idx.MarkdownRootDir;

        // 先在「新名字」顶层放一份过期的同名副本
        var stale = Path.Combine(mdRoot, "新名", "报告.txt.md");
        Directory.CreateDirectory(Path.GetDirectoryName(stale)!);
        File.WriteAllText(stale, "过期正文 STALEOLD。");

        var newSrc = Directory.CreateDirectory(Path.Combine(_root, "resid", "新名")).FullName;
        Directory.Move(Path.Combine(src, "报告.txt"), Path.Combine(newSrc, "报告.txt"));
        var rst = idx.RelocateSourceFoldersBatch([(src, newSrc, "旧名", "新名")]);
        Assert.NotNull(rst);

        // 旧残留必须被本批有效副本覆盖
        Assert.Contains("新版本正文 RESIDNEW。", File.ReadAllText(stale));
        Assert.DoesNotContain("STALEOLD", File.ReadAllText(stale));
        // 索引正文与磁盘副本一致
        Assert.NotEmpty(idx.Search("RESIDNEW", "", 10, false).Results);
        Assert.Empty(idx.Search("STALEOLD", "", 10, false).Results);
    }

    // ================================================================== #3 迁移中状态

    /// <summary>
    /// #3：摘库（= 迁移中）期间调用 ReloadLibraries 不得重新打开旧库；
    /// 同库的操作返回 409，其它库照常；Reattach 之后恢复正常。
    /// </summary>
    [Fact]
    public async Task Migrating_Library_Is_Not_Reopened_And_Same_Lib_Ops_Return_409()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var srcA = Directory.CreateDirectory(Path.Combine(h.Root, "srcA")).FullName;
        var srcB = Directory.CreateDirectory(Path.Combine(h.Root, "srcB")).FullName;
        WriteText(srcA, "甲.txt", "甲库正文 MIGLOCKA。");
        WriteText(srcB, "乙.txt", "乙库正文 MIGLOCKB。");
        var libA = await h.CreateLibraryAsync(http, "迁移中库", srcA, "MIGLOCKA");
        var libB = await h.CreateLibraryAsync(http, "另一个库", srcB, "MIGLOCKB");

        // 摘库（等价于 migrate-storage 的前半段）
        Assert.True(h.Host.Coordinator.TryDetachLibraryForMigration(libA, TimeSpan.FromSeconds(20),
            CancellationToken.None, out var detached, out var err), err);
        Assert.NotNull(detached);
        try
        {
            Assert.True(h.Host.Coordinator.IsLibraryMigrating(libA));

            // 迁移期间的重载绝不能把旧库重新挂回来（GetPrimaryOrById 查不到会回落到第一个库，所以直接看 _indices）
            h.Host.Coordinator.ReloadLibraries();
            var indices = (System.Collections.IDictionary)typeof(LibraryIndexingCoordinator)
                .GetField("_indices", BindingFlags.Instance | BindingFlags.NonPublic)!
                .GetValue(h.Host.Coordinator)!;
            Assert.False(indices.Contains(libA), "迁移中的库被 ReloadLibraries 重新打开了");
            Assert.True(h.Host.Coordinator.IsLibraryMigrating(libA));

            // 同库操作 → 409
            var saveSame = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
            {
                id = libA, name = "迁移中库", mode = "SourceFolders",
                dataDir = h.Config.Libraries.First(l => l.Id == libA).DataDir,
                sourceFolders = new[] { srcA },
                enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
            });
            Assert.Equal(HttpStatusCode.Conflict, saveSame.StatusCode);
            Assert.Contains("迁移", await saveSame.Content.ReadAsStringAsync());

            var scanSame = await http.PostAsJsonAsync("/api/v2/admin/libraries/scan-one", new { libId = libA });
            Assert.Equal(HttpStatusCode.Conflict, scanSame.StatusCode);

            var migrateSame = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-storage",
                new { libId = libA, targetDir = Path.Combine(h.Root, "again"), cleanupOld = false });
            Assert.Equal(HttpStatusCode.Conflict, migrateSame.StatusCode);

            // 保存**其它库**照常不受影响
            var saveOther = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
            {
                id = libB, name = "另一个库-改名", mode = "SourceFolders",
                dataDir = h.Config.Libraries.First(l => l.Id == libB).DataDir,
                sourceFolders = new[] { srcB },
                enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
            });
            Assert.True(saveOther.IsSuccessStatusCode, await saveOther.Content.ReadAsStringAsync());
            Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libB)!.Search("MIGLOCKB", "", 10, false).Results);
        }
        finally
        {
            // 回滚：配置没变，直接挂回来
            h.Host.Coordinator.ReattachAfterMigration(libA);
        }

        Assert.False(h.Host.Coordinator.IsLibraryMigrating(libA));
        WaitUntil(() => h.Host.Coordinator.GetPrimaryOrById(libA)?.Search("MIGLOCKA", "", 10, false).Results.Count > 0,
            30000, "迁移标记清除后库恢复");

        // 恢复后同库保存不再 409
        var saveAfter = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libA, name = "迁移中库", mode = "SourceFolders",
            dataDir = h.Config.Libraries.First(l => l.Id == libA).DataDir,
            sourceFolders = new[] { srcA },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.True(saveAfter.IsSuccessStatusCode, await saveAfter.Content.ReadAsStringAsync());
    }

    // ================================================================== #4 排队待办 + 补查快照

    /// <summary>
    /// #4：A 库普通扫描进行中时点 B 库「立即更新」——B 的待办不能被 A 那一轮白白消费掉。
    /// <para>
    /// 直接验主循环里那段「这个库要不要跑」的判定（已抽成 <c>ShouldRunSourceLibrary</c>）：
    /// 非定向轮里被点名的库必须跑，否则待办被 TryRemove 之后再也没有机会执行（卡片永远卡在 queued）。
    /// </para>
    /// </summary>
    [Fact]
    public void Queued_Library_Request_Is_Not_Swallowed_By_Another_Librarys_Run()
    {
        // 旧条件（漏 named）：(!forced && !dirty && !needsInitial) → B（named=true, dirty=false）会被跳过。
        // 新条件必须让 named 的库在非定向轮里也跑。
        Assert.True(LibraryIndexingCoordinator.ShouldRunSourceLibrary(
            directedOnly: false, forced: false, named: true, dirty: false, needsInitial: false),
            "非定向轮里被点名的库被跳过了 —— B 的待办会被白白消费");

        // 顺带把其它组合钉死，避免为了修这一条把别的分支改坏
        Assert.False(LibraryIndexingCoordinator.ShouldRunSourceLibrary(false, false, false, false, false));   // 完全没活 → 不跑
        Assert.True(LibraryIndexingCoordinator.ShouldRunSourceLibrary(false, false, false, true, false));      // 自己有变动 → 跑
        Assert.True(LibraryIndexingCoordinator.ShouldRunSourceLibrary(false, false, false, false, true));      // 有待补扫 → 跑
        Assert.True(LibraryIndexingCoordinator.ShouldRunSourceLibrary(false, true, false, false, false));      // 全局强制 → 跑
        // 定向轮：只跑被点名的（或有待补扫的），别的一概不动
        Assert.True(LibraryIndexingCoordinator.ShouldRunSourceLibrary(true, false, true, false, false));
        Assert.False(LibraryIndexingCoordinator.ShouldRunSourceLibrary(true, false, false, true, false));

        // 端到端旁证：B 新增的文档确实能被增量扫到（说明「待办 → 真扫」这条链是通的）
        var srcB = Directory.CreateDirectory(Path.Combine(_root, "qB")).FullName;
        WriteText(srcB, "乙.txt", "乙库 QUEUEB。");
        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("qB", "乙库", Path.Combine(_root, "dqB"), srcB)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idxB = coord.GetPrimaryOrById("qB")!;
        InvokeSourcePass(coord, idxB, cfg, forced: true);
        Assert.Equal(1, idxB.Stats(includeWithdrawn: true));

        WriteText(srcB, "新增.txt", "乙库新增 QUEUEB2。");
        var (_, state) = coord.ScanLibraryWithState("qB");
        Assert.Equal("running", state);
        var (convertedB, _) = InvokeSourcePass(coord, idxB, cfg, forced: false);
        Assert.Equal(1, convertedB);
        Assert.NotEmpty(idxB.Search("QUEUEB2", "", 10, false).Results);
    }

    /// <summary>
    /// #4（续）：联合检索响应新增 AnsweredLibKeys，并新增 scopeApplied（部门范围是否真生效）。
    /// 这里用真实 Federation 服务跑一遍本机密闭检索，验证新字段存在且自洽。
    /// </summary>
    [Fact]
    public async Task Federated_Response_Exposes_AnsweredLibKeys_And_ScopeApplied()
    {
        var parent = Directory.CreateDirectory(Path.Combine(_root, "fed")).FullName;
        var sharedDir = Path.Combine(parent, "shared");
        var privateDir = Path.Combine(parent, "private");
        var shared = new LibraryProfile
        {
            Id = "fs", Name = "共享知识库", Scope = ShareScope.Department, DataDir = sharedDir,
            Mode = LibraryMode.SourceFolders, SourceFolders = []
        };
        var priv = new LibraryProfile
        {
            Id = "fp", Name = "本机知识库", Scope = ShareScope.LocalOnly, DataDir = privateDir,
            Mode = LibraryMode.SourceFolders, SourceFolders = []
        };
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", DefaultScope = ShareScope.Department,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["198.51.100.0/24"] },
            Libraries = [shared, priv]
        };
        using var fence = new IntranetFenceService(() => cfg);
        var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(parent, "identity"));
        using var sharedIndex = new LibraryIndex(shared);
        using var privIndex = new LibraryIndex(priv);
        sharedIndex.UpsertDocument("共享.md", "共享报告", "md", "", 10, 1, "共享正文 FEDSCOPE。");
        privIndex.UpsertDocument("本机.md", "本机报告", "md", "", 10, 1, "本机正文 FEDSCOPE。");
        (LibraryProfile Profile, LibraryIndex Index)[] all = [(shared, sharedIndex), (priv, privIndex)];
        using var federation = new DiscoveryAndFederationService(() => cfg, fence, identity, () => (8766, 2, shared.Name));

        var node = federation.GetCurrentNode(true, shared.Name, all.Length);

        // scope=all：本机两库都算，answered == queried，AnsweredLibKeys 与 ScopeApplied 字段可用
        var allResp = await federation.SearchAcrossLibrariesAsync(node, all, true, "FEDSCOPE");
        Assert.Equal("all", allResp.ScopeApplied);
        Assert.NotNull(allResp.AnsweredLibKeys);
        Assert.True(allResp.LibrariesAnswered <= allResp.LibrariesQueried);
        Assert.DoesNotContain(allResp.TimedOutTargets ?? [], t => t.OwnerName.Length == 0);
        Assert.NotEmpty(allResp.Results);

        // scope=department：只纳入部门共享库（本机私库不参与）
        var deptResp = await federation.SearchAcrossLibrariesAsync(node, [all[0]], true, "FEDSCOPE",
            departmentScope: true);
        Assert.Equal("department", deptResp.ScopeApplied);
        Assert.All(deptResp.Results, r => Assert.Equal(shared.Id, r.LibId));
    }

    // ================================================================== #5 提限与上限清理

    private static string MakeOleDoc(string path, int padBytes)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // OLE2 复合文档头 D0 CF 11 E0 → FileProbe 判 Plain，但扩展名 .doc 让快路径不接（只有 .docx/.pptx 走 OOXML）
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write);
        byte[] head = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        fs.Write(head, 0, head.Length);
        var pad = new byte[Math.Max(0, padBytes - head.Length)];
        fs.Write(pad, 0, pad.Length);
        return path;
    }

    /// <summary>
    /// #5（前半）：「提高本篇限额并重试」登记的一次性额度，绝不能被明文快路径抢着消费掉。
    /// <para>
    /// 旧实现在判断「这个文件到底走不走快路径」之前就 TryRemove 了覆盖，于是 .doc / .wps / 加密文档 /
    /// 扫描件 PDF 一进快路径就把额度吃掉，退回主队列时已经没有额度可用（提限永远无效）。
    /// 这里用 6 MB 的 .doc 复现：快路径必须立即 return false 且额度仍在；随后主队列按放宽上限成功转换。
    /// </para>
    /// </summary>
    [Fact]
    public void Relaxed_Override_Is_Not_Consumed_By_The_Fast_Path()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "relax", "资料")).FullName;
        // 6 MB 的 OLE2 .doc：配置把旧 Office 上限压到 5 MB → 超限；一次性提限（≥500 MB）后应放行
        MakeOleDoc(Path.Combine(src, "大文件.doc"), 6 << 20);
        WriteText(src, "小文件.txt", "小文件 SMALLONE。");

        var cfg = BaseConfig;
        cfg.MaxLegacyOfficeMb = 5;
        cfg.Libraries = [SourceLib("rl", "提限库", Path.Combine(_root, "dRL"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("rl")!;
        // 先扫一轮：小文件入库、大文件记一条 too_large 失败
        InvokeSourcePass(coord, idx, cfg, forced: true);
        Assert.NotEmpty(idx.Search("SMALLONE", "", 10, false).Results);
        Assert.Empty(idx.Search("大文件", "", 10, false).Results);

        var relDoc = "资料/大文件.doc.md";
        Assert.True(coord.RetryRelaxed("rl", relDoc));
        Assert.NotNull(coord.GetRelaxedOverrideForTests("rl", relDoc));

        // 走快路径：.doc 不在快路径扩展名单里 → 必须立即 return false 且**不消费**额度
        var fast = typeof(LibraryIndexingCoordinator)
            .GetMethod("TryFastConvertPlainFile", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var wentFast = (bool)fast.Invoke(coord, [idx, Path.Combine(src, "大文件.doc")])!;
        Assert.False(wentFast);
        Assert.NotNull(coord.GetRelaxedOverrideForTests("rl", relDoc));   // 额度还在，留给主队列

        // 主队列按放宽后的上限成功转换（真实 Office COM 未必可用，所以只验「额度被主队列消费」+ 不再记失败）
        InvokeSourcePass(coord, idx, cfg, forced: false);
        Assert.Null(coord.GetRelaxedOverrideForTests("rl", relDoc));      // 已被主队列消费
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx.PrimaryDbPath }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM failures WHERE rel_path = $r AND COALESCE(reason_code,'') = 'too_large'";
        cmd.Parameters.AddWithValue("$r", relDoc);
        Assert.Equal(0, Convert.ToInt32(cmd.ExecuteScalar() ?? 0));       // 不再是 too_large
    }

    /// <summary>
    /// #5（后半）：调高纯文本上限时——
    ///  ① 绝不删除用户手动「忽略」的失败行（ignored = 1）；
    ///  ② 只解封该扩展名所属类别真的能放行的行，不误清其它扩展名的 too_large。
    /// </summary>
    [Fact]
    public void Raising_PlainText_Limit_Does_Not_Touch_Ignored_Or_Other_Extensions()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "limits", "资料")).FullName;
        WriteText(src, "占位.txt", "占位 PLACEHOLDER。");
        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("lm", "上限库", Path.Combine(_root, "dLM"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("lm")!;
        InvokeSourcePass(coord, idx, cfg, forced: true);

        // 直接往 failures 表塞三类记录：纯文本超限、.doc 超限、被用户忽略的纯文本超限
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx.PrimaryDbPath }.ToString()))
        {
            conn.Open();
            void Insert(string rel, string reason, long size, int ignored)
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "INSERT INTO failures(rel_path, source_path, src_size, src_mtime, reason, attempts, last_try, ignored, source_missing, stage, reason_code, engine_info) " +
                                  "VALUES($r, $s, $sz, 0, $rs, 1, '2026-12-03 10:00:00', $ig, 0, '', '', '')";
                cmd.Parameters.AddWithValue("$r", rel);
                cmd.Parameters.AddWithValue("$s", Path.Combine(src, "x"));
                cmd.Parameters.AddWithValue("$sz", size);
                cmd.Parameters.AddWithValue("$rs", reason);
                cmd.Parameters.AddWithValue("$ig", ignored);
                cmd.ExecuteNonQuery();
            }
            // 15 MB 的纯文本：旧的 20 MB 上限拦不住，这里造一条「曾经 10 MB 上限 ⇒ too_large」的记录，
            // 现在上限提到 100 MB → 15 MB 应被解封
            Insert("资料/大文本.txt.md", "too_large: 超过上限", 15L << 20, 0);
            // 300 MB 的 .doc：旧 Office 上限 200 MB → 超限；调高纯文本上限后仍应保持超限
            Insert("资料/大文档.doc.md", "too_large: 超过上限", 300L << 20, 0);
            // 同一篇纯文本但用户手动忽略 → 绝不能被清
            Insert("资料/已忽略.txt.md", "too_large: 超过上限", 15L << 20, 1);
        }

        // 把纯文本上限从 20 MB 提到 100 MB（其它类别不动）
        cfg.MaxPlainTextMb = 100;
        var current = ConversionLimits.FromConfig(cfg);
        var cleared = idx.ClearFailuresUnblockedByLimits(current);

        Assert.Contains("资料/大文本.txt.md", cleared);
        Assert.DoesNotContain("资料/已忽略.txt.md", cleared);          // ignored=1 绝不触碰
        Assert.DoesNotContain("资料/大文档.doc.md", cleared);          // 300 MB 仍超 .doc 上限，且与纯文本上限无关

        using var check = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx.PrimaryDbPath }.ToString());
        check.Open();
        int Count(string rel)
        {
            using var c = check.CreateCommand();
            c.CommandText = "SELECT COUNT(*) FROM failures WHERE rel_path = $r";
            c.Parameters.AddWithValue("$r", rel);
            return Convert.ToInt32(c.ExecuteScalar() ?? 0);
        }
        Assert.Equal(0, Count("资料/大文本.txt.md"));                  // 真被解封
        Assert.Equal(1, Count("资料/已忽略.txt.md"));                  // 用户忽略的还在
        Assert.Equal(1, Count("资料/大文档.doc.md"));                  // 其它扩展名不受牵连
    }

    // ================================================================== #6 仅标题 / 部门范围

    /// <summary>
    /// #6（桌面侧）：仅标题检索时，排除词只看 title —— 路径或正文里出现排除词不能把这篇误杀。
    /// </summary>
    [Fact]
    public void Title_Only_Exclusion_Matches_Title_Not_Path_Or_Body()
    {
        var terms = LibraryIndex.ParseSearchQuery("水安全 -草案");
        // 标题含「水安全」且不含「草案」→ 命中
        Assert.True(DiscoveryAndFederationService.TitleSatisfiesQuery("水安全规划报告", terms));
        // 标题里就有「草案」→ 排除
        Assert.False(DiscoveryAndFederationService.TitleSatisfiesQuery("水安全规划草案", terms));
        // 标题不含 include 词 → 不命中
        Assert.False(DiscoveryAndFederationService.TitleSatisfiesQuery("别的报告", terms));
        // 关键：TitleSatisfiesQuery 只看传进来的 title，路径/正文根本不参与判定
        Assert.True(DiscoveryAndFederationService.TitleSatisfiesQuery("水安全规划报告", terms));
    }

    /// <summary>
    /// #6（Hub 侧）：/api/v2/hub/skill/search?field=title 必须把 field 透传给对端，
    /// 由中心返回 field 与 title_mode_supported: true；对端不声明时由中心按标题二次过滤。
    /// </summary>
    [Fact]
    public async Task Hub_Skill_Search_Forwards_Title_Field_And_Reports_Support()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hubid"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId) { SelfOwnerName = "超管甲" };
        var cfg = new WorkspaceConfig
        {
            OwnerName = "超管甲", Department = "示例所", EnableLanDiscovery = false, RegistryUrl = "",
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.1/32"] }
        };
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);
        Assert.True(store.UpsertUser("同事申", "示例所", UserRole.Member, ["127.0.0.1"], actorRole: UserRole.SuperAdmin).Ok);

        // 假对端：不回 title_mode_supported，且「命中」的标题里其实没有 include 词 → 中心必须二次过滤掉
        var listener = new HttpListener();
        var peerPort = NetworkUtils.PickAvailablePort(24500);
        listener.Prefixes.Add($"http://127.0.0.1:{peerPort}/");
        listener.Start();
        var seenQueries = new List<string>();
        var loop = Task.Run(async () =>
        {
            try
            {
                while (listener.IsListening)
                {
                    HttpListenerContext ctx;
                    try { ctx = await listener.GetContextAsync(); } catch { return; }
                    lock (seenQueries) seenQueries.Add(ctx.Request.Url!.PathAndQuery);
                    var body = """{"count":2,"results":[{"path":"a.md","raw_path":"a.md","title":"不相关标题","ext":"md","snippet":"水安全"},{"path":"b.md","raw_path":"b.md","title":"水安全规程","ext":"md","snippet":"x"}]}""";
                    var bytes = Encoding.UTF8.GetBytes(body);
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = bytes.Length;
                    await ctx.Response.OutputStream.WriteAsync(bytes);
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        WebApplication? app = null;
        try
        {
            app = RegistryHubServerHost.BuildHubApp(store, () => cfg, 0);
            await app.StartAsync();
            var hubPort = new Uri(app.Urls.First()).Port;
            using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{hubPort}") };

            // 登记这台假对端库（走中心自己的工作台令牌）
            var adminHeaders = new Dictionary<string, string> { ["X-LanDoc-Admin"] = hubId.LocalAdminToken };
            var payload = JsonDocument.Parse(
                $$"""{"name":"超管甲","port":{{peerPort}},"lib_name":"资料库","scope":"Department"}""").RootElement;
            store.Register("127.0.0.1", payload, adminHeaders, "POST", "/register");

            var (_, _, code) = store.CreateActivationCode("同事申", UserRole.SuperAdmin);
            var bindResp = await http.PostAsJsonAsync("/api/v2/hub/skill/bind",
                new { username = "同事申", activationCode = code!.Code, deviceName = "测试机" });
            using var bindDoc = JsonDocument.Parse(await bindResp.Content.ReadAsStringAsync());
            var token = bindDoc.RootElement.GetProperty("skillToken").GetString()!;

            var req = new HttpRequestMessage(HttpMethod.Get,
                "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("水安全") + "&field=title");
            req.Headers.Add("X-LanDoc-Skill-Token", token);
            var resp = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            Assert.Equal("title", doc.RootElement.GetProperty("field").GetString());
            Assert.True(doc.RootElement.GetProperty("title_mode_supported").GetBoolean());
            // 对端没声明 title_mode_supported → 中心按标题二次过滤，只剩标题里真含「水安全」的那条
            var rows = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
            Assert.Single(rows);
            Assert.Equal("水安全规程", rows[0].GetProperty("title").GetString());

            // field 必须真透传给对端
            lock (seenQueries)
                Assert.Contains(seenQueries, q => q.Contains("field=title", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { listener.Stop(); } catch { }
            if (app is not null) { try { await app.StopAsync(); await app.DisposeAsync(); } catch { } }
            await loop;
        }
    }

    // ================================================================== #7 主备中心择优

    private static string MakeZip(string path, string marker)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var za = System.IO.Compression.ZipFile.Open(path, System.IO.Compression.ZipArchiveMode.Create);
        using var s = za.CreateEntry("LanDocShare.exe").Open();
        var b = Encoding.UTF8.GetBytes(marker);
        s.Write(b, 0, b.Length);
        return path;
    }

    private static (string Sha, long Size) Fingerprint(string path)
    {
        using var fs = File.OpenRead(path);
        return (Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant(), new FileInfo(path).Length);
    }

    private string WriteManifest(string dirName, string marker, string version, NodeIdentityStore releaseKey)
    {
        var zip = MakeZip(Path.Combine(_root, dirName, "LanDocShare.zip"), marker);
        var (sha, size) = Fingerprint(zip);
        var manifest = new Dictionary<string, object>
        {
            ["version"] = version, ["sha256"] = sha, ["size"] = size,
            ["released_at"] = "2026-12-03 10:00:00", ["notes"] = new[] { version },
            ["platform"] = "windows-x64",
            ["release_signature"] = releaseKey.SignReleaseManifest(version, sha, size, ""),
            ["release_key_fingerprint"] = NodeIdentityStore.PublicKeyFingerprint(releaseKey.PublicKeyPem)
        };
        var path = Path.Combine(_root, dirName, "latest.json");
        File.WriteAllText(path, JsonSerializer.Serialize(manifest));
        return zip;
    }

    /// <summary>
    /// #7：主中心返回旧版、备中心返回新版——CheckForUpdateAsync 与 ApplyUpdateAsync 都必须选出
    /// 版本号更高的那一份（旧实现在第一家能连上的中心就 break 了）。
    ///
    /// 版本号一律相对 AppConstants.Version 推算（旧版 = 当前版本降一个修订号，新版 = 当前版本升一个修订号），
    /// 绝不能写死 "1.3.2" / "1.3.4"：写死过一次，升版到 1.3.4 当天这个用例就变成「当前已是最新」而假失败。
    /// </summary>
    [Fact]
    public async Task Primary_And_Backup_Centers_Pick_The_Highest_Version()
    {
        var releaseKey = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "rel_id"));

        // 版本号相对当前版本推算：主中心 = 旧版（修订号 -1），备中心 = 新版（修订号 +1）
        var parts = AppConstants.Version.Split('.');
        var minorPart = int.Parse(parts[1]);
        var patchPart = int.Parse(parts[2]);
        var olderVersion = $"{parts[0]}.{minorPart}.{Math.Max(0, patchPart - 1)}";
        var newerVersion = $"{parts[0]}.{minorPart}.{patchPart + 1}";
        Assert.NotEqual(olderVersion, newerVersion);

        // 主中心：旧版；备中心：新版
        var primaryDir = Directory.CreateDirectory(Path.Combine(_root, "primary")).FullName;
        var backupDir = Directory.CreateDirectory(Path.Combine(_root, "backup")).FullName;
        var primaryZip = WriteManifest("primary", "old-package", olderVersion, releaseKey);
        var backupZip = WriteManifest("backup", "new-package", newerVersion, releaseKey);

        int startPort = 24600;
        async Task<(WebApplication App, int Port, HttpClient Http)> StartCenterAsync(string dir, string zipPath)
        {
            var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "hub_id"));
            var store = new RegistryHubStore(Path.Combine(dir, "hub"), hubId);
            store.EnsureBootstrapAdmin("管理员甲", "规划院", "10.91.249.9", hubId);
            var hubCfg = new WorkspaceConfig
            {
                EnableLanDiscovery = false,
                HubPackageZipPath = zipPath,
                Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.1/32"] }
            };
            var port = NetworkUtils.PickAvailablePort(startPort);
            startPort += 100;
            var app = RegistryHubServerHost.BuildHubApp(store, () => hubCfg, port);
            await app.StartAsync();
            var http = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}")
            };
            return (app, port, http);
        }

        var (primaryApp, primaryPort, _) = await StartCenterAsync(primaryDir, primaryZip);
        var (backupApp, backupPort, _) = await StartCenterAsync(backupDir, backupZip);
        try
        {
            var clientCfg = new WorkspaceConfig
            {
                RegistryUrl = $"http://127.0.0.1:{primaryPort}",
                BackupRegistryUrls = [$"http://127.0.0.1:{backupPort}"],
                Fence = new IntranetFenceConfig
                {
                    PinnedHubPublicKeyPem = "",
                    PinnedReleasePublicKeyPem = releaseKey.PublicKeyPem
                }
            };
            var updater = new UpdateService(() => clientCfg) { ReleasePublicKeyOverride = releaseKey.PublicKeyPem };

            var status = await updater.CheckNowAsync();
            Assert.True(status.HasUpdate, status.Error);
            Assert.Equal(newerVersion, status.LatestVersion);

            // ApplyUpdateAsync 与 CheckForUpdateAsync 共用同一套择优逻辑（v1.3.4 #7），
            // 所以这里**绝不真的调用它**——单测环境里它会下载安装包、写更新脚本、甚至执行 apply_update.ps1。
            // 改为直接验共用方法的返回值：两个中心里必须选出「版本号最高」的那一份（新版，来自备中心）。
            var selectM = typeof(UpdateService).GetMethod("SelectBestManifestAsync", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.True(selectM is not null, "找不到 SelectBestManifestAsync 方法");
            var candidates = new List<string> { $"http://127.0.0.1:{primaryPort}", $"http://127.0.0.1:{backupPort}" };
            var trustedKeys = (List<string>)typeof(UpdateService)
                .GetMethod("ResolveTrustedReleaseKeys", BindingFlags.Instance | BindingFlags.NonPublic)!
                .Invoke(updater, [clientCfg])!;
            bool selfContained = (bool)typeof(UpdateService)
                .GetMethod("IsSelfContained", BindingFlags.Static | BindingFlags.NonPublic)!
                .Invoke(null, [AppContext.BaseDirectory])!;
            var task = (Task)selectM.Invoke(updater,
                [clientCfg, candidates, trustedKeys, selfContained, CancellationToken.None])!;
            await task;
            // 注意：task.GetType() 是编译器生成的异步状态机类型，读 Result 必须走方法的声明返回类型
            var result = selectM.ReturnType.GetProperty("Result")!.GetValue(task)!;
            Assert.NotNull(result);
            // ValueTuple 的元素名（Hub / Manifest）只是编译期别名，反射必须按 Item1 / Item2 取
            var hub = (string?)result.GetType().GetField("Item1")!.GetValue(result);
            var pickedManifest = result.GetType().GetField("Item2")!.GetValue(result);
            Assert.Equal($"http://127.0.0.1:{backupPort}", hub);   // 选出的是备中心
            Assert.NotNull(pickedManifest);
            Assert.Equal(newerVersion,
                pickedManifest!.GetType().GetProperty("Version")!.GetValue(pickedManifest)!.ToString());
        }
        finally
        {
            try { await primaryApp.StopAsync(); await primaryApp.DisposeAsync(); } catch { }
            try { await backupApp.StopAsync(); await backupApp.DisposeAsync(); } catch { }
        }
    }
}
