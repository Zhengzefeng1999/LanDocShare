// v1.3.3 实施任务回归测试：知识库管理三项改进
//   模块 A 源文件夹更名/移动免重建库（relocate-folder / save(folderRelocations)）
//   模块 B 自建库必填存储位置 + .db 与 md\ 同目录自包含 + 多库 <库名>_<库ID> 自动分舱 + 整库一键迁移
//
// 任务书要求覆盖的场景逐条对应在下面每个 [Fact] 的注释里；只碰临时目录，绝不触碰生产目录 / 生产 index.db。
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using LanDocShare.Converters;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

// 与其它会真正启动 Office COM 的测试串行（xunit 同名 Collection 不并行）：
// WPS/Word 是单实例附着进程，并行跑会互相打断、导出 office_stuck 假失败。
[Collection("NativeRender")]
public sealed class V133LibraryStorageAndRelocationTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-v133-" + Guid.NewGuid().ToString("N")[..8]);

    public V133LibraryStorageAndRelocationTests() => Directory.CreateDirectory(_root);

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

    private static object? Get(object o, string field) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(o);

    /// <summary>反射调私有 RunSourceLibraryPass（同步跑一轮自建库扫描），返回 (converted, outcome)。</summary>
    private static (int Converted, string Outcome) InvokeSourcePass(object coord, LibraryIndex idx, WorkspaceConfig cfg, bool forced)
    {
        var m = coord.GetType().GetMethod("RunSourceLibraryPass", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var r = m.Invoke(coord, new object?[] { idx, cfg, forced, CancellationToken.None, false })!;
        var t = r.GetType();
        int converted = (int)t.GetField("Item1")!.GetValue(r)!;
        var outcome = t.GetField("Item2")!.GetValue(r)!.ToString()!;
        return (converted, outcome);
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

    /// <summary>在指定目录写一篇纯文本（明文快速通道可直接转换，不需要 Office/OCR）。</summary>
    private static string WriteText(string dir, string fileName, string body)
    {
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, fileName);
        File.WriteAllText(path, body);
        return path;
    }

    /// <summary>直接读 documents 表，拿到 rel_path / source_path / withdrawn / source_missing。</summary>
    private static List<(string Rel, string Src, bool Withdrawn, bool Missing)> ReadDocs(string dbPath)
    {
        var list = new List<(string, string, bool, bool)>();
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT ifnull(rel_path,''), ifnull(source_path,''), ifnull(withdrawn,0), ifnull(source_missing,0) FROM documents";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add((r.GetString(0), r.GetString(1), r.GetInt32(2) != 0, r.GetInt32(3) != 0));
        return list;
    }

    // ================================================================== 模块 A-1：RelocateSourceFolder（索引级）

    /// <summary>
    /// 覆盖：文件夹更名后先被标记缺失/撤回，再重定位自动恢复 withdrawn=0、source_missing=0；
    /// 文档数不变、source_path 与 rel_path 同步更新、磁盘 md/&lt;newTop&gt; 搬移到位。
    /// </summary>
    [Fact]
    public void RelocateSourceFolder_RenamesIndexAndMarkdownDir_WithoutTouchingContent()
    {
        var parent = Directory.CreateDirectory(Path.Combine(_root, "reloc")).FullName;
        var oldSrc = Directory.CreateDirectory(Path.Combine(parent, "旧名字")).FullName;
        var newSrc = Path.Combine(parent, "新名字");
        WriteText(oldSrc, "报告.txt", "重定位测试正文 RELOCATEKEY。");

        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("L1", "重定位库", Path.Combine(_root, "dL1"), oldSrc)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("L1")!;

        InvokeSourcePass(coord, idx, cfg, forced: true);
        var before = ReadDocs(idx.PrimaryDbPath);
        Assert.Single(before);
        var relBefore = before[0].Rel;
        Assert.StartsWith("旧名字/", relBefore);
        string contentBefore;
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx.PrimaryDbPath }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT content FROM documents LIMIT 1";
            contentBefore = (string)cmd.ExecuteScalar()!;
        }
        var mdOldDir = Path.Combine(idx.MarkdownRootDir, "旧名字");
        Assert.True(Directory.Exists(mdOldDir));

        // 模拟「先被标记缺失/撤回」：直接改表（等价于源目录改名后一轮扫描的结果）
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx.PrimaryDbPath }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE documents SET withdrawn = 1, source_missing = 1";
            cmd.ExecuteNonQuery();
        }

        // 磁盘上真正改名，然后做「零重转重定位」
        Directory.Move(oldSrc, newSrc);
        var rst = idx.RelocateSourceFolder(oldSrc, newSrc, "旧名字", "新名字");
        Assert.NotNull(rst);
        Assert.Equal(1, rst!.Value.UpdatedDocs);
        Assert.True(rst.Value.MovedMdDir);

        var after = ReadDocs(idx.PrimaryDbPath);
        Assert.Single(after);                                        // 文档数不变
        Assert.False(after[0].Withdrawn);                            // 撤回标记自动恢复
        Assert.False(after[0].Missing);                              // 缺失标记自动恢复
        Assert.StartsWith(Path.GetFullPath(newSrc), Path.GetFullPath(after[0].Src), StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("新名字/", after[0].Rel);
        Assert.EndsWith(relBefore["旧名字/".Length..], after[0].Rel);
        Assert.False(Directory.Exists(mdOldDir), "旧 md 顶层目录应搬走");
        Assert.True(Directory.Exists(Path.Combine(idx.MarkdownRootDir, "新名字")), "md/<newTop> 应到位");

        // 正文一个字节都没动（不触发 FTS 重建，也不重转）
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = idx.PrimaryDbPath }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT content FROM documents LIMIT 1";
            Assert.Equal(contentBefore, (string)cmd.ExecuteScalar()!);
        }

        // 检索仍命中（FTS 没被破坏）
        Assert.NotEmpty(idx.Search("RELOCATEKEY", "", 10, false).Results);
    }

    /// <summary>覆盖：同顶层目录名、只是父目录变了（跨盘搬迁）——rel_path 不变、只改 source_path。</summary>
    [Fact]
    public void RelocateSourceFolder_MoveAcrossParentsSameTopName_OnlyRemapsSourcePath()
    {
        var srcA = Directory.CreateDirectory(Path.Combine(_root, "diskA", "资料")).FullName;
        WriteText(srcA, "文档.txt", "跨盘正文 MOVEME。");
        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("L2", "跨盘库", Path.Combine(_root, "dL2"), srcA)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("L2")!;
        InvokeSourcePass(coord, idx, cfg, forced: true);
        var before = ReadDocs(idx.PrimaryDbPath);
        Assert.Single(before);

        var dest = Directory.CreateDirectory(Path.Combine(_root, "diskB", "资料")).FullName;
        File.Move(Path.Combine(srcA, "文档.txt"), Path.Combine(dest, "文档.txt"));
        var rst = idx.RelocateSourceFolder(srcA, dest, "资料", "资料");
        Assert.NotNull(rst);
        Assert.False(rst!.Value.MovedMdDir);                          // 顶层名没变 → 不用搬 md 目录
        var after = ReadDocs(idx.PrimaryDbPath);
        Assert.Single(after);
        Assert.Equal(before[0].Rel, after[0].Rel);                    // rel_path 不变
        Assert.StartsWith(Path.GetFullPath(dest), Path.GetFullPath(after[0].Src), StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(idx.Search("MOVEME", "", 10, false).Results);
    }

    // ================================================================== 模块 B-1：目录命名与冲突守卫

    [Fact]
    public void StoragePolicy_BuildsSafeExclusiveDir_IsIdempotent_AndRejectsForeignLibDir()
    {
        // 名称清洗：非法字符、尾部点/空格、超长截断
        Assert.Equal("我的知识库", SourceMarkdownDirPolicy.SanitizeDirName("我的知识库"));
        Assert.Equal("a_b_c", SourceMarkdownDirPolicy.SanitizeDirName("a/b:c"));
        Assert.Equal("尾部", SourceMarkdownDirPolicy.SanitizeDirName("尾部...  "));
        Assert.True(SourceMarkdownDirPolicy.SanitizeDirName(new string('长', 200)).Length <= SourceMarkdownDirPolicy.MaxSafeNameChars);
        Assert.Equal("", SourceMarkdownDirPolicy.SanitizeDirName("   "));

        // 分舱目录名：<安全库名>_<库ID>，名称空时回退 Library_<库ID>
        Assert.Equal("库A_idA", SourceMarkdownDirPolicy.BuildLibrarySubDirName("库A", "idA"));
        Assert.Equal("Library_idA", SourceMarkdownDirPolicy.BuildLibrarySubDirName("   ", "idA"));

        // 多库同选同一总目录：各自的专属目录互不重叠
        var totalDir = Path.Combine(_root, "kb");
        var a = SourceMarkdownDirPolicy.ResolveExclusiveLibraryDir(totalDir, "库A", "idA");
        var b = SourceMarkdownDirPolicy.ResolveExclusiveLibraryDir(totalDir, "库A", "idB");   // 同名不同 ID
        Assert.NotEqual(a, b);
        Assert.Equal(Path.GetFullPath(Path.Combine(totalDir, "库A_idA")), Path.GetFullPath(a));

        // 幂等 / 防套娃：已经以 _{库ID} 结尾的目录原样返回
        Assert.Equal(Path.GetFullPath(a), Path.GetFullPath(SourceMarkdownDirPolicy.ResolveExclusiveLibraryDir(a, "库A", "idA")));

        // 误选另一库的专属目录 / 与之互相包含 → 拒绝
        var others = new List<LibraryProfile>
        {
            new() { Id = "idA", Name = "库A", DataDir = a, SourceFolders = [] }
        };
        Assert.NotNull(SourceMarkdownDirPolicy.CheckCollisionWithOtherLibraries(a, a, others, "idB"));
        Assert.NotNull(SourceMarkdownDirPolicy.CheckCollisionWithOtherLibraries(Path.Combine(a, "sub"), Path.Combine(a, "sub", "库B_idB"), others, "idB"));
        // 自己选自己（编辑已有库）不算冲突
        Assert.Null(SourceMarkdownDirPolicy.CheckCollisionWithOtherLibraries(a, a, others, "idA"));
        // 同总目录下的另一个舱位完全允许
        Assert.Null(SourceMarkdownDirPolicy.CheckCollisionWithOtherLibraries(totalDir, b, others, "idB"));
    }

    // ================================================================== HTTP 夹具

    private sealed class Harness : IAsyncDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), $"landoc_v133h_{Guid.NewGuid():N}");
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

        /// <summary>新建一个自建库并等它把 srcDir 里的文档全部入库。</summary>
        public async Task<(string LibId, string DataDir, string Keyword)> CreateLibraryAsync(
            HttpClient http, string name, string srcDir, string keyword, string? storageRoot = null)
        {
            var save = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
            {
                id = "", name, mode = "SourceFolders", dataDir = "",
                storageRootDir = storageRoot ?? StorageRoot,
                sourceFolders = new[] { srcDir },
                enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
            });
            Assert.True(save.IsSuccessStatusCode, await save.Content.ReadAsStringAsync());
            var lib = (await save.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("library");
            var libId = lib.GetProperty("id").GetString()!;
            var dataDir = lib.GetProperty("dataDir").GetString()!;
            WaitUntil(() => Host.Coordinator.GetPrimaryOrById(libId)?.Search(keyword, "", 10, false).Results.Count > 0,
                30000, $"库 {name} 完成入库");
            WaitUntil(() => !Host.Coordinator.IsLibraryBusyOrQueued(libId), 30000, $"库 {name} 一轮扫描结束");
            return (libId, dataDir, keyword);
        }

        private void WaitUntil(Func<bool> cond, int timeoutMs, string what)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (cond()) return;
                Thread.Sleep(120);
            }
            throw new InvalidOperationException("等不到：" + what);
        }

        public async ValueTask DisposeAsync()
        {
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
            try { SqliteConnection.ClearAllPools(); } catch { }
            for (int i = 0; i < 3; i++)
            {
                try { if (Directory.Exists(Root)) { Directory.Delete(Root, true); return; } } catch { Thread.Sleep(250); }
            }
        }
    }

    // ================================================================== 模块 B-2：新建必填存储位置 + 自包含布局

    /// <summary>
    /// 覆盖：新建自建库不传存储位置 → HTTP 400 明确报错（绝不回退 C 盘 Documents，也不建 .landocshare-md）；
    /// 给了自定义非系统盘目录 → 落到 &lt;指定目录&gt;\&lt;库名&gt;_&lt;库ID&gt;\，library.db 与 md\ 严格同级。
    /// </summary>
    [Fact]
    public async Task NewLibrary_RequiresStorageRoot_AndKeepsDbAndMdSideBySide()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var src = Directory.CreateDirectory(Path.Combine(h.Root, "src")).FullName;
        WriteText(src, "文档.txt", "自包含正文 SIDEBYSIDE。");

        // ① 不给存储位置 → 400，且库没被建出来
        var bad = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "", name = "没给位置", mode = "SourceFolders", dataDir = "",
            sourceFolders = new[] { src },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        var badBody = await bad.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains("存储位置", badBody.GetProperty("error").GetString());
        Assert.DoesNotContain(h.Config.Libraries, l => l.Name == "没给位置");
        // 也绝不偷偷建出 <源目录>\.landocshare-md
        Assert.False(Directory.Exists(Path.Combine(src, ".landocshare-md")), "不再默认创建 .landocshare-md");

        // ② 给总目录 → <总目录>\<库名>_<库ID>，library.db 与 md\ 同级
        var (libId, dataDir, _) = await h.CreateLibraryAsync(http, "自包含库", src, "SIDEBYSIDE");
        Assert.Equal(Path.GetFullPath(Path.Combine(h.StorageRoot, "自包含库_" + libId)), Path.GetFullPath(dataDir));
        Assert.True(File.Exists(Path.Combine(dataDir, "library.db")), "library.db 应在库目录下");
        Assert.True(Directory.Exists(Path.Combine(dataDir, "md")), "md\\ 应与 library.db 同级");
        var saved = h.Config.Libraries.First(l => l.Id == libId);
        Assert.Equal("", saved.SourceMarkdownOutputDir ?? "");         // 回归 DataDir/md 布局
        Assert.Equal(Path.GetFullPath(h.StorageRoot), Path.GetFullPath(saved.StorageRootDir!));

        // ③ 重复保存（带上已解析的 dataDir）不套娃
        var resave = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "自包含库", mode = "SourceFolders", dataDir = dataDir,
            storageRootDir = h.StorageRoot,
            sourceFolders = new[] { src },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.True(resave.IsSuccessStatusCode, await resave.Content.ReadAsStringAsync());
        Assert.Equal(dataDir, h.Config.Libraries.First(l => l.Id == libId).DataDir);
        Assert.False(Directory.Exists(Path.Combine(dataDir, "自包含库_" + libId)), "重复保存不应产生嵌套库目录");
    }

    // ================================================================== 模块 B-2：多库同选同一总目录自动分舱

    /// <summary>
    /// 覆盖：库 A 与库 B（含两个同名库）同时选同一个总目录 → 各自 库名_idA / 库名_idB，
    /// library.db 与 md\ 完全独立互不污染；误选另一库专属目录内部 → 400 拦截。
    /// </summary>
    [Fact]
    public async Task MultipleLibraries_ShareOneTotalDir_GetIsolatedCabins()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var srcA = Directory.CreateDirectory(Path.Combine(h.Root, "srcA")).FullName;
        var srcB = Directory.CreateDirectory(Path.Combine(h.Root, "srcB")).FullName;
        var srcC = Directory.CreateDirectory(Path.Combine(h.Root, "srcC")).FullName;
        WriteText(srcA, "甲.txt", "甲库独占内容 ALPHAONLY。");
        WriteText(srcB, "乙.txt", "乙库独占内容 BRAVOONLY。");
        WriteText(srcC, "丙.txt", "丙库独占内容 CHARLIEONLY。");

        var (idA, dirA, _) = await h.CreateLibraryAsync(http, "同名库", srcA, "ALPHAONLY");
        var (idB, dirB, _) = await h.CreateLibraryAsync(http, "同名库", srcB, "BRAVOONLY");
        var (idC, dirC, _) = await h.CreateLibraryAsync(http, "另一个名字", srcC, "CHARLIEONLY");

        // 三个库共用同一个总目录，但各自独立分舱
        Assert.Equal(Path.GetFullPath(Path.Combine(h.StorageRoot, "同名库_" + idA)), Path.GetFullPath(dirA));
        Assert.Equal(Path.GetFullPath(Path.Combine(h.StorageRoot, "同名库_" + idB)), Path.GetFullPath(dirB));
        Assert.Equal(Path.GetFullPath(Path.Combine(h.StorageRoot, "另一个名字_" + idC)), Path.GetFullPath(dirC));
        Assert.NotEqual(dirA, dirB);
        foreach (var d in new[] { dirA, dirB, dirC })
        {
            Assert.True(File.Exists(Path.Combine(d, "library.db")));
            Assert.True(Directory.Exists(Path.Combine(d, "md")));
        }

        // 互不污染：每个库只能搜到自己那篇
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(idA)!.Search("ALPHAONLY", "", 10, false).Results);
        Assert.Empty(h.Host.Coordinator.GetPrimaryOrById(idA)!.Search("BRAVOONLY", "", 10, false).Results);
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(idB)!.Search("BRAVOONLY", "", 10, false).Results);
        Assert.Empty(h.Host.Coordinator.GetPrimaryOrById(idB)!.Search("ALPHAONLY", "", 10, false).Results);

        // 误选另一个库的专属目录内部 → 400
        var bad = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "", name = "抢占库", mode = "SourceFolders", dataDir = "",
            storageRootDir = Path.Combine(dirA, "inner"),
            sourceFolders = new[] { Directory.CreateDirectory(Path.Combine(h.Root, "srcD")).FullName },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Contains("占用", await bad.Content.ReadAsStringAsync());
    }

    // ================================================================== 模块 A：relocate-folder 端到端

    /// <summary>
    /// 覆盖：源文件夹改名后调用 relocate-folder —— 文档数不变、source_path 与 rel_path 同步更新、
    /// 磁盘 md/&lt;newTop&gt; 搬移到位、后续增量扫描 0 篇重转、检索命中新路径。
    /// </summary>
    [Fact]
    public async Task RelocateFolder_Endpoint_MovesIndexAndMarkdown_WithoutReconversion()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var parent = Directory.CreateDirectory(Path.Combine(h.Root, "reloc-parent")).FullName;
        var oldSrc = Directory.CreateDirectory(Path.Combine(parent, "原名文件夹")).FullName;
        WriteText(oldSrc, "材料.txt", "重定位端到端正文 RELOCATEHTTP。");
        var (libId, dataDir, _) = await h.CreateLibraryAsync(http, "重定位库", oldSrc, "RELOCATEHTTP");

        var idx = h.Host.Coordinator.GetPrimaryOrById(libId)!;
        var docsBefore = ReadDocs(idx.PrimaryDbPath);
        Assert.Single(docsBefore);
        var mdOld = Path.Combine(idx.MarkdownRootDir, "原名文件夹");
        Assert.True(Directory.Exists(mdOld));

        var newSrc = Path.Combine(parent, "改名文件夹");
        Directory.Move(oldSrc, newSrc);

        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/relocate-folder",
            new { libId, oldFolder = oldSrc, newFolder = newSrc });
        Assert.True(resp.IsSuccessStatusCode, await resp.Content.ReadAsStringAsync());
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("ok").GetBoolean());
        Assert.Equal(1, body.GetProperty("updatedDocs").GetInt32());
        Assert.True(body.GetProperty("movedMarkdownDir").GetBoolean());

        var docsAfter = ReadDocs(Path.Combine(dataDir, "library.db"));
        Assert.Single(docsAfter);
        Assert.StartsWith(Path.GetFullPath(newSrc), Path.GetFullPath(docsAfter[0].Src), StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("改名文件夹/", docsAfter[0].Rel);
        Assert.False(Directory.Exists(mdOld));
        Assert.True(Directory.Exists(Path.Combine(idx.MarkdownRootDir, "改名文件夹")));

        // 后续增量扫描 0 篇重转（未变文件全跳过）
        WaitUntil(() => !h.Host.Coordinator.IsLibraryBusyOrQueued(libId), 30000, "重定位后的增量扫描结束");
        var pass = InvokeSourcePass(h.Host.Coordinator, h.Host.Coordinator.GetPrimaryOrById(libId)!,
            h.Config, forced: false);
        Assert.Equal(0, pass.Converted);

        // 检索与打开副本都命中新路径
        var hit = h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("RELOCATEHTTP", "", 10, false).Results;
        Assert.NotEmpty(hit);
        var open = await http.PostAsJsonAsync("/api/v2/admin/open-local", new
        {
            libId, relPath = docsAfter[0].Rel, target = "markdown", reveal = false, dryRun = true
        });
        Assert.True(open.IsSuccessStatusCode, await open.Content.ReadAsStringAsync());
        Assert.Contains("改名文件夹", await open.Content.ReadAsStringAsync());
    }

    /// <summary>覆盖：编辑弹窗内联重定位（save + folderRelocations）一次提交原子完成；重名顶层目录被拦。</summary>
    [Fact]
    public async Task Save_WithFolderRelocations_DoesNotWithdrawAndGuardsTopNameConflicts()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var srcA = Directory.CreateDirectory(Path.Combine(h.Root, "relocA", "资料甲")).FullName;
        WriteText(srcA, "甲.txt", "内联重定位正文 INLINEKEY。");
        var (libId, dataDir, _) = await h.CreateLibraryAsync(http, "内联库", srcA, "INLINEKEY");
        var savedProfile = h.Config.Libraries.First(l => l.Id == libId);
        var srcAParent = Path.GetDirectoryName(srcA)!;

        // ① 用 save + folderRelocations 做就地迁移（前端「重新定位…」的提交形态）
        var newSrcA = Path.Combine(srcAParent, "资料甲-新");
        Directory.Move(srcA, newSrcA);
        var saveResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "内联库", mode = "SourceFolders", dataDir = savedProfile.DataDir,
            sourceFolders = new[] { newSrcA },
            folderRelocations = new[] { new { oldFolder = srcA, newFolder = newSrcA } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.True(saveResp.IsSuccessStatusCode, await saveResp.Content.ReadAsStringAsync());
        var docs = ReadDocs(Path.Combine(dataDir, "library.db"));
        Assert.Single(docs);
        Assert.False(docs[0].Withdrawn);                             // 绝不能被 WithdrawUnconfiguredSources 误撤回
        Assert.False(docs[0].Missing);
        Assert.StartsWith(Path.GetFullPath(newSrcA), Path.GetFullPath(docs[0].Src), StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("INLINEKEY", "", 10, false).Results);

        // ② 重定位到与库内其它源目录同名的顶层目录 → 400（库内相对路径会冲突）
        var otherSrc = Directory.CreateDirectory(Path.Combine(h.Root, "other", "同名顶层")).FullName;
        WriteText(otherSrc, "乙.txt", "第二个源目录 OTHERKEY。");
        var addResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "内联库", mode = "SourceFolders", dataDir = h.Config.Libraries.First(l => l.Id == libId).DataDir,
            sourceFolders = new[] { newSrcA, otherSrc },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.True(addResp.IsSuccessStatusCode, await addResp.Content.ReadAsStringAsync());
        WaitUntil(() => h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("OTHERKEY", "", 10, false).Results.Count > 0,
            30000, "第二个源目录入库");

        var third = Directory.CreateDirectory(Path.Combine(h.Root, "third", "同名顶层")).FullName;
        WriteText(third, "丙.txt", "第三个源目录 THIRDKEY。");
        var conflict = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "内联库", mode = "SourceFolders", dataDir = h.Config.Libraries.First(l => l.Id == libId).DataDir,
            sourceFolders = new[] { third, otherSrc },
            folderRelocations = new[] { new { oldFolder = newSrcA, newFolder = third } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, conflict.StatusCode);
        Assert.Contains("同名顶层文件夹", await conflict.Content.ReadAsStringAsync());
    }

    // ================================================================== 模块 B-3：整库迁移

    /// <summary>
    /// 覆盖：从「分离布局」（旧 DataDir + 旧独立 md 目录）一键迁到新总目录 →
    /// library.db + landoc_meta.db + md\ 完整合并搬迁、文档数与检索/取表/打开副本完全一致、零重转；
    /// cleanupOld=true 正确清理旧目录；迁移后再做一次迁移仍然零重转。
    /// </summary>
    [Fact]
    public async Task MigrateStorage_MergesSplitLayoutIntoOneDir_ZeroReconvert_AndCleansOld()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        // 造一个「老库」：DataDir 与 md 副本目录分离（v1.3.2 及更早的形态）
        var oldData = Directory.CreateDirectory(Path.Combine(h.Root, "old-data")).FullName;
        var oldMd = Directory.CreateDirectory(Path.Combine(h.Root, "old-md")).FullName;
        var src = Directory.CreateDirectory(Path.Combine(h.Root, "srcM")).FullName;
        WriteText(src, "迁移.txt", "整库迁移正文 MIGRATESTORAGE。\n\n| 站点 | 水位 |\n|---|---|\n| 星子 | 19.00 |\n");
        var profile = SourceLib("mig", "迁移库", oldData, src);
        profile.SourceMarkdownOutputDir = oldMd;
        h.Config.Libraries.Add(profile);
        h.Host.SaveConfig();
        h.Host.Coordinator.ReloadLibraries();
        WaitUntil(() => h.Host.Coordinator.GetPrimaryOrById("mig")?.Search("MIGRATESTORAGE", "", 10, false).Results.Count > 0,
            30000, "老库入库");
        WaitUntil(() => !h.Host.Coordinator.IsLibraryBusyOrQueued("mig"), 30000, "老库一轮扫描结束");
        var oldIdx = h.Host.Coordinator.GetPrimaryOrById("mig")!;
        // WAL 里刚写进去的行对另一个连接不可见：先刷盘，否则迁移侧读到的是「前 0 篇」
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = oldIdx.PrimaryDbPath }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            cmd.ExecuteNonQuery();
        }
        int docsBefore = oldIdx.Stats(includeWithdrawn: true);
        Assert.True(docsBefore >= 1);
        Assert.True(File.Exists(Path.Combine(oldMd, "srcM", "迁移.txt.md")), "老库副本应落在独立 md 目录");

        // 非法目标（UNC）→ 400，旧路径不变
        var bad = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-storage",
            new { libId = "mig", targetDir = @"\\badhost\share\kb", cleanupOld = true });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Equal(oldData, h.Config.Libraries.First(l => l.Id == "mig").DataDir);

        // 正常迁移（勾选清理旧目录）
        var newTotal = Directory.CreateDirectory(Path.Combine(h.Root, "new-total")).FullName;
        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-storage",
            new { libId = "mig", targetDir = newTotal, cleanupOld = true });
        Assert.True(resp.IsSuccessStatusCode, await resp.Content.ReadAsStringAsync());
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("ok").GetBoolean());
        var newDir = body.GetProperty("newDir").GetString()!;
        Assert.Equal(Path.GetFullPath(Path.Combine(newTotal, "迁移库_mig")), Path.GetFullPath(newDir));

        // .db + landoc_meta.db + md\ 都在新目录里，且严格同级
        Assert.True(File.Exists(Path.Combine(newDir, "library.db")));
        Assert.True(File.Exists(Path.Combine(newDir, "landoc_meta.db")));
        Assert.True(Directory.Exists(Path.Combine(newDir, "md")));
        Assert.True(File.Exists(Path.Combine(newDir, "md", "srcM", "迁移.txt.md")));

        // 配置切换到自包含布局
        var migrated = h.Config.Libraries.First(l => l.Id == "mig");
        Assert.Equal(newDir, migrated.DataDir);
        Assert.Equal("", migrated.SourceMarkdownOutputDir ?? "");
        Assert.Equal(Path.GetFullPath(newTotal), Path.GetFullPath(migrated.StorageRootDir!));

        // 文档数一致、零重转、检索/取表/打开副本都正常
        var newIdx = h.Host.Coordinator.GetPrimaryOrById("mig")!;
        Assert.Equal(docsBefore, newIdx.Stats(includeWithdrawn: true));
        Assert.Equal(0, InvokeSourcePass(h.Host.Coordinator, newIdx, h.Config, forced: false).Converted);
        var hit = newIdx.Search("MIGRATESTORAGE", "", 10, false).Results;
        Assert.NotEmpty(hit);
        Assert.NotEmpty(newIdx.ExtractTables(hit[0].Path) ?? []);
        var open = await http.PostAsJsonAsync("/api/v2/admin/open-local", new
        {
            libId = "mig", relPath = hit[0].Path, target = "markdown", reveal = false, dryRun = true
        });
        Assert.True(open.IsSuccessStatusCode, await open.Content.ReadAsStringAsync());

        // 旧目录已清理
        Assert.False(Directory.Exists(oldMd), "勾选清理后旧 md 目录应被删除");
        Assert.False(Directory.Exists(oldData), "勾选清理后旧 DataDir 应被删除");
    }

    /// <summary>覆盖：迁移失败自动回滚保持旧路径（同盘/相交目录会被前置校验拒绝，配置与索引都不动）。</summary>
    [Fact]
    public async Task MigrateStorage_RejectsOverlappingTarget_AndKeepsServing()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var src = Directory.CreateDirectory(Path.Combine(h.Root, "srcR")).FullName;
        WriteText(src, "回滚.txt", "回滚测试正文 ROLLBACKKEY。");
        var (libId, dataDir, _) = await h.CreateLibraryAsync(http, "回滚库", src, "ROLLBACKKEY");

        // 目标落在当前库目录内部 → 400，旧路径与索引原样
        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-storage",
            new { libId, targetDir = Path.Combine(dataDir, "inner"), cleanupOld = false });
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.Equal(dataDir, h.Config.Libraries.First(l => l.Id == libId).DataDir);
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("ROLLBACKKEY", "", 10, false).Results);

        // 迁移到同一个总目录两次：第二次算出来的专属目录就是当前库目录 → 400（不会把新库目录再套一层/覆盖）
        var total = Directory.CreateDirectory(Path.Combine(h.Root, "total2")).FullName;
        var ok1 = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-storage",
            new { libId, targetDir = total, cleanupOld = false });
        Assert.True(ok1.IsSuccessStatusCode, await ok1.Content.ReadAsStringAsync());
        var movedDir = h.Config.Libraries.First(l => l.Id == libId).DataDir;
        Assert.Equal(Path.GetFullPath(Path.Combine(total, "回滚库_" + libId)), Path.GetFullPath(movedDir));

        var resp2 = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-storage",
            new { libId, targetDir = total, cleanupOld = false });
        Assert.Equal(HttpStatusCode.BadRequest, resp2.StatusCode);
        // 会被「与本库目录相同/互相包含」或「目标已存在且非空」挡下，两种都是 400 且不搬文件
        var err2 = await resp2.Content.ReadAsStringAsync();
        Assert.True(err2.Contains("非空") || err2.Contains("互相包含") || err2.Contains("相同"), err2);
        Assert.Equal(movedDir, h.Config.Libraries.First(l => l.Id == libId).DataDir);   // 回滚：配置不变
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("ROLLBACKKEY", "", 10, false).Results);
    }

    // ================================================================== 存量老库 / 挂载库兼容

    /// <summary>
    /// 覆盖：存量老库（SourceMarkdownOutputDir 为空、DataDir 在别处）升级启动零破坏兼容；
    /// MountedIndex 保持原有只读行为不变（不强制填存储位置、对原挂载目录 0 写入）。
    /// </summary>
    [Fact]
    public async Task LegacySourceLibrary_And_MountedLibrary_KeepWorking()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        // ① 老自建库：DataDir/md 布局，配置里没有 StorageRootDir —— 启动后照常可检索
        var legacySrc = Directory.CreateDirectory(Path.Combine(h.Root, "legacy-src")).FullName;
        WriteText(legacySrc, "遗留.txt", "遗留库正文 LEGACYKEY。");
        var legacyData = Path.Combine(h.Root, "legacy-data");
        h.Config.Libraries.Add(SourceLib("legacy", "遗留库", legacyData, legacySrc));
        h.Host.SaveConfig();
        h.Host.Coordinator.ReloadLibraries();
        WaitUntil(() => h.Host.Coordinator.GetPrimaryOrById("legacy")?.Search("LEGACYKEY", "", 10, false).Results.Count > 0,
            30000, "遗留库入库");
        Assert.Equal(Path.Combine(legacyData, "md"), h.Host.Coordinator.GetPrimaryOrById("legacy")!.MarkdownRootDir);

        // 编辑遗留库（只改名字、不带 storageRootDir）也能保存 —— 不会被强塞默认目录
        var saved = h.Config.Libraries.First(l => l.Id == "legacy");
        var rename = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "legacy", name = "遗留库-改名", mode = "SourceFolders", dataDir = saved.DataDir,
            sourceFolders = saved.SourceFolders,
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.True(rename.IsSuccessStatusCode, await rename.Content.ReadAsStringAsync());
        Assert.Equal(saved.DataDir, h.Config.Libraries.First(l => l.Id == "legacy").DataDir);   // 目录没被静默挪动

        // ② 挂载库：不要求填存储位置，旁路索引落在本地应用数据目录，对被挂载目录 0 写入
        var mountedMd = Directory.CreateDirectory(Path.Combine(h.Root, "mounted-md")).FullName;
        File.WriteAllText(Path.Combine(mountedMd, "挂载.md"), "# 挂载文档\n\n挂载库正文 MOUNTKEY。\n");
        var beforeFiles = Directory.GetFiles(mountedMd, "*", SearchOption.AllDirectories).Length;
        var mountResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "mnt", name = "挂载库", mode = "MountedIndex",
            mountedMarkdownDir = mountedMd, mountedIndexDbPath = "", scope = "LocalOnly",
            enabled = true, sourceFolders = Array.Empty<string>(),
            useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.True(mountResp.IsSuccessStatusCode, await mountResp.Content.ReadAsStringAsync());
        var mountedProfile = h.Config.Libraries.First(l => l.Id == "mnt");
        Assert.Equal(LibraryMode.MountedIndex, mountedProfile.Mode);
        Assert.False(string.IsNullOrWhiteSpace(mountedProfile.DataDir));
        Assert.False(Path.GetFullPath(mountedProfile.DataDir).StartsWith(Path.GetFullPath(mountedMd), StringComparison.OrdinalIgnoreCase),
            "旁路索引不能落进被挂载的目录");
        WaitUntil(() => h.Host.Coordinator.GetPrimaryOrById("mnt")?.Search("MOUNTKEY", "", 10, false).Results.Count > 0,
            30000, "挂载库同步");
        Assert.Equal(beforeFiles, Directory.GetFiles(mountedMd, "*", SearchOption.AllDirectories).Length);   // 0 写入
    }

    // ================================================================== 仪表盘缺失目录提示

    /// <summary>覆盖：dashboard 下发 sourceFolderStatuses / missingSourceFolders，前端可立刻标「目录不存在」。</summary>
    [Fact]
    public async Task Dashboard_ReportsMissingSourceFolders()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var goneOk = Directory.CreateDirectory(Path.Combine(h.Root, "will-vanish")).FullName;
        WriteText(goneOk, "甲.txt", "仪表盘正文 DASHKEY。");
        var (libId, _, _) = await h.CreateLibraryAsync(http, "仪表盘库", goneOk, "DASHKEY");

        var dash1 = await http.GetFromJsonAsync<JsonElement>("/api/v2/admin/dashboard");
        var item1 = dash1.GetProperty("libraries").EnumerateArray()
            .First(x => x.GetProperty("profile").GetProperty("id").GetString() == libId);
        Assert.Empty(item1.GetProperty("missingSourceFolders").EnumerateArray());
        Assert.True(item1.GetProperty("sourceFolderStatuses").EnumerateArray().First().GetProperty("exists").GetBoolean());

        // 目录被移走后（不重扫）立刻就知道哪个失效了
        var moved = goneOk + "-moved";
        Directory.Move(goneOk, moved);
        try
        {
            var dash2 = await http.GetFromJsonAsync<JsonElement>("/api/v2/admin/dashboard");
            var item2 = dash2.GetProperty("libraries").EnumerateArray()
                .First(x => x.GetProperty("profile").GetProperty("id").GetString() == libId);
            var missing = item2.GetProperty("missingSourceFolders").EnumerateArray().Select(x => x.GetString()!).ToList();
            Assert.Contains(missing, m => string.Equals(m, goneOk, StringComparison.OrdinalIgnoreCase));
            var status = item2.GetProperty("sourceFolderStatuses").EnumerateArray()
                .First(s => string.Equals(s.GetProperty("path").GetString(), goneOk, StringComparison.OrdinalIgnoreCase));
            Assert.False(status.GetProperty("exists").GetBoolean());
        }
        finally
        {
            try { Directory.Move(moved, goneOk); } catch { }
        }
    }
}
