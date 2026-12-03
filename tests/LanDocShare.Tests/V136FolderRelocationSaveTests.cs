// v1.3.6 缺陷修复回归测试：源文件夹改名后点「重新定位…」无法保存配置
//
// 根因（v1.3.5 及更早）：/api/v2/admin/libraries/save 在 SourceFolders 校验块里按 incoming.SourceFolders
// 逐个 Directory.Exists，位置在 folderRelocations 执行分支（约 2036 行）**之前**；
// 前端「重新定位…」后 editing.sourceFolders 仍保留旧路径（为了保存失败时 UI 不丢「旧→新」和「取消迁移」），
// 于是必然被拦下并报「目录不存在：<旧路径>」——重定位永远走不到。
//
// 本文件的用例逐条对应任务书「二、新增回归测试」：
//   1. 旧路径已在盘上改名（Directory.Exists(Old)==false）+ sourceFolders=[Old] + folderRelocations=[Old→New] → 200、免重转
//   2. sourceFolders=[New] + folderRelocations=[Old→New] → 200、免重转
//   3. 重定位 A\docs → A\docs-renamed 同时新增 B\docs → 不误报同名顶层冲突
//   4. 错误/安全边界：新目录不存在 400、新目录 UNC 400、无 folderRelocations 时旧路径 400、新建库带 folderRelocations 400
//
// 只碰临时目录；绝不触碰生产目录、生产 index.db、中心更新通道。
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

// 与真正启动 Office COM 的测试串行（WPS/Word 是单实例附着进程）
[Collection("NativeRender")]
public sealed class V136FolderRelocationSaveTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-v136-" + Guid.NewGuid().ToString("N")[..8]);

    public V136FolderRelocationSaveTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        LibraryIndexingCoordinator.ComSessionFactoryForTests = null;
        try { SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(250); }
        }
    }

    // ------------------------------------------------------------------ 工具

    private static void WriteText(string dir, string fileName, string body)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, fileName), body);
    }

    /// <summary>直接读 documents 表：rel_path / source_path / withdrawn / source_missing / title。</summary>
    private static List<(string Rel, string Src, bool Withdrawn, bool Missing, string Title)> ReadDocs(string dbPath)
    {
        var list = new List<(string, string, bool, bool, string)>();
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT ifnull(rel_path,''), ifnull(source_path,''), ifnull(withdrawn,0), ifnull(source_missing,0), ifnull(title,'') FROM documents";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add((r.GetString(0), r.GetString(1), r.GetInt32(2) != 0, r.GetInt32(3) != 0, r.GetString(4)));
        return list;
    }

    private static void WaitUntil(Func<bool> condition, int timeoutMs, string what)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            if (condition()) return;
            Thread.Sleep(120);
        }
        Assert.Fail("等不到：" + what + "（" + timeoutMs + " 毫秒）");
    }

    // ------------------------------------------------------------------ HTTP 夹具（与 v1.3.3 同类，保证真端点真链路）

    private sealed class Harness : IAsyncDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), $"landoc_v136h_{Guid.NewGuid():N}");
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
        public async Task<(string LibId, string DataDir)> CreateLibraryAsync(
            HttpClient http, string name, string[] srcDirs, string keyword)
        {
            var save = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
            {
                id = "", name, mode = "SourceFolders", dataDir = "",
                storageRootDir = StorageRoot,
                sourceFolders = srcDirs,
                enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
            });
            Assert.True(save.IsSuccessStatusCode, await save.Content.ReadAsStringAsync());
            var lib = (await save.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("library");
            var libId = lib.GetProperty("id").GetString()!;
            var dataDir = lib.GetProperty("dataDir").GetString()!;
            WaitUntil(() => Host.Coordinator.GetPrimaryOrById(libId)?.Search(keyword, "", 10, false).Results.Count > 0,
                30000, $"库 {name} 完成入库");
            WaitUntil(() => !Host.Coordinator.IsLibraryBusyOrQueued(libId), 30000, $"库 {name} 一轮扫描结束");
            return (libId, dataDir);
        }

        public void WaitUntil(Func<bool> cond, int timeoutMs, string what)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (cond()) return;
                Thread.Sleep(120);
            }
            throw new InvalidOperationException("等不到：" + what);
        }

        /// <summary>WAL 里刚写的行对另开连接不可见：刷盘后再断言 documents 表。</summary>
        public void Checkpoint(string dbPath)
        {
            try
            {
                using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString());
                c.Open();
                using var cmd = c.CreateCommand();
                cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
                cmd.ExecuteNonQuery();
            }
            catch { /* 尽力而为 */ }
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

    // ================================================================== 1. 核心回归：旧路径仍在 sourceFolders 里

    /// <summary>
    /// 覆盖（任务书 二.1）：已保存的自建库源目录 OldDir 已在盘上改名为 NewDir（Directory.Exists(OldDir)==false），
    /// 直接 POST /api/v2/admin/libraries/save，body 里 sourceFolders=[OldDir] 且 folderRelocations=[{Old,New}]
    /// → 200 {ok:true}，配置 SourceFolders 更新为 [NewDir]，文档数与内容完整保留（免重转），md\&lt;NewTop&gt; 落位正确。
    /// 这正是修复前必现失败的那一条（旧实现回 400「目录不存在：&lt;旧路径&gt;」）。
    /// </summary>
    [Fact]
    public async Task Save_WithStaleOldFolderInSourceFolders_StillRelocatesWithoutReconvert()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var parent = Directory.CreateDirectory(Path.Combine(h.Root, "改名父目录")).FullName;
        var oldDir = Directory.CreateDirectory(Path.Combine(parent, "资料甲")).FullName;
        WriteText(oldDir, "报告.txt", "改名后免重转正文 RENAMEBODY。\n\n| 站点 | 水位 |\n|---|---|\n| 星子 | 19.00 |\n");
        WriteText(Path.Combine(oldDir, "子目录"), "附表.txt", "附表正文 SUBBODY。");

        var (libId, dataDir) = await h.CreateLibraryAsync(http, "改名库", [oldDir], "RENAMEBODY");
        var dbPath = Path.Combine(dataDir, "library.db");
        h.Checkpoint(dbPath);
        var docsBefore = ReadDocs(dbPath);
        Assert.Equal(2, docsBefore.Count);
        Assert.All(docsBefore, d => Assert.False(d.Withdrawn));
        Assert.True(Directory.Exists(Path.Combine(dataDir, "md", "资料甲")), "初始副本应落在 md\\资料甲");

        // 盘上把文件夹改名（旧路径从盘上消失）
        var newDir = Path.Combine(parent, "资料甲-改名后");
        Directory.Move(oldDir, newDir);
        Assert.False(Directory.Exists(oldDir), "前置条件：旧目录必须已不在盘上");

        // 前端「重新定位…」的真实提交形态：sourceFolders 仍是旧路径 + folderRelocations 给出映射
        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "改名库", mode = "SourceFolders",
            dataDir = h.Config.Libraries.First(l => l.Id == libId).DataDir,
            sourceFolders = new[] { oldDir },
            folderRelocations = new[] { new { oldFolder = oldDir, newFolder = newDir } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.StatusCode == HttpStatusCode.OK, $"应 200 成功，实际 {resp.StatusCode}：{body}");
        Assert.True(JsonDocument.Parse(body).RootElement.GetProperty("ok").GetBoolean());

        // ① 配置里的 SourceFolders 必须是新路径（旧路径不再登记）
        var saved = h.Config.Libraries.First(l => l.Id == libId);
        Assert.Single(saved.SourceFolders);
        Assert.Equal(Path.GetFullPath(newDir), Path.GetFullPath(saved.SourceFolders[0]));

        // ② 文档数与内容完整保留，路径改写到位、无撤回/无缺失标记
        h.Checkpoint(dbPath);
        var docsAfter = ReadDocs(dbPath);
        Assert.Equal(docsBefore.Count, docsAfter.Count);
        Assert.All(docsAfter, d =>
        {
            Assert.False(d.Withdrawn);
            Assert.False(d.Missing);
            Assert.StartsWith(Path.GetFullPath(newDir), Path.GetFullPath(d.Src), StringComparison.OrdinalIgnoreCase);
        });
        Assert.Contains(docsAfter, d => d.Rel.Contains("报告.txt"));
        Assert.Contains(docsAfter, d => d.Rel.Contains("附表.txt"));

        // ③ md\<NewTop> 落位、旧顶层副本不残留；检索立即命中（免重转：没有走转换器）
        Assert.True(Directory.Exists(Path.Combine(dataDir, "md", "资料甲-改名后")), "副本应搬到 md\\资料甲-改名后");
        Assert.True(File.Exists(Path.Combine(dataDir, "md", "资料甲-改名后", "报告.txt.md")));
        Assert.True(File.Exists(Path.Combine(dataDir, "md", "资料甲-改名后", "子目录", "附表.txt.md")));
        Assert.False(Directory.Exists(Path.Combine(dataDir, "md", "资料甲")), "旧顶层副本目录不应残留");
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("RENAMEBODY", "", 10, false).Results);
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("SUBBODY", "", 10, false).Results);
    }

    // ================================================================== 2. 映射后 sourceFolders 已是新路径

    /// <summary>
    /// 覆盖（任务书 二.2）：sourceFolders=[NewDir] + folderRelocations=[{Old,New}] 同样 200 成功、免重转迁移。
    /// （前端修复后的提交形态；也必须与修复前的形态同样成立，保证两种前端都兼容。）
    /// </summary>
    [Fact]
    public async Task Save_WithMappedNewFolderInSourceFolders_RelocatesWithoutReconvert()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var parent = Directory.CreateDirectory(Path.Combine(h.Root, "映射父目录")).FullName;
        var oldDir = Directory.CreateDirectory(Path.Combine(parent, "资料乙")).FullName;
        WriteText(oldDir, "记录.txt", "映射形态正文 MAPPEDBODY。");

        var (libId, dataDir) = await h.CreateLibraryAsync(http, "映射库", [oldDir], "MAPPEDBODY");
        var dbPath = Path.Combine(dataDir, "library.db");
        h.Checkpoint(dbPath);
        var before = ReadDocs(dbPath);
        Assert.Single(before);

        var newDir = Path.Combine(parent, "资料乙-新");
        Directory.Move(oldDir, newDir);

        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "映射库", mode = "SourceFolders", dataDir = dataDir,
            sourceFolders = new[] { newDir },                        // 前端改好后的形态
            folderRelocations = new[] { new { oldFolder = oldDir, newFolder = newDir } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.StatusCode == HttpStatusCode.OK, $"应 200 成功，实际 {resp.StatusCode}：{body}");

        Assert.Equal(Path.GetFullPath(newDir), Path.GetFullPath(h.Config.Libraries.First(l => l.Id == libId).SourceFolders[0]));
        h.Checkpoint(dbPath);
        var after = ReadDocs(dbPath);
        Assert.Single(after);
        Assert.False(after[0].Withdrawn);
        Assert.False(after[0].Missing);
        Assert.StartsWith(Path.GetFullPath(newDir), Path.GetFullPath(after[0].Src), StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(Path.Combine(dataDir, "md", "资料乙-新", "记录.txt.md")), "副本应搬到 md\\资料乙-新");
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("MAPPEDBODY", "", 10, false).Results);
    }

    // ================================================================== 3. 重定位 + 复用旧顶层名

    /// <summary>
    /// 覆盖（任务书 二.3）：原库有 A\docs（已改名为 A\docs-renamed），本次同时
    /// 重定位 A\docs → A\docs-renamed 并新增 B\docs → 不误报「同名顶层文件夹」冲突，保存成功。
    /// 这验证「同名顶层校验要用映射后的有效目录列表」这一配套修复：
    /// 若仍用 incoming.SourceFolders（含已改名的 A\docs），会拿旧名 docs 与 B\docs 撞车误报。
    /// </summary>
    [Fact]
    public async Task Save_RelocateAndAddFolderSharingOldTopName_NoFalseConflict()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var aParent = Directory.CreateDirectory(Path.Combine(h.Root, "A")).FullName;
        var oldDocs = Directory.CreateDirectory(Path.Combine(aParent, "docs")).FullName;
        WriteText(oldDocs, "甲.txt", "A栈正文 ADOCSBODY。");

        var (libId, dataDir) = await h.CreateLibraryAsync(http, "同顶层库", [oldDocs], "ADOCSBODY");
        var dbPath = Path.Combine(dataDir, "library.db");
        h.Checkpoint(dbPath);
        Assert.Single(ReadDocs(dbPath));

        var renamedDocs = Path.Combine(aParent, "docs-renamed");
        Directory.Move(oldDocs, renamedDocs);
        var bDocs = Directory.CreateDirectory(Path.Combine(h.Root, "B", "docs")).FullName;
        WriteText(bDocs, "乙.txt", "B栈正文 BDOCSBODY。");

        // sourceFolders 用「旧 A\docs + 新 B\docs」= 修复前的真实前端载荷
        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "同顶层库", mode = "SourceFolders", dataDir = dataDir,
            sourceFolders = new[] { oldDocs, bDocs },
            folderRelocations = new[] { new { oldFolder = oldDocs, newFolder = renamedDocs } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        var body = await resp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("同名顶层文件夹", body);
        Assert.True(resp.StatusCode == HttpStatusCode.OK, $"应 200 成功，实际 {resp.StatusCode}：{body}");

        var savedFolders = h.Config.Libraries.First(l => l.Id == libId).SourceFolders
            .Select(f => Path.GetFullPath(f)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.Contains(Path.GetFullPath(renamedDocs), savedFolders);
        Assert.Contains(Path.GetFullPath(bDocs), savedFolders);
        Assert.DoesNotContain(Path.GetFullPath(oldDocs), savedFolders);

        // 旧正文免重转保住，新目录正常入库；两组副本分居 md\docs-renamed 与 md\docs
        WaitUntil(() => h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("BDOCSBODY", "", 10, false).Results.Count > 0,
            30000, "新增的 B\\docs 入库");
        h.Checkpoint(dbPath);
        var docs = ReadDocs(dbPath);
        Assert.Equal(2, docs.Count);
        Assert.All(docs, d => Assert.False(d.Withdrawn));
        // rel_path 用「/」分隔（与库内 rel_path 规范一致），两种分隔符都接受
        Assert.Contains(docs, d => d.Rel.StartsWith("docs-renamed", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(docs, d => d.Rel.StartsWith("docs/", StringComparison.OrdinalIgnoreCase)
                                  || d.Rel.StartsWith("docs\\", StringComparison.OrdinalIgnoreCase));
        Assert.True(File.Exists(Path.Combine(dataDir, "md", "docs-renamed", "甲.txt.md")));
        Assert.True(File.Exists(Path.Combine(dataDir, "md", "docs", "乙.txt.md")));
        Assert.NotEmpty(h.Host.Coordinator.GetPrimaryOrById(libId)!.Search("ADOCSBODY", "", 10, false).Results);
    }

    // ================================================================== 4. 安全与错误边界

    /// <summary>
    /// 覆盖（任务书 二.4）：四类错误/安全边界
    ///   a) 重定位目标 newFolder 不存在 → 400（提示新目录不存在），配置与索引都不变；
    ///   b) 重定位目标 newFolder 为 UNC 路径 → 400 拒绝（绝不对 UNC 做 Directory.Exists 触发出站 SMB）；
    ///   c) 未提供 folderRelocations 时，不存在的 sourceFolders 仍 400「目录不存在」；
    ///   d) 新建库传 folderRelocations 仍 400 拒绝。
    /// </summary>
    [Fact]
    public async Task Save_RelocationErrorAndSecurityBoundaries()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var parent = Directory.CreateDirectory(Path.Combine(h.Root, "边界父目录")).FullName;
        var oldDir = Directory.CreateDirectory(Path.Combine(parent, "边界甲")).FullName;
        WriteText(oldDir, "边界.txt", "边界正文 BOUNDARYBODY。");
        var (libId, dataDir) = await h.CreateLibraryAsync(http, "边界库", [oldDir], "BOUNDARYBODY");
        var dbPath = Path.Combine(dataDir, "library.db");
        h.Checkpoint(dbPath);
        Assert.Single(ReadDocs(dbPath));

        var renamed = Path.Combine(parent, "边界甲-改名");
        Directory.Move(oldDir, renamed);
        var storage = h.Config.Libraries.First(l => l.Id == libId).StorageRootDir!;

        // a) 目标不存在 → 400，且明确说是「新的文件夹不存在」
        var missingTarget = Path.Combine(parent, "根本不存在的新目录");
        Assert.False(Directory.Exists(missingTarget));
        var r1 = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "边界库", mode = "SourceFolders", dataDir,
            sourceFolders = new[] { oldDir },
            folderRelocations = new[] { new { oldFolder = oldDir, newFolder = missingTarget } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, r1.StatusCode);
        Assert.Contains("不存在", await r1.Content.ReadAsStringAsync());

        // b) 目标 UNC → 400（网络共享路径），绝不 Directory.Exists 出站
        var r2 = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "边界库", mode = "SourceFolders", dataDir,
            sourceFolders = new[] { oldDir },
            folderRelocations = new[] { new { oldFolder = oldDir, newFolder = @"\\server\share\kb" } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, r2.StatusCode);
        Assert.Contains("网络共享路径", await r2.Content.ReadAsStringAsync());

        // c) 不带 folderRelocations：不存在的旧路径仍然 400「目录不存在」
        var r3 = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "边界库", mode = "SourceFolders", dataDir,
            sourceFolders = new[] { oldDir },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, r3.StatusCode);
        Assert.Contains("目录不存在", await r3.Content.ReadAsStringAsync());

        // d) 新建库传 folderRelocations → 400 拒绝
        var freshSrc = Directory.CreateDirectory(Path.Combine(parent, "全新目录")).FullName;
        WriteText(freshSrc, "新.txt", "全新 FRESHBODY。");
        var r4 = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "", name = "新建就别重定位", mode = "SourceFolders", dataDir = "",
            storageRootDir = storage,
            sourceFolders = new[] { freshSrc },
            folderRelocations = new[] { new { oldFolder = renamed, newFolder = freshSrc } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, r4.StatusCode);
        Assert.Contains("新建库", await r4.Content.ReadAsStringAsync());

        // 全程失败也不能改动已保存配置与索引
        var stillSaved = h.Config.Libraries.First(l => l.Id == libId);
        Assert.Equal(Path.GetFullPath(oldDir), Path.GetFullPath(stillSaved.SourceFolders[0]));
        h.Checkpoint(dbPath);
        var docs = ReadDocs(dbPath);
        Assert.Single(docs);
        Assert.StartsWith(Path.GetFullPath(oldDir), Path.GetFullPath(docs[0].Src), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// 覆盖（任务书 二.4 的补充面）：编辑已有库时，**未命中重定位映射**的其它源文件夹仍然必须存在于盘上
    /// ——映射只对命中的那一项豁免，不能变成「只要有 folderRelocations 就全都跳过存在性校验」。
    /// </summary>
    [Fact]
    public async Task Save_RelocationExemptsOnlyMappedFolders_OtherMissingFoldersStillRejected()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient();

        var parent = Directory.CreateDirectory(Path.Combine(h.Root, "部分豁免")).FullName;
        var keptDir = Directory.CreateDirectory(Path.Combine(parent, "保留甲")).FullName;
        var renamedOld = Directory.CreateDirectory(Path.Combine(parent, "被改名乙")).FullName;
        WriteText(keptDir, "甲.txt", "保留正文 KEEPBODY。");
        WriteText(renamedOld, "乙.txt", "被改名正文 RENAMEDBODY2。");
        var (libId, dataDir) = await h.CreateLibraryAsync(http, "部分豁免库", [keptDir, renamedOld], "KEEPBODY");

        var renamedNew = Path.Combine(parent, "被改名乙-新");
        Directory.Move(renamedOld, renamedNew);
        var ghost = Path.Combine(parent, "盘上根本没这目录");
        Assert.False(Directory.Exists(ghost));

        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = libId, name = "部分豁免库", mode = "SourceFolders", dataDir,
            sourceFolders = new[] { keptDir, renamedOld, ghost },   // ghost 未命中任何映射
            folderRelocations = new[] { new { oldFolder = renamedOld, newFolder = renamedNew } },
            enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
        });
        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.Contains("目录不存在", await resp.Content.ReadAsStringAsync());
        Assert.Contains("盘上根本没这目录", await resp.Content.ReadAsStringAsync());
        // 失败后配置未变（仍是两个旧路径）
        Assert.Equal(2, h.Config.Libraries.First(l => l.Id == libId).SourceFolders.Count);
    }
}
