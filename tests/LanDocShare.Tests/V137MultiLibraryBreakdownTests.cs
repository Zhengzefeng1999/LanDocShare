// v1.3.7：多知识库「分库明细」全链路测试。
//
// 背景：以前中心每台机器只发一条公告（lib_name 只带第一个共享库），界面与 Skill 只能看到
// 「某同事有一个库、共 N 篇」，同一个人开了第二个部门共享库时，界面上依然是 1 个库、篇数也只
// 能靠总篇数猜。v1.3.7 起客户端在 /register 里附 shared_libraries（id/name/doc_count），
// 中心原样保存并随 /libraries、/api/v2/hub/skill/libs 下发，界面按库展开、Skill 按库检索。
//
// 覆盖点：
//   1. Register 解析 + 持久化 shared_libraries（含截断 / 负数防护）；
//   2. GetVisibleLibraries 与 GetOnlineLibrariesForSkill 都下发 shared_libraries（及 lib_names）；
//   3. MergePeerHubLibraries（主备中心桥接）完整保留分库明细；
//   4. 不带 shared_libraries 的老客户端照常登记与下发；
//   5. MatchesLibSelector 能按「第二个共享库名」精准命中，并向目标节点透传 &lib=<第二个库名>；
//   6. DiscoveryAndFederationService.MergeRegistryPayload 反序列化到 DiscoveredLibraryDto.SharedLibraries；
//   7. Fail-closed 隐私边界：LocalOnly / 已停用 / Paused 下的库绝不出现在 GetSharedLibraries()、
//      GetCurrentNode().SharedLibraries 或 /register payload 里。
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V137MultiLibraryBreakdownTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_v137_{Guid.NewGuid():N}");

    public V137MultiLibraryBreakdownTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    private static JsonElement Json(string s) => JsonDocument.Parse(s).RootElement;

    private RegistryHubStore NewStore(string name)
    {
        var id = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, name + "_id"));
        return new RegistryHubStore(Path.Combine(_root, name + "_state"), id);
    }

    // ------------------------------------------------------------ 1. 登记 / 持久化

    [Fact]
    public void Register_Parses_And_Persists_Shared_Libraries()
    {
        var store = NewStore("reg");
        var payload = Json("""
            {"name":"郑泽锋","port":8766,"scope":"Department","doc_count":5000,
             "lib_name":"郑泽锋的资料库","lib_names":"郑泽锋的资料库;郑泽锋的资料库3",
             "shared_libraries":[
               {"id":"lib-1","name":"郑泽锋的资料库","doc_count":3200},
               {"id":"lib-3","name":"郑泽锋的资料库3","doc_count":1800}
             ]}
            """);
        var entry = store.Register("10.91.250.31", payload);
        Assert.NotNull(entry.SharedLibraries);
        Assert.Equal(2, entry.SharedLibraries!.Count);
        Assert.Equal("郑泽锋的资料库3", entry.SharedLibraries[1].Name);
        Assert.Equal(1800, entry.SharedLibraries[1].DocCount);
        // 老字段保持原样（向前兼容）
        Assert.Equal("郑泽锋的资料库;郑泽锋的资料库3", entry.LibNames);
        Assert.Equal(5000, entry.DocCount);
    }

    [Fact]
    public void Register_Sanitizes_Shared_Libraries_Truncation_And_Negatives()
    {
        var store = NewStore("sanitize");
        var longName = new string('库', 80);
        var longId = new string('x', 100);
        var payload = Json($$"""
            {"name":"张三","port":8766,"scope":"Department",
             "shared_libraries":[
               {"id":"{{longId}}","name":"{{longName}}","doc_count":-42},
               {"id":"lib-2","name":"   ","doc_count":7},
               {"id":"lib-3","name":"正常库","doc_count":"不是数字"}
             ]}
            """);
        var entry = store.Register("10.91.250.32", payload);
        Assert.NotNull(entry.SharedLibraries);
        // 空白名字的条目必须被丢弃
        Assert.Equal(2, entry.SharedLibraries!.Count);
        Assert.Equal(60, entry.SharedLibraries[0].Name.Length);
        Assert.Equal(64, entry.SharedLibraries[0].Id.Length);
        Assert.Equal(0, entry.SharedLibraries[0].DocCount);        // 负数归 0
        Assert.Equal(0, entry.SharedLibraries[1].DocCount);        // 非数字按 0（不抛异常）
    }

    [Fact]
    public void Register_Derives_LibNames_When_Only_Shared_Libraries_Given()
    {
        var store = NewStore("derive");
        var payload = Json("""
            {"name":"王五","port":8766,"scope":"Department",
             "shared_libraries":[
               {"id":"a","name":"王五的资料库","doc_count":10},
               {"id":"b","name":"王五的参考资料","doc_count":5}
             ]}
            """);
        var entry = store.Register("10.91.250.33", payload);
        // 老消费方只认 lib_names：客户端没给就顺手拼出来
        Assert.Equal("王五的资料库;王五的参考资料", entry.LibNames);
    }

    // ------------------------------------------------------------ 2. 下发

    [Fact]
    public void Visible_Libraries_And_Skill_Libs_Both_Carry_Shared_Libraries()
    {
        var store = NewStore("visible");
        store.Register("10.91.250.34", Json("""
            {"name":"郑泽锋","port":8766,"scope":"Department","doc_count":5000,
             "lib_name":"郑泽锋的资料库","lib_names":"郑泽锋的资料库;郑泽锋的资料库3",
             "shared_libraries":[
               {"id":"lib-1","name":"郑泽锋的资料库","doc_count":3200},
               {"id":"lib-3","name":"郑泽锋的资料库3","doc_count":1800}
             ]}
            """));

        var visible = store.GetVisibleLibraries("10.91.250.34", "", null, "GET", "/libraries")
            .Single(l => Convert.ToString(l["ip"]) == "10.91.250.34");
        Assert.Equal("郑泽锋的资料库;郑泽锋的资料库3", Convert.ToString(visible["lib_names"]));
        var wire = Assert.IsType<List<Dictionary<string, object>>>(visible["shared_libraries"]);
        Assert.Equal(2, wire.Count);
        Assert.Equal("郑泽锋的资料库3", Convert.ToString(wire[1]["name"]));
        Assert.Equal(1800, Convert.ToInt32(wire[1]["doc_count"]));

        var skill = store.GetOnlineLibrariesForSkill(200, "")
            .Single(l => Convert.ToString(l["name"]) == "郑泽锋");
        Assert.Equal("郑泽锋的资料库;郑泽锋的资料库3", Convert.ToString(skill["lib_names"]));
        var skillWire = Assert.IsType<List<Dictionary<string, object>>>(skill["shared_libraries"]);
        Assert.Equal(2, skillWire.Count);
        Assert.Equal("郑泽锋的资料库", Convert.ToString(skillWire[0]["name"]));
        // 纯 Skill 通道绝不能带出任何地址
        Assert.DoesNotContain(skill.Keys, k => k is "ip" or "port" or "url");
    }

    [Fact]
    public void Legacy_Client_Without_Shared_Libraries_Still_Registers_And_Dispatches()
    {
        var store = NewStore("legacy");
        var entry = store.Register("10.91.250.35", Json("""
            {"name":"老同事","port":8766,"scope":"Department","doc_count":12,"lib_name":"老同事的资料库"}
            """));
        Assert.Null(entry.SharedLibraries);

        var visible = store.GetVisibleLibraries("10.91.250.35", "", null, "GET", "/libraries")
            .Single(l => Convert.ToString(l["ip"]) == "10.91.250.35");
        // 老条目下发空列表（不是 null）：老客户端不认识这个键，新客户端按空列表走单库回退
        var wire = Assert.IsType<List<Dictionary<string, object>>>(visible["shared_libraries"]);
        Assert.Empty(wire);
        Assert.Equal("老同事的资料库", Convert.ToString(visible["lib_name"]));

        var skill = store.GetOnlineLibrariesForSkill(200, "").Single(l => Convert.ToString(l["name"]) == "老同事");
        Assert.Empty(Assert.IsType<List<Dictionary<string, object>>>(skill["shared_libraries"]));
    }

    // ------------------------------------------------------------ 3. 桥接

    [Fact]
    public void MergePeerHubLibraries_Keeps_Shared_Libraries()
    {
        var store = NewStore("bridge");
        store.MergePeerHubLibraries(
        [
            new RegisteredLibraryEntry
            {
                Key = "10.91.250.36:8766", Name = "李四", Ip = "10.91.250.36", Port = 8766,
                LibName = "李四的资料库", LibNames = "李四的资料库;水文手册", DocCount = 30, Verified = true,
                SharedLibraries =
                [
                    new SharedLibraryInfo("l1", "李四的资料库", 20),
                    new SharedLibraryInfo("l2", "水文手册", 10),
                ]
            }
        ], "10.91.250.99", 8766, ["10.91.0.0/16"], []);

        var bridged = store.GetVisibleLibraries("10.91.250.36", "", null, "GET", "/libraries", ["10.91.0.0/16"])
            .Single(l => Convert.ToString(l["ip"]) == "10.91.250.36");
        Assert.Equal("李四的资料库;水文手册", Convert.ToString(bridged["lib_names"]));
        var wire = Assert.IsType<List<Dictionary<string, object>>>(bridged["shared_libraries"]);
        Assert.Equal(2, wire.Count);
        Assert.Equal(10, Convert.ToInt32(wire[1]["doc_count"]));
    }

    // ------------------------------------------------------------ 4. 选择器

    [Fact]
    public void MatchesLibSelector_Hits_Second_Shared_Library_By_Name_Or_Id()
    {
        var store = NewStore("selector");
        store.Register("10.91.250.37", Json("""
            {"name":"郑泽锋","port":8766,"scope":"Department","doc_count":5000,
             "lib_name":"郑泽锋的资料库","lib_names":"郑泽锋的资料库;郑泽锋的资料库3",
             "shared_libraries":[
               {"id":"lib-1","name":"郑泽锋的资料库","doc_count":3200},
               {"id":"lib-3","name":"郑泽锋的资料库3","doc_count":1800}
             ]}
            """));
        var entry = store.GetOnlineLibraryEntries().Single(e => e.Name == "郑泽锋");

        Assert.True(RegistryHubStore.MatchesLibSelector(entry, "郑泽锋的资料库3"));
        Assert.True(RegistryHubStore.MatchesLibSelector(entry, "lib-3"));
        Assert.True(RegistryHubStore.MatchesLibSelector(entry, "郑泽锋"));
        Assert.True(RegistryHubStore.MatchesLibSelector(entry, "郑泽锋的资料库"));
        Assert.False(RegistryHubStore.MatchesLibSelector(entry, "郑泽锋的资料库2"));
        Assert.False(RegistryHubStore.MatchesLibSelector(entry, ""));

        // 点名到具体子库时，透传下去的 lib= 必须是子库名（不是库主姓名），目标节点才能只查这一座库
        Assert.Equal("郑泽锋的资料库3", RegistryHubStore.ResolvePeerLibParam(entry, "郑泽锋的资料库3"));
        Assert.Equal("郑泽锋的资料库3", RegistryHubStore.ResolvePeerLibParam(entry, "lib-3"));
        // 点名库主 / 单库名 / lib_key 维持原语义
        Assert.Equal("郑泽锋", RegistryHubStore.ResolvePeerLibParam(entry, "郑泽锋"));
        Assert.Equal("郑泽锋的资料库", RegistryHubStore.ResolvePeerLibParam(entry, "郑泽锋的资料库"));
        Assert.Equal("郑泽锋", RegistryHubStore.ResolvePeerLibParam(entry, PeerAuthService.MakePublicLibKey(entry.Key)));
        Assert.Null(RegistryHubStore.ResolvePeerLibParam(entry, ""));
    }

    [Fact]
    public async Task Skill_Search_By_Second_Library_Passes_Sub_Library_Name_To_Node()
    {
        // 假「同事库」：记录收到的 lib= 参数，验证中心按第二个共享库名精准透传
        var listener = new HttpListener();
        var port = NetworkUtils.PickAvailablePort(24700);
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var seenLib = new List<string>();
        var loop = Task.Run(async () =>
        {
            try
            {
                while (listener.IsListening)
                {
                    HttpListenerContext ctx;
                    try { ctx = await listener.GetContextAsync(); } catch { return; }
                    var path = ctx.Request.Url!.AbsolutePath;
                    lock (seenLib)
                    {
                        var q = ctx.Request.QueryString["lib"];
                        seenLib.Add(string.IsNullOrEmpty(q) ? "<none>" : q);
                    }
                    var body = path == "/api/search"
                        ? """{"count":1,"results":[{"path":"a.md","title":"水文手册","ext":"md","snippet":"水","table_count":0,"doc_ref":"ref1"}]}"""
                        : """{"status":"online"}""";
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

        try
        {
            var cfg = new WorkspaceConfig
            {
                OwnerName = "超管甲",
                Department = "示例所",
                EnableLanDiscovery = false,
                RegistryUrl = "",
                Fence = new IntranetFenceConfig
                {
                    EnforceIntranetOnly = false,
                    AllowedIntranetCidrs = ["10.91.0.0/16"],
                    DeniedCidrs = []
                }
            };
            var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
            var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId, () => cfg) { SelfOwnerName = "超管甲" };
            store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);
            var app = RegistryHubServerHost.BuildHubApp(store, () => cfg, 0);
            await app.StartAsync();
            try
            {
                var httpPort = new Uri(app.Urls.First()).Port;
                using var http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
                {
                    BaseAddress = new Uri($"http://127.0.0.1:{httpPort}")
                };
                // 用中心自己的工作台令牌登记「同事库」（两座部门共享库）
                var adminHeaders = new Dictionary<string, string> { ["X-LanDoc-Admin"] = hubId.LocalAdminToken };
                store.Register("127.0.0.1", Json($$"""
                    {"name":"超管甲","port":{{port}},"scope":"Department","doc_count":5000,
                     "lib_name":"超管甲的资料库","lib_names":"超管甲的资料库;超管甲的资料库3",
                     "shared_libraries":[
                       {"id":"lib-1","name":"超管甲的资料库","doc_count":3200},
                       {"id":"lib-3","name":"超管甲的资料库3","doc_count":1800}
                     ]}
                    """), adminHeaders, "POST", "/register");

                Assert.True(store.UpsertUser("同事未", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
                var (_, _, code) = store.CreateActivationCode("同事未", UserRole.SuperAdmin);
                var bindResp = await http.PostAsJsonAsync("/api/v2/hub/skill/bind",
                    new { username = "同事未", activationCode = code!.Code, deviceName = "测试机" });
                using var bindDoc = JsonDocument.Parse(await bindResp.Content.ReadAsStringAsync());
                var token = bindDoc.RootElement.GetProperty("skillToken").GetString()!;

                // 按第二个共享库名检索：中心必须命中该节点，并把 &lib=<第二个库名> 透传给目标节点
                seenLib.Clear();
                var req = new HttpRequestMessage(HttpMethod.Get,
                    "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("水文") + "&lib=" + Uri.EscapeDataString("超管甲的资料库3"));
                req.Headers.Add("X-LanDoc-Skill-Token", token);
                var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
                using var rdoc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                Assert.Equal(1, rdoc.RootElement.GetProperty("librariesQueried").GetInt32());
                Assert.Equal(1, rdoc.RootElement.GetProperty("count").GetInt32());
                lock (seenLib)
                    Assert.Contains("超管甲的资料库3", seenLib);

                // 按库 id 检索：同样命中
                seenLib.Clear();
                var req2 = new HttpRequestMessage(HttpMethod.Get,
                    "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("水文") + "&lib=lib-3");
                req2.Headers.Add("X-LanDoc-Skill-Token", token);
                Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(req2)).StatusCode);
                lock (seenLib)
                    Assert.Contains("超管甲的资料库3", seenLib);

                // 不存在的库名 → 0 个库被查（不是把全院都查一遍）
                var req3 = new HttpRequestMessage(HttpMethod.Get,
                    "/api/v2/hub/skill/search?q=x&lib=" + Uri.EscapeDataString("超管甲的资料库9"));
                req3.Headers.Add("X-LanDoc-Skill-Token", token);
                using var r3 = JsonDocument.Parse(await (await http.SendAsync(req3)).Content.ReadAsStringAsync());
                Assert.Equal(0, r3.RootElement.GetProperty("librariesQueried").GetInt32());
            }
            finally
            {
                try { await app.StopAsync(); await app.DisposeAsync(); } catch { }
            }
        }
        finally
        {
            try { listener.Stop(); } catch { }
            try { await loop.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
            try { listener.Close(); } catch { }
        }
    }

    // ------------------------------------------------------------ 5. 联邦合并

    [Fact]
    public void MergeRegistryPayload_Deserializes_Shared_Libraries_Onto_Dto()
    {
        var id = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "fed_id"));
        var config = new WorkspaceConfig { OwnerName = "本机", Department = "示例所" };
        config.Fence.EnforceIntranetOnly = false;
        using var fence = new IntranetFenceService(() => config);
        using var svc = new DiscoveryAndFederationService(() => config, fence, id, () => (8766, 0, "本机的资料库"));
        svc.SetLocalAddressesForTest(["10.91.250.10"]);

        var json = """
            {"libraries":[
              {"ip":"10.91.250.41","port":8766,"name":"郑泽锋","online":true,"doc_count":5000,
               "lib_name":"郑泽锋的资料库","lib_names":"郑泽锋的资料库;郑泽锋的资料库3",
               "shared_libraries":[
                 {"id":"lib-1","name":"郑泽锋的资料库","doc_count":3200},
                 {"id":"lib-3","name":"郑泽锋的资料库3","doc_count":1800}
               ]}
            ]}
            """;
        var merged = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        svc.MergeRegistryPayloadForTest(json, "registry", "10.91.250.10", 8766, merged);
        var lib = merged.Values.Single();
        Assert.NotNull(lib.SharedLibraries);
        Assert.Equal(2, lib.SharedLibraries!.Count);
        Assert.Equal("郑泽锋的资料库3", lib.SharedLibraries[1].Name);
        Assert.Equal(1800, lib.SharedLibraries[1].DocCount);
    }

    [Fact]
    public void ParseSharedLibraries_Tolerates_Garbage()
    {
        Assert.Empty(DiscoveryAndFederationService.ParseSharedLibraries(Json("""{"name":"x"}""")));
        Assert.Empty(DiscoveryAndFederationService.ParseSharedLibraries(Json("""{"shared_libraries":"不是数组"}""")));
        Assert.Empty(DiscoveryAndFederationService.ParseSharedLibraries(Json("""{"shared_libraries":["x",3,null]}""")));
        // camelCase 也认；坏条目跳过，好条目保留
        var ok = DiscoveryAndFederationService.ParseSharedLibraries(Json("""
            {"sharedLibraries":[{"id":"a","name":"库A","docCount":3},{"id":"b","name":""},{"id":"c","name":"库C","docCount":-9}]}
            """));
        Assert.Equal(2, ok.Count);
        Assert.Equal("库A", ok[0].Name);
        Assert.Equal(3, ok[0].DocCount);
        Assert.Equal(0, ok[1].DocCount);
        // 超过 64 条只取前 64
        var many = string.Join(',', Enumerable.Range(0, 70).Select(i => $$"""{"id":"{{i}}","name":"库{{i}}","doc_count":{{i}}}"""));
        Assert.Equal(64, DiscoveryAndFederationService.ParseSharedLibraries(Json($$"""{"shared_libraries":[{{many}}]}""")).Count);
    }

    // ------------------------------------------------------------ 6. 隐私边界（fail-closed）

    [Fact]
    public async Task GetSharedLibraries_Excludes_LocalOnly_Disabled_And_Paused()
    {
        var root = Path.Combine(_root, "privacy");
        Directory.CreateDirectory(root);
        // 库里必须有真实存在的源目录，否则会被判定「打不开」而不进 Coordinator（那就测不到这个过滤了）
        var src = Path.Combine(root, "src");
        Directory.CreateDirectory(src);
        var cfg0 = new WorkspaceConfig
        {
            OwnerName = "郑泽锋",
            Department = "规划分院",
            EnableLanDiscovery = false,
            EnableHubServer = false,
            RegistryUrl = "",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                DeniedCidrs = []
            },
            Libraries =
            [
                NewProfile("p_dept", "部门共享库", enabled: true, scope: ShareScope.Department, src),
                NewProfile("p_local", "仅本机自用的库", enabled: true, scope: ShareScope.LocalOnly, src),
                NewProfile("p_disabled", "已停用的库", enabled: false, scope: ShareScope.Department, src),
            ]
        };
        var host = new LanDocRuntimeHost(cfg0, null, root);
        var cfg = host.Config;

        // 1) 只配「部门共享 + 仅本机自用 + 已停用」三种库

        var shared = host.GetSharedLibraries();
        Assert.Single(shared);
        Assert.Equal("部门共享库", shared[0].Name);
        Assert.DoesNotContain(shared, s => s.Name == "仅本机自用的库");
        Assert.DoesNotContain(shared, s => s.Name == "已停用的库");

        // GetCurrentNode 也要只是这一座
        var node = host.Federation.GetCurrentNode(isOwner: true, "部门共享库", 1);
        Assert.NotNull(node.SharedLibraries);
        Assert.Single(node.SharedLibraries!);
        Assert.Equal("部门共享库", node.SharedLibraries![0].Name);

        // 2) 暂停共享 → 一律空
        cfg.Paused = true;
        Assert.Empty(host.GetSharedLibraries());
        var pausedNode = host.Federation.GetCurrentNode(isOwner: true, "部门共享库", 1);
        Assert.NotNull(pausedNode.SharedLibraries);
        Assert.Empty(pausedNode.SharedLibraries!);
        cfg.Paused = false;

        // 3) 两座部门共享库 → 两座都进来，且不含 LocalOnly
        cfg.Libraries.Add(NewProfile("p_dept2", "部门共享库2", enabled: true, scope: ShareScope.Department, src));
        host.Coordinator.ReloadLibraries();
        var two = host.GetSharedLibraries();
        Assert.Equal(2, two.Count);
        Assert.DoesNotContain(two, s => s.Name.Contains("仅本机自用", StringComparison.Ordinal));
        await host.DisposeAsync();
    }

    private static LibraryProfile NewProfile(string id, string name, bool enabled, ShareScope scope, string src) => new()
    {
        Id = id,
        Name = name,
        Mode = LibraryMode.SourceFolders,
        Enabled = enabled,
        Scope = scope,
        DataDir = Path.Combine(Path.GetTempPath(), $"landoc_v137_prof_{Guid.NewGuid():N}"),
        SourceFolders = [src],
    };
}
