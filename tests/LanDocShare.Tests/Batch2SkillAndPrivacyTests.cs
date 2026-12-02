// 第二批修复（P1-6 ~ P1-9, P1-13）的回归：
//   P1-7  联合检索 /api/v2/federated/search 的 duplicateSources[].libKey 与非本机 libUrl 一律脱敏；
//   P1-8  /mcp 工具对普通成员隐藏同事 URL、脱敏 libKey、命中只给纯文件名；参数类型不对走 JSON-RPC 错误而不是 500；
//   P1-9  目录分层：普通成员查同事库只拿纯文件名 + doc_ref，忽略 dir=，/api/tree 与 /api/list 403，
//         凭 doc_ref 能精确取表；管理员（签名证明）不收紧；doc_ref 不泄露目录且能区分同名文件；
//         中心纯 Skill 只读凭据（bind / whoami / 撤销即失效）与单跳代理不暴露同事 IP。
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
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace LanDocShare.Tests;

public sealed class Batch2SkillAndPrivacyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_b2_{Guid.NewGuid():N}");

    public Batch2SkillAndPrivacyTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ================================================================ 共用夹具

    private static WorkspaceConfig Cfg(string owner = "库主甲") => new()
    {
        OwnerName = owner,
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"], DeniedCidrs = [] }
    };

    private sealed class LibHarness : IAsyncDisposable
    {
        public string Root { get; }
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }
        public HttpClient Owner { get; private set; } = null!;   // 带 X-LanDoc-Admin
        public HttpClient Member { get; private set; } = null!;  // 不带令牌、来源被伪造成同事 IP

        private LibHarness(string root) => Root = root;

        public static async Task<LibHarness> StartAsync(string root)
        {
            var h = new LibHarness(root);
            var src = Directory.CreateDirectory(Path.Combine(root, "src", "部门资料")).FullName;
            var nested = Directory.CreateDirectory(Path.Combine(root, "src", "内部", "2026")).FullName;
            File.WriteAllText(Path.Combine(src, "规程.md"),
                "# 调度规程\n\n水安全与马斯京根演算。\n\n| 站点 | 警戒水位 |\n|---|---|\n| 星子站 | 19.00 |\n", Encoding.UTF8);
            // 同名文件放在不同目录：靠 doc_ref 才能区分
            File.WriteAllText(Path.Combine(nested, "规程.md"),
                "# 另一份规程\n\n水安全（2026 内部版）。\n\n| 站点 | 保证水位 |\n|---|---|\n| 星子站 | 20.50 |\n", Encoding.UTF8);

            var cfg = Cfg();
            cfg.Libraries =
            [
                new LibraryProfile
                {
                    Id = "lib1", Name = "部门资料库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(root, "data1"), SourceFolders = [Path.Combine(root, "src")],
                    Scope = ShareScope.Department
                }
            ];
            var cfgPath = Path.Combine(root, "workspace.json");
            cfg.Save(cfgPath);
            var appData = Path.Combine(root, "appdata");
            Directory.CreateDirectory(appData);
            h.Host = new LanDocRuntimeHost(cfg, cfgPath, appData);

            h.App = LibraryServerBuilder.BuildLibraryWebApp(h.Host, 0);
            // 把回环请求的「远端 IP」换成模拟的同事 IP，才能验证按 IP 认人的成员分支
            h.App.Use((ctx, next) =>
            {
                var spoof = ctx.Request.Headers["X-Test-Client-Ip"].ToString();
                if (!string.IsNullOrWhiteSpace(spoof) && IPAddress.TryParse(spoof, out var ip))
                    ctx.Connection.RemoteIpAddress = ip;
                return next();
            });
            await h.App.StartAsync();
            h.Port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;

            h.Owner = h.NewClient(admin: true);
            h.Member = h.NewClient(admin: false);

            h.Host.Coordinator.TriggerImmediateScanAll();
            h.Host.Coordinator.Start();
            for (int i = 0; i < 100; i++)
            {
                if (h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 2) break;
                await Task.Delay(120);
            }
            Assert.True(h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 2, "索引未在限时内完成");
            return h;
        }

        public HttpClient NewClient(bool admin)
        {
            var c = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{Port}")
            };
            if (admin) c.DefaultRequestHeaders.Add("X-LanDoc-Admin", Host.Identity.LocalAdminToken);
            return c;
        }

        public async ValueTask DisposeAsync()
        {
            try { Owner.Dispose(); } catch { }
            try { Member.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
        }
    }

    // ================================================================ doc_ref 基础契约

    [Fact]
    public void DocRef_Is_Stable_Opaque_And_Distinguishes_Same_File_Name_In_Different_Folders()
    {
        // v1.3.1 P1-3：doc_ref 改为每库独立密钥的 HMAC，构造实例来验证基础契约
        using var idx = new LibraryIndex(new LibraryProfile { Id = "p1", Name = "P1库", DataDir = Path.Combine(_root, "dref_a") });
        var a = idx.MakeDocRef("部门资料/规程.md");
        var b = idx.MakeDocRef("内部/2026/规程.md");
        Assert.Equal(16, a.Length);
        Assert.Matches("^[0-9a-f]{16}$", a);
        Assert.Equal(a, idx.MakeDocRef("部门资料\\规程.md"));           // 分隔符归一
        Assert.Equal(a, idx.MakeDocRef("部门资料/规程.MD"));            // 大小写归一
        Assert.NotEqual(a, b);                                                  // 同名不同目录必须能区分

        // 不泄露目录：句柄里不能出现目录名/路径分隔符的任何痕迹
        Assert.DoesNotContain("部门资料", a);
        Assert.DoesNotContain("/", a);
        Assert.DoesNotContain("规程", a);
    }

    [Fact]
    public async Task DocRef_Resolves_Back_To_The_Exact_Relative_Path()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "resolver"));
        var index = h.Host.Coordinator.GetPrimaryOrById();
        Assert.NotNull(index);

        var all = index!.Search("水安全", "", 50, includeWithdrawn: true).Results.Select(r => r.Path).ToList();
        Assert.True(all.Count >= 2, "库内文档不足：[" + string.Join(" | ", all) + "]");
        var target = all.First(p => p.Contains("内部"));
        Assert.Contains("规程", target);
        var docRef = index.MakeDocRef(target);
        Assert.Equal(target, index.ResolveDocRef(docRef));
        Assert.Null(index.ResolveDocRef("0000000000000000"));
        Assert.Null(index.ResolveDocRef("not-a-ref"));
    }

    // ================================================================ P1-9：普通成员 /api/search 分层

    [Fact]
    public async Task Plain_Member_Only_Gets_File_Name_And_DocRef_And_Dir_Filter_Is_Ignored()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "member_search"));
        h.Host.ApplyDepartmentRosterForTest(new DepartmentRosterSnapshot
        {
            Department = "ALL", RosterVersion = 1, SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), HubDeviceId = "b2",
            Members = [new DepartmentMemberAuth { Username = "同事乙", Department = "示例所", Role = UserRole.Member, StaticIps = ["10.91.250.61"] }]
        });

        h.Member.DefaultRequestHeaders.Remove("X-Test-Client-Ip");
        h.Member.DefaultRequestHeaders.Add("X-Test-Client-Ip", "10.91.250.61");
        var body = await h.Member.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全") + "&dir=" + Uri.EscapeDataString("内部"));
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("filename", doc.RootElement.GetProperty("path_mode").GetString());
        var rows = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.NotEmpty(rows);
        foreach (var row in rows)
        {
            // 只给纯文件名：不许出现任何目录前缀
            var path = row.GetProperty("path").GetString()!;
            var raw = row.GetProperty("raw_path").GetString()!;
            Assert.Equal(path, raw);
            Assert.DoesNotContain("内部", path);
            Assert.DoesNotContain("部门资料", path);
            Assert.DoesNotContain("/", path);
            Assert.Contains("规程", path);
            // 必须给可用的不透明句柄
            var docRef = row.GetProperty("doc_ref").GetString()!;
            Assert.Matches("^[0-9a-f]{16}$", docRef);
        }
        // dir= 被忽略：两份同名文档都该命中（说明没有按「内部」过滤）
        Assert.Equal(rows.Count, rows.Select(r => r.GetProperty("doc_ref").GetString()).Distinct().Count());
    }

    [Fact]
    public async Task Owner_And_Admin_Get_Full_Paths_And_Dir_Filter_Still_Works()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "owner_search"));
        var body = await h.Owner.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全"));
        using var doc = JsonDocument.Parse(body);
        var rows = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.NotEmpty(rows);
        Assert.All(rows, r => Assert.Contains("/", r.GetProperty("path").GetString()!));
        Assert.All(rows, r => Assert.NotNull(r.GetProperty("doc_ref").GetString()));

        // 库主用 dir= 过滤（自己的目录结构）：只留嵌套目录里的那一份
        var nestedDir = rows.Select(r => r.GetProperty("raw_path").GetString()!)
            .First(p => p.Contains("内部"))
            .Split('/').Reverse().Skip(1).Reverse().ToArray();
        var dirArg = string.Join('/', nestedDir);
        var filtered = await h.Owner.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全") + "&dir=" + Uri.EscapeDataString(dirArg));
        using var fdoc = JsonDocument.Parse(filtered);
        var frows = fdoc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.Single(frows);
        Assert.Contains("内部", frows[0].GetProperty("raw_path").GetString()!);
    }

    [Fact]
    public async Task Plain_Member_Tree_And_List_Are_403_But_Owner_Is_Not()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "tree403"));
        h.Host.ApplyDepartmentRosterForTest(new DepartmentRosterSnapshot
        {
            Department = "ALL", RosterVersion = 1, SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), HubDeviceId = "b2",
            Members = [new DepartmentMemberAuth { Username = "同事丙", Department = "示例所", Role = UserRole.Member, StaticIps = ["10.91.250.62"] }]
        });
        h.Member.DefaultRequestHeaders.Add("X-Test-Client-Ip", "10.91.250.62");

        foreach (var path in new[] { "/api/tree", "/api/list", "/api/recent" })
        {
            var resp = await h.Member.GetAsync(path);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            var payload = await resp.Content.ReadAsStringAsync();
            Assert.Contains("普通成员仅支持关键词检索", payload);
            Assert.DoesNotContain("部门资料", payload);      // 403 正文里也不能顺带泄露目录名
        }

        Assert.Equal(HttpStatusCode.OK, (await h.Owner.GetAsync("/api/tree")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await h.Owner.GetAsync("/api/list")).StatusCode);
    }

    [Fact]
    public async Task Plain_Member_Can_Fetch_Tables_By_DocRef_For_The_Right_Same_Name_File()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "tables_docref"));
        h.Host.ApplyDepartmentRosterForTest(new DepartmentRosterSnapshot
        {
            Department = "ALL", RosterVersion = 1, SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), HubDeviceId = "b2",
            Members = [new DepartmentMemberAuth { Username = "同事丁", Department = "示例所", Role = UserRole.Member, StaticIps = ["10.91.250.63"] }]
        });
        h.Member.DefaultRequestHeaders.Add("X-Test-Client-Ip", "10.91.250.63");

        var body = await h.Member.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全"));
        using var doc = JsonDocument.Parse(body);
        var refs = doc.RootElement.GetProperty("results").EnumerateArray()
            .Select(r => r.GetProperty("doc_ref").GetString()!)
            .Distinct().ToList();
        Assert.Equal(2, refs.Count);   // 两份同名文件 → 两个句柄

        var seenTables = new List<string>();
        foreach (var target in refs)
        {
            var resp = await h.Member.GetAsync("/api/tables?doc_ref=" + target);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using var tdoc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            var returnedPath = tdoc.RootElement.GetProperty("path").GetString()!;
            Assert.DoesNotContain("/", returnedPath);        // 依旧只回纯文件名
            Assert.Contains("规程", returnedPath);
            Assert.Equal(target, tdoc.RootElement.GetProperty("doc_ref").GetString());
            var markdown = string.Concat(tdoc.RootElement.GetProperty("tables").EnumerateArray()
                .Select(t => t.GetProperty("markdown").GetString() ?? ""));
            Assert.NotEmpty(markdown);
            Assert.DoesNotContain("内部", markdown.Length > 0 ? tdoc.RootElement.GetProperty("path").GetString()! : "");
            seenTables.Add(markdown);
        }
        // 两份文件内容不同 → 靠 doc_ref 精确命中，没有都拿回同一份
        Assert.Equal(2, seenTables.Distinct().Count());

        // 未知句柄 → 404，不会回退成「按文件名猜」
        Assert.Equal(HttpStatusCode.NotFound, (await h.Member.GetAsync("/api/tables?doc_ref=0000000000000000")).StatusCode);
    }

    // ================================================================ P1-7：联合检索脱敏

    /// <summary>在本机库服务上注入一个「同事库」，验证联合检索响应的脱敏规则。</summary>
    private static void InjectPeerLibrary(LanDocRuntimeHost host, string ip, int port, string owner, string libName)
    {
        var peer = new DiscoveredLibraryDto(
            Key: $"{ip}:{port}", OwnerName: owner, LibName: libName, Ip: ip, Port: port, DocCount: 3,
            Version: AppConstants.Version, LastSeen: DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), AgeSeconds: 1,
            Online: true, Url: $"http://{ip}:{port}/", Source: "registry", IsSelf: false,
            Department: "示例所", Scope: "Department", Verified: true);
        host.Federation.SetLibraryOverrideForTest([peer]);
    }

    [Fact]
    public async Task Federated_Search_Never_Leaks_Peer_Ip_Or_Raw_LibKey_To_Plain_Members()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "fed_mask"));
        InjectPeerLibrary(h.Host, "10.91.250.199", 8766, "同事戊", "同事戊的资料库");
        h.Host.ApplyDepartmentRosterForTest(new DepartmentRosterSnapshot
        {
            Department = "ALL", RosterVersion = 1, SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), HubDeviceId = "b2",
            Members = [new DepartmentMemberAuth { Username = "同事己", Department = "示例所", Role = UserRole.Member, StaticIps = ["10.91.250.64"] }]
        });
        h.Member.DefaultRequestHeaders.Add("X-Test-Client-Ip", "10.91.250.64");

        // 普通成员：联合检索只查本机可读库（isOwner=false），响应的原始 libKey 必须是脱敏后的
        var body = await h.Member.GetStringAsync("/api/v2/federated/search?q=" + Uri.EscapeDataString("水安全"));
        Assert.DoesNotContain("10.91.250.199", body);
        using var doc = JsonDocument.Parse(body);
        foreach (var hit in doc.RootElement.GetProperty("results").EnumerateArray())
        {
            Assert.DoesNotContain("10.91.250.199", hit.GetProperty("libKey").GetString()!);
            if (hit.TryGetProperty("duplicateSources", out var sources) && sources.ValueKind == JsonValueKind.Array)
            {
                foreach (var src in sources.EnumerateArray())
                    Assert.DoesNotContain("10.91.250.199", src.GetProperty("libKey").GetString() ?? "");
            }
        }

        // 库主（非管理员）：顶层脱敏 + DuplicateSources 也必须脱敏 + 路径只留文件名
        h.Host.CurrentUserAdminOverrideForTest = false;
        var ownerBody = await h.Owner.GetStringAsync("/api/v2/federated/search?q=" + Uri.EscapeDataString("水安全"));
        Assert.DoesNotContain("10.91.250.199", ownerBody);
        using var odoc = JsonDocument.Parse(ownerBody);
        foreach (var hit in odoc.RootElement.GetProperty("results").EnumerateArray())
        {
            if (hit.GetProperty("isSelf").GetBoolean()) continue;    // 自己的库不属于脱敏范围
            Assert.Equal("", hit.GetProperty("libUrl").GetString());
            Assert.StartsWith("lib-", hit.GetProperty("libKey").GetString()!);
            Assert.Equal(JsonValueKind.Null, hit.GetProperty("rawPath").ValueKind);
            Assert.DoesNotContain("/", hit.GetProperty("path").GetString()!);          // 只有纯文件名
            if (hit.TryGetProperty("duplicateSources", out var sources) && sources.ValueKind == JsonValueKind.Array)
            {
                foreach (var src in sources.EnumerateArray())
                {
                    Assert.StartsWith("lib-", src.GetProperty("libKey").GetString()!);
                    Assert.DoesNotContain("/", src.GetProperty("path").GetString() ?? "");   // 只有纯文件名
                }
            }
        }
    }

    [Fact]
    public void MaskPeerHits_Scrubs_Url_Key_Path_And_DuplicateSources()
    {
        var peer = new FederatedHitDto(
            LibOwner: "同事戊", LibName: "同事戊的资料库", LibUrl: "http://10.91.250.199:8766/", LibDocCount: 3,
            Title: "规程", Path: "内部/2026/规程.md", Ext: "md", Snippet: "水安全", Snippets: ["水安全"],
            TableCount: 1, RawScore: -1, NormalizedRank: 1, DuplicateLocations: ["同事戊:内部/2026/规程.md"],
            LibKey: "10.91.250.199:8766", LibId: "lib-1", RawPath: "内部/2026/规程.md", IsSelf: false,
            DuplicateSources:
            [
                new FederatedHitSource("同事戊", "同事戊的资料库", "10.91.250.199:8766", "lib-1", "内部/2026/规程.md", "内部/2026/规程.md", 1),
                new FederatedHitSource("同事壬", "同事壬的资料库", "10.91.250.200:8766", "lib-2", "别的目录/规程.md", "别的目录/规程.md", 2),
            ],
            DocRef: "0123456789abcdef");

        var masked = LibraryServerBuilder.MaskPeerHits([peer]).Single();
        var json = JsonSerializer.Serialize(masked);
        Assert.DoesNotContain("10.91.250", json);                 // 两个同事的 IP 都不能出现
        Assert.DoesNotContain("内部/2026", json);                  // 目录结构也不能出现
        Assert.DoesNotContain("别的目录", json);
        Assert.Equal("规程.md", masked.Path);
        Assert.Null(masked.RawPath);
        Assert.Equal(PeerAuthService.MakePublicLibKey("10.91.250.199:8766"), masked.LibKey);
        Assert.Equal("0123456789abcdef", masked.DocRef);          // 句柄要保留，否则普通成员取不了表
        Assert.Equal(2, masked.DuplicateSources!.Count);
        Assert.Equal("规程.md", masked.DuplicateSources[0].Path);
        Assert.Equal("规程.md", masked.DuplicateSources[1].Path);
        Assert.All(masked.DuplicateSources, s => Assert.Single(s.LibKey, '-'));
    }

    // ================================================================ P1-8：MCP

    private static async Task<JsonDocument> McpCall(HttpClient client, string tool, object arguments)
    {
        var resp = await client.PostAsJsonAsync("/mcp", new
        {
            jsonrpc = "2.0",
            id = 1,
            method = "tools/call",
            @params = new { name = tool, arguments }
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Mcp_Hides_Peer_Urls_And_Demotes_Paths_For_Plain_Members()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "mcp_mask"));
        InjectPeerLibrary(h.Host, "10.91.250.198", 8766, "同事庚", "同事庚的资料库");
        h.Host.ApplyDepartmentRosterForTest(new DepartmentRosterSnapshot
        {
            Department = "ALL", RosterVersion = 1, SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), HubDeviceId = "b2",
            Members = [new DepartmentMemberAuth { Username = "同事辛", Department = "示例所", Role = UserRole.Member, StaticIps = ["10.91.250.66"] }]
        });
        h.Member.DefaultRequestHeaders.Add("X-Test-Client-Ip", "10.91.250.66");

        using var libsDoc = await McpCall(h.Member, "list_accessible_libraries", new { });
        var libsText = libsDoc.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.DoesNotContain("10.91.250.198", libsText);

        using var searchDoc = await McpCall(h.Member, "search_lan_knowledge", new { query = "水安全", scope = "local" });
        var text = searchDoc.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.Contains("doc_ref", text);
        Assert.DoesNotContain("内部/2026/规程.md", text);      // 普通成员看不到目录
        Assert.Contains("规程.md", text);                      // 但能看到纯文件名
        Assert.DoesNotContain("10.91.250.198", text);

        // 库主（管理员身份由 X-LanDoc-Admin 决定）照常能看完整路径
        using var ownerDoc = await McpCall(h.Owner, "search_lan_knowledge", new { query = "水安全", scope = "local" });
        var ownerText = ownerDoc.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.Contains("内部/2026/规程.md", ownerText);
    }

    [Fact]
    public async Task Mcp_NonString_Arguments_Yield_JsonRpc_Error_Not_Http_500()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "mcp_types"));
        // query 是数字 → 规范 JSON-RPC 结果（工具文本里说清类型不对），绝不能 500
        var resp = await h.Owner.PostAsJsonAsync("/mcp", new
        {
            jsonrpc = "2.0", id = 7, method = "tools/call",
            @params = new { name = "search_lan_knowledge", arguments = new { query = 12345 } }
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var text = doc.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.Contains("必须是字符串", text);

        // scope 是数组、owner 是对象：同样不能 500
        foreach (var bad in new object[]
                 {
                     new { query = "水安全", scope = new[] { "local" } },
                     new { query = "水安全", owner = new { name = "x" } },
                 })
        {
            var r = await h.Owner.PostAsJsonAsync("/mcp", new
            {
                jsonrpc = "2.0", id = 8, method = "tools/call",
                @params = new { name = "search_lan_knowledge", arguments = bad }
            });
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        }

        // get_document_tables 的 doc_ref 给成数字也不能 500
        var r2 = await h.Owner.PostAsJsonAsync("/mcp", new
        {
            jsonrpc = "2.0", id = 9, method = "tools/call",
            @params = new { name = "get_document_tables", arguments = new { doc_ref = 42 } }
        });
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
    }

    [Fact]
    public async Task Mcp_Local_Scope_Honours_Owner_Filter()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "mcp_owner"));
        using var hitDoc = await McpCall(h.Owner, "search_lan_knowledge", new { query = "水安全", scope = "local", owner = "部门资料库" });
        var hit = hitDoc.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.Contains("规程.md", hit);

        using var missDoc = await McpCall(h.Owner, "search_lan_knowledge", new { query = "水安全", scope = "local", owner = "不存在的库" });
        var miss = missDoc.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.Contains("未命中", miss);
    }

    // ================================================================ 中心：纯 Skill 只读凭据

    private static WorkspaceConfig HubCfg() => Cfg("超管甲");

    private RegistryHubStore NewHub(string name, NodeIdentityStore? identity = null)
        => new(Path.Combine(_root, name), identity ?? NodeIdentityStore.LoadOrCreate(Path.Combine(_root, name + "_id")),
            () => HubCfg()) { SelfOwnerName = "超管甲" };

    [Fact]
    public void ActivationCode_Issues_A_ReadOnly_Token_That_Can_Be_Revoked()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "skill_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "skill_hub"), hubId, () => HubCfg());
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);
        Assert.True(store.UpsertUser("同事壬", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);

        var (_, _, code) = store.CreateActivationCode("同事壬", UserRole.SuperAdmin);
        Assert.NotNull(code);

        // 错误激活码 → 拒绝
        var bad = store.BindSkillToken("10.91.250.1", "同事壬", "000000", "测试机");
        Assert.False(bad.Ok);

        var bound = store.BindSkillToken("10.91.250.1", "同事壬", code!.Code, "测试机");
        Assert.True(bound.Ok, bound.Error);
        Assert.Equal("同事壬", bound.Username);
        Assert.Equal(64, bound.SkillToken.Length);                       // 32 字节 → 64 位十六进制

        // 服务端只存哈希：users.json 里绝不能出现明文令牌
        var usersJson = File.ReadAllText(store.UsersFilePath);
        Assert.DoesNotContain(bound.SkillToken, usersJson);
        Assert.Contains(NodeIdentityStore.Sha256Hex(bound.SkillToken), usersJson);

        var device = store.ListUsers().First(u => u.Username == "同事壬").BoundDevices
            .First(d => d.BoundSource == RegistryHubStore.SkillBoundSource);
        Assert.Equal("", device.PublicKeyPem);                            // 不是签名设备
        Assert.Equal(RegistryHubStore.SkillBoundSource, device.BoundSource);

        // 令牌可用
        var ok = store.ValidateSkillToken(bound.SkillToken);
        Assert.True(ok.Ok);
        Assert.Equal("同事壬", ok.Username);

        // 激活码一次性：同一个码不能再换第二把
        Assert.False(store.BindSkillToken("10.91.250.1", "同事壬", code.Code, "测试机2").Ok);

        // 管理员在「撤销设备」里删掉这条 → 立刻失效
        Assert.True(store.RevokeUserDevice("同事壬", device.DeviceId, UserRole.SuperAdmin).Ok);
        Assert.False(store.ValidateSkillToken(bound.SkillToken).Ok);
        Assert.False(store.ResolveMemberByStaticIp("10.91.250.1").Ok);     // 他本来也没登记固定 IP
    }

    [Fact]
    public void Whoami_Resolves_Unique_Static_Ip_And_Flags_Ambiguity()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "who_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "who_hub"), hubId, () => HubCfg());
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);
        Assert.True(store.UpsertUser("同事癸", "示例所", UserRole.Member, ["10.91.250.70"], actorRole: UserRole.SuperAdmin).Ok);

        var unique = store.ResolveMemberByStaticIp("10.91.250.70");
        Assert.True(unique.Ok);
        Assert.Equal("同事癸", unique.Username);

        // 同一个 IP 登记了两个人 → 必须报 ambiguous，绝不随便挑一个
        Assert.True(store.UpsertUser("同事子", "示例所", UserRole.Member, ["10.91.250.70"], actorRole: UserRole.SuperAdmin).Ok);
        var ambiguous = store.ResolveMemberByStaticIp("10.91.250.70");
        Assert.False(ambiguous.Ok);
        Assert.True(ambiguous.Ambiguous);
        Assert.Contains("同事癸", ambiguous.Candidates);
        Assert.Contains("同事子", ambiguous.Candidates);

        // 未登记的 IP → 认不出（不猜）
        Assert.False(store.ResolveMemberByStaticIp("10.91.250.71").Ok);
        // 回环一律不按 IP 认人（本机工作台走令牌，不走固定 IP）
        Assert.False(store.ResolveMemberByStaticIp("127.0.0.1").Ok);
    }

    [Fact]
    public void Skill_Library_List_Exposes_No_Ip_Port_Or_Url()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_libs_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_libs"), hubId, () => HubCfg());
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);

        // 花名册非空时登记要证明身份 → 用中心自己的工作台身份（回环 + 本机令牌）登记
        var adminHeaders = new Dictionary<string, string> { ["X-LanDoc-Admin"] = hubId.LocalAdminToken };
        store.Register("127.0.0.1", JsonDocument.Parse(
            """{"name":"超管甲","port":8766,"lib_name":"超管甲的资料库","scope":"Department"}""").RootElement,
            adminHeaders, "POST", "/register");

        var libs = store.GetOnlineLibrariesForSkill();
        Assert.NotEmpty(libs);
        foreach (var lib in libs)
        {
            Assert.False(lib.ContainsKey("ip"));
            Assert.False(lib.ContainsKey("port"));
            Assert.False(lib.ContainsKey("url"));
            Assert.StartsWith("lib-", (string)lib["lib_key"]);
            Assert.False(string.IsNullOrWhiteSpace((string)lib["name"]));
        }
        // 序列化后也不许出现内网地址
        var json = JsonSerializer.Serialize(libs);
        Assert.DoesNotContain("127.0.0.1", json);
        Assert.DoesNotContain("10.91.250", json);
    }

    [Fact]
    public void Skill_Library_List_Skips_LocalOnly_And_Unverified_Bridged_Entries()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_scope_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_scope"), hubId, () => HubCfg());
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var merged = store.MergePeerHubLibraries(
        [
            new RegisteredLibraryEntry { Key = "10.91.250.201:8766", Name = "同事丑", Ip = "10.91.250.201", Port = 8766,
                LibName = "部门库", DocCount = 5, Scope = "Department", LastSeenUnix = now, Verified = true, BridgedFromPeer = true },
            new RegisteredLibraryEntry { Key = "10.91.250.202:8766", Name = "同事寅", Ip = "10.91.250.202", Port = 8766,
                LibName = "自用库", DocCount = 5, Scope = "LocalOnly", LastSeenUnix = now, Verified = true, BridgedFromPeer = true },
            new RegisteredLibraryEntry { Key = "10.91.250.203:8766", Name = "冒充者", Ip = "10.91.250.203", Port = 8766,
                LibName = "伪造库", DocCount = 9, Scope = "Department", LastSeenUnix = now, Verified = false, BridgedFromPeer = true },
        ], allowedCidrs: ["10.91.0.0/16"]);

        Assert.True(merged >= 1);
        var libs = store.GetOnlineLibrariesForSkill();
        var names = libs.Select(l => (string)l["name"]).ToList();
        Assert.Contains("同事丑", names);
        Assert.DoesNotContain("同事寅", names);       // LocalOnly 不进 Skill 名单
        Assert.DoesNotContain("冒充者", names);       // 未验签的桥接条目不进名单
        Assert.Equal(names.Count, libs.Select(l => (string)l["lib_key"]).Distinct().Count());
    }

    // ================================================================ 角色透传 + IsAdmin 判定

    [Fact]
    public void Department_Roster_Carries_Role_And_Device_Signature_Decides_IsAdmin()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "role_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "role_hub"), hubId, () => HubCfg());
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);
        Assert.True(store.UpsertUser("管理员乙", "示例所", UserRole.Admin, ["10.91.250.80"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("成员丙", "示例所", UserRole.Member, ["10.91.250.81"], actorRole: UserRole.SuperAdmin).Ok);

        var snap = store.GetDepartmentRosterForUser("超管甲");
        Assert.NotNull(snap);
        Assert.Equal(UserRole.Admin, snap!.Members.First(m => m.Username == "管理员乙").Role);
        Assert.Equal(UserRole.Member, snap.Members.First(m => m.Username == "成员丙").Role);

        // 库端：设备签名 + 花名册角色=Admin → IsAdmin；固定 IP 一律 IsAdmin=false
        var cfg = Cfg("库主丁");
        using var fence = new IntranetFenceService(() => cfg);
        var peers = new List<AuthorizedPeer>
        {
            new() { Name = "管理员乙", Department = "示例所", Role = UserRole.Admin,
                    StaticIps = ["10.91.250.80"],
                    BoundDevices = [new BoundDevice { DeviceId = "dev-b", PublicKeyPem = "placeholder" }] },
            new() { Name = "成员丙", Department = "示例所", Role = UserRole.Member, StaticIps = ["10.91.250.81"] },
        };
        var auth = new PeerAuthService(() => cfg, fence, NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "lib_id")),
            () => false, () => false, () => peers);

        var staticIpDec = auth.Authorize("10.91.250.80", "GET", "/api/search?q=a", null, null, null, null);
        Assert.True(staticIpDec.Allowed);
        Assert.False(staticIpDec.IsAdmin);                  // 固定 IP 拿不到私钥 → 绝不给管理员
        Assert.False(staticIpDec.CanBrowsePaths);

        var memberDec = auth.Authorize("10.91.250.81", "GET", "/api/search?q=a", null, null, null, null);
        Assert.True(memberDec.Allowed);
        Assert.False(memberDec.IsAdmin);
    }

    [Fact]
    public void Owner_Decision_Is_Always_Admin_And_Member_Roster_Is_Minimal_By_Default()
    {
        // 老中心不下发 Role → 反序列化默认 Member（最小权限，不会被误升成管理员）
        var snap = JsonSerializer.Deserialize<DepartmentRosterSnapshot>(
            """{"department":"ALL","rosterVersion":1,"members":[{"username":"甲","department":"示例所","staticIps":["10.91.250.90"]}]}""",
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        Assert.NotNull(snap);
        Assert.Equal(UserRole.Member, snap!.Members[0].Role);

        var cfg = Cfg();
        using var fence = new IntranetFenceService(() => cfg);
        var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "owner_id"));
        var auth = new PeerAuthService(() => cfg, fence, identity, () => true, () => false, () => []);
        var ownerDec = auth.Authorize("127.0.0.1", "GET", "/api/search?q=a", null, identity.LocalAdminToken, null, null);
        Assert.True(ownerDec.IsOwner);
        Assert.True(ownerDec.IsAdmin);
        Assert.True(ownerDec.CanBrowsePaths);
    }
}
