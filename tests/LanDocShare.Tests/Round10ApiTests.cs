using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第十轮 api 分支回归：库服务 HTTP 入口加固（Host/Origin/令牌）、审计补全与节流、open-local 路径限制、
/// session 匿名收敛、Content-Type、UNC 变体、health pid、多库审计翻页、更新清单 flavor。
/// 宿主写法照搬审查 PoC 的 LibraryHarness：真实 BuildLibraryWebApp + 仅回环中间件 + 随机端口 + 临时目录，
/// 不走 LanDocRuntimeHost.StartAsync()（避免绑定默认 UDP 发现端口），不出站流量。
/// </summary>
public sealed class Round10ApiTests
{
    private const string LibAId = "libA";
    private const string LibAName = "库A-部门共享";
    private const string LibBId = "libB";
    private const string LibBName = "库B-仅本机";

    private static T InvokeStatic<T>(string typeName, string method, params object?[] args)
    {
        var t = typeof(LibraryServerBuilder).Assembly.GetType(typeName)!;
        var m = t.GetMethod(method, BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static)!;
        return (T)m.Invoke(null, args)!;
    }

    private static void ClearDeniedBuckets()
    {
        var t = typeof(LibraryServerBuilder);
        var f = t.GetField("DeniedAuditBuckets", BindingFlags.NonPublic | BindingFlags.Static)!;
        ((System.Collections.Concurrent.ConcurrentDictionary<string, (int, long)>)f.GetValue(null)!).Clear();
    }

    // ------------------------------------------------------------------ 宿主

    private sealed class Harness : IAsyncDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), $"landoc_r10api_{Guid.NewGuid():N}");
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }
        public WorkspaceConfig Config { get; private set; } = null!;
        public string SrcA { get; private set; } = "";
        public string SrcB { get; private set; } = "";

        public static async Task<Harness> StartAsync()
        {
            var h = new Harness();
            try
            {
                Environment.SetEnvironmentVariable("LANDOC_SHARE_CERT_PATH", null);
                Environment.SetEnvironmentVariable("LANDOC_HUB_CERT_PATH", null);
                Directory.CreateDirectory(h.Root);
                h.SrcA = Directory.CreateDirectory(Path.Combine(h.Root, "srcA", "部门资料")).FullName;
                h.SrcB = Directory.CreateDirectory(Path.Combine(h.Root, "srcB", "私人笔记")).FullName;
                File.WriteAllText(Path.Combine(h.SrcA, "部门资料-甲.md"),
                    "# 部门资料甲\n\n本资料为测试假数据。\n\n## 机密暗号一\n暗号-ALPHA-001（代号 ALPHA001）\n\n## 机密暗号三\n暗号-CHARLIE-003（代号 CHARLIE003）\n\n| 站点 | 警戒水位 |\n|---|---|\n| 星子站 | 19.00 |\n", Encoding.UTF8);
                File.WriteAllText(Path.Combine(h.SrcB, "私人笔记-乙.md"),
                    "# 私人笔记乙\n\n仅本机自用，不该被任何无令牌请求检索到。\n\n## 机密暗号二\n暗号-BRAVO-002（代号 BRAVO002）\n", Encoding.UTF8);

                var cfg = new WorkspaceConfig
                {
                    OwnerName = "库主丁",
                    Department = "审查测试所",
                    RegistryUrl = "",
                    BackupRegistryUrls = [],
                    EnableLanDiscovery = false,
                    EnableHubServer = false,
                    Paused = false,
                    StrictStaticIpOnly = false,
                    DefaultScope = ShareScope.Department,
                    AllowedPeers = [new AuthorizedPeer { Name = "同事戊", Department = "审查测试所", StaticIps = ["10.91.249.77"] }],
                    Fence = new IntranetFenceConfig
                    {
                        EnforceIntranetOnly = false,
                        RequireAnchorProbe = false,
                        IntranetProbeTargets = [],
                        AllowedIntranetCidrs = ["10.91.0.0/16"],
                        DeniedCidrs = []
                    },
                    Libraries =
                    [
                        new LibraryProfile
                        {
                            Id = LibAId, Name = LibAName, Mode = LibraryMode.SourceFolders,
                            DataDir = Path.Combine(h.Root, "dataA"), SourceFolders = [Path.Combine(h.Root, "srcA")],
                            Scope = ShareScope.Department
                        },
                        new LibraryProfile
                        {
                            Id = LibBId, Name = LibBName, Mode = LibraryMode.SourceFolders,
                            DataDir = Path.Combine(h.Root, "dataB"), SourceFolders = [Path.Combine(h.Root, "srcB")],
                            Scope = ShareScope.LocalOnly
                        }
                    ]
                };
                var cfgPath = Path.Combine(h.Root, "workspace.json");
                cfg.Save(cfgPath);
                h.Config = cfg;
                var appData = Path.Combine(h.Root, "appdata");
                new DepartmentRosterSnapshot
                {
                    Department = "ALL", RosterVersion = 1, SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), HubDeviceId = "r10",
                    Members = [new DepartmentMemberAuth { Username = "同事戊", Department = "审查测试所", StaticIps = ["10.91.249.77"], BoundDevices = [] }]
                }.Save(appData);
                h.Host = new LanDocRuntimeHost(cfg, cfgPath, appData);
                h.Host.ClampMemberShareScopes();

                h.App = LibraryServerBuilder.BuildLibraryWebApp(h.Host, 0);
                h.App.Use((ctx, next) =>
                {
                    var ip = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "");
                    if (ip is not ("127.0.0.1" or "::1"))
                    {
                        ctx.Response.StatusCode = 403;
                        return ctx.Response.WriteAsync("r10 harness: loopback only");
                    }
                    return next();
                });
                await h.App.StartAsync();
                h.Port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;

                h.Host.Coordinator.TriggerImmediateScanAll();
                h.Host.Coordinator.Start();
                for (int i = 0; i < 100; i++)
                {
                    if (h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 2) break;
                    await Task.Delay(150);
                }
                Assert.True(h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 2, "索引未在限时内完成");
                return h;
            }
            catch
            {
                await h.DisposeAsync();
                throw;
            }
        }

        public HttpClient NewClient(bool withToken = false)
        {
            var c = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{Port}")
            };
            if (withToken) c.DefaultRequestHeaders.Add("X-LanDoc-Admin", Host.Identity.LocalAdminToken);
            return c;
        }

        /// <summary>主库（libA）的 JSONL 访问日志：RecordAudit 先写 JSONL 再写 SQLite，这里读原始记录绕开 QueryAudit 的 api 过滤。</summary>
        public List<JsonElement> ReadAccessLog()
        {
            var dir = Path.Combine(Config.Libraries[0].DataDir, "logs");
            if (!Directory.Exists(dir)) return [];
            var list = new List<JsonElement>();
            using var doc = JsonDocument.Parse("[" + string.Join(",", Directory.GetFiles(dir, "access_log-*.jsonl")
                .SelectMany(File.ReadAllLines).Where(l => l.Trim().Length > 0)) + "]");
            list.AddRange(doc.RootElement.EnumerateArray().Select(e => e.Clone()));   // Clone：JsonDocument 在方法返回时即释放
            return list;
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

    // ------------------------------------------------------------------ T1：Host / Origin / 令牌

    [Fact]
    public void Host_Check_Only_Allows_Ip_Literal_Or_Localhost()
    {
        Assert.True(LibraryServerBuilder.IsAllowedRequestHost("127.0.0.1"));
        Assert.True(LibraryServerBuilder.IsAllowedRequestHost("localhost"));
        Assert.True(LibraryServerBuilder.IsAllowedRequestHost("LOCALHOST"));
        Assert.True(LibraryServerBuilder.IsAllowedRequestHost("[::1]"));
        Assert.True(LibraryServerBuilder.IsAllowedRequestHost("10.91.249.206"));
        Assert.False(LibraryServerBuilder.IsAllowedRequestHost("evil.example"));
        Assert.False(LibraryServerBuilder.IsAllowedRequestHost("desktop-abc.corp.local"));
        Assert.False(LibraryServerBuilder.IsAllowedRequestHost(""));
        Assert.False(LibraryServerBuilder.IsAllowedRequestHost(null));
        // Origin 判定
        Assert.True(LibraryServerBuilder.IsAllowedLoopbackOrigin(null));
        Assert.True(LibraryServerBuilder.IsAllowedLoopbackOrigin(""));
        Assert.True(LibraryServerBuilder.IsAllowedLoopbackOrigin("http://127.0.0.1:8765"));
        Assert.True(LibraryServerBuilder.IsAllowedLoopbackOrigin("http://localhost:8765"));
        Assert.True(LibraryServerBuilder.IsAllowedLoopbackOrigin("http://[::1]:8765"));
        Assert.False(LibraryServerBuilder.IsAllowedLoopbackOrigin("http://evil.example:8766"));
        Assert.False(LibraryServerBuilder.IsAllowedLoopbackOrigin("null"));
        Assert.False(LibraryServerBuilder.IsAllowedLoopbackOrigin("ftp://127.0.0.1"));
    }

    [Fact]
    public async Task T1_Rebinding_Host_Or_Foreign_Origin_Is_Rejected_At_Http_Level()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();

        // DNS Rebinding：攻击者域名作为 Host（即便是库主的回环、带着正确令牌）→ 403
        using var evil = h.NewClient(withToken: true);
        evil.DefaultRequestHeaders.Host = $"evil.example:{h.Port}";
        var r = await evil.GetAsync("/api/search?q=ALPHA001&limit=5");
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        Assert.Contains("host not allowed", await r.Content.ReadAsStringAsync());

        // 主机名形式（非 IP、非 localhost）同样拒绝
        evil.DefaultRequestHeaders.Host = $"desktop-abc:{h.Port}";
        Assert.Equal(HttpStatusCode.Forbidden, (await evil.GetAsync("/api/info")).StatusCode);

        // 合法 Host + 攻击者 Origin → 403 origin not allowed（即便带正确令牌）
        using var foreign = h.NewClient(withToken: true);
        foreign.DefaultRequestHeaders.Add("Origin", "http://evil.example");
        var fo = await foreign.GetAsync("/api/search?q=ALPHA001&limit=5");
        Assert.Equal(HttpStatusCode.Forbidden, fo.StatusCode);
        Assert.Contains("origin not allowed", await fo.Content.ReadAsStringAsync());

        // 合法 Host + 回环 Origin（WebView2 工作台 POST 时的形态）→ 正常
        using var same = h.NewClient(withToken: true);
        same.DefaultRequestHeaders.Add("Origin", $"http://127.0.0.1:{h.Port}");
        Assert.Equal(HttpStatusCode.OK, (await same.GetAsync("/api/search?q=ALPHA001&limit=5")).StatusCode);

        // 非 IP 字面量 Host 对任何路径都拒绝（含 SPA 回退）
        evil.DefaultRequestHeaders.Host = $"evil.example:{h.Port}";
        Assert.Equal(HttpStatusCode.Forbidden, (await evil.GetAsync("/")).StatusCode);
    }

    [Fact]
    public async Task T1_Loopback_Without_Token_Is_Not_Owner_And_Cannot_Read_LocalOnly()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();

        // 对照：花名册内合法同事（10.91.249.77）方法级鉴权照旧放行，但读不到 LocalOnly 库 B
        var member = h.Host.Auth.Authorize("10.91.249.77", "GET", "/api/search?q=BRAVO002", "", null, null, null);
        Assert.True(member.Allowed);
        Assert.False(member.IsOwner);
        Assert.Equal("DeptStaticIp", member.AuthMethod);
        Assert.False(h.Host.Auth.Authorize("10.91.249.77", "GET", "/api/search?q=BRAVO002", "", null, null, null, h.Config.Libraries[1]).Allowed);
        // 对照：未登记 IP 仍被拒
        Assert.False(h.Host.Auth.Authorize("10.91.249.200", "GET", "/api/search?q=x", "", null, null, null).Allowed);

        // 回环 + 无令牌 → 403，且不是 Owner
        using var anon = h.NewClient();
        var a = await anon.GetAsync("/api/search?q=BRAVO002&limit=10");
        Assert.Equal(HttpStatusCode.Forbidden, a.StatusCode);
        Assert.Contains("admin token", await a.Content.ReadAsStringAsync());
        // 回环 + 错误令牌 → 403
        using var wrong = h.NewClient();
        wrong.DefaultRequestHeaders.Add("X-LanDoc-Admin", "not-the-token");
        Assert.Equal(HttpStatusCode.Forbidden, (await wrong.GetAsync("/api/search?q=BRAVO002&limit=10")).StatusCode);
        // 回环 + 超长令牌 → 视为无效
        using var tooLong = h.NewClient();
        tooLong.DefaultRequestHeaders.Add("X-LanDoc-Admin", new string('x', 200));
        Assert.Equal(HttpStatusCode.Forbidden, (await tooLong.GetAsync("/api/search?q=BRAVO002&limit=10")).StatusCode);

        // 回环 + 正确令牌（头）→ 200 且是 Owner：能搜到 LocalOnly 库 B
        using var owner = h.NewClient(withToken: true);
        var o = await owner.GetAsync("/api/search?q=BRAVO002&limit=10");
        Assert.Equal(HttpStatusCode.OK, o.StatusCode);
        using var doc = JsonDocument.Parse(await o.Content.ReadAsStringAsync());
        var hits = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.Contains(hits, x => x.GetProperty("lib_name").GetString() == LibBName);
        var sess = JsonDocument.Parse(await owner.GetStringAsync("/api/v2/session")).RootElement;
        Assert.True(sess.GetProperty("isOwnerWorkbench").GetBoolean());
        Assert.True(sess.GetProperty("isAuthorized").GetBoolean());
        Assert.Equal("Owner", sess.GetProperty("authMethod").GetString());

        // 回环 + 令牌走 admin_token 查询参数（旧工作台链接兼容）→ 也能当 Owner
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync($"/api/search?q=BRAVO002&limit=10&admin_token={Uri.EscapeDataString(h.Host.Identity.LocalAdminToken)}")).StatusCode);
    }

    // ------------------------------------------------------------------ B-5：session 匿名最小字段集

    [Fact]
    public async Task B5_Session_Anonymous_Returns_Minimal_Fields_Only()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();
        using var anon = h.NewClient();
        using var doc = JsonDocument.Parse(await anon.GetStringAsync("/api/v2/session"));
        var root = doc.RootElement;
        var names = root.EnumerateObject().Select(p => p.Name).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(new HashSet<string>(StringComparer.Ordinal) { "requiresLogin", "viewerName", "serverVersion", "version", "strictStaticIpOnly", "pairingRetired" }, names);
        Assert.Equal("", root.GetProperty("viewerName").GetString());
        Assert.True(root.GetProperty("pairingRetired").GetBoolean());

        // Owner / 已登录：完整字段照旧
        using var owner = h.NewClient(withToken: true);
        using var full = JsonDocument.Parse(await owner.GetStringAsync("/api/v2/session"));
        Assert.True(full.RootElement.TryGetProperty("ownerName", out _));
        Assert.True(full.RootElement.TryGetProperty("account", out _));
        Assert.True(full.RootElement.TryGetProperty("fence", out _));
        Assert.Equal("库主丁", full.RootElement.GetProperty("ownerName").GetString());
    }

    // ------------------------------------------------------------------ T2：/mcp 与 federated 审计

    [Fact]
    public async Task T2_Mcp_And_Federated_Search_Tables_Are_Audited()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();
        using var http = h.NewClient(withToken: true);

        var mcp = await http.PostAsJsonAsync("/mcp", new
        {
            jsonrpc = "2.0", id = 1, method = "tools/call",
            @params = new { name = "search_lan_knowledge", arguments = new { query = "CHARLIE003", scope = "local" } }
        });
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        Assert.Contains("CHARLIE003", await mcp.Content.ReadAsStringAsync());

        var fed = await http.GetStringAsync("/api/v2/federated/search?q=ALPHA001&libs=libA");
        Assert.Contains("ALPHA001", fed);   // 联合检索返回本库命中

        // 表格路径以 /api/search 返回的 raw_path 为准（相对库根；多库时不带库名前缀）
        using var searchDoc = JsonDocument.Parse(await http.GetStringAsync("/api/search?q=ALPHA001&lib=libA"));
        var docPath = searchDoc.RootElement.GetProperty("results")[0].GetProperty("raw_path").GetString()!;
        var tables = await http.GetStringAsync($"/api/v2/federated/tables?path={Uri.EscapeDataString(docPath)}&lib=libA");
        Assert.Contains("星子站", tables);

        var evs = h.ReadAccessLog();
        Assert.Equal(1, evs.Count(e => e.GetProperty("api").GetString() == "/mcp search_lan_knowledge" && e.GetProperty("q").GetString() == "CHARLIE003"));
        Assert.Equal(1, evs.Count(e => e.GetProperty("api").GetString() == "/api/v2/federated/search" && e.GetProperty("q").GetString() == "ALPHA001"));
        Assert.Equal(1, evs.Count(e => e.GetProperty("api").GetString() == "/api/v2/federated/tables"));
        // scope 规则与 /api/search 一致：点名 lib 才记
        Assert.Equal("libA", evs.First(e => e.GetProperty("api").GetString() == "/api/v2/federated/search").GetProperty("scope").GetString());
        Assert.Equal("libA", evs.First(e => e.GetProperty("api").GetString() == "/api/v2/federated/tables").GetProperty("scope").GetString());
        // MCP 调用方没点名 owner → scope 为空
        Assert.False(evs.First(e => e.GetProperty("api").GetString() == "/mcp search_lan_knowledge").TryGetProperty("scope", out _));

        // 工作台审计页（/api/v2/admin/audit → LibraryIndex.QueryAudit）也必须能看到这些记录：
        // 集成时发现 QueryAudit 写死 api = '/api/search'，MCP / 联合检索的记录只写不显示（B-2 只修了一半）
        using var page = JsonDocument.Parse(await http.GetStringAsync("/api/v2/admin/audit?range=7d&page=1&pageSize=100"));
        var shown = page.RootElement.GetProperty("recentEvents").EnumerateArray().ToList();
        Assert.Contains(shown, e => e.GetProperty("api").GetString() == "/mcp search_lan_knowledge" && e.GetProperty("query").GetString() == "CHARLIE003");
        Assert.Contains(shown, e => e.GetProperty("api").GetString() == "/api/v2/federated/search" && e.GetProperty("query").GetString() == "ALPHA001");
        // 取表记录（/api/tables、/api/v2/federated/tables）与此前一样只入库留痕，不进「检索记录」列表
        Assert.DoesNotContain(shown, e => e.GetProperty("api").GetString() == "/api/v2/federated/tables");
    }

    // ------------------------------------------------------------------ T3：审计投毒 + 拒绝洪水

    [Fact]
    public void T3_Denied_Name_Sanitizer_And_Per_Ip_Slot()
    {
        Assert.Equal("-", LibraryServerBuilder.SanitizeDeniedName("张三", "张三"));            // 等于自报 name → "-"
        Assert.Equal("-", LibraryServerBuilder.SanitizeDeniedName(" 张三 ", "张三"));
        Assert.Equal("-", LibraryServerBuilder.SanitizeDeniedName("", "x"));
        Assert.Equal("-", LibraryServerBuilder.SanitizeDeniedName(null, "x"));
        Assert.Equal("-", LibraryServerBuilder.SanitizeDeniedName(new string('y', 100), "x"));  // 超长不可能是花名册名
        Assert.Equal("李四(办公台式)", LibraryServerBuilder.SanitizeDeniedName("李四(办公台式)", "王五")); // 花名册解析出来的保留

        long t0 = 1_000_000;
        Assert.Equal((true, 1), LibraryServerBuilder.AcquireDeniedAuditSlot("10.91.255.9-slot", t0));
        Assert.Equal((false, 2), LibraryServerBuilder.AcquireDeniedAuditSlot("10.91.255.9-slot", t0 + 1000));
        Assert.Equal((false, 3), LibraryServerBuilder.AcquireDeniedAuditSlot("10.91.255.9-slot", t0 + 59_999));
        // 窗口过期：下一条落盘，并带上上一窗口的计数（1 + 3 = 4，界面可显示「另有 N 条被聚合」）
        Assert.Equal((true, 4), LibraryServerBuilder.AcquireDeniedAuditSlot("10.91.255.9-slot", t0 + 60_001));
        Assert.Equal((false, 2), LibraryServerBuilder.AcquireDeniedAuditSlot("10.91.255.9-slot", t0 + 61_000));
    }

    [Fact]
    public async Task T3_Anonymous_Name_Poisoning_Throttled_And_Scrubbed()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();
        using var anon = h.NewClient();
        var poison = new string('毒', 600);   // 600 字 → URL 转义后约 5.4 KB，低于 Kestrel 8 KB 请求行上限（2048 字会被 414 挡在应用之前）

        var first = await anon.GetAsync($"/api/search?q=x&name={Uri.EscapeDataString(poison)}");
        Assert.Equal(HttpStatusCode.Forbidden, first.StatusCode);

        // 洪水：连续 200 次被拒（前 90 次 403，之后限流 429），每 IP 每分钟最多落 1 条
        for (int i = 0; i < 200; i++)
        {
            using var r = await anon.GetAsync($"/api/search?q=flood{i}&name={Uri.EscapeDataString(poison)}");
            Assert.True(r.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests, $"unexpected {(int)r.StatusCode}");
        }

        var denied = h.ReadAccessLog()
            .Where(e => e.GetProperty("status").GetInt32() is 403 or 429)
            .ToList();
        Assert.True(denied.Count <= 2, $"拒绝洪水应聚合为 ≤ 2 条审计，实际 {denied.Count}");
        Assert.InRange(denied.Count, 1, 2);
        Assert.All(denied, e => Assert.Equal("-", e.GetProperty("name").GetString()));
        // 投毒字串绝不进审计
        Assert.DoesNotContain(h.ReadAccessLog(), e => e.ToString().Contains("毒毒"));
    }

    // ------------------------------------------------------------------ T4：open-local 路径限制

    [Fact]
    public async Task T4_Open_Local_Rejects_Paths_Outside_Registered_Libraries()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();
        using var http = h.NewClient(withToken: true);
        var outside = Path.Combine(h.Root, "evil.hta");
        File.WriteAllText(outside, "x");
        var outsideMd = Path.Combine(h.Root, "notes.md");
        File.WriteAllText(outsideMd, "x");

        foreach (var (path, reveal) in new (string Path, bool Reveal)[]
                 {
                     (outside, false), (outsideMd, true),
                     (@"\\10.9.8.7\share\x.exe", false), ("//10.9.8.7/share/x.exe", false),
                     ("file:///C:/Windows/System32/calc.exe", false),
                     (Path.Combine(h.SrcA, "部门资料-甲.md\" --run"), true),
                     (Path.Combine(h.Root, "nope.pdf"), false),
                 })
        {
            var r = await http.PostAsJsonAsync("/api/v2/admin/open-local", new { fullPath = path, reveal });
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
            var body = await r.Content.ReadAsStringAsync();
            Assert.Contains("\"ok\":false", body);
        }

        // 验证器：库内源目录的 .md 放行；库内 .hta 拒绝；DataDir 下的目录允许 reveal
        var validate = typeof(LibraryServerBuilder).GetMethod("ValidateOpenLocalPath", BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static)!;
        (bool Ok, string Err) V(string p, bool reveal) => ((bool, string))validate.Invoke(null, [h.Host, p, reveal])!;
        Assert.True(V(Path.Combine(h.SrcA, "部门资料-甲.md"), false).Ok);
        Assert.True(V(h.Config.Libraries[0].DataDir, true).Ok);
        var htaInSrc = Path.Combine(h.SrcA, "payload.hta");
        File.WriteAllText(htaInSrc, "x");
        Assert.False(V(htaInSrc, false).Ok);
        Assert.False(V(@"\\?\C:\Windows", true).Ok);
        Assert.False(V("file:C:\\x.pdf", false).Ok);
        Assert.False(V("C:\\x.pdf\r\n", false).Ok);
    }

    // ------------------------------------------------------------------ B-7 / B-8 / T6

    [Fact]
    public async Task B7_B8_T6_Admin_Post_Requires_Json_Unc_Variants_Rejected_Health_Has_Pid()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();
        using var http = h.NewClient(withToken: true);

        // B-7：text/plain 的简单请求不再进入 JSON 解析 → 415；application/json 照旧 200
        var plain = await http.PostAsync("/api/v2/admin/libraries/scan", new StringContent("{\"action\":\"start\"}", Encoding.UTF8, "text/plain"));
        Assert.Equal((HttpStatusCode)415, plain.StatusCode);
        var json = await http.PostAsJsonAsync("/api/v2/admin/libraries/scan", new { action = "start" });
        Assert.Equal(HttpStatusCode.OK, json.StatusCode);
        var plainLogin = await http.PostAsync("/api/v2/account/login", new StringContent("{\"username\":\"x\"}", Encoding.UTF8, "text/plain"));
        Assert.Equal((HttpStatusCode)415, plainLogin.StatusCode);
        var plainHub = await http.PostAsync("/api/v2/admin/hub/users/upsert", new StringContent("{}", Encoding.UTF8, "text/plain"));
        Assert.Equal((HttpStatusCode)415, plainHub.StatusCode);

        // B-8：SourceFolders 的 //、\\?\、\\.\ 变体 → 400 网络共享
        foreach (var bad in new[] { "//127.0.0.1/c$/Windows", @"\\?\C:\Windows", @"\\.\C:\Windows", @"\\localhost\c$\Windows" })
        {
            var r = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
            {
                id = "r10unc", name = "UNC测试", mode = "SourceFolders", scope = "Department", sourceFolders = new[] { bad }
            });
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
            Assert.Contains("网络共享", await r.Content.ReadAsStringAsync());
        }

        // T6（C-3）：/api/health 带 pid 且等于当前进程
        using var health = JsonDocument.Parse(await http.GetStringAsync("/api/health"));
        Assert.Equal(Environment.ProcessId, health.RootElement.GetProperty("pid").GetInt32());

        // F-1 安全头
        var info = await http.GetAsync("/api/info");
        Assert.Equal("DENY", info.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", info.Headers.GetValues("Referrer-Policy").Single());
        Assert.Contains("default-src 'self'", info.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Contains("frame-ancestors 'none'", info.Headers.GetValues("Content-Security-Policy").Single());
    }

    // ------------------------------------------------------------------ 2026-12-01 审查 H8 / H9

    [Fact]
    public async Task H8_Open_Local_By_RelPath_Is_Validated_And_Directory_Junctions_Are_Rejected()
    {
        await using var h = await Harness.StartAsync();
        ClearDeniedBuckets();
        using var http = h.NewClient(withToken: true);
        var lib = h.Host.Coordinator.GetPrimaryOrById(LibAId)!;

        // 索引里登记了一条「源文件在库目录之外」的记录。挂载库里这种记录是别人给的，我们管不了。
        var outsideTxt = Path.Combine(h.Root, "outside-note.txt");
        File.WriteAllText(outsideTxt, "别处的文件");
        Assert.True(lib.UpsertDocument("外部/outside-note.txt.md", "outside-note", ".txt", outsideTxt, 12,
            new DateTimeOffset(File.GetLastWriteTimeUtc(outsideTxt)).ToUnixTimeSeconds(), "别处的文件", writeMarkdownCopy: false));
        // 按 relPath 打开：此前这个分支不过校验，直接拿索引里的路径去「打开」
        var r = await http.PostAsJsonAsync("/api/v2/admin/open-local", new { relPath = "外部/outside-note.txt.md", libId = LibAId, reveal = false });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Contains("\"ok\":false", await r.Content.ReadAsStringAsync());

        // 目录联接：字符串上在库目录下，实际指向库外
        var outsideDir = Path.Combine(h.Root, "outside-dir");
        Directory.CreateDirectory(outsideDir);
        File.WriteAllText(Path.Combine(outsideDir, "secret.txt"), "s");
        var link = Path.Combine(h.Config.Libraries[0].DataDir, "link");
        JunctionHelper.Create(link, outsideDir);
        var validate = typeof(LibraryServerBuilder).GetMethod("ValidateOpenLocalPath", BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static)!;
        (bool Ok, string Err) V(string p, bool reveal) => ((bool, string))validate.Invoke(null, [h.Host, p, reveal])!;
        var (ok, err) = V(Path.Combine(link, "secret.txt"), false);
        Assert.False(ok);
        Assert.Contains("符号链接", err);
        Assert.False(V(Path.Combine(link, "secret.txt"), true).Ok);
        // 库内的普通文件不受影响
        Assert.True(V(Path.Combine(h.SrcA, "部门资料-甲.md"), false).Ok);
    }

    // ------------------------------------------------------------------ 1.2.32：更新健康检查不该被 403 挡住

    // 2026-11-30，GPU 台式 41.41 上点「立即更新」连回滚 5 次：新版本其实启动成功，
    // 是更新脚本从本机、不带令牌查 /api/health → 403（第十轮 P0-5）→ 判「不健康」→ 回滚。
    // 修法不是放开整个端点，而是：回环 + 不带令牌 → 只回「活着 + 版本 + 进程号」，不带任何库信息。
    [Fact]
    public async Task Health_FromLoopback_WithoutToken_ReturnsMinimalLiveness_WithoutLibraryInfo()
    {
        await using var h = await Harness.StartAsync();

        using var resp = await h.NewClient(withToken: false).GetAsync("/api/health");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var root = doc.RootElement;
        // 更新脚本据以判定的三个字段
        Assert.Equal("landoc", root.GetProperty("service").GetString());
        Assert.Equal(AppConstants.Version, root.GetProperty("version").GetString());
        Assert.Equal(Environment.ProcessId, root.GetProperty("pid").GetInt32());
        // 不泄露库信息
        Assert.False(root.TryGetProperty("doc_count", out _), "不带令牌的本机请求不应拿到 doc_count");

        // 带令牌仍是完整应答
        using var full = JsonDocument.Parse(await h.NewClient(withToken: true).GetStringAsync("/api/health"));
        Assert.True(full.RootElement.TryGetProperty("doc_count", out _));

        // 审计里不该留下误导人的 403「拒绝」记录（2026-12-01 审查 L3：此前每次升级都留一条）
        // （带令牌的成功访问照常记 200；不该有的是「无令牌 → 403 拒绝」那一条）
        Assert.DoesNotContain(h.ReadAccessLog(), e => e.ToString().Contains("/api/health") && e.TryGetProperty("status", out var st) && st.GetInt32() == 403);
    }

    // 回环 + 错误令牌：按第十轮设计是「不是库主、按普通访客走完整判定」，放不放行取决于围栏/花名册/IP 段，
    // 与令牌无关。这里固定的是：无论放行与否，都绝不能拿到库主才有的信息。
    [Fact]
    public async Task Health_FromLoopback_WithWrongToken_Never_Exposes_Owner_Info()
    {
        await using var h = await Harness.StartAsync();
        using var wrong = h.NewClient(withToken: false);
        wrong.DefaultRequestHeaders.Add("X-LanDoc-Admin", "definitely-wrong");
        using var r = await wrong.GetAsync("/api/health");
        if (r.StatusCode != HttpStatusCode.OK) return;   // 被当访客拒掉，符合预期
        using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
        Assert.False(doc.RootElement.TryGetProperty("doc_count", out _),
            "带错误令牌的回环请求即使被当访客放行，也不应拿到 doc_count");
        // 也不能读到仅本机库的内容
        var search = await wrong.GetAsync("/api/search?q=%E6%B5%8B%E8%AF%95");
        if (search.StatusCode == HttpStatusCode.OK)
        {
            using var sdoc = JsonDocument.Parse(await search.Content.ReadAsStringAsync());
            var allLocalOnly = h.Host.Coordinator.GetAllLibraryStates().All(x => x.Profile.Scope != ShareScope.LocalOnly);
            Assert.True(allLocalOnly || !sdoc.RootElement.ToString().Contains("LocalOnly"), "带错误令牌的回环请求不应读到仅本机库");
        }
    }

    // ------------------------------------------------------------------ T9：多库审计翻页

    [Fact]
    public async Task T9_Multi_Library_Audit_First_Page_HasMore_And_Later_Pages_Retrievable()
    {
        await using var h = await Harness.StartAsync();
        using var http = h.NewClient(withToken: true);
        var states = h.Host.Coordinator.GetAllLibraryStates();
        var idxA = states.First(s => s.Profile.Id == LibAId).Index;
        var idxB = states.First(s => s.Profile.Id == LibBId).Index;
        // 先记 B 库的一条，再记 A 库 251 条：排序键是 (ts desc, id desc)，这样 B 的记录确定落在最后一页
        // （跨库记录可能同秒，也可能 A 的批量写入跨秒——两种情况 B 都在末尾）
        idxB.RecordAudit("10.91.249.51", "同事己", "/api/search", 200, "库B词", "", 1);
        for (int i = 0; i < 251; i++)
            idxA.RecordAudit("10.91.249.50", "同事戊", "/api/search", 200, $"词{i:D3}", "", 1);

        async Task<JsonElement> Page(int p) => JsonDocument.Parse(await http.GetStringAsync($"/api/v2/admin/audit?range=7d&page={p}&pageSize=50")).RootElement;

        var p1 = await Page(1);
        Assert.True(p1.GetProperty("hasMore").GetBoolean(), "251 条记录的第一页必须能翻页");
        Assert.Equal(50, p1.GetProperty("recentEvents").GetArrayLength());
        Assert.Equal(252, p1.GetProperty("recordedTotal").GetInt32());

        var seen = new HashSet<string>();
        for (int p = 1; p <= 5; p++)
        {
            var pg = await Page(p);
            var rows = pg.GetProperty("recentEvents").EnumerateArray().ToList();
            Assert.Equal(50, rows.Count);
            foreach (var r in rows) Assert.True(seen.Add(r.GetProperty("ts").GetString() + "|" + r.GetProperty("id").GetInt64()), "翻页出现重复记录");
            Assert.True(pg.GetProperty("hasMore").GetBoolean());
        }
        var p6 = await Page(6);
        Assert.Equal(2, p6.GetProperty("recentEvents").GetArrayLength());   // 251 + 1 = 252 → 第 6 页 2 条（含跨库同秒记录）
        Assert.False(p6.GetProperty("hasMore").GetBoolean());
        Assert.Equal(252, seen.Count + 2);
        Assert.Contains(p6.GetProperty("recentEvents").EnumerateArray(), r => r.GetProperty("query").GetString() == "库B词");
        var p7 = await Page(7);
        Assert.Equal(0, p7.GetProperty("recentEvents").GetArrayLength());
    }

    // ------------------------------------------------------------------ T8：更新清单 flavor

    [Fact]
    public void T8_Flavor_Must_Match_Install_Flavor()
    {
        // 自身 self-contained（目录里有 coreclr.dll / hostpolicy.dll）
        var dir = Path.Combine(Path.GetTempPath(), $"landoc_r10sc_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            Assert.False(UpdateService.IsSelfContained(dir));
            File.WriteAllText(Path.Combine(dir, "hostpolicy.dll"), "x");
            Assert.True(UpdateService.IsSelfContained(dir));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }

        Assert.True(UpdateService.CheckFlavorCompat("self-contained", selfContained: true).Ok);
        Assert.True(UpdateService.CheckFlavorCompat("fx-dependent", selfContained: false).Ok);
        Assert.True(UpdateService.CheckFlavorCompat("Self-Contained", selfContained: true).Ok);
        // 便携版收到 fx-dependent 清单 → 拒，并提示手动更新
        var m1 = UpdateService.CheckFlavorCompat("fx-dependent", selfContained: true);
        Assert.False(m1.Ok);
        Assert.Contains("不匹配", m1.Message);
        Assert.Contains("手动", m1.Message);
        // 依赖框架版收到 self-contained 清单 → 拒
        Assert.False(UpdateService.CheckFlavorCompat("self-contained", selfContained: false).Ok);
        // v1.2.30 起只有一种包（自带运行时），清单不再带 flavor：无论本机是哪种形态都放行。
        // （此前便携版在这里被拒，是「1.2.28 便携版升不上去」的第二道坎。）
        Assert.True(UpdateService.CheckFlavorCompat("", selfContained: false).Ok);
        Assert.True(UpdateService.CheckFlavorCompat(null, selfContained: false).Ok);
        Assert.True(UpdateService.CheckFlavorCompat("", selfContained: true).Ok);
        Assert.True(UpdateService.CheckFlavorCompat(null, selfContained: true).Ok);
        // 非法 flavor → 拒
        Assert.False(UpdateService.CheckFlavorCompat("web|injected", selfContained: false).Ok);
        Assert.False(UpdateService.CheckFlavorCompat("unknown-flavor", selfContained: false).Ok);
    }

    [Fact]
    public void T8_Flavor_Is_Passed_Through_Signature_Verification()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"landoc_r10id_{Guid.NewGuid():N}");
        var id = NodeIdentityStore.LoadOrCreate(dir);
        var cfg = new WorkspaceConfig { EnableLanDiscovery = false, RegistryUrl = "http://127.0.0.1:9" };
        // P1-5：磁盘上的 PinnedReleasePublicKeyPem 已不进发版信任集（只认二进制内置公钥），
        // 单测用自己的临时密钥只能走 internal 测试钩子注入。
        var svc = new UpdateService(() => cfg) { ReleasePublicKeyOverride = id.PublicKeyPem };
        const string sha = "abc123";
        // 用 fx-dependent：测试进程不是自带运行时的便携版，self-contained 的清单会被形态校验拦下（复审 R8：心跳也要过形态校验）
        var signedWithFlavor = id.SignReleaseManifest("9.9.9", sha, 1234, "fx-dependent");

        // 带 flavor 的签名 + 透传 flavor → 接受
        svc.ObserveFromHeartbeat("9.9.9", sha, 1234, ["n"], null, signedWithFlavor, "fx-dependent");
        Assert.True(svc.CurrentStatus.HasUpdate);
        // 带 flavor 的签名 + 不透传（老行为）→ 验签失败 → 不接受（证明 flavor 确实进了验签）
        var svc2 = new UpdateService(() => cfg) { ReleasePublicKeyOverride = id.PublicKeyPem };
        svc2.ObserveFromHeartbeat("9.9.9", sha, 1234, ["n"], null, signedWithFlavor, null);
        Assert.False(svc2.CurrentStatus.HasUpdate);
        // 兼容：不带 flavor 的旧签名照旧接受
        var svc3 = new UpdateService(() => cfg) { ReleasePublicKeyOverride = id.PublicKeyPem };
        svc3.ObserveFromHeartbeat("9.9.9", sha, 1234, ["n"], null, id.SignReleaseManifest("9.9.9", sha, 1234), null);
        Assert.True(svc3.CurrentStatus.HasUpdate);
        try { Directory.Delete(dir, true); } catch { }
    }

    // ------------------------------------------------------------------ T11：stdout 不带令牌

    [Fact]
    public void T11_Workbench_Url_Token_Is_Stripped()
    {
        string S(string? u) => global::WorkbenchUrlRedactor.StripAdminToken(u);
        Assert.Equal("http://127.0.0.1:8765/", S("http://127.0.0.1:8765/?admin_token=abc"));
        Assert.Equal("http://127.0.0.1:8765/?x=1", S("http://127.0.0.1:8765/?x=1&admin_token=abc&y=2"));
        Assert.Equal("http://127.0.0.1:8765/", S("http://127.0.0.1:8765/"));
        Assert.Equal("", S(null));
    }
}
