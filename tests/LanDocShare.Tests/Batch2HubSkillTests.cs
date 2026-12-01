// 第二批 P1-9：中心端的纯 Skill 只读凭据与单跳只读代理（真实 HTTP，走 BuildHubApp）。
//
// 覆盖：
//   · /api/v2/hub/skill/whoami：无令牌（回环）→ 401 且给出 bind 引导；带有效令牌 → SkillToken 模式；
//     令牌无效 / 被管理员吊销 → 立即 401，绝不退回按 IP 猜人；
//   · /api/v2/hub/skill/bind：6 位激活码换 32 字节只读令牌（服务端只存哈希）；
//   · /api/v2/hub/skill/libs：只回 lib_key / name / lib_name / doc_count / online / age_seconds，绝无 ip/port/url；
//   · /api/v2/hub/skill/search | tables：中心代取，回给纯 Skill 用户的只有「库主人 + 纯文件名 + doc_ref」。
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Xunit;

namespace LanDocShare.Tests;

public sealed class Batch2HubSkillTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_b2hub_{Guid.NewGuid():N}");

    public Batch2HubSkillTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    private static WorkspaceConfig Cfg() => new()
    {
        OwnerName = "超管甲",
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"], DeniedCidrs = [] }
    };

    private sealed class HubHarness : IAsyncDisposable
    {
        public RegistryHubStore Store { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public HttpClient Http { get; private set; } = null!;
        public NodeIdentityStore HubIdentity { get; private set; } = null!;

        public static async Task<HubHarness> StartAsync(string root, WorkspaceConfig? cfg = null)
        {
            Directory.CreateDirectory(root);
            var h = new HubHarness();
            h.HubIdentity = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
            h.Store = new RegistryHubStore(Path.Combine(root, "hub"), h.HubIdentity, () => cfg ?? Cfg()) { SelfOwnerName = "超管甲" };
            h.Store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", h.HubIdentity);
            h.App = RegistryHubServerHost.BuildHubApp(h.Store, () => cfg ?? Cfg(), 0);
            await h.App.StartAsync();
            var port = new Uri(h.App.Urls.First()).Port;
            h.Http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}")
            };
            return h;
        }

        public HttpRequestMessage Authed(HttpMethod method, string pathAndQuery, string? token)
        {
            var req = new HttpRequestMessage(method, pathAndQuery);
            if (!string.IsNullOrEmpty(token)) req.Headers.Add("X-LanDoc-Skill-Token", token);
            return req;
        }

        /// <summary>用中心自己的工作台令牌登记一台「同事库」，返回登记的条目。</summary>
        public void RegisterLocalLibrary(int port, string libName = "超管甲的资料库", string scope = "Department")
        {
            var adminHeaders = new Dictionary<string, string> { ["X-LanDoc-Admin"] = HubIdentity.LocalAdminToken };
            var payload = JsonDocument.Parse(
                $$"""{"name":"超管甲","port":{{port}},"lib_name":"{{libName}}","scope":"{{scope}}"}""").RootElement;
            Store.Register("127.0.0.1", payload, adminHeaders, "POST", "/register");
        }

        public async ValueTask DisposeAsync()
        {
            try { Http.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
        }
    }

    // ---------------------------------------------------------------- 身份

    [Fact]
    public async Task Whoami_Without_Identity_Returns_401_With_Bind_Guidance()
    {
        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "whoami_anon"));

        var resp = await hub.Http.GetAsync("/api/v2/hub/skill/whoami");
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.Contains("query.py bind", body);
        Assert.Contains("6 位激活码", body);
        Assert.Contains("currentIp", body);
    }

    [Fact]
    public async Task Whoami_With_Valid_Token_Reports_SkillToken_Mode_And_Revocation_Is_Immediate()
    {
        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "whoami_token"));
        Assert.True(hub.Store.UpsertUser("同事卯", "示例所", UserRole.Member, ["10.91.250.120"], actorRole: UserRole.SuperAdmin).Ok);

        // bind：6 位激活码 → 只读令牌
        var (_, _, code) = hub.Store.CreateActivationCode("同事卯", UserRole.SuperAdmin);
        Assert.NotNull(code);
        var bindResp = await hub.Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
            new { username = "同事卯", activationCode = code!.Code, deviceName = "测试笔记本" });
        Assert.Equal(HttpStatusCode.OK, bindResp.StatusCode);
        using var bindDoc = JsonDocument.Parse(await bindResp.Content.ReadAsStringAsync());
        Assert.True(bindDoc.RootElement.GetProperty("ok").GetBoolean());
        var token = bindDoc.RootElement.GetProperty("skillToken").GetString()!;
        Assert.Equal(64, token.Length);                                   // 32 字节十六进制
        Assert.Equal("示例所", bindDoc.RootElement.GetProperty("department").GetString());
        Assert.True(bindDoc.RootElement.GetProperty("readOnly").GetBoolean());

        // whoami 带令牌
        var who = await hub.Http.SendAsync(hub.Authed(HttpMethod.Get, "/api/v2/hub/skill/whoami", token));
        Assert.Equal(HttpStatusCode.OK, who.StatusCode);
        using var whoDoc = JsonDocument.Parse(await who.Content.ReadAsStringAsync());
        Assert.Equal("同事卯", whoDoc.RootElement.GetProperty("username").GetString());
        Assert.Equal("SkillToken", whoDoc.RootElement.GetProperty("authMode").GetString());
        Assert.True(whoDoc.RootElement.GetProperty("readOnly").GetBoolean());

        // 明文令牌绝不落盘（只存 SHA-256）
        var usersJson = File.ReadAllText(hub.Store.UsersFilePath);
        Assert.DoesNotContain(token, usersJson);

        // 同一激活码只能换一把（一次性）
        var reuse = await hub.Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
            new { username = "同事卯", activationCode = code.Code, deviceName = "第二台" });
        Assert.Equal(HttpStatusCode.Unauthorized, reuse.StatusCode);

        // 无效令牌 → 401，且不会退回按 IP 猜人
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await hub.Http.SendAsync(hub.Authed(HttpMethod.Get, "/api/v2/hub/skill/whoami", new string('0', 64)))).StatusCode);

        // 管理员「撤销设备」→ 立即失效
        var device = hub.Store.ListUsers().First(u => u.Username == "同事卯").BoundDevices
            .First(d => d.BoundSource == RegistryHubStore.SkillBoundSource);
        Assert.True(hub.Store.RevokeUserDevice("同事卯", device.DeviceId, UserRole.SuperAdmin).Ok);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await hub.Http.SendAsync(hub.Authed(HttpMethod.Get, "/api/v2/hub/skill/whoami", token))).StatusCode);
    }

    [Fact]
    public async Task Bind_Rejects_Wrong_Code_Wrong_User_And_Non_Json()
    {
        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "bind_negative"));
        Assert.True(hub.Store.UpsertUser("同事辰", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(hub.Store.UpsertUser("同事巳", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
        var (_, _, code) = hub.Store.CreateActivationCode("同事辰", UserRole.SuperAdmin);

        // 码与姓名不匹配
        var mismatch = await hub.Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
            new { username = "同事巳", activationCode = code!.Code, deviceName = "x" });
        Assert.Equal(HttpStatusCode.Unauthorized, mismatch.StatusCode);

        // 码本身不存在
        var wrong = await hub.Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
            new { username = "同事辰", activationCode = "000000", deviceName = "x" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);

        // 非 JSON 请求体 → 415（不解析、不 500）
        var plain = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/skill/bind")
        {
            Content = new StringContent("username=同事辰&activationCode=" + code.Code, Encoding.UTF8, "text/plain")
        };
        var plainResp = await hub.Http.SendAsync(plain);
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, plainResp.StatusCode);
    }

    // ---------------------------------------------------------------- 代理不泄露地址

    [Fact]
    public async Task Skill_Libs_Endpoint_Never_Returns_Ip_Port_Or_Url()
    {
        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "libs_http"));
        Assert.True(hub.Store.UpsertUser("同事午", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
        hub.RegisterLocalLibrary(8766);

        var (_, _, code) = hub.Store.CreateActivationCode("同事午", UserRole.SuperAdmin);
        var bindResp = await hub.Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
            new { username = "同事午", activationCode = code!.Code, deviceName = "测试机" });
        using var bindDoc = JsonDocument.Parse(await bindResp.Content.ReadAsStringAsync());
        var token = bindDoc.RootElement.GetProperty("skillToken").GetString()!;

        var resp = await hub.Http.SendAsync(hub.Authed(HttpMethod.Get, "/api/v2/hub/skill/libs", token));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var json = await resp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("\"ip\"", json);
        Assert.DoesNotContain("\"port\"", json);
        Assert.DoesNotContain("\"url\"", json);
        Assert.DoesNotContain("127.0.0.1", json);

        using var doc = JsonDocument.Parse(json);
        Assert.True(doc.RootElement.GetProperty("count").GetInt32() >= 1);
        foreach (var lib in doc.RootElement.GetProperty("libraries").EnumerateArray())
        {
            Assert.StartsWith("lib-", lib.GetProperty("lib_key").GetString()!);
            Assert.False(string.IsNullOrWhiteSpace(lib.GetProperty("name").GetString()));
            Assert.True(lib.TryGetProperty("doc_count", out _));
            Assert.True(lib.TryGetProperty("online", out _));
            Assert.True(lib.TryGetProperty("age_seconds", out _));
        }
    }

    [Fact]
    public async Task Skill_Search_And_Tables_Are_Proxied_And_Scrubbed()
    {
        // 假的「同事库」：故意回带目录的结果，看中心会不会把目录/地址透给纯 Skill 用户
        var listener = new HttpListener();
        var port = NetworkUtils.PickAvailablePort(23800);
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var loop = Task.Run(async () =>
        {
            try
            {
                while (listener.IsListening)
                {
                    HttpListenerContext ctx;
                    try { ctx = await listener.GetContextAsync(); } catch { return; }
                    string body;
                    var path = ctx.Request.Url!.AbsolutePath;
                    if (path == "/api/search")
                        body = """{"count":1,"results":[{"path":"内部/2026/规程.md","raw_path":"内部/2026/规程.md","title":"调度规程","ext":"md","snippet":"水安全","table_count":1,"doc_ref":"0123456789abcdef"}]}""";
                    else if (path == "/api/tables")
                        body = """{"path":"内部/2026/规程.md","count":1,"tables":[{"index":1,"kind":"gfm","context":"特征水位","markdown":"| 站点 | 水位 |"}]}""";
                    else
                        body = """{"status":"online"}""";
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
            await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "search_proxy"));
            Assert.True(hub.Store.UpsertUser("同事未", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
            hub.RegisterLocalLibrary(port, "超管甲的资料库");

            var (_, _, code) = hub.Store.CreateActivationCode("同事未", UserRole.SuperAdmin);
            var bindResp = await hub.Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
                new { username = "同事未", activationCode = code!.Code, deviceName = "测试机" });
            using var bindDoc = JsonDocument.Parse(await bindResp.Content.ReadAsStringAsync());
            var token = bindDoc.RootElement.GetProperty("skillToken").GetString()!;

            // search
            var searchResp = await hub.Http.SendAsync(hub.Authed(HttpMethod.Get,
                "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("水安全"), token));
            Assert.Equal(HttpStatusCode.OK, searchResp.StatusCode);
            var searchJson = await searchResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("127.0.0.1", searchJson);
            Assert.DoesNotContain("内部", searchJson);
            Assert.DoesNotContain("2026", searchJson);

            using var sdoc = JsonDocument.Parse(searchJson);
            var rows = sdoc.RootElement.GetProperty("results").EnumerateArray().ToList();
            Assert.NotEmpty(rows);
            foreach (var row in rows)
            {
                Assert.Equal("规程.md", row.GetProperty("file").GetString());
                Assert.Equal("0123456789abcdef", row.GetProperty("doc_ref").GetString());
                Assert.StartsWith("lib-", row.GetProperty("lib_key").GetString());
                Assert.False(row.TryGetProperty("path", out _));
                Assert.False(row.TryGetProperty("url", out _));
                Assert.False(row.TryGetProperty("raw_path", out _));
            }

            // tables：中心按 doc_ref 代取，只回表格内容 + 纯文件名
            var libKey = rows[0].GetProperty("lib_key").GetString()!;
            var tableResp = await hub.Http.SendAsync(hub.Authed(HttpMethod.Get,
                $"/api/v2/hub/skill/tables?lib={Uri.EscapeDataString(libKey)}&doc_ref=0123456789abcdef", token));
            Assert.Equal(HttpStatusCode.OK, tableResp.StatusCode);
            var tableJson = await tableResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("127.0.0.1", tableJson);
            Assert.DoesNotContain("内部", tableJson);
            using var tdoc = JsonDocument.Parse(tableJson);
            Assert.Equal("规程.md", tdoc.RootElement.GetProperty("file").GetString());
            Assert.Equal(1, tdoc.RootElement.GetProperty("count").GetInt32());
            Assert.Equal("特征水位", tdoc.RootElement.GetProperty("tables")[0].GetProperty("context").GetString());

            // 参数校验：缺 lib / 缺定位 → 400（不是 500）
            Assert.Equal(HttpStatusCode.BadRequest, (await hub.Http.SendAsync(
                hub.Authed(HttpMethod.Get, "/api/v2/hub/skill/tables?doc_ref=0123456789abcdef", token))).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await hub.Http.SendAsync(
                hub.Authed(HttpMethod.Get, "/api/v2/hub/skill/tables?lib=" + Uri.EscapeDataString(libKey), token))).StatusCode);
        }
        finally
        {
            try { listener.Stop(); } catch { }
            try { await loop.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
            try { listener.Close(); } catch { }
        }
    }

    [Fact]
    public void Skill_Zip_Does_Not_Ship_Unit_Tests()
    {
        var zip = RegistryHubServerHost.BuildClientSkillZip("https://10.0.0.10:8769", null);
        using var ms = new MemoryStream(zip);
        using var archive = new System.IO.Compression.ZipArchive(ms);
        var names = archive.Entries.Select(e => e.FullName).ToList();
        Assert.Contains("lan-lib-search/scripts/query.py", names);
        Assert.Contains("lan-lib-search/SKILL.md", names);
        Assert.DoesNotContain(names, n => n.Contains("/tests/", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(names, n => n.Contains("__pycache__", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Skill_Search_Requires_A_Recognised_Identity()
    {
        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "search_anon"));
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await hub.Http.GetAsync("/api/v2/hub/skill/search?q=x")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await hub.Http.GetAsync("/api/v2/hub/skill/tables?lib=x&doc_ref=y")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await hub.Http.GetAsync("/api/v2/hub/skill/libs")).StatusCode);
    }
}
