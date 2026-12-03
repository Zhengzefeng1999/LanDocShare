// v1.3.5 定向修复回归测试（金丝雀版本，仅两项修复）。
//
//   #1 Skill 中心代理委托透传真实查询人 IP
//       · 中心（RegistryHubService.AddHubDelegationHeaders）在委托 JSON 里加可选 ip 字段，并保持原委托签名绑定；
//       · 目标库（PeerAuthService.TryAuthorizeHubDelegation）验签通过后解析 ip → AuthDecision.AuditIp；
//       · 目标库（LibraryServerBuilder）只用 AuditIp 写访问流水/viewerIp，**所有安全判定仍用真实 TCP IP**；
//       · 端到端：/api/v2/hub/skill/search 与 /api/v2/hub/skill/tables 在目标库 access_log 里记真实查询人 IP。
//   #2 ConversionLimits.MaxInputBytesFor(".pptx") 走 OOXML 档（MaxOfficeDocMb），不再落默认档。
//
// 全部只碰临时目录，绝不触碰生产目录、生产 index.db，也不碰 8766/8767/8768 端口。
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V135SkillDelegationIpTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_v135_{Guid.NewGuid():N}");

    public V135SkillDelegationIpTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ============================================================ 夹具

    private static WorkspaceConfig HubCfg() => new()
    {
        OwnerName = "超管甲",
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"], DeniedCidrs = [] }
    };

    /// <summary>构造中心委托头（与中心 RegistryHubService.AddHubDelegationHeaders 的线上格式一致）。</summary>
    private static Dictionary<string, string> BuildDelegationHeaders(
        NodeIdentityStore hubId, string pathAndQuery, string target, string onBehalfJson)
    {
        var signed = hubId.SignOutboundHeaders("GET", pathAndQuery, "超管甲", target, null);
        var onBehalfB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(onBehalfJson));
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in signed) headers[k] = v;
        foreach (var (k, v) in hubId.SignDelegationHeaders(
            signed["X-LanDoc-Device"], signed["X-LanDoc-Ts"], signed["X-LanDoc-Nonce"],
            signed["X-LanDoc-Target"], onBehalfB64)) headers[k] = v;
        return headers;
    }

    private static (PeerAuthService Auth, WorkspaceConfig Cfg, NodeIdentityStore HubId) BuildAuth(string root, string selfHostPort)
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
        var nodeId = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "node_id"));
        var cfg = HubCfg();
        cfg.Fence.AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.0/8"];   // 中心代理同机实测走回环
        cfg.Fence.PinnedHubPublicKeyPem = hubId.PublicKeyPem;
        var fence = new IntranetFenceService(() => cfg);
        var auth = new PeerAuthService(() => cfg, fence, nodeId, getSelfHostPort: () => selfHostPort);
        return (auth, cfg, hubId);
    }

    // ============================================================ 1) 委托 IP 单元测试

    [Fact]
    public void V135_Delegation_With_Valid_Ip_Sets_AuditIp_And_Keeps_Member_View()
    {
        var dir = Path.Combine(_root, "unit_ok");
        Directory.CreateDirectory(dir);
        var (auth, _, hubId) = BuildAuth(dir, "127.0.0.1:8766");

        var pathAndQuery = "/api/search?q=%E6%B0%B4&limit=8&lib=%E5%BA%93%E4%B8%BB";
        var headers = BuildDelegationHeaders(hubId, pathAndQuery, "127.0.0.1:8766",
            JsonSerializer.Serialize(new { user = "张三", role = "Member", ip = "10.91.1.188" }));

        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, headers, null);
        Assert.True(dec.Allowed, $"合法委托被拒：{dec.Reason}");
        Assert.Equal("HubDelegated", dec.AuthMethod);
        // 原有语义完全不变
        Assert.Equal("张三", dec.AuditName);
        Assert.False(dec.IsOwner);
        Assert.False(dec.IsAdmin);
        Assert.False(dec.CanBrowsePaths);
        // 修复点：流水 IP 取真实查询人
        Assert.Equal("10.91.1.188", dec.AuditIp);
    }

    [Fact]
    public void V135_Delegation_Without_Ip_Field_Is_Fully_Backward_Compatible()
    {
        var dir = Path.Combine(_root, "unit_legacy");
        Directory.CreateDirectory(dir);
        var (auth, _, hubId) = BuildAuth(dir, "127.0.0.1:8766");

        var pathAndQuery = "/api/search?q=abc&limit=8";
        // 旧版（v1.3.1~v1.3.4）的委托 JSON：只有 user/role
        var headers = BuildDelegationHeaders(hubId, pathAndQuery, "127.0.0.1:8766",
            JsonSerializer.Serialize(new { user = "张三", role = "Member" }));

        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, headers, null);
        Assert.True(dec.Allowed, $"旧格式委托必须继续可用：{dec.Reason}");
        Assert.Equal("张三", dec.AuditName);
        Assert.Equal("HubDelegated", dec.AuthMethod);
        Assert.False(dec.IsOwner);
        Assert.False(dec.IsAdmin);
        Assert.Null(dec.AuditIp);   // ← 回落真实 TCP IP
    }

    [Theory]
    [InlineData("not-an-ip")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("10.91.1.188:8080")]
    [InlineData("999.999.999.999")]
    public void V135_Delegation_With_Invalid_Ip_Falls_Back_Without_Rejecting(string badIp)
    {
        var dir = Path.Combine(_root, "unit_bad_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        var (auth, _, hubId) = BuildAuth(dir, "127.0.0.1:8766");

        var pathAndQuery = "/api/search?q=abc&limit=8";
        var headers = BuildDelegationHeaders(hubId, pathAndQuery, "127.0.0.1:8766",
            JsonSerializer.Serialize(new { user = "张三", role = "Member", ip = badIp }));

        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, headers, null);
        // 非法 ip 绝不拒绝合法的委托（只是没有可用的审计 IP）
        Assert.True(dec.Allowed, $"非法 ip 不应让合法委托被拒（ip={badIp}）：{dec.Reason}");
        Assert.Equal("张三", dec.AuditName);
        Assert.False(dec.IsOwner);
        Assert.False(dec.IsAdmin);
        Assert.Null(dec.AuditIp);
    }

    [Fact]
    public void V135_Delegation_Ip_As_Non_String_Type_Is_Ignored()
    {
        var dir = Path.Combine(_root, "unit_nonstring");
        Directory.CreateDirectory(dir);
        var (auth, _, hubId) = BuildAuth(dir, "127.0.0.1:8766");

        var pathAndQuery = "/api/search?q=abc&limit=8";
        var headers = BuildDelegationHeaders(hubId, pathAndQuery, "127.0.0.1:8766",
            """{"user":"张三","role":"Member","ip":12345}""");

        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, headers, null);
        Assert.True(dec.Allowed);
        Assert.Null(dec.AuditIp);
    }

    // ---------------------------------------------------------- 安全边界（ip 不放大权限）

    [Fact]
    public void V135_Delegated_Loopback_Ip_Never_Escalates_To_Owner()
    {
        var dir = Path.Combine(_root, "unit_loopback_ip");
        Directory.CreateDirectory(dir);
        var (auth, _, hubId) = BuildAuth(dir, "127.0.0.1:8766");

        var pathAndQuery = "/api/search?q=abc&limit=8";
        // 委托里声称查询人是回环地址：绝不能因此变成 Owner/Admin，也不能改变网段结论
        var headers = BuildDelegationHeaders(hubId, pathAndQuery, "127.0.0.1:8766",
            JsonSerializer.Serialize(new { user = "张三", role = "Member", ip = "127.0.0.1" }));

        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, headers, null);
        Assert.True(dec.Allowed);
        Assert.False(dec.IsOwner);
        Assert.False(dec.IsAdmin);
        Assert.False(dec.CanBrowsePaths);
        Assert.Equal("HubDelegated", dec.AuthMethod);   // 仍然是委托身份，不是 Owner
        Assert.Equal("127.0.0.1", dec.AuditIp);         // 回环 IP 本身合法，可作审计展示值
    }

    [Fact]
    public void V135_Delegated_Ip_Does_Not_Bypass_Cidr_Gate()
    {
        var dir = Path.Combine(_root, "unit_cidr");
        Directory.CreateDirectory(dir);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "hub_id"));
        var nodeId = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "node_id"));
        var cfg = HubCfg();
        // 真实来源在网段内；委托声明的 IP 在网段外 —— 网段闸必须按真实来源判定（放行）
        cfg.Fence.AllowedIntranetCidrs = ["10.91.0.0/16"];
        cfg.Fence.PinnedHubPublicKeyPem = hubId.PublicKeyPem;
        using var fence = new IntranetFenceService(() => cfg);
        var auth = new PeerAuthService(() => cfg, fence, nodeId, getSelfHostPort: () => "10.91.1.206:8766");

        var pathAndQuery = "/api/search?q=abc&limit=8";
        var headers = BuildDelegationHeaders(hubId, pathAndQuery, "10.91.1.206:8766",
            JsonSerializer.Serialize(new { user = "张三", role = "Member", ip = "8.8.8.8" }));

        var dec = auth.Authorize("10.91.1.206", "GET", pathAndQuery, "", null, headers, null);
        Assert.True(dec.Allowed, $"真实来源在网段内，应放行：{dec.Reason}");
        Assert.Equal("8.8.8.8", dec.AuditIp);   // 仅作流水展示

        // 反过来：真实来源在网段外，即便委托声明了一个网段内 IP，也必须按真实来源拦下
        var dec2 = auth.Authorize("203.0.113.9", "GET", "/api/search?q=abc&limit=8&n=1", "", null, headers, null);
        Assert.False(dec2.Allowed);
        Assert.Equal(403, dec2.HttpStatus);
    }

    [Fact]
    public void V135_Tampered_Delegation_Ip_Is_Rejected_By_Delegation_Signature()
    {
        var dir = Path.Combine(_root, "unit_tamper");
        Directory.CreateDirectory(dir);
        var (auth, _, hubId) = BuildAuth(dir, "127.0.0.1:8766");

        var pathAndQuery = "/api/search?q=abc&limit=8";
        var headers = BuildDelegationHeaders(hubId, pathAndQuery, "127.0.0.1:8766",
            JsonSerializer.Serialize(new { user = "张三", role = "Member", ip = "10.91.1.188" }));

        // 中间人换掉 ip（换成别人的 IP）→ 委托签名绑定的是原 JSON，验签必然失败
        var tampered = new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase);
        tampered["X-LanDoc-On-Behalf-Of"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(new { user = "张三", role = "Member", ip = "10.91.1.199" })));

        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, tampered, null);
        // 委托验不过 → 回落原有分支；回环但没带管理令牌 → 拒绝
        Assert.False(dec.Allowed);
        Assert.NotEqual("HubDelegated", dec.AuthMethod);
    }

    [Fact]
    public void V135_Untrusted_Key_Delegation_Ip_Is_Never_Trusted()
    {
        var dir = Path.Combine(_root, "unit_untrusted");
        Directory.CreateDirectory(dir);
        // 库端钉住的是「真中心」的公钥，而请求由另一把私钥签名（攻击者自建中心）
        var (auth, _, _) = BuildAuth(dir, "127.0.0.1:8766");
        var attacker = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "attacker_id"));

        var pathAndQuery = "/api/search?q=abc&limit=8";
        var headers = BuildDelegationHeaders(attacker, pathAndQuery, "127.0.0.1:8766",
            JsonSerializer.Serialize(new { user = "张三", role = "SuperAdmin", ip = "10.91.1.188" }));

        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, headers, null);
        Assert.False(dec.Allowed);
        Assert.False(dec.IsAdmin);
        Assert.Null(dec.AuditIp);
    }

    // ============================================================ 2) 端到端：真实库 + 中心代理

    /// <summary>中心夹具（带 X-Test-Client-Ip 伪造来源中间件）。</summary>
    private sealed class HubHarness : IAsyncDisposable
    {
        public RegistryHubStore Store { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public HttpClient Http { get; private set; } = null!;
        public NodeIdentityStore HubIdentity { get; private set; } = null!;

        public static async Task<HubHarness> StartAsync(string root)
        {
            var h = new HubHarness();
            h.HubIdentity = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
            h.Store = new RegistryHubStore(Path.Combine(root, "hub"), h.HubIdentity, HubCfg) { SelfOwnerName = "超管甲" };
            h.Store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", h.HubIdentity);
            h.App = RegistryHubServerHost.BuildHubApp(h.Store, HubCfg, 0);
            h.App.Use((ctx, next) =>
            {
                var spoof = ctx.Request.Headers["X-Test-Client-Ip"].ToString();
                if (!string.IsNullOrWhiteSpace(spoof) && IPAddress.TryParse(spoof, out var ip))
                    ctx.Connection.RemoteIpAddress = ip;
                return next();
            });
            await h.App.StartAsync();
            var port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            h.Http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}")
            };
            return h;
        }

        public async Task<string> BindSkillUserAsync(string username, string staticIp)
        {
            Assert.True(Store.UpsertUser(username, "示例所", UserRole.Member, [staticIp], actorRole: UserRole.SuperAdmin).Ok);
            var (_, _, code) = Store.CreateActivationCode(username, UserRole.SuperAdmin);
            Assert.NotNull(code);
            var bindResp = await Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
                new { username, activationCode = code!.Code, deviceName = "测试终端" });
            Assert.Equal(HttpStatusCode.OK, bindResp.StatusCode);
            using var doc = JsonDocument.Parse(await bindResp.Content.ReadAsStringAsync());
            return doc.RootElement.GetProperty("skillToken").GetString()!;
        }

        public void RegisterLibrary(int port, string ownerName, string libName)
        {
            var payload = JsonDocument.Parse(
                $$"""{"name":"{{ownerName}}","port":{{port}},"lib_name":"{{libName}}","scope":"Department"}""").RootElement;
            Store.Register("127.0.0.1", payload,
                new Dictionary<string, string> { ["X-LanDoc-Admin"] = HubIdentity.LocalAdminToken }, "POST", "/register");
        }

        public async ValueTask DisposeAsync()
        {
            try { Http.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
        }
    }

    /// <summary>同事库夹具：钉住中心公钥，回环可达（中心代理同机）。</summary>
    private sealed class LibHarness : IAsyncDisposable
    {
        public const string OwnerName = "库主乙";
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }

        public static async Task<LibHarness> StartAsync(string root, string pinnedHubPublicKeyPem)
        {
            var h = new LibHarness();
            var src = Directory.CreateDirectory(Path.Combine(root, "src", "资料")).FullName;
            File.WriteAllText(Path.Combine(src, "规程.md"),
                "# 调度规程\n\n水安全与削峰错峰。\n\n| 站点 | 警戒水位 |\n|---|---|\n| 星子站 | 19.00 |\n", Encoding.UTF8);

            var cfg = new WorkspaceConfig
            {
                OwnerName = OwnerName,
                Department = "示例所",
                EnableLanDiscovery = false,
                RegistryUrl = "",
                Fence = new IntranetFenceConfig
                {
                    EnforceIntranetOnly = false,
                    AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.0/8"],
                    DeniedCidrs = [],
                    PinnedHubPublicKeyPem = pinnedHubPublicKeyPem
                }
            };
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
            h.App.Use((ctx, next) =>
            {
                var spoof = ctx.Request.Headers["X-Test-Client-Ip"].ToString();
                if (!string.IsNullOrWhiteSpace(spoof) && IPAddress.TryParse(spoof, out var ip))
                    ctx.Connection.RemoteIpAddress = ip;
                return next();
            });
            await h.App.StartAsync();
            h.Port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            h.Host.SelfHostPortOverrideForTest = () => $"127.0.0.1:{h.Port}";

            h.Host.Coordinator.TriggerImmediateScanAll();
            h.Host.Coordinator.Start();
            for (int i = 0; i < 100; i++)
            {
                if (h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 1) break;
                await Task.Delay(120);
            }
            Assert.True(h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 1, "索引未在限时内完成");
            return h;
        }

        public ValueTask DisposeAsync()
        {
            return DisposeCore();
        }

        private async ValueTask DisposeCore()
        {
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
        }
    }

    [Fact]
    public async Task V135_EndToEnd_Hub_Proxy_Records_Real_Requester_Ip_In_Target_Access_Log()
    {
        var root = Path.Combine(_root, "e2e");
        Directory.CreateDirectory(root);
        await using var hub = await HubHarness.StartAsync(Path.Combine(root, "hub"));
        await using var lib = await LibHarness.StartAsync(Path.Combine(root, "lib"), hub.HubIdentity.PublicKeyPem);

        hub.RegisterLibrary(lib.Port, LibHarness.OwnerName, "部门资料库");
        const string requesterIp = "10.91.251.23";
        var token = await hub.BindSkillUserAsync("同事丙", requesterIp);

        // --- 1) /api/v2/hub/skill/search 点名该库 ---
        var searchReq = new HttpRequestMessage(HttpMethod.Get,
            "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("水安全") + "&lib=" + Uri.EscapeDataString(LibHarness.OwnerName));
        searchReq.Headers.Add("X-LanDoc-Skill-Token", token);
        searchReq.Headers.Add("X-Test-Client-Ip", requesterIp);
        var searchResp = await hub.Http.SendAsync(searchReq);
        var searchBody = await searchResp.Content.ReadAsStringAsync();
        Assert.True(searchResp.IsSuccessStatusCode,
            $"skill/search status={(int)searchResp.StatusCode} body={searchBody[..Math.Min(400, searchBody.Length)]}");

        using var searchDoc = JsonDocument.Parse(searchBody);
        var rows = searchDoc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.True(rows.Count > 0, "搜索应至少命中一条");
        var docRef = rows[0].GetProperty("doc_ref").GetString()!;

        // --- 2) /api/v2/hub/skill/tables 取表（应当同样带委托 IP）---
        var tablesReq = new HttpRequestMessage(HttpMethod.Get,
            "/api/v2/hub/skill/tables?lib=" + Uri.EscapeDataString(LibHarness.OwnerName) +
            "&doc_ref=" + Uri.EscapeDataString(docRef));
        tablesReq.Headers.Add("X-LanDoc-Skill-Token", token);
        tablesReq.Headers.Add("X-Test-Client-Ip", requesterIp);
        var tablesResp = await hub.Http.SendAsync(tablesReq);
        var tablesBody = await tablesResp.Content.ReadAsStringAsync();
        Assert.True(tablesResp.IsSuccessStatusCode,
            $"skill/tables status={(int)tablesResp.StatusCode} body={tablesBody[..Math.Min(400, tablesBody.Length)]}");

        // --- 3) 目标库流水：ip = 真实查询人；name = 真实查询人 ---
        var index = lib.Host.Coordinator.GetPrimaryOrById();
        Assert.NotNull(index);
        var audit = index!.QueryAudit(new AuditQueryFilter(Range: "7d", IncludeDenied: true));
        var searchEvents = audit.Events.Where(e => e.Api == "/api/search").ToList();
        Assert.NotEmpty(searchEvents);
        // 关键断言：不再是代理中心的 127.0.0.1，而是真实查询人
        Assert.All(searchEvents, e => Assert.Equal(requesterIp, e.Ip));
        Assert.All(searchEvents, e => Assert.Equal("同事丙", e.Name));
        Assert.All(searchEvents, e => Assert.Equal(LibHarness.OwnerName, e.Scope));
        // 流水里绝不出现中心的 TCP 回环地址
        Assert.DoesNotContain(audit.Events, e => e.Ip == "127.0.0.1");

        // /api/tables 的取证型流水不进 QueryAudit（那里只挑检索类接口），直接读本库 audit_events 表核对
        var tableRows = ReadAuditRows(Path.Combine(root, "lib", "data1", "landoc_meta.db"), "/api/tables");
        Assert.NotEmpty(tableRows);
        Assert.All(tableRows, r =>
        {
            Assert.Equal(requesterIp, r.Ip);
            Assert.Equal("同事丙", r.Name);
        });
        // 两条链路的来源 IP 必须一致，且都不是回环代理地址
        Assert.DoesNotContain(tableRows, r => r.Ip == "127.0.0.1");
    }

    [Fact]
    public async Task V135_EndToEnd_Legacy_Delegation_Still_Uses_Tcp_Ip_When_Hub_Sends_No_Ip()
    {
        // 旧中心（委托 JSON 不带 ip）+ 新目标库 → 放行不断、姓名仍是委托人，但来源 IP 回落真实 TCP 地址。
        // 这里手工构造「委托不带 ip」的请求直连目标库（等价于 v1.3.1~v1.3.4 的中心）。
        var root = Path.Combine(_root, "e2e_legacy");
        Directory.CreateDirectory(root);
        var oldHub = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "old_hub"));
        await using var lib = await LibHarness.StartAsync(Path.Combine(root, "lib"), oldHub.PublicKeyPem);

        const string proxyIp = "127.0.0.1";
        var pathAndQuery = $"/api/search?q={Uri.EscapeDataString("水安全")}&limit=8&lib={Uri.EscapeDataString(LibHarness.OwnerName)}";
        var target = $"127.0.0.1:{lib.Port}";
        var signed = oldHub.SignOutboundHeaders("GET", pathAndQuery, "超管甲", target, null);
        var oldOnBehalf = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(new { user = "同事丁", role = "Member" })));   // ← 旧格式：没有 ip

        using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{lib.Port}")
        };
        using var req = new HttpRequestMessage(HttpMethod.Get, pathAndQuery);
        foreach (var (k, v) in signed) req.Headers.TryAddWithoutValidation(k, v);
        foreach (var (k, v) in oldHub.SignDelegationHeaders(
            signed["X-LanDoc-Device"], signed["X-LanDoc-Ts"], signed["X-LanDoc-Nonce"],
            signed["X-LanDoc-Target"], oldOnBehalf)) req.Headers.TryAddWithoutValidation(k, v);
        req.Headers.TryAddWithoutValidation("X-Test-Client-Ip", proxyIp);

        using var resp = await http.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode,
            $"旧格式委托必须继续放行 status={(int)resp.StatusCode} body={body[..Math.Min(400, body.Length)]}");

        var index = lib.Host.Coordinator.GetPrimaryOrById();
        Assert.NotNull(index);
        var audit = index!.QueryAudit(new AuditQueryFilter(Range: "7d", IncludeDenied: true));
        var searchEvents = audit.Events.Where(e => e.Api == "/api/search").ToList();
        Assert.NotEmpty(searchEvents);
        // 姓名仍按委托人记录（旧行为不退化）
        Assert.All(searchEvents, e => Assert.Equal("同事丁", e.Name));
        // 没有 ip 字段 → 来源 IP 就是真实 TCP 地址（这里模拟的 127.0.0.1 代理）
        Assert.All(searchEvents, e => Assert.Equal(proxyIp, e.Ip));
    }

    /// <summary>直接读本库 landoc_meta.db 的 audit_events（用于核对不进 QueryAudit 的接口流水）。</summary>
    private static List<(string Ip, string Name, string Api, int Status)> ReadAuditRows(string dbPath, string api)
    {
        var rows = new List<(string, string, string, int)>();
        Assert.True(File.Exists(dbPath), "找不到库的 audit 数据库：" + dbPath);
        using var conn = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=" + dbPath);
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT ip, name, api, status FROM audit_events WHERE api = $a ORDER BY id";
        cmd.Parameters.AddWithValue("$a", api);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            rows.Add((r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3)));
        return rows;
    }

    // ============================================================ 3) .pptx 体积上限分支

    [Fact]
    public void V135_Pptx_Uses_Office_Limit_Not_Legacy_Default()
    {
        var cfg = new WorkspaceConfig { MaxOfficeDocMb = 100, MaxLegacyOfficeMb = 200 };
        var limits = ConversionLimits.FromConfig(cfg);

        Assert.Equal(100L * 1024 * 1024, limits.MaxInputBytesFor(".pptx"));
        Assert.Equal(100L * 1024 * 1024, limits.MaxInputBytesFor(".PPTX"));   // 大小写不敏感
        Assert.Equal(100L * 1024 * 1024, limits.MaxInputBytesFor(".docx"));
        Assert.Equal(200L * 1024 * 1024, limits.MaxInputBytesFor(".ppt"));
        Assert.Equal(200L * 1024 * 1024, limits.MaxInputBytesFor(".doc"));
        // .pptx 与 .docx 必须同档，且严格区别于默认档
        Assert.Equal(limits.MaxInputBytesFor(".docx"), limits.MaxInputBytesFor(".pptx"));
        Assert.NotEqual(limits.MaxInputBytesFor(".pptx"), limits.MaxInputBytesFor(".ppt"));

        // 调高 OOXML 上限只影响 .docx/.pptx
        var raised = ConversionLimits.FromConfig(new WorkspaceConfig { MaxOfficeDocMb = 400, MaxLegacyOfficeMb = 200 });
        Assert.Equal(400L * 1024 * 1024, raised.MaxInputBytesFor(".pptx"));
        Assert.Equal(400L * 1024 * 1024, raised.MaxInputBytesFor(".docx"));
        Assert.Equal(200L * 1024 * 1024, raised.MaxInputBytesFor(".ppt"));

        // 默认限额（未配置）同样走 OOXML 档
        Assert.Equal(ConversionLimits.DefaultOfficeBytes, ConversionLimits.Default.MaxInputBytesFor(".pptx"));
        Assert.Equal(ConversionLimits.DefaultOfficeBytes, LanDocShare.Converters.LibraryIndexingCoordinator.MaxInputBytesFor(".pptx"));
        Assert.Equal(ConversionLimits.DefaultLegacyOfficeBytes, ConversionLimits.Default.MaxInputBytesFor(".ppt"));
    }

    [Fact]
    public void V135_Pptx_Limit_Failure_Unblocking_Follows_Office_Bucket()
    {
        // 从 50 MB 提到 100 MB：80 MB 的 .pptx 应被解封；80 MB 的 .ppt（上限 200 MB）本来就没被拦，
        // 而从 50 MB 的 Legacy 档提到 100 MB 的 Legacy 档时，.pptx 不该跟着 Legacy 档走。
        var small = ConversionLimits.FromConfig(new WorkspaceConfig { MaxOfficeDocMb = 50, MaxLegacyOfficeMb = 50 });
        var big = ConversionLimits.FromConfig(new WorkspaceConfig { MaxOfficeDocMb = 100, MaxLegacyOfficeMb = 50 });

        Assert.False(small.UnblocksLimitFailure("too_large", 80L * 1024 * 1024, ".pptx"));
        Assert.True(big.UnblocksLimitFailure("too_large", 80L * 1024 * 1024, ".pptx"));
        // .ppt 始终按 Legacy 档（这里两档都是 50 MB）→ 不受 OOXML 调整影响
        Assert.False(big.UnblocksLimitFailure("too_large", 80L * 1024 * 1024, ".ppt"));
    }
}
