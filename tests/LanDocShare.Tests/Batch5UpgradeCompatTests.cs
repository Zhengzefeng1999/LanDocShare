// 第五批：灰度升级向后兼容补丁（3 项）。
//
// 目标：先升级办公机登记中心，老客户端 v1.2.30~v1.2.36 与老 Skill 无感知过渡，一键升级 100% 成功。
//
//   1) 花名册快照签名向后兼容
//      老客户端反序列化 DepartmentRosterSnapshot.Members 时，其 DepartmentMemberAuth 没有 Role/BoundDevice.SkillTokenHash，
//      丢掉新字段后再重新序列化去验签 —— 只要 Members 里带了新字段，老客户端必然验签失败并丢弃整份花名册。
//      现在：Members 的签名字节与 v1.2.36 逐字节一致；角色改走外层 MemberRoles + RolesSignature 独立签名。
//      新库端只有在 RolesSignature 验过时才回填 Role，否则一律 fail-closed 回退 Member。
//
//   2) 老 Wi-Fi 笔记本客户端首轮心跳/会话刷新过渡兼容
//      老客户端拿到中心版本前对 POST /register 与 POST /api/v2/auth/refresh 只发 v1 签名。
//      现在这两个端点允许 v1 回退（仍受禁空白 Base64 与 low-S 重放保护），
//      而所有管理员写接口（/api/v2/hub/users/*、/activation-code、/revoke-device、GetRequestActorRole）继续强制 v2 + bodySha256。
//
//   3) 混跑期老桌面端 / 老 Skill 按纯文件名查表兜底
//      新版库对普通成员 /api/search 只回纯文件名 + doc_ref；老桌面端/老 query.py 只传 path=<纯文件名>。
//      现在：完整 rel_path 查不到且 reqPath 不含分隔符时，按纯文件名兜底 —— 已授权库内唯一命中才返回（响应里的 path 仍只给纯文件名），
//      多目录同名歧义一律 404（引导升级用 doc_ref）。
using System.Net;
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

public sealed class Batch5UpgradeCompatTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_b5_{Guid.NewGuid():N}");

    public Batch5UpgradeCompatTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) { Directory.Delete(_root, true); return; } }
            catch { Thread.Sleep(150); }
        }
    }

    private NodeIdentityStore Id(string name) => NodeIdentityStore.LoadOrCreate(Path.Combine(_root, name));

    private static WorkspaceConfig Cfg(string owner = "库主甲") => new()
    {
        OwnerName = owner,
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig
        {
            EnforceIntranetOnly = false,
            RequireAnchorProbe = false,
            IntranetProbeTargets = [],
            AllowedIntranetCidrs = ["10.91.0.0/16"],
            DeniedCidrs = []
        }
    };

    // =============================================================================================
    // 1) 花名册快照签名向后兼容
    // =============================================================================================

    // 与 v1.2.30~v1.2.36 完全同形的老客户端 DTO（没有 Role、没有 BoundDevice.SkillTokenHash）。
    private sealed class LegacyBoundDevice
    {
        public string DeviceId { get; set; } = "";
        public string DeviceLabel { get; set; } = "";
        public string PublicKeyPem { get; set; } = "";
        public string BrowserTokenHash { get; set; } = "";
        public DateTimeOffset? BrowserTokenExpiresAt { get; set; }
        public string BoundAt { get; set; } = "";
        public string LastIp { get; set; } = "";
        public string LastUsedAt { get; set; } = "";
        public string BoundSource { get; set; } = "Legacy";
    }

    private sealed class LegacyMemberAuth
    {
        public string Username { get; set; } = "";
        public string Department { get; set; } = "";
        public List<string> StaticIps { get; set; } = [];
        public List<LegacyBoundDevice> BoundDevices { get; set; } = [];
    }

    private sealed class LegacySnapshot
    {
        public string Department { get; set; } = "";
        public long RosterVersion { get; set; }
        public string SyncedAt { get; set; } = "";
        public string HubDeviceId { get; set; } = "";
        public string Signature { get; set; } = "";
        public List<LegacyMemberAuth> Members { get; set; } = [];
    }

    /// <summary>
    /// v1.2.36 老客户端拿到新中心签发的快照后做的两步：①按老 DTO 反序列化（丢掉新字段）；
    /// ②用老 DTO 重新序列化 Members，再调老 <c>VerifyDepartmentRoster</c>。必须 100% 通过。
    /// </summary>
    [Fact]
    public void Legacy_1_2_36_Client_Verifies_New_Hub_Roster_Signature()
    {
        var hubId = Id("b5_hub_id");
        var store = new RegistryHubStore(Path.Combine(_root, "b5_hub"), hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员乙", "综合所", UserRole.Admin, ["10.91.249.11"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("同事丙", "综合所", UserRole.Member, ["10.91.249.12"], actorRole: UserRole.SuperAdmin).Ok);

        // 给「同事丙」绑一个设备（带 skillTokenHash 这类第二批才有的字段，确认它不会进 Members 的签名串）
        var devKey = Id("b5_dev");
        var (_, _, code) = store.CreateActivationCode("同事丙", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.12", "同事丙", devKey.DeviceId, devKey.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "http://127.0.0.1").Ok);
        var (_, _, skillCode) = store.CreateActivationCode("同事丙", UserRole.SuperAdmin);
        var skillBind = store.BindSkillToken("10.91.249.12", "同事丙", skillCode!.Code, "AI Skill 只读凭据");
        Assert.True(skillBind.Ok, skillBind.Error);
        Assert.NotEmpty(skillBind.SkillToken);

        var snap = store.GetDepartmentRosterForUser("超管甲");
        Assert.NotNull(snap);
        Assert.NotEmpty(snap!.MemberRoles);

        // —— ① 老客户端反序列化（新字段直接丢弃，这正是问题根源）——
        var wireJson = JsonSerializer.Serialize(snap, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true
        });
        var legacy = JsonSerializer.Deserialize<LegacySnapshot>(wireJson,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        Assert.NotNull(legacy);
        Assert.Equal(snap.Members.Count, legacy!.Members.Count);

        // —— ② 老客户端重新序列化 Members 后验签 ——
        var legacyMembersJson = JsonSerializer.Serialize(legacy.Members, new JsonSerializerOptions
        {
            WriteIndented = false,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });
        Assert.True(NodeIdentityStore.VerifyDepartmentRoster(hubId.PublicKeyPem, legacy.Department, legacy.RosterVersion,
            legacyMembersJson, legacy.Signature), "老客户端 v1.2.30~v1.2.36 验签失败 —— 灰度期会整份花名册丢弃");

        // 反向证据：新中心自己签的那份 Members 规范串与老客户端的重新序列化结果逐字节相同
        Assert.Equal(DepartmentRosterSnapshot.SerializeMembersCanonical(snap.Members), legacyMembersJson);

        // Members 的 JSON 里不许出现 role / skillTokenHash（否则老客户端必然验不过）
        Assert.DoesNotContain("\"role\"", legacyMembersJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("skillTokenHash", legacyMembersJson, StringComparison.OrdinalIgnoreCase);

        // 附带：规范串也能无损回读（供库端/工具类复用）
        var roundTrip = DepartmentRosterSnapshot.DeserializeMembersCanonical(
            DepartmentRosterSnapshot.SerializeMembersCanonical(snap.Members));
        Assert.Equal(snap.Members.Count, roundTrip.Count);
        Assert.Equal(DepartmentRosterSnapshot.SerializeMembersCanonical(snap.Members),
                     DepartmentRosterSnapshot.SerializeMembersCanonical(roundTrip));
    }

    [Fact]
    public void New_Client_Recovers_Admin_From_RolesSignature_And_Fails_Closed_When_Tampered()
    {
        var hubId = Id("b5_roles_hub");
        var store = new RegistryHubStore(Path.Combine(_root, "b5_roles"), hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员乙", "综合所", UserRole.Admin, ["10.91.249.11"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("同事丙", "综合所", UserRole.Member, ["10.91.249.12"], actorRole: UserRole.SuperAdmin).Ok);

        var snap = store.GetDepartmentRosterForUser("超管甲")!;

        var appData = Path.Combine(_root, "b5_roles_client");
        var host = new LanDocRuntimeHost(Cfg(), null, appData);
        try
        {
            host.ApplyVerifiedRolesInPlace(snap, [hubId.PublicKeyPem]);
            Assert.Equal(UserRole.SuperAdmin, snap.Members.Single(m => m.Username == "超管甲").Role);
            Assert.Equal(UserRole.Admin, snap.Members.Single(m => m.Username == "管理员乙").Role);
            Assert.Equal(UserRole.Member, snap.Members.Single(m => m.Username == "同事丙").Role);

            // 篡改 MemberRoles（把普通成员提成超管）→ 全部回退 Member（fail-closed）
            var rolesSig = snap.RolesSignature;
            snap.MemberRoles["同事丙"] = UserRole.SuperAdmin;
            host.ApplyVerifiedRolesInPlace(snap, [hubId.PublicKeyPem]);
            Assert.All(snap.Members, m => Assert.Equal(UserRole.Member, m.Role));

            // 还原角色表、但签名用别人的密钥 → 仍全部回退 Member
            snap.MemberRoles["同事丙"] = UserRole.Member;
            snap.RolesSignature = rolesSig;
            var otherHub = Id("b5_other_hub");
            host.ApplyVerifiedRolesInPlace(snap, [otherHub.PublicKeyPem]);
            Assert.All(snap.Members, m => Assert.Equal(UserRole.Member, m.Role));

            // 完全不给签名（老中心）→ Member，不会误升管理员
            snap.RolesSignature = "";
            host.ApplyVerifiedRolesInPlace(snap, [hubId.PublicKeyPem]);
            Assert.All(snap.Members, m => Assert.Equal(UserRole.Member, m.Role));
        }
        finally
        {
            // LanDocRuntimeHost 不是 IDisposable；不调用任何停止动作（单测不绑 UDP/端口）
        }
    }

    [Fact]
    public void Dept_Roster_Json_On_Disk_Keeps_Roles_And_Reloads_Them_After_Verification()
    {
        var hubId = Id("b5_disk_hub");
        var store = new RegistryHubStore(Path.Combine(_root, "b5_disk"), hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员乙", "综合所", UserRole.Admin, ["10.91.249.11"], actorRole: UserRole.SuperAdmin).Ok);
        var snap = store.GetDepartmentRosterForUser("超管甲")!;

        var appData = Path.Combine(_root, "b5_disk_client");
        Directory.CreateDirectory(appData);
        snap.Save(appData);

        var file = DepartmentRosterSnapshot.DefaultFilePath(appData);
        var raw = File.ReadAllText(file);
        Assert.Contains("memberRoles", raw);
        Assert.Contains("rolesSignature", raw);
        var parsedBack = DepartmentRosterSnapshot.LoadOrEmpty(appData);
        Assert.Contains(parsedBack.Members, m => m.Username == "管理员乙");

        // 落盘后重加载：MemberRoles / RolesSignature 还在，校验后能把 Role 回填
        var reloaded = DepartmentRosterSnapshot.LoadOrEmpty(appData);
        Assert.NotEmpty(reloaded.MemberRoles);
        Assert.False(string.IsNullOrWhiteSpace(reloaded.RolesSignature));
        var host = new LanDocRuntimeHost(new WorkspaceConfig
        {
            OwnerName = "库主甲",
            Department = "示例所",
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                RequireAnchorProbe = false,
                IntranetProbeTargets = [],
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                PinnedHubPublicKeyPem = hubId.PublicKeyPem
            }
        }, null, appData);
        try
        {
            var live = host.GetDepartmentRosterSnapshot();
            Assert.Equal(UserRole.Admin, live.Members.Single(m => m.Username == "管理员乙").Role);
            Assert.Equal(UserRole.SuperAdmin, live.Members.Single(m => m.Username == "超管甲").Role);
        }
        finally
        {
            // LanDocRuntimeHost 不是 IDisposable
        }
    }

    // =============================================================================================
    // 2) 老 Wi-Fi 笔记本首轮心跳 / 会话刷新过渡兼容
    // =============================================================================================

    /// <summary>真实 HTTP：老客户端（v1 签名）调 /register 与 /api/v2/auth/refresh 必须过；调管理员写接口必须 403。</summary>
    private sealed class HubHarness : IAsyncDisposable
    {
        public RegistryHubStore Store { get; }
        public NodeIdentityStore HubId { get; }
        public NodeIdentityStore LaptopId { get; }
        public WebApplication App { get; private set; } = null!;
        public HttpClient Http { get; private set; } = null!;
        public int Port { get; private set; }
        public WorkspaceConfig Config { get; }

        private HubHarness(RegistryHubStore store, NodeIdentityStore hubId, NodeIdentityStore laptopId, WorkspaceConfig cfg)
        {
            Store = store;
            HubId = hubId;
            LaptopId = laptopId;
            Config = cfg;
        }

        public static HubHarness Create(string root)
        {
            Directory.CreateDirectory(root);
            var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
            var store = new RegistryHubStore(Path.Combine(root, "hub_state"), hubId);
            var cfg = new WorkspaceConfig
            {
                EnableLanDiscovery = false,
                Fence = new IntranetFenceConfig
                {
                    EnforceIntranetOnly = false,
                    RequireAnchorProbe = false,
                    IntranetProbeTargets = [],
                    AllowedIntranetCidrs = ["10.91.0.0/16"]
                }
            };
            var laptop = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "laptop_id"));
            return new HubHarness(store, hubId, laptop, cfg);
        }

        public async Task StartAsync()
        {
            App = RegistryHubServerHost.BuildHubApp(Store, () => Config, 0);
            await App.StartAsync();
            Port = new Uri(App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            Http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{Port}")
            };
        }

        /// <summary>用 v1 格式（无 nonce）签名请求并发出。</summary>
        public async Task<HttpResponseMessage> SendLegacySignedAsync(string method, string pathAndQuery, string owner, string body)
        {
            var req = new HttpRequestMessage(new HttpMethod(method), pathAndQuery);
            foreach (var (k, v) in LaptopId.SignOutboundHeaders(method, pathAndQuery, owner))
                req.Headers.TryAddWithoutValidation(k, v);
            // 老客户端不会发 X-LanDoc-Nonce（v1 格式天然没有）
            Assert.False(req.Headers.Contains("X-LanDoc-Nonce"));
            req.Content = new StringContent(body, Encoding.UTF8, "application/json");
            return await Http.SendAsync(req);
        }

        public async ValueTask DisposeAsync()
        {
            try { Http?.Dispose(); } catch { }
            try { if (App is not null) { await App.StopAsync(); await App.DisposeAsync(); } } catch { }
        }
    }

    [Fact]
    public async Task Legacy_V1_Signature_Is_Accepted_For_Register_And_Session_Refresh()
    {
        await using var h = HubHarness.Create(Path.Combine(_root, "b5_v1"));
        h.Store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", h.HubId);
        Assert.True(h.Store.UpsertUser("同事庚", "综合所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);

        // 先把笔记本设备绑上（生产里这一步是激活码完成的；这里直接走登录的激活码分支）
        var (_, _, code) = h.Store.CreateActivationCode("同事庚", UserRole.SuperAdmin);
        Assert.True(h.Store.AuthenticateUser("10.91.249.61", "同事庚", h.LaptopId.DeviceId, h.LaptopId.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "http://127.0.0.1").Ok);

        await h.StartAsync();

        // 老客户端首轮心跳：POST /register 只有 v1 签名（无 nonce），必须放行
        const string regBody = """{"name":"同事庚","port":8766,"lib_name":"同事庚的资料库"}""";
        using var regResp = await h.SendLegacySignedAsync("POST", "/register", "同事庚", regBody);
        var regText = await regResp.Content.ReadAsStringAsync();
        Assert.True(regResp.StatusCode == HttpStatusCode.OK, $"/register 拒绝老客户端 v1 签名：{(int)regResp.StatusCode} {regText}");
        using (var regDoc = JsonDocument.Parse(regText))
        {
            Assert.True(regDoc.RootElement.GetProperty("verified").GetBoolean());
        }

        // 老客户端首轮刷新：POST /api/v2/auth/refresh 只有 v1 签名，必须放行
        const string refreshBody = """{"username":"同事庚"}""";
        using var refreshResp = await h.SendLegacySignedAsync("POST", "/api/v2/auth/refresh", "同事庚", refreshBody);
        var refreshText = await refreshResp.Content.ReadAsStringAsync();
        Assert.True(refreshResp.StatusCode == HttpStatusCode.OK, $"/api/v2/auth/refresh 拒绝老客户端 v1 签名：{(int)refreshResp.StatusCode} {refreshText}");
        using (var rdoc = JsonDocument.Parse(refreshText))
        {
            Assert.True(rdoc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("同事庚", rdoc.RootElement.GetProperty("session").GetProperty("username").GetString());
        }
    }

    [Fact]
    public async Task Legacy_V1_Signature_Is_Still_Rejected_For_Admin_Write_Endpoints()
    {
        await using var h = HubHarness.Create(Path.Combine(_root, "b5_v1_admin"));
        h.Store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", h.HubId);
        Assert.True(h.Store.UpsertUser("同事辛", "综合所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);

        // 把笔记本绑成「管理员」的设备（最坏情况：它本来就有管理角色的账号）
        var (_, _, code) = h.Store.CreateActivationCode("同事辛", UserRole.SuperAdmin);
        Assert.True(h.Store.AuthenticateUser("10.91.249.62", "同事辛", h.LaptopId.DeviceId, h.LaptopId.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "http://127.0.0.1").Ok);
        Assert.True(h.Store.UpsertUser("同事辛", "综合所", UserRole.Admin, [], actorRole: UserRole.SuperAdmin).Ok);

        await h.StartAsync();

        // 管理员写接口带请求体：v1 签名（不绑定 bodySha256）必须被拒 —— 否则改包重放无从发现
        var bodies = new (string Path, string Body)[]
        {
            ("/api/v2/hub/users/upsert", """{"username":"同事辛","department":"综合所","role":"SuperAdmin"}"""),
            ("/api/v2/hub/users/delete", """{"username":"超管甲"}"""),
            ("/api/v2/hub/users/activation-code", """{"username":"同事辛","role":"SuperAdmin"}"""),
            ("/api/v2/hub/users/revoke-device", """{"username":"超管甲","deviceId":"whatever"}""")
        };
        foreach (var (path, body) in bodies)
        {
            using var resp = await h.SendLegacySignedAsync("POST", path, "同事辛", body);
            Assert.True(resp.StatusCode == HttpStatusCode.Forbidden,
                $"{path} 居然接受了老客户端 v1 签名（{(int)resp.StatusCode}）—— 管理接口的 v2 + bodySha256 强度被削弱了");
        }

        // 直接验 GetRequestActorRole：v1 签名 + bodySha256 一律不认（P1-4 语义未变）
        var bodySha = NodeIdentityStore.Sha256Hex("""{"username":"同事辛"}""");
        var legacy = h.LaptopId.SignOutboundHeaders("POST", "/api/v2/hub/users/upsert", "同事辛");
        Assert.Null(h.Store.GetRequestActorRole("10.91.249.62", "POST", "/api/v2/hub/users/upsert", legacy, bodySha));
    }

    [Fact]
    public void V2_Signature_Is_Still_Strictly_Enforced_On_Register_And_Refresh_When_Nonce_Is_Present()
    {
        var hubId = Id("b5_v2_hub");
        var store = new RegistryHubStore(Path.Combine(_root, "b5_v2"), hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("同事壬", "综合所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);

        var laptop = Id("b5_v2_laptop");
        var (_, _, code) = store.CreateActivationCode("同事壬", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.63", "同事壬", laptop.DeviceId, laptop.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "http://127.0.0.1").Ok);

        const string body = """{"name":"同事壬","port":8766,"lib_name":"同事壬的库"}""";
        var bodySha = NodeIdentityStore.Sha256Hex(body);

        // 带 nonce 的 v2 签名：Target + bodySha256 全部正确 → 过
        var good = laptop.SignOutboundHeaders("POST", "/register", "同事壬", "127.0.0.1", bodySha);
        Assert.True(good.ContainsKey("X-LanDoc-Nonce"));
        var entry = store.Register("10.91.249.63", JsonDocument.Parse(body).RootElement, good, "POST", "/register", bodySha);
        Assert.True(entry.Verified);

        // 带 nonce 但请求体被改（bodySha256 对不上）→ 即使端点允许 v1 回退也必须拒
        const string tampered = """{"name":"同事壬","port":8766,"lib_name":"改过的库名"}""";
        var tamperedHeaders = laptop.SignOutboundHeaders("POST", "/register", "同事壬", "127.0.0.1", bodySha);
        Assert.ThrowsAny<Exception>(() =>
            store.Register("10.91.249.64", JsonDocument.Parse(tampered).RootElement, tamperedHeaders, "POST", "/register",
                NodeIdentityStore.Sha256Hex(tampered)));

        // 带 nonce 但拿掉了 X-LanDoc-Target（P1-4：空 Target 直接拒）→ 拒
        var noTarget = new Dictionary<string, string>(good, StringComparer.OrdinalIgnoreCase);
        noTarget.Remove("X-LanDoc-Target");
        Assert.ThrowsAny<Exception>(() =>
            store.Register("10.91.249.65", JsonDocument.Parse(body).RootElement, noTarget, "POST", "/register", bodySha));
    }

    // =============================================================================================
    // 3) 混跑期老桌面端 / 老 Skill 按纯文件名查表兜底
    // =============================================================================================

    private sealed class LibHarness : IAsyncDisposable
    {
        public string Root { get; }
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }
        public HttpClient Owner { get; private set; } = null!;
        public HttpClient Member { get; private set; } = null!;

        private LibHarness(string root) => Root = root;

        public static async Task<LibHarness> StartAsync(string root, bool withDuplicateNames)
        {
            var h = new LibHarness(root);
            var src = Directory.CreateDirectory(Path.Combine(root, "src", "部门资料")).FullName;
            File.WriteAllText(Path.Combine(src, "规程.md"),
                "# 调度规程\n\n水安全与马斯京根演算。\n\n| 站点 | 警戒水位 |\n|---|---|\n| 星子站 | 19.00 |\n", Encoding.UTF8);
            if (withDuplicateNames)
            {
                var nested = Directory.CreateDirectory(Path.Combine(root, "src", "内部", "2026")).FullName;
                File.WriteAllText(Path.Combine(nested, "规程.md"),
                    "# 另一份规程\n\n水安全（2026 内部版）。\n\n| 站点 | 保证水位 |\n|---|---|\n| 星子站 | 20.50 |\n", Encoding.UTF8);
            }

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
            int want = withDuplicateNames ? 2 : 1;
            for (int i = 0; i < 100; i++)
            {
                if (h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= want) break;
                await Task.Delay(120);
            }
            Assert.True(h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= want, "索引未在限时内完成");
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

        public void AsMember(string ip)
        {
            Member.DefaultRequestHeaders.Remove("X-Test-Client-Ip");
            Member.DefaultRequestHeaders.Add("X-Test-Client-Ip", ip);
            Host.ApplyDepartmentRosterForTest(new DepartmentRosterSnapshot
            {
                Department = "ALL",
                RosterVersion = 1,
                SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                HubDeviceId = "b5",
                Members = [new DepartmentMemberAuth { Username = "同事癸", Department = "示例所", StaticIps = [ip] }]
            });
        }

        public async ValueTask DisposeAsync()
        {
            try { Owner.Dispose(); } catch { }
            try { Member.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
        }
    }

    [Fact]
    public async Task Old_Client_Pure_File_Name_Table_Lookup_Hits_When_Unique_And_Never_Leaks_Directories()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "b5_pure_one"), withDuplicateNames: false);
        h.AsMember("10.91.250.91");

        // ① 新版 /api/search 对普通成员只回纯文件名 + doc_ref
        var searchBody = await h.Member.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全"));
        using var sdoc = JsonDocument.Parse(searchBody);
        Assert.Equal("filename", sdoc.RootElement.GetProperty("path_mode").GetString());
        var row = sdoc.RootElement.GetProperty("results").EnumerateArray().First();
        var pureName = row.GetProperty("path").GetString()!;
        Assert.DoesNotContain("/", pureName);
        Assert.Contains("规程", pureName);

        // ② 老桌面端/老 query.py 只传 path=<纯文件名>（不带 doc_ref、不带子目录）→ 唯一命中必须 200
        var tablesResp = await h.Member.GetAsync("/api/tables?path=" + Uri.EscapeDataString("规程.md"));
        Assert.Equal(HttpStatusCode.OK, tablesResp.StatusCode);
        var tablesBody = await tablesResp.Content.ReadAsStringAsync();
        using var tdoc = JsonDocument.Parse(tablesBody);
        // 响应里的 path 对普通成员仍只给纯文件名，绝不暴露目录层级
        var returnedPath = tdoc.RootElement.GetProperty("path").GetString()!;
        Assert.Equal("规程.md", returnedPath);
        Assert.DoesNotContain("部门资料", tablesBody);
        Assert.DoesNotContain("部门资料", returnedPath);
        Assert.True(tdoc.RootElement.GetProperty("count").GetInt32() >= 1);
        var markdown = string.Concat(tdoc.RootElement.GetProperty("tables").EnumerateArray()
            .Select(t => t.GetProperty("markdown").GetString() ?? ""));
        Assert.Contains("星子站", markdown);

        // 不带 .md 后缀的老写法同样要命中（ExtractTables 本来就会补 .md）
        var noExt = await h.Member.GetAsync("/api/tables?path=" + Uri.EscapeDataString("规程"));
        Assert.Equal(HttpStatusCode.OK, noExt.StatusCode);
        using var nDoc = JsonDocument.Parse(await noExt.Content.ReadAsStringAsync());
        Assert.DoesNotContain("/", nDoc.RootElement.GetProperty("path").GetString()!);

        // ③ 根本不存在 → 404（兜底不能变成「随便猜一个」）
        var missing = await h.Member.GetAsync("/api/tables?path=" + Uri.EscapeDataString("根本没有这个文件.md"));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    [Fact]
    public async Task Old_Client_Pure_File_Name_Lookup_Returns_404_When_Name_Is_Ambiguous()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "b5_pure_two"), withDuplicateNames: true);
        h.AsMember("10.91.250.92");

        // 两个目录下都有「规程.md」→ 纯文件名兜底必须失败关闭，引导升级用 doc_ref
        var ambiguous = await h.Member.GetAsync("/api/tables?path=" + Uri.EscapeDataString("规程.md"));
        Assert.Equal(HttpStatusCode.NotFound, ambiguous.StatusCode);
        var ambiguousBody = await ambiguous.Content.ReadAsStringAsync();
        Assert.DoesNotContain("部门资料", ambiguousBody);
        Assert.DoesNotContain("内部", ambiguousBody);

        // 带 doc_ref 仍是普通成员的精确路径：两份都能取到，且回的都是纯文件名
        var searchBody = await h.Member.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全"));
        using var sdoc = JsonDocument.Parse(searchBody);
        var refs = sdoc.RootElement.GetProperty("results").EnumerateArray()
            .Select(r => r.GetProperty("doc_ref").GetString()!).Distinct().ToList();
        Assert.Equal(2, refs.Count);
        foreach (var docRef in refs)
        {
            var ok = await h.Member.GetAsync("/api/tables?doc_ref=" + docRef);
            Assert.True(ok.StatusCode == HttpStatusCode.OK, $"doc_ref={docRef} → {(int)ok.StatusCode}: {await ok.Content.ReadAsStringAsync()}");
            using var okDoc = JsonDocument.Parse(await ok.Content.ReadAsStringAsync());
            Assert.DoesNotContain("/", okDoc.RootElement.GetProperty("path").GetString()!);
        }

        // 库主（看得到目录）按完整 rel_path 取表不受影响（索引里的 rel 是「源相对路径 + .md」）
        var ownerTables = await h.Owner.GetAsync("/api/tables?path=" + Uri.EscapeDataString("src/部门资料/规程.md.md"));
        Assert.Equal(HttpStatusCode.OK, ownerTables.StatusCode);
        using var otDoc = JsonDocument.Parse(await ownerTables.Content.ReadAsStringAsync());
        Assert.Contains("/", otDoc.RootElement.GetProperty("path").GetString()!);
    }

    [Fact]
    public async Task Pure_File_Name_Fallback_Is_Member_Only_And_Never_Applies_To_Owner_Full_Paths()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "b5_pure_dirs"), withDuplicateNames: false);
        h.AsMember("10.91.250.93");

        // 成员带目录但目录写错：完整路径不命中，兜底仍只按「纯文件名」且要求唯一命中 —— 同样安全（响应里依旧只回纯文件名）
        var wrongDir = await h.Member.GetAsync("/api/tables?path=" + Uri.EscapeDataString("别的目录/规程.md"));
        Assert.True(wrongDir.StatusCode == HttpStatusCode.OK,
            $"member wrong-dir → {(int)wrongDir.StatusCode}: {await wrongDir.Content.ReadAsStringAsync()}");
        using var wDoc = JsonDocument.Parse(await wrongDir.Content.ReadAsStringAsync());
        Assert.DoesNotContain("/", wDoc.RootElement.GetProperty("path").GetString()!);

        // 库主/管理员看得到目录：完整 rel_path 不存在就是 404，绝不静默改按文件名猜（否则会拿错文件）
        var ownerWrong = await h.Owner.GetAsync("/api/tables?path=" + Uri.EscapeDataString("别的目录/规程.md"));
        Assert.Equal(HttpStatusCode.NotFound, ownerWrong.StatusCode);
        var ownerRight = await h.Owner.GetAsync("/api/tables?path=" + Uri.EscapeDataString("src/部门资料/规程.md.md"));
        Assert.Equal(HttpStatusCode.OK, ownerRight.StatusCode);
        using var oDoc = JsonDocument.Parse(await ownerRight.Content.ReadAsStringAsync());
        Assert.Contains("/", oDoc.RootElement.GetProperty("path").GetString()!);
    }

    // ---- 纯索引层：兜底扫描只看 .md 且能区分同名 / 支持漏写后缀 ----

    [Fact]
    public async Task Index_Pure_File_Name_Scan_Is_Suffix_Aware_And_Md_Only()
    {
        await using var h = await LibHarness.StartAsync(Path.Combine(_root, "b5_index_scan"), withDuplicateNames: true);
        var index = h.Host.Coordinator.GetPrimaryOrById();
        Assert.NotNull(index);

        var both = index!.FindDocumentPathsByPureFileName("规程.md");
        Assert.Equal(2, both.Count);
        Assert.All(both, p => Assert.EndsWith("规程.md.md", p, StringComparison.OrdinalIgnoreCase));
        Assert.All(both, p => Assert.Contains("/", p));

        // 大小写不敏感 + 漏写 .md 也能找到
        Assert.Equal(2, index.FindDocumentPathsByPureFileName("规程").Count);
        Assert.Equal(2, index.FindDocumentPathsByPureFileName("规程.MD").Count);

        // 带路径的不是「纯文件名」查询，不该兜底
        Assert.Empty(index.FindDocumentPathsByPureFileName("内部/规程.md"));
        Assert.Empty(index.FindDocumentPathsByPureFileName(""));
        Assert.Empty(index.FindDocumentPathsByPureFileName("不存在.md"));
    }
}
