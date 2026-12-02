using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第十轮 hub 分支回归（改写自审查 PoC P1 / P5，见 LanDocShare-review/20261129/poc）。
/// P0-4：固定 IP 登录不再把请求体里的任意公钥绑成管理员设备钥匙，冒用管理员 IP 登录也拿不到管理角色；
/// A-4：「仅指定同事」受限库不再信任 URL 里自报的姓名（Department 库保持兼容，但记审计）；
/// A-2：对端中心桥接条目要落在允许网段，空 allow_cidrs 的桥接条目不再对所有人开放，桥接响应可验签；
/// A-7：设备标识必须由公钥推导；第九轮 #8a/#8b：skill 包条目用正斜杠、指纹只用于中心；
/// T9：清单的发布形态 flavor 进签名并透传；T13：账号列表不下发 browserTokenHash。
/// </summary>
public sealed class Round10HubTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_r10_hub_{Guid.NewGuid():N}");

    public Round10HubTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static IReadOnlyDictionary<string, string> Signed(NodeIdentityStore id, string method, string path)
        => id.SignOutboundHeaders(method, path, id.DeviceId);

    private static WorkspaceConfig HubCfg() => new()
    {
        EnableLanDiscovery = false,
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
    };

    // ------------------------------------------------------------------ P0-4（A-1）

    [Fact]
    public void T1_StaticIp_Login_No_Longer_Binds_Arbitrary_Device_Key()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);
        store.EnsureBootstrapAdmin("超管甲", "综合所", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员甲", "规划院", UserRole.Admin, ["10.91.249.50"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("同事丁", "综合所", UserRole.Member, ["10.91.249.61"], actorRole: UserRole.SuperAdmin).Ok);
        var attacker = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "attacker"));
        const string UpsertPath = "/api/v2/hub/users/upsert";
        HubUserAccount Admin() => store.ListUsers().First(u => u.Username == "管理员甲");

        // 对照：登录之前，攻击者的钥匙无论从哪个 IP（含冒用管理员的固定 IP）都拿不到角色
        Assert.Null(store.GetRequestActorRole("10.91.255.9", "POST", UpsertPath, Signed(attacker, "POST", UpsertPath)));
        Assert.Null(store.GetRequestActorRole("10.91.249.50", "POST", UpsertPath, Signed(attacker, "POST", UpsertPath)));

        // 攻击：冒用管理员登记的固定 IP 登录，请求体里带自己的公钥
        var forged = store.AuthenticateUser("10.91.249.50", "管理员甲", attacker.DeviceId, attacker.PublicKeyPem,
            "冒用者", "", null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.True(forged.Ok);
        Assert.Equal(UserRole.Member, forged.Session!.Role);                 // 固定 IP = 只读身份
        Assert.DoesNotContain(Admin().BoundDevices, d => d.DeviceId == attacker.DeviceId);   // 钥匙没有被绑上去
        Assert.Null(store.GetRequestActorRole("10.91.255.9", "POST", UpsertPath, Signed(attacker, "POST", UpsertPath)));
        Assert.Null(store.GetRequestActorRole("10.91.249.50", "POST", UpsertPath, Signed(attacker, "POST", UpsertPath)));

        // 合法路径：管理员签发的激活码才能绑定设备钥匙，绑定后才拥有账号的角色
        var (_, _, code) = store.CreateActivationCode("管理员甲", UserRole.SuperAdmin);
        var bound = store.AuthenticateUser("10.91.249.9", "管理员甲", attacker.DeviceId, attacker.PublicKeyPem,
            "管理员笔记本", code!.Code, null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.True(bound.Ok);
        Assert.Equal(UserRole.Admin, bound.Session!.Role);
        var dev = Admin().BoundDevices.First(d => d.DeviceId == attacker.DeviceId);
        Assert.Equal("Activation", dev.BoundSource);
        Assert.Equal(UserRole.Admin, store.GetRequestActorRole("10.91.249.9", "POST", UpsertPath, Signed(attacker, "POST", UpsertPath)));

        // 固定 IP 台式机上的管理员：带着激活码登录也能完成绑定（激活码优先于固定 IP 的只读分支）
        var desktop = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "desktop"));
        var (_, _, code3) = store.CreateActivationCode("管理员甲", UserRole.SuperAdmin);
        var onDesktop = store.AuthenticateUser("10.91.249.50", "管理员甲", desktop.DeviceId, desktop.PublicKeyPem,
            "办公台式机", code3!.Code, null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.True(onDesktop.Ok);
        Assert.Equal(UserRole.Admin, onDesktop.Session!.Role);
        Assert.Equal("Activation", Admin().BoundDevices.First(d => d.DeviceId == desktop.DeviceId).BoundSource);

        // A-7：设备标识必须由公钥推导——随手编的 deviceId 绑不上，激活码也不作废
        var rogue = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "rogue"));
        var (_, _, code2) = store.CreateActivationCode("同事丁", UserRole.SuperAdmin);
        var bad = store.AuthenticateUser("10.91.249.10", "同事丁", "dev-roaming-1234", rogue.PublicKeyPem,
            "", code2!.Code, null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.False(bad.Ok);
        Assert.DoesNotContain(store.ListUsers().First(u => u.Username == "同事丁").BoundDevices, d => d.DeviceId == "dev-roaming-1234");

        // 兼容：升级前就已绑定的设备（记录里没有 BoundSource = Legacy）照旧是管理员
        var legacyDev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "legacy"));
        var replica = store.ListUsersIncludingTombstones()
            .Select(u => JsonSerializer.Deserialize<HubUserAccount>(JsonSerializer.Serialize(u))!).ToList();
        replica.First(u => u.Username == "管理员甲").BoundDevices.Add(new BoundDevice { DeviceId = legacyDev.DeviceId, PublicKeyPem = legacyDev.PublicKeyPem });
        Assert.Equal("Legacy", replica.First(u => u.Username == "管理员甲").BoundDevices.Last().BoundSource);
        store.MergePeerUsers(replica);
        Assert.Equal(UserRole.Admin, store.GetRequestActorRole("10.91.249.11", "POST", UpsertPath, Signed(legacyDev, "POST", UpsertPath)));

        // 同一签名在时间窗内只能用一次（A-3 / PoC P4）
        var once = Signed(attacker, "POST", "/api/v2/hub/users/delete");
        Assert.Equal(UserRole.Admin, store.GetRequestActorRole("10.91.249.9", "POST", "/api/v2/hub/users/delete", once));
        Assert.Null(store.GetRequestActorRole("10.91.249.9", "POST", "/api/v2/hub/users/delete", once));
    }

    [Fact]
    public async Task T1_Http_Forged_Admin_Login_Still_Cannot_Manage_Users()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);
        // 管理员的固定 IP 设成回环，模拟「请求来源恰好是管理员登记的 IP」
        store.EnsureBootstrapAdmin("超管甲", "综合所", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员甲", "规划院", UserRole.Admin, ["127.0.0.1"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("同事丁", "综合所", UserRole.Member, ["10.91.249.61"], actorRole: UserRole.SuperAdmin).Ok);
        var attacker = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "attacker"));

        var hubPort = NetworkUtils.PickAvailablePort(18979);
        var cfg = HubCfg();
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => cfg, hubPort);
        await hubApp.StartAsync();
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{hubPort}") };

        // 登录前：攻击者签名 + 不带本机令牌 → 403
        async Task<HttpResponseMessage> UpsertAsync()
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/users/upsert");
            foreach (var (hk, hv) in Signed(attacker, "POST", "/api/v2/hub/users/upsert"))
                req.Headers.TryAddWithoutValidation(hk, hv);
            req.Content = JsonContent.Create(new { username = "同事丁", department = "综合所", role = "Admin", staticIps = new[] { "10.91.249.61" }, enabled = true });
            return await http.SendAsync(req);
        }
        Assert.Equal(HttpStatusCode.Forbidden, (await UpsertAsync()).StatusCode);

        // 冒用管理员固定 IP 登录：成功，但只是只读身份
        var login = await http.PostAsJsonAsync("/api/v2/auth/login", new
        {
            username = "管理员甲", deviceId = attacker.DeviceId, publicKeyPem = attacker.PublicKeyPem, deviceLabel = "冒用者", activationCode = ""
        });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        using var loginDoc = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
        Assert.Equal("Member", loginDoc.RootElement.GetProperty("session").GetProperty("role").GetString());

        // 登录后：同一请求仍是 403，角色没有被改
        Assert.Equal(HttpStatusCode.Forbidden, (await UpsertAsync()).StatusCode);
        Assert.Equal(UserRole.Member, store.ListUsers().First(u => u.Username == "同事丁").Role);

        // 列账号也要管理员设备签名
        var list = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/users");
        foreach (var (hk, hv) in Signed(attacker, "GET", "/api/v2/hub/users"))
            list.Headers.TryAddWithoutValidation(hk, hv);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.SendAsync(list)).StatusCode);
    }

    // ------------------------------------------------------------------ 集成粘合：中心机库主的固定 IP 必须进花名册

    [Fact]
    public void Bootstrap_Admin_Gets_The_Hub_Machines_Nic_Ip_But_Never_Loopback()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);
        // 中心机的活动 IP 是本机网卡地址：必须登记为库主的固定 IP，否则本机没带令牌的客户端（如本机 AI Skill）按成员路径访问时是 ip not registered
        store.EnsureBootstrapAdmin("管理员甲", "规划院", "10.91.249.50", hubId);
        Assert.Contains("10.91.249.50", store.ListUsers().First(u => u.Username == "管理员甲").StaticIps);
        // 重复调用不重复登记
        store.EnsureBootstrapAdmin("管理员甲", "规划院", "10.91.249.50", hubId);
        Assert.Single(store.ListUsers().First(u => u.Username == "管理员甲").StaticIps);
        // 回环地址不登记
        store.EnsureBootstrapAdmin("管理员甲", "规划院", "127.0.0.1", hubId);
        Assert.DoesNotContain("127.0.0.1", store.ListUsers().First(u => u.Username == "管理员甲").StaticIps);
    }

    // ------------------------------------------------------------------ A-4

    [Fact]
    public void T2_Libraries_Restricted_Entry_Ignores_Self_Reported_Name()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);
        store.EnsureBootstrapAdmin("超管甲", "综合所", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("丙", "综合所", UserRole.Member, ["10.91.249.60"], actorRole: UserRole.SuperAdmin).Ok);
        var laptop = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "laptop"));
        var otherLaptop = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "other_laptop"));
        var (_, _, code) = store.CreateActivationCode("丙", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.200", "丙", laptop.DeviceId, laptop.PublicKeyPem, "丙的笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "https://hub.example").Ok);

        // P0-1：花名册已启用时 /register 必须先证明身份 —— 丙用它自己登记的固定 IP、超管甲用中心机自己的固定 IP。
        // （本条测的是「受限库不认自报姓名」，登记身份由别的用例覆盖。）
        store.Register("10.91.249.60", JsonDocument.Parse("""{"name":"丙","lib_name":"丙的资料库","port":8766,"doc_count":12,"allow_cidrs":["10.91.0.0/16"],"allow_people":{"丙":"10.91.249.60"}}""").RootElement);
        store.Register("10.91.249.9", JsonDocument.Parse("""{"name":"超管甲","lib_name":"部门共享库","port":8766,"doc_count":7,"allow_cidrs":["10.91.0.0/16"],"scope":"Department"}""").RootElement);
        string[] cidrs = ["10.91.0.0/16"];

        // 对照：陌生 IP 不报名字 → 两个都看不到
        Assert.Empty(store.GetVisibleLibraries("10.91.253.99", "", null, "GET", "/libraries", cidrs));

        // Department 库：v1.3.1 P1-2 收紧 —— 未验身的自报姓名一律拿不到任何库（含 ip/port/url）。
        // 旧版「AI Skill 的 Wi-Fi 笔记本靠自报姓名可见」会被任何人仿冒；现在必须固定 IP / 设备签名证明身份。
        var byName = store.GetVisibleLibraries("10.91.253.99", "丙", null, "GET", "/libraries", cidrs);
        Assert.Empty(byName);                                                                    // 未验身 ？name= 零泄露
        Assert.DoesNotContain(byName, x => (string)x["key"] == "10.91.249.9:8766");     // Department 库不再认自报姓名
        Assert.DoesNotContain(byName, x => (string)x["key"] == "10.91.249.60:8766");     // 受限库不认自报姓名
        Assert.Contains(store.ReadAuditLines(), l => l.Contains("libraries.name-unverified"));

        // 受限库：名单里登记的 IP，或名单里设备的有效签名
        Assert.Contains(store.GetVisibleLibraries("10.91.249.60", "", null, "GET", "/libraries", cidrs), x => (string)x["key"] == "10.91.249.60:8766");
        var signed = Signed(laptop, "GET", "/libraries");
        Assert.Contains(store.GetVisibleLibraries("10.91.249.200", "丙", signed, "GET", "/libraries", cidrs), x => (string)x["key"] == "10.91.249.60:8766");
        // 别人的设备签名 + 自报「丙」→ 不行
        var other = Signed(otherLaptop, "GET", "/libraries");
        Assert.DoesNotContain(store.GetVisibleLibraries("10.91.249.201", "丙", other, "GET", "/libraries", cidrs), x => (string)x["key"] == "10.91.249.60:8766");
    }

    // ------------------------------------------------------------------ A-2

    [Fact]
    public void T3_PeerHub_Bridge_Validates_Cidr_Port_And_Response_Signature()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var otherId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "other_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);

        var merged = store.MergePeerHubLibraries(
        [
            new RegisteredLibraryEntry { Key = "10.91.249.66:8766", Ip = "10.91.249.66", Port = 8766, Name = "同事戊", LibName = "同事戊的资料库", DocCount = 12 },
            new RegisteredLibraryEntry { Key = "10.99.1.5:8766", Ip = "10.99.1.5", Port = 8766, Name = "冒名", LibName = "冒名的资料库", DocCount = 99999 },
            new RegisteredLibraryEntry { Key = "10.91.249.67:70000", Ip = "10.91.249.67", Port = 70000, Name = "坏端口" },
            new RegisteredLibraryEntry { Key = "8.8.8.8:80", Ip = "8.8.8.8", Port = 80, Name = "公网" },
        ], null, 0, allowedCidrs: ["10.91.0.0/16"]);
        Assert.Equal(1, merged);
        string[] cidrs = ["10.91.0.0/16"];

        var inCidr = store.GetVisibleLibraries("10.91.253.99", "", null, "GET", "/libraries", cidrs);
        Assert.Contains(inCidr, x => (string)x["key"] == "10.91.249.66:8766");
        Assert.DoesNotContain(inCidr, x => ((string)x["key"]).StartsWith("10.99.") || ((string)x["key"]).StartsWith("8.8."));
        // 空allow_cidrs 的桥接条目不再对所有人开放：来源不在任何允许网段（调用方没给网段）就看不到
        Assert.Empty(store.GetVisibleLibraries("10.91.253.99", "", null, "GET", "/libraries", null));

        // 桥接响应验签：本中心签的认；body 被改、或换一把钥匙 → 不认
        var body = Encoding.UTF8.GetBytes("""{"count":0,"libraries":[]}""");
        var (ts, nonce, sig) = store.SignHubLibrariesResponse(body);
        var headers = new Dictionary<string, string>
        {
            ["X-LanDoc-Device"] = hubId.DeviceId, ["X-LanDoc-Ts"] = ts, ["X-LanDoc-Nonce"] = nonce, ["X-LanDoc-Sig"] = sig
        };
        Assert.True(LanDocRuntimeHost.VerifyPeerHubLibrariesSignature(headers, body, [hubId.PublicKeyPem]));
        Assert.False(LanDocRuntimeHost.VerifyPeerHubLibrariesSignature(headers, Encoding.UTF8.GetBytes("""{"count":1,"libraries":[{"name":"x"}]}"""), [hubId.PublicKeyPem]));
        Assert.False(LanDocRuntimeHost.VerifyPeerHubLibrariesSignature(headers, body, [otherId.PublicKeyPem]));
    }

    // ------------------------------------------------------------------ 第九轮 #8a / #8b / T13

    [Fact]
    public async Task T7_T8_T13_Skill_Zip_Entries_Pin_Scope_And_User_List_Hygiene()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);
        store.EnsureBootstrapAdmin("管理员甲", "规划院", "10.91.249.50", hubId);
        Assert.True(store.UpsertUser("同事丁", "综合所", UserRole.Member, ["10.91.249.61"], actorRole: UserRole.SuperAdmin).Ok);
        var laptop = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "laptop"));
        var (_, _, code) = store.CreateActivationCode("同事丁", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.200", "同事丁", laptop.DeviceId, laptop.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "https://hub.example").Ok);

        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            RegistryUrl = "https://10.91.249.9:8769",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                PinnedHubCertSha256 = "4792394c1cb38077da26778931b63d61bc1e97c3167a4edb14627c0d3d6e3da9"
            }
        };
        var hubPort = NetworkUtils.PickAvailablePort(19079);
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => cfg, hubPort);
        await hubApp.StartAsync();
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{hubPort}") };

        // #8a：ZIP 条目一律正斜杠，脚本落在 scripts/ 下
        var zipBytes = await http.GetByteArrayAsync("/skill.zip");
        using var zip = new ZipArchive(new MemoryStream(zipBytes));
        var names = zip.Entries.Select(e => e.FullName).ToList();
        Assert.Contains("lan-lib-search/scripts/query.py", names);
        Assert.Contains("lan-lib-search/scripts/config.json", names);
        Assert.DoesNotContain(names, n => n.Contains('\\'));
        // #8b：中心地址取配置而不是请求 Host；指纹只用于中心地址
        using var cfgEntry = zip.GetEntry("lan-lib-search/scripts/config.json")!.Open();
        using var cfgDoc = JsonDocument.Parse(cfgEntry);
        Assert.Equal("https://10.91.249.9:8769", cfgDoc.RootElement.GetProperty("registry").GetString());
        Assert.Equal("hub", cfgDoc.RootElement.GetProperty("pin_scope").GetString());
        Assert.Equal(cfg.Fence.PinnedHubCertSha256, cfgDoc.RootElement.GetProperty("hub_cert_sha256").GetString());

        // T13：账号列表保留公钥（界面显示设备用），但不下发浏览器令牌哈希
        var list = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/users");
        foreach (var (hk, hv) in Signed(laptop, "GET", "/api/v2/hub/users"))
            list.Headers.TryAddWithoutValidation(hk, hv);
        using var resp = await http.SendAsync(list);
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);   // 同事丁是 Member：签名有效但角色不够
        var adminList = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/users");
        foreach (var (hk, hv) in Signed(hubId, "GET", "/api/v2/hub/users"))   // 中心机自己的设备 = 管理员
            adminList.Headers.TryAddWithoutValidation(hk, hv);
        adminList.Headers.TryAddWithoutValidation("X-LanDoc-Admin", hubId.LocalAdminToken);
        using var ok = await http.SendAsync(adminList);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        var body = await ok.Content.ReadAsStringAsync();
        Assert.Contains("publicKeyPem", body);
        Assert.DoesNotContain("browserTokenHash", body);
        Assert.Contains("boundSource", body);
    }

    // ------------------------------------------------------------------ T9：清单 flavor

    [Fact]
    public async Task T9_Release_Manifest_Flavor_Is_Signed_And_Passed_Through()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var releaseKey = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "release_key"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);
        var zipPath = Path.Combine(_root, "LanDocShare.zip");
        using (var za = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            using var s = za.CreateEntry("LanDocShare.exe").Open();
            var b = Encoding.UTF8.GetBytes("dummy-exe");
            s.Write(b, 0, b.Length);
        }
        var zipBytes = await File.ReadAllBytesAsync(zipPath);
        var sha = Convert.ToHexString(SHA256.HashData(zipBytes)).ToLowerInvariant();
        var newerVersion = (int.Parse(AppConstants.Version.Split('.')[0]) + 1) + ".0.0";
        File.WriteAllText(Path.Combine(_root, "latest.json"), JsonSerializer.Serialize(new
        {
            version = newerVersion,
            sha256 = sha,
            size = zipBytes.Length,
            flavor = "fx-dependent",
            released_at = "2026-11-30 12:00:00",
            notes = new[] { "测试发版说明" },
            release_signature = releaseKey.SignReleaseManifest(newerVersion, sha, zipBytes.Length, "fx-dependent")
        }));

        var hubCfg = new WorkspaceConfig
        {
            HubPackageZipPath = zipPath,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
        };
        var hubPort = NetworkUtils.PickAvailablePort(19179);
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => hubCfg, hubPort);
        await hubApp.StartAsync();
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{hubPort}") };
        using var doc = JsonDocument.Parse(await http.GetStringAsync("/api/update"));
        var m = doc.RootElement;
        Assert.Equal("fx-dependent", m.GetProperty("flavor").GetString());
        Assert.Equal(sha, m.GetProperty("sha256").GetString());
        Assert.Equal(zipBytes.LongLength, m.GetProperty("size").GetInt64());

        // 中心身份签名与发版签名都把 flavor 签了进去：带 flavor 验得过，不带 flavor 验不过
        Assert.True(NodeIdentityStore.VerifyReleaseManifest(hubId.PublicKeyPem, newerVersion, sha, zipBytes.Length, m.GetProperty("signature").GetString()!, "fx-dependent"));
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(hubId.PublicKeyPem, newerVersion, sha, zipBytes.LongLength, m.GetProperty("signature").GetString()!));
        Assert.True(NodeIdentityStore.VerifyReleaseManifest(releaseKey.PublicKeyPem, newerVersion, sha, zipBytes.Length, m.GetProperty("releaseSignature").GetString()!, "fx-dependent"));
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(releaseKey.PublicKeyPem, newerVersion, sha, zipBytes.Length, m.GetProperty("releaseSignature").GetString()!, "self-contained"));
    }
}
