using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第十轮 core-sec 回归测试（对应 PoC P2/P4 与复审 E-2/E-3/E-6/A-5/A-11/B-6）。
/// 全部用临时目录 + 198.51.100.0/24（TEST-NET-2）网段，不碰现网 10.91.x / 8766 / 48766。
/// </summary>
public sealed class Round10CoreTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_r10core_{Guid.NewGuid():N}");
    public Round10CoreTests() => Directory.CreateDirectory(_root);
    public void Dispose() { try { Directory.Delete(_root, recursive: true); } catch { } }

    private NodeIdentityStore NewIdentity() => NodeIdentityStore.LoadOrCreate(Path.Combine(_root, Guid.NewGuid().ToString("N")));

    private sealed record AuthFixture(WorkspaceConfig Cfg, IntranetFenceService Fence, PeerAuthService Auth, List<AuthorizedPeer> Peers, NodeIdentityStore Owner, NodeIdentityStore Laptop);

    private AuthFixture NewAuth(Action<WorkspaceConfig>? tune = null, Func<string?>? getSelfHostPort = null, bool withBoundLaptop = true)
    {
        var peers = new List<AuthorizedPeer>
        {
            new() { Name = "同事戊", Department = "审查测试所", StaticIps = ["198.51.100.8"] }
        };
        NodeIdentityStore? laptop = null;
        if (withBoundLaptop)
        {
            laptop = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "laptop_" + Guid.NewGuid().ToString("N")));
            peers.Add(new AuthorizedPeer { Name = "笔记本乙", Department = "审查测试所", StaticIps = [], BoundDevices = [] });
            peers[1].BoundDevices.Add(new BoundDevice { DeviceId = laptop.DeviceId, DeviceLabel = "乙的笔记本", PublicKeyPem = laptop.PublicKeyPem, BoundSource = "Activation" });
        }
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主丁",
            LoadedFromPath = Path.Combine(_root, "ws.json"),
            DefaultScope = ShareScope.Department,
            EnableLanDiscovery = false,
            RegistryUrl = "",
            BackupRegistryUrls = [],
            StrictStaticIpOnly = false,
            AllowedPeers = peers,
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                RequireAnchorProbe = false,
                IntranetProbeTargets = [],
                AllowedIntranetCidrs = ["198.51.100.0/24"],
                DeniedCidrs = []
            }
        };
        tune?.Invoke(cfg);
        var owner = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "owner_" + Guid.NewGuid().ToString("N")));
        var fence = new IntranetFenceService(() => cfg);
        var auth = new PeerAuthService(() => cfg, fence, owner, getDepartmentPeers: () => peers, getSelfHostPort: getSelfHostPort);
        return new AuthFixture(cfg, fence, auth, peers, owner, laptop ?? owner);
    }

    // ------------------------------------------------------------------ T1：回环不再自动等于 Owner

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.2")]
    [InlineData("::1")]
    public void Loopback_Without_Admin_Token_Is_Not_Owner(string ip)
    {
        var f = NewAuth();
        // PoC P2 (c)：以前回环一律 IsOwner=true，连 LocalOnly 库都能读
        var d = f.Auth.Authorize(ip, "GET", "/api/search?q=x", "", null, null, null);
        Assert.False(d.Allowed);
        Assert.False(d.IsOwner);
        Assert.Equal(403, d.HttpStatus);
        Assert.Equal("local request requires admin token", d.Reason);

        var d2 = f.Auth.Authorize(ip, "GET", "/api/search?q=x", "", "", null, null, new LibraryProfile { Name = "仅本机库", Scope = ShareScope.LocalOnly });
        Assert.False(d2.Allowed);
        Assert.Equal("local request requires admin token", d2.Reason);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.2")]
    [InlineData("::1")]
    public void Loopback_With_Correct_Admin_Token_Is_Owner_Even_When_Paused_Or_LocalOnly(string ip)
    {
        var f = NewAuth();
        var lib = new LibraryProfile { Name = "仅本机库", Scope = ShareScope.LocalOnly };
        var ok = f.Auth.Authorize(ip, "GET", "/api/search?q=x", "", f.Owner.LocalAdminToken, null, null, lib);
        Assert.True(ok.Allowed);
        Assert.True(ok.IsOwner);
        Assert.Equal("Owner", ok.AuthMethod);

        f.Cfg.Paused = true;
        var paused = f.Auth.Authorize(ip, "GET", "/api/search?q=x", "", f.Owner.LocalAdminToken, null, null, lib);
        Assert.True(paused.Allowed && paused.IsOwner);
    }

    [Theory]
    [InlineData("wrong-token")]
    [InlineData("")]
    [InlineData("   ")]
    public void Loopback_With_Wrong_Admin_Token_Is_Denied(string token)
    {
        var f = NewAuth();
        var d = f.Auth.Authorize("127.0.0.1", "GET", "/api/search?q=x", "", token, null, null);
        Assert.False(d.Allowed);
        Assert.False(d.IsOwner);
        Assert.Equal(403, d.HttpStatus);
        Assert.Equal("local request requires admin token", d.Reason);
    }

    [Fact]
    public void FixedTimeTokenEquals_Rejects_Empty_And_Length_Mismatch()
    {
        Assert.True(PeerAuthService.FixedTimeTokenEquals("abc", "abc"));
        Assert.True(PeerAuthService.FixedTimeTokenEquals(" abc ", "abc"));
        Assert.False(PeerAuthService.FixedTimeTokenEquals("", "abc"));
        Assert.False(PeerAuthService.FixedTimeTokenEquals(null, "abc"));
        Assert.False(PeerAuthService.FixedTimeTokenEquals("abc", ""));
        Assert.False(PeerAuthService.FixedTimeTokenEquals("abcd", "abc"));
    }

    [Fact]
    public void Loopback_Admin_Token_May_Come_From_The_Header_Dictionary()
    {
        var f = NewAuth();
        // 调用方第 5 参传 null（LibraryServerBuilder 当前写法）时，请求头字典里的 X-LanDoc-Admin 同样有效
        var ok = f.Auth.Authorize("127.0.0.1", "GET", "/api/search?q=x", "", null,
            new Dictionary<string, string> { ["X-LanDoc-Admin"] = f.Owner.LocalAdminToken }, null);
        Assert.True(ok.Allowed && ok.IsOwner);
        var bad = f.Auth.Authorize("127.0.0.1", "GET", "/api/search?q=x", "", null,
            new Dictionary<string, string> { ["X-LanDoc-Admin"] = "nope" }, null);
        Assert.False(bad.Allowed);
        Assert.Equal("local request requires admin token", bad.Reason);
    }

    [Fact]
    public void Local_Nic_Ip_Is_Not_Owner_Even_If_Loopback_Or_Local_Says_So()
    {
        var f = NewAuth();
        // 本机真实网卡 IP（若有）：IsLoopbackOrLocal == true，但鉴权不得因此成为 Owner
        var nicIp = NetworkUtils.GetLocalIps().FirstOrDefault(x => !NetworkUtils.IsLoopback(x)) ?? "198.51.100.8";
        Assert.True(NetworkUtils.IsLoopbackOrLocal(nicIp) || nicIp == "198.51.100.8");
        f.Cfg.Fence.AllowedIntranetCidrs = ["0.0.0.0/0", "::/0"];
        var d = f.Auth.Authorize(nicIp, "GET", "/api/search?q=x", "", null, null, null);
        Assert.False(d.IsOwner);
        Assert.NotEqual("Owner", d.AuthMethod);
        // 回环 + 本机网卡 IP 都在 AllowedCidr 里：只有回环+token 才是 Owner
        var owner = f.Auth.Authorize("127.0.0.1", "GET", "/api/search?q=x", "", f.Owner.LocalAdminToken, null, null);
        Assert.True(owner.IsOwner);
    }

    [Fact]
    public void Remote_Visitor_With_Admin_Token_Is_Still_Denied()
    {
        var f = NewAuth();
        // 管理令牌不能把远端访客提升为 Owner（令牌正确也不行）
        var d = f.Auth.Authorize("198.51.100.99", "GET", "/api/search?q=x", "", f.Owner.LocalAdminToken, null, null);
        Assert.False(d.Allowed);
        Assert.False(d.IsOwner);
        Assert.Equal(401, d.HttpStatus); // 走正常花名册判定（未登记 IP）
        Assert.Equal("ip not registered", d.Reason);
    }

    // ------------------------------------------------------------------ T2：签名绑定目标 + 重放缓存

    [Fact]
    public void Legacy_Signature_Is_Accepted_Once_Then_Rejected_As_Replay()
    {
        var f = NewAuth();
        var yi = f.Laptop;
        const string path = "/api/search?q=x&limit=10";
        var hdrs = yi.SignOutboundHeaders("GET", path, "笔记本乙");
        Assert.False(hdrs.ContainsKey("X-LanDoc-Nonce"));

        var first = f.Auth.Authorize("198.51.100.200", "GET", path, "", null, hdrs, null);
        Assert.True(first.Allowed);
        Assert.Equal("笔记本乙", first.AuditName);
        Assert.Equal("DeptDeviceKey", first.AuthMethod);

        var second = f.Auth.Authorize("198.51.100.200", "GET", path, "", null, hdrs, null);
        Assert.False(second.Allowed);
        Assert.Equal(401, second.HttpStatus);
        Assert.Equal("replay detected", second.Reason);

        // 换一组新签名（新 ts/新随机数）照常可用
        var fresh = yi.SignOutboundHeaders("GET", path, "笔记本乙");
        Assert.True(f.Auth.Authorize("198.51.100.200", "GET", path, "", null, fresh, null).Allowed);
    }

    [Fact]
    public void V2_Signature_Bound_To_Another_Library_Is_Rejected()
    {
        const string path = "/api/search?q=secret&limit=10";
        var f = NewAuth(getSelfHostPort: () => "198.51.100.5:8766");
        var yi = f.Laptop;

        // 受害者签给 198.51.100.9:8766 的请求被搬到本库（198.51.100.5:8766）重放
        var stolen = yi.SignOutboundHeaders("GET", path, "笔记本乙", "198.51.100.9:8766");
        Assert.True(stolen.ContainsKey("X-LanDoc-Nonce"));
        var d = f.Auth.Authorize("198.51.100.200", "GET", path, "", null, stolen, null);
        Assert.False(d.Allowed);
        Assert.Equal(401, d.HttpStatus);
        Assert.Equal("signature target mismatch", d.Reason);

        // 改 X-LanDoc-Target 头冒充本库：签名里签的是别的目标 → 验签失败
        var forged = new Dictionary<string, string>(stolen) { ["X-LanDoc-Target"] = "198.51.100.5:8766" };
        var d2 = f.Auth.Authorize("198.51.100.200", "GET", path, "", null, forged, null);
        Assert.False(d2.Allowed);
        Assert.Equal(401, d2.HttpStatus);
    }

    [Fact]
    public void V2_Signature_With_Correct_Target_Is_Accepted_And_Not_Replayable()
    {
        const string path = "/api/search?q=x&limit=10";
        var f = NewAuth(getSelfHostPort: () => "198.51.100.5:8766");
        var yi = f.Laptop;

        var hdrs = yi.SignOutboundHeaders("GET", path, "笔记本乙", "198.51.100.5:8766");
        var ok = f.Auth.Authorize("198.51.100.200", "GET", path, "", null, hdrs, null);
        Assert.True(ok.Allowed);
        Assert.Equal("DeptDeviceKey", ok.AuthMethod);

        var again = f.Auth.Authorize("198.51.100.200", "GET", path, "", null, hdrs, null);
        Assert.False(again.Allowed);
        Assert.Equal("replay detected", again.Reason);

        // 多网卡：对方从本机回环地址打进来（端口一致、主机是本机地址）也算本机
        var viaLoop = yi.SignOutboundHeaders("GET", path, "笔记本乙", "127.0.0.1:8766");
        Assert.True(f.Auth.Authorize("198.51.100.200", "GET", path, "", null, viaLoop, null).Allowed);
    }

    [Fact]
    public void V2_Signature_Target_Check_Is_Skipped_When_Self_Address_Unknown()
    {
        const string path = "/api/search?q=x&limit=10";
        var f = NewAuth(getSelfHostPort: null); // 拿不到本机 host:port → 跳过目标校验（仍受重放缓存约束）
        var yi = f.Laptop;
        var hdrs = yi.SignOutboundHeaders("GET", path, "笔记本乙", "198.51.100.9:8766");
        Assert.True(f.Auth.Authorize("198.51.100.200", "GET", path, "", null, hdrs, null).Allowed);
        Assert.False(f.Auth.Authorize("198.51.100.200", "GET", path, "", null, hdrs, null).Allowed);
    }

    // ------------------------------------------------------------------ T3：UDP 发现验签 / 花名册优先 / 过期清理 / 安全解析

    private sealed record FedFixture(WorkspaceConfig Cfg, IntranetFenceService Fence, DiscoveryAndFederationService Fed, List<AuthorizedPeer> Peers, NodeIdentityStore Identity);

    private FedFixture NewFed()
    {
        var laptop = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "fed_laptop_" + Guid.NewGuid().ToString("N")));
        var peers = new List<AuthorizedPeer>
        {
            new() { Name = "同事戊", Department = "审查测试所", StaticIps = ["198.51.100.8"], BoundDevices = [] }
        };
        peers[0].BoundDevices.Add(new BoundDevice { DeviceId = laptop.DeviceId, DeviceLabel = "戊的笔记本", PublicKeyPem = laptop.PublicKeyPem, BoundSource = "Activation" });
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主丁",
            LoadedFromPath = Path.Combine(_root, "ws.json"),
            DefaultScope = ShareScope.Department,
            EnableLanDiscovery = false,
            RegistryUrl = "",
            BackupRegistryUrls = [],
            AllowedPeers = peers,
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false, RequireAnchorProbe = false, IntranetProbeTargets = [],
                AllowedIntranetCidrs = ["198.51.100.0/24"], DeniedCidrs = []
            }
        };
        var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "fed_owner_" + Guid.NewGuid().ToString("N")));
        var fence = new IntranetFenceService(() => cfg);
        var fed = new DiscoveryAndFederationService(() => cfg, fence, identity, () => (8766, 0, "测试库"), getDeptPeers: () => peers);
        return new FedFixture(cfg, fence, fed, peers, laptop);
    }

    private static string Beacon(string owner, string ip, int port, string? dev = null, string? ts = null, string? sig = null, string lib = "同事资料库")
    {
        var dict = new Dictionary<string, object>
        {
            ["svc"] = "landoc-beacon", ["owner"] = owner, ["dept"] = "审查测试所", ["lib"] = lib,
            ["port"] = port, ["https"] = false, ["docs"] = 1200, ["ver"] = "1.2.26", ["scope"] = "Department", ["peers"] = Array.Empty<string>()
        };
        if (dev is not null) dict["dev"] = dev;
        if (ts is not null) dict["ts"] = ts;
        if (sig is not null) dict["sig"] = sig;
        return JsonSerializer.Serialize(dict);
    }

    private static string SignBeacon(NodeIdentityStore id, string owner, string ip, int port, string ts)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(id.PrivateKeyPem);
        return Convert.ToBase64String(ecdsa.SignData(System.Text.Encoding.UTF8.GetBytes($"landoc-beacon|{owner}|{ip}|{port}|{ts}"), HashAlgorithmName.SHA256));
    }

    [Fact]
    public async Task Unsigned_Beacon_Is_Listed_Unverified_And_Excluded_From_Search_When_Roster_Exists()
    {
        var f = NewFed();
        Assert.True(f.Fed.TryHandleBeacon(Beacon("伪造者", "198.51.100.77", 80), "198.51.100.77"));
        Assert.Equal(1, f.Fed.UdpPeerCount);

        var libs = await f.Fed.GetAccessibleLibrariesAsync(includeSelf: false);
        var udp = Assert.Single(libs, l => l.Source == "lan-udp");
        Assert.False(udp.Verified);
        Assert.False(f.Fed.IsSearchTarget(udp));

        // 花名册为空（纯局域网模式）→ 旧行为：照常作为目标
        var lan = new DiscoveryAndFederationService(() => f.Cfg, f.Fence, f.Identity, () => (8766, 0, "测试库"), getDeptPeers: () => Array.Empty<AuthorizedPeer>());
        using (lan)
            Assert.True(lan.IsSearchTarget(udp));

        // JSON 向后兼容：verified 默认 false
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(udp, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
        Assert.False(doc.RootElement.GetProperty("verified").GetBoolean());
    }

    [Fact]
    public async Task Forged_Beacon_With_Bogus_Signature_Is_Not_Verified()
    {
        var f = NewFed();
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        Assert.True(f.Fed.TryHandleBeacon(Beacon("同事戊", "198.51.100.8", 8766, f.Identity.DeviceId, ts, Convert.ToBase64String(new byte[64])), "198.51.100.8"));
        var gotLibs = await f.Fed.GetAccessibleLibrariesAsync(includeSelf: false);
        var lib = Assert.Single(gotLibs, l => l.Source == "lan-udp");
        Assert.False(lib.Verified);
    }

    [Fact]
    public async Task Signed_Beacon_From_Trusted_Device_Is_Verified_And_Searched()
    {
        var f = NewFed();
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var sig = SignBeacon(f.Identity, "同事戊", "198.51.100.8", 8766, ts);
        Assert.True(f.Fed.TryHandleBeacon(Beacon("同事戊", "198.51.100.8", 8766, f.Identity.DeviceId, ts, sig), "198.51.100.8"));
        var gotLibs = await f.Fed.GetAccessibleLibrariesAsync(includeSelf: false);
        var lib = Assert.Single(gotLibs, l => l.Source == "lan-udp");
        Assert.True(lib.Verified);
        Assert.True(f.Fed.IsSearchTarget(lib));
        Assert.Equal("同事戊", lib.OwnerName);
    }

    [Theory]
    [InlineData("同事己", null, 0)]        // owner 不是该设备所属账号
    [InlineData("同事戊", "-400", 0)]      // ts 过期（>300 s）
    [InlineData("同事戊", null, 1)]        // 签名里的 ip 不是 UDP 源地址
    public async Task Signed_Beacon_Fails_When_Owner_Timestamp_Or_SourceIp_Mismatch(string owner, string? tsOffset, int ipMode)
    {
        var f = NewFed();
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var tsText = (tsOffset is null ? ts : ts + long.Parse(tsOffset)).ToString();
        var signedIp = ipMode == 0 ? "198.51.100.8" : "198.51.100.8";
        var senderIp = ipMode == 0 ? "198.51.100.8" : "198.51.100.9";
        var sig = SignBeacon(f.Identity, owner, signedIp, 8766, tsText);
        Assert.True(f.Fed.TryHandleBeacon(Beacon(owner, senderIp, 8766, f.Identity.DeviceId, tsText, sig), senderIp));
        var gotLibs = await f.Fed.GetAccessibleLibrariesAsync(includeSelf: false);
        var lib = Assert.Single(gotLibs, l => l.Source == "lan-udp");
        Assert.False(lib.Verified);
    }

    [Fact]
    public async Task Registry_Entry_Wins_Over_Udp_Entry_With_Same_Key()
    {
        var f = NewFed();
        Assert.True(f.Fed.TryHandleBeacon(Beacon("冒名", "198.51.100.8", 8766, lib: "UDP 冒名库"), "198.51.100.8"));
        Assert.True(f.Fed.TryHandleBeacon(Beacon("另一个", "198.51.100.9", 8766), "198.51.100.9"));

        var merged = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        var merge = typeof(DiscoveryAndFederationService).GetMethod("MergeRegistryPayload", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var payload = """{"count":1,"libraries":[{"key":"198.51.100.8:8766","name":"同事戊","ip":"198.51.100.8","port":8766,"lib_name":"中心登记库","doc_count":5,"version":"1.2.26","department":"审查测试所","scope":"Department","last_seen":"2026-11-29 10:00:00","age_seconds":3,"online":true}]}""";
        merge.Invoke(f.Fed, [payload, "registry", "0.0.0.0", 8766, merged]);
        Assert.Equal("中心登记库", Assert.Single(merged.Values).LibName);

        // 与 GetAccessibleLibrariesAsync 相同的合并规则：花名册已有的 key 不被 UDP 覆盖，新 key 才补
        DiscoveryAndFederationService.ApplyUdpEntries(merged, (await f.Fed.GetAccessibleLibrariesAsync(includeSelf: false)).Where(l => l.Source == "lan-udp"));
        Assert.Equal(2, merged.Count);
        Assert.Equal("中心登记库", merged["198.51.100.8:8766"].LibName);
        Assert.Equal("registry", merged["198.51.100.8:8766"].Source);
        Assert.Equal("lan-udp", merged["198.51.100.9:8766"].Source);
    }

    [Fact]
    public async Task Stale_Udp_Peers_Are_Pruned()
    {
        var f = NewFed();
        Assert.True(f.Fed.TryHandleBeacon(Beacon("甲", "198.51.100.10", 8766), "198.51.100.10"));
        Assert.Equal(1, f.Fed.UdpPeerCount);
        // 把 LastSeen 拨回 6 分钟前（DTO 是不可变记录，用反射改内部字典的值）
        var field = typeof(DiscoveryAndFederationService).GetField("_udpPeers", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var dict = (System.Collections.Concurrent.ConcurrentDictionary<string, DiscoveredLibraryDto>)field.GetValue(f.Fed)!;
        var old = dict["198.51.100.10:8766"] with { LastSeen = DateTime.Now.AddMinutes(-6).ToString("yyyy-MM-dd HH:mm:ss") };
        dict["198.51.100.10:8766"] = old;
        Assert.Equal(1, f.Fed.PruneStaleUdpPeers());
        Assert.Equal(0, f.Fed.UdpPeerCount);
        Assert.DoesNotContain(await f.Fed.GetAccessibleLibrariesAsync(includeSelf: false), l => l.Source == "lan-udp");
    }

    [Fact]
    public async Task MergeRegistryPayload_Skips_Mistyped_Items_Without_Dropping_The_Batch()
    {
        var f = NewFed();
        var merge = typeof(DiscoveryAndFederationService).GetMethod("MergeRegistryPayload", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var merged = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        var payload = """
        {"libraries":[
          {"name":"好库","ip":"198.51.100.21","port":8766,"lib_name":"好库","doc_count":3,"online":true,"age_seconds":1},
          {"name":"端口是布尔","ip":"198.51.100.22","port":true,"doc_count":3,"online":true},
          {"name":"端口是字符串数字","ip":"198.51.100.23","port":"8766","doc_count":"7","online":"false","age_seconds":2},
          {"name":"在线字段是对象","ip":"198.51.100.24","port":8766,"doc_count":3,"online":{}},
          "not-an-object",
          {"name":"网段外","ip":"203.0.113.5","port":8766,"doc_count":3,"online":true}
        ]}
        """;
        var result = (DiscoveryAndFederationService.RegistryMergeResult)merge.Invoke(f.Fed, [payload, "registry", "0.0.0.0", 8766, merged])!;
        Assert.Equal(6, result.Total);
        Assert.False(result.StructuralFailure);
        Assert.Equal(2, result.Merged);   // 好库 + 端口是字符串数字（宽松解析）
        Assert.Equal(4, result.Skipped);  // 布尔端口 / 对象 online / 非对象 / 网段外
        Assert.Equal(["198.51.100.21:8766", "198.51.100.23:8766"], merged.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
        Assert.False(merged["198.51.100.23:8766"].Online);
        Assert.Equal(7, merged["198.51.100.23:8766"].DocCount);

        // 全部条目类型不符 → 调用方据此不把本中心记为成功（走缓存回退）
        var all = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        var r2 = (DiscoveryAndFederationService.RegistryMergeResult)merge.Invoke(f.Fed, ["""{"libraries":[{"ip":"198.51.100.21","port":null}]}""", "registry", "0.0.0.0", 8766, all])!;
        Assert.Equal(0, r2.Merged);
        Assert.Equal(1, r2.Skipped);

        // 结构不对：不是 JSON / 没有 libraries 数组 → StructuralFailure，不抛异常
        var bad = (DiscoveryAndFederationService.RegistryMergeResult)merge.Invoke(f.Fed, ["not json", "registry", "0.0.0.0", 8766, all])!;
        Assert.True(bad.StructuralFailure);
        var noArr = (DiscoveryAndFederationService.RegistryMergeResult)merge.Invoke(f.Fed, ["""{"count":0}""", "registry", "0.0.0.0", 8766, all])!;
        Assert.True(noArr.StructuralFailure);
        var empty = (DiscoveryAndFederationService.RegistryMergeResult)merge.Invoke(f.Fed, ["""{"libraries":[]}""", "registry", "0.0.0.0", 8766, all])!;
        Assert.False(empty.StructuralFailure);
        Assert.Equal(0, empty.Total);
        await Task.CompletedTask;
    }

    [Fact]
    public void Node_Announcement_Carries_All_Shared_Library_Names()
    {
        var f = NewFed();
        f.Cfg.Libraries =
        [
            new LibraryProfile { Id = "a", Name = "共享甲", Scope = ShareScope.Department, Enabled = true, DataDir = Path.Combine(_root, "a") },
            new LibraryProfile { Id = "b", Name = "共享乙", Scope = ShareScope.Department, Enabled = true, DataDir = Path.Combine(_root, "b") },
            new LibraryProfile { Id = "c", Name = "仅本机", Scope = ShareScope.LocalOnly, Enabled = true, DataDir = Path.Combine(_root, "c") },
            new LibraryProfile { Id = "d", Name = "已禁用", Scope = ShareScope.Department, Enabled = false, DataDir = Path.Combine(_root, "d") }
        ];
        var node = f.Fed.GetCurrentNode(true, "共享甲", 3);
        Assert.Equal("共享甲;共享乙", node.LibNames);   // 第九轮 #8c：老字段 LibName 保留
        Assert.Equal("共享甲", node.LibName);
        f.Cfg.Paused = true;
        Assert.Equal("", f.Fed.GetCurrentNode(true, "共享甲", 3).LibNames);
    }

    [Fact]
    public void Peer_V2_Signature_Support_Defaults_To_V2_And_Only_Old_Python_Relay_Falls_Back()
    {
        // P0-1：不再由对端自报版本决定是否降级。版本缺失/乱码/低于 1.2.26 都一律照发 v2 签名，
        // 只有明确的 0.x（老 Python 中继）才用旧格式。
        Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature(null));
        Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature(""));
        Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature("1.2.25"));
        Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature("1.2.26"));
        Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature("1.3.0"));
        Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature("v1.2.30-beta"));
        Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature("garbage"));
        Assert.False(DiscoveryAndFederationService.PeerSupportsV2Signature("0.2.9"));
        Assert.False(DiscoveryAndFederationService.PeerSupportsV2Signature("v0.2.1"));
        Assert.Equal("未响应", DiscoveryAndFederationService.UnreachableLabel);
    }

    // ------------------------------------------------------------------ T4：证书固定对中心地址排他

    private static X509Certificate2 CreateSelfSigned(string cn)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return new X509Certificate2(cert.Export(X509ContentType.Pfx), (string?)null);
    }

    [Fact]
    public async Task Pinned_Callback_Is_Exclusive_For_Center_Address_And_Lenient_Elsewhere()
    {
        using var cert = CreateSelfSigned("landoc-center-test");
        var center = new Uri("https://10.91.249.206:8767/");
        var peer = new Uri("https://10.91.249.5:8766/");
        var wrongPin = new string('f', 64);
        var isCenter = NetworkUtils.CreatePinnedCertificateCallback(wrongPin, u => u.Host == "10.91.249.206");

        // 中心：指纹不符，即使系统信任链没问题（SslPolicyErrors.None）也拒
        Assert.False(isCenter(center, cert, null, System.Net.Security.SslPolicyErrors.None));
        // 非中心：指纹不符但系统信任 → 交给系统（放行），同事库/备用中心不被中心指纹误杀
        Assert.True(isCenter(peer, cert, null, System.Net.Security.SslPolicyErrors.None));
        // 非中心且系统也不信任 → 拒
        Assert.False(isCenter(peer, cert, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors));
        // 中心但指纹一致 → 放行
        var rightPin = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256)).ToLowerInvariant();
        var isCenterRight = NetworkUtils.CreatePinnedCertificateCallback(rightPin, u => u.Host == "10.91.249.206");
        Assert.True(isCenterRight(center, cert, null, System.Net.Security.SslPolicyErrors.None));
        Assert.True(isCenterRight(peer, cert, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors));

        // 没传 policy 的调用方保持旧行为（指纹或系统信任），sender 认不出目标也按旧逻辑
        var legacy = NetworkUtils.CreatePinnedCertificateCallback(wrongPin, null);
        Assert.True(legacy(null!, cert!, null!, System.Net.Security.SslPolicyErrors.None));
        Assert.False(legacy(null!, null!, null!, System.Net.Security.SslPolicyErrors.None));

        // P2-9：policy 生效的调用方在「认不出目标 Uri」时必须 fail-closed（不再静默回落系统信任链，
        // 否则固定策略在它应该最严的场景反而最松）
        var scoped = NetworkUtils.CreatePinnedCertificateCallback(wrongPin, u => true);
        Assert.False(scoped(null!, cert!, null!, System.Net.Security.SslPolicyErrors.None));


        // 真实 TLS 回调里 sender 是 SslStream：回调按 TargetHostName 判定是不是中心（用本机回环握手模拟两种目标主机名）
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var accept = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using var c = await listener.AcceptTcpClientAsync();
                using var ssl = new System.Net.Security.SslStream(c.GetStream(), false);
                try { await ssl.AuthenticateAsServerAsync(cert); } catch { }
                await Task.Delay(200);
            }
        });
        foreach (var (targetHost, expectAllowed) in new[] { ("10.91.249.206", false), ("10.91.249.5", true) })
        {
            using var raw = new TcpClient();
            raw.Connect(IPAddress.Loopback, port);
            using var clientSsl = new System.Net.Security.SslStream(raw.GetStream(), false, (_, _, _, _) => true);
            await clientSsl.AuthenticateAsClientAsync(targetHost);
            Assert.Equal(targetHost, clientSsl.TargetHostName);
            Assert.Equal(expectAllowed, isCenter(clientSsl, cert, null, System.Net.Security.SslPolicyErrors.None));
        }
        listener.Stop();
    }

    // ------------------------------------------------------------------ T5：限流桶有界 / 本机 IP 缓存

    [Fact]
    public void RateLimiter_Sweeps_Expired_Buckets_When_Large()
    {
        var limiter = new SlidingWindowRateLimiter(maxPerWindow: 5, windowSeconds: 0.001);
        for (int i = 0; i < 10_050; i++)
            limiter.Allow($"198.51.{i / 250}.{i % 250}");
        Assert.True(limiter.BucketCount < 10_000, $"bucket count {limiter.BucketCount}");
        Assert.True(limiter.Allow("198.51.100.1"));
    }

    [Fact]
    public void LocalIp_Cache_Returns_Copies_And_Can_Be_Invalidated()
    {
        NetworkUtils.InvalidateLocalIpCache();
        var a = NetworkUtils.GetLocalIps();
        var b = NetworkUtils.GetLocalIps();
        Assert.True(a.SetEquals(b));
        Assert.Contains("127.0.0.1", a);
        a.Add("203.0.113.1");
        Assert.DoesNotContain("203.0.113.1", NetworkUtils.GetLocalIps());
        NetworkUtils.InvalidateLocalIpCache();
        Assert.DoesNotContain("203.0.113.1", NetworkUtils.GetLocalIps());
    }

    // ------------------------------------------------------------------ T6：围栏并发合并 / TCP 探测

    [Fact]
    public async Task Fence_Concurrent_Refresh_Calls_Are_Coalesced()
    {
        int probes = 0;
        var cfg = new WorkspaceConfig
        {
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = true, AllowedIntranetCidrs = ["198.51.100.0/24"], RequireAnchorProbe = false, IntranetProbeTargets = [] }
        };
        using var fence = new IntranetFenceService(() => cfg, () => false, () =>
        {
            Interlocked.Increment(ref probes);
            Thread.Sleep(800); // 模拟一次有耗时的探测（锚点 HTTP/TCP 超时），保证 32 路调用与它重叠
            return new List<AdapterAddressInfo> { new("eth0", "198.51.100.7", "255.255.255.0", System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, false, false) };
        });
        Assert.Equal(1, probes); // 构造时一次

        // 用专用线程（不走线程池）保证 32 路调用都在第一轮探测期间到达
        var results = new bool[32];
        var threads = Enumerable.Range(0, 32).Select(i => new Thread(() => results[i] = fence.RefreshNow().IsAllowedToShare) { IsBackground = true }).ToArray();
        foreach (var th in threads) th.Start();
        await Task.Run(() => { foreach (var th in threads) th.Join(); });
        Assert.All(results, ok => Assert.True(ok));
        // 原来每次事件各探一遍（32 次）；现在合并为「正在跑的那一轮 + 最多补探一轮」
        Assert.True(probes <= 3, $"probes={probes}");
        Assert.True(fence.Current.IsAllowedToShare);
    }

    [Fact]
    public void TryTcpConnect_Handles_Ipv6_Literal_And_Refused_Without_Throwing()
    {
        var m = typeof(IntranetFenceService).GetMethod("TryTcpConnect", BindingFlags.Static | BindingFlags.NonPublic)!;
        // 本机随机端口先占住再释放 → 连接被拒（不出本机）
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        Assert.False((bool)m.Invoke(null, [$"127.0.0.1:{port}"])!);
        Assert.False((bool)m.Invoke(null, [$"[::1]:{port}"])!);
        Assert.False((bool)m.Invoke(null, ["[::1:notaport"])!);
    }
}
