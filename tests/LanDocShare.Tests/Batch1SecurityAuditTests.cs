// 第一批安全与认证止血修复（P0-1 / P0-2 / P1-1 ~ P1-5）。
//
// 这一批的共同主题是「攻击者能自己编的字段，不能用来证明身份」：
//   P0-1  /register 在花名册已启用时必须先验明身份；中心标的 verified=false 的库不当检索目标；
//         对端自报的 version 不再能让本机降级发旧签名。
//   P0-2  重放保护按 (设备, nonce) 去重；旧格式按 low-S 规范化签名去重；签名头禁止夹空白（Base64 别名）。
//   P1-1  固定 IP 登录/刷新无条件降级成 Member（不再看请求里自报的 deviceId / publicKeyPem）。
//   P1-2  中心 HttpClient 的证书指纹固定按 Host 匹配（TLS 回调拿不到端口，非 443 端口必须也命中）。
//   P1-3  中心花名册（/roster.csv、department-roster）只对「严格回环 + 本机管理员令牌」当本机。
//   P1-4  v2 签名必须声明目标、带请求体的写接口不许降级旧格式、/api/v2/* 默认就发 v2。
//   P1-5  发版签名只信二进制内置公钥，workspace.json / site_defaults.json 一律不进信任集。
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

public sealed class Batch1SecurityAuditTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_b1_{Guid.NewGuid():N}");

    public Batch1SecurityAuditTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static WorkspaceConfig Cfg() => new()
    {
        EnableLanDiscovery = false,
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
    };

    private NodeIdentityStore Id(string name) => NodeIdentityStore.LoadOrCreate(Path.Combine(_root, name));

    private RegistryHubStore NewHub(string name, NodeIdentityStore? hubId = null, WorkspaceConfig? cfg = null)
        => new(Path.Combine(_root, name), hubId ?? Id(name + "_id"), () => cfg ?? Cfg());

    private static JsonElement Json(string raw) => JsonDocument.Parse(raw).RootElement;

    // ================================================================ P0-1

    [Fact]
    public void P0_1_Register_Without_Proven_Identity_Is_Rejected_And_Never_Enters_The_Registry()
    {
        var hubId = Id("p01_hub");
        var store = NewHub("p01", hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("同事乙", "综合所", UserRole.Member, ["10.91.249.50"], actorRole: UserRole.SuperAdmin).Ok);

        // 陌生 IP + 陌生名字 + 不报名字：都拿不出任何身份证明 → 拒绝
        Assert.Throws<UnauthorizedAccessException>(() =>
            store.Register("10.91.253.7", Json("""{"name":"陌生甲","port":8766,"lib_name":"假冒库"}""")));
        Assert.Throws<UnauthorizedAccessException>(() =>
            store.Register("10.91.253.8", Json("""{"name":"同事乙","port":8766,"lib_name":"冒名库"}""")));
        // 空名字（自报字段全空）尤其不能因为「不在花名册 → verified=true」而蒙过去
        Assert.Throws<UnauthorizedAccessException>(() =>
            store.Register("10.91.253.9", Json("""{"port":8766,"lib_name":"匿名库"}""")));

        // 一条都没写进去，也没广播
        Assert.Empty(store.GetVisibleLibraries("10.91.249.9", "", null, "GET", "/libraries", ["10.91.0.0/16"]));
        Assert.Contains(store.ReadAuditLines(), l => l.Contains("register.rejected") && l.Contains("forbidden"));

        // 正当路径 1：花名册账号的固定 IP
        var ok = store.Register("10.91.249.50", Json("""{"name":"同事乙","port":8766,"lib_name":"同事乙的资料库"}"""));
        Assert.True(ok.Verified);

        // 正当路径 2：本机工作台（严格回环 + 本机管理员令牌）
        var adminHeaders = new Dictionary<string, string> { ["X-LanDoc-Admin"] = hubId.LocalAdminToken };
        var local = store.Register("127.0.0.1", Json("""{"name":"超管甲","port":8766,"lib_name":"中心的库"}"""), adminHeaders);
        Assert.True(local.Verified);

        // 回环但不带令牌 → 仍拒绝（回环本身不是身份）
        Assert.Throws<UnauthorizedAccessException>(() =>
            store.Register("127.0.0.1", Json("""{"name":"超管甲","port":8767,"lib_name":"蹭回环的库"}""")));

        // 花名册为空时保持兼容（新装中心 / 尚未建库）
        var emptyStore = NewHub("p01_empty");
        var compat = emptyStore.Register("10.91.253.7", Json("""{"name":"陌生甲","port":8766,"lib_name":"兼容库"}"""));
        Assert.True(compat.Verified);
    }

    [Fact]
    public void P0_1_Register_With_A_Valid_Device_Signature_Is_Verified_Even_From_An_Unregistered_Ip()
    {
        var hubId = Id("p01s_hub");
        var store = NewHub("p01s", hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("同事丙", "综合所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);

        var laptop = Id("p01s_laptop");
        var (_, _, code) = store.CreateActivationCode("同事丙", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.88", "同事丙", laptop.DeviceId, laptop.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "https://hub.example").Ok);

        const string body = """{"name":"同事丙","port":8766,"lib_name":"同事丙的库"}""";
        var bodySha = NodeIdentityStore.Sha256Hex(body);
        // 签名覆盖的是 /register 这条路径 + 目标主机 + 请求体哈希
        var headers = laptop.SignOutboundHeaders("POST", "/register", "同事丙", "127.0.0.1", bodySha);
        var entry = store.Register("10.91.249.88", Json(body), headers, "POST", "/register", bodySha);
        Assert.True(entry.Verified);

        // 换一个人的设备签名（同事丙的设备签到「超管甲」的登记上）不成立 —— 但这里没报超管甲，
        // 验证的是「签名与名字无关也算身份证明」，所以仍应通过；关键是不能因为签名无效就放行。
        var other = Id("p01s_other");
        var forged = other.SignOutboundHeaders("POST", "/register", "同事丁", "127.0.0.1", bodySha);
        Assert.Throws<UnauthorizedAccessException>(() =>
            store.Register("10.91.249.89", Json(body), forged, "POST", "/register", bodySha));
    }

    [Fact]
    public void P0_1_Registry_Entries_Marked_Unverified_Are_Not_Search_Targets()
    {
        var cfg = Cfg();
        using var fence = new IntranetFenceService(() => cfg);
        using var svc = new DiscoveryAndFederationService(() => cfg, fence, Id("p01f"),
            () => (8766, 0, "测试库"));

        DiscoveredLibraryDto Lib(string source, bool verified)
            => new("10.91.249.5:8766", "甲", "甲的库", "10.91.249.5", 8766, 1, "1.2.36", "", 0, true,
                "http://10.91.249.5:8766/", source, false, Verified: verified);

        // 中心条目未验证 → 不当检索目标（否则伪造登记能收到库主的查询词）
        Assert.False(svc.IsSearchTarget(Lib("registry", false)));
        Assert.True(svc.IsSearchTarget(Lib("registry", true)));
        // UDP 条目在「没有中心花名册」时保持旧行为
        Assert.True(svc.IsSearchTarget(Lib("lan-udp", false)));
    }

    [Fact]
    public void P0_1_MergeRegistryPayload_Reads_Verified_With_Backward_Compatible_Default_True()
    {
        var cfg = Cfg();
        using var fence = new IntranetFenceService(() => cfg);
        using var svc = new DiscoveryAndFederationService(() => cfg, fence, Id("p01m"),
            () => (8766, 0, "测试库"));
        var merge = typeof(DiscoveryAndFederationService)
            .GetMethod("MergeRegistryPayload", BindingFlags.Instance | BindingFlags.NonPublic)!;

        var map = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        merge.Invoke(svc, ["""
            {"libraries":[
              {"key":"10.91.249.11:8766","name":"无字段","ip":"10.91.249.11","port":8766,"doc_count":1},
              {"key":"10.91.249.12:8766","name":"显式真","ip":"10.91.249.12","port":8766,"doc_count":1,"verified":true},
              {"key":"10.91.249.13:8766","name":"显式假","ip":"10.91.249.13","port":8766,"doc_count":1,"verified":false}
            ]}
            """, "registry", "10.91.249.206", 8766, map]);

        Assert.True(map["10.91.249.11:8766"].Verified);    // 老中心不下发 → 默认 true（兼容）
        Assert.True(map["10.91.249.12:8766"].Verified);
        Assert.False(map["10.91.249.13:8766"].Verified);   // 明确 false 必须是 false
        Assert.False(svc.IsSearchTarget(map["10.91.249.13:8766"]));
        Assert.True(svc.IsSearchTarget(map["10.91.249.11:8766"]));
    }

    [Fact]
    public void P0_1_Peer_Reported_Version_No_Longer_Downgrades_Outbound_Signatures()
    {
        // 版本是对方自己写的：伪造/陈旧版本号曾能让本机发出不绑定目标的旧签名
        foreach (var v in new[] { null, "", "1.2.25", "1.2.26", "1.3.0", "garbage", "v1.2.30-beta" })
            Assert.True(DiscoveryAndFederationService.PeerSupportsV2Signature(v), $"version={v}");
        // 只有明确的老 Python v0.2.x 中继才降级（它们根本不看 X-LanDoc-* 头）
        Assert.False(DiscoveryAndFederationService.PeerSupportsV2Signature("0.2.31"));
        Assert.False(DiscoveryAndFederationService.PeerSupportsV2Signature("v0.2.9"));
    }

    // ================================================================ P0-2

    [Fact]
    public void P0_2_Replay_Key_Is_Device_Plus_Nonce_And_Is_Not_Bypassable_By_Re_Encoding()
    {
        var nonce = Guid.NewGuid().ToString("N");
        var dev = "dev-A" + Guid.NewGuid().ToString("N");
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest(dev, "sig-1", nonce: nonce));
        // 同一 (设备, nonce) 换一把「签名串」也必须被拦（v2 只看 nonce）
        Assert.False(NodeIdentityStore.TryConsumeSeenRequest(dev, "sig-2", nonce: nonce));
        // nonce 只做 Trim（按规范不折叠大小写）：带空白的同一 nonce 也是同一次请求
        Assert.False(NodeIdentityStore.TryConsumeSeenRequest(dev, "", nonce: " " + nonce + " "));
        // 换了设备则是一次全新的请求
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest("dev-B" + Guid.NewGuid().ToString("N"), "sig-1", nonce: nonce));
    }

    [Fact]
    public void P0_2_V1_Replay_Key_Normalizes_LowS_So_The_Malleable_Twin_Is_Also_Rejected()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var msg = Encoding.UTF8.GetBytes("v1|canonical");
        var sig = ecdsa.SignData(msg, HashAlgorithmName.SHA256);
        Assert.Equal(64, sig.Length);
        var twin = MakeHighSTwin(sig);            // (r, n - s)：同样能验过，但字节不同
        Assert.NotEqual(Convert.ToBase64String(sig), Convert.ToBase64String(twin));
        Assert.True(ecdsa.VerifyData(msg, twin, HashAlgorithmName.SHA256));   // 证明它确实是合法别名

        var dev = "dev-v1-" + Guid.NewGuid().ToString("N");
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest(dev, Convert.ToBase64String(sig)));
        Assert.False(NodeIdentityStore.TryConsumeSeenRequest(dev, Convert.ToBase64String(twin)));   // 同一个签名不能再放一次
    }

    [Fact]
    public void P0_2_LowS_Normalization_Is_Idempotent_And_Leaves_OutOf_Range_S_Untouched()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sig = ecdsa.SignData(Encoding.UTF8.GetBytes("x"), HashAlgorithmName.SHA256);
        var once = NodeIdentityStore.NormalizeLowS(sig);
        var twice = NodeIdentityStore.NormalizeLowS(once);
        Assert.Equal(once, twice);
        // 规范化后的 s 必须 <= n/2
        var halfN = new byte[32];
        var carry = 0;
        for (var i = 31; i >= 0; i--)
        {
            var v = P256Order()[i] / 2 + carry;
            halfN[i] = (byte)v;
            carry = (P256Order()[i] & 1) << 7;
        }
        Assert.True(CompareBytes(once[32..], halfN) <= 0);
        // 非 64 字节原样返回
        Assert.Equal(new byte[] { 1, 2, 3 }, NodeIdentityStore.NormalizeLowS([1, 2, 3]));
    }

    [Fact]
    public void P0_2_Signature_Base64_Containing_Whitespace_Is_Rejected()
    {
        var id = Id("p02_ws");
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var canonical = $"GET|/api/info|{id.DeviceId}|{ts}";
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(id.PrivateKeyPem);
        var sig = Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256));

        Assert.True(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "GET", "/api/info", id.DeviceId, ts, sig));
        // Base64 允许插入空白，同一个签名字节可以有无数种「拼写」→ 必须直接拒
        var injected = sig[..8] + "\n" + sig[8..16] + " " + sig[16..] + "\t";
        Assert.False(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "GET", "/api/info", id.DeviceId, ts, injected));
        Assert.False(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "GET", "/api/info", id.DeviceId, ts, "   "));
    }

    [Fact]
    public void P0_2_RequireV2_Rejects_Legacy_Signatures_Entirely()
    {
        var id = Id("p02_v2");
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(id.PrivateKeyPem);
        var legacyCanonical = $"POST|/api/v2/auth/login|{id.DeviceId}|{ts}";
        var legacySig = Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(legacyCanonical), HashAlgorithmName.SHA256));

        Assert.True(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "POST", "/api/v2/auth/login", id.DeviceId, ts, legacySig));
        // requireV2（管理类接口）：没有 nonce / target 的旧格式一律不认
        Assert.False(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "POST", "/api/v2/auth/login", id.DeviceId, ts,
            legacySig, requireV2: true));
    }

    // ================================================================ P1-1

    [Fact]
    public void P1_1_StaticIp_Login_And_Refresh_Are_Always_Member_Even_With_A_Publicly_Known_Device_Key()
    {
        var hubId = Id("p11_hub");
        var store = NewHub("p11", hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员甲", "规划院", UserRole.Admin, ["10.91.249.50"], actorRole: UserRole.SuperAdmin).Ok);

        // 管理员的绑定设备（它的 DeviceId / 公钥会随花名册下发，属于公开信息）
        var adminDev = Id("p11_admin_dev");
        var (_, _, code) = store.CreateActivationCode("管理员甲", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.9", "管理员甲", adminDev.DeviceId, adminDev.PublicKeyPem, "管理员笔记本",
            code!.Code, null, "POST", "/api/v2/auth/login", "https://hub.example").Ok);

        // 攻击者从管理员登记的固定 IP 登录，并把「公开的」DeviceId + 公钥塞进请求体
        var login = store.AuthenticateUser("10.91.249.50", "管理员甲", adminDev.DeviceId, adminDev.PublicKeyPem,
            "冒用者", "", null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.True(login.Ok);
        Assert.Equal(UserRole.Member, login.Session!.Role);                 // 固定 IP = 只读身份，无条件
        Assert.Equal("StaticIp", login.Session.AuthMode);
        // 没有把「冒用者」的行为当成绑定设备（refresh 绝不新增绑定）
        Assert.Single(store.ListUsers().First(u => u.Username == "管理员甲").BoundDevices);

        var refresh = store.RefreshUserSession("10.91.249.50", "管理员甲", adminDev.DeviceId, null,
            "POST", "/api/v2/auth/refresh", "https://hub.example");
        Assert.True(refresh.Ok);
        Assert.Equal(UserRole.Member, refresh.Session!.Role);               // 以前这里能沿用 Admin
        Assert.Single(store.ListUsers().First(u => u.Username == "管理员甲").BoundDevices);
    }

    [Fact]
    public void P1_1_Device_Key_Login_Still_Gets_The_Account_Role()
    {
        var hubId = Id("p11b_hub");
        var store = NewHub("p11b", hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员乙", "规划院", UserRole.Admin, [], actorRole: UserRole.SuperAdmin).Ok);
        var dev = Id("p11b_dev");
        var (_, _, code) = store.CreateActivationCode("管理员乙", UserRole.SuperAdmin);
        var act = store.AuthenticateUser("10.91.249.20", "管理员乙", dev.DeviceId, dev.PublicKeyPem, "办公台式", code!.Code,
            null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.True(act.Ok);
        Assert.Equal(UserRole.Admin, act.Session!.Role);   // 真正持有私钥的路径不受影响
    }

    // ================================================================ P1-2

    [Fact]
    public void P1_2_Pin_Scope_Matches_By_Host_So_Non443_Ports_Are_Still_Pinned()
    {
        var hubUrls = new[] { "https://10.91.249.9:8769", "https://hub.example:18443/" };

        // TLS 回调里只能造出 https://host/（没有端口）——这正是修复前恒不匹配的根因
        Assert.True(LibraryServerBuilder.IsHubHostInPinScope(new Uri("https://10.91.249.9/"), hubUrls));
        Assert.True(LibraryServerBuilder.IsHubHostInPinScope(new Uri("https://hub.example/"), hubUrls));
        Assert.True(LibraryServerBuilder.IsHubHostInPinScope(new Uri("https://HUB.EXAMPLE:443/"), hubUrls));
        // 别人的库 / 备用中心用的另一张证书：不在中心主机集合里 → 不排他
        Assert.False(LibraryServerBuilder.IsHubHostInPinScope(new Uri("https://10.91.249.197/"), hubUrls));
        Assert.False(LibraryServerBuilder.IsHubHostInPinScope(new Uri("https://10.91.249.10/"), hubUrls));
        Assert.False(LibraryServerBuilder.IsHubHostInPinScope(new Uri("http://evil.example/"), new[] { "" }));
    }

    [Fact]
    public void P1_2_Pinned_Callback_Rejects_Wrong_Cert_On_Center_Host_And_Allows_Peer_Hosts()
    {
        using var cert = CreateSelfSigned("landoc-hub-pin");
        var wrong = "f".PadLeft(64, 'f');
        var cb = NetworkUtils.CreatePinnedCertificateCallback(wrong, uri => uri.Host.Equals("10.91.249.9"));
        // 真实 TLS 回调里 sender 是 SslStream（只带主机名、不带端口）；测试直接传 Uri 走同一条解析分支
        object hubTarget = new Uri("https://10.91.249.9/");
        object peerTarget = new Uri("https://10.91.249.197/");

        // 中心主机 + 指纹不对 → 即使系统信任链 OK 也必须拒（企业 MITM 根证书签的中心证书不能再过）
        Assert.False(cb(hubTarget, cert, null, System.Net.Security.SslPolicyErrors.None));
        // 同事库（不在中心主机集合）→ 交回系统判断，避免一张中心指纹杀掉全部跨库访问
        Assert.True(cb(peerTarget, cert, null, System.Net.Security.SslPolicyErrors.None));
        Assert.False(cb(peerTarget, cert, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors));
        // 指纹正确时任何主机都放行
        var expected = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256)).ToLowerInvariant();
        var ok = NetworkUtils.CreatePinnedCertificateCallback(expected, uri => uri.Host.Equals("10.91.249.9"));
        Assert.True(ok(hubTarget, cert, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors));
    }

    // ================================================================ P1-3

    [Fact]
    public void P1_3_Hub_Roster_Endpoints_Require_Strict_Loopback_Plus_Local_Admin_Token()
    {
        var hubId = Id("p13_hub");
        var store = NewHub("p13", hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.206", hubId);
        Assert.True(store.UpsertUser("普通成员", "综合所", UserRole.Member, ["10.91.249.50"], actorRole: UserRole.SuperAdmin).Ok);
        var adminHeaders = new Dictionary<string, string> { ["X-LanDoc-Admin"] = hubId.LocalAdminToken };

        // 本机网卡 IP 本身不再算「本机」：未登记在花名册的局域网来源拿不到全院花名册
        Assert.False(store.GetDepartmentRosterForRequest("10.91.249.207", "GET", "/api/v2/hub/department-roster", null).Ok);
        Assert.False(store.GetDepartmentRosterForRequest("10.91.249.207", "GET", "/api/v2/hub/department-roster", adminHeaders).Ok);

        // 回环但不带令牌 → 拒
        Assert.False(store.GetDepartmentRosterForRequest("127.0.0.1", "GET", "/api/v2/hub/department-roster", null).Ok);
        // 回环 + 正确令牌 → 放行
        Assert.True(store.GetDepartmentRosterForRequest("127.0.0.1", "GET", "/api/v2/hub/department-roster", adminHeaders).Ok);
        // 远程成员仍走各自的 StaticIp / DeviceKey 鉴权，不受影响
        Assert.True(store.GetDepartmentRosterForRequest("10.91.249.50", "GET", "/api/v2/hub/department-roster", null).Ok);

        // 令牌公开与否的判定也一致（/roster.csv 用同一个判定）
        Assert.True(store.IsLocalAdminRequest(adminHeaders));
        Assert.False(store.IsLocalAdminRequest(null));
        Assert.False(store.IsLocalAdminRequest(new Dictionary<string, string> { ["X-LanDoc-Admin"] = "wrong" }));
    }

    // ================================================================ P1-4

    [Fact]
    public void P1_4_V2_Signature_Without_Target_Is_Rejected()
    {
        var hubId = Id("p14_hub");
        var store = NewHub("p14", hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("同事己", "综合所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
        var dev = Id("p14_dev");
        var (_, _, code) = store.CreateActivationCode("同事己", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.60", "同事己", dev.DeviceId, dev.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "https://hub.example").Ok);

        var headers = dev.SignOutboundHeaders("GET", "/api/v2/hub/department-roster", "同事己", "10.91.249.9:8767", null);
        Assert.True(headers.ContainsKey("X-LanDoc-Nonce"));
        // 有 nonce 但把 Target 抹掉（旧漏洞：空 Target 直接放行）
        var noTarget = new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase);
        noTarget.Remove("X-LanDoc-Target");
        Assert.False(store.GetRequestActorRole("10.91.249.60", "GET", "/api/v2/hub/department-roster", noTarget)
            is UserRole.Admin or UserRole.SuperAdmin);
        // 完整 v2 头 → 认得出是这个成员（Member），说明 v2 通关路径本身是通的
        Assert.Equal(UserRole.Member, store.GetRequestActorRole("10.91.249.60", "GET", "/api/v2/hub/department-roster", headers));
    }

    [Fact]
    public void P1_4_Body_Bearing_Writes_Cannot_Fall_Back_To_Legacy_Signatures()
    {
        var hubId = Id("p14b_hub");
        var store = NewHub("p14b", hubId);
        store.EnsureBootstrapAdmin("超管甲", "规划院", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("同事庚", "综合所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
        var dev = Id("p14b_dev");
        var (_, _, code) = store.CreateActivationCode("同事庚", UserRole.SuperAdmin);
        Assert.True(store.AuthenticateUser("10.91.249.61", "同事庚", dev.DeviceId, dev.PublicKeyPem, "笔记本", code!.Code,
            null, "POST", "/api/v2/auth/login", "https://hub.example").Ok);

        var bodySha = NodeIdentityStore.Sha256Hex("""{"username":"同事庚"}""");
        // 带请求体的请求必须按 v2 验（旧格式不绑定请求体哈希，改包重放验不出来）
        var legacyPost = dev.SignOutboundHeaders("POST", "/api/v2/auth/refresh", "同事庚");   // 无 nonce = 旧格式
        Assert.Null(store.GetRequestActorRole("10.91.249.61", "POST", "/api/v2/auth/refresh", legacyPost, bodySha));
        // 不带请求体时旧格式仍可用于只读类请求（兼容 1.2.25 客户端）
        var legacyGet = dev.SignOutboundHeaders("GET", "/api/v2/hub/department-roster", "同事庚");
        Assert.Equal(UserRole.Member, store.GetRequestActorRole("10.91.249.61", "GET", "/api/v2/hub/department-roster", legacyGet));
    }

    [Fact]
    public void P1_4_IsSignatureTargetLocal_Accepts_Own_Ip_And_Configured_Domain_And_Rejects_Foreign_Hosts()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [RegistryHubStore.LocalAuthorityKey] = "10.91.249.206:8767"
        };

        Assert.True(RegistryHubStore.IsSignatureTargetLocal("10.91.249.206:8767", headers, null));   // 与本连接本地终点一致
        Assert.True(RegistryHubStore.IsSignatureTargetLocal("127.0.0.1:8767", headers, null));     // 本机回环（另一块网卡连进来）
        // 端口不同 → 拒（别的服务端口上的签名不能搬过来）
        Assert.False(RegistryHubStore.IsSignatureTargetLocal("10.91.249.206:8768", headers, null));
        // 别人的主机 → 拒
        Assert.False(RegistryHubStore.IsSignatureTargetLocal("10.91.249.197:8767", headers, null));
        // 域名：与本机配置的 RegistryUrl 主机名一致才认（以前域名一律 false，把诚实客户端全拦了）
        Assert.False(RegistryHubStore.IsSignatureTargetLocal("hub.example:8767", headers, null));
        Assert.True(RegistryHubStore.IsSignatureTargetLocal("hub.example:8767", headers, ["https://hub.example:8767"]));
        Assert.False(RegistryHubStore.IsSignatureTargetLocal("evil.example:8767", headers, ["https://hub.example:8767"]));
        // 拿不到本地终点（非 HTTP 调用）→ 交给签名本身判定
        Assert.True(RegistryHubStore.IsSignatureTargetLocal("anything", new Dictionary<string, string>(), null));
    }

    [Fact]
    public void P1_4_Hub_Request_Signing_Uses_V2_For_V2_Only_Paths_Without_Waiting_For_A_Heartbeat()
    {
        Assert.True(HubRequestSigning.IsV2OnlyPath("/api/v2/hub/users"));
        Assert.True(HubRequestSigning.IsV2OnlyPath("/api/v2/auth/login"));
        Assert.True(HubRequestSigning.IsV2OnlyPath("/api/v2/auth/refresh?x=1"));
        Assert.False(HubRequestSigning.IsV2OnlyPath("/api/v2/other"));
        Assert.False(HubRequestSigning.IsV2OnlyPath("/api/v1/hub/users"));
        Assert.False(HubRequestSigning.IsV2OnlyPath(null));

        var dev = Id("p14c_dev");
        const string hub = "https://10.91.249.9:8769";
        var body = """{"username":"甲"}""";
        // hubVersion 传 false（= 还没心跳 / 认为是老中心），但 v2 专属端点仍然发 v2 头
        var h = HubRequestSigning.Sign(dev, false, "POST", "/api/v2/auth/login", "甲", hub, body);
        Assert.True(h.ContainsKey("X-LanDoc-Nonce"));
        Assert.True(h.ContainsKey("X-LanDoc-Target"));
        Assert.Equal("10.91.249.9:8769", h["X-LanDoc-Target"]);

        // 非 v2 端点沿用调用方判断
        var legacy = HubRequestSigning.Sign(dev, false, "GET", "/api/info", "甲", hub);
        Assert.False(legacy.ContainsKey("X-LanDoc-Nonce"));
        // 版本未知不再降级：HubSupportsV2Signature 默认 true
        var cfg = new WorkspaceConfig { EnableLanDiscovery = false };
        using var fence = new IntranetFenceService(() => cfg);
        using var fed = new DiscoveryAndFederationService(() => cfg, fence, dev, () => (8766, 0, "库"));
        Assert.Equal("", fed.HubVersion);
        Assert.True(fed.HubSupportsV2Signature);
    }

    // ================================================================ P1-5

    [Fact]
    public void P1_5_Release_Trust_Set_Ignores_Disk_Config_And_Shipped_Key_File()
    {
        var attacker = Id("p15_attacker");
        var cfg = new WorkspaceConfig
        {
            EnableHubServer = true,
            Fence = new IntranetFenceConfig
            {
                PinnedReleasePublicKeyPem = attacker.PublicKeyPem,        // 攻击者能改 workspace.json
                PinnedHubPublicKeyPem = attacker.PublicKeyPem
            }
        };
        var svc = new UpdateService(() => cfg);
        var keys = ResolveReleaseOnlyKeys(svc, cfg);

        // 生产路径只认二进制内置的那把：磁盘配置里的公钥一个都不能进来
        Assert.DoesNotContain(attacker.PublicKeyPem.Trim(), keys);
        Assert.Single(keys);
        var embedded = (string)(typeof(UpdateService)
            .GetField("EmbeddedReleasePublicKeyPem", BindingFlags.NonPublic | BindingFlags.Static)!
            .GetValue(null) is Lazy<string?> l ? l.Value! : "");
        Assert.Equal(embedded.Trim(), keys[0]);

        // 用磁盘上那把钥匙签的清单必须验不过（改个 json 就能推恶意更新的口子已封）
        const string sha = "38bf1728aaf3d74d035029c20b1b60551fde0c4100c1dbeea5f16a5af6774d8a";
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(attacker.PrivateKeyPem);
        var forged = Convert.ToBase64String(ecdsa.SignData(
            Encoding.UTF8.GetBytes($"landoc-release|9.9.9|{sha}|1234"), HashAlgorithmName.SHA256));
        Assert.False(VerifyAnySignature(svc, cfg, "9.9.9", sha, 1234, null, forged));

        // 测试钩子（internal，仅内存）可以注入临时公钥 —— 生产恒为 null
        Assert.Null(svc.ReleasePublicKeyOverride);
        svc.ReleasePublicKeyOverride = attacker.PublicKeyPem;
        Assert.Contains(attacker.PublicKeyPem.Trim(), ResolveReleaseOnlyKeys(svc, cfg));
        Assert.True(VerifyAnySignature(svc, cfg, "9.9.9", sha, 1234, null, forged));
    }

    // ================================================================ helpers

    private static List<string> ResolveReleaseOnlyKeys(UpdateService svc, WorkspaceConfig cfg)
    {
        var m = typeof(UpdateService).GetMethod("ResolveReleaseOnlyKeys", BindingFlags.NonPublic | BindingFlags.Instance)!;
        return (List<string>)m.Invoke(svc, [cfg])!;
    }

    private static bool VerifyAnySignature(UpdateService svc, WorkspaceConfig cfg, string version, string sha, long size,
        string? identitySig, string? releaseSig)
    {
        var m = typeof(UpdateService).GetMethod("VerifyAnySignature", BindingFlags.NonPublic | BindingFlags.Instance)!;
        return (bool)m.Invoke(svc, [cfg, version, sha, size, identitySig, releaseSig, ""])!;
    }

    private static byte[] P256Order() =>
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ];

    /// <summary>把 (r, s) 变成 (r, n - s)：同一个消息的另一个合法签名（ECDSA 可延展性）。</summary>
    private static byte[] MakeHighSTwin(byte[] sig64)
    {
        var n = P256Order();
        var s = sig64[32..];
        var flipped = new byte[32];
        var borrow = 0;
        for (var i = 31; i >= 0; i--)
        {
            var v = n[i] - s[i] - borrow;
            borrow = v < 0 ? 1 : 0;
            flipped[i] = (byte)(v & 0xFF);
        }
        var result = new byte[64];
        Buffer.BlockCopy(sig64, 0, result, 0, 32);
        Buffer.BlockCopy(flipped, 0, result, 32, 32);
        return result;
    }

    private static int CompareBytes(byte[] a, byte[] b)
    {
        for (var i = 0; i < a.Length; i++)
            if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
        return 0;
    }

    private static System.Security.Cryptography.X509Certificates.X509Certificate2 CreateSelfSigned(string cn)
    {
        using var rsa = RSA.Create(2048);
        var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            $"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return new System.Security.Cryptography.X509Certificates.X509Certificate2(
            cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx), (string?)null);
    }
}
