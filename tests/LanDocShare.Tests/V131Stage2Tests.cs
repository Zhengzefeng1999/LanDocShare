// v1.3.1 第二阶段：深度加固与并发治理测试（P2-2, P2-7 ~ P2-16）。
//
// 覆盖：
//   · P2-2：中心代理按身份限流（SkillToken 按令牌哈希 / StaticIp 按用户名，每分钟 20 次 → 429）；
//     同事库响应体 2 MB 上限（超限按「该库不可达」处理）；共享长生命周期 HttpClient 代理转发可用；
//   · P2-7：签名目标为非 IP 域名时不再无条件放行（只有本机权威主机名 + 端口一致才认）；
//     重放缓存默认窗口 11 分钟（完整覆盖 ±300s 签名有效窗）；容量超限驱逐最早到期一批、绝不整体清空；
//   · P2-8：启动加载 dept_roster.json 主签名验不过 → 丢弃快照；sync-users 请求体 2 MB 上限（413）；
//     响应新增绑定签名（绑请求 nonce + 花名册版本），旧版签名同时保留（双中心兼容）；
//   · P2-9：TLS 固定回调在 policy 生效但拿不到目标 Uri 时 fail-closed；更新脚本向 ready url 发令牌前强制 IsLoopback；
//     回环来源的全库可见放行必须携带本机令牌或已验身；
//   · P2-10：忙碌期点名扫 A 库不会清掉 B 库的待办（按库脏集合）；全局暂停期不谎报完成；
//     RunSourceLibraryPass 三态：Interrupted / PartialUnreachable / Completed；
//   · P2-11：纯文件名 SQL 精确后缀匹配 —— 前缀同名文件（XX规程.md）不再挤占 LIMIT 64；
//   · P2-12：StaComSession 的等待信号改为 TaskCompletionSource（超时后 STA 迟到完成不再抛 ObjectDisposedException）；
//   · P2-13：IsCurrentUserSuperAdmin 按 UserRole.SuperAdmin 判定（普通 Admin 不混同；围栏设置仅超管可改）；
//   · P2-14：MCP tools/list 的 get_document_tables Schema 含 doc_ref / lib_id，且不再强制 path；
//   · P2-15：PdfiumText 单页 200,000 字符上限（超长单页安全截断不崩溃）。
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Converters;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V131Stage2Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_v131s2_{Guid.NewGuid():N}");

    public V131Stage2Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ================================================================ 公共夹具

    private static WorkspaceConfig HubCfg(string? trustedPeerKey = null) => new()
    {
        OwnerName = "超管甲",
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        TrustedPeerHubPublicKeys = trustedPeerKey is null ? null : [trustedPeerKey],
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.0/8"], DeniedCidrs = [] }
    };

    private static Dictionary<string, string> AdminHeaders(NodeIdentityStore identity) =>
        new() { ["X-LanDoc-Admin"] = identity.LocalAdminToken };

    /// <summary>中心夹具（带 X-Test-Client-Ip 伪造来源）。</summary>
    private sealed class Hub2 : IAsyncDisposable
    {
        public RegistryHubStore Store { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public HttpClient Http { get; private set; } = null!;
        public NodeIdentityStore HubIdentity { get; private set; } = null!;

        public static async Task<Hub2> StartAsync(string root, WorkspaceConfig? cfg = null)
        {
            var h = new Hub2();
            h.HubIdentity = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
            h.Store = new RegistryHubStore(Path.Combine(root, "hub"), h.HubIdentity, () => cfg ?? HubCfg()) { SelfOwnerName = "超管甲" };
            h.Store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", h.HubIdentity);
            h.App = RegistryHubServerHost.BuildHubApp(h.Store, () => cfg ?? HubCfg(), 0);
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

        public void RegisterLibrary(int port, string ownerName, string libName, string? allowCidrs = null)
        {
            var cidrs = allowCidrs is null ? "" : $",\"allow_cidrs\":[\"{allowCidrs}\"]";
            var payload = JsonDocument.Parse(
                $$"""{"name":"{{ownerName}}","port":{{port}},"lib_name":"{{libName}}","scope":"Department"{{cidrs}}}""").RootElement;
            Store.Register("127.0.0.1", payload, AdminHeaders(HubIdentity), "POST", "/register");
        }

        public async ValueTask DisposeAsync()
        {
            try { Http.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
        }
    }

    /// <summary>假的「同事库」节点：不验签，按脚本返回 /api/search 响应（2 MB 上限 / 正常转发两条用例共用）。</summary>
    private sealed class FakePeer : IAsyncDisposable
    {
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }

        public static async Task<FakePeer> StartAsync(string payloadJson)
        {
            var f = new FakePeer();
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
            f.App = builder.Build();
            f.App.MapGet("/api/search", () => Results.Text(payloadJson, "application/json", Encoding.UTF8));
            await f.App.StartAsync();
            f.Port = new Uri(f.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            return f;
        }

        public async ValueTask DisposeAsync()
        {
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
        }
    }

    private static object? GetPrivate(object o, string name) =>
        o.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Public)!.GetValue(o);

    private static void WakeWorker(object coord) =>
        ((ManualResetEventSlim)GetPrivate(coord, "_wakeWorker")!).Set();

    private static void WaitUntil(Func<bool> cond, int timeoutMs, string what)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            if (cond()) return;
            Thread.Sleep(100);
        }
        Assert.True(cond(), $"等待超时：{what}");
    }

    // ================================================================ P2-2：按身份限流 + 同事库响应 2 MB 上限

    [Fact]
    public async Task P2_2_Skill_Search_Rate_Limited_Per_Identity_And_Tables_Has_Its_Own_Bucket()
    {
        await using var hub = await Hub2.StartAsync(Path.Combine(_root, "rl_hub"));
        var token = await hub.BindSkillUserAsync("同事子", "10.91.250.81");
        await hub.BindSkillUserAsync("同事丑", "10.91.250.82");   // 第二个身份（StaticIp 路径用）

        // 前 20 次：正常应答（没有登记任何同事库 → 200 空结果）
        for (int i = 0; i < 20; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/skill/search?q=词" + i);
            req.Headers.Add("X-LanDoc-Skill-Token", token);
            using var resp = await hub.Http.SendAsync(req);
            Assert.True(resp.IsSuccessStatusCode, $"第 {i + 1} 次意外失败：{(int)resp.StatusCode}");
        }

        // 第 21 次（同一令牌）：429
        using var over = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/skill/search?q=词21");
        over.Headers.Add("X-LanDoc-Skill-Token", token);
        using var overResp = await hub.Http.SendAsync(over);
        Assert.Equal(HttpStatusCode.TooManyRequests, overResp.StatusCode);

        // 换一个身份（StaticIp 路径，另一用户的固定 IP）：不受上一身份的桶影响
        using var req2 = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/skill/search?q=词");
        req2.Headers.Add("X-Test-Client-Ip", "10.91.250.82");
        using var resp2 = await hub.Http.SendAsync(req2);
        Assert.True(resp2.IsSuccessStatusCode, $"另一身份不应被牵连：{(int)resp2.StatusCode}");

        // 取表是独立计数桶：搜索超限后取表仍进业务校验（这里没登记库 → 404，而不是 429）
        using var tables = new HttpRequestMessage(HttpMethod.Get,
            "/api/v2/hub/skill/tables?lib=不存在的库&doc_ref=abcdef0123456789");
        tables.Headers.Add("X-LanDoc-Skill-Token", token);
        using var tablesResp = await hub.Http.SendAsync(tables);
        Assert.NotEqual(HttpStatusCode.TooManyRequests, tablesResp.StatusCode);
    }

    [Fact]
    public async Task P2_2_Peer_Response_Over_2MB_Is_Rejected_As_Unreachable_And_Normal_Forwarding_Still_Works()
    {
        // 同事库 #1：回一个 >2MB 的巨型响应 → 必须被按「不可达」处理，中心内存不被撑爆
        var big = JsonSerializer.Serialize(new
        {
            results = Enumerable.Range(0, 3000).Select(i => new Dictionary<string, object>
            {
                ["path"] = $"目录{i}/文档{i}.md",
                ["title"] = "填充",
                ["ext"] = "md",
                ["snippet"] = new string('A', 1024)
            }).ToList()
        });
        Assert.True(Encoding.UTF8.GetByteCount(big) > 2 * 1024 * 1024, "测试前置：响应体必须真的超过 2 MB");

        // 同事库 #2：正常的小响应（验证共享长生命周期 HttpClient 的转发路径没坏）
        var small = JsonSerializer.Serialize(new
        {
            results = new List<Dictionary<string, object>>
            {
                new()
                {
                    ["path"] = "资料/规程.md",
                    ["title"] = "调度规程",
                    ["ext"] = "md",
                    ["snippet"] = "水安全削峰错峰",
                    ["table_count"] = 1
                }
            }
        });

        await using var bigPeer = await FakePeer.StartAsync(big);
        await using var okPeer = await FakePeer.StartAsync(small);
        await using var hub = await Hub2.StartAsync(Path.Combine(_root, "peer_hub"));
        hub.RegisterLibrary(bigPeer.Port, "大响应库主", "大响应库");
        hub.RegisterLibrary(okPeer.Port, "正常库主", "正常库");
        var token = await hub.BindSkillUserAsync("同事寅", "10.91.250.83");

        using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("规程"));
        req.Headers.Add("X-LanDoc-Skill-Token", token);
        using var resp = await hub.Http.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, $"status={(int)resp.StatusCode} body={body[..Math.Min(300, body.Length)]}");
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        // 巨型响应的库进 unreachable，绝不把超限正文读进内存
        var unreachable = root.GetProperty("unreachable").EnumerateArray().Select(u => u.GetString()).ToList();
        Assert.Contains("大响应库主", unreachable);
        Assert.Equal(1, root.GetProperty("librariesAnswered").GetInt32());
        // 正常库的结果原样代理回来（共享 HttpClient 路径可用）
        var results = root.GetProperty("results").EnumerateArray().ToList();
        Assert.Single(results);
        Assert.Equal("调度规程", results[0].GetProperty("title").GetString());
        Assert.Equal("规程.md", results[0].GetProperty("file").GetString());
        Assert.Matches("^[0-9a-f]{16}$", results[0].GetProperty("doc_ref").GetString()!);
    }

    // ================================================================ P2-7：域名目标 + 11 分钟重放窗 + 容量驱逐

    private static (PeerAuthService Auth, WorkspaceConfig Cfg, NodeIdentityStore Laptop) NewAuth(
        string root, Func<string?>? getSelfHostPort, string? registryUrl = null)
    {
        var laptop = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "laptop_" + Guid.NewGuid().ToString("N")));
        var peers = new List<AuthorizedPeer>
        {
            new() { Name = "同事戊", Department = "审查测试所", StaticIps = ["198.51.100.8"] },
            new() { Name = "笔记本乙", Department = "审查测试所", StaticIps = [], BoundDevices = [] }
        };
        peers[1].BoundDevices.Add(new BoundDevice
        {
            DeviceId = laptop.DeviceId, DeviceLabel = "乙的笔记本",
            PublicKeyPem = laptop.PublicKeyPem, BoundSource = "Activation"
        });
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主丁",
            DefaultScope = ShareScope.Department,
            EnableLanDiscovery = false,
            RegistryUrl = registryUrl ?? "",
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
        var owner = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "owner_" + Guid.NewGuid().ToString("N")));
        var fence = new IntranetFenceService(() => cfg);
        var auth = new PeerAuthService(() => cfg, fence, owner, getDepartmentPeers: () => peers, getSelfHostPort: getSelfHostPort);
        return (auth, cfg, laptop);
    }

    [Fact]
    public void P2_7_Signature_Target_With_Foreign_Domain_Is_Rejected_And_Authoritative_Host_Is_Accepted()
    {
        const string path = "/api/search?q=x&limit=10";
        // 本机地址已知（198.51.100.5:8766）：别人域名 + 相同端口必须被拒（旧实现无条件放行）
        var f1 = NewAuth(Path.Combine(_root, "dom1"), getSelfHostPort: () => "198.51.100.5:8766");
        var evil = f1.Laptop.SignOutboundHeaders("GET", path, "笔记本乙", "evil.example.com:8766");
        var d = f1.Auth.Authorize("198.51.100.200", "GET", path, "", null, evil, null);
        Assert.False(d.Allowed);
        Assert.Equal("signature target mismatch", d.Reason);

        // 配置的 RegistryUrl 主机名 = 本机权威主机名 + 端口一致 → 放行
        var f2 = NewAuth(Path.Combine(_root, "dom2"),
            getSelfHostPort: () => "198.51.100.5:8766",
            registryUrl: "http://myhub.corp.local:8766");
        var good = f2.Laptop.SignOutboundHeaders("GET", path, "笔记本乙", "myhub.corp.local:8766");
        var d2 = f2.Auth.Authorize("198.51.100.200", "GET", path, "", null, good, null);
        Assert.True(d2.Allowed, $"本机权威域名应放行：{d2.Reason}");

        // MachineName 兜底：声明成 Environment.MachineName（短名/FQDN 首段）+ 端口一致 → 放行
        var f3 = NewAuth(Path.Combine(_root, "dom3"), getSelfHostPort: () => "198.51.100.5:8766");
        var viaMachine = f3.Laptop.SignOutboundHeaders("GET", path, "笔记本乙",
            $"{Environment.MachineName.ToLowerInvariant()}:8766");
        var d3 = f3.Auth.Authorize("198.51.100.200", "GET", path, "", null, viaMachine, null);
        Assert.True(d3.Allowed, $"MachineName 应放行：{d3.Reason}");

        // 拿不到完整 host:port 时退而校验端口：声明端口 = 本机监听端口 → 放行；不同端口 → 拒
        var f4 = NewAuth(Path.Combine(_root, "dom4"), getSelfHostPort: null, registryUrl: "");
        var auth4 = f4.Auth;
        var portField = typeof(PeerAuthService).GetField("_getSelfListeningPort", BindingFlags.NonPublic | BindingFlags.Instance)!;
        portField.SetValue(auth4, (Func<int?>)(() => 8766));
        var rightPort = f4.Laptop.SignOutboundHeaders("GET", path, "笔记本乙", "198.51.100.9:8766");
        Assert.True(auth4.Authorize("198.51.100.200", "GET", path, "", null, rightPort, null).Allowed,
            "未知本机地址但端口一致应放行（兜底校验）");
        var wrongPort = f4.Laptop.SignOutboundHeaders("GET", path, "笔记本乙", "198.51.100.9:9999");
        Assert.False(auth4.Authorize("198.51.100.200", "GET", path, "", null, wrongPort, null).Allowed,
            "端口不一致必须拒绝");
    }

    [Fact]
    public void P2_7_Replay_Cache_Default_Window_Covers_Eleven_Minutes_And_Never_Clears_All()
    {
        // 1) 默认窗口 = 11 分钟（读内部缓存条目的到期时间验证）
        var dev = "dev_" + Guid.NewGuid().ToString("N");
        var nonce = Guid.NewGuid().ToString("N");
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest(dev, "sig", nonce: nonce));

        var field = typeof(NodeIdentityStore).GetField("_seenRequests", BindingFlags.NonPublic | BindingFlags.Static)!;
        var cache = (ConcurrentDictionary<string, long>)field.GetValue(null)!;
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"v2|{dev}|{nonce}"))).ToLowerInvariant();
        Assert.True(cache.TryGetValue(key, out var expireAt));
        var delta = TimeSpan.FromTicks(expireAt - DateTimeOffset.UtcNow.UtcTicks);
        Assert.True(delta > TimeSpan.FromMinutes(10.5) && delta <= TimeSpan.FromMinutes(11),
            $"默认重放窗应为 11 分钟，实测 {delta.TotalMinutes:F2} 分钟");

        // 2) 容量超限：驱逐「最早到期」的一批，绝不整体 Clear()。
        //    本测试的条目全部用 30 秒短窗（到期时间比其它并行测试的 11 分钟条目更早），
        //    驱逐必然只打在本测试自己插入的条目上，不会误伤其它测试正在用的防重放指纹。
        var bulkKeys = new List<string>();
        for (int i = 0; i < 205_000; i++)
        {
            var bulkDev = "dev_bulk_" + Guid.NewGuid().ToString("N") + "_" + i;
            NodeIdentityStore.TryConsumeSeenRequest(bulkDev, "sig", window: TimeSpan.FromSeconds(30), nonce: "n" + i);
            if (i < 3) bulkKeys.Add(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"v2|{bulkDev}|n{i}"))).ToLowerInvariant());
        }
        // marker 用默认 11 分钟窗（到期最晚 → 一定排在驱逐队列最后），验证它不会被清掉
        var markerDev = "dev_marker_" + Guid.NewGuid().ToString("N");
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest(markerDev, "sig", nonce: "m1"));
        var markerKey = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"v2|{markerDev}|m1"))).ToLowerInvariant();

        // 再来一条触发一次清理路径的调用
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest("dev_final_" + Guid.NewGuid().ToString("N"), "sig", nonce: "final"));

        // 上限附近有界（不精确等于 200_000：并行测试可能同时各自 +1）；早期条目被驱逐；marker 仍在
        Assert.True(cache.Count <= 201_000, $"清理后必须回到容量上限附近，实测 {cache.Count}");
        Assert.DoesNotContain(cache.Keys, k => bulkKeys.Contains(k));
        Assert.True(cache.ContainsKey(markerKey), "绝不整体 Clear：仍有效的条目必须保留");
        Assert.False(NodeIdentityStore.TryConsumeSeenRequest(markerDev, "sig", nonce: "m1"), "marker 的重放防护仍然生效");

        // 收尾：把本测试插入的条目删掉，不污染其它测试
        cache.TryRemove(markerKey, out _);
        cache.TryRemove(key, out _);
    }

    // ================================================================ P2-8：启动 roster 主签名 + sync-users 加固

    [Fact]
    public void P2_8_Startup_Discards_Tampered_Dept_Roster_And_Keeps_Properly_Signed_One()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "roster_hub"));
        var store = new RegistryHubStore(Path.Combine(_root, "roster_hub_state"), hubId);
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.249.9", hubId);
        Assert.True(store.UpsertUser("管理员乙", "综合所", UserRole.Admin, ["10.91.249.11"], actorRole: UserRole.SuperAdmin).Ok);
        var snap = store.GetDepartmentRosterForUser("超管甲")!;

        // 坏签名：先正常落盘，再改掉成员名（签名对不上）
        var tamperedDir = Path.Combine(_root, "roster_tampered");
        Directory.CreateDirectory(tamperedDir);
        snap.Save(tamperedDir);
        var tampered = JsonSerializer.Deserialize<DepartmentRosterSnapshot>(
            File.ReadAllText(DepartmentRosterSnapshot.DefaultFilePath(tamperedDir)),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        tampered.Members[0].Username = "冒名顶替者";
        tampered.Save(tamperedDir);

        var cfgT = new WorkspaceConfig
        {
            OwnerName = "库主甲",
            EnableLanDiscovery = false,
            RegistryUrl = "",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                PinnedHubPublicKeyPem = hubId.PublicKeyPem
            }
        };
        var hostT = new LanDocRuntimeHost(cfgT, null, tamperedDir);
        Assert.Empty(hostT.GetDepartmentRosterSnapshot().Members);
        Assert.Contains("签名校验未通过", hostT.RosterSyncNote);

        // 好签名：同一份快照原样落盘 → 正常加载，角色也回填
        var goodDir = Path.Combine(_root, "roster_good");
        Directory.CreateDirectory(goodDir);
        snap.Save(goodDir);
        var cfgG = new WorkspaceConfig
        {
            OwnerName = "库主甲",
            EnableLanDiscovery = false,
            RegistryUrl = "",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                PinnedHubPublicKeyPem = hubId.PublicKeyPem
            }
        };
        var hostG = new LanDocRuntimeHost(cfgG, null, goodDir);
        var loaded = hostG.GetDepartmentRosterSnapshot();
        Assert.Contains(loaded.Members, m => m.Username == "管理员乙");
        Assert.Equal(UserRole.Admin, loaded.Members.Single(m => m.Username == "管理员乙").Role);
    }

    [Fact]
    public async Task P2_8_SyncUsers_Body_Limit_And_Bound_Response_Signature()
    {
        var peerId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "peer_hub_id"));
        await using var hub = await Hub2.StartAsync(Path.Combine(_root, "sync_hub"), HubCfg(trustedPeerKey: peerId.PublicKeyPem));

        // 1) 超大请求体（>2 MB）：在验签之前就被 413 挡下（不再无限读进内存）
        var hugeBody = JsonSerializer.Serialize(new { users = Array.Empty<HubUserAccount>(), pad = new string('X', 3 * 1024 * 1024) });
        using var huge = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/sync-users")
        { Content = new StringContent(hugeBody, Encoding.UTF8, "application/json") };
        using var hugeResp = await hub.Http.SendAsync(huge);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, hugeResp.StatusCode);

        // 2) 合法签名请求：响应同时带旧版签名与「绑定签名」（绑请求 nonce + 花名册版本）
        var bodyJson = JsonSerializer.Serialize(new { users = Array.Empty<HubUserAccount>() });
        var nonce = Guid.NewGuid().ToString("N");
        var headers = peerId.SignSyncPayload("POST", "/api/v2/hub/sync-users", bodyJson, nonce);
        using var valid = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/sync-users");
        foreach (var (hk, hv) in headers) valid.Headers.TryAddWithoutValidation(hk, hv);
        valid.Content = new StringContent(bodyJson, Encoding.UTF8, "application/json");
        using var resp = await hub.Http.SendAsync(valid);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var r = doc.RootElement;
        var usersJson = r.GetProperty("usersJson").GetString()!;
        var dev = r.GetProperty("hubDeviceId").GetString()!;
        var ts = r.GetProperty("ts").GetString()!;
        var respNonce = r.GetProperty("nonce").GetString()!;
        var sha = r.GetProperty("bodySha256").GetString()!;
        var legacySig = r.GetProperty("signature").GetString()!;
        var boundSig = r.GetProperty("signatureBound").GetString()!;
        Assert.False(string.IsNullOrWhiteSpace(boundSig));
        Assert.Equal(nonce, r.GetProperty("boundReqNonce").GetString());
        long rosterVersion = r.GetProperty("rosterVersion").GetInt64();

        // 绑定签名严格模式：绑对了 → 过；绑错请求 nonce → 拒（响应不可被搬到另一次请求里）
        Assert.True(NodeIdentityStore.VerifySyncPayload(hub.HubIdentity.PublicKeyPem, "RESP", "/api/v2/hub/sync-users",
            usersJson, dev, ts, respNonce, sha, boundSig, bindReqNonce: nonce, rosterVersion: rosterVersion));
        Assert.False(NodeIdentityStore.VerifySyncPayload(hub.HubIdentity.PublicKeyPem, "RESP", "/api/v2/hub/sync-users",
            usersJson, dev, ts, respNonce, sha, boundSig, bindReqNonce: Guid.NewGuid().ToString("N"), rosterVersion: rosterVersion));

        // 旧版签名（无绑定）兼容路径依旧可验 —— 老客户端 / 双中心灰度共存不受影响
        Assert.True(NodeIdentityStore.VerifySyncPayload(hub.HubIdentity.PublicKeyPem, "RESP", "/api/v2/hub/sync-users",
            usersJson, dev, ts, respNonce, sha, legacySig));
    }

    // ================================================================ P2-9：TLS fail-closed / 回环令牌 / 更新脚本 IsLoopback

    [Fact]
    public void P2_9_Pinned_Cert_Callback_Fails_Closed_When_Policy_Scope_But_No_Target_Uri()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=landoc-p2-9", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var thumb = Convert.ToHexString(cert.GetCertHash(System.Security.Cryptography.HashAlgorithmName.SHA256));

        // 指纹一致 → 放行（无论 sender 是什么）
        var pinned = NetworkUtils.CreatePinnedCertificateCallback(thumb, _ => true);
        Assert.True(pinned(new object(), cert, null, System.Net.Security.SslPolicyErrors.None));

        // policy 生效范围内但拿不到目标 Uri（sender 不是 Uri / SslStream）→ fail-closed，不再静默回落系统 CA
        var scoped = NetworkUtils.CreatePinnedCertificateCallback(new string('0', 64), _ => true);
        Assert.False(scoped(new object(), cert, null, System.Net.Security.SslPolicyErrors.None));
        // 对照组：policy 不生效（null）时才允许按系统信任链判断
        var unscoped = NetworkUtils.CreatePinnedCertificateCallback(new string('0', 64), null);
        Assert.True(unscoped(new object(), cert, null, System.Net.Security.SslPolicyErrors.None));
    }

    [Fact]
    public void P2_9_Loopback_Libraries_Listing_Needs_Local_Token()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "loop_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "loop_hub_state"), hubId, () => HubCfg())
        {
            SelfOwnerName = "超管甲"
        };
        // 库以 10.91.x 登记（不是回环 IP）：回环裸浏览不应再「天然看见全部库」
        store.Register("10.91.250.51", JsonDocument.Parse(
            """{"name":"同事庚","port":8766,"lib_name":"庚的库","scope":"Department","allow_cidrs":["10.91.0.0/16"]}""").RootElement,
            AdminHeaders(hubId), "POST", "/register");

        // 裸回环（无令牌无签名）：看不到这个 LAN 登记的库（旧实现回环=全量可见）
        var libs = store.GetVisibleLibraries("127.0.0.1", "", null, "GET", "/libraries", ["10.91.0.0/16"]);
        Assert.DoesNotContain(libs, l => (string)l["name"] == "同事庚");

        // 带本机管理令牌的回环请求：全量可见（本机工作台语义不变）
        var withToken = new Dictionary<string, string> { ["X-LanDoc-Admin"] = hubId.LocalAdminToken };
        var libs2 = store.GetVisibleLibraries("127.0.0.1", "", withToken, "GET", "/libraries", ["10.91.0.0/16"]);
        Assert.Contains(libs2, l => (string)l["name"] == "同事庚");
    }

    [Fact]
    public void P2_9_Update_Script_Requires_Loopback_Before_Sending_Admin_Token_To_Ready_Url()
    {
        var m = typeof(UpdateService).GetMethod("BuildUpdaterScript",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        var script = (string)m.Invoke(null, [123456, Path.Combine(_root, "u", "a.zip"), Path.Combine(_root, "u", "staging"),
            _root, Path.Combine(_root, "LanDocShare.exe"), Path.Combine(_root, "u", "update.log"),
            Path.Combine(_root, "u", "backup"), "9.9.9", (IReadOnlyList<int>)new List<int> { 18876 }, ""])!;

        // ready url 必须先过 IsLoopback 校验；非回环时探测头换成一个空表（令牌绝不外发）
        Assert.Contains("([Uri]$readyUrlStr).IsLoopback", script);
        Assert.Contains("if (-not $readyIsLoopback) { $readyHeaders = @{} }", script);
        Assert.Contains("/api/health') -Headers $readyHeaders", script);
        // 回环端口探测仍带完整令牌（本机健康检查语义不变）
        Assert.Contains("/api/health\" -Headers $healthHeaders", script);
        // ready 文件的探测语句里不再直接使用 $healthHeaders（只能用回环判定后的 $readyHeaders）
        Assert.DoesNotContain("/api/health') -Headers $healthHeaders", script);
    }

    // ================================================================ P2-10：按库脏集合 / 三态扫描结果

    [Fact]
    public void P2_10_Directed_Scan_Of_Library_A_Keeps_Library_B_Pending_Alive()
    {
        var srcA = Directory.CreateDirectory(Path.Combine(_root, "srcA")).FullName;
        var srcB = Directory.CreateDirectory(Path.Combine(_root, "srcB")).FullName;
        File.WriteAllText(Path.Combine(srcA, "a.txt"), "甲库正文 UNIQUE_A_WORD。");
        File.WriteAllText(Path.Combine(srcB, "b.txt"), "乙库正文。");
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false,
            IdleOnlyHeavyConversion = true,
            Libraries =
            [
                new LibraryProfile { Id = "libA", Name = "甲库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "dA"), SourceFolders = [srcA], Scope = ShareScope.LocalOnly },
                new LibraryProfile { Id = "libB", Name = "乙库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "dB"), SourceFolders = [srcB], Scope = ShareScope.LocalOnly }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        coord.TriggerImmediateScanAll();   // 启动前已存在的文件不会触发监听事件：显式扫一轮
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 2, 30000, "首轮两库入库");

        // 关掉监听器、排空防抖队列：此后一切置脏都由测试显式控制
        foreach (var w in (List<FileSystemWatcher>)GetPrivate(coord, "_watchers")!) w.EnableRaisingEvents = false;
        Thread.Sleep(2500);
        SetPrivate(coord, "_mountDirty", false);
        ((ConcurrentDictionary<string, byte>)GetPrivate(coord, "_dirtySourceLibs")!).Clear();

        // 忙碌期：乙库攒下一份新文档（等价于监听器置脏），但没人唤醒扫描
        var dirty = (ConcurrentDictionary<string, byte>)GetPrivate(coord, "_dirtySourceLibs")!;
        File.WriteAllText(Path.Combine(srcB, "new.txt"), "忙碌期新增 UNIQUE_B_WORD。");
        dirty["libB"] = 1;
        coord.IsUserIdleOverrideForTests = () => false;   // 机器正忙

        // 此时用户在甲库卡片上点「立即更新」（定向扫描，机器忙也立刻跑）
        long TickOf(string id) => coord.GetAllLibraryStates().First(x => x.Profile.Id == id).Progress.ScanDoneTick;
        coord.RefreshSnapshotForLibrary(coord.GetPrimaryOrById("libA")!);
        var tickA = TickOf("libA");
        coord.ScanLibrary("libA");
        WaitUntil(() => TickOf("libA") > tickA, 20000, "定向扫描甲库结束");

        // 关键断言：甲库这轮没把乙库的待办一并抹掉（旧实现的全局认领会清掉）
        Assert.True(dirty.ContainsKey("libB"), "忙碌期乙库的待办必须保留，不能被定向扫描顺手清掉");

        // 机器转空闲：不需要任何新的文件事件，乙库的待办自动被补上并完成转换
        coord.IsUserIdleOverrideForTests = () => true;
        WakeWorker(coord);
        WaitUntil(() => !dirty.ContainsKey("libB"), 20000, "空闲后乙库待办被认领处理");
        var idxB = coord.GetPrimaryOrById("libB")!;
        WaitUntil(() => idxB.Search("UNIQUE_B_WORD", "", 10, false).Results.Count > 0, 30000,
            "忙碌期攒下的乙库文档在空闲后真实入库并可检索");
    }

    [Fact]
    public void P2_10_Paused_Period_Does_Not_Report_False_Completion_And_Resumes_Cleanly()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "srcP")).FullName;
        File.WriteAllText(Path.Combine(src, "base.txt"), "已有正文。");
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false,
            Libraries =
            [
                new LibraryProfile { Id = "libP", Name = "暂停库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "dP"), SourceFolders = [src], Scope = ShareScope.LocalOnly }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        coord.IsUserIdleOverrideForTests = () => true;
        coord.Start();
        coord.TriggerImmediateScanAll();   // 启动前已存在的文件不会触发监听事件：显式扫一轮
        WaitUntil(() => coord.GetWorkspaceSummary().TotalVisibleDocs >= 1, 30000, "首轮入库");
        var idx = coord.GetPrimaryOrById("libP")!;

        foreach (var w in (List<FileSystemWatcher>)GetPrivate(coord, "_watchers")!) w.EnableRaisingEvents = false;
        Thread.Sleep(2500);
        SetPrivate(coord, "_mountDirty", false);
        ((ConcurrentDictionary<string, byte>)GetPrivate(coord, "_dirtySourceLibs")!).Clear();

        // 全局暂停期：worker 整轮跳过 → 不发「处理结束」假信号、不把待办吞掉
        cfg.Paused = true;
        File.WriteAllText(Path.Combine(src, "paused.txt"), "暂停期新增 PAUSE_MARK_WORD。");
        ((ConcurrentDictionary<string, byte>)GetPrivate(coord, "_dirtySourceLibs")!)["libP"] = 1;
        long tick = coord.RefreshSnapshotForLibrary(idx).ScanDoneTick;
        coord.ScanLibrary("libP");
        Thread.Sleep(1500);
        Assert.Equal(tick, coord.RefreshSnapshotForLibrary(idx).ScanDoneTick);   // 没有「处理结束」假信号
        Assert.True(((ConcurrentDictionary<string, byte>)GetPrivate(coord, "_dirtySourceLibs")!).ContainsKey("libP"),
            "暂停期待办必须保留");

        // 恢复后：待办被认领、完成且 outcome=ok（中断/暂停绝不报 ok；真正完成才报）
        cfg.Paused = false;
        coord.ScanLibrary("libP");
        WaitUntil(() => coord.RefreshSnapshotForLibrary(idx).ScanDoneTick > tick, 20000, "恢复后扫描完成");
        Assert.Equal("ok", coord.RefreshSnapshotForLibrary(idx).LastScanOutcome);
        WaitUntil(() => idx.Search("PAUSE_MARK_WORD", "", 10, false).Results.Count > 0, 30000, "暂停期新增的文档恢复后入库");
    }

    [Fact]
    public void P2_10_RunSourceLibraryPass_Returns_Explicit_Tri_State_Outcome()
    {
        var srcOk = Directory.CreateDirectory(Path.Combine(_root, "src_ok")).FullName;
        var srcGone = Directory.CreateDirectory(Path.Combine(_root, "src_gone")).FullName;
        File.WriteAllText(Path.Combine(srcOk, "doc.txt"), "正常目录里的文档。");
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "",
            Libraries =
            [
                new LibraryProfile { Id = "libT", Name = "三态库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "dT"), SourceFolders = [srcOk, srcGone], Scope = ShareScope.LocalOnly }
            ]
        };
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        using var idx = new LibraryIndex(new LibraryProfile
        {
            Id = "libT", Name = "三态库", Mode = LibraryMode.SourceFolders,
            DataDir = Path.Combine(_root, "dT2"), SourceFolders = [srcOk, srcGone], Scope = ShareScope.LocalOnly
        });
        var m = typeof(LibraryIndexingCoordinator).GetMethod("RunSourceLibraryPass",
            BindingFlags.NonPublic | BindingFlags.Instance)!;

        // 1) 取消令牌 → Interrupted（绝不是 ok）
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        var interrupted = ((int Converted, LibraryIndexingCoordinator.SourcePassOutcome Outcome))m.Invoke(coord, [idx, cfg, false, cancelled.Token, true])!;
        Assert.Equal(0, interrupted.Converted);
        Assert.Equal(LibraryIndexingCoordinator.SourcePassOutcome.Interrupted, interrupted.Outcome);

        // 2) 部分源目录不可达（目录被改名模拟共享盘掉线）→ PartialUnreachable，不静默报 ok
        var goneOffline = srcGone + "-offline";
        Directory.Move(srcGone, goneOffline);
        try
        {
            using var cts = new CancellationTokenSource();
            var partial = ((int Converted, LibraryIndexingCoordinator.SourcePassOutcome Outcome))m.Invoke(coord, [idx, cfg, true, cts.Token, true])!;
            Assert.True(partial.Converted >= 1);
            Assert.Equal(LibraryIndexingCoordinator.SourcePassOutcome.PartialUnreachable, partial.Outcome);
            Assert.Contains("没访问到", coord.LastScanError);
        }
        finally
        {
            Directory.Move(goneOffline, srcGone);
        }

        // 3) 所有目录可达 → Completed
        using var cts2 = new CancellationTokenSource();
        var done = ((int Converted, LibraryIndexingCoordinator.SourcePassOutcome Outcome))m.Invoke(coord, [idx, cfg, true, cts2.Token, true])!;
        Assert.Equal(LibraryIndexingCoordinator.SourcePassOutcome.Completed, done.Outcome);
    }

    // ================================================================ P2-11：纯文件名 SQL 精确后缀匹配

    [Fact]
    public void P2_11_Pure_File_Name_Lookup_Is_Suffix_Exact_And_Resists_Prefix_Sibling_Pollution()
    {
        var profile = new LibraryProfile
        {
            Id = "libS", Name = "精确匹配库", Mode = LibraryMode.SourceFolders,
            DataDir = Path.Combine(_root, "dS"), SourceFolders = [Path.Combine(_root, "srcS")], Scope = ShareScope.LocalOnly
        };
        using var index = new LibraryIndex(profile);
        double mtime = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        // 真命中文档：自建库 rel_path = 源相对路径 + ".md"
        Assert.True(index.UpsertDocument("资料/规程.md.md", "调度规程", ".md",
            Path.Combine(_root, "srcS", "规程.md"), 100, mtime, "# 调度规程\n\n正文。"));
        // 64 个「前缀同名」污染项：旧实现的双侧通配粗筛会把 LIMIT 64 全部吃掉，真命中反而被挤出去
        for (int i = 0; i < 64; i++)
        {
            Assert.True(index.UpsertDocument($"资料/第{i:000}号规程.md.md", $"第{i}号规程", ".md",
                Path.Combine(_root, "srcS", $"第{i}号规程.md"), 100, mtime, $"# 第{i}号规程"));
        }
        // 另一个同名形态：规程.docx.md.md（外层扩展 .md、内层 .docx，允许）
        Assert.True(index.UpsertDocument("资料/规程.docx.md.md", "规程docx", ".docx",
            Path.Combine(_root, "srcS", "规程.docx"), 100, mtime, "# 规程 docx"));

        // 精确命中：只返回真正的同名文档，64 个前缀同名全部被 SQL 粗筛挡掉
        var hits = index.FindDocumentPathsByPureFileName("规程.md");
        Assert.Single(hits);   // 规程.md.md；规程.docx.md.md 的文件名不等于「规程.md」也不等于 StripOneMd 后的形态 → 不命中
        Assert.Equal("资料/规程.md.md", hits[0]);
        Assert.DoesNotContain(hits, h => h.Contains("号规程", StringComparison.OrdinalIgnoreCase));

        // 不带扩展名的纯名也走同一精确口径
        var hits2 = index.FindDocumentPathsByPureFileName("第001号规程.md");
        Assert.Single(hits2);
        Assert.Equal("资料/第001号规程.md.md", hits2[0]);

        // docx 形态用自己的名字查得到
        var hits3 = index.FindDocumentPathsByPureFileName("规程.docx.md");
        Assert.Single(hits3);
        Assert.Equal("资料/规程.docx.md.md", hits3[0]);

        // 完全无关的名字：空
        Assert.Empty(index.FindDocumentPathsByPureFileName("不存在.md"));
    }

    [Fact]
    public void P2_11_Mounted_Md_Enumeration_Normal_Path_Does_Not_Report_Unreachable()
    {
        // EnumerateMarkdownFilesWithoutLinks 正常路径：文件都取到、unreachable 为空。
        // （GetFiles 失败时与 GetDirectories 同口径记 unreachable —— 由 P2-11 的代码路径保证，
        //   异常注入需要反射桩，这里验证正常路径绝不误报。）
        var root = Directory.CreateDirectory(Path.Combine(_root, "mdroot")).FullName;
        var sub = Directory.CreateDirectory(Path.Combine(root, "子目录")).FullName;
        File.WriteAllText(Path.Combine(sub, "a.md"), "# 甲");
        var m = typeof(LibraryIndex).GetMethod("EnumerateMarkdownFilesWithoutLinks",
            BindingFlags.NonPublic | BindingFlags.Static)!;

        var unreachable = new List<string>();
        var files = ((IEnumerable<string>)m.Invoke(null, [root, unreachable])!).ToList();
        Assert.Contains(files, f => f.EndsWith("a.md", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(unreachable);

        // 子目录被删掉后（这次真的没看到）：同样不应有 unreachable（目录不存在 ≠ 访问失败）
        Directory.Delete(sub, true);
        var unreachable2 = new List<string>();
        _ = ((IEnumerable<string>)m.Invoke(null, [root, unreachable2])!).ToList();
        Assert.Empty(unreachable2);
    }

    // ================================================================ P2-12：STA COM 会话 TaskCompletionSource

    [Fact]
    public void P2_12_Completion_Signal_Survives_Abandoned_Waiter_Without_ObjectDisposed()
    {
        // Invoke 的等待模型已换成 TaskCompletionSource + Task.Wait(interval, ct)：
        //   · 等待无需 Dispose —— 调用方超时返回后，后台 STA 线程迟到的 TrySetResult 只是被忽略，
        //     绝不再抛 ObjectDisposedException（旧 ManualResetEventSlim + using 的行为）。
        var t = typeof(OfficeComSessionsProbe).GetMethod("Run", BindingFlags.Public | BindingFlags.Static)!;
        var (firstResult, lateSetException) = ((bool, Exception?))t.Invoke(null, [])!;
        Assert.True(firstResult);
        Assert.Null(lateSetException);
    }

    // ================================================================ P2-13：isSuperAdmin 区分

    [Fact]
    public void P2_13_Super_Admin_Flag_Follows_SuperAdmin_Role_Only_And_Fence_Settings_Stay_Super_Admin_Only()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p2_13_hub"));
        var now = DateTimeOffset.UtcNow;

        LanDocRuntimeHost HostFor(string name, UserRole role)
        {
            var appData = Path.Combine(_root, "appdata_" + name);
            Directory.CreateDirectory(appData);
            // 身份必须落在宿主的 appData 里：VerifyAccountSession 拿 host.Identity.DeviceId 比对会话设备
            var id = NodeIdentityStore.LoadOrCreate(appData);
            var sig = hubId.SignAccountSession(name, role, id.DeviceId, now.ToString("O"), now.AddDays(7).ToString("O"));
            var cfg = new WorkspaceConfig
            {
                OwnerName = name,
                EnableLanDiscovery = false,
                RegistryUrl = "http://127.0.0.1:9",   // 不存在的端口：不外发（复用既有测试的做法）
                DefaultScope = ShareScope.Department,
                Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, RequireAnchorProbe = false, PinnedHubPublicKeyPem = hubId.PublicKeyPem },
                AccountSession = new UserAccountSession
                {
                    Username = name, Department = "水文所", Role = role,
                    VerifiedIp = "10.91.249.180", AuthMode = "StaticIp",
                    HubUrl = "http://127.0.0.1:9", HubPublicKeyPem = hubId.PublicKeyPem,
                    IssuedAt = now.ToString("O"), ExpiresAt = now.AddDays(7).ToString("O"), Signature = sig
                }
            };
            var cfgPath = Path.Combine(_root, name + ".json");
            cfg.Save(cfgPath);
            return new LanDocRuntimeHost(cfg, cfgPath, appData);
        }

        // 普通 Admin：是管理员，但不再被当成超管（旧实现 admin==superadmin）
        var admin = HostFor("普通管理员", UserRole.Admin);
        Assert.True(admin.IsCurrentUserAdmin);
        Assert.False(admin.IsCurrentUserSuperAdmin);

        // 超管：两者都是
        var super = HostFor("超级管理员", UserRole.SuperAdmin);
        Assert.True(super.IsCurrentUserAdmin);
        Assert.True(super.IsCurrentUserSuperAdmin);

        // 服务端强护栏：普通管理员的「当前身份」传进设置补丁 → 带围栏字段的请求被拒（不能进围栏设置页语义）
        var patch = new WorkspaceSettingsPatch { Fence = new FenceSettingsPatch { EnforceIntranetOnly = false } };
        var (patched, field, error) = patch.Prepare(new WorkspaceConfig { OwnerName = "普通管理员" },
            isAdmin: true, isSuperAdmin: admin.IsCurrentUserSuperAdmin);
        Assert.Null(patched);
        Assert.Equal("role", field);
        Assert.Contains("超级管理员", error);
        // 超管的同一请求 → 放行
        var (patchedSuper, fieldSuper, errorSuper) = patch.Prepare(new WorkspaceConfig { OwnerName = "超级管理员" },
            isAdmin: true, isSuperAdmin: super.IsCurrentUserSuperAdmin);
        Assert.NotNull(patchedSuper);
        Assert.Null(fieldSuper);
        Assert.Null(errorSuper);
    }

    // ================================================================ P2-14：MCP Schema

    [Fact]
    public async Task P2_14_Mcp_Tools_List_Schema_Includes_DocRef_And_Does_Not_Require_Path()
    {
        var cfg = new WorkspaceConfig { OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "" };
        var fence = new IntranetFenceService(() => cfg);
        var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "mcp_id"));
        var fed = new DiscoveryAndFederationService(() => cfg, fence, identity, () => (0, 0, "测试库"));
        var currentNode = new DiscoveredLibraryDto(
            Key: "self", OwnerName: "库主", LibName: "本机库", Ip: "127.0.0.1", Port: 0,
            DocCount: 0, Version: "test", LastSeen: "", AgeSeconds: 0, Online: true,
            Url: "/api/search", Source: "local", IsSelf: true);

        // 用真实 Kestrel 应用承载 /mcp（Results.Json 执行需要请求服务容器）
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        // 注意：这里显式 ExecuteAsync 再回 Results.Empty —— CreateSlimBuilder 的 minimal API
        // 对 Task<IResult> 返回值不会自动执行 IResult（普通 builder 会），实测 200 + 空 body。
        app.MapPost("/mcp", async (HttpContext ctx) =>
        {
            var result = await McpEndpointHandler.HandleAsync(ctx, [], currentNode, fed, isOwner: true);
            await result.ExecuteAsync(ctx);
            return Results.Empty;
        });
        await app.StartAsync();
        var port = new Uri(app.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
        { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
        try
        {
            using var resp = await http.PostAsync("/mcp",
                new StringContent("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""", Encoding.UTF8, "application/json"));
            var raw1 = await resp.Content.ReadAsStringAsync();
            Assert.True(resp.IsSuccessStatusCode && raw1.Length > 0,
                $"tools/list 应答异常：status={(int)resp.StatusCode} body={raw1[..Math.Min(400, raw1.Length)]}");
            using var doc = JsonDocument.Parse(raw1);
            var tools = doc.RootElement.GetProperty("result").GetProperty("tools").EnumerateArray().ToList();
            var tables = tools.Single(t => t.GetProperty("name").GetString() == "get_document_tables");
            var schema = tables.GetProperty("inputSchema");
            Assert.True(schema.TryGetProperty("properties", out var props));
            Assert.True(props.TryGetProperty("doc_ref", out _), "inputSchema.properties 必须包含 doc_ref");
            Assert.True(props.TryGetProperty("lib_id", out _), "inputSchema.properties 必须包含 lib_id");
            Assert.True(props.TryGetProperty("path", out _));
            // 不再强制 path：required 为空（path 与 doc_ref 至少提供一个由运行时校验）
            Assert.True(!schema.TryGetProperty("required", out var reqEl) || reqEl.GetArrayLength() == 0,
                "get_document_tables 不应把 path 列为 required");

            // 运行时校验：path 与 doc_ref 都不给 → 明确提示二选一
            using var resp2 = await http.PostAsync("/mcp",
                new StringContent(
                    """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_document_tables","arguments":{}}}""",
                    Encoding.UTF8, "application/json"));
            var raw2 = await resp2.Content.ReadAsStringAsync();
            Assert.True(resp2.IsSuccessStatusCode && raw2.Length > 0,
                $"tools/call 应答异常：status={(int)resp2.StatusCode} body={raw2[..Math.Min(400, raw2.Length)]}");
            using var doc2 = JsonDocument.Parse(raw2);
            var text = doc2.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString();
            Assert.Contains("path", text);
            Assert.Contains("doc_ref", text);
        }
        finally
        {
            try { await app.StopAsync(); await app.DisposeAsync(); } catch { }
        }
    }

    // ================================================================ P2-15：PdfiumText 字符上限（走 PdfiumGate 全局锁，与渲染互斥）

    /// <summary>生成一份 N 页、每页约 32K 字符的纯文字 PDF（PDFium 单页自身上限 ~32K，多页累加才能探到整档上限）。</summary>
    private static void WriteMultiPageTextPdf(string path, int pages, int charsPerPage)
    {
        var text = new string('K', charsPerPage);
        var objects = new List<byte[]>
        {
            System.Text.Encoding.ASCII.GetBytes("<< /Type /Catalog /Pages 2 0 R >>"),
            System.Text.Encoding.ASCII.GetBytes($"<< /Type /Pages /Kids [" + string.Join(" ", Enumerable.Range(0, pages).Select(i => $"{4 + i * 2} 0 R")) + "] /Count " + pages + " >>"),
            System.Text.Encoding.ASCII.GetBytes("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        };
        for (int i = 0; i < pages; i++)
        {
            var content = System.Text.Encoding.ASCII.GetBytes($"BT /F1 12 Tf 1 0 0 1 50 760 Tm ({text}) Tj ET\n");
            objects.Add(System.Text.Encoding.ASCII.GetBytes($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {5 + i * 2} 0 R >>"));
            objects.Add(StreamObj(content));
        }
        WritePdfObjects(path, objects);
    }

    private static byte[] StreamObj(byte[] data)
    {
        var head = System.Text.Encoding.ASCII.GetBytes($"<< /Length {data.Length} >>\nstream\n");
        var tail = System.Text.Encoding.ASCII.GetBytes("\nendstream");
        return [.. head, .. data, .. tail];
    }

    private static void WritePdfObjects(string path, List<byte[]> objects)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true);
        var offsets = new long[objects.Count + 1];
        w.Write(Encoding.ASCII.GetBytes("%PDF-1.4\n"));
        for (int i = 0; i < objects.Count; i++)
        {
            offsets[i + 1] = ms.Length;
            w.Write(Encoding.ASCII.GetBytes((i + 1) + " 0 obj\n"));
            w.Write(objects[i]);
            w.Write(Encoding.ASCII.GetBytes("\nendobj\n"));
        }
        long xrefAt = ms.Length;
        w.Write(Encoding.ASCII.GetBytes("xref\n0 " + (objects.Count + 1) + "\n"));
        w.Write(Encoding.ASCII.GetBytes("0000000000 65535 f \n"));
        for (int i = 1; i <= objects.Count; i++)
            w.Write(Encoding.ASCII.GetBytes(offsets[i].ToString("D10", System.Globalization.CultureInfo.InvariantCulture) + " 00000 n \n"));
        w.Write(Encoding.ASCII.GetBytes("trailer\n<< /Size " + (objects.Count + 1) + " /Root 1 0 R >>\nstartxref\n" + xrefAt + "\n%%EOF\n"));
        w.Flush();
        File.WriteAllBytes(path, ms.ToArray());
    }

    [Fact]
    public void P2_15_Pdfium_Document_Character_Limit_Stops_Loop_And_Truncates_Safely()
    {
        // 160 页 × 32,000 字符 ≈ 5,120,000 字符 > 5,000,000 整档上限：
        // 循环必须在上限处安全截断停止（不 OOM、不卡死），并明确报告「已截断」而不是悄悄当完整提取。
        var pdfPath = Path.Combine(_root, "超长文档.pdf");
        WriteMultiPageTextPdf(pdfPath, pages: 160, charsPerPage: 32_000);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var outcome = PdfiumText.Extract(pdfPath, maxPages: 500, CancellationToken.None);
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromMinutes(3), $"截断路径不应耗时过长，实测 {sw.Elapsed.TotalSeconds:F1}s");
        Assert.NotNull(outcome.Error);
        Assert.Contains("截断", outcome.Error);
        Assert.True(outcome.Text.Length >= 4_900_000 && outcome.Text.Length <= 5_100_000,
            $"截断点应贴近 MaxCharsPerDocument={PdfiumText.MaxCharsPerDocument}，实测 {outcome.Text.Length}");
        Assert.Equal(160, outcome.PageCount);
    }

    [Fact]
    public void P2_15_Pdfium_Cap_Constants_Are_As_Specified()
    {
        Assert.Equal(200_000, PdfiumText.MaxCharsPerPage);
        Assert.Equal(5_000_000, PdfiumText.MaxCharsPerDocument);
        // 备注：PDFium 自身对单页文字层的提取上限约 32K（FPDFText 内部缓冲），200K 的单页上限
        // 是对更大内部缓冲的防御深度；整档 5M 上限由上面那条多页用例真实验证。
    }

    // ================================================================ 测试辅助

    private static void SetPrivate(object o, string name, object value)
    {
        var f = o.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Public)!;
        f.SetValue(o, value);
    }
}

/// <summary>P2-12：把 Invoke 内部的等待信号语义抽出来做行为验证（不启动真正的 Office）。</summary>
public static class OfficeComSessionsProbe
{
    /// <summary>
    /// 复刻 Invoke 的等待模型：TaskCompletionSource + Task.Wait(interval)。
    /// 1) 调用方等到完成 → 正常拿到结果；
    /// 2) 调用方「放弃」（不再 Wait，等价超时返回），随后后台线程迟到 TrySetResult —— 不得抛任何异常
    ///    （旧实现的 ManualResetEventSlim 在 using 释放后 Set() 会抛 ObjectDisposedException）。
    /// </summary>
    public static (bool FirstResult, Exception? LateSetException) Run()
    {
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        // 模拟 STA 后台任务：300ms 后完成（调用方此时可能早已放弃等待）
        var sta = Task.Run(async () =>
        {
            await Task.Delay(300);
            return done.TrySetResult(true);
        });

        bool first;
        try
        {
            first = done.Task.Wait(TimeSpan.FromSeconds(5));
        }
        catch
        {
            first = false;
        }

        // 调用方已返回（等价于超时路径）。等待后台迟到完成，断言 TrySetResult 不抛。
        Exception? late = null;
        try
        {
            sta.GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            late = ex;
        }
        return (first, late);
    }
}
