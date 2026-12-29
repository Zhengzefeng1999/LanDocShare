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
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// v1.3.9：双向共享可达性检测与单向异常提醒/恢复全链路回归测试。
/// </summary>
public sealed class V139BidirectionalSharingHealthTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_v139_{Guid.NewGuid():N}");

    public V139BidirectionalSharingHealthTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(150); }
        }
    }

    private static WorkspaceConfig MakeHubConfig() => new()
    {
        OwnerName = "管理员甲",
        Department = "规划院",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig
        {
            EnforceIntranetOnly = false,
            AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.0/8"],
            DeniedCidrs = []
        }
    };

    private RegistryHubStore CreateStore(string sub, out NodeIdentityStore identity, out double fakeNow)
    {
        var dir = Path.Combine(_root, sub);
        Directory.CreateDirectory(dir);
        identity = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "id"));
        double now = 1_800_000_000;
        fakeNow = now;
        var store = new RegistryHubStore(Path.Combine(dir, "hub"), identity, MakeHubConfig)
        {
            SelfOwnerName = "管理员甲",
            NowUnixOverrideForTest = () => now,
            HubWarmupGraceSecondsOverrideForTest = 0
        };
        store.StartedAtUnix = now - 300;
        return store;
    }

    private static JsonElement ParseJson(object obj)
        => JsonDocument.Parse(JsonSerializer.Serialize(obj)).RootElement.Clone();

    [Fact]
    public void ZeroLibrary_And_LocalOnly_Entries_Are_Not_ActivelySharing_And_Never_Blocked()
    {
        var dir = Path.Combine(_root, "zero_lib");
        var id = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "id"));
        double now = 1_800_000_000;
        var store = new RegistryHubStore(Path.Combine(dir, "hub"), id, MakeHubConfig)
        {
            NowUnixOverrideForTest = () => now,
            HubWarmupGraceSecondsOverrideForTest = 0,
            StartedAtUnix = now - 300
        };

        // 场景 A：新客户端没建库（shared_libraries=[]），即便 scope 被误填 Department 也不算活跃共享
        var zeroEntry = store.Register("10.91.1.20", ParseJson(new
        {
            name = "无库同事",
            port = 8766,
            scope = "Department",
            device_id = "dev-zero",
            shared_libraries = Array.Empty<object>(),
            allow_cidrs = new[] { "10.91.0.0/16" },
            version = "1.3.9"
        }));
        Assert.False(RegistryHubStore.IsEntryActivelySharing(zeroEntry));
        Assert.False(store.ShouldProbeEntry(zeroEntry, now));

        // 场景 B：主动关闭共享 / LocalOnly
        var localOnly = store.Register("10.91.1.21", ParseJson(new
        {
            name = "仅自用同事",
            port = 8766,
            scope = "LocalOnly",
            device_id = "dev-local",
            shared_libraries = Array.Empty<object>(),
            allow_cidrs = Array.Empty<string>(),
            version = "1.3.9"
        }));
        Assert.False(RegistryHubStore.IsEntryActivelySharing(localOnly));

        var healthZero = store.EvaluateCallerSharingHealth("10.91.1.20", "dev-zero", "无库同事", "1.3.9");
        Assert.Equal("ok", healthZero.Status);
        Assert.False(healthZero.CrossLibraryPaused);
    }

    [Fact]
    public async Task Heartbeat_WithZeroLibraries_AnnouncesLocalOnly_EvenWhenDefaultScopeIsDepartment()
    {
        var dir = Path.Combine(_root, "hb_zero");
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(dir, "hub"), hubId, MakeHubConfig) { SelfOwnerName = "管理员甲" };
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, MakeHubConfig, 0, enableBackgroundProbe: false);
        await hubApp.StartAsync();
        var hubPort = new Uri(hubApp.Urls.First()).Port;

        var clientId = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "client_id"));
        var clientCfg = new WorkspaceConfig
        {
            OwnerName = "新同事",
            Department = "规划院",
            DefaultScope = ShareScope.Department, // 默认值是 Department，但 Libraries 为空
            Libraries = [],
            RegistryUrl = $"http://127.0.0.1:{hubPort}",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                RequireAnchorProbe = false,
                PinnedHubPublicKeyPem = hubId.PublicKeyPem,
                AllowedIntranetCidrs = ["127.0.0.0/8", "10.91.0.0/16"]
            }
        };
        var fence = new IntranetFenceService(() => clientCfg, () => false);
        fence.RefreshNow();
        using var fed = new DiscoveryAndFederationService(
            () => clientCfg, fence, clientId,
            () => (8766, 0, "新同事的资料库"),
            getSharedLibraries: () => []);

        var ok = await fed.SendHeartbeatOnceAsync();
        Assert.True(ok, $"心跳失败: {fed.LastRegistryStatus} | fence={fence.Current.Reason}");
        var visible = store.GetVisibleLibraries(null);
        Assert.Single(visible);
        Assert.Equal("LocalOnly", visible[0]["scope"]);
        Assert.Equal("ok", fed.CurrentSharingHealth.Status);
        Assert.False(fed.CurrentSharingHealth.CrossLibraryPaused);
    }

    [Fact]
    public async Task OneWayUnreachable_Lifecycle_Blocks_ExcludesFromPeers_And_RecoversOnProbe()
    {
        var dir = Path.Combine(_root, "lifecycle");
        var id = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "id"));
        double now = 1_800_000_000;
        bool reachableNow = false;
        var store = new RegistryHubStore(Path.Combine(dir, "hub"), id, MakeHubConfig)
        {
            NowUnixOverrideForTest = () => now,
            HubWarmupGraceSecondsOverrideForTest = 0,
            StartedAtUnix = now - 300,
            ReverseProbeOverrideForTest = (entry, _) => Task.FromResult(
                reachableNow
                    ? new ReverseProbeOutcome(ReverseProbeKind.Ok, "", 12)
                    : new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout"))
        };

        var xux = store.Register("10.91.1.50", ParseJson(new
        {
            name = "徐小雪",
            port = 8766,
            scope = "Department",
            device_id = "dev-xux",
            lib_name = "徐小雪的资料库",
            lib_names = "徐小雪的资料库",
            shared_libraries = new[] { new { id = "lib1", name = "徐小雪的资料库", doc_count = 18 } },
            doc_count = 18,
            allow_cidrs = new[] { "10.91.0.0/16" },
            version = "1.3.9"
        }));
        Assert.True(RegistryHubStore.IsEntryActivelySharing(xux));

        // 第 1 次探测失败 → degraded，不暂停跨库
        await store.RunReverseProbeBatchAsync(forceAllActive: true);
        var h1 = store.EvaluateCallerSharingHealth("10.91.1.50", "dev-xux", "徐小雪", "1.3.9");
        Assert.Equal("degraded", h1.Status);
        Assert.False(h1.CrossLibraryPaused);

        // 第 2 次失败（+40s）→ 仍未满 3 次且未满 120s 宽限期，不暂停跨库
        now += 40;
        await store.RunReverseProbeBatchAsync(forceAllActive: true);
        var h2 = store.EvaluateCallerSharingHealth("10.91.1.50", "dev-xux", "徐小雪", "1.3.9");
        Assert.Equal("degraded", h2.Status);
        Assert.False(h2.CrossLibraryPaused);

        // 第 3 次失败（+90s，总计 130s >= 120s）→ unreachable，暂停跨库并移出他人检索目标
        now += 90;
        await store.RunReverseProbeBatchAsync(forceAllActive: true);
        var h3 = store.EvaluateCallerSharingHealth("10.91.1.50", "dev-xux", "徐小雪", "1.3.9");
        Assert.Equal("blocked", h3.Status);
        Assert.True(h3.CrossLibraryPaused);
        Assert.Equal("inbound_unreachable", h3.ReasonCode);

        // 续心跳不应抹掉 unreachable 状态
        store.Register("10.91.1.50", ParseJson(new
        {
            name = "徐小雪",
            port = 8766,
            scope = "Department",
            device_id = "dev-xux",
            shared_libraries = new[] { new { id = "lib1", name = "徐小雪的资料库", doc_count = 18 } },
            doc_count = 18,
            allow_cidrs = new[] { "10.91.0.0/16" },
            version = "1.3.9"
        }));
        Assert.True(store.EvaluateCallerSharingHealth("10.91.1.50", "dev-xux", "徐小雪", "1.3.9").CrossLibraryPaused);

        // 其他同事拉取在线列表与 Skill 代理目标时，徐小雪已被移出
        var peerVisible = store.GetVisibleLibraries("10.91.1.99", "同事乙");
        Assert.DoesNotContain(peerVisible, x => (string)x["name"] == "徐小雪");
        Assert.DoesNotContain(store.GetOnlineLibraryEntries(), e => e.Name == "徐小雪");
        Assert.DoesNotContain(store.GetOnlineLibrariesForSkill(), x => (string)x["name"] == "徐小雪");

        // 防火墙修复后主动复检 → 一次通过即刻恢复
        reachableNow = true;
        var (probed, recovered) = await store.ProbeSelfForCallerAsync("10.91.1.50", "dev-xux", "徐小雪", "1.3.9");
        Assert.Equal(1, probed);
        Assert.Equal("ok", recovered.Status);
        Assert.False(recovered.CrossLibraryPaused);
        Assert.Contains(store.GetOnlineLibraryEntries(), e => e.Name == "徐小雪");
    }

    [Fact]
    public async Task FalsePositiveGuards_Auth_Tls_GlobalTrip_DeviceMove_MultiDevice_And_OldClient()
    {
        var dir = Path.Combine(_root, "guards");
        var id = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "id"));
        double now = 1_800_000_000;
        var probeMap = new Dictionary<string, ReverseProbeOutcome>(StringComparer.OrdinalIgnoreCase);
        var store = new RegistryHubStore(Path.Combine(dir, "hub"), id, MakeHubConfig)
        {
            NowUnixOverrideForTest = () => now,
            HubWarmupGraceSecondsOverrideForTest = 0,
            StartedAtUnix = now - 300,
            ReverseProbeOverrideForTest = (entry, _) => Task.FromResult(
                probeMap.TryGetValue(entry.Key, out var r)
                    ? r
                    : new ReverseProbeOutcome(ReverseProbeKind.Ok, "", 10))
        };

        void Reg(string ip, string name, string dev, string ver = "1.3.9")
        {
            store.Register(ip, ParseJson(new
            {
                name,
                port = 8766,
                scope = "Department",
                device_id = dev,
                shared_libraries = new[] { new { id = "l1", name = name + "库", doc_count = 5 } },
                doc_count = 5,
                allow_cidrs = new[] { "10.91.0.0/16" },
                version = ver
            }));
        }

        // 1) 401/403 与 TLS 异常不暂停跨库
        Reg("10.91.2.1", "甲", "dev-1");
        Reg("10.91.2.2", "乙", "dev-2");
        probeMap["10.91.2.1:8766"] = new ReverseProbeOutcome(ReverseProbeKind.AuthIssue, "auth_401");
        probeMap["10.91.2.2:8766"] = new ReverseProbeOutcome(ReverseProbeKind.TlsIssue, "tls_error");
        for (int i = 0; i < 4; i++)
        {
            now += 60;
            await store.RunReverseProbeBatchAsync(forceAllActive: true);
        }
        var hAuth = store.EvaluateCallerSharingHealth("10.91.2.1", "dev-1", "甲", "1.3.9");
        var hTls = store.EvaluateCallerSharingHealth("10.91.2.2", "dev-2", "乙", "1.3.9");
        Assert.Equal("auth_issue", hAuth.ReasonCode);
        Assert.False(hAuth.CrossLibraryPaused);
        Assert.Equal("tls_issue", hTls.ReasonCode);
        Assert.False(hTls.CrossLibraryPaused);

        // 2) 全局熔断：3 台以上活跃节点 >= 50% 网络失败时丢弃本轮失败计数（期间正常续心跳，保持 4 台都在线）
        Reg("10.91.2.1", "甲", "dev-1");
        Reg("10.91.2.2", "乙", "dev-2");
        Reg("10.91.2.3", "丙", "dev-3");
        Reg("10.91.2.4", "丁", "dev-4");
        probeMap["10.91.2.1:8766"] = new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout");
        probeMap["10.91.2.2:8766"] = new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout");
        probeMap["10.91.2.3:8766"] = new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout");
        probeMap["10.91.2.4:8766"] = new ReverseProbeOutcome(ReverseProbeKind.Ok, "", 8);
        for (int i = 0; i < 4; i++)
        {
            now += 60;
            Reg("10.91.2.1", "甲", "dev-1");
            Reg("10.91.2.2", "乙", "dev-2");
            Reg("10.91.2.3", "丙", "dev-3");
            Reg("10.91.2.4", "丁", "dev-4");
            await store.RunReverseProbeBatchAsync(forceAllActive: true);
        }
        Assert.False(store.EvaluateCallerSharingHealth("10.91.2.3", "dev-3", "丙", "1.3.9").CrossLibraryPaused);

        // 3) 同一 DeviceId 切换 IP 后立即清理旧 IP 残留
        Reg("10.91.2.30", "丙", "dev-3");
        Assert.DoesNotContain(store.GetVisibleLibraries(null), x => (string)x["key"] == "10.91.2.3:8766");

        // 4) 单点异常进入 unreachable + 同账号另一台电脑不连坐 + 旧版(<1.3.9)灰度不强锁
        probeMap["10.91.2.1:8766"] = new ReverseProbeOutcome(ReverseProbeKind.Ok, "", 5);
        probeMap["10.91.2.2:8766"] = new ReverseProbeOutcome(ReverseProbeKind.Ok, "", 5);
        probeMap["10.91.2.30:8766"] = new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout");
        Reg("10.91.2.50", "老版本同事", "dev-old", ver: "1.3.8");
        probeMap["10.91.2.50:8766"] = new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout");
        // 共 5 台节点，2 台失败 (40% < 50%)，不触发全局熔断
        for (int i = 0; i < 4; i++)
        {
            now += 60;
            Reg("10.91.2.1", "甲", "dev-1");
            Reg("10.91.2.2", "乙", "dev-2");
            Reg("10.91.2.4", "丁", "dev-4");
            Reg("10.91.2.30", "丙", "dev-3");
            Reg("10.91.2.50", "老版本同事", "dev-old", ver: "1.3.8");
            await store.RunReverseProbeBatchAsync(forceAllActive: true);
        }
        // 丙的异常台式机被锁
        Assert.True(store.EvaluateCallerSharingHealth("10.91.2.30", "dev-3", "丙", "1.3.9").CrossLibraryPaused);
        // 丙的另一台笔记本（dev-3-laptop）仅收到 other_device_unreachable 提示，不被连坐锁死
        var otherDevHealth = store.EvaluateCallerSharingHealth("10.91.9.88", "dev-3-laptop", "丙", "1.3.9");
        Assert.Equal("degraded", otherDevHealth.Status);
        Assert.Equal("other_device_unreachable", otherDevHealth.ReasonCode);
        Assert.False(otherDevHealth.CrossLibraryPaused);

        // Wi-Fi DHCP IP 复用保护：同事丁（不同 DeviceId=dev-4）碰巧分到丙的异常 IP 10.91.2.30 时，绝不误伤丁
        var reusedIpHealth = store.EvaluateCallerSharingHealth("10.91.2.30", "dev-4", "丁", "1.3.9");
        Assert.Equal("ok", reusedIpHealth.Status);
        Assert.False(reusedIpHealth.CrossLibraryPaused);

        // 老版本 1.3.8 客户端：已移出他人检索目标，但自身不强锁（灰度兼容）
        var oldClientHealth = store.EvaluateCallerSharingHealth("10.91.2.50", "dev-old", "老版本同事", "1.3.8");
        Assert.Equal("degraded", oldClientHealth.Status);
        Assert.False(oldClientHealth.CrossLibraryPaused);
        Assert.DoesNotContain(store.GetOnlineLibraryEntries(), e => e.Name == "老版本同事");
    }

    [Fact]
    public async Task HubSkillEndpoints_And_LocalEndpoints_BlockCrossLib_AllowSelf_And_SupportEscapeHatch()
    {
        var dir = Path.Combine(_root, "e2e");
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "hub_id"));
        double now = 1_800_000_000;
        var hubStore = new RegistryHubStore(Path.Combine(dir, "hub"), hubId, MakeHubConfig)
        {
            SelfOwnerName = "管理员甲",
            NowUnixOverrideForTest = () => now,
            HubWarmupGraceSecondsOverrideForTest = 0,
            StartedAtUnix = now - 300,
            ReverseProbeOverrideForTest = (_, _) => Task.FromResult(new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout"))
        };
        hubStore.EnsureBootstrapAdmin("管理员甲", "规划院", "10.91.0.1", hubId);
        hubStore.UpsertUser("徐小雪", "规划院", UserRole.Member, ["127.0.0.1"], enabled: true);
        hubStore.UpsertUser("正常同事", "规划院", UserRole.Member, ["10.91.8.8"], enabled: true);

        // 登记徐小雪（127.0.0.1）和一个正常同事（10.91.8.8）
        hubStore.Register("127.0.0.1", ParseJson(new
        {
            name = "徐小雪",
            port = 8766,
            scope = "Department",
            device_id = "dev-xux",
            shared_libraries = new[] { new { id = "l1", name = "徐小雪的库", doc_count = 10 } },
            doc_count = 10,
            allow_cidrs = new[] { "10.91.0.0/16", "127.0.0.0/8" },
            version = "1.3.9"
        }), new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-LanDoc-Admin"] = hubId.LocalAdminToken });
        hubStore.Register("10.91.8.8", ParseJson(new
        {
            name = "正常同事",
            port = 8766,
            scope = "Department",
            device_id = "dev-ok",
            shared_libraries = new[] { new { id = "l2", name = "正常同事库", doc_count = 20 } },
            doc_count = 20,
            allow_cidrs = new[] { "10.91.0.0/16", "127.0.0.0/8" },
            version = "1.3.9"
        }), new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-LanDoc-Admin"] = hubId.LocalAdminToken });

        // 手动将徐小雪推入 unreachable
        for (int i = 0; i < 3; i++)
        {
            hubStore.ApplyProbeOutcome("127.0.0.1:8766", new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout"), now + i * 70, bypassWarmup: true);
        }
        now += 150;

        await using var hubApp = RegistryHubServerHost.BuildHubApp(hubStore, MakeHubConfig, 0, enableBackgroundProbe: false);
        await hubApp.StartAsync();
        var hubPort = new Uri(hubApp.Urls.First()).Port;
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{hubPort}") };

        // 1) /libraries 返回 200 + sharing_health.crossLibraryPaused = true，且不含他人库
        var libsResp = await http.GetAsync("/libraries?name=" + Uri.EscapeDataString("徐小雪"));
        Assert.Equal(HttpStatusCode.OK, libsResp.StatusCode);
        using (var doc = JsonDocument.Parse(await libsResp.Content.ReadAsStringAsync()))
        {
            var sh = SharingHealthSnapshot.TryParse(doc.RootElement);
            Assert.NotNull(sh);
            Assert.True(sh!.CrossLibraryPaused);
            var arr = doc.RootElement.GetProperty("libraries").EnumerateArray().ToList();
            Assert.DoesNotContain(arr, x => x.GetProperty("name").GetString() == "正常同事");
        }

        var act = hubStore.CreateActivationCode("徐小雪", UserRole.SuperAdmin);
        Assert.True(act.Ok, act.Error);
        var bindRes = hubStore.BindSkillToken("127.0.0.1", "徐小雪", act.Code!.Code, "xux-skill");
        Assert.True(bindRes.Ok, bindRes.Error);
        var xuxSkillToken = bindRes.SkillToken;

        // 2) 纯 Skill 中心代理 /api/v2/hub/skill/search 返回 403 + sharing_health_blocked = true
        using var skillReq = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/skill/search?q=洪水");
        skillReq.Headers.Add("X-LanDoc-Skill-Token", xuxSkillToken);
        var skillSearchResp = await http.SendAsync(skillReq);
        Assert.Equal(HttpStatusCode.Forbidden, skillSearchResp.StatusCode);
        var skillSearchJson = await skillSearchResp.Content.ReadAsStringAsync();
        Assert.Contains("\"sharing_health_blocked\":true", skillSearchJson, StringComparison.Ordinal);

        // 3) 本机桌面端收到 blocked 后：禁用跨库、本机仍通、一键暂停共享后立即恢复
        var appDir = Path.Combine(dir, "local_app");
        var libDir = Path.Combine(dir, "local_lib");
        Directory.CreateDirectory(libDir);
        File.WriteAllText(Path.Combine(libDir, "洪水报告.txt"), "乐平水利枢纽 洪水调度方案 测试文本", Encoding.UTF8);

        var localCfg = new WorkspaceConfig
        {
            OwnerName = "徐小雪",
            Department = "规划院",
            RegistryUrl = $"http://127.0.0.1:{hubPort}",
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["127.0.0.0/8", "10.91.0.0/16"] },
            Libraries = [new LibraryProfile
            {
                Id = "lib-self",
                Name = "徐小雪的库",
                Mode = LibraryMode.SourceFolders,
                DataDir = Path.Combine(dir, "local_data"),
                SourceFolders = [libDir],
                Enabled = true,
                Scope = ShareScope.Department
            }]
        };
        await using var runtime = new LanDocRuntimeHost(localCfg, Path.Combine(appDir, "workspace.json"), appDir);
        runtime.Coordinator.ReloadLibraries();
        var primaryIdx = runtime.Coordinator.GetAllLibraryStates()[0].Index;
        primaryIdx.UpsertDocument("洪水报告.txt.md", "洪水报告", ".txt", Path.Combine(libDir, "洪水报告.txt"), 64, 1, "乐平水利枢纽 洪水调度方案 测试文本");
        runtime.Federation.SetSharingHealth(new SharingHealthSnapshot(
            "blocked", true, "inbound_unreachable", "单向通信异常测试提示", []));

        await using var localApp = LibraryServerBuilder.BuildLibraryWebApp(runtime, 0);
        await localApp.StartAsync();
        var localPort = new Uri(localApp.Urls.First()).Port;
        using var localHttp = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{localPort}") };
        localHttp.DefaultRequestHeaders.Add("X-LanDoc-Admin", runtime.Identity.LocalAdminToken);

        // 3a) scope=others 被 403 拦截
        var othersResp = await localHttp.GetAsync("/api/v2/federated/search?q=洪水&scope=others");
        Assert.Equal(HttpStatusCode.Forbidden, othersResp.StatusCode);
        Assert.Contains("\"sharing_health_blocked\":true", await othersResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // 3b) 默认联合检索只查本机且返回 crossLibraryPaused=true
        var fedResp = await localHttp.GetAsync("/api/v2/federated/search?q=洪水");
        Assert.Equal(HttpStatusCode.OK, fedResp.StatusCode);
        using (var fedDoc = JsonDocument.Parse(await fedResp.Content.ReadAsStringAsync()))
        {
            Assert.True(fedDoc.RootElement.GetProperty("crossLibraryPaused").GetBoolean());
            Assert.NotEmpty(fedDoc.RootElement.GetProperty("results").EnumerateArray().ToList());
        }

        // 3c) /api/health?probe=1 返回 200 且不写访问审计
        int auditBefore = primaryIdx.QueryAudit(new AuditQueryFilter("7d", "", "", "", "", "", "all", "all", 1, 50, true)).TotalCount;
        var probeResp = await localHttp.GetAsync("/api/health?probe=1");
        Assert.Equal(HttpStatusCode.OK, probeResp.StatusCode);
        int auditAfter = primaryIdx.QueryAudit(new AuditQueryFilter("7d", "", "", "", "", "", "all", "all", 1, 50, true)).TotalCount;
        Assert.Equal(auditBefore, auditAfter);

        // 3d) 逃生出口：一键暂停共享后立即恢复跨库检索
        var pauseResp = await localHttp.PostAsync("/api/v2/admin/sharing-health/pause-sharing", new StringContent("{}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, pauseResp.StatusCode);
        Assert.True(runtime.Config.Paused);
        Assert.False(runtime.Federation.CurrentSharingHealth.CrossLibraryPaused);
    }

    [Fact]
    public void FirewallRepairScript_RemovesBlockRulesFirst_And_ScopesAllowToIntranetCidrs()
    {
        var script = FirewallDiagnosticService.BuildRepairScript(
            @"C:\Users\O'Connor\AppData\Local\Programs\LanDocShare\LanDocShare.exe",
            8766,
            ["10.91.0.0/16", "10.92.0.0/16", "invalid; rm -rf /"]);

        int removeBlockIdx = script.IndexOf("-Action Block", StringComparison.Ordinal);
        int addAllowIdx = script.IndexOf("New-NetFirewallRule", StringComparison.Ordinal);
        Assert.True(removeBlockIdx > 0 && addAllowIdx > removeBlockIdx, "必须先扫描删除 Inbound Block 规则再添加 Allow 规则");
        Assert.Contains("O''Connor", script, StringComparison.Ordinal);
        Assert.Contains("'10.91.0.0/16', '10.92.0.0/16'", script, StringComparison.Ordinal);
        Assert.DoesNotContain("rm -rf", script, StringComparison.Ordinal);
        Assert.Contains("-Profile Domain,Private,Public", script, StringComparison.Ordinal);
        Assert.Contains("$port = 8766", script, StringComparison.Ordinal);
        Assert.Contains("-LocalPort $port", script, StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => FirewallDiagnosticService.BuildRepairScript(@"C:\a.exe", 0, []));
    }

    [Fact]
    public void EvaluateInboundReady_DistinguishesFirewallDisabled_BlockRule_MissingAllow_And_Allowed()
    {
        // 防火墙全关 → 入站就绪
        Assert.True(FirewallDiagnosticService.EvaluateInboundReady([], hasBlockingRule: true, hasAllowRule: false));
        // 防火墙开启 + 存在显式 Block 规则（即使同时有 Allow）→ 未就绪
        Assert.False(FirewallDiagnosticService.EvaluateInboundReady(["Private", "Public"], hasBlockingRule: true, hasAllowRule: true));
        // 防火墙开启 + 无 Block 但无 Allow → 未就绪
        Assert.False(FirewallDiagnosticService.EvaluateInboundReady(["Public"], hasBlockingRule: false, hasAllowRule: false));
        // 防火墙开启 + 无 Block + 有 Allow → 就绪
        Assert.True(FirewallDiagnosticService.EvaluateInboundReady(["Domain", "Private", "Public"], hasBlockingRule: false, hasAllowRule: true));
    }

    [Fact]
    public async Task EnablingDeptShare_And_ResumingSharing_RunPreflight_And_ReportBlock()
    {
        var dir = Path.Combine(_root, "preflight");
        var appDir = Path.Combine(dir, "app");
        var libDir = Path.Combine(dir, "docs");
        Directory.CreateDirectory(libDir);
        var prevDiagOverride = FirewallDiagnosticService.DiagnoseOverrideForTest;
        try
        {
            FirewallDiagnosticService.DiagnoseOverrideForTest = (exe, port, ip, cidrs, _) =>
                Task.FromResult(new FirewallDiagnosisDto(
                    PlatformSupported: true,
                    ListeningPort: port,
                    ActiveIp: ip,
                    ExecutablePath: exe,
                    AllowedCidrs: cidrs,
                    NetworkCategory: "Public",
                    BlockingRuleNames: ["LanDocShare Block"],
                    AllowRuleNames: [],
                    HasBlockingRule: true,
                    HasAllowRule: false,
                    RepairCommand: "New-NetFirewallRule ...",
                    DiagnosticNote: "检测到 1 条阻止 LanDocShare 入站的防火墙规则",
                    FirewallProfilesEnabled: "Domain, Private, Public",
                    InboundReady: false));

            var localCfg = new WorkspaceConfig
            {
                OwnerName = "预检用户",
                Department = "规划院",
                RegistryUrl = "",
                EnableLanDiscovery = false,
                Paused = false,
                Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, RequireAnchorProbe = false, AllowedIntranetCidrs = ["127.0.0.0/8"] },
                Libraries = [new LibraryProfile
                {
                    Id = "lib-1",
                    Name = "自用资料库",
                    Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(dir, "data"),
                    SourceFolders = [libDir],
                    Enabled = true,
                    Scope = ShareScope.LocalOnly
                }]
            };
            await using var runtime = new LanDocRuntimeHost(localCfg, Path.Combine(appDir, "workspace.json"), appDir);
            runtime.Coordinator.ReloadLibraries();
            await using var localApp = LibraryServerBuilder.BuildLibraryWebApp(runtime, 0);
            await localApp.StartAsync();
            var localPort = new Uri(localApp.Urls.First()).Port;
            using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{localPort}") };
            http.DefaultRequestHeaders.Add("X-LanDoc-Admin", runtime.Identity.LocalAdminToken);

            // 1) 将库从 LocalOnly 切换为 Department → 触发 sharingPreflight 且报告 ok=false（防火墙存在 Block 规则）
            var saveBody = JsonSerializer.Serialize(new
            {
                id = "lib-1",
                name = "自用资料库",
                mode = "SourceFolders",
                dataDir = Path.Combine(dir, "data"),
                sourceFolders = new[] { libDir },
                enabled = true,
                scope = "Department"
            });
            var saveResp = await http.PostAsync("/api/v2/admin/libraries/save", new StringContent(saveBody, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, saveResp.StatusCode);
            using (var doc = JsonDocument.Parse(await saveResp.Content.ReadAsStringAsync()))
            {
                var pre = doc.RootElement.GetProperty("sharingPreflight");
                Assert.True(pre.GetProperty("checked").GetBoolean());
                Assert.False(pre.GetProperty("ok").GetBoolean());
                Assert.False(pre.GetProperty("diagnosis").GetProperty("inboundReady").GetBoolean());
            }

            // 2) 暂停共享后再恢复（paused: true -> false）→ 再次触发 sharingPreflight；修复防火墙后 ok=true
            await http.PostAsync("/api/v2/admin/settings", new StringContent("{\"paused\":true}", Encoding.UTF8, "application/json"));
            FirewallDiagnosticService.DiagnoseOverrideForTest = (exe, port, ip, cidrs, _) =>
                Task.FromResult(new FirewallDiagnosisDto(
                    true, port, ip, exe, cidrs, "Private", [], ["LanDocShare-Inbound-Allow"],
                    false, true, "", "本机防火墙已放行", "Domain, Private, Public", true));

            var resumeResp = await http.PostAsync("/api/v2/admin/settings", new StringContent("{\"paused\":false}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, resumeResp.StatusCode);
            using (var doc = JsonDocument.Parse(await resumeResp.Content.ReadAsStringAsync()))
            {
                var pre = doc.RootElement.GetProperty("sharingPreflight");
                Assert.True(pre.GetProperty("checked").GetBoolean());
                Assert.True(pre.GetProperty("ok").GetBoolean());
                Assert.True(pre.GetProperty("diagnosis").GetProperty("inboundReady").GetBoolean());
            }
        }
        finally
        {
            FirewallDiagnosticService.DiagnoseOverrideForTest = prevDiagOverride;
        }
    }

    [Fact]
    public void LatencyBook_LargeLibrary_KeepsHighFloorAfterWarmHit_And_FastSkipsWhenDead()
    {
        var book = new LatencyBook();
        const string largeUrl = "http://10.91.1.197:8768/";
        const string normalUrl = "http://10.91.1.50:8766/";
        const string deadLargeUrl = "http://10.91.1.199:8768/";

        // 超大库（≥1万篇）：首次预算即 6000ms；热缓存 250ms 命中后仍保底 6000ms（避免下次冷查被 2s 掐断）
        Assert.Equal(TimeSpan.FromMilliseconds(6000), book.GetTimeoutFor(largeUrl, docCount: 28047));
        book.Record(largeUrl, 250, ok: true);
        Assert.Equal(TimeSpan.FromMilliseconds(6000), book.GetTimeoutFor(largeUrl, docCount: 28047));
        // 超大库超时 1 次即给满 7500ms
        book.Record(largeUrl, 6000, ok: false, connectFailed: false);
        Assert.Equal(TimeSpan.FromMilliseconds(LatencyBook.MaxMs), book.GetTimeoutFor(largeUrl, docCount: 28047));

        // 普通库（<1万篇）：维持 2500ms 首次、2000ms 健康下限
        Assert.Equal(TimeSpan.FromMilliseconds(2500), book.GetTimeoutFor(normalUrl, docCount: 500));
        book.Record(normalUrl, 250, ok: true);
        Assert.Equal(TimeSpan.FromMilliseconds(2000), book.GetTimeoutFor(normalUrl, docCount: 500));

        // 离线超大库（连接层失败 ≥2）：依然快速降到 MinMs=600ms，不拖慢联合检索
        for (int i = 0; i < 4; i++)
            book.Record(deadLargeUrl, 5, ok: false, connectFailed: true);
        Assert.Equal(TimeSpan.FromMilliseconds(LatencyBook.MinMs), book.GetTimeoutFor(deadLargeUrl, docCount: 28047));
    }

    [Fact]
    public void LibraryIndex_ShortTermTwoPhase_And_FtsOptimization_PreserveExactSemantics()
    {
        var dir = Path.Combine(_root, "idx-opt");
        var profile = new LibraryProfile
        {
            Id = "opt-lib",
            Name = "测试库",
            Mode = LibraryMode.SourceFolders,
            DataDir = dir,
            SourceFolders = [dir],
            Enabled = true,
            Scope = ShareScope.Department
        };
        using var idx = new LibraryIndex(profile);
        idx.UpsertDocument("a/title_hit.md", "流域防洪规划报告", "md", Path.Combine(dir, "a.md"), 100, 1, "基本概况说明");
        idx.UpsertDocument("b/body_only.md", "水资源综合评估", "md", Path.Combine(dir, "b.md"), 100, 1, "本节分析流域防洪标准与水库调度方案。");
        idx.UpsertDocument("c/excluded.md", "防洪草稿", "md", Path.Combine(dir, "c.md"), 100, 1, "草稿版本防洪内容");
        idx.UpsertDocument("d/ascii_case.md", "图纸说明", "md", Path.Combine(dir, "d.md"), 100, 1, "提供 AutoCAD 标准图框");

        // 1) 纯中文 2 字短词（无 ASCII，跳过 lower()，两阶段标题+正文混合命中 + 排除词生效）
        var r1 = idx.Search("防洪 -草稿", limit: 10);
        Assert.Equal(2, r1.Results.Count);
        Assert.Equal("a/title_hit.md", r1.Results[0].Path);
        Assert.Contains(r1.Results, h => h.Path == "b/body_only.md");
        Assert.DoesNotContain(r1.Results, h => h.Path == "c/excluded.md");

        // 2) 含 ASCII 短词：保持大小写不敏感
        var r2 = idx.Search("cad", limit: 10);
        Assert.Single(r2.Results);
        Assert.Equal("d/ascii_case.md", r2.Results[0].Path);

        // 3) 长词 + 短词混合：FTS5 命中长词 + SQL 过滤短词
        var r3 = idx.Search("防洪标准 水库", limit: 10);
        Assert.Single(r3.Results);
        Assert.Equal("b/body_only.md", r3.Results[0].Path);

        // 4) 仅标题模式不命中纯正文文档
        var r4 = idx.Search("防洪", limit: 10, field: LibraryIndex.SearchFieldTitle);
        Assert.DoesNotContain(r4.Results, h => h.Path == "b/body_only.md");
        Assert.Contains(r4.Results, h => h.Path == "a/title_hit.md");
    }
}
