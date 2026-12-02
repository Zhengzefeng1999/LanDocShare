using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V11FeatureTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_v11_{Guid.NewGuid():N}");

    [Fact]
    public async Task Department_Scope_Privacy_And_Instant_Sync_For_New_Members_Work()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);
        // P1-3：/api/v2/hub/department-roster 的本机路径现在要求「严格回环 + 本机管理员令牌」，
        // 不再把本机网卡 IP 当本机。本用例的客户端在中心同一台机器的回环上跑（没有中心的管理令牌），
        // 按「远端成员」路径鉴权 —— 把它当作中心机上登记的成员 IP 才符合生产语义。
        Assert.True(store.UpsertUser("张三", "规划院", UserRole.SuperAdmin, ["10.91.249.206", "127.0.0.1"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("测试库主", "防洪减灾所", UserRole.Member, ["10.91.249.120"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("外所同事", "战略所", UserRole.Member, ["10.91.249.150"], actorRole: UserRole.SuperAdmin).Ok);

        var hubCfg = new WorkspaceConfig
        {
            OwnerName = "张三",
            Department = "规划院",
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
        };
        var hubPort = NetworkUtils.PickAvailablePort(19210);
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => hubCfg, hubPort);
        await hubApp.StartAsync();

        var clientDir = Path.Combine(_root, "client_chen");
        var clientId = NodeIdentityStore.LoadOrCreate(clientDir);
        var now = DateTimeOffset.UtcNow;
        var sig = hubId.SignAccountSession("测试库主", UserRole.Member, clientId.DeviceId, now.ToString("O"), now.AddDays(7).ToString("O"));
        var docsDir = Directory.CreateDirectory(Path.Combine(_root, "docs_chen")).FullName;
        File.WriteAllText(Path.Combine(docsDir, "flood.txt"), "防洪减灾工作指引 2026");

        var cfg = new WorkspaceConfig
        {
            OwnerName = "测试库主",
            Department = "防洪减灾所",
            RegistryUrl = $"http://127.0.0.1:{hubPort}",
            DefaultScope = ShareScope.Department,
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                PinnedHubPublicKeyPem = hubId.PublicKeyPem
            },
            AccountSession = new UserAccountSession
            {
                Username = "测试库主",
                Department = "防洪减灾所",
                Role = UserRole.Member,
                VerifiedIp = "10.91.249.120",
                AuthMode = "StaticIp",
                HubUrl = $"http://127.0.0.1:{hubPort}",
                HubPublicKeyPem = hubId.PublicKeyPem,
                IssuedAt = now.ToString("O"),
                ExpiresAt = now.AddDays(7).ToString("O"),
                Signature = sig
            },
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "lib1",
                    Name = "防洪资料库",
                    Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "chen_lib_data"),
                    SourceFolders = [docsDir],
                    Enabled = true,
                    Scope = ShareScope.Department
                }
            ]
        };
        var cfgPath = Path.Combine(clientDir, "workspace.json");
        cfg.Save(cfgPath);

        await using var host = new LanDocRuntimeHost(cfg, cfgPath, clientDir);
        await host.StartAsync(overridePort: 0);

        Assert.True(await host.SyncDepartmentRosterAsync(force: true));

        // 1) dashboard 对普通成员脱敏，不暴露 addressBook 和 allowedPeers 明细
        using var adminHttp = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{host.ListeningPort}")
        };
        adminHttp.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);
        var dashJson = await adminHttp.GetStringAsync("/api/v2/admin/dashboard");
        using var dashDoc = JsonDocument.Parse(dashJson);
        Assert.Equal(0, dashDoc.RootElement.GetProperty("config").GetProperty("addressBook").GetArrayLength());
        Assert.Equal(0, dashDoc.RootElement.GetProperty("config").GetProperty("allowedPeers").GetArrayLength());
        Assert.Equal("防洪减灾所", dashDoc.RootElement.GetProperty("departmentSync").GetProperty("department").GetString());

        // 2) 用模拟单位内网网卡验证普通成员强制围栏 + 中心签名锚点 + 部门共享鉴权 + 新同事即时同步 + 切家用网 0 秒熔断
        string simIp = "10.91.249.120";
        using var simFence = new IntranetFenceService(
            () => host.Config,
            () => false,
            () => [new AdapterAddressInfo("OfficeEthernet", simIp, "255.255.0.0", System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, false, false)]);
        Assert.True(simFence.Current.IsAllowedToShare, simFence.Current.Reason);
        var deptAuth = new PeerAuthService(
            () => host.Config,
            simFence,
            clientId,
            () => false,
            () => false,
            host.GetDepartmentAuthorizedPeers);

        // 中心花名册中的其他专业所同事（外所同事）同样属于本部门全员，部门共享模式下应允许访问；未入花名册的 IP 一律拦截
        Assert.True(deptAuth.Authorize("10.91.249.150", "GET", "/api/search?q=防洪", "外所同事", null, null, null, cfg.Libraries[0]).Allowed);
        Assert.False(deptAuth.Authorize("10.91.249.199", "GET", "/api/search?q=防洪", "未入名单外部人员", null, null, null, cfg.Libraries[0]).Allowed);
        Assert.False(deptAuth.Authorize("10.91.249.121", "GET", "/api/search?q=防洪", "新入部同事", null, null, null, cfg.Libraries[0]).Allowed);

        long vBefore = store.RosterVersion;
        Assert.True(store.UpsertUser("新入部同事", "防洪减灾所", UserRole.Member, ["10.91.249.121"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.RosterVersion > vBefore);

        Assert.True(await host.SyncDepartmentRosterAsync(force: true));
        Assert.True(deptAuth.Authorize("10.91.249.121", "GET", "/api/search?q=防洪", "新入部同事", null, null, null, cfg.Libraries[0]).Allowed);
        Assert.True(deptAuth.Authorize("10.91.249.150", "GET", "/api/search?q=防洪", "外所同事", null, null, null, cfg.Libraries[0]).Allowed);
        Assert.False(deptAuth.Authorize("10.91.249.199", "GET", "/api/search?q=防洪", "未入名单外部人员", null, null, null, cfg.Libraries[0]).Allowed);

        simIp = "192.168.0.101";
        Assert.False(simFence.RefreshNow().IsAllowedToShare);
        Assert.False(deptAuth.Authorize("10.91.249.121", "GET", "/api/search?q=防洪", "新入部同事", null, null, null, cfg.Libraries[0]).Allowed);

        // 3) 校验 Hub 下发的部门全员名单签名防篡改（ALL 覆盖各下属专业所）
        var snap = host.GetDepartmentRosterSnapshot();
        Assert.Equal("ALL", snap.Department);
        Assert.Contains(snap.Members, m => m.Username == "新入部同事" && m.Department == "防洪减灾所");
        Assert.Contains(snap.Members, m => m.Username == "外所同事");

        // 4) skill-package 可直接下载有效 zip
        using var skillResp = await adminHttp.GetAsync("/api/v2/admin/skill-package");
        skillResp.EnsureSuccessStatusCode();
        var skillBytes = await skillResp.Content.ReadAsByteArrayAsync();
        using var ms = new MemoryStream(skillBytes);
        using var za = new ZipArchive(ms, ZipArchiveMode.Read);
        Assert.Contains(za.Entries, e => e.FullName.EndsWith("scripts/config.json", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Admin_Has_Full_Power_To_Manage_Fence_And_Anchor_Settings()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id_sa"));
        var adminDir = Path.Combine(_root, "admin_appdata");
        var adminId = NodeIdentityStore.LoadOrCreate(adminDir);
        var now = DateTimeOffset.UtcNow;
        var sig = hubId.SignAccountSession("张三超管", UserRole.SuperAdmin, adminId.DeviceId, now.ToString("O"), now.AddDays(7).ToString("O"));

        var cfg = new WorkspaceConfig
        {
            OwnerName = "张三超管",
            Department = "水文所",
            // 单测不得使用生产登记中心地址：StartAsync 会立即心跳 POST /register，
            // 把测试夹具（普通管理员 / 水文所）写进真实中心，污染全员可查名单。
            // 127.0.0.1:9 无监听，连接立即被拒，既满足 RequiresAccountLogin 又不外发。
            RegistryUrl = "http://127.0.0.1:9",
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false, // 启动后应被强制锁回 true
                RequireAnchorProbe = false,
                PinnedHubPublicKeyPem = hubId.PublicKeyPem
            },
            AccountSession = new UserAccountSession
            {
                Username = "张三超管",
                Department = "水文所",
                Role = UserRole.SuperAdmin,
                VerifiedIp = "10.91.249.180",
                AuthMode = "StaticIp",
                HubUrl = "http://127.0.0.1:9",
                HubPublicKeyPem = hubId.PublicKeyPem,
                IssuedAt = now.ToString("O"),
                ExpiresAt = now.AddDays(7).ToString("O"),
                Signature = sig
            }
        };
        var cfgPath = Path.Combine(adminDir, "workspace.json");
        cfg.Save(cfgPath);

        await using var host = new LanDocRuntimeHost(cfg, cfgPath, adminDir);
        await host.StartAsync(overridePort: 0);

        // P2-13 起：围栏/锚点设置是超管专属；这里用 SuperAdmin 会话回归「最高权限账号不被锁围栏」。
        // 普通 Admin 现在会被 ClampMemberShareScopes 锁回 EnforceIntranetOnly（不再混同超管）。
        Assert.True(host.IsCurrentUserAdmin);
        Assert.True(host.IsCurrentUserSuperAdmin);
        Assert.False(host.Config.Fence.EnforceIntranetOnly);

        using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{host.ListeningPort}")
        };
        http.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);
        using var resp = await http.PostAsJsonAsync("/api/v2/admin/settings", new
        {
            fence = new { enforceIntranetOnly = false, requireAnchorProbe = false }
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
    }

    [Fact]
    public void Audit_Retains_Max_30_Days_And_Supports_Multi_Dimension_Filters()
    {
        Directory.CreateDirectory(_root);
        var profile = new LibraryProfile
        {
            Id = "auditlib",
            Name = "审计测试库",
            Mode = LibraryMode.SourceFolders,
            DataDir = Path.Combine(_root, "audit_data")
        };
        using var idx = new LibraryIndex(profile);
        var metaDb = Path.Combine(profile.DataDir, "landoc_meta.db");

        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = metaDb }.ToString()))
        {
            conn.Open();
            var today = DateTime.Now.Date;
            void InsertRow(DateTime dt, string ip, string name, string api, int status, string q, int count)
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "INSERT INTO audit_events (ts, ip, name, api, status, q, dir, count, fallback) VALUES ($ts, $ip, $nm, $api, $st, $q, '', $cnt, 0)";
                cmd.Parameters.AddWithValue("$ts", dt.ToString("yyyy-MM-dd HH:mm:ss"));
                cmd.Parameters.AddWithValue("$ip", ip);
                cmd.Parameters.AddWithValue("$nm", name);
                cmd.Parameters.AddWithValue("$api", api);
                cmd.Parameters.AddWithValue("$st", status);
                cmd.Parameters.AddWithValue("$q", q);
                cmd.Parameters.AddWithValue("$cnt", count);
                cmd.ExecuteNonQuery();
            }

            InsertRow(today.AddDays(-35), "10.91.249.10", "过期记录", "/api/search", 200, "旧词", 3);
            InsertRow(today.AddDays(-5), "10.91.249.20", "张三", "/api/search", 200, "丰城", 2);
            InsertRow(today.AddDays(-2), "10.91.249.21", "李四", "/api/search", 200, "缺口词", 0);
            InsertRow(today.AddHours(10), "10.91.249.22", "王五", "/api/search", 200, "水面线", 5);
            InsertRow(today.AddHours(11), "10.91.249.99", "陌生IP", "/api/search", 401, "", 0);
        }

        int pruned = idx.PruneOldAuditRecords(30);
        Assert.Equal(1, pruned);

        var todayRes = idx.QueryAudit(new AuditQueryFilter(Range: "today", IncludeDenied: false));
        Assert.Single(todayRes.Events);
        Assert.Equal("王五", todayRes.Events[0].Name);
        Assert.Equal("", todayRes.Events[0].Ip); // 普通用户不展示 IP
        Assert.Empty(todayRes.DeniedEvents);

        var threeDayZero = idx.QueryAudit(new AuditQueryFilter(Range: "3d", HitFilter: "zero", IncludeDenied: false));
        Assert.Single(threeDayZero.Events);
        Assert.Equal("李四", threeDayZero.Events[0].Name);

        var sevenDayVisitor = idx.QueryAudit(new AuditQueryFilter(Range: "7d", Visitor: "张三", QueryText: "丰城", IncludeDenied: true));
        Assert.Single(sevenDayVisitor.Events);
        Assert.Equal("10.91.249.20", sevenDayVisitor.Events[0].Ip);
        Assert.Single(sevenDayVisitor.DeniedEvents);
    }

    [Fact]
    public async Task Hub_Update_Endpoint_Signs_Manifest_And_SemVer_Detects_Upgrade()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "upd_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "upd_hub"), hubId);
        var zipPath = Path.Combine(_root, "LanDocShare.zip");
        using (var za = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            var e = za.CreateEntry("LanDocShare.exe");
            using var s = e.Open();
            var b = Encoding.UTF8.GetBytes("dummy-exe");
            s.Write(b, 0, b.Length);
        }
        // 动态取一个必然高于当前版本的版本号，避免每次发版都要手改这个测试
        var newerVersion = (int.Parse(AppConstants.Version.Split('.')[0]) + 1) + ".0.0";
        // 第十轮：1.2.26 起客户端只认发版签名（二进制内置发版公钥），清单必须带 release_signature；测试用自己的发版密钥对
        var releaseKey = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "upd_release_id"));
        var zipBytes = File.ReadAllBytes(zipPath);
        var zipSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(zipBytes)).ToLowerInvariant();
        File.WriteAllText(Path.Combine(_root, "latest.json"), JsonSerializer.Serialize(new
        {
            version = newerVersion,
            sha256 = zipSha,
            size = zipBytes.Length,
            flavor = "fx-dependent",
            released_at = "2026-11-28 12:00:00",
            notes = new[] { "测试发版说明" },
            release_signature = releaseKey.SignReleaseManifest(newerVersion, zipSha, zipBytes.Length, "fx-dependent")
        }));

        var hubCfg = new WorkspaceConfig
        {
            HubPackageZipPath = zipPath,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
        };
        var hubPort = NetworkUtils.PickAvailablePort(19260);
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => hubCfg, hubPort);
        await hubApp.StartAsync();

        var clientCfg = new WorkspaceConfig
        {
            RegistryUrl = $"http://127.0.0.1:{hubPort}",
            Fence = new IntranetFenceConfig { PinnedHubPublicKeyPem = hubId.PublicKeyPem, PinnedReleasePublicKeyPem = releaseKey.PublicKeyPem }
        };
        // P1-5：发版公钥只认二进制内置那把；单测的临时发版密钥走 internal 测试钩子注入
        var updater = new UpdateService(() => clientCfg) { ReleasePublicKeyOverride = releaseKey.PublicKeyPem };
        var status = await updater.CheckNowAsync();
        Assert.True(status.HasUpdate, status.Error);
        Assert.Equal(newerVersion, status.LatestVersion);
        Assert.Single(status.Notes);

        // 篡改公钥后必须拒绝识别为可信更新
        var badCfg = new WorkspaceConfig
        {
            RegistryUrl = $"http://127.0.0.1:{hubPort}",
            Fence = new IntranetFenceConfig { PinnedHubPublicKeyPem = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "other_id")).PublicKeyPem }
        };
        var badUpdater = new UpdateService(() => badCfg);
        var badStatus = await badUpdater.CheckNowAsync();
        Assert.False(badStatus.HasUpdate);
        Assert.Contains("签名", badStatus.Error);
    }

    [Fact]
    public void Legacy_PeerHub_SnakeCase_Bridge_Preserves_DocCount_And_LibName_Without_Duplicate_Suffix()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "bridge_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "bridge_hub"), hubId);

        using var doc = JsonDocument.Parse("""
            {
              "libraries": [
                {
                  "key": "10.91.249.197:8768",
                  "name": "李四的资料库",
                  "ip": "10.91.249.197",
                  "port": 8768,
                  "lib_name": "李四的资料库",
                  "doc_count": 1093,
                  "version": "0.2.31"
                },
                {
                  "key": "10.91.249.198:8768",
                  "name": "李四的资料库",
                  "ip": "10.91.249.198",
                  "port": 8768,
                  "doc_count": 55,
                  "version": "0.2.31"
                }
              ]
            }
            """);

        var parsed = LanDocRuntimeHost.ParsePeerHubLibraries(doc.RootElement.GetProperty("libraries"));
        Assert.Equal(2, parsed.Count);
        Assert.Equal(1093, parsed[0].DocCount);
        Assert.Equal("李四的资料库", parsed[0].LibName);

        store.MergePeerHubLibraries(parsed);
        // 桥接条目 allow_cidrs 为空：对中心允许网段内的来源可见（复审 A-2），网段由调用方传入，与生产 /libraries 路由一致
        var visible = store.GetVisibleLibraries("10.91.249.206", allowedViewerCidrs: ["10.91.0.0/16"]);
        var chen1 = visible.First(x => (string)x["key"] == "10.91.249.197:8768");
        Assert.Equal(1093, (int)chen1["doc_count"]);
        Assert.Equal("李四的资料库", (string)chen1["lib_name"]);

        // 即使旧节点没传 lib_name 且 name 本身已以“资料库”结尾，也不应拼出“的资料库的资料库”
        var chen2 = visible.First(x => (string)x["key"] == "10.91.249.198:8768");
        Assert.Equal(55, (int)chen2["doc_count"]);
        Assert.Equal("李四的资料库", (string)chen2["lib_name"]);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            try { Directory.Delete(_root, recursive: true); } catch { }
        }
    }
}
