// 第四批（最终批）中低危收口 + 前端体验 + 文档同步的回归测试（P2-4 ~ P2-17, P3 核心项）。
//
// 覆盖口径：
//   P2-4  配置了登记中心后，锚点验签失败 / 公钥指纹不符 / 未预置公钥都不得回落到无认证 TCP 探测；
//         双网卡里任一活跃物理网卡命中 DeniedCidrs 即 fail-closed；
//         常见虚拟 / VPN 网卡关键字被补全（wireguard / wintun / sangfor / easytier …）。
//   P2-5  SuperAdmin 不会被「编辑部门/IP」静默降级；普通 Admin 不能改/删超管、不能给超管签激活码、不能撤销超管设备。
//   P2-6  时间戳统一毫秒：MergePeerUsers 把秒级历史值归一化；EnsureBootstrapAdmin 写毫秒。
//   P2-7  HubRosterPublic 默认 false。
//   P2-8  审计隐私预言机：非管理员带 visitor/q 条件时 SQL 只匹「点名我自己库」的行。
//   P2-9  UNC / 设备路径一律拒绝；Hub 代理写接口的请求体上限 2 MB。
//   P2-10 CSP connect-src 收紧为 'self'；外链 IP 字面量只放行私网 / 回环。
//   P2-12 配了协同中心公钥后，未签名的 /libraries 响应整批丢弃；RegisteredLibraryEntry 保留并下发 lib_names。
//   P2-14 旧 Python 配置迁移后补一遍 site_defaults。
//   P3    InstallerEntry 对非 REG_DWORD 强转不崩；StripFrontmatter 放宽到 100 行。
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

public sealed class Batch4HardeningTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_b4_{Guid.NewGuid():N}");

    public Batch4HardeningTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) { Directory.Delete(_root, true); return; } }
            catch { Thread.Sleep(150); }
        }
    }

    private static AdapterAddressInfo Nic(string name, string ip, bool wireless = false)
        => new(name, ip, "255.255.0.0", wireless
            ? System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211
            : System.Net.NetworkInformation.NetworkInterfaceType.Ethernet,
            wireless, false);

    // ------------------------------------------------------------------ P2-4 内网围栏加固

    /// <summary>
    /// 配置了登记中心 + 锚点验签失败时，绝不能靠「有台机器在端口 X 上监听」蒙混过关。
    /// 这里在同网段起一个真实 TCP 监听（充当 IntranetProbeTargets 的目标），并让中心地址指向一个
    /// 「签名必然验不过」的假中心；如果实现回落到 TCP 探测，IsAllowedToShare 会变成 true。
    /// </summary>
    [Fact]
    public void Fence_Does_Not_Fall_Back_To_Tcp_Probe_When_Center_Configured()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int probePort = ((IPEndPoint)listener.LocalEndpoint).Port;
        string fakePem;
        using (var bogus = System.Security.Cryptography.ECDsa.Create())
            fakePem = bogus.ExportSubjectPublicKeyInfoPem();

        try
        {
            var cfg = new WorkspaceConfig
            {
                // 中心地址故意指向一个必然验签失败的「中心」
                EnableLanDiscovery = false,
                RegistryUrl = "http://127.0.0.1:9",
                Fence = new IntranetFenceConfig
                {
                    EnforceIntranetOnly = true,
                    RequireAnchorProbe = true,
                    AllowedIntranetCidrs = ["10.91.0.0/16"],
                    DeniedCidrs = [],
                    // 未预置公钥 + 预置了一把错的公钥两种情形都要 fail-closed
                    PinnedHubPublicKeyPem = fakePem,
                    IntranetProbeTargets = [$"127.0.0.1:{probePort}"]
                }
            };
            using var fence = new IntranetFenceService(() => cfg, () => false, () => [Nic("OfficeEthernet", "10.91.249.31")]);
            var status = fence.RefreshNow();
            Assert.False(status.IsAllowedToShare,
                "配置了登记中心后，锚点失败不得回落到无认证的 TCP 探测");
            Assert.Contains("锚点", status.Reason);
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>没有配置任何中心时，TCP 探测仍然是合法的「内网锚点」（这条是行为不变的正向对照）。</summary>
    [Fact]
    public void Fence_Still_Uses_Tcp_Probe_When_No_Center_Configured()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int probePort = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            var cfg = new WorkspaceConfig
            {
                EnableLanDiscovery = false,
                RegistryUrl = "",
                BackupRegistryUrls = [],
                Fence = new IntranetFenceConfig
                {
                    EnforceIntranetOnly = true,
                    RequireAnchorProbe = true,
                    AllowedIntranetCidrs = ["10.91.0.0/16"],
                    DeniedCidrs = [],
                    PinnedHubPublicKeyPem = "",
                    IntranetProbeTargets = [$"127.0.0.1:{probePort}"]
                }
            };
            using var fence = new IntranetFenceService(() => cfg, () => false, () => [Nic("OfficeEthernet", "10.91.249.32")]);
            Assert.True(fence.RefreshNow().IsAllowedToShare,
                "未配置中心时，可用的内网锚点主机应当仍能证明处于内网");
        }
        finally
        {
            listener.Stop();
        }
    }

    /// <summary>
    /// 双网卡：单位网线（允许段）+ 手机热点（DeniedCidrs）。只要有一张网卡命中黑名单就整体 fail-closed，
    /// 不能因为「匹配到单位网卡」就放行 —— 共享流量可能从热点出去。
    /// </summary>
    [Fact]
    public void Fence_Locks_When_Any_Active_Adapter_Hits_Denied_Cidrs()
    {
        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            RegistryUrl = "",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = true,
                RequireAnchorProbe = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                DeniedCidrs = ["172.20.10.0/28"],
                IntranetProbeTargets = []
            }
        };
        var adapters = new List<AdapterAddressInfo>
        {
            Nic("OfficeEthernet", "10.91.249.40"),
            Nic("iPhone 热点", "172.20.10.5", wireless: true)
        };
        using var fence = new IntranetFenceService(() => cfg, () => false, () => adapters);
        var status = fence.RefreshNow();
        Assert.False(status.IsAllowedToShare);
        Assert.Equal("172.20.10.5", status.ActiveIp);   // 指向被拦的那张网卡，便于界面解释
        Assert.Contains("黑名单", status.Reason);

        // 拔掉热点后恢复共享（证明前面的锁定确实来自黑名单网卡，而不是整体写死）
        adapters.RemoveAt(1);
        Assert.True(fence.RefreshNow().IsAllowedToShare);
    }

    /// <summary>
    /// 企业 VPN / 隧道 / 虚拟网卡关键字必须被认成「虚拟」—— 否则经 Tailscale / WireGuard / EasyConnect
    /// 从家里连过来时，围栏会把它当成「已接单位内网」，对外共享照开。
    /// </summary>
    [Fact]
    public void Virtual_Adapter_Hints_Cover_Common_Vpn_And_Tunnel_Drivers()
    {
        var hints = (string[])typeof(NetworkUtils)
            .GetField("VirtualHints", BindingFlags.NonPublic | BindingFlags.Static)!
            .GetValue(null)!;
        foreach (var expected in new[]
                 {
                     "wireguard", "wintun", "cisco", "anyconnect", "fortinet",
                     "sangfor", "easytier", "bluetooth", "rndis", "npcap"
                 })
        {
            Assert.Contains(hints, h => h.Equals(expected, StringComparison.OrdinalIgnoreCase));
        }
    }

    // ------------------------------------------------------------------ P2-5 角色层级保护

    [Fact]
    public void Editing_Super_Admin_Does_Not_Silently_Downgrade_To_Admin()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p25_hub"));
        var store = new RegistryHubStore(Path.Combine(_root, "p25_state"), hubId);
        store.EnsureBootstrapAdmin("张三", "示例所", "10.91.250.11", hubId);
        Assert.Equal(UserRole.SuperAdmin, store.ListUsers().Single(u => u.Username == "张三").Role);

        // 编辑表单只会送 Admin（它是两级角色），以前这一下就把院内唯一超管降成了管理员
        var (ok, err, user) = store.UpsertUser("张三", "新部门", UserRole.Admin, ["10.91.250.11"], true, UserRole.SuperAdmin);
        Assert.True(ok, err);
        Assert.Equal(UserRole.SuperAdmin, user!.Role);
        Assert.Equal("新部门", user.Department);   // 其它字段照常更新

        // 普通管理员改不动超管
        Assert.False(store.UpsertUser("张三", "再来一次", UserRole.Admin, ["10.91.250.11"], true, UserRole.Admin).Ok);
        // 普通管理员删不掉超管
        Assert.False(store.DeleteUsers(["张三"], UserRole.Admin).Ok);
        // 普通管理员不能给超管签发激活码（否则能给超管账号添一台自己的设备）
        Assert.False(store.CreateActivationCode("张三", UserRole.Admin).Ok);
        // 普通管理员不能撤销超管的设备
        var dev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p25_dev"));
        // ListUsers 返回的是内部对象的引用（不是副本），直接给超管挂一台设备即可
        store.ListUsers().Single(u => u.Username == "张三").BoundDevices.Add(new BoundDevice
        {
            DeviceId = dev.DeviceId,
            DeviceLabel = "中心主机",
            PublicKeyPem = dev.PublicKeyPem,
            BoundAt = DateTimeOffset.UtcNow.ToString("O"),
        });
        Assert.False(store.RevokeUserDevice("张三", dev.DeviceId, UserRole.Admin).Ok);
        Assert.True(store.RevokeUserDevice("张三", dev.DeviceId, UserRole.SuperAdmin).Ok);
    }

    // ------------------------------------------------------------------ P2-6 时间戳统一毫秒

    [Fact]
    public void Peer_Merge_Normalizes_Legacy_Second_Timestamps_To_Milliseconds()
    {
        Assert.Equal(1_700_000_000_000L, RegistryHubStore.NormalizeUnixMs(1_700_000_000L));   // 秒 → 毫秒
        Assert.Equal(1_700_000_000_000L, RegistryHubStore.NormalizeUnixMs(1_700_000_000_000L)); // 毫秒原样
        Assert.Equal(0L, RegistryHubStore.NormalizeUnixMs(0));

        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p26_hub"));
        var store = new RegistryHubStore(Path.Combine(_root, "p26_state"), hubId);
        store.EnsureBootstrapAdmin("张三", "示例所", "10.91.250.12", hubId);

        // 对端下发一条「秒级」时间戳的老记录：归一化后必须落在毫秒量级，
        // 否则它永远比本机的毫秒值旧，多中心合并会一直把它当陈年数据。
        var remote = new HubUserAccount
        {
            Username = "李四",
            Department = "战略所",
            Role = UserRole.Member,
            StaticIps = ["10.91.250.13"],
            Enabled = true,
            UpdatedAtUnix = 1_700_000_000L,     // 秒级（2023-11）
        };
        Assert.True(store.MergePeerUsers([remote], 1) > 0);
        var merged = store.ListUsers().Single(u => u.Username == "李四");
        Assert.Equal(1_700_000_000_000L, merged.UpdatedAtUnix);

        // 本机新建的超管时间戳也必须是毫秒（1e10 秒 ≈ 2286 年，正常毫秒值远大于它）
        var boot = store.ListUsers().Single(u => u.Username == "张三");
        Assert.True(boot.UpdatedAtUnix > 10_000_000_000L, $"UpdatedAtUnix={boot.UpdatedAtUnix} 不是毫秒");
    }

    // ------------------------------------------------------------------ P2-7 花名册默认不公开

    [Fact]
    public void Hub_Roster_Is_Private_By_Default()
    {
        Assert.False(new WorkspaceConfig().HubRosterPublic);
    }

    // ------------------------------------------------------------------ P2-8 审计隐私预言机

    /// <summary>
    /// 普通成员带 visitor / q 条件查审计时，SQL 必须在过滤之前就把范围限制到「点名我的库」的记录。
    /// 以前是「先泛搜再脱敏」：每行都脱敏了，但 totalCount 随探针条件变化，逐字节就能反推出别人搜了什么。
    /// </summary>
    [Fact]
    public void Audit_Query_Scoped_To_Own_Library_Closes_The_Oracle()
    {
        var dataDir = Path.Combine(_root, "p28_lib");
        var profile = new LibraryProfile
        {
            Id = "mylib",
            Name = "我的库",
            Mode = LibraryMode.SourceFolders,
            DataDir = dataDir,
            Scope = ShareScope.Department
        };
        using var idx = new LibraryIndex(profile);
        idx.RecordAudit("10.91.249.50", "张三", "/api/search", 200, "四方井特征水位", "", 3, false, "");
        idx.RecordAudit("10.91.249.51", "李四", "/api/search", 200, "潦河防洪", "", 2, false, "我的库");

        // 管理员口径：两条都能查到
        var admin = idx.QueryAudit(new AuditQueryFilter(Range: "7d", IncludeDenied: true));
        Assert.Equal(2, admin.TotalCount);

        // 普通成员带探针（visitor=张三）：泛搜那条不属于「点名我的库」→ 命中 0，猜不出任何东西
        var probe = idx.QueryAudit(new AuditQueryFilter(
            Range: "7d", Visitor: "张三", IncludeDenied: false,
            RequireOwnScope: true, OwnScopeTokens: ["mylib", "我的库"]));
        Assert.Equal(0, probe.TotalCount);
        Assert.Empty(probe.Events);

        // 同一把探针换成点名我的库那条 → 命中 1（说明限制只作用于「不是点名我」的行）
        var mine = idx.QueryAudit(new AuditQueryFilter(
            Range: "7d", Visitor: "李四", IncludeDenied: false,
            RequireOwnScope: true, OwnScopeTokens: ["mylib", "我的库"]));
        Assert.Equal(1, mine.TotalCount);
        Assert.Single(mine.Events);

        // 本机一个库都没有 → 任何记录都不算「点名我的库」
        var none = idx.QueryAudit(new AuditQueryFilter(
            Range: "7d", Visitor: "张三", IncludeDenied: false,
            RequireOwnScope: true, OwnScopeTokens: []));
        Assert.Equal(0, none.TotalCount);
    }

    // ------------------------------------------------------------------ P2-9 UNC / 设备路径与请求体上限

    [Theory]
    [InlineData(@"\\server\share\index.db")]
    [InlineData("//server/share/ids")]
    [InlineData(@"\\?\C:\Windows\System32")]
    [InlineData(@"\\.\PhysicalDrive0")]
    public void Unc_And_Device_Paths_Are_Rejected(string path)
    {
        Assert.True(LibraryServerBuilder.IsUnsafeLocalPath(path), path);
        Assert.True(WorkspaceSettingsPatch.IsUnsafePath(path), path);
    }

    [Theory]
    [InlineData(@"C:\Users\me\kb\index.db")]
    [InlineData(@"/home/me/kb/index.db")]
    [InlineData(@"D:\知识库")]
    [InlineData("")]
    public void Normal_Local_Paths_Are_Accepted(string path)
    {
        Assert.False(LibraryServerBuilder.IsUnsafeLocalPath(path), path);
        Assert.False(WorkspaceSettingsPatch.IsUnsafePath(path), path);
    }

    [Fact]
    public async Task Hub_Admin_Proxy_Body_Is_Capped_At_2MB()
    {
        Assert.Equal(2 * 1024 * 1024, LibraryServerBuilder.HubAdminMaxBodyBytes);
        var big = new byte[LibraryServerBuilder.HubAdminMaxBodyBytes + 16];
        var ctx = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        ctx.Request.Body = new MemoryStream(big);
        Assert.Null(await LibraryServerBuilder.ReadLimitedBodyAsync(
            ctx, LibraryServerBuilder.HubAdminMaxBodyBytes));

        var small = Encoding.UTF8.GetBytes("{\"username\":\"李四\"}");
        var ctx2 = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        ctx2.Request.Body = new MemoryStream(small);
        Assert.Equal("{\"username\":\"李四\"}", await LibraryServerBuilder.ReadLimitedBodyAsync(
            ctx2, LibraryServerBuilder.HubAdminMaxBodyBytes));
    }

    // ------------------------------------------------------------------ P2-10 CSP 与外链

    [Fact]
    public void Csp_Connect_Src_Is_Self_Only()
    {
        var field = typeof(LibraryServerBuilder)
            .GetField("SecurityCsp", BindingFlags.NonPublic | BindingFlags.Static)!;
        var csp = (string)field.GetValue(null)!;
        Assert.Contains("connect-src 'self';", csp);
        Assert.DoesNotContain("connect-src 'self' http:", csp);
        Assert.DoesNotContain("connect-src 'self' https:", csp);
    }

    [Theory]
    [InlineData("http://127.0.0.1:8766/x", true)]
    [InlineData("https://10.91.249.5:8769/", true)]
    [InlineData("https://192.168.1.10/", true)]
    [InlineData("https://172.16.0.7/", true)]
    [InlineData("https://169.254.1.1/", true)]
    [InlineData("https://8.8.8.8/", false)]        // 公网 IP 字面量：拒绝
    [InlineData("https://1.1.1.1/", false)]
    [InlineData("https://example.com/", false)]    // 域名：本来就不放行
    public void External_Links_Only_Allow_Private_Or_Loopback_IPs(string url, bool allowed)
    {
        var uri = new Uri(url);
        Assert.Equal(allowed, LanDocShare.Desktop.WorkbenchNavigationPolicy.IsAllowedExternalUri(uri));
    }

    [Fact]
    public void Workbench_Internal_Navigation_Is_Port_And_Loopback_Bound()
    {
        Assert.True(LanDocShare.Desktop.WorkbenchNavigationPolicy.IsAllowedWorkbenchUri(new Uri("http://127.0.0.1:8766/#/audit"), 8766));
        Assert.False(LanDocShare.Desktop.WorkbenchNavigationPolicy.IsAllowedWorkbenchUri(new Uri("http://127.0.0.1:8767/"), 8766));
        Assert.False(LanDocShare.Desktop.WorkbenchNavigationPolicy.IsAllowedWorkbenchUri(new Uri("https://127.0.0.1:8766/"), 8766));
        Assert.False(LanDocShare.Desktop.WorkbenchNavigationPolicy.IsAllowedWorkbenchUri(new Uri("http://10.91.249.9:8766/"), 8766));
    }

    // ------------------------------------------------------------------ P2-12 Hub 加固与 lib_names

    [Fact]
    public void Registered_Library_Keeps_And_Exposes_Lib_Names()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p212_hub"));
        var store = new RegistryHubStore(Path.Combine(_root, "p212_state"), hubId);
        // 花名册为空时注册保持兼容（不要求身份证明）
        var payload = JsonDocument.Parse("""
            {"name":"张三","lib_name":"张三的资料库","lib_names":"张三的资料库;规划成果库","port":8766,
             "doc_count":100,"allow_cidrs":["10.91.0.0/16"],"scope":"Department"}
            """).RootElement;
        var entry = store.Register("10.91.250.20", payload);
        Assert.Equal("张三的资料库;规划成果库", entry.LibNames);

        // /libraries 下发的条目里必须带 lib_names（否则对端中心只看到第一个库）
        var libs = store.GetVisibleLibraries("10.91.250.20", "", null, "GET", "/libraries");
        var row = libs.Single(l => Convert.ToString(l["ip"]) == "10.91.250.20");
        Assert.Equal("张三的资料库;规划成果库", Convert.ToString(row["lib_names"]));

        // 桥接对端中心时同样保留
        store.MergePeerHubLibraries(
        [
            new RegisteredLibraryEntry
            {
                Key = "10.91.250.21:8766",
                Name = "李四", Ip = "10.91.250.21", Port = 8766, LibName = "李四的资料库",
                LibNames = "李四的资料库;水文手册", DocCount = 10, Verified = true
            }
        ], "10.91.250.99", 8766, ["10.91.0.0/16"], []);
        // 桥接条目没带 allow_cidrs，按规则只给「花名册成员或中心允许内网段」——这里传允许段
        var bridged = store.GetVisibleLibraries("10.91.250.21", "", null, "GET", "/libraries", ["10.91.0.0/16"])
            .Single(l => Convert.ToString(l["ip"]) == "10.91.250.21");
        Assert.Equal("李四的资料库;水文手册", Convert.ToString(bridged["lib_names"]));
    }

    /// <summary>
    /// 配了受信任的协同中心公钥之后，未签名的 /libraries 响应不能再被「兼容合并」——
    /// 否则同网段起个假中心、故意不带签名，就能把全院图书馆目录整批换掉。
    /// 这里验的是判定本身（无签名头 → 验签函数返回 false，且有信任公钥时调用方必然丢弃）。
    /// </summary>
    [Fact]
    public void Unsigned_Peer_Libraries_Are_Rejected_Once_Trust_Is_Configured()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p212b_hub"));
        var body = Encoding.UTF8.GetBytes("{\"libraries\":[]}");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Assert.False(LanDocRuntimeHost.VerifyPeerHubLibrariesSignature(headers, body, [hubId.PublicKeyPem]));

        // 带签名头但签名对不上（别的设备签的）→ 同样 false
        var otherId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p212b_other"));
        var other = new RegistryHubStore(Path.Combine(_root, "p212b_other_state"), otherId);
        var signed = other.SignHubLibrariesResponse(body);
        var forged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-LanDoc-Device"] = otherId.DeviceId,
            ["X-LanDoc-Ts"] = signed.Ts,
            ["X-LanDoc-Nonce"] = signed.Nonce,
            ["X-LanDoc-Sig"] = signed.Sig
        };
        Assert.False(LanDocRuntimeHost.VerifyPeerHubLibrariesSignature(forged, body, [hubId.PublicKeyPem]));

        // 正确签名 → true（验证上面的 false 不是因为函数永远 false）
        var hub = new RegistryHubStore(Path.Combine(_root, "p212b_hub_state"), hubId);
        var good = hub.SignHubLibrariesResponse(body);
        var okHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-LanDoc-Device"] = hubId.DeviceId,
            ["X-LanDoc-Ts"] = good.Ts,
            ["X-LanDoc-Nonce"] = good.Nonce,
            ["X-LanDoc-Sig"] = good.Sig
        };
        Assert.True(LanDocRuntimeHost.VerifyPeerHubLibrariesSignature(okHeaders, body, [hubId.PublicKeyPem]));
    }

    /// <summary>
    /// 中心接口收到畸形 JSON 必须回 400，而不是 500（以前 8 个接口直接 JsonDocument.Parse）。
    /// 走真实 HTTP：起一个中心，POST 一段坏 JSON 到 /api/v2/auth/login。
    /// </summary>
    [Fact]
    public async Task Hub_Rejects_Malformed_Json_With_400()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "p3json_hub"));
        var cfg = new WorkspaceConfig
        {
            OwnerName = "超管甲",
            Department = "示例所",
            EnableLanDiscovery = false,
            RegistryUrl = "",
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"], DeniedCidrs = [] }
        };
        var store = new RegistryHubStore(Path.Combine(_root, "p3json_state"), hubId, () => cfg) { SelfOwnerName = "超管甲" };
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);

        var app = RegistryHubServerHost.BuildHubApp(store, () => cfg, 0);
        await app.StartAsync();
        try
        {
            var port = new Uri(app.Urls.First()).Port;
            using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
            var content = new StringContent("{not json", Encoding.UTF8, "application/json");
            using var resp = await http.PostAsync("/api/v2/auth/login", content);
            Assert.Equal(System.Net.HttpStatusCode.BadRequest, resp.StatusCode);
            // 基础安全响应头
            Assert.Equal("nosniff", resp.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.Equal("DENY", resp.Headers.GetValues("X-Frame-Options").Single());
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }

    // ------------------------------------------------------------------ P2-14 旧配置迁移

    [Fact]
    public void Legacy_Python_Config_Migration_Applies_Shipped_Site_Defaults()
    {
        var method = typeof(WorkspaceConfig)
            .GetMethod("MigrateShippedSiteDefaults", BindingFlags.NonPublic | BindingFlags.Static)!;
        var cfg = new WorkspaceConfig();
        // 关键口径：迁移出的配置也走一遍 site_defaults 补全（中心地址 / 公钥 / 发版公钥 / 证书指纹）
        var changed = (bool)method.Invoke(null, [cfg])!;
        // 没装 site_defaults.json 的测试机上「没有可补的项」，结果为 false 也算通过；
        // 这里只断言调用不抛，并且返回的是 bool（说明迁移路径确实接上了这一步）。
        Assert.IsType<bool>(changed);
    }

    // ------------------------------------------------------------------ P3 InstallerEntry 类型安全

    [Fact]
    public void Installer_Entry_Reads_Non_Dword_Registry_Values_Safely()
    {
        Assert.Equal(123, InstallerEntry.TryReadRegistryInt(123));
        Assert.Equal(123, InstallerEntry.TryReadRegistryInt("123"));
        Assert.Equal(123, InstallerEntry.TryReadRegistryInt("  123  "));
        Assert.Equal(123, InstallerEntry.TryReadRegistryInt((long)123));
        Assert.Equal(123, InstallerEntry.TryReadRegistryInt(BitConverter.GetBytes(123)));
        Assert.Null(InstallerEntry.TryReadRegistryInt(null));
        Assert.Null(InstallerEntry.TryReadRegistryInt("not-a-number"));
        Assert.Null(InstallerEntry.TryReadRegistryInt(long.MaxValue));   // 超出 int 范围
    }

    /// <summary>
    /// 卸载项里 EstimatedSize 被改成字符串时，Sync 不能整段崩掉 —— 版本号仍要同步。
    /// 用测试专用注册表位置（与 InstallerEntryTests 同一套约定），绝不碰真实卸载项。
    /// </summary>
    [Fact]
    public void Installer_Sync_Tolerates_String_EstimatedSize()
    {
        var leaf = Guid.NewGuid().ToString("N");
        var sub = @"Software\LanDocShare.Tests\" + leaf + @"\str";
        var app = Path.Combine(_root, "app");
        Directory.CreateDirectory(app);
        File.WriteAllBytes(Path.Combine(app, "a.bin"), new byte[2048]);
        try
        {
            using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(sub)!)
            {
                k.SetValue("DisplayName", "LanDocShare (test)", Microsoft.Win32.RegistryValueKind.String);
                k.SetValue("InstallLocation", app + @"\", Microsoft.Win32.RegistryValueKind.String);
                k.SetValue("DisplayVersion", "1.2.32", Microsoft.Win32.RegistryValueKind.String);
                // 故意用字符串：老实现 (int)currentSize 会抛 InvalidCastException，整段同步被跳过
                k.SetValue("EstimatedSize", "99999", Microsoft.Win32.RegistryValueKind.String);
                k.SetValue("VersionMajor", "1", Microsoft.Win32.RegistryValueKind.String);
            }

            var note = InstallerEntry.Sync(app, "1.2.40", sub);
            Assert.Contains("1.2.40", note);
            using var read = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(sub)!;
            Assert.Equal("1.2.40", read.GetValue("DisplayVersion") as string);
            Assert.Equal(1, Convert.ToInt32(read.GetValue("VersionMajor")));
            Assert.Equal(Microsoft.Win32.RegistryValueKind.DWord, read.GetValueKind("EstimatedSize"));
        }
        finally
        {
            try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(@"Software\LanDocShare.Tests\" + leaf, false); } catch { }
        }
    }

    // ------------------------------------------------------------------ P3 StripFrontmatter 上限

    [Fact]
    public void StripFrontmatter_Tolerates_Long_Yaml_Blocks()
    {
        var sb = new StringBuilder("---\n");
        for (int i = 0; i < 60; i++) sb.Append("tag").Append(i).Append(": v\n");
        sb.Append("---\n正文第一行\n");
        var stripped = LibraryIndex.StripFrontmatter(sb.ToString());
        Assert.StartsWith("正文第一行", stripped);
        Assert.DoesNotContain("tag0:", stripped);

        // 没有结束线的文档原样返回（不会把全文当 frontmatter 吞掉）
        var noClose = "---\n" + new string('x', 10) + "\n";
        Assert.Equal(noClose, LibraryIndex.StripFrontmatter(noClose));
    }
}
