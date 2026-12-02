using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第三轮复审的三条安全红线回归：
/// 1) 围栏绝不自动信任首次见到的中心公钥（TOFU）；
/// 2) 中心不因「来源 loopback / 命中管理员固定 IP」就授予管理权限；
/// 3) 同步节点只认中心密钥，且花名册版本必须单调递增。
/// </summary>
public sealed class SecurityHardeningTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_sec_{Guid.NewGuid():N}");

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Fence_Does_Not_Auto_Pin_Unknown_Hub_Key()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub"));
        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            RegistryUrl = "http://127.0.0.1:9",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                RequireAnchorProbe = true,
                PinnedHubPublicKeyPem = ""   // 未预置
            }
        };
        using var fence = new IntranetFenceService(() => cfg);
        fence.RefreshNow();

        // 无论锚点探测结果如何，都不得把公钥写进配置
        Assert.True(string.IsNullOrEmpty(cfg.Fence.PinnedHubPublicKeyPem),
            "未预置公钥时不允许自动钉住任何中心公钥");
    }

    [Fact]
    public void Hub_Does_Not_Grant_Admin_For_Loopback_Without_Token()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);

        // 无签名、无令牌的 loopback 请求（模拟中心前面挂了反向代理后的外部访客）
        Assert.Null(store.GetRequestActorRole("127.0.0.1", "GET", "/api/v2/hub/users", new Dictionary<string, string>()));

        // 带错误的令牌也不行
        Assert.Null(store.GetRequestActorRole("127.0.0.1", "GET", "/api/v2/hub/users",
            new Dictionary<string, string> { ["X-LanDoc-Admin"] = "wrong-token" }));

        // 正确的本机令牌才行
        Assert.Equal(UserRole.SuperAdmin, store.GetRequestActorRole("127.0.0.1", "GET", "/api/v2/hub/users",
            new Dictionary<string, string> { ["X-LanDoc-Admin"] = hubId.LocalAdminToken }));
    }

    [Fact]
    public void Hub_Does_Not_Grant_Admin_By_Static_Ip_Alone()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id2"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state2"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);

        // 同网段 ARP 欺骗冒用管理员固定 IP：没有设备签名就一律不给管理权限
        Assert.Null(store.GetRequestActorRole("10.91.249.206", "POST", "/api/v2/hub/users/upsert", new Dictionary<string, string>()));
    }

    [Fact]
    public void Peer_Sync_Rejects_Admin_Bound_Device_Key()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id3"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state3"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);

        // 把一台「管理员个人设备」绑进去
        var adminDev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "admin_dev"));
        Assert.True(store.UpsertUser("张三", "规划院", UserRole.Admin, ["10.91.249.206"], true, UserRole.SuperAdmin).Ok);
        var user = store.ListUsers().First(u => u.Username == "张三");
        user.BoundDevices.Add(new BoundDevice
        {
            DeviceId = adminDev.DeviceId,
            DeviceLabel = "管理员笔记本",
            PublicKeyPem = adminDev.PublicKeyPem
        });

        var body = "{\"users\":[]}";
        var nonce = Guid.NewGuid().ToString("N");
        var headers = adminDev.SignSyncPayload("POST", "/api/v2/hub/sync-users", body, nonce);

        // 管理员个人设备的签名不得被当成合法同步节点
        Assert.False(store.VerifyPeerHubSyncRequest("POST", "/api/v2/hub/sync-users", body,
            headers.ToDictionary(kv => kv.Key, kv => kv.Value), null));

        // 中心自身签名可以
        var selfNonce = Guid.NewGuid().ToString("N");
        var selfHeaders = hubId.SignSyncPayload("POST", "/api/v2/hub/sync-users", body, selfNonce);
        Assert.True(store.VerifyPeerHubSyncRequest("POST", "/api/v2/hub/sync-users", body,
            selfHeaders.ToDictionary(kv => kv.Key, kv => kv.Value), null));
    }

    [Fact]
    public void Login_From_Loopback_Without_Token_Is_Not_Trusted()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id_login"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state_login"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);

        var dev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "login_dev"));
        // 反向代理场景：外部访客来源都是 loopback，但没有本机令牌、也没有已绑定设备
        var (ok, _, err, _) = store.AuthenticateUser(
            "127.0.0.1", "张三", dev.DeviceId, dev.PublicKeyPem, "外部访客", "",
            null, "POST", "/api/v2/auth/login", "https://10.91.249.206:8769");

        Assert.False(ok);
        Assert.False(string.IsNullOrWhiteSpace(err)); // 无令牌的 loopback 登录必须被拒
    }

    [Fact]
    public void Login_From_Loopback_With_Token_Is_Trusted()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id_login2"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state_login2"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);

        var dev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "login_dev2"));
        var headers = dev.SignOutboundHeaders("POST", "/api/v2/auth/login", "张三");
        headers["X-LanDoc-Admin"] = hubId.LocalAdminToken;

        var (ok, _, _, session) = store.AuthenticateUser(
            "127.0.0.1", "张三", dev.DeviceId, dev.PublicKeyPem, "本机工作台", "",
            headers, "POST", "/api/v2/auth/login", "https://10.91.249.206:8769");

        Assert.True(ok);
        Assert.Equal("LocalHubBootstrap", session!.AuthMode);
    }

    [Fact]
    public void Existing_Workspace_Picks_Up_Shipped_Https_Registry_On_Upgrade()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "ws.json");
        var old = new WorkspaceConfig { OwnerName = "老用户", RegistryUrl = "http://10.91.249.206:8769" };
        old.Fence.PinnedHubPublicKeyPem = "legacy-key";
        old.Save(path);

        var loaded = WorkspaceConfig.LoadOrCreate(path);

        // 预置了 https 时，老的 http 地址应被升级；且不能覆盖已有的中心公钥
        var shipped = WorkspaceConfig.TryReadShippedRegistryUrl();
        if (shipped.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            Assert.Equal(shipped, loaded.RegistryUrl);
        Assert.Equal("legacy-key", loaded.Fence.PinnedHubPublicKeyPem);
    }

    [Fact]
    public async Task Legacy_People_Scope_Is_Narrowed_To_LocalOnly_Not_Department()
    {
        Directory.CreateDirectory(_root);
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主",
            EnableHubServer = true,     // 本机即中心 → 视为管理员
            EnableLanDiscovery = false,
            Libraries =
            [
                new LibraryProfile { Id = "p1", Name = "只给三个人看的库", Scope = ShareScopeCompat.LegacyPeople }
            ]
        };
        var path = Path.Combine(_root, "workspace.json");
        cfg.Save(path);

        await using var host = new LanDocRuntimeHost(cfg, path, _root);
        host.ClampMemberShareScopes();

        // 审查要求：旧的「仅指定同事」不得直接放大成部门共享
        Assert.Equal(ShareScope.LocalOnly, host.Config.Libraries[0].Scope);
        Assert.Contains("仅本机自用", host.MigrationNotice);
    }
}
