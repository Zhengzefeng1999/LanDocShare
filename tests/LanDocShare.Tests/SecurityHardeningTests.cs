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
        store.EnsureBootstrapAdmin("郑泽锋", "规划院", "10.91.1.206", hubId);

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
        store.EnsureBootstrapAdmin("郑泽锋", "规划院", "10.91.1.206", hubId);

        // 同网段 ARP 欺骗冒用管理员固定 IP：没有设备签名就一律不给管理权限
        Assert.Null(store.GetRequestActorRole("10.91.1.206", "POST", "/api/v2/hub/users/upsert", new Dictionary<string, string>()));
    }

    [Fact]
    public void Peer_Sync_Rejects_Admin_Bound_Device_Key()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id3"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state3"), hubId);
        store.EnsureBootstrapAdmin("郑泽锋", "规划院", "10.91.1.206", hubId);

        // 把一台「管理员个人设备」绑进去
        var adminDev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "admin_dev"));
        Assert.True(store.UpsertUser("郑泽锋", "规划院", UserRole.Admin, ["10.91.1.206"], true, UserRole.SuperAdmin).Ok);
        var user = store.ListUsers().First(u => u.Username == "郑泽锋");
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
}
