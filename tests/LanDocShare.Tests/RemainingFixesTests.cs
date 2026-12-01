using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第四轮复审「其他值得改进」三项的回归：
/// 证书口令加密存盘、同版本名单不再互换、同名文档不再跨项目折叠。
/// </summary>
public sealed class RemainingFixesTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_rest_{Guid.NewGuid():N}");

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void HubCertPassword_Is_Encrypted_On_Disk_And_Restored()
    {
        Directory.CreateDirectory(_root);
        const string secret = "LanDocHub-2026";
        var cfg = new WorkspaceConfig { OwnerName = "库主", HubCertPassword = secret };
        var path = Path.Combine(_root, "ws.json");
        cfg.Save(path);

        var raw = File.ReadAllText(path);
        Assert.DoesNotContain(secret, raw);          // 明文不得落盘
        Assert.Contains("dpapi:", raw);              // 走 DPAPI 加密

        var reloaded = WorkspaceConfig.LoadOrCreate(path);
        Assert.Equal(secret, reloaded.HubCertPassword); // 读回自动解密
    }

    [Fact]
    public void LocalSecretProtector_Is_Idempotent_And_Tolerates_Garbage()
    {
        var once = LocalSecretProtector.Protect("abc");
        Assert.True(LocalSecretProtector.IsProtected(once));
        Assert.Equal(once, LocalSecretProtector.Protect(once)); // 不二次加密
        Assert.Equal("abc", LocalSecretProtector.Unprotect(once));
        Assert.Equal("", LocalSecretProtector.Protect(null));
        Assert.Equal("plain", LocalSecretProtector.Unprotect("plain"));       // 非密文原样返回
        Assert.Equal("", LocalSecretProtector.Unprotect("dpapi:!!!bad"));     // 解不开当未设置
    }

    [Fact]
    public void Roster_Version_Stays_Above_Peer_Floor()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub"));
        var store = new RegistryHubStore(Path.Combine(_root, "state"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);

        // 对端中心已经到 100 版：合并时要抬高本地版本下限
        store.MergePeerUsers(
            [new HubUserAccount { Username = "对端同事", Department = "综合所", Role = UserRole.Member }],
            peerRosterVersion: 100);

        var before = store.RosterVersion;
        Assert.True(before > 100, $"合并后本地版本应高于对端见过的最大版本，实际 {before}");

        // 再改一次本机账号，版本必须继续增加
        Assert.True(store.UpsertUser("本机同事", "规划院", UserRole.Member, ["10.91.249.211"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.RosterVersion > before);
    }
}
