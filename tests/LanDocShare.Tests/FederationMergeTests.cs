using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 多中心（主中心 + 备用/协同中心）合并同一库时的去重与新鲜度回归。
/// 现场事故：备用老中心（v0.2.31）残留一条陈旧的 online=false 记录，
/// 在按顺序合并时把主中心刚返回的 online=true 整条覆盖掉，
/// 结果该同事的库在工作台「人员名单」里直接消失（前端对 !online 的库 continue 跳过）。
/// </summary>
public sealed class FederationMergeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_merge_{Guid.NewGuid():N}");

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static Dictionary<string, DiscoveredLibraryDto> MergeAll(params string[] payloads)
    {
        Directory.CreateDirectory(Path.GetTempPath());
        var cfg = new WorkspaceConfig
        {
            OwnerName = "张三",
            EnableLanDiscovery = false,
            RegistryUrl = "http://127.0.0.1:9",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"]
            }
        };
        using var fence = new IntranetFenceService(() => cfg);
        var identity = NodeIdentityStore.LoadOrCreate(
            Path.Combine(Path.GetTempPath(), $"landoc_merge_id_{Guid.NewGuid():N}"));
        using var svc = new DiscoveryAndFederationService(
            () => cfg, fence, identity, () => (8766, 0, "测试库"));
        // 第二批 P1-9：本机地址集合改为显式注入，不再依赖跑测试这台机器恰好有哪些网卡
        svc.SetLocalAddressesForTest(["10.91.249.250"]);

        var merge = typeof(DiscoveryAndFederationService)
            .GetMethod("MergeRegistryPayload", BindingFlags.Instance | BindingFlags.NonPublic)!
            ?? throw new InvalidOperationException("MergeRegistryPayload 方法不存在");

        var merged = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        foreach (var payload in payloads)
            merge.Invoke(svc, ["{ \"libraries\": " + payload + " }",
                         "registry", "10.91.249.206", 8766, merged]);
        return merged;
    }

    private const string FreshFromPrimaryHub = """
        [
          {"key":"10.91.249.154:8766","name":"张三","ip":"10.91.249.154","port":8766,
           "lib_name":"张三笔记本资料库","doc_count":8,"version":"1.1.2","department":"综合所",
           "scope":"Department","last_seen":"2026-11-28 21:24:22","age_seconds":11,"online":true}
        ]
        """;

    private const string StaleFromBackupHub = """
        [
          {"key":"10.91.249.154:8766","name":"张三","ip":"10.91.249.154","port":8766,
           "lib_name":"张三笔记本资料库","doc_count":8,"version":"1.1.1","department":"综合所",
           "scope":"Department","last_seen":"2026-11-28 20:51:17","age_seconds":1416.7,"online":false}
        ]
        """;

    [Fact]
    public void Stale_Backup_Hub_Cannot_Overwrite_Fresher_Primary_Hub_Entry()
    {
        // 主中心先返回（新鲜在线），备用中心后返回（陈旧离线）
        var merged = MergeAll(FreshFromPrimaryHub, StaleFromBackupHub);

        var lib = Assert.Single(merged.Values);
        Assert.True(lib.Online);                 // 绝不回退成离线
        Assert.Equal("1.1.2", lib.Version);      // 版本号不得倒退
        Assert.Equal(11, lib.AgeSeconds);        // lastSeen 不得倒退
    }

    [Fact]
    public void Fresher_Entry_Still_Wins_When_Primary_Hub_Comes_Last()
    {
        // 顺序反过来也必须取新鲜那条
        var merged = MergeAll(StaleFromBackupHub, FreshFromPrimaryHub);

        var lib = Assert.Single(merged.Values);
        Assert.True(lib.Online);
        Assert.Equal("1.1.2", lib.Version);
    }

    [Fact]
    public void Offline_Entry_Is_Kept_When_It_Is_The_Only_Source()
    {
        // 只有一个来源且确实离线时，仍要保留（前端会隐藏，但不能从数据集里丢）
        var merged = MergeAll(StaleFromBackupHub);

        var lib = Assert.Single(merged.Values);
        Assert.False(lib.Online);
        Assert.Equal("1.1.1", lib.Version);
    }

    [Fact]
    public void PeerHttp_Can_Be_Obtained_Repeatedly_After_Use()
    {
        var cfg = new WorkspaceConfig
        {
            OwnerName = "张三",
            EnableLanDiscovery = false,
            RegistryUrl = "http://127.0.0.1:9",
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
        };
        using var fence = new IntranetFenceService(() => cfg);
        var identity = NodeIdentityStore.LoadOrCreate(
            Path.Combine(Path.GetTempPath(), $"landoc_peer_{Guid.NewGuid():N}"));
        using var svc = new DiscoveryAndFederationService(
            () => cfg, fence, identity, () => (8766, 0, "测试库"));

        var m = typeof(DiscoveryAndFederationService)
            .GetMethod("GetPeerHttp", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;

        var first = (HttpClient)m.Invoke(svc, null)!;
        // 模拟「已经用它发过一次请求」
        try { _ = first.GetAsync("http://127.0.0.1:1/x").GetAwaiter().GetResult(); } catch { }

        // 第二次获取不能再设置属性（否则 InvalidOperationException）
        var second = Record.Exception(() => (HttpClient)m.Invoke(svc, null)!);
        Assert.Null(second);
    }
}
