using System;
using System.IO;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第十轮：各修复分支共用的基础契约（先于各分支落地，避免并行分支接口对不上）。
/// 1. 鉴权用的回环判定必须严格（127.0.0.0/8、::1），不能把网卡 IP / 0.0.0.0 算进去。
/// 2. 请求签名 v2：带 nonce 时把「打给谁」和「请求体哈希」签进去；旧格式照旧可验。
/// 3. 同一 (设备, 签名) 在窗口内只能用一次。
/// 4. 更新清单的 flavor（发布形态）非空时才进签名串，旧清单不受影响。
/// </summary>
public class Round10BaseTests
{
    private static NodeIdentityStore NewIdentity()
        => NodeIdentityStore.LoadOrCreate(Path.Combine(Path.GetTempPath(), "landoc-r10-" + Guid.NewGuid().ToString("N")));

    [Fact]
    public void IsLoopback_Is_Strict()
    {
        Assert.True(NetworkUtils.IsLoopback("127.0.0.1"));
        Assert.True(NetworkUtils.IsLoopback("127.0.0.2"));
        Assert.True(NetworkUtils.IsLoopback("::1"));
        Assert.False(NetworkUtils.IsLoopback("0.0.0.0"));
        Assert.False(NetworkUtils.IsLoopback("10.91.249.206"));
        Assert.False(NetworkUtils.IsLoopback("::"));
        Assert.False(NetworkUtils.IsLoopback(""));
        Assert.False(NetworkUtils.IsLoopback(null));
    }

    [Fact]
    public void Extended_Signature_Binds_Nonce_Target_And_Body()
    {
        var id = NewIdentity();
        var bodySha = NodeIdentityStore.Sha256Hex("{\"role\":\"Admin\"}");
        var h = id.SignOutboundHeaders("POST", "/api/v2/hub/users/upsert", "甲", "10.91.249.1:8769", bodySha);
        Assert.True(h.ContainsKey("X-LanDoc-Nonce"));
        Assert.Equal("10.91.249.1:8769", h["X-LanDoc-Target"]);
        Assert.True(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "POST", "/api/v2/hub/users/upsert",
            id.DeviceId, h["X-LanDoc-Ts"], h["X-LanDoc-Sig"], 300, h["X-LanDoc-Nonce"], "10.91.249.1:8769", bodySha));

        // 换目标主机（搬到别的库重放）→ 拒
        Assert.False(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "POST", "/api/v2/hub/users/upsert",
            id.DeviceId, h["X-LanDoc-Ts"], h["X-LanDoc-Sig"], 300, h["X-LanDoc-Nonce"], "10.91.249.2:8769", bodySha));
        // 改请求体 → 拒
        Assert.False(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "POST", "/api/v2/hub/users/upsert",
            id.DeviceId, h["X-LanDoc-Ts"], h["X-LanDoc-Sig"], 300, h["X-LanDoc-Nonce"], "10.91.249.1:8769",
            NodeIdentityStore.Sha256Hex("{\"role\":\"Member\"}")));
        // 两种格式不能互相冒充
        Assert.False(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "POST", "/api/v2/hub/users/upsert",
            id.DeviceId, h["X-LanDoc-Ts"], h["X-LanDoc-Sig"]));
    }

    [Fact]
    public void Legacy_Signature_Still_Verifies_And_Cannot_Be_Replayed()
    {
        var id = NewIdentity();
        var h = id.SignOutboundHeaders("GET", "/api/search?q=x", "甲");
        Assert.False(h.ContainsKey("X-LanDoc-Nonce"));
        Assert.True(NodeIdentityStore.VerifyRequestSignature(id.PublicKeyPem, "GET", "/api/search?q=x",
            id.DeviceId, h["X-LanDoc-Ts"], h["X-LanDoc-Sig"]));

        Assert.True(NodeIdentityStore.TryConsumeSeenRequest(id.DeviceId, h["X-LanDoc-Sig"]));
        Assert.False(NodeIdentityStore.TryConsumeSeenRequest(id.DeviceId, h["X-LanDoc-Sig"]));
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest(id.DeviceId, h["X-LanDoc-Sig"] + "-other"));
        Assert.True(NodeIdentityStore.TryConsumeSeenRequest("", null));
    }

    [Fact]
    public void Release_Manifest_Flavor_Is_Signed_Only_When_Present()
    {
        var id = NewIdentity();
        var sigPlain = id.SignReleaseManifest("1.2.26", "ABCD", 100);
        var sigFlavor = id.SignReleaseManifest("1.2.26", "abcd", 100, "fx-dependent");

        // 旧清单（无 flavor）：新代码照常验过
        Assert.True(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, "1.2.26", "abcd", 100, sigPlain));
        Assert.True(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, "1.2.26", "abcd", 100, sigFlavor, "fx-dependent"));

        // 清单里的 flavor 与签名时不一致 → 拒（防把「依赖运行时的包」说成「自带运行时」）
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, "1.2.26", "abcd", 100, sigFlavor, "self-contained"));
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, "1.2.26", "abcd", 100, sigFlavor));
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, "1.2.26", "abcd", 100, sigPlain, "fx-dependent"));
        // 分隔符歧义
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, "1.2.26", "abcd", 100, sigFlavor, "a|b"));
    }
}
