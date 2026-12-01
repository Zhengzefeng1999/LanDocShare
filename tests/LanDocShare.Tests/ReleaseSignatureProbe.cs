using System;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;
using Xunit.Abstractions;

namespace LanDocShare.Tests;

/// <summary>
/// 阶段3探针：发版签名优先，中心沦陷推不动恶意更新。
///
/// 威胁模型（这是整件事的目标，测试必须真的证明它）：
///   攻击者拿到中心机器的 node_identity.json（= 中心身份私钥）。
///   在阶段1/2，他可以直接签一个"合法"更新包推给全部门。
///   阶段3 之后，客户端遇到「带发版签名的清单」只认发版公钥；
///   他既然没有发版私钥，就只有两条路，都必须失败：
///     a) 伪造一个假发版签名 → 验不过 → 拒绝
///     b) 干脆不带发版签名、只带自己签的中心签名 → 也不许回退 → 拒绝
///
/// 反射点：VerifyAnySignature / ResolveReleaseOnlyKeys 是 private。
/// 测试直接打这两个方法，因为它们就是安全边界本身。
/// </summary>
public class ReleaseSignatureProbe
{
    private readonly ITestOutputHelper _out;
    public ReleaseSignatureProbe(ITestOutputHelper output) => _out = output;

    private static (string Pub, string Priv) NewKeyPair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (ecdsa.ExportSubjectPublicKeyInfoPem(), ecdsa.ExportPkcs8PrivateKeyPem());
    }

    private static string Sign(string privPem, string version, string sha, long size)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(privPem);
        var canonical = $"landoc-release|{version.Trim()}|{sha.Trim().ToLowerInvariant()}|{size}";
        return Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256));
    }

    private static MethodInfo ResolveMethod(string name)
    {
        var t = Type.GetType("LanDocShare.Server.UpdateService, LanDocShare.Server");
        Assert.NotNull(t);
        var m = t!.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(m);
        return m!;
    }

    /// <summary>造一个只带指定公钥的 WorkspaceConfig，并返回一个可反射调用的 UpdateService。</summary>
    private static (object Service, WorkspaceConfig Cfg) BuildService(string? hubPub, string? releasePub, bool isHubServer = false)
    {
        var t = Type.GetType("LanDocShare.Server.UpdateService, LanDocShare.Server");
        Assert.NotNull(t);
        var cfg = new WorkspaceConfig
        {
            EnableHubServer = isHubServer,
            Fence = new IntranetFenceConfig
            {
                PinnedHubPublicKeyPem = hubPub ?? "",
                PinnedReleasePublicKeyPem = releasePub ?? ""
            }
        };
        var svc = Activator.CreateInstance(t!, (Func<WorkspaceConfig>)(() => cfg),
            (Func<NodeIdentityStore?>)(() => null), (Action)(() => { }));
        Assert.NotNull(svc);
        // P1-5 之后磁盘上的 PinnedReleasePublicKeyPem 不再进信任集（生产只认二进制内置公钥）；
        // 单测要注入自己的临时发版密钥对，只能走这条 internal 测试钩子。
        if (!string.IsNullOrWhiteSpace(releasePub))
        {
            var hook = t!.GetProperty("ReleasePublicKeyOverride", BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(hook);
            hook!.SetValue(svc, releasePub);
        }
        return (svc!, cfg);
    }

    private static bool VerifyAny(object svc, WorkspaceConfig cfg, string version, string sha, long size,
        string? identitySig, string? releaseSig)
    {
        var m = ResolveMethod("VerifyAnySignature");
        // 第十轮 T8：方法新增了末尾可选参数 flavor（发布形态），反射调用要显式传
        return (bool)m.Invoke(svc, [cfg, version, sha, size, identitySig, releaseSig, ""])!;
    }

    [Fact]
    public void 攻击者只有中心私钥_伪造发版签名_必须被拒()
    {
        var hub = NewKeyPair();
        var release = NewKeyPair();
        const string ver = "1.2.23";
        const string sha = "38bf1728aaf3d74d035029c20b1b60551fde0c4100c1dbeea5f16a5af6774d8a";
        const long size = 15045303;

        var (svc, cfg) = BuildService(hub.Pub, release.Pub);

        // 攻击者只有中心私钥：他只能签出 identity 签名
        var attackerSig = Sign(hub.Priv, ver, sha, size);
        // 他"伪造"一个发版签名：拿中心私钥冒充
        var forged = Sign(hub.Priv, ver, sha, size);

        Assert.False(VerifyAny(svc, cfg, ver, sha, size, attackerSig, forged));
        _out.WriteLine("伪造发版签名（用中心私钥冒充）→ 拒绝 ✅");
    }

    [Fact]
    public void 攻击者删掉发版签名只留中心签名_不得回退放行()
    {
        var hub = NewKeyPair();
        var release = NewKeyPair();
        const string ver = "1.2.23";
        const string sha = "38bf1728aaf3d74d035029c20b1b60551fde0c4100c1dbeea5f16a5af6774d8a";
        const long size = 15045303;

        var (svc, cfg) = BuildService(hub.Pub, release.Pub);

        // 关键攻击：不给发版签名，只给一个中心私钥签的名字
        var identityOnly = Sign(hub.Priv, ver, sha, size);
        Assert.False(VerifyAny(svc, cfg, ver, sha, size, identityOnly, null));
        Assert.False(VerifyAny(svc, cfg, ver, sha, size, identityOnly, ""));
        _out.WriteLine("只带中心签名、不带发版签名 → 拒绝（这是最容易被写成漏洞的地方）✅");
    }

    [Fact]
    public void 正常发版签名_必须通过()
    {
        var hub = NewKeyPair();
        var release = NewKeyPair();
        const string ver = "1.2.23";
        const string sha = "38bf1728aaf3d74d035029c20b1b60551fde0c4100c1dbeea5f16a5af6774d8a";
        const long size = 15045303;

        var (svc, cfg) = BuildService(hub.Pub, release.Pub);
        var rel = Sign(release.Priv, ver, sha, size);

        Assert.True(VerifyAny(svc, cfg, ver, sha, size, null, rel));
        // 发版签名 + 中心签名同时存在也通过（打包脚本两条都写，属正常情况）
        var hubSig = Sign(hub.Priv, ver, sha, size);
        Assert.True(VerifyAny(svc, cfg, ver, sha, size, hubSig, rel));
        _out.WriteLine("发版私钥签名 → 通过 ✅");
    }

    [Fact]
    public void 二进制内置发版公钥_没有发版签名的清单一律不接受_不再降级()
    {
        var hub = NewKeyPair();
        const string ver = "1.2.22";
        const string sha = "020c9dc83d782da28085c1bbf03be9b4b478a1904d8878d33e002aed51a0ece7";
        const long size = 15045192;

        // 第十轮 C-2：机器上没有任何发版公钥数据（workspace.json 没钉、exe 旁没有 site_defaults.json）——
        // 以前会静默退回「中心公钥验签」；现在 1.2.26 起每个二进制都自带发版公钥，必须是严格模式
        var (svc, cfg) = BuildService(hub.Pub, null);
        var hubSig = Sign(hub.Priv, ver, sha, size);

        Assert.False(VerifyAny(svc, cfg, ver, sha, size, hubSig, null));
        Assert.False(VerifyAny(svc, cfg, ver, sha, size, hubSig, ""));
        Assert.False(VerifyAny(svc, cfg, ver, sha, size, null, null));
        _out.WriteLine("没有发版签名的清单 → 拒绝（文件丢失不会降级成中心验签）✅");

        // 内置的就是仓库里那把发版公钥（指纹以 fa2583cc 开头，与 CHANGELOG / 保管说明一致）
        var embedded = ((System.Lazy<string?>)typeof(UpdateService)
            .GetField("EmbeddedReleasePublicKeyPem", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
            .GetValue(null)!).Value;
        Assert.False(string.IsNullOrWhiteSpace(embedded));
        Assert.StartsWith("fa2583cc13c885f5", NodeIdentityStore.PublicKeyFingerprint(embedded));
        _out.WriteLine($"内置发版公钥指纹 {NodeIdentityStore.PublicKeyFingerprint(embedded)[..16]}…");
    }

    [Fact]
    public void 持有发版公钥的机器_连中心自己也不许自签回退()
    {
        var hub = NewKeyPair();
        var release = NewKeyPair();
        const string ver = "1.2.23";
        const string sha = "38bf1728aaf3d74d035029c20b1b60551fde0c4100c1dbeea5f16a5af6774d8a";
        const long size = 15045303;

        var hubSig = Sign(hub.Priv, ver, sha, size);
        var badReleaseSig = "AAAA";

        // 严格模式对谁都不例外：中心机自己也不许用身份签名绕过
        foreach (var isHub in new[] { true, false })
        {
            var (svc, cfg) = BuildService(hub.Pub, release.Pub, isHubServer: isHub);
            Assert.False(VerifyAny(svc, cfg, ver, sha, size, hubSig, badReleaseSig));
            Assert.False(VerifyAny(svc, cfg, ver, sha, size, hubSig, null));
        }
        _out.WriteLine("持有发版公钥 → 只认发版签名，中心自己也不例外（无回退路径）✅");
    }

    [Fact]
    public void 公钥指纹_可用于诊断与密钥轮换()
    {
        var release = NewKeyPair();
        var fp = NodeIdentityStore.PublicKeyFingerprint(release.Pub);
        Assert.Equal(64, fp.Length);
        Assert.Equal(fp.ToLowerInvariant(), fp);

        // 不同密钥指纹不同；同一密钥稳定
        var other = NewKeyPair();
        Assert.NotEqual(fp, NodeIdentityStore.PublicKeyFingerprint(other.Pub));
        Assert.Equal(fp, NodeIdentityStore.PublicKeyFingerprint(release.Pub));

        // 空/非法输入不抛
        Assert.Equal("", NodeIdentityStore.PublicKeyFingerprint(""));
        Assert.Equal("", NodeIdentityStore.PublicKeyFingerprint("不是 PEM"));
        _out.WriteLine($"指纹 {fp[..16]}…（64 位 hex，稳定且可区分密钥）");
    }

    [Fact]
    public void 清单DTO带发版签名字段()
    {
        var m = new ReleaseManifestDto
        {
            Available = true,
            Version = "1.2.23",
            Signature = "identity-sig",
            ReleaseSignature = "release-sig",
            ReleaseKeyFingerprint = "abc123"
        };
        Assert.Equal("release-sig", m.ReleaseSignature);
        Assert.Equal("identity-sig", m.Signature);
        Assert.Equal("abc123", m.ReleaseKeyFingerprint);
        _out.WriteLine("DTO 同时承载两套签名，字段默认空（老清单反序列化不炸）");
    }
}
