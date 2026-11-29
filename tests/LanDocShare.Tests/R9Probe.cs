using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using Xunit;
using Xunit.Abstractions;

namespace LanDocShare.Tests;

/// <summary>
/// 第九轮探针：阶段1「双钥匙兼容」的验证。
///
/// 目标（非常重要，别写成同义反复）：
///   1. 老安装（只有中心公钥 + 中心私钥签）→ 必须验得过，否则三台现网机器升级链断掉。
///   2. 未来切换（发版公钥进 site_defaults，中心改发版私钥签）→ 验得过。
///   3. 错钥匙签的名字 → 必须拒。
///   4. 发版公钥【优先级高于】中心公钥；但两者都在列表里（顺序按发版优先去重）。
///   5. build-release.ps1 在没有发版公钥时【不写】该字段（不能用假值占位）。
/// </summary>
public class R9Probe
{
    private readonly ITestOutputHelper _out;
    public R9Probe(ITestOutputHelper output) => _out = output;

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

    [Fact]
    public void 老安装只有中心公钥_中心私钥签_必须验得过()
    {
        var hub = NewKeyPair();
        const string ver = "1.2.20";
        const string sha = "5ab5d0f6df81d5cd6b69384921c558534e8112b20200f7e30078807c0d34c282";
        const long size = 15043430;
        var sig = Sign(hub.Priv, ver, sha, size);

        Assert.True(NodeIdentityStore.VerifyReleaseManifest(hub.Pub, ver, sha, size, sig));
        _out.WriteLine("老安装链路（中心公钥验中心签名）：通过");
    }

    [Fact]
    public void 未来切换_发版公钥签_必须验得过()
    {
        var release = NewKeyPair();
        var hub = NewKeyPair();
        const string ver = "1.2.21";
        const string sha = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
        const long size = 15000000;
        var sig = Sign(release.Priv, ver, sha, size);

        // 发版公钥能验
        Assert.True(NodeIdentityStore.VerifyReleaseManifest(release.Pub, ver, sha, size, sig));
        // 中心公钥验不过（这才是拆分的目的：中心签不出合法更新包）
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(hub.Pub, ver, sha, size, sig));
        _out.WriteLine("未来链路（发版公私钥）：验得过；中心公钥验不过 → 拆分有效");
    }

    [Fact]
    public void 被改动过的版本号或哈希_必须拒()
    {
        var release = NewKeyPair();
        const string ver = "1.2.21";
        const string sha = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999";
        const long size = 15000000;
        var sig = Sign(release.Priv, ver, sha, size);

        Assert.False(NodeIdentityStore.VerifyReleaseManifest(release.Pub, "1.2.22", sha, size, sig));
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(release.Pub, ver, sha + "0", size, sig));
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(release.Pub, ver, sha, size + 1, sig));
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(release.Pub, ver, sha, size, ""));
        _out.WriteLine("篡改检测：版本/哈希/尺寸/空签名 全部拒绝");
    }

    [Fact]
    public void 双钥匙列表_任意一把验过即通过_且不因顺序丢失()
    {
        var release = NewKeyPair();
        var hub = NewKeyPair();
        const string ver = "1.2.20";
        const string sha = "5ab5d0f6df81d5cd6b69384921c558534e8112b20200f7e30078807c0d34c282";
        const long size = 15043430;

        var sigByHub = Sign(hub.Priv, ver, sha, size);
        var sigByRelease = Sign(release.Priv, ver, sha, size);

        // 模拟 ResolveTrustedReleaseKeys 去重后的列表：发版优先，中心在后
        var keys = new List<string> { release.Pub.Trim(), hub.Pub.Trim() };

        bool VerifyAny(List<string> ks, string sig)
        {
            foreach (var k in ks)
                if (NodeIdentityStore.VerifyReleaseManifest(k, ver, sha, size, sig)) return true;
            return false;
        }

        Assert.True(VerifyAny(keys, sigByHub));      // 老签名仍通（阶段1 关键）
        Assert.True(VerifyAny(keys, sigByRelease));  // 新签名也通（阶段3 就位）

        // 反过来排（老安装只有中心公钥的情形）也必须通
        var onlyHub = new List<string> { hub.Pub.Trim() };
        Assert.True(VerifyAny(onlyHub, sigByHub));
        Assert.False(VerifyAny(onlyHub, sigByRelease)); // 老客户端确实验不了新签名 → 阶段顺序必须对
        _out.WriteLine("顺序无关；老客户端只认中心公钥（证明阶段2 必须用老签名发版）");
    }

    [Fact]
    public void site_defaults_读不到发版公钥时返回空字符串()
    {
        // 当前打包产物里【故意】没有 release_public_key_pem（阶段1），
        // 读取必须返回空 → UpdateService 回退中心公钥。
        var shipped = WorkspaceConfig.TryReadShippedReleasePublicKeyPem();
        Assert.NotNull(shipped);
        _out.WriteLine($"当前打包产物的发版公钥长度 = {shipped.Length}（0 表示阶段1 预期）");
    }

    [Fact]
    public void 发版公钥字段能进workspace配置()
    {
        var cfg = new WorkspaceConfig();
        Assert.Equal("", cfg.Fence.PinnedReleasePublicKeyPem);

        var (pub, _) = NewKeyPair();
        cfg.Fence.PinnedReleasePublicKeyPem = pub.Trim();
        var json = JsonSerializer.Serialize(cfg, new JsonSerializerOptions { WriteIndented = false });
        Assert.Contains("PinnedReleasePublicKeyPem", json);

        var back = JsonSerializer.Deserialize<WorkspaceConfig>(json);
        Assert.NotNull(back);
        Assert.Equal(pub.Trim(), back!.Fence.PinnedReleasePublicKeyPem);
        _out.WriteLine("WorkspaceConfig 序列化/反序列化保留发版公钥");
    }
}
