using System.Reflection;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 版本号一致性守卫（复审报告发布项 2）：
/// 曾经出现 exe 文件属性 1.0.0.0、而 AppConstants.Version 与发布清单都是 1.1.2，
/// 用户和运维无法从文件属性判断装的是哪一版。
/// </summary>
public sealed class VersionConsistencyTests
{
    [Fact]
    public void AssemblyFileVersion_Matches_AppConstants()
    {
        var asm = typeof(AppConstants).Assembly;
        var informational = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "";
        var expected = AppConstants.Version;

        // InformationalVersion 形如 1.1.2+<commit>
        var normalized = informational.Split('+')[0].Trim();
        Assert.Equal(expected, normalized);

        var fileVersion = asm.GetCustomAttribute<AssemblyFileVersionAttribute>()?.Version ?? "";
        Assert.StartsWith(expected + ".", fileVersion);
    }

    /// <summary>
    /// 打包脚本里写死的发布版本号必须与 AppConstants.Version 一致。
    ///
    /// 2026-11-29 的真实事故：改完代码只重打包、忘了升版本号，中心对外发布的版本号
    /// 与已装机器相同 → 「已装机器永远看不到有新版本」，只能手工换包。
    /// 打包脚本已加运行时拦截；这里再加一道静态检查，避免那条拦截自己写错。
    /// </summary>
    [Fact]
    public void PackagingScript_ReleaseVersion_Matches_AppConstants()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? scriptPath = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "packaging", "build-release.ps1");
            if (File.Exists(candidate)) { scriptPath = candidate; break; }
            dir = dir.Parent;
        }
        Assert.True(scriptPath is not null, "未找到 packaging/build-release.ps1（测试需从仓库内运行）");

        var text = File.ReadAllText(scriptPath!);

        // $newVersion = "x.y.z"
        var guard = System.Text.RegularExpressions.Regex.Match(text, @"\$newVersion\s*=\s*""([0-9]+\.[0-9]+\.[0-9]+)""");
        Assert.True(guard.Success, "build-release.ps1 缺少 $newVersion 变量（版本号防呆依赖它）");
        Assert.Equal(AppConstants.Version, guard.Groups[1].Value);

        // 清单里的 version = "x.y.z"
        var manifest = System.Text.RegularExpressions.Regex.Match(text, @"version\s*=\s*""([0-9]+\.[0-9]+\.[0-9]+)""");
        Assert.True(manifest.Success, "build-release.ps1 缺少清单 version 字段");
        Assert.Equal(AppConstants.Version, manifest.Groups[1].Value);

        // 防呆检查必须真的在脚本里（防止有人后来把它删掉）
        Assert.Contains("版本号未递增", text);
    }
}

/// <summary>
/// 第十轮出 v1.2.26 时差点踩到：新打包工具把发布形态 flavor 签进规范串，而 ≤1.2.25 的老客户端验签时不带 flavor，
/// 结果全员无法一键升级。所以 flavor 必须是显式开关（-WithFlavor），默认不进清单。
/// </summary>
public class ReleaseCompatibilityTests
{
    [Fact]
    public void Build_Release_Script_Does_Not_Put_Flavor_In_Manifest_By_Default()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? scriptPath = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "packaging", "build-release.ps1");
            if (File.Exists(candidate)) { scriptPath = candidate; break; }
            dir = dir.Parent;
        }
        Assert.True(scriptPath is not null, "未找到 packaging/build-release.ps1");
        var text = File.ReadAllText(scriptPath!);

        // flavor 只能出现在显式开关后面
        Assert.Contains("[switch]$WithFlavor", text);
        Assert.Contains("if ($WithFlavor) { $manifest[\"flavor\"] = \"fx-dependent\" }", text);
        // 不允许无条件写入（下面任意一条存在 = 老客户端升不了）
        Assert.DoesNotContain("flavor = \"fx-dependent\"", text);
        Assert.DoesNotContain("\"flavor\" = \"fx-dependent\"", text);
        Assert.DoesNotContain("flavor = $", text);
    }

    [Fact]
    public void Old_Clients_Can_Verify_A_NoFlavor_Signature_And_New_Clients_Accept_Both()
    {
        // 模拟老客户端（1.2.25）的验签调用：只有 5 个参数，规范串不带 flavor
        var id = NodeIdentityStore.LoadOrCreate(Path.Combine(Path.GetTempPath(), "landoc_relcompat_" + Guid.NewGuid().ToString("N")));
        const string ver = "1.2.26", sha = "abc123";
        const long size = 12345;
        // 1.2.26 客户端的验签入口（先按清单的 flavor 验，不过再按不带 flavor 验——兼容老工具签的清单）
        var clientVerify = typeof(LanDocShare.Server.UpdateService).GetMethod("VerifyReleaseSignature",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static, null,
            new[] { typeof(List<string>), typeof(string), typeof(string), typeof(long), typeof(string), typeof(string) }, null)!;
        bool NewClient(string sig, string flavor) => (bool)clientVerify.Invoke(null,
            new object?[] { new List<string> { id.PublicKeyPem }, ver, sha, size, sig, flavor })!;

        var noFlavor = id.SignReleaseManifest(ver, sha, size);
        Assert.True(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, ver, sha, size, noFlavor));   // 老客户端（1.2.25）验得过
        Assert.True(NewClient(noFlavor, ""));                        // 新客户端：清单不带 flavor
        Assert.True(NewClient(noFlavor, "fx-dependent"));            // 新客户端：清单带了 flavor 而签名没带 → 回退按不带 flavor 验

        var withFlavor = id.SignReleaseManifest(ver, sha, size, "fx-dependent");
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, ver, sha, size, withFlavor)); // 老客户端验不过 → 这就是 v1.2.26 不能带 flavor 的原因
        Assert.True(NewClient(withFlavor, "fx-dependent"));          // 全员 ≥1.2.26 之后的做法
        Assert.False(NewClient(withFlavor, "self-contained"));       // 清单里的 flavor 被改 → 拒
    }
}
