using System.Reflection;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;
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

        // $manifestVersion = "x.y.z"：两份清单的 version 都引用它（2026-11-30 起不再各写一份字面量，否则容易改漏）
        var manifestVersion = System.Text.RegularExpressions.Regex.Match(text, @"\$manifestVersion\s*=\s*""([0-9]+\.[0-9]+\.[0-9]+)""");
        Assert.True(manifestVersion.Success, "build-release.ps1 缺少 $manifestVersion 变量");
        Assert.Equal(AppConstants.Version, manifestVersion.Groups[1].Value);
        var manifestRefs = System.Text.RegularExpressions.Regex.Matches(text, @"version\s*=\s*\$manifestVersion");
        Assert.True(manifestRefs.Count >= 2, "标准包清单和便携版清单的 version 都必须引用 $manifestVersion");
        Assert.False(System.Text.RegularExpressions.Regex.IsMatch(text, @"version\s*=\s*""[0-9]+\.[0-9]+\.[0-9]+"""),
            "清单里不允许再出现字面量版本号");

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
        // 2026-11-30 修复（复审 R3）：原来是在清单转成 JSON 字符串之后才按哈希表赋值，带 -WithFlavor 一跑就崩。
        // 现在 flavor 必须写在 ConvertTo-Json 之前，否则等于这个开关从没可用过。
        // P2-3：v1.2.30 起只发自带运行时的包，flavor 标记必须与实际构建形态一致（第 148 行 --self-contained true），
        // 所以这条断言与「自包含构建」钉在一起，避免再把已经废弃的 fx-dependent 写回清单。
        Assert.Contains("if ($WithFlavor) { $manifestTable[\"flavor\"] = \"self-contained\" }", text);
        Assert.Contains("--self-contained true", text);
        // 旧的错误字面量不允许再出现（注释里提到也一样会误导人，所以连注释也不允许）
        Assert.DoesNotContain("fx-dependent", text);
        int flavorWrite = text.IndexOf("$manifestTable[\"flavor\"]", StringComparison.Ordinal);
        int toJson = text.IndexOf("$manifest = $manifestTable | ConvertTo-Json", StringComparison.Ordinal);
        Assert.True(flavorWrite >= 0 && toJson >= 0 && flavorWrite < toJson,
            "flavor 必须在清单转成 JSON 之前写进去，否则 -WithFlavor 一跑就崩");
        Assert.DoesNotContain("$manifest[\"flavor\"]", text);
        // 不允许无条件写入（下面任意一条存在 = 老客户端升不了）
        Assert.DoesNotContain("flavor = \"self-contained\"", text);
        Assert.DoesNotContain("\"flavor\" = \"self-contained\"", text);
        Assert.DoesNotContain("flavor = $", text);
    }

    [Fact]
    public void Old_Clients_Verify_NoFlavor_Signature_And_New_Clients_Require_Flavor_Covered()
    {
        // 模拟老客户端（1.2.25）的验签调用：只有 5 个参数，规范串不带 flavor
        var id = NodeIdentityStore.LoadOrCreate(Path.Combine(Path.GetTempPath(), "landoc_relcompat_" + Guid.NewGuid().ToString("N")));
        const string ver = "1.2.26", sha = "abc123";
        const long size = 12345;
        // 1.2.26 客户端的验签入口：清单写了 flavor，签名就必须覆盖它（不再回退到不带 flavor 去验，复审 R1）
        var clientVerify = typeof(LanDocShare.Server.UpdateService).GetMethod("VerifyReleaseSignature",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static, null,
            new[] { typeof(List<string>), typeof(string), typeof(string), typeof(long), typeof(string), typeof(string) }, null)!;
        bool NewClient(string sig, string flavor) => (bool)clientVerify.Invoke(null,
            new object?[] { new List<string> { id.PublicKeyPem }, ver, sha, size, sig, flavor })!;

        var noFlavor = id.SignReleaseManifest(ver, sha, size);
        Assert.True(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, ver, sha, size, noFlavor));   // 老客户端（1.2.25）验得过
        Assert.True(NewClient(noFlavor, ""));                        // 新客户端：清单不带 flavor
        Assert.False(NewClient(noFlavor, "fx-dependent"));           // 清单带了 flavor 而签名没带 → 拒（此前会回退按不带 flavor 验过，等于 flavor 不受签名保护）

        var withFlavor = id.SignReleaseManifest(ver, sha, size, "fx-dependent");
        Assert.False(NodeIdentityStore.VerifyReleaseManifest(id.PublicKeyPem, ver, sha, size, withFlavor)); // 老客户端验不过 → 这就是 v1.2.26 不能带 flavor 的原因
        Assert.True(NewClient(withFlavor, "fx-dependent"));          // 全员 ≥1.2.26 之后的做法
        Assert.False(NewClient(withFlavor, "self-contained"));       // 清单里的 flavor 被改 → 拒
    }
    /// <summary>
    /// 安装包的 AppId 一经发布就不能改。它现在写在三处：安装脚本、打包脚本的自检、更新脚本
    /// （更新成功后要把「应用和功能」里显示的版本号同步过去，靠它找卸载项）。
    /// 任何一处改了而别的没跟上，那一条卸载项就会对不上。这里把三处钉在一起。
    /// </summary>
    [Fact]
    public void InstallerAppId_Is_Identical_In_Code_Iss_And_BuildScript()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? iss = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "packaging", "installer", "LanDocShare.iss");
            if (File.Exists(candidate)) { iss = candidate; break; }
            dir = dir.Parent;
        }
        Assert.True(iss is not null, "未找到 packaging/installer/LanDocShare.iss（测试需从仓库内运行）");
        var packaging = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(iss)!, ".."));

        var issText = File.ReadAllText(iss);
        var buildText = File.ReadAllText(Path.Combine(packaging, "build-installer.ps1"));

        // [Setup] AppId={{GUID}   （Inno Setup 里左大括号双写是它的转义，实际值是 {GUID}）
        var inIss = System.Text.RegularExpressions.Regex.Match(issText, @"AppId=\{\{([0-9A-Fa-f-]{36})\}");
        // $uninstallKeyName = '{GUID}_is1'
        var inBuild = System.Text.RegularExpressions.Regex.Match(buildText, @"\{([0-9A-Fa-f-]{36})\}_is1");
        Assert.True(inIss.Success, "LanDocShare.iss 里没找到 AppId={{…}");
        Assert.True(inBuild.Success, "build-installer.ps1 里没找到 $uninstallKeyName = '{…}_is1'");

        // 注册表键名不分大小写
        var expected = inIss.Groups[1].Value;
        Assert.Equal(expected, inBuild.Groups[1].Value, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(expected, UpdateService.InstallerAppId.Trim('{', '}'), StringComparer.OrdinalIgnoreCase);
        // P3-10：UpdateService.InstallerUninstallSubKey 是常量，xUnit2000 要求常量放 expected 位；
        // 大小写不敏感，直接用 Assert.True + OrdinalIgnoreCase 比，报错信息里两边的值都能看到。
        var uninstallSubKeyFromIss = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\{" + expected + "}_is1";
        Assert.True(
            string.Equals(UpdateService.InstallerUninstallSubKey, uninstallSubKeyFromIss, StringComparison.OrdinalIgnoreCase),
            $"卸载项注册表路径不一致：代码 {UpdateService.InstallerUninstallSubKey}，安装脚本 {uninstallSubKeyFromIss}");
    }
}
