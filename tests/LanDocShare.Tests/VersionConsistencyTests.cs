using System.Reflection;
using LanDocShare.Core.Models;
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
