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
}
