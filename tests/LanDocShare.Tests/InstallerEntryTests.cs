using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 新版本启动后自己核对「应用和功能」里的版本和大小（2026-12-01 发 1.2.33 时发现：更新脚本里的那段只对「下一次升级」生效，
/// 因为执行升级的脚本永远是旧版本生成的）。注册表一律用测试专用位置 HKCU\Software\LanDocShare.Tests\{guid}\…，
/// 绝不碰真实的卸载项。
/// </summary>
public sealed class InstallerEntryTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-installer-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _leaf = Guid.NewGuid().ToString("N");

    public InstallerEntryTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(@"Software\LanDocShare.Tests\" + _leaf, false); } catch { }
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private string Add(string name, string installLocation, string version, bool full = true, int? sizeKb = 12345)
    {
        var sub = @"Software\LanDocShare.Tests\" + _leaf + @"\" + name;
        using var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(sub)!;
        k.SetValue("DisplayName", "LanDocShare (test)", Microsoft.Win32.RegistryValueKind.String);
        k.SetValue("InstallLocation", installLocation, Microsoft.Win32.RegistryValueKind.String);
        k.SetValue("DisplayVersion", version, Microsoft.Win32.RegistryValueKind.String);
        if (full)
        {
            var p = version.Split('.');
            foreach (var n in new[] { "VersionMajor", "MajorVersion" }) k.SetValue(n, int.Parse(p[0]), Microsoft.Win32.RegistryValueKind.DWord);
            foreach (var n in new[] { "VersionMinor", "MinorVersion" }) k.SetValue(n, int.Parse(p[1]), Microsoft.Win32.RegistryValueKind.DWord);
            k.SetValue("EstimatedSize", sizeKb!.Value, Microsoft.Win32.RegistryValueKind.DWord);
        }
        return sub;
    }

    private static object? Get(string sub, string name)
    {
        using var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(sub);
        return k?.GetValue(name);
    }

    private void PutFiles(string dir, params int[] sizes)
    {
        Directory.CreateDirectory(Path.Combine(dir, "sub"));
        var i = 0;
        foreach (var s in sizes) File.WriteAllBytes(Path.Combine(dir, (++i % 2 == 0) ? "sub" : "", $"f{i}.bin"), new byte[s]);
    }

    [Fact]
    public void Startup_Sync_Updates_The_Entry_For_This_Install_Dir()
    {
        var app = Path.Combine(_root, "app");
        PutFiles(app, 3000, 5119);                     // 8119 字节 → 7 KB
        var matching = Add("me", app + @"\", "1.2.32");
        var elsewhere = Add("other", Path.Combine(_root, "elsewhere") + @"\", "1.2.32");

        var note = InstallerEntry.Sync(app, "12.34.56", matching);

        Assert.Contains("DisplayVersion 1.2.32 → 12.34.56", note);
        Assert.Equal("12.34.56", Get(matching, "DisplayVersion"));
        Assert.Equal(12, Get(matching, "VersionMajor"));
        Assert.Equal(12, Get(matching, "MajorVersion"));
        Assert.Equal(34, Get(matching, "VersionMinor"));
        Assert.Equal(34, Get(matching, "MinorVersion"));
        Assert.Equal(7, Get(matching, "EstimatedSize"));
        // 指向别处的那一项不动
        Assert.Equal("1.2.32", Get(elsewhere, "DisplayVersion"));
        Assert.Equal(12345, Get(elsewhere, "EstimatedSize"));
    }

    [Fact]
    public void Startup_Sync_Is_Idempotent_And_Tolerant()
    {
        var app = Path.Combine(_root, "app");
        PutFiles(app, 4096);                         // 4 KB

        // 版本和大小都对：不写
        var exact = Add("exact", app, "1.2.33", sizeKb: 4);
        Assert.Equal("卸载项已是 1.2.33", InstallerEntry.Sync(app, "1.2.33", exact));
        Assert.Equal(4, Get(exact, "EstimatedSize"));

        // 大小差不到 1 MB：当作一致，不写（免得每次启动都动注册表）
        var near = Add("near", app, "1.2.33", sizeKb: 900);
        Assert.Equal("卸载项已是 1.2.33", InstallerEntry.Sync(app, "1.2.33", near));
        Assert.Equal(900, Get(near, "EstimatedSize"));

        // 差很多：更新大小
        var far = Add("far", app, "1.2.33", sizeKb: 12345);
        Assert.Contains("EstimatedSize 12345 → 4 KB", InstallerEntry.Sync(app, "1.2.33", far));
        Assert.Equal(4, Get(far, "EstimatedSize"));

        // 没有这一项（便携版）/ 版本号为空 / InstallLocation 为空：都不抛、不误报「已同步」
        Assert.Contains("没有", InstallerEntry.Sync(app, "1.2.33", @"Software\LanDocShare.Tests\" + _leaf + @"\missing"));
        var entry = Add("me", app, "1.2.33", sizeKb: 4);
        Assert.DoesNotContain("→", InstallerEntry.Sync(app, "", entry));
        var bad = Add("bad", "", "0.0.1");
        Assert.Contains("没有", InstallerEntry.Sync(app, "1.2.33", bad));
        Assert.Equal("0.0.1", Get(bad, "DisplayVersion"));
    }

    [Fact]
    public void Startup_Sync_Only_Changes_Values_That_Already_Exist()
    {
        var app = Path.Combine(_root, "app");
        PutFiles(app, 2048);
        var plain = Add("plain", app, "0.0.7", full: false);                              // 只有 DisplayVersion

        InstallerEntry.Sync(app, "1.2.33", plain);

        Assert.Equal("1.2.33", Get(plain, "DisplayVersion"));
        Assert.Null(Get(plain, "VersionMajor"));
        Assert.Null(Get(plain, "EstimatedSize"));
    }

    [Fact]
    public void Real_Installation_Entry_SubKey_Matches_The_Installer_AppId()
    {
        // 真实的卸载项位置 = Inno Setup 的 AppId + _is1；与 LanDocShare.iss、build-installer.ps1 三处钉在一起（见 VersionConsistencyTests）
        Assert.Equal(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\{2D47CDC9-8C80-4FF9-AA73-37A7C1E9C914}_is1",
            UpdateService.InstallerUninstallSubKey);
    }
}
