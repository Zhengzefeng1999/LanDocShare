using System.Diagnostics;
using System.Text;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 一键更新脚本的可执行测试台。
///
/// 背景：从 1.2.5 到 1.2.11，端到端真实升级一共挖出 3 个只能在「生成的 PowerShell 真的跑起来」
/// 才暴露的 bug（Start-Process 未守卫、TrimStart 吞字符、staging 残留），第七轮又发现
/// 日志写入失败会打断恢复。这里把脚本跑在临时目录上来守这几条。
/// </summary>
public sealed class UpdaterScriptTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_upd_{Guid.NewGuid():N}");

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static string BuildScript(string appDir, string zipPath, string staging, string exePath,
        string logPath, string backup, string version = "9.9.9")
    {
        var m = typeof(UpdateService).GetMethod("BuildUpdaterScript",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        return (string)m.Invoke(null, [123456, zipPath, staging, appDir, exePath, logPath, backup,
            version, (IReadOnlyList<int>)new List<int> { 18876 }, ""])!;   // 第十轮 T7：末尾新增 zipSha256（空串 = 脚本不复核）
    }

    private (int ExitCode, string Output) RunScript(string scriptPath)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            // -WindowStyle Hidden 让被测脚本不弹窗
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        if (!p.WaitForExit(90_000)) { try { p.Kill(true); } catch { } }
        return (p.HasExited ? p.ExitCode : -1, stdout + stderr);
    }

    [Fact]
    public void Generated_Script_Parses_And_Contains_All_Guards()
    {
        var script = BuildScript(@"C:\app", @"C:\u\a.zip", @"C:\u\staging", @"C:\app\LanDocShare.exe",
            @"C:\u\update.log", @"C:\u\backup");

        // 日志尽力记录：写不进去不能打断主流程（复审第七轮 #1）
        Assert.Contains("-ErrorAction SilentlyContinue", script);
        // 未捕获异常兜底恢复
        Assert.Contains("trap {", script);
        Assert.Contains("Restore-Previous", script);
        // 就绪确认校验 PID
        Assert.Contains("$info.pid", script);
        // 就绪标记必须在 Start-Process 之前清理
        var cleanIdx = script.IndexOf("if (Test-Path $readyFile) { Remove-Item", StringComparison.Ordinal);
        var startIdx = script.IndexOf("$proc = Start-Process -FilePath $exePath", StringComparison.Ordinal);
        Assert.True(cleanIdx > 0 && startIdx > 0 && cleanIdx < startIdx,
            "就绪标记必须在 Start-Process 之前清理");
        // TrimStart 不能是空字符（历史上被 C# 转义吞掉过）
        Assert.DoesNotContain("TrimStart('')", script);
        // 回滚要清 staging
        Assert.Contains("Remove-Item -LiteralPath $staging", script);
    }

    [Fact]
    public void Script_Parses_Cleanly_In_Windows_PowerShell()
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_root);
        var sp = Path.Combine(_root, "apply.ps1");
        var script = BuildScript(@"C:\app", @"C:\u\a.zip", @"C:\u\staging", @"C:\app\LanDocShare.exe",
            @"C:\u\update.log", @"C:\u\backup");
        // 必须带 BOM：脚本含中文注释，PowerShell 5.1 无 BOM 会按 GBK 解码成乱码/语法错
        File.WriteAllText(sp, script, new UTF8Encoding(true));

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -Command \"$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{sp}',[ref]$null,[ref]$e); if ($e.Count -gt 0) {{ $e | ForEach-Object {{ $_.Extent.StartLineNumber.ToString() + ': ' + $_.Message }} }} else {{ 'PARSE_OK' }}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit(30_000);

        Assert.Contains("PARSE_OK", output);
    }

    [Fact]
    public void Log_Write_Failure_Still_Rolls_Back()
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_root);

        var appDir = Path.Combine(_root, "app");
        var backup = Path.Combine(_root, "backup");
        var staging = Path.Combine(_root, "staging");
        var zip = Path.Combine(_root, "pkg.zip");
        // 日志路径故意指向不存在的目录 → Write-Log 必定抛错
        var logPath = Path.Combine(_root, "no-such-dir", "update.log");

        Directory.CreateDirectory(appDir);
        Directory.CreateDirectory(backup);
        File.WriteAllText(Path.Combine(appDir, "LanDocShare.exe"), "placeholder-exe");
        File.WriteAllText(Path.Combine(backup, "LanDocShare.exe"), "placeholder-exe");
        // 坏 zip → 解包失败 → 必须走回滚
        File.WriteAllText(zip, "this is not a zip");

        var script = BuildScript(appDir, zip, staging, Path.Combine(appDir, "LanDocShare.exe"), logPath, backup);
        var sp = Path.Combine(_root, "apply.ps1");
        File.WriteAllText(sp, script, new UTF8Encoding(true));

        var (code, output) = RunScript(sp);

        // 日志写不进去也必须完成回滚（哪怕日志文件不存在，也就看不到 ROLLBACK 文本）
        // 这里只验证：脚本没崩、exe 还在、退出码为 1（失败但已处理）
        Assert.True(File.Exists(Path.Combine(appDir, "LanDocShare.exe")),
            "回滚后 appDir 里必须仍有 LanDocShare.exe。输出：" + output);
        Assert.Equal(1, code);
    }

    [Fact]
    public void Startup_Failure_After_Copy_Restores_Old_Files()
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_root);

        var appDir = Path.Combine(_root, "app");
        var backup = Path.Combine(_root, "backup");
        var staging = Path.Combine(_root, "staging");
        var zip = Path.Combine(_root, "pkg.zip");
        var logPath = Path.Combine(_root, "update.log");

        Directory.CreateDirectory(appDir);
        // 注意：脚本会先删掉预置的 backup、再从 appDir 重新快照，
        // 所以「旧版本」必须完整地放在 appDir 里（含 exe），不能只写进 backup。
        File.WriteAllText(Path.Combine(appDir, "VERSION.txt"), "old-version");
        File.WriteAllText(Path.Combine(appDir, "LanDocShare.exe"), "good-exe-placeholder");

        Directory.CreateDirectory(staging);
        File.WriteAllText(Path.Combine(staging, "VERSION.txt"), "new-version");
        File.WriteAllText(Path.Combine(staging, "LanDocShare.exe"), "broken-not-an-exe");
        if (File.Exists(zip)) File.Delete(zip);
        System.IO.Compression.ZipFile.CreateFromDirectory(staging, zip);

        var script = BuildScript(appDir, zip, staging, Path.Combine(appDir, "LanDocShare.exe"), logPath, backup);
        var sp = Path.Combine(_root, "apply.ps1");
        File.WriteAllText(sp, script, new UTF8Encoding(true));

        var (code, output) = RunScript(sp);

        var exePath2 = Path.Combine(appDir, "LanDocShare.exe");
        var versionPath = Path.Combine(appDir, "VERSION.txt");

        // 关键断言：覆盖后启动失败 → 必须回滚成旧内容
        Assert.Equal("old-version", File.ReadAllText(versionPath));
        Assert.Contains("good-exe-placeholder", File.ReadAllText(Path.Combine(appDir, "LanDocShare.exe")));
        Assert.Equal(1, code);
        // 日志里应能看到回滚记录
        Assert.Contains("ROLLBACK", File.ReadAllText(logPath), StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------
    // 安装版（Inno Setup）：「应用和功能」里显示的版本要跟着在线更新走。
    // 2026-11-30，41.41 在线升到 1.2.32 后那里仍显示 1.2.30。
    // 注册表一律用测试专用位置 HKCU\Software\LanDocShare.Tests\<guid>\…，绝不碰真实的卸载项。
    // ------------------------------------------------------------------

    private const string SyncBegin = "# === uninstall-version-sync: begin ===";
    private const string SyncEnd = "# === uninstall-version-sync: end ===";

    private static string ExtractSyncFunction(string script)
    {
        var a = script.IndexOf(SyncBegin, StringComparison.Ordinal);
        var b = script.IndexOf(SyncEnd, StringComparison.Ordinal);
        Assert.True(a >= 0 && b > a, "生成的脚本里找不到 Sync-UninstallVersion 函数");
        return script.Substring(a, b - a);
    }

    private sealed class TestUninstallEntries : IDisposable
    {
        private readonly string _leaf = Guid.NewGuid().ToString("N");
        private string Root => @"Software\LanDocShare.Tests\" + _leaf;

        /// <param name="full">true = 连安装包写的数字型主/次版本号和估计大小一起写（Inno Setup 的卸载项就是这样的）</param>
        public string Add(string name, string installLocation, string displayVersion, bool full = false)
        {
            var sub = Root + @"\" + name;
            using var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(sub)!;
            // Inno Setup 写的字符串值
            k.SetValue("DisplayName", "LanDocShare (test)", Microsoft.Win32.RegistryValueKind.String);
            k.SetValue("InstallLocation", installLocation, Microsoft.Win32.RegistryValueKind.String);
            k.SetValue("DisplayVersion", displayVersion, Microsoft.Win32.RegistryValueKind.String);
            if (full)
            {
                var parts = displayVersion.Split('.');
                var major = int.Parse(parts[0]); var minor = int.Parse(parts[1]);
                foreach (var n in new[] { "VersionMajor", "MajorVersion" }) k.SetValue(n, major, Microsoft.Win32.RegistryValueKind.DWord);
                foreach (var n in new[] { "VersionMinor", "MinorVersion" }) k.SetValue(n, minor, Microsoft.Win32.RegistryValueKind.DWord);
                k.SetValue("EstimatedSize", 12345, Microsoft.Win32.RegistryValueKind.DWord);
            }
            return sub;
        }

        public static int GetInt(string subKey, string value)
        {
            using var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(subKey);
            var v = k?.GetValue(value);
            Assert.NotNull(v);
            Assert.IsType<int>(v);                         // 必须还是 DWORD，类型不能被改成字符串
            return (int)v!;
        }

        public static void Set(string subKey, string value, string data)
        {
            using var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(subKey, true)!;
            k.SetValue(value, data, Microsoft.Win32.RegistryValueKind.String);
        }

        public static string? Get(string subKey, string value)
        {
            using var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(subKey);
            return k?.GetValue(value) as string;
        }

        public void Dispose()
        {
            try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(Root, false); } catch { }
        }
    }

    private (int ExitCode, string Output) RunSyncFunction(string functionText, string appDir, string version, string subKey)
    {
        var sp = Path.Combine(_root, "sync.ps1");
        var script = "$ErrorActionPreference = 'Stop'\r\n" + functionText.Replace("\r\n", "\n").Replace("\n", "\r\n") + "\r\n" +
            "$out = Sync-UninstallVersion -AppDir '" + appDir.Replace("'", "''") + "' -Version '" + version +
            "' -SubKey '" + subKey.Replace("'", "''") + "'\r\n" +
            "Write-Output ('RESULT=' + $out)\r\n";
        File.WriteAllText(sp, script, new UTF8Encoding(true));
        return RunScript(sp);
    }

    [Fact]
    public void Generated_Script_Syncs_Uninstall_Version_Only_After_Health_Check_Passed()
    {
        var script = BuildScript(@"C:\app", @"C:\app\u\a.zip", @"C:\app\u\staging", @"C:\app\LanDocShare.exe",
            @"C:\app\u\update.log", @"C:\app\u\backup");
        var fn = ExtractSyncFunction(script);
        Assert.Contains("function Sync-UninstallVersion", fn);
        Assert.Contains("-Name DisplayVersion -Value $Version", fn);
        // 同一条卸载项里的主/次版本号、估计大小一并对上；保持数字型；不删、不新建任何值
        Assert.Contains("-Name EstimatedSize", fn);
        Assert.Contains("-Type DWord", fn);
        Assert.DoesNotContain("Remove-ItemProperty", fn);
        Assert.DoesNotContain("New-ItemProperty", fn);
        Assert.DoesNotContain("CreateSubKey", fn);

        // 用的是与安装包一致的卸载项位置（VersionConsistencyTests 保证三处 AppId 相同）
        Assert.Contains("-SubKey '" + UpdateService.InstallerUninstallSubKey + "'", script);

        // 位置：健康检查通过之后。健康不通过会走 Restore-Previous 退出，到不了这里。
        var call = script.IndexOf("$syncMsg = Sync-UninstallVersion -AppDir", StringComparison.Ordinal);
        var healthy = script.IndexOf("Update verified healthy", StringComparison.Ordinal);
        var rollback = script.IndexOf("Restore-Previous \"新版本健康检查未通过", StringComparison.Ordinal);
        Assert.True(rollback > 0 && healthy > rollback, "日志顺序不对");
        Assert.True(call > healthy, "同步卸载项版本必须在「Update verified healthy」之后");
    }

    [Fact]
    public void Sync_UninstallVersion_Updates_Only_The_Entry_Whose_InstallLocation_Is_This_AppDir()
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_root);
        using var entries = new TestUninstallEntries();
        var appDir = Path.Combine(_root, "app");
        var otherDir = Path.Combine(_root, "elsewhere");
        // Inno Setup 写的 InstallLocation 带尾部反斜杠；完整的一条卸载项还带数字型的主/次版本号和估计大小
        var matching = entries.Add("matching", appDir + @"\", "0.0.1", full: true);
        var elsewhere = entries.Add("elsewhere", otherDir + @"\", "0.0.2");
        var noLocation = entries.Add("noLocation", "", "0.0.3");
        var fn = ExtractSyncFunction(BuildScript(appDir, Path.Combine(_root, "u", "a.zip"), Path.Combine(_root, "u", "staging"),
            Path.Combine(appDir, "LanDocShare.exe"), Path.Combine(_root, "u", "update.log"), Path.Combine(_root, "u", "backup")));

        // 目录里放 8119 字节（3000 + 5119），估计大小应是整除 1024 后的 7 KB
        Directory.CreateDirectory(appDir);
        Directory.CreateDirectory(Path.Combine(appDir, "sub"));
        File.WriteAllBytes(Path.Combine(appDir, "a.bin"), new byte[3000]);
        File.WriteAllBytes(Path.Combine(appDir, "sub", "b.bin"), new byte[5119]);

        // 1) 安装位置就是本次更新的目录 → 改。版本用 12.34.56：主、次版本号要是写反了能发现
        var (code, output) = RunSyncFunction(fn, appDir, "12.34.56", matching);
        Assert.Equal(0, code);
        Assert.Contains("RESULT=uninstall entry version updated: [0.0.1] -> [12.34.56]", output);
        Assert.Equal("12.34.56", TestUninstallEntries.Get(matching, "DisplayVersion"));
        Assert.Equal(12, TestUninstallEntries.GetInt(matching, "VersionMajor"));
        Assert.Equal(12, TestUninstallEntries.GetInt(matching, "MajorVersion"));
        Assert.Equal(34, TestUninstallEntries.GetInt(matching, "VersionMinor"));
        Assert.Equal(34, TestUninstallEntries.GetInt(matching, "MinorVersion"));
        Assert.Equal(7, TestUninstallEntries.GetInt(matching, "EstimatedSize"));
        // 字符串值没被改成别的类型
        Assert.Equal(appDir + @"\", TestUninstallEntries.Get(matching, "InstallLocation"));

        // 2) 指向别处的卸载项 → 不认、不改
        var (code2, output2) = RunSyncFunction(fn, appDir, "9.9.9", elsewhere);
        Assert.Equal(0, code2);
        Assert.Contains("RESULT=no uninstall entry for this directory", output2);
        Assert.Equal("0.0.2", TestUninstallEntries.Get(elsewhere, "DisplayVersion"));

        // 3) InstallLocation 为空 → 不认
        var (code3, _) = RunSyncFunction(fn, appDir, "9.9.9", noLocation);
        Assert.Equal(0, code3);
        Assert.Equal("0.0.3", TestUninstallEntries.Get(noLocation, "DisplayVersion"));

        // 4) 大小写 / 尾部反斜杠不敏感
        TestUninstallEntries.Set(matching, "DisplayVersion", "0.0.5");
        var (code4, output4) = RunSyncFunction(fn, appDir.ToUpperInvariant() + @"\", "12.34.56", matching);
        Assert.Equal(0, code4);
        Assert.Contains("updated: [0.0.5] -> [12.34.56]", output4);

        // 5) 已经是目标版本 → 不再写
        var (code5, output5) = RunSyncFunction(fn, appDir, "12.34.56", matching);
        Assert.Equal(0, code5);
        Assert.Contains("RESULT=uninstall entry already shows 12.34.56", output5);

        // 7) 只有 DisplayVersion、没有那些数字型值的卸载项：只改 DisplayVersion，不新建任何值
        var plain = entries.Add("plain", appDir + @"\", "0.0.7");
        var (code7, output7) = RunSyncFunction(fn, appDir, "12.34.56", plain);
        Assert.Equal(0, code7);
        Assert.Contains("updated: [0.0.7] -> [12.34.56]", output7);
        Assert.Equal("12.34.56", TestUninstallEntries.Get(plain, "DisplayVersion"));
        Assert.Null(TestUninstallEntries.Get(plain, "VersionMajor"));
        Assert.Null(TestUninstallEntries.Get(plain, "EstimatedSize"));

        // 6) 没有这个项（便携版）→ 不抛
        var (code6, output6) = RunSyncFunction(fn, appDir, "9.9.9", entries.Add("parentOnly", "", "") + @"\missing");
        Assert.Equal(0, code6);
        Assert.Contains("RESULT=no uninstall entry for this directory", output6);
    }

    [Fact]
    public void Rollback_Does_Not_Touch_Uninstall_Version()
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_root);
        using var entries = new TestUninstallEntries();

        var appDir = Path.Combine(_root, "app");
        var backup = Path.Combine(_root, "backup");
        var staging = Path.Combine(_root, "staging");
        var zip = Path.Combine(_root, "pkg.zip");
        var logPath = Path.Combine(_root, "update.log");
        var entry = entries.Add("installed", appDir + @"", "0.0.9", full: true);

        Directory.CreateDirectory(appDir);
        File.WriteAllText(Path.Combine(appDir, "VERSION.txt"), "old-version");
        File.WriteAllText(Path.Combine(appDir, "LanDocShare.exe"), "good-exe-placeholder");
        Directory.CreateDirectory(staging);
        File.WriteAllText(Path.Combine(staging, "VERSION.txt"), "new-version");
        File.WriteAllText(Path.Combine(staging, "LanDocShare.exe"), "broken-not-an-exe");   // 新版本起不来 → 必须回滚
        System.IO.Compression.ZipFile.CreateFromDirectory(staging, zip);

        // 把脚本里真实的卸载项位置换成测试专用项，整段脚本如实运行
        var script = BuildScript(appDir, zip, staging, Path.Combine(appDir, "LanDocShare.exe"), logPath, backup)
            .Replace(UpdateService.InstallerUninstallSubKey, entry);
        var sp = Path.Combine(_root, "apply.ps1");
        File.WriteAllText(sp, script, new UTF8Encoding(true));

        var (code, output) = RunScript(sp);

        Assert.Equal(1, code);
        Assert.Equal("old-version", File.ReadAllText(Path.Combine(appDir, "VERSION.txt")));
        // 回滚了，「应用和功能」里的版本号必须还是旧的——否则会显示成一个并未装上的版本
        Assert.Equal("0.0.9", TestUninstallEntries.Get(entry, "DisplayVersion"));
        Assert.Equal(12345, TestUninstallEntries.GetInt(entry, "EstimatedSize"));   // 估计大小也没被改
        Assert.DoesNotContain("uninstall entry version updated", File.ReadAllText(logPath));
    }

    // ------------------------------------------------------------------
    // v1.2.32 的回归：证书放行那段排在 $appDir 定义之前，Join-Path $null 必抛异常 → 每次都退回会崩的脚本块。
    // 当时的测试只对脚本文本做断言，所以没发现。这里把生成的这一段原样拿出来、在 $appDir 未定义的情况下真实执行。
    // ------------------------------------------------------------------

    [Fact]
    public void Generated_Tls_Block_Loads_Compiled_Delegate_When_AppDir_Is_Undefined()
    {
        if (!OperatingSystem.IsWindows()) return;
        Directory.CreateDirectory(_root);
        var script = BuildScript(@"C:\app", @"C:\app\u\a.zip", @"C:\app\u\staging", @"C:\app\LanDocShare.exe",
            @"C:\app\u\update.log", @"C:\app\u\backup");
        const string begin = "# === updater-tls: begin ===";
        const string end = "# === updater-tls: end ===";
        var a = script.IndexOf(begin, StringComparison.Ordinal);
        var b = script.IndexOf(end, StringComparison.Ordinal);
        Assert.True(a >= 0 && b > a, "生成的脚本里找不到 updater-tls 段");

        // 故意不定义 $appDir（真实脚本里这段执行时它就是未定义的）
        var sp = Path.Combine(_root, "tls.ps1");
        var ps = "$ErrorActionPreference = 'Stop'\r\n" +
                 "$appDir = $null\r\n" +
                 script.Substring(a, b - a).Replace("\r\n", "\n").Replace("\n", "\r\n") +
                 "\r\n$cb = [System.Net.ServicePointManager]::ServerCertificateValidationCallback\r\n" +
                 "Write-Output ('TYPE=' + [bool]('LanDocUpdate.Cert' -as [type]))\r\n" +
                 "Write-Output ('ACCEPT=' + $cb.Invoke($null, $null, $null, [System.Net.Security.SslPolicyErrors]::None))\r\n";
        File.WriteAllText(sp, ps, new UTF8Encoding(true));

        var (code, output) = RunScript(sp);
        Assert.Equal(0, code);
        // 走了编译委托这条路（不是退回脚本块），且回调确实放行
        Assert.Contains("TYPE=True", output);
        Assert.Contains("ACCEPT=True", output);
    }
}
