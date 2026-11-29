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
}
