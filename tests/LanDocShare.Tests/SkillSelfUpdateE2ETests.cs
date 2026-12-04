// 端到端：真中心（BuildHubApp，127.0.0.1 随机端口）× 真 Python 客户端（仓库里的 skill/lan-lib-search/scripts/query.py）。
//
// 单元测试只能证明「中心这一侧自洽」或「脚本这一侧对着假中心自洽」；这个用例把两侧接起来，证明三件事：
//   ① 中心端点报的 skillVersion / skillDigest == 仓库源文件经 **Python 自己**算出来的值
//      ——即嵌入资源没有过期（build 落后于源文件时会在这里败露）、两端归一化规则逐字一致；
//   ② 用中心 /skill.zip 装出来的「旧版本」客户端能通过 selfupdate 升到中心版本，且 config.json 不被覆盖；
//   ③ 落后时检索结束后 stderr 有一行提醒（stdout 不掺东西），升上去之后 whoami 首行写明「已是最新」且不再提醒。
//
// 前提与 SkillLocalLibraryTests / LanDocRebuildTests 相同：PATH 里有 python。没有就直接返回。
// 全程只用回环地址与临时目录，不碰真实登记中心、真实 %LOCALAPPDATA% 与本机桌面端。
using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Xunit;

namespace LanDocShare.Tests;

public sealed class SkillSelfUpdateE2ETests : IDisposable
{
    private const string ReminderMark = "【Skill 版本提醒】";
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_skill_e2e_{Guid.NewGuid():N}");

    public SkillSelfUpdateE2ETests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    private static WorkspaceConfig Cfg() => new()
    {
        OwnerName = "超管甲",
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"], DeniedCidrs = [] }
    };

    private static string RepoFile(params string[] parts) =>
        Path.Combine(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..")), Path.Combine(parts));

    private static bool PythonAvailable()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("python")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                ArgumentList = { "--version" },
            });
            return p is not null && p.WaitForExit(15_000) && p.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception) { return false; }   // 没装 / 不在 PATH
        catch (InvalidOperationException) { return false; }
    }

    private sealed class HubHarness : IAsyncDisposable
    {
        public WebApplication App { get; private set; } = null!;
        public HttpClient Http { get; private set; } = null!;

        public static async Task<HubHarness> StartAsync(string root)
        {
            Directory.CreateDirectory(root);
            var h = new HubHarness();
            var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
            var store = new RegistryHubStore(Path.Combine(root, "hub"), identity, () => Cfg()) { SelfOwnerName = "超管甲" };
            store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", identity);
            h.App = RegistryHubServerHost.BuildHubApp(store, () => Cfg(), 0);
            await h.App.StartAsync();
            var port = new Uri(h.App.Urls.First()).Port;
            h.Http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}")
            };
            return h;
        }

        public async ValueTask DisposeAsync()
        {
            try { Http.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
        }
    }

    private sealed record PyRun(int Code, string Stdout, string Stderr);

    /// <summary>跑一次真实的 query.py：UTF-8 输入输出、独立的数据目录、不碰本机桌面端、强制开启版本检查。</summary>
    private static PyRun RunPython(string script, string home, string registry, params string[] args)
    {
        var psi = new ProcessStartInfo("python")
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(script)!,
            // Python 输出 UTF-8；.NET 读重定向输出默认用控制台代码页（本机是 GBK），中文会被解成乱码
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add(script);                        // python [选项] 脚本 参数…：脚本必须排在最前
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["PYTHONUTF8"] = "1";
        psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";              // 不往仓库的 skill 目录里留 __pycache__
        psi.Environment["PYTHONIOENCODING"] = "utf-8";
        psi.Environment["LANLIB_HOME"] = Path.Combine(home, "lanlib");
        psi.Environment["LANDOC_HOME"] = Path.Combine(home, "landoc");
        psi.Environment["LANLIB_NO_LOCAL"] = "1";                 // 不去找本机桌面端：只验证中心通道
        psi.Environment["LANLIB_REGISTRY"] = registry;
        psi.Environment["LANLIB_VERSION_CHECK"] = "1";            // 强制开启（不受 config / 其它环境变量影响）
        psi.Environment["LANLIB_NO_VERSION_CHECK"] = "";
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(60_000)) { try { p.Kill(true); } catch { } }
        return new PyRun(p.HasExited ? p.ExitCode : -1, stdout.Result, stderr.Result);
    }

    /// <summary>让 Python 自己导入仓库里的 query.py（只执行模块级定义，不跑 main），打印 SKILL_VERSION 与本机指纹。</summary>
    private static (string Version, string Digest) PythonFingerprintOf(string queryPy)
    {
        const string pyCode = "import importlib.util,sys\n"
                              + "s=importlib.util.spec_from_file_location('lanlib_probe',sys.argv[1])\n"
                              + "m=importlib.util.module_from_spec(s)\n"
                              + "s.loader.exec_module(m)\n"
                              + "print(m.SKILL_VERSION,m.local_skill_digest())\n";
        var psi = new ProcessStartInfo("python")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
        };
        psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";                  // 导入仓库里的 query.py 算指纹，不留 __pycache__
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(pyCode);
        psi.ArgumentList.Add(queryPy);
        using var p = Process.Start(psi)!;
        var pyOut = p.StandardOutput.ReadToEndAsync();
        var pyErr = p.StandardError.ReadToEndAsync();
        Assert.True(p.WaitForExit(60_000), "python 探测进程未结束");
        Assert.True(p.ExitCode == 0, $"python 探测失败（{p.ExitCode}）：{pyErr.Result}");
        var parts = pyOut.Result.Trim().Split(' ');
        Assert.Equal(2, parts.Length);
        return (parts[0], parts[1]);
    }

    private static string FirstLine(string text) => text.Split('\n').First().TrimEnd('\r');

    [Fact]
    public async Task Hub_Endpoint_Matches_Repo_Source_And_Old_Client_Self_Updates()
    {
        if (!PythonAvailable()) return;

        var repoQuery = RepoFile("skill", "lan-lib-search", "scripts", "query.py");
        Assert.True(File.Exists(repoQuery), $"仓库里找不到 {repoQuery}");
        var home = Path.Combine(_root, "home");
        Directory.CreateDirectory(home);

        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "hub"));
        var registry = hub.Http.BaseAddress!.ToString().TrimEnd('/');

        // ---- ① 端点 vs 仓库源文件（Python 自己算）----
        using var versionDoc = JsonDocument.Parse(await hub.Http.GetStringAsync("/api/v2/hub/skill/version"));
        var hubVersion = versionDoc.RootElement.GetProperty("skillVersion").GetString()!;
        var hubDigest = versionDoc.RootElement.GetProperty("skillDigest").GetString()!;
        Assert.Matches("^[0-9a-f]{64}$", hubDigest);

        var (repoVersion, repoDigest) = PythonFingerprintOf(repoQuery);
        Assert.Equal(hubVersion, repoVersion);      // 嵌入的版本 == 仓库源文件的版本（build 不落后于源文件）
        Assert.Equal(hubDigest, repoDigest);        // C# 归一化 + SHA-256 == Python 归一化 + SHA-256（逐字一致）

        // ---- 用中心 /skill.zip 装一份「客户端」----
        var zipBytes = await hub.Http.GetByteArrayAsync("/skill.zip");
        var skillsRoot = Path.Combine(_root, "skills");
        var installed = Path.Combine(skillsRoot, "lan-lib-search");
        var script = Path.Combine(installed, "scripts", "query.py");
        byte[]? zipQueryPy = null;
        using (var archive = new ZipArchive(new MemoryStream(zipBytes)))
        {
            foreach (var entry in archive.Entries)
            {
                if (!entry.FullName.StartsWith("lan-lib-search/", StringComparison.Ordinal) || entry.Name.Length == 0) continue;
                var target = Path.Combine(skillsRoot, entry.FullName.Replace('/', Path.DirectorySeparatorChar));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                using var es = entry.Open();
                using var buf = new MemoryStream();
                es.CopyTo(buf);
                if (entry.FullName == "lan-lib-search/scripts/query.py") zipQueryPy = buf.ToArray();
                File.WriteAllBytes(target, buf.ToArray());       // 含 zip 里带的 config.json，下一步会被本机配置换掉
            }
        }
        Assert.NotNull(zipQueryPy);
        Assert.Equal(zipQueryPy, File.ReadAllBytes(script));

        // 本机自己的配置（带一个只有本机才有的字段）：selfupdate 绝不能覆盖它
        var localConfig = "{\"registry\": \"" + registry + "\", \"note\": \"keep-me\"}";
        var configPath = Path.Combine(installed, "scripts", "config.json");
        File.WriteAllText(configPath, localConfig);

        void SetInstalledVersion(string version)
        {
            var text = File.ReadAllText(script);
            var changed = Regex.Replace(text, "(?m)^SKILL_VERSION\\s*=\\s*\"[^\"]+\"",
                "SKILL_VERSION = \"" + version + "\"", RegexOptions.None, TimeSpan.FromSeconds(5));
            Assert.NotEqual(text, changed);
            File.WriteAllText(script, changed, new UTF8Encoding(false));
        }

        // ---- ③ 落后：whoami 首行写明「落后」；检索结束后 stderr 一行提醒、stdout 不掺 ----
        SetInstalledVersion("0.9");
        var whoOld = RunPython(script, home, registry, "whoami");
        Assert.True(whoOld.Code == 0, whoOld.Stderr);
        Assert.Contains("v0.9", FirstLine(whoOld.Stdout));
        Assert.Contains("落后", FirstLine(whoOld.Stdout));
        Assert.Contains("v" + hubVersion, FirstLine(whoOld.Stdout));

        var searchOld = RunPython(script, home, registry, "search", "马斯京根");
        Assert.DoesNotContain(ReminderMark, searchOld.Stdout);
        Assert.Contains(ReminderMark, searchOld.Stderr);
        Assert.Contains("落后于中心", searchOld.Stderr);
        Assert.Contains("selfupdate", searchOld.Stderr);

        // ---- ② selfupdate：--check 不写文件；正式更新后与中心包逐字节一致、config.json 原样 ----
        var before = File.ReadAllBytes(script);
        var check = RunPython(script, home, registry, "selfupdate", "--check");
        Assert.True(check.Code == 0, check.Stderr);
        Assert.Contains("将更新", check.Stdout);
        Assert.Equal(before, File.ReadAllBytes(script));

        var update = RunPython(script, home, registry, "selfupdate");
        Assert.True(update.Code == 0, update.Stderr);
        Assert.Contains("已更新", update.Stdout);
        Assert.Contains("v0.9 → v" + hubVersion, update.Stdout);
        Assert.Equal(zipQueryPy, File.ReadAllBytes(script));
        Assert.Equal(localConfig, File.ReadAllText(configPath));

        // 升上去之后：whoami 首行「已是最新」，检索不再提醒
        var whoNew = RunPython(script, home, registry, "whoami");
        Assert.True(whoNew.Code == 0, whoNew.Stderr);
        Assert.Contains("已是最新", FirstLine(whoNew.Stdout));
        var searchNew = RunPython(script, home, registry, "search", "马斯京根");
        Assert.DoesNotContain(ReminderMark, searchNew.Stderr);
        Assert.DoesNotContain(ReminderMark, searchNew.Stdout);

        // ---- 降级保护：本机比中心新 → 拒绝；--force 才覆盖 ----
        SetInstalledVersion("9.9");
        var downgrade = RunPython(script, home, registry, "selfupdate");
        Assert.Equal(4, downgrade.Code);
        Assert.Contains("--force", downgrade.Stderr);
        Assert.Contains("SKILL_VERSION = \"9.9\"", File.ReadAllText(script));
        var forced = RunPython(script, home, registry, "selfupdate", "--force");
        Assert.True(forced.Code == 0, forced.Stderr);
        Assert.Equal(zipQueryPy, File.ReadAllBytes(script));
    }
}
