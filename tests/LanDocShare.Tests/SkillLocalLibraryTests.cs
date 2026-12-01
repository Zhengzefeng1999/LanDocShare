using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 2026-12-01 用户反馈：「别人装了这个 skill 之后，全是查我本人的库；他们自己设置的『本人可查』的库查不到了。」
///
/// 根因：skill 只查中心下发的名单，而「仅本机自用」的库从不向中心登记（DiscoveryAndFederation 只登记部门共享的库），
/// 所以同事自己的库永远查不到；而名单里能查到内容的只有少数部门共享库。
/// 修：skill 先把本机自己的库加进查询（读本机端口 + 管理令牌，回环 + 令牌 = 库主视角），再合并中心名单。
///
/// 这里用真实进程验证：起一个假的「本机 LanDocShare」（返回 dashboard）+ 临时 LANDOC_HOME / LANLIB_HOME，
/// 跑真正的 query.py libs --json。不碰真实的 %LOCALAPPDATA%。
/// </summary>
public sealed class SkillLocalLibraryTests : IDisposable
{
    private const char CR = (char)13;
    private const char LF = (char)10;

    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-skill-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly HttpListener _listener = new();
    private int _port;
    private bool _started;
    private Task? _loop;

    public SkillLocalLibraryTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        // 顺序很重要：先停监听（会让 GetContextAsync 抛出），再等接收循环自己收尾——
        // 否则这个异常会从线程池逸出，被 xUnit 记成别的测试失败（全量并行时偶发）
        _started = false;
        try { if (_listener.IsListening) _listener.Stop(); } catch { }
        try { _loop?.Wait(TimeSpan.FromSeconds(5)); } catch { }
        try { _loop?.Dispose(); } catch { }
        try { _listener.Close(); } catch { }
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static string RepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException(relative);
    }

    /// <summary>从输出里取出 JSON 部分：脚本可能先打印提示行（「中心走明文 HTTP」「中心不可达」之类）。</summary>
    private static JsonDocument ParseJson(string output)
    {
        var normalized = output.Replace(CR, LF);
        var lines = normalized.Split(LF);
        var start = Array.FindIndex(lines, l => l.TrimStart().StartsWith('{'));
        Assert.True(start >= 0, "输出里没有 JSON：" + LF + output);
        return JsonDocument.Parse(string.Join(LF.ToString(), lines[start..]));
    }

    /// <summary>假的「本机 LanDocShare」：/api/v2/admin/dashboard 返回两个库（一个部门共享、一个仅本机自用）。</summary>
    private void StartFakeNode()
    {
        for (var attempt = 0; attempt < 20; attempt++)
        {
            var port = Random.Shared.Next(20000, 60000);
            _listener.Prefixes.Clear();
            _listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            try
            {
                _listener.Start();
                _port = port;
                _started = true;
                break;
            }
            catch (HttpListenerException) { /* 端口占用，换一个 */ }
        }
        Assert.True(_started, "假的本机节点没能监听");
        _loop = Task.Run(async () =>
        {
            try
            {
            while (_started)
            {
                HttpListenerContext ctx;
                try { ctx = await _listener.GetContextAsync(); } catch { return; }
                _ = Task.Run(() =>
                {
                    try
                    {
                        var path = ctx.Request.Url!.AbsolutePath;
                        string body;
                        var status = 200;
                        if (path == "/api/v2/admin/dashboard")
                        {
                            if (ctx.Request.Headers["X-LanDoc-Admin"] != "test-local-token")
                            {
                                status = 403;
                                body = "{\"error\":\"forbidden\"}";
                            }
                            else
                            {
                                body = JsonSerializer.Serialize(new
                                {
                                    libraries = new object[]
                                    {
                                        new { profile = new { id = "kb1", name = "我的部门库", scope = "Department" }, progress = new { visibleDocs = 120 } },
                                        new { profile = new { id = "kb2", name = "我的私人笔记", scope = "LocalOnly" }, progress = new { visibleDocs = 7 } },
                                    }
                                });
                            }
                        }
                        else if (path == "/api/search")
                        {
                            body = "{\"results\":[]}";
                        }
                        else
                        {
                            status = 404;
                            body = "{}";
                        }
                        var bytes = Encoding.UTF8.GetBytes(body);
                        ctx.Response.StatusCode = status;
                        ctx.Response.ContentType = "application/json";
                        ctx.Response.ContentLength64 = bytes.Length;
                        ctx.Response.OutputStream.Write(bytes, 0, bytes.Length);
                        ctx.Response.Close();
                    }
                    catch { }
                });
            }
            }
            catch { }                                     // 停监听时的 ObjectDisposedException 之类：到此为止，不外逸
        });
    }

    private (int Code, string Stdout, string Stderr) RunQuery(string home, string lanlibHome, params string[] args)
    {
        var script = RepoFile(Path.Combine("skill", "lan-lib-search", "scripts", "query.py"));
        var psi = new ProcessStartInfo("python")
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(script)!,
            // Python 输出 UTF-8；.NET 读重定向输出默认用控制台代码页（本机是 GBK），中文会被解成乱码、JSON 就坏了
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add(script);
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["LANDOC_HOME"] = home;
        psi.Environment["LANLIB_HOME"] = lanlibHome;
        psi.Environment["LANLIB_REGISTRY"] = "http://127.0.0.1:1";   // 中心不可达：本次只验证本机库那部分
        psi.Environment["PYTHONIOENCODING"] = "utf-8";
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(60_000)) { try { p.Kill(true); } catch { } }
        return (p.HasExited ? p.ExitCode : -1, stdout.Result, stderr.Result);
    }

    private string WriteFakeLanDocHome()
    {
        var home = Directory.CreateDirectory(Path.Combine(_root, "LanDocShare")).FullName;
        File.WriteAllText(Path.Combine(home, "node_identity.json"),
            JsonSerializer.Serialize(new { DeviceId = "dev-test", LocalAdminToken = "test-local-token" }));
        File.WriteAllText(Path.Combine(home, "workspace.json"),
            JsonSerializer.Serialize(new { port = _port, ownerName = "测试本人" }));
        return home;
    }

    [Fact]
    public void Skill_Includes_This_Machines_Own_Libraries_Including_LocalOnly()
    {
        StartFakeNode();
        var home = WriteFakeLanDocHome();
        var lanlib = Directory.CreateDirectory(Path.Combine(_root, "lanlib")).FullName;

        var (code, output, _) = RunQuery(home, lanlib, "libs", "--json");
        Assert.Equal(0, code);

        using var doc = ParseJson(output);
        var libs = doc.RootElement.GetProperty("libraries").EnumerateArray().ToList();
        var mine = libs.Where(x => x.TryGetProperty("local", out var l) && l.ValueKind == JsonValueKind.True).ToList();
        Assert.Equal(2, mine.Count);                                             // 两个库都在（含仅本机自用）
        Assert.Contains(mine, x => x.GetProperty("lib_name").GetString() == "我的私人笔记");
        Assert.Contains(mine, x => x.GetProperty("scope").GetString() == "LocalOnly");
        Assert.All(mine, x => Assert.Equal("测试本人", x.GetProperty("name").GetString()));
        Assert.All(mine, x => Assert.Equal($"http://127.0.0.1:{_port}/", x.GetProperty("url").GetString()));
        // 本机库排在中心名单之前
        Assert.True(libs.Take(2).All(x => x.TryGetProperty("local", out var l) && l.ValueKind == JsonValueKind.True));
    }

    [Fact]
    public void Skill_Works_Unchanged_When_There_Is_No_LanDocShare_On_This_Machine()
    {
        // 没装程序的机器（没有 node_identity.json）：不该崩、不该报错，只是没有本机库
        var home = Directory.CreateDirectory(Path.Combine(_root, "no-lanocshare")).FullName;
        var lanlib = Directory.CreateDirectory(Path.Combine(_root, "lanlib2")).FullName;
        var (code, output, stderr) = RunQuery(home, lanlib, "libs", "--json");
        Assert.Equal(3, code);                                                     // 没有任何库：libs 返回 3
        Assert.DoesNotContain("Traceback", stderr);
        Assert.DoesNotContain("Traceback", output);
        using var doc = ParseJson(output);
        Assert.Empty(doc.RootElement.GetProperty("libraries").EnumerateArray());
    }

    [Fact]
    public void Skill_Never_Prints_The_Local_Admin_Token()
    {
        StartFakeNode();
        var home = WriteFakeLanDocHome();
        var lanlib = Directory.CreateDirectory(Path.Combine(_root, "lanlib3")).FullName;
        var (_, output, _) = RunQuery(home, lanlib, "libs", "--json");
        Assert.DoesNotContain("test-local-token", output);                          // 令牌只在内存里用，绝不打印/落盘
    }
}
