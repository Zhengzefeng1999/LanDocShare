// 1.2.32：点「立即更新」后新版本启动成功却被回滚（2026-11-30，GPU 台式 41.41 实测连回滚 5 次）。
//
// 根因：第十轮 P0-5 让 /api/health 对回环来源也要管理令牌，而更新脚本的健康检查是从本机、不带令牌来问的
//      → 永远 403 {"error":"local request requires admin token"} → 永远判「新版本不健康」→ 回滚。
//      事件查看器没有任何错误，.landoc-ready 显示新版本已正常写出监听地址。
//
// 服务端那半（回环 + 不带令牌 → 最小应答）的测试在 Round10ApiTests.Health_FromLoopback_*。
// 这里固定脚本这半：新生成的更新脚本自己带令牌（双保险），且证书放行不再是会在工作线程上崩的脚本块。
// 真机端到端在 41.41 上做（单元测试无法伪造「脚本自己启动的那个进程的 pid」）。
using System.Reflection;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

public class UpdateHealthCheckTests
{
    private const string NewLine = "\r\n";   // 脚本模板是 CRLF

    private static string BuildScript(string appDir, string version = "9.9.9")
    {
        var m = typeof(UpdateService).GetMethod("BuildUpdaterScript",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        return (string)m.Invoke(null, [123456, Path.Combine(appDir, "u", "a.zip"), Path.Combine(appDir, "u", "staging"),
            appDir, Path.Combine(appDir, "LanDocShare.exe"), Path.Combine(appDir, "u", "update.log"), Path.Combine(appDir, "u", "backup"),
            version, (IReadOnlyList<int>)new List<int> { 18876 }, ""])!;
    }

    [Fact]
    public void GeneratedUpdater_HealthCheck_SendsAdminToken_And_CertCallback_IsCompiledDelegate()
    {
        var script = BuildScript(Path.Combine(Path.GetTempPath(), "landoc-health-test"));

        // 健康检查带令牌（主路径 + 回环探测两条都带）
        Assert.Contains("node_identity.json", script);
        Assert.Contains("$healthHeaders['X-LanDoc-Admin'] = $adminToken", script);

        // P2-9：ready 文件里的 url 必须是回环地址才允许携带令牌；非回环 → 探测不带令牌（必然 403 → 走回滚），绝不外发
        Assert.Contains("([Uri]$readyUrlStr).IsLoopback", script);
        Assert.Contains("if (-not $readyIsLoopback) { $readyHeaders = @{} }", script);
        Assert.Contains("/api/health') -Headers $readyHeaders", script);
        Assert.Contains("/api/health\" -Headers $healthHeaders", script);

        // 证书放行：编译委托是主路径，源码内联在脚本里（不从安装目录读文件、不依赖尚未赋值的变量）
        Assert.Contains("[LanDocUpdate.Cert]::Accept", script);
        Assert.Contains("Add-Type -TypeDefinition $certSrc", script);
        Assert.Contains("RemoteCertificateValidationCallback", script);
        Assert.DoesNotContain("updater-cert.cs", script);
        // 这段排在 $appDir 赋值之前，所以它的可执行语句里不能用到 $appDir（注释里提到不算）
        var tls = script.IndexOf("# === updater-tls: begin ===", StringComparison.Ordinal);
        var tlsEnd = script.IndexOf("# === updater-tls: end ===", StringComparison.Ordinal);
        Assert.True(tls >= 0 && tlsEnd > tls, "脚本里找不到 updater-tls 段");
        var codeLines = script.Substring(tls, tlsEnd - tls).Split('\n')
            .Select(l => l.TrimStart()).Where(l => l.Length > 0 && l[0] != '#');
        Assert.DoesNotContain(codeLines, l => l.Contains("$appDir"));
        // 真实执行见 UpdaterScriptTests.Generated_Tls_Block_Loads_Compiled_Delegate_When_AppDir_Is_Undefined
    }
}
