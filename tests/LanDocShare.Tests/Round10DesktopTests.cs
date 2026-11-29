using System.Reflection;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 第十轮 web 分支：桌面工作台 WebView2 导航 / 外开策略（WorkbenchNavigationPolicy）的纯逻辑单测。
/// tests 项目不引用 LanDocShare.Desktop（WinExe + WinForms + WebView2），也不改 csproj，
/// 因此这里从解决方案构建产物里反射加载 LanDocShare.dll，只调用不依赖 UI 类型的静态纯函数。
/// 跑法：先 dotnet build LanDocShare.sln（见分支说明），再 dotnet test --no-build。
/// </summary>
public class Round10DesktopTests
{
    private const string PolicyTypeName = "LanDocShare.Desktop.WorkbenchNavigationPolicy";

    private static Type LoadPolicyType()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "LanDocShare.sln")))
            dir = dir.Parent;
        Assert.True(dir is not null, "找不到解决方案根目录（LanDocShare.sln）");

#if DEBUG
        const string config = "Debug";
#else
        const string config = "Release";
#endif
        var dll = Path.Combine(dir!.FullName, "src", "LanDocShare.Desktop", "bin", config,
            "net8.0-windows10.0.19041.0", "LanDocShare.dll");
        Assert.True(File.Exists(dll), $"未找到桌面程序集 {dll}，请先 dotnet build LanDocShare.sln -c {config}");

        var asm = Assembly.LoadFrom(dll);
        var type = asm.GetType(PolicyTypeName, throwOnError: true);
        Assert.NotNull(type);
        return type!;
    }

    private static bool IsAllowedWorkbenchUri(string url, int port)
    {
        var type = LoadPolicyType();
        var mi = type.GetMethod("IsAllowedWorkbenchUri", BindingFlags.Public | BindingFlags.Static);
        Assert.NotNull(mi);
        Uri? uri = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u : null;
        return (bool)mi!.Invoke(null, new object?[] { uri, port })!;
    }

    private static (bool allowed, string? external) TryParseExternal(string? url)
    {
        var type = LoadPolicyType();
        var mi = type.GetMethod("TryParseAllowedExternalUri", BindingFlags.Public | BindingFlags.Static);
        Assert.NotNull(mi);
        var args = new object?[] { url, null };
        var ok = (bool)mi!.Invoke(null, args)!;
        return (ok, (args[1] as Uri)?.AbsoluteUri);
    }

    // ------------------------------------------------------------------
    // 工作台内导航：只放行 http://127.0.0.1:{port} 与 http://localhost:{port}
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("http://127.0.0.1:8766/")]
    [InlineData("http://127.0.0.1:8766/?admin_token=abc")]
    [InlineData("http://127.0.0.1:8766/index.html#/libraries")]
    [InlineData("http://localhost:8766/")]
    [InlineData("http://LOCALHOST:8766/x?y=1#z")]
    public void WorkbenchUri_Loopback_SamePort_IsAllowed(string url)
    {
        Assert.True(IsAllowedWorkbenchUri(url, 8766));
    }

    [Theory]
    [InlineData("http://127.0.0.1:8767/")]          // 其它端口（如登记中心 8767）
    [InlineData("http://127.0.0.1/")]               // 默认 80 端口
    [InlineData("http://localhost:8080/")]
    [InlineData("http://10.91.1.206:8766/")]        // 内网网卡 IP（E-1：非回环即非 Owner）
    [InlineData("https://127.0.0.1:8766/")]         // scheme 不同
    [InlineData("data:text/html,<script>alert(1)</script>")]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("about:blank")]
    [InlineData("javascript:alert(1)")]
    [InlineData("http://user:pw@127.0.0.1:8766/")]  // 带 userinfo
    [InlineData("http://127.0.0.1.evil.example:8766/")]
    [InlineData("http://evil.example:8766/")]
    [InlineData("http://127.0.0.2:8766/")]          // 非工作台主机（只认 127.0.0.1 / localhost）
    public void WorkbenchUri_OtherOrigins_AreRejected(string url)
    {
        Assert.False(IsAllowedWorkbenchUri(url, 8766));
    }

    [Fact]
    public void WorkbenchUri_Null_Or_InvalidPort_IsRejected()
    {
        Assert.False(IsAllowedWorkbenchUri("http://127.0.0.1:8766/", 0));
        Assert.False(IsAllowedWorkbenchUri("http://127.0.0.1:8766/", -1));
        Assert.False(IsAllowedWorkbenchUri("http://127.0.0.1:8766/", 70000));
        // 解析失败 → null uri
        var type = LoadPolicyType();
        var mi = type.GetMethod("IsAllowedWorkbenchUri", BindingFlags.Public | BindingFlags.Static)!;
        Assert.False((bool)mi.Invoke(null, new object?[] { null, 8766 })!);
    }

    [Fact]
    public void WorkbenchUri_DefaultPort_Matches_When_Workbench_Is_On_80()
    {
        Assert.True(IsAllowedWorkbenchUri("http://127.0.0.1/", 80));
        Assert.True(IsAllowedWorkbenchUri("http://127.0.0.1:80/", 80));
        Assert.False(IsAllowedWorkbenchUri("http://127.0.0.1:8080/", 80));
    }

    // ------------------------------------------------------------------
    // 外部打开：仅 http(s) + IP 字面量 / localhost，其它忽略；userinfo 剥掉
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("http://10.91.1.206:8766/")]
    [InlineData("https://10.91.1.206:8769/libraries")]
    [InlineData("http://localhost:8767/some/path?x=1#frag")]
    [InlineData("http://127.0.0.1:8766/")]
    [InlineData("http://[::1]:8766/")]
    [InlineData("https://[fe80::1]:8766/x")]
    public void ExternalUri_IpLiteral_Or_Localhost_IsAllowed(string url)
    {
        var (ok, external) = TryParseExternal(url);
        Assert.True(ok);
        Assert.Equal(new Uri(url).AbsoluteUri, external);
    }

    [Theory]
    [InlineData("http://evil.example:8766/")]          // 域名（含 DNS rebinding 面）
    [InlineData("https://registry.hospital.lan/")]     // 内网域名也不行：只认 IP 字面量
    [InlineData("ftp://10.91.1.206/")]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("data:text/html,<script>alert(1)</script>")]
    [InlineData("javascript:alert(1)")]
    [InlineData("about:blank")]
    [InlineData("ms-settings:privacy")]
    [InlineData("")]
    [InlineData("not a url")]
    public void ExternalUri_OtherSchemes_Or_Hosts_AreIgnored(string? url)
    {
        var (ok, external) = TryParseExternal(url);
        Assert.False(ok);
        Assert.Null(external);
    }

    [Fact]
    public void ExternalUri_Null_IsIgnored()
    {
        var (ok, external) = TryParseExternal(null);
        Assert.False(ok);
        Assert.Null(external);
    }

    [Fact]
    public void ExternalUri_LegacyIpv4Forms_Are_Normalized_To_DottedQuad()
    {
        // .NET Uri 会把十进制 / 十六进制等旧写法规范成点分十进制主机；交给系统浏览器的是规范化后的地址
        Assert.Equal("127.0.0.1", new Uri("http://2130706433/").Host);
        Assert.Equal(UriHostNameType.IPv4, new Uri("http://0x7f.0.0.1/").HostNameType);
        var (ok, external) = TryParseExternal("http://2130706433:8766/x");
        Assert.True(ok);
        Assert.Equal("http://127.0.0.1:8766/x", external);
    }

    [Fact]
    public void ExternalUri_UserInfo_IsRejected()
    {
        // http://10.91.1.206:8766/@evil.example/ 之类：userinfo 非空一律不开
        var (ok, _) = TryParseExternal("http://10.91.1.206:8766@evil.example/");
        Assert.False(ok);
        var (ok2, _) = TryParseExternal("http://user@10.91.1.206:8766/");
        Assert.False(ok2);
    }

    [Fact]
    public void ExternalUri_Normalization_Drops_Default_Port_Only()
    {
        var (ok, external) = TryParseExternal("https://10.91.1.206:443/x");
        Assert.True(ok);
        Assert.Equal("https://10.91.1.206/x", external);
        var (ok2, external2) = TryParseExternal("https://10.91.1.206:8769/x");
        Assert.True(ok2);
        Assert.Equal("https://10.91.1.206:8769/x", external2);
    }
}
