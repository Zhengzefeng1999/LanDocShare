namespace LanDocShare.Desktop;

/// <summary>
/// 工作台 WebView2 的导航 / 外开策略（复审第十轮 E-5）。
/// 纯函数、不依赖 WinForms/WebView2 类型，便于单元测试（tests 通过反射加载本程序集）。
/// </summary>
public static class WorkbenchNavigationPolicy
{
    /// <summary>
    /// 只允许在工作台 WebView2 内导航到本机管理工作台自身：
    /// http://127.0.0.1:{port} 或 http://localhost:{port}（同一端口，路径/查询不限）。
    /// 其它 scheme（https/data/file/about/javascript）、其它主机、其它端口一律拒绝。
    /// </summary>
    public static bool IsAllowedWorkbenchUri(Uri? uri, int port)
    {
        if (uri is null || !uri.IsAbsoluteUri) return false;
        if (port <= 0 || port > 65535) return false;
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)) return false;
        if (uri.Port != port) return false;
        if (!string.IsNullOrEmpty(uri.UserInfo)) return false;
        return IsLoopbackHost(uri.Host);
    }

    /// <summary>
    /// 页面内 target="_blank" / window.open 的目标：仅当它是 http(s) 且主机是 IP 字面量或 localhost 时，
    /// 才交给系统默认浏览器打开（带地址栏，不会被 WebView2 无地址栏弹窗伪装）。
    /// </summary>
    public static bool IsAllowedExternalUri(Uri? uri)
        => TryNormalizeExternalUri(uri, out _);

    /// <summary>
    /// 与 <see cref="IsAllowedExternalUri"/> 相同判定，并给出实际要交给系统浏览器的规范化绝对地址
    /// （去掉 userinfo；fragment 保留）。返回 false 时调用方应直接忽略该请求。
    /// </summary>
    public static bool TryNormalizeExternalUri(Uri? uri, out Uri? external)
    {
        external = null;
        if (uri is null || !uri.IsAbsoluteUri) return false;
        var scheme = uri.Scheme;
        if (!string.Equals(scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.IsNullOrEmpty(uri.UserInfo)) return false;
        // 主机必须是 IP 字面量（Uri 已把 2130706433 / 0x7f.0.0.1 之类的旧写法规范成点分十进制）或 localhost；域名一律不开
        if (!IsLoopbackHost(uri.Host) && !IsIpLiteral(uri)) return false;

        var builder = new UriBuilder(uri)
        {
            // 显式清空 userinfo；UriBuilder 会按 scheme 规范化默认端口
            UserName = "",
            Password = "",
        };
        external = builder.Uri;
        return true;
    }

    /// <summary>从字符串解析（NavigationStarting / NewWindowRequested 给的是字符串），解析失败视为不允许。</summary>
    public static bool TryParseAllowedExternalUri(string? url, out Uri? external)
    {
        external = null;
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        return TryNormalizeExternalUri(uri, out external);
    }

    private static bool IsLoopbackHost(string host)
        => string.Equals(host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
           string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase);

    private static bool IsIpLiteral(Uri uri)
        => uri.HostNameType == UriHostNameType.IPv4 || uri.HostNameType == UriHostNameType.IPv6;
}
