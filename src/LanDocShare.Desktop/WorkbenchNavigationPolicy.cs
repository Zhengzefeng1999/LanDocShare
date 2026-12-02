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
        // P2-10：IP 字面量只放行私网 / 回环。以前任意 IP 字面量都放行，
        // 意味着页面里一个 <a target="_blank" href="https://1.2.3.4/"> 就能把用户带到任意外网主机
        // （IP 字面量常被用来绕过域名黑名单、且拿不到证书告警里的域名提示）。
        if (!IsLoopbackHost(uri.Host) && !IsPrivateOrLinkLocalIp(uri.Host)) return false;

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

    /// <summary>
    /// P3-5：工作台内嵌 iframe / frame 的目标白名单。
    /// 只允许「本机回环 http(s) 页面」和「向本机发请求数据回包」两种形态：
    ///   · about:blank / about:srcdoc（WebView2 内部导航用，ours 之外的外部 iframe 不可能伪造）；
    ///   · blob: / data: 也拒绝（data: 可携带任意 HTML，能被拿来伪装本机页面）。
    /// 其余一律拒绝 → 页面无法把任意内网/外网站点嵌成镜像面来诱导点击。
    /// </summary>
    public static bool IsAllowedTrustedFrameUri(Uri? uri)
    {
        if (uri is null || !uri.IsAbsoluteUri) return false;
        if (string.Equals(uri.Scheme, "about", StringComparison.OrdinalIgnoreCase))
            return string.Equals(uri.AbsolutePath.Trim('/'), "blank", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(uri.AbsolutePath.Trim('/'), "srcdoc", StringComparison.OrdinalIgnoreCase);
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.IsNullOrEmpty(uri.UserInfo)) return false;
        return IsLoopbackHost(uri.Host);
    }

    private static bool IsLoopbackHost(string host)
        => string.Equals(host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
           string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase);

    private static bool IsIpLiteral(Uri uri)
        => uri.HostNameType == UriHostNameType.IPv4 || uri.HostNameType == UriHostNameType.IPv6;

    /// <summary>
    /// P2-10：私网 / 回环 / 链路本地地址判定。
    /// A 类 10/8、B 类 172.16/12 与 169.254/16、C 类 192.168/16、以及 IPv6 的 ::1 / fc00::/7 / fe80::/10。
    /// 解析失败一律返回 false（宁可不开）。
    /// </summary>
    public static bool IsPrivateOrLinkLocalIp(string host)
    {
        if (!System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var ip)) return false;
        if (System.Net.IPAddress.IsLoopback(ip)) return true;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

        var b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            if (b[0] == 10) return true;                                        // 10.0.0.0/8
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;            // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return true;                         // 192.168.0.0/16
            if (b[0] == 169 && b[1] == 254) return true;                         // 169.254.0.0/16（链路本地）
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;           // 100.64.0.0/10（CGNAT/Tailscale）
            return false;
        }
        if (ip.Equals(System.Net.IPAddress.IPv6Loopback)) return true;
        if (ip.IsIPv6LinkLocal) return true;                                     // fe80::/10
        return b.Length == 16 && (b[0] & 0xFE) == 0xFC;                          // fc00::/7（唯一本地地址）
    }
}
