using LanDocShare.Core.Models;
using LanDocShare.Core.Security;

namespace LanDocShare.Server;

/// <summary>
/// 本机 → 登记中心 的请求签名（复审第十轮 A-3）。
/// 中心版本 ≥ 1.2.26 时用 v2 签名（nonce + 目标主机 + 请求体哈希）：签名搬到别的中心、或在时间窗内改包重放都验不过；
/// 中心版本未知（还没心跳过）或过老时用旧格式（老中心只认 METHOD|path|device|ts）。
///
/// P1-4：<c>/api/v2/hub/*</c> 与 <c>/api/v2/auth/*</c> 这些**本身就只存在于 1.2.26+ 中心**的端点上，
/// 无论 HubVersion 是否已填，一律直接发 v2 签名。以前要等第一次心跳把 HubVersion 填上，
/// 冷启动后的第一次登录/刷新会退化成旧格式（不绑定请求体哈希）发出去，正中「改包重放」的空子。
/// </summary>
internal static class HubRequestSigning
{
    /// <summary>第一个支持 v2 请求签名的中心版本。</summary>
    public const string FirstV2HubVersion = "1.2.26";

    public static bool HubSupportsV2(string? hubVersion)
        => !string.IsNullOrWhiteSpace(hubVersion) && SemVerHelper.Compare(hubVersion, FirstV2HubVersion) >= 0;

    /// <summary>该路径是否属于「只有 v2 中心才有的端点」——这类请求无条件用 v2 签名。</summary>
    public static bool IsV2OnlyPath(string? pathAndQuery)
    {
        var p = (pathAndQuery ?? "").Trim();
        if (p.Length == 0) return false;
        var q = p.IndexOf('?');
        if (q >= 0) p = p[..q];
        return p.StartsWith("/api/v2/hub/", StringComparison.OrdinalIgnoreCase) ||
               p.Equals("/api/v2/hub", StringComparison.OrdinalIgnoreCase) ||
               p.StartsWith("/api/v2/auth/", StringComparison.OrdinalIgnoreCase) ||
               p.Equals("/api/v2/auth", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>中心地址的 host:port（小写；Uri 会把默认端口 80/443 省略，中心侧比对时同样省略）。</summary>
    public static string AuthorityOf(string? hubBaseUrl)
    {
        if (string.IsNullOrWhiteSpace(hubBaseUrl)) return "";
        return Uri.TryCreate(hubBaseUrl.Trim().TrimEnd('/') + "/", UriKind.Absolute, out var u)
            ? u.Authority.ToLowerInvariant()
            : "";
    }

    /// <summary>
    /// 给发往中心的请求签名。v2 时把「打给谁」（中心地址）与请求体哈希一并签进去；bodyText 为空表示没有请求体（GET）。
    /// </summary>
    public static Dictionary<string, string> Sign(
        NodeIdentityStore identity,
        bool v2,
        string method,
        string pathAndQuery,
        string ownerName,
        string? hubBaseUrl,
        string? bodyText = null)
    {
        // P1-4：v2 专属端点不看 HubVersion，直接发 v2
        var useV2 = v2 || IsV2OnlyPath(pathAndQuery);
        if (!useV2 || string.IsNullOrWhiteSpace(hubBaseUrl))
            return identity.SignOutboundHeaders(method, pathAndQuery, ownerName);
        return identity.SignOutboundHeaders(
            method,
            pathAndQuery,
            ownerName,
            AuthorityOf(hubBaseUrl),
            string.IsNullOrEmpty(bodyText) ? null : NodeIdentityStore.Sha256Hex(bodyText));
    }
}
