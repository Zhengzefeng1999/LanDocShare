using LanDocShare.Core.Models;
using LanDocShare.Core.Security;

namespace LanDocShare.Server;

/// <summary>
/// 本机 → 登记中心 的请求签名（复审第十轮 A-3）。
/// 中心版本 ≥ 1.2.26 时用 v2 签名（nonce + 目标主机 + 请求体哈希）：签名搬到别的中心、或在时间窗内改包重放都验不过；
/// 中心版本未知（还没心跳过）或过老时用旧格式（老中心只认 METHOD|path|device|ts）。
/// </summary>
internal static class HubRequestSigning
{
    /// <summary>第一个支持 v2 请求签名的中心版本。</summary>
    public const string FirstV2HubVersion = "1.2.26";

    public static bool HubSupportsV2(string? hubVersion)
        => !string.IsNullOrWhiteSpace(hubVersion) && SemVerHelper.Compare(hubVersion, FirstV2HubVersion) >= 0;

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
        if (!v2 || string.IsNullOrWhiteSpace(hubBaseUrl))
            return identity.SignOutboundHeaders(method, pathAndQuery, ownerName);
        return identity.SignOutboundHeaders(
            method,
            pathAndQuery,
            ownerName,
            AuthorityOf(hubBaseUrl),
            string.IsNullOrEmpty(bodyText) ? null : NodeIdentityStore.Sha256Hex(bodyText));
    }
}
