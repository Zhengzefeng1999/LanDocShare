using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;

namespace LanDocShare.Core.Security;

public sealed class NodeIdentityStore
{
    public string DeviceId { get; set; } = "";
    public string PublicKeyPem { get; set; } = "";
    public string PrivateKeyPem { get; set; } = "";
    public string LocalAdminToken { get; set; } = "";

    public static NodeIdentityStore LoadOrCreate(string? dir = null)
    {
        var baseDir = dir ?? WorkspaceConfig.DefaultAppDataDir();
        Directory.CreateDirectory(baseDir);
        var path = Path.Combine(baseDir, "node_identity.json");
        if (File.Exists(path))
        {
            try
            {
                var existing = JsonSerializer.Deserialize<NodeIdentityStore>(File.ReadAllText(path));
                if (existing is not null && !string.IsNullOrWhiteSpace(existing.PrivateKeyPem) && !string.IsNullOrWhiteSpace(existing.DeviceId))
                {
                    if (string.IsNullOrWhiteSpace(existing.LocalAdminToken))
                        existing.LocalAdminToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
                    return existing;
                }
            }
            catch { }
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubPem = ecdsa.ExportSubjectPublicKeyInfoPem();
        var privPem = ecdsa.ExportPkcs8PrivateKeyPem();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(pubPem));
        var created = new NodeIdentityStore
        {
            DeviceId = "dev-" + Convert.ToHexString(hash)[..16].ToLowerInvariant(),
            PublicKeyPem = pubPem,
            PrivateKeyPem = privPem,
            LocalAdminToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant()
        };
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(created, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, path, overwrite: true);
        return created;
    }

    /// <summary>
    /// 给出站请求签名。不带 targetHost/bodySha256 时是旧格式 METHOD|path|device|ts（老服务端只认这个）；
    /// 带了任一参数则用带 nonce 的 v2 格式，把「打给谁」「请求体哈希」也签进去，防止签名被搬到别的库重放。
    /// </summary>
    public Dictionary<string, string> SignOutboundHeaders(
        string method,
        string pathAndQuery,
        string ownerName,
        string? targetHost = null,
        string? bodySha256 = null)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var extended = !string.IsNullOrWhiteSpace(targetHost) || !string.IsNullOrWhiteSpace(bodySha256);
        var nonce = extended ? Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant() : "";
        var target = (targetHost ?? "").Trim().ToLowerInvariant();
        var bodySha = string.IsNullOrWhiteSpace(bodySha256) ? "" : bodySha256.Trim().ToLowerInvariant();
        var canonical = extended
            ? $"landoc-req2|{method.ToUpperInvariant()}|{pathAndQuery}|{DeviceId}|{ts}|{nonce}|{target}|{bodySha}"
            : $"{method.ToUpperInvariant()}|{pathAndQuery}|{DeviceId}|{ts}";
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var sig = ecdsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256);
        var headers = new Dictionary<string, string>
        {
            ["X-LanDoc-Device"] = DeviceId,
            ["X-LanDoc-PubKey"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(PublicKeyPem)),
            ["X-LanDoc-Owner"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(ownerName ?? "")),
            ["X-LanDoc-Ts"] = ts,
            ["X-LanDoc-Sig"] = Convert.ToBase64String(sig)
        };
        if (extended)
        {
            headers["X-LanDoc-Nonce"] = nonce;
            headers["X-LanDoc-Target"] = target;
        }
        return headers;
    }

    private static readonly ConcurrentDictionary<string, long> _seenRequests = new();

    /// <summary>
    /// 重放防护：同一 (设备, 签名) 在窗口内第二次出现返回 false。进程内有界缓存，中心与库端共用。
    /// 签名本身受时间窗约束，所以缓存条目过期后即使还在也不会误伤合法请求。
    /// </summary>
    public static bool TryConsumeSeenRequest(string? deviceId, string? signature, TimeSpan? window = null)
    {
        if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(signature)) return true;
        var now = DateTimeOffset.UtcNow.UtcTicks;
        var expireAt = now + (window ?? TimeSpan.FromMinutes(6)).Ticks;
        if (_seenRequests.Count > 20_000)
        {
            foreach (var kv in _seenRequests)
                if (kv.Value < now) _seenRequests.TryRemove(kv.Key, out _);
            if (_seenRequests.Count > 200_000) _seenRequests.Clear();
        }
        return _seenRequests.TryAdd(Sha256Hex(deviceId + "|" + signature), expireAt);
    }

    public string SignAnchorChallenge(string nonce)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var bytes = Encoding.UTF8.GetBytes($"landoc-hub-anchor|{DeviceId}|{nonce}");
        return Convert.ToBase64String(ecdsa.SignData(bytes, HashAlgorithmName.SHA256));
    }

    public static bool VerifyAnchorSignature(string publicKeyPem, string hubDeviceId, string nonce, string signatureBase64)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            var bytes = Encoding.UTF8.GetBytes($"landoc-hub-anchor|{hubDeviceId}|{nonce}");
            var sig = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(bytes, sig, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    public string SignAccountSession(string username, UserRole role, string deviceId, string issuedAt, string expiresAt)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var bytes = Encoding.UTF8.GetBytes($"landoc-acct|{username.Trim()}|{role}|{deviceId.Trim()}|{issuedAt.Trim()}|{expiresAt.Trim()}");
        return Convert.ToBase64String(ecdsa.SignData(bytes, HashAlgorithmName.SHA256));
    }

    public static bool VerifyAccountSession(UserAccountSession? session, string deviceId, string? pinnedHubPublicKeyPem)
    {
        if (session is null ||
            string.IsNullOrWhiteSpace(pinnedHubPublicKeyPem) ||
            string.IsNullOrWhiteSpace(session.Username) ||
            string.IsNullOrWhiteSpace(session.IssuedAt) ||
            string.IsNullOrWhiteSpace(session.ExpiresAt) ||
            string.IsNullOrWhiteSpace(session.Signature))
            return false;

        if (!DateTimeOffset.TryParse(session.ExpiresAt, out var expiresAt) || expiresAt <= DateTimeOffset.UtcNow)
            return false;

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(pinnedHubPublicKeyPem.Trim());
            var bytes = Encoding.UTF8.GetBytes($"landoc-acct|{session.Username.Trim()}|{session.Role}|{deviceId.Trim()}|{session.IssuedAt.Trim()}|{session.ExpiresAt.Trim()}");
            var sig = Convert.FromBase64String(session.Signature);
            return ecdsa.VerifyData(bytes, sig, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    public Dictionary<string, string> SignSyncPayload(string method, string path, string bodyJson, string nonce)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var bodySha = Sha256Hex(bodyJson ?? "");
        var canonical = $"landoc-sync|{method.ToUpperInvariant()}|{path}|{DeviceId}|{ts}|{nonce}|{bodySha}";
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var sig = ecdsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256);
        return new Dictionary<string, string>
        {
            ["X-LanDoc-Device"] = DeviceId,
            ["X-LanDoc-Ts"] = ts,
            ["X-LanDoc-Nonce"] = nonce,
            ["X-LanDoc-Body-Sha256"] = bodySha,
            ["X-LanDoc-Sig"] = Convert.ToBase64String(sig)
        };
    }

    public static bool VerifySyncPayload(
        string publicKeyPem,
        string method,
        string path,
        string bodyJson,
        string deviceId,
        string tsText,
        string nonce,
        string bodyShaHeader,
        string signatureBase64,
        int maxSkewSeconds = 300)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem) ||
            string.IsNullOrWhiteSpace(deviceId) ||
            string.IsNullOrWhiteSpace(nonce) ||
            string.IsNullOrWhiteSpace(bodyShaHeader) ||
            string.IsNullOrWhiteSpace(signatureBase64))
            return false;

        try
        {
            if (!long.TryParse(tsText, out var ts)) return false;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (Math.Abs(now - ts) > maxSkewSeconds) return false;
            if (!string.Equals(Sha256Hex(bodyJson ?? ""), bodyShaHeader.Trim(), StringComparison.OrdinalIgnoreCase))
                return false;

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem.Trim());
            var canonical = $"landoc-sync|{method.ToUpperInvariant()}|{path}|{deviceId.Trim()}|{tsText.Trim()}|{nonce.Trim()}|{bodyShaHeader.Trim()}";
            var sig = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), sig, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    public static bool VerifyRequestSignature(
        string publicKeyPem,
        string method,
        string pathAndQuery,
        string deviceId,
        string tsText,
        string signatureBase64,
        int maxSkewSeconds = 300,
        string? nonce = null,
        string? targetHost = null,
        string? bodySha256 = null)
    {
        try
        {
            if (!long.TryParse(tsText, out var ts)) return false;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (Math.Abs(now - ts) > maxSkewSeconds) return false;

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            var sig = Convert.FromBase64String(signatureBase64);
            // 带 nonce 的是 v2 格式（绑定目标主机与请求体哈希）；否则是旧格式，兼容老客户端。
            var canonical = string.IsNullOrWhiteSpace(nonce)
                ? $"{method.ToUpperInvariant()}|{pathAndQuery}|{deviceId}|{tsText}"
                : $"landoc-req2|{method.ToUpperInvariant()}|{pathAndQuery}|{deviceId}|{tsText}|{nonce.Trim()}|{(targetHost ?? "").Trim().ToLowerInvariant()}|{(string.IsNullOrWhiteSpace(bodySha256) ? "" : bodySha256.Trim().ToLowerInvariant())}";
            return ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), sig, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    public static string Sha256Hex(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>更新清单规范串。flavor（发布形态，如 fx-dependent / self-contained）非空时才追加，旧清单串不变，新旧互认。</summary>
    private static string ReleaseCanonical(string version, string sha256, long size, string? flavor)
        => $"landoc-release|{version.Trim()}|{sha256.Trim().ToLowerInvariant()}|{size}"
           + (string.IsNullOrWhiteSpace(flavor) ? "" : $"|{flavor.Trim().ToLowerInvariant()}");

    /// <summary>flavor 只允许小写字母、数字、连字符，避免分隔符歧义。</summary>
    public static bool IsValidReleaseFlavor(string? flavor)
        => string.IsNullOrWhiteSpace(flavor) || System.Text.RegularExpressions.Regex.IsMatch(flavor.Trim(), "^[a-z0-9-]{1,32}$");

    public string SignReleaseManifest(string version, string sha256, long size, string flavor = "")
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var canonical = ReleaseCanonical(version, sha256, size, flavor);
        var bytes = Encoding.UTF8.GetBytes(canonical);
        return Convert.ToBase64String(ecdsa.SignData(bytes, HashAlgorithmName.SHA256));
    }

    /// <summary>公钥指纹 = SHA-256(DER SubjectPublicKeyInfo) 十六进制小写。用于诊断/轮换。</summary>
    public static string PublicKeyFingerprint(string? publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem)) return "";
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem.Trim());
            return Convert.ToHexString(SHA256.HashData(ecdsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
        }
        catch
        {
            return "";
        }
    }

    public static bool VerifyReleaseManifest(string? publicKeyPem, string version, string sha256, long size, string signatureBase64, string flavor = "")
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem) || string.IsNullOrWhiteSpace(version) ||
            string.IsNullOrWhiteSpace(sha256) || size <= 0 || string.IsNullOrWhiteSpace(signatureBase64))
            return false;
        if (!IsValidReleaseFlavor(flavor)) return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem.Trim());
            var canonical = ReleaseCanonical(version, sha256, size, flavor);
            var bytes = Encoding.UTF8.GetBytes(canonical);
            var sig = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(bytes, sig, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    public string SignDepartmentRoster(string department, long rosterVersion, string membersJson)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var canonical = $"landoc-dept-roster|{department.Trim()}|{rosterVersion}|{Sha256Hex(membersJson ?? "[]")}";
        var bytes = Encoding.UTF8.GetBytes(canonical);
        return Convert.ToBase64String(ecdsa.SignData(bytes, HashAlgorithmName.SHA256));
    }

    public static bool VerifyDepartmentRoster(string? publicKeyPem, string department, long rosterVersion, string membersJson, string signatureBase64)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem) || string.IsNullOrWhiteSpace(signatureBase64))
            return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem.Trim());
            var canonical = $"landoc-dept-roster|{department.Trim()}|{rosterVersion}|{Sha256Hex(membersJson ?? "[]")}";
            var bytes = Encoding.UTF8.GetBytes(canonical);
            var sig = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(bytes, sig, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }
}

public sealed record FenceStatus(
    bool IsAllowedToShare,
    string ConnectionKind, // "WiredIntranet" | "OfficeWiFi" | "HomeOrExternalBlocked" | "Offline" | "FenceDisabled"
    string ActiveIp,
    string AdapterName,
    string Reason,
    DateTime CheckedAt);

/// <summary>
/// 强制单位内网运行围栏：识别家用网络/手机热点并 0 秒熔断对外共享服务
/// </summary>
public sealed class IntranetFenceService : IDisposable
{
    private readonly Func<WorkspaceConfig> _getConfig;
    private readonly Func<bool> _isSuperAdmin;
    private readonly Func<IReadOnlyList<AdapterAddressInfo>> _getAdapters;
    private HttpClient _http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(2.0), maxConnectionsPerServer: 4);
    private string _httpPinnedFor = "";
    private readonly object _httpLock = new();
    private FenceStatus _current = new(false, "Offline", "127.0.0.1", "", "正在检测网络环境…", DateTime.Now);
    private readonly object _lock = new();
    private string _lastAnchorVerifiedIp = "";
    private DateTimeOffset _lastAnchorVerifiedUtc = DateTimeOffset.MinValue;
    private static readonly TimeSpan AnchorGraceWindow = TimeSpan.FromMinutes(5);

    public event Action<FenceStatus>? StatusChanged;

    public IntranetFenceService(
        Func<WorkspaceConfig> getConfig,
        Func<bool>? isSuperAdmin = null,
        Func<IReadOnlyList<AdapterAddressInfo>>? getAdapters = null)
    {
        _getConfig = getConfig;
        _isSuperAdmin = isSuperAdmin ?? (() => true);
        _getAdapters = getAdapters ?? NetworkUtils.GetActiveIPv4Adapters;
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged += OnAvailabilityChanged;
        RefreshNow();
    }

    /// <summary>取当前应使用的 HttpClient：中心切到 HTTPS 自签名时按预置指纹校验。</summary>
    private HttpClient GetHttp()
    {
        var pinned = NetworkUtils.NormalizeThumbprint(_getConfig().Fence.PinnedHubCertSha256);
        lock (_httpLock)
        {
            if (string.Equals(_httpPinnedFor, pinned, StringComparison.Ordinal)) return _http;
            _http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(2.0), maxConnectionsPerServer: 4,
                allowAutoRedirect: true, pinnedCertSha256: pinned);
            _httpPinnedFor = pinned;
            return _http;
        }
    }

    public FenceStatus Current
    {
        get { lock (_lock) return _current; }
    }

    private void OnNetworkChanged(object? sender, EventArgs e) => _ = Task.Run(RefreshNow);
    private void OnAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => _ = Task.Run(RefreshNow);

    public FenceStatus RefreshNow()
    {
        var cfg = _getConfig();
        var fence = cfg.Fence;
        bool isSuper = _isSuperAdmin();
        bool effectiveEnforce = !isSuper || fence.EnforceIntranetOnly;
        bool effectiveRequireAnchor = (!isSuper && !string.IsNullOrWhiteSpace(cfg.RegistryUrl)) || fence.RequireAnchorProbe;
        var adapters = _getAdapters().Where(a => !a.IsVirtual).ToList();

        FenceStatus next;
        if (!effectiveEnforce)
        {
            var ip = adapters.FirstOrDefault().Ip ?? "127.0.0.1";
            next = new FenceStatus(true, "FenceDisabled", ip, adapters.FirstOrDefault().AdapterName ?? "", "内网强制围栏已关闭（仅测试使用）", DateTime.Now);
        }
        else if (adapters.Count == 0)
        {
            lock (_lock) _lastAnchorVerifiedIp = "";
            next = new FenceStatus(false, "Offline", "127.0.0.1", "", "未检测到物理内网连接，对外共享已锁定（仅本机可检索）", DateTime.Now);
        }
        else
        {
            // 查找符合单位允许内网网段且未命中黑名单的物理网卡
            var matched = adapters.FirstOrDefault(a =>
                !NetworkUtils.IpMatchesCidrs(a.Ip, fence.DeniedCidrs) &&
                NetworkUtils.IpMatchesCidrs(a.Ip, fence.AllowedIntranetCidrs));

            if (string.IsNullOrEmpty(matched.Ip))
            {
                lock (_lock) _lastAnchorVerifiedIp = "";
                var first = adapters[0];
                var homeHint = NetworkUtils.IsTypicalHomeOrHotspotIp(first.Ip)
                    ? $"检测到家庭路由器/个人热点网段（{first.Ip}）"
                    : $"当前网络（{first.Ip}）不在单位允许的内网网段内";
                next = new FenceStatus(
                    false,
                    "HomeOrExternalBlocked",
                    first.Ip,
                    first.AdapterName,
                    $"{homeHint} · 已自动熔断对外共享（仅本机可检索）",
                    DateTime.Now);
            }
            else
            {
                bool anchorPassed = true;
                string anchorNote = "";
                if (effectiveRequireAnchor)
                {
                    bool canUseGraceCache;
                    lock (_lock)
                    {
                        if (!string.Equals(_lastAnchorVerifiedIp, matched.Ip, StringComparison.OrdinalIgnoreCase))
                            _lastAnchorVerifiedUtc = DateTimeOffset.MinValue;
                        canUseGraceCache = string.Equals(_lastAnchorVerifiedIp, matched.Ip, StringComparison.OrdinalIgnoreCase) &&
                            DateTimeOffset.UtcNow - _lastAnchorVerifiedUtc <= AnchorGraceWindow;
                    }

                    if (ProbeIntranetAnchor(cfg, out var anchorError))
                    {
                        lock (_lock)
                        {
                            _lastAnchorVerifiedIp = matched.Ip;
                            _lastAnchorVerifiedUtc = DateTimeOffset.UtcNow;
                        }
                    }
                    else if (canUseGraceCache)
                    {
                        anchorNote = "（登记中心短暂离线，5 分钟锚点容错窗口有效）";
                    }
                    else
                    {
                        anchorPassed = false;
                        anchorNote = anchorError;
                    }
                }

                if (!anchorPassed)
                {
                    next = new FenceStatus(
                        false,
                        "HomeOrExternalBlocked",
                        matched.Ip,
                        matched.AdapterName,
                        $"内网锚点身份校验未通过（{anchorNote}）· 已锁定对外共享",
                        DateTime.Now);
                }
                else
                {
                    var kind = matched.IsWireless ? "OfficeWiFi" : "WiredIntranet";
                    var label = matched.IsWireless ? "单位办公 Wi-Fi" : "单位有线内网";
                    next = new FenceStatus(
                        true,
                        kind,
                        matched.Ip,
                        matched.AdapterName,
                        $"已接入{label}（{matched.Ip}）· 允许按授权范围共享{anchorNote}",
                        DateTime.Now);
                }
            }
        }

        bool changed;
        lock (_lock)
        {
            changed = _current.IsAllowedToShare != next.IsAllowedToShare
                      || _current.ActiveIp != next.ActiveIp
                      || _current.ConnectionKind != next.ConnectionKind;
            _current = next;
        }
        if (changed) StatusChanged?.Invoke(next);
        return next;
    }

    private bool ProbeIntranetAnchor(WorkspaceConfig cfg, out string error)
    {
        error = "";
        var candidates = new List<string>();
        var primaryReg = (cfg.RegistryUrl ?? "").Trim().TrimEnd('/');
        if (!string.IsNullOrWhiteSpace(primaryReg)) candidates.Add(primaryReg);
        foreach (var b in cfg.BackupRegistryUrls ?? [])
        {
            var u = (b ?? "").Trim().TrimEnd('/');
            if (!string.IsNullOrWhiteSpace(u) && !candidates.Contains(u, StringComparer.OrdinalIgnoreCase))
                candidates.Add(u);
        }

        foreach (var regUrl in candidates)
        {
            try
            {
                var nonce = Guid.NewGuid().ToString("N");
                var resp = GetHttp().GetStringAsync($"{regUrl}/api/anchor-challenge?nonce={nonce}").GetAwaiter().GetResult();
                using var doc = JsonDocument.Parse(resp);
                var root = doc.RootElement;
                var hubId = root.GetProperty("hubId").GetString() ?? "";
                var pubKey = root.GetProperty("publicKeyPem").GetString() ?? "";
                var sig = root.GetProperty("signature").GetString() ?? "";
                if (!NodeIdentityStore.VerifyAnchorSignature(pubKey, hubId, nonce, sig))
                {
                    error = "中心签名不匹配";
                    continue;
                }
                if (!string.IsNullOrWhiteSpace(cfg.Fence.PinnedHubPublicKeyPem) &&
                    cfg.Fence.PinnedHubPublicKeyPem.Trim() != pubKey.Trim())
                {
                    var trusted = cfg.TrustedPeerHubPublicKeys?.Any(k => k.Trim() == pubKey.Trim()) == true;
                    if (!trusted)
                    {
                        error = "中心公钥指纹与本单位已绑定的中心不一致";
                        continue;
                    }
                }
                if (string.IsNullOrWhiteSpace(cfg.Fence.PinnedHubPublicKeyPem))
                {
                    // 安全红线：绝不自动信任首次见到的中心公钥（TOFU）。
                    // 否则同网段任何人冒充中心地址抢答，就能被永久钉住，
                    // 进而签发伪造的管理员会话、下发伪造花名册、伪造更新包。
                    // 公钥必须随安装包预置（site_defaults.json）或由管理员手工钉入。
                    error = "本机尚未预置院内登记中心公钥，已拒绝自动信任。请联系管理员获取 site_defaults.json 或手工钉入中心公钥。";
                    continue;
                }
                return true;
            }
            catch (Exception ex)
            {
                if (string.IsNullOrWhiteSpace(error))
                    error = $"无法连接院内登记中心锚点 ({ex.GetType().Name})";
            }
        }

        foreach (var target in cfg.Fence.IntranetProbeTargets)
        {
            if (TryTcpConnect(target)) return true;
        }

        if (string.IsNullOrWhiteSpace(error))
            error = "未配置可达的院内登记中心或锚点主机";
        return false;
    }

    private static bool TryTcpConnect(string hostPort)
    {
        try
        {
            var parts = hostPort.Split(':');
            var host = parts[0].Trim();
            var port = parts.Length > 1 && int.TryParse(parts[1], out var p) ? p : 80;
            using var client = new TcpClient();
            var ar = client.BeginConnect(host, port, null, null);
            return ar.AsyncWaitHandle.WaitOne(TimeSpan.FromMilliseconds(1200)) && client.Connected;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnAvailabilityChanged;
        _http.Dispose();
    }
}

/// <summary>
/// 用 Windows DPAPI（CurrentUser 作用域）保护本机敏感配置，例如中心证书的 PFX 口令。
/// 明文口令落在 workspace.json 里，任何能读到该文件的进程都能拿到（复审第四轮「证书密码」项）。
/// DPAPI 密文只能被同一台机器的同一用户解密，且不需要额外管理密钥。
/// 非 Windows 或解密失败时自动退回明文，保证可用性。
/// </summary>
public static class LocalSecretProtector
{
    private const string Prefix = "dpapi:";

    public static bool IsProtected(string? value) =>
        !string.IsNullOrEmpty(value) && value.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>加密为 dpapi:base64。空值原样返回。已加密的不二次加密。</summary>
    public static string Protect(string? plain)
    {
        if (string.IsNullOrEmpty(plain) || IsProtected(plain)) return plain ?? "";
        if (!OperatingSystem.IsWindows()) return plain;
        try
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes(plain);
            var cipher = System.Security.Cryptography.ProtectedData.Protect(
                bytes, null, System.Security.Cryptography.DataProtectionScope.CurrentUser);
            return Prefix + Convert.ToBase64String(cipher);
        }
        catch
        {
            return plain;
        }
    }

    /// <summary>解密；不是 dpapi: 前缀则原样返回。</summary>
    public static string Unprotect(string? stored)
    {
        if (string.IsNullOrEmpty(stored) || !IsProtected(stored)) return stored ?? "";
        if (!OperatingSystem.IsWindows()) return "";
        try
        {
            var cipher = Convert.FromBase64String(stored[Prefix.Length..]);
            var bytes = System.Security.Cryptography.ProtectedData.Unprotect(
                cipher, null, System.Security.Cryptography.DataProtectionScope.CurrentUser);
            return System.Text.Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            return ""; // 换机器/换用户后解不开，当作未设置
        }
    }
}

public sealed class SlidingWindowRateLimiter
{
    private readonly int _maxPerWindow;
    private readonly double _windowSeconds;
    private readonly ConcurrentDictionary<string, Queue<double>> _hits = new();

    public SlidingWindowRateLimiter(int maxPerWindow = 90, double windowSeconds = 60.0)
    {
        _maxPerWindow = maxPerWindow;
        _windowSeconds = windowSeconds;
    }

    public bool Allow(string ip)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
        var q = _hits.GetOrAdd(ip ?? "-", _ => new Queue<double>());
        lock (q)
        {
            while (q.Count > 0 && now - q.Peek() > _windowSeconds)
                q.Dequeue();
            if (q.Count >= _maxPerWindow)
                return false;
            q.Enqueue(now);
            return true;
        }
    }
}

public sealed record AuthDecision(
    bool Allowed,
    int HttpStatus,
    string Reason,
    string AuditName,
    bool IsOwner,
    string AuthMethod); // "Owner" | "StaticIp" | "DeviceKey" | "BrowserToken" | "LanOpen" | "Denied"

public sealed record PendingPairingCode(
    string Code,
    string PeerName,
    DateTime ExpiresAt);

/// <summary>
/// 【方案乙】指定用户 IP 白名单 + 授权设备密钥对绑定服务
/// </summary>
public sealed class PeerAuthService
{
    private readonly Func<WorkspaceConfig> _getConfig;
    private readonly IntranetFenceService _fence;
    private readonly Func<bool> _isOwnerAdminSession;
    private readonly Func<bool> _isSessionRequiredAndMissing;
    private readonly Func<IReadOnlyList<AuthorizedPeer>> _getDepartmentPeers;
    private readonly ConcurrentDictionary<string, PendingPairingCode> _pairingCodes = new();
    private readonly SlidingWindowRateLimiter _pairRateLimiter = new(10, 300);

    public PeerAuthService(
        Func<WorkspaceConfig> getConfig,
        IntranetFenceService fence,
        NodeIdentityStore identity,
        Func<bool>? isOwnerAdminSession = null,
        Func<bool>? isSessionRequiredAndMissing = null,
        Func<IReadOnlyList<AuthorizedPeer>>? getDepartmentPeers = null)
    {
        _getConfig = getConfig;
        _fence = fence;
        _isOwnerAdminSession = isOwnerAdminSession ?? (() => true);
        _isSessionRequiredAndMissing = isSessionRequiredAndMissing ?? (() => false);
        _getDepartmentPeers = getDepartmentPeers ?? (() => Array.Empty<AuthorizedPeer>());
    }

    public static string MakePublicLibKey(string rawKey)
        => "lib-" + NodeIdentityStore.Sha256Hex((rawKey ?? "").Trim())[..12];

    public PendingPairingCode CreatePairingCode(string peerName)
    {
        foreach (var kv in _pairingCodes)
        {
            if (kv.Value.ExpiresAt <= DateTime.UtcNow || kv.Value.PeerName.Equals(peerName, StringComparison.OrdinalIgnoreCase))
                _pairingCodes.TryRemove(kv.Key, out _);
        }

        var code = RandomNumberGenerator.GetInt32(100000, 999999).ToString();
        var item = new PendingPairingCode(code, peerName.Trim(), DateTime.UtcNow.AddMinutes(10));
        _pairingCodes[code] = item;
        return item;
    }

    public IReadOnlyList<PendingPairingCode> GetActivePairingCodes()
    {
        var now = DateTime.UtcNow;
        return _pairingCodes.Values.Where(x => x.ExpiresAt > now).OrderByDescending(x => x.ExpiresAt).ToList();
    }

    public (bool Ok, string Message, string? BrowserSecretToken) RedeemPairingCode(
        string clientIp,
        string code,
        string deviceId,
        string deviceLabel,
        string? publicKeyPem)
    {
        var normIp = NetworkUtils.NormalizeIp(clientIp);
        if (!_pairRateLimiter.Allow(normIp))
            return (false, "配对尝试过于频繁，请 5 分钟后再试", null);

        var cfg = _getConfig();
        if (!_fence.Current.IsAllowedToShare)
            return (false, "库主人当前不在单位内网，无法配对", null);

        bool isLoopback = normIp is "127.0.0.1" or "::1";
        if ((!isLoopback && !NetworkUtils.IpMatchesCidrs(normIp, cfg.Fence.AllowedIntranetCidrs)) ||
            NetworkUtils.IpMatchesCidrs(normIp, cfg.Fence.DeniedCidrs))
            return (false, "当前来源 IP 不在单位允许的内网网段内", null);

        var cleanCode = (code ?? "").Trim();
        if (!_pairingCodes.TryRemove(cleanCode, out var pending) || pending.ExpiresAt <= DateTime.UtcNow)
            return (false, "配对码无效或已过期，请联系库主人重新生成", null);

        var peer = FindPeerAcrossConfig(cfg, pending.PeerName);
        if (peer is null)
            return (false, $"授权名单中未找到「{pending.PeerName}」", null);

        string? browserToken = null;
        string tokenHash = "";
        if (string.IsNullOrWhiteSpace(publicKeyPem))
        {
            browserToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            tokenHash = NodeIdentityStore.Sha256Hex(browserToken);
            if (string.IsNullOrWhiteSpace(deviceId))
                deviceId = "web-" + Guid.NewGuid().ToString("N")[..10];
        }

        BindOrUpdateDevice(peer, deviceId, string.IsNullOrWhiteSpace(deviceLabel) ? "院内漫游设备" : deviceLabel, publicKeyPem ?? "", tokenHash, normIp);
        try { cfg.Save(); } catch { }
        return (true, $"已成功将当前设备绑定至「{peer.Name}」，在单位内网有线/办公 Wi-Fi 下均可直接访问", browserToken);
    }

    public AuthDecision Authorize(
        string remoteIp,
        string httpMethod,
        string pathAndQuery,
        string? claimedName,
        string? localAdminHeader,
        IReadOnlyDictionary<string, string>? headers,
        string? browserCookieToken,
        LibraryProfile? targetLibrary = null)
    {
        var cfg = _getConfig();
        var ip = NetworkUtils.NormalizeIp(remoteIp);

        // 显式黑名单最优先（与原版保持严格一致）
        if (NetworkUtils.IpMatchesCidrs(ip, cfg.Fence.DeniedCidrs))
            return new AuthDecision(false, 403, "cidr denied", claimedName ?? "-", false, "Denied");

        // 管理凭据不能把远端访客提升为本机主人。
        bool isLocal = NetworkUtils.IsLoopbackOrLocal(ip);
        if (isLocal)
            return new AuthDecision(true, 200, "", string.IsNullOrWhiteSpace(claimedName) ? "本机" : claimedName!, true, "Owner");

        // 1) 强制单位内网运行围栏检查
        if (!_fence.Current.IsAllowedToShare)
            return new AuthDecision(false, 403, "intranet fence locked", claimedName ?? "-", false, "Denied");

        // 2) 全局暂停或单库禁用检查
        if (cfg.Paused || (targetLibrary is not null && !targetLibrary.Enabled))
            return new AuthDecision(false, 403, "sharing paused", claimedName ?? "-", false, "Denied");

        var scope = GetEffectiveScope(cfg, targetLibrary, forceLocalOnly: _isSessionRequiredAndMissing());
        if (scope != ShareScope.Department)
            return new AuthDecision(false, 403, "local only", claimedName ?? "-", false, "Denied");

        // 3) 来源 IP 必须落在单位允许的内网有线/办公 Wi-Fi 网段内
        if (!NetworkUtils.IpMatchesCidrs(ip, cfg.Fence.AllowedIntranetCidrs))
            return new AuthDecision(false, 403, "cidr not allowed", claimedName ?? "-", false, "Denied");

        // 4) 部门共享（中心花名册全员，含各下属专业所）：严格按中心签名花名册放行，未在名单内的 IP 一律拦截
        var peers = _getDepartmentPeers() ?? [];
        if (peers.Count == 0)
            return new AuthDecision(false, 401, "department roster empty", claimedName ?? "-", false, "Denied");

        var asked = (claimedName ?? "").Trim();

        // 4A. 静态 IP 匹配（台式机有线固定 IP，兼容原版浏览器与 lan-lib-search Skill）
        var ipMatchedPeer = peers.FirstOrDefault(p => p.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == ip));
        if (ipMatchedPeer is not null)
        {
            // 若对方显式报了另一个人的名字且与该 IP 登记人不一致，防冒名（允许忽略如“郑泽锋(办公台式)”的括号备注）
            if (!string.IsNullOrEmpty(asked) && !PeerNameMatches(asked, ipMatchedPeer.Name))
                return new AuthDecision(false, 401, "ip mismatch for name", asked, false, "Denied");

            return new AuthDecision(true, 200, "", ipMatchedPeer.Name, false, "DeptStaticIp");
        }

        // 4B. 院内办公 Wi-Fi 动态 IP 漫游：校验设备公私钥签名或浏览器已配对安全令牌
        bool strictStatic = targetLibrary?.OverrideStrictStaticIpOnly ?? cfg.StrictStaticIpOnly;
        if (!strictStatic)
        {
            if (headers is not null &&
                headers.TryGetValue("X-LanDoc-Device", out var devId) &&
                headers.TryGetValue("X-LanDoc-Ts", out var ts) &&
                headers.TryGetValue("X-LanDoc-Sig", out var sig) &&
                !string.IsNullOrWhiteSpace(devId))
            {
                foreach (var peer in peers)
                {
                    var bound = peer.BoundDevices.FirstOrDefault(d =>
                        d.DeviceId.Equals(devId, StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(d.PublicKeyPem));
                    if (bound is null) continue;
                    if (NodeIdentityStore.VerifyRequestSignature(bound.PublicKeyPem, httpMethod, pathAndQuery, devId, ts, sig))
                        return new AuthDecision(true, 200, "", peer.Name, false, "DeptDeviceKey");
                }
            }

            if (!string.IsNullOrWhiteSpace(browserCookieToken))
            {
                var hash = NodeIdentityStore.Sha256Hex(browserCookieToken.Trim());
                foreach (var peer in peers)
                {
                    var bound = peer.BoundDevices.FirstOrDefault(d =>
                        d.BrowserTokenExpiresAt > DateTimeOffset.UtcNow && d.BrowserTokenHash == hash);
                    if (bound is null) continue;
                    bound.LastIp = ip;
                    bound.LastUsedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    peer.LastActiveIp = ip;
                    peer.LastSeenAt = bound.LastUsedAt;
                    return new AuthDecision(true, 200, "", peer.Name, false, "BrowserToken");
                }
            }
        }

        // 拒绝原因细分（兼容原版 v0.2.x 错误码约定）
        if (!string.IsNullOrEmpty(asked))
        {
            var namedPeer = peers.FirstOrDefault(p => p.Name.Equals(asked, StringComparison.OrdinalIgnoreCase));
            if (namedPeer is null)
                return new AuthDecision(false, 401, "name not registered", asked, false, "Denied");
            if (namedPeer.StaticIps.Count == 0 && namedPeer.BoundDevices.Count == 0)
                return new AuthDecision(false, 401, "name has no IP registered", asked, false, "Denied");
            return new AuthDecision(false, 401, "ip mismatch for name", asked, false, "Denied");
        }

        return new AuthDecision(false, 401, "ip not registered", "-", false, "Denied");
    }

    public static ShareScope GetEffectiveScope(
        WorkspaceConfig cfg,
        LibraryProfile? library,
        bool allowLanScope = false,
        bool allowPeopleScope = false,
        bool forceLocalOnly = false)
    {
        _ = allowLanScope;
        _ = allowPeopleScope;
        if (forceLocalOnly)
            return ShareScope.LocalOnly;
        if (library is not null)
            return library.Scope == ShareScope.Department ? ShareScope.Department : ShareScope.LocalOnly;
        if (cfg.Libraries.Count > 0)
            return cfg.Libraries.Any(l => l.Enabled && l.Scope == ShareScope.Department)
                ? ShareScope.Department
                : ShareScope.LocalOnly;
        return cfg.DefaultScope == ShareScope.Department ? ShareScope.Department : ShareScope.LocalOnly;
    }

    private static bool PeerNameMatches(string claimed, string registered)
    {
        if (claimed.Equals(registered, StringComparison.OrdinalIgnoreCase))
            return true;
        return StripParentheticalNote(claimed).Equals(StripParentheticalNote(registered), StringComparison.OrdinalIgnoreCase);
    }

    private static string StripParentheticalNote(string name)
    {
        var s = (name ?? "").Trim();
        int idx = s.IndexOfAny(['(', '（']);
        return idx > 0 ? s[..idx].Trim() : s;
    }

    private static void TryAutoEnrollDeviceOnStaticIp(
        WorkspaceConfig cfg,
        AuthorizedPeer peer,
        string method,
        string pathAndQuery,
        IReadOnlyDictionary<string, string>? headers,
        string ip)
    {
        if (headers is null) return;
        if (!headers.TryGetValue("X-LanDoc-Device", out var devId) ||
            !headers.TryGetValue("X-LanDoc-PubKey", out var pubKeyB64) ||
            !headers.TryGetValue("X-LanDoc-Ts", out var ts) ||
            !headers.TryGetValue("X-LanDoc-Sig", out var sig))
            return;

        if (peer.BoundDevices.Any(d => d.DeviceId.Equals(devId, StringComparison.OrdinalIgnoreCase)))
            return;

        try
        {
            var pubPem = Encoding.UTF8.GetString(Convert.FromBase64String(pubKeyB64));
            if (!NodeIdentityStore.VerifyRequestSignature(pubPem, method, pathAndQuery, devId, ts, sig))
                return;
            BindOrUpdateDevice(peer, devId, "固定IP自动信任设备", pubPem, "", ip);
            cfg.Save();
        }
        catch { }
    }

    private static AuthorizedPeer? FindPeerAcrossConfig(WorkspaceConfig cfg, string name)
    {
        var p = cfg.AllowedPeers.FirstOrDefault(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (p is not null) return p;
        foreach (var lib in cfg.Libraries.Where(l => l.UseCustomAccess))
        {
            p = lib.CustomAllowedPeers.FirstOrDefault(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (p is not null) return p;
        }
        return null;
    }

    private static void BindOrUpdateDevice(
        AuthorizedPeer peer,
        string deviceId,
        string label,
        string publicKeyPem,
        string browserTokenHash,
        string ip)
    {
        var now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        var existing = peer.BoundDevices.FirstOrDefault(d => d.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            if (!string.IsNullOrWhiteSpace(publicKeyPem)) existing.PublicKeyPem = publicKeyPem;
            if (!string.IsNullOrWhiteSpace(browserTokenHash))
            {
                existing.BrowserTokenHash = browserTokenHash;
                existing.BrowserTokenExpiresAt = DateTimeOffset.UtcNow.Add(AppConstants.BrowserPairingLifetime);
            }
            existing.LastIp = ip;
            existing.LastUsedAt = now;
        }
        else
        {
            peer.BoundDevices.Add(new BoundDevice
            {
                DeviceId = deviceId,
                DeviceLabel = label,
                PublicKeyPem = publicKeyPem,
                BrowserTokenHash = browserTokenHash,
                BrowserTokenExpiresAt = string.IsNullOrEmpty(browserTokenHash)
                    ? null
                    : DateTimeOffset.UtcNow.Add(AppConstants.BrowserPairingLifetime),
                BoundAt = now,
                LastIp = ip,
                LastUsedAt = now
            });
        }
        peer.LastActiveIp = ip;
        peer.LastSeenAt = now;
    }
}

public static class RosterBookHelper
{
    private static readonly HashSet<string> NameHeaders = new(StringComparer.OrdinalIgnoreCase)
        { "姓名", "名字", "name", "人员" };

    private static readonly char[] Separators = [',', '\t', '，', ';', '；'];

    public static (List<RosterEntry> Entries, List<string> Warnings) ParseCsv(string text)
    {
        var list = new List<RosterEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var warnings = new List<string>();
        bool headerSeen = false;

        var lines = (text ?? "").Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim().TrimStart('\uFEFF');
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            var cells = SplitLine(line);
            if (!headerSeen && cells.Length > 0 && NameHeaders.Contains(cells[0]))
            {
                headerSeen = true;
                continue;
            }

            var name = cells.Length > 0 ? cells[0].Trim() : "";
            if (string.IsNullOrEmpty(name)) continue;
            if (seen.Contains(name))
            {
                warnings.Add($"第 {i + 1} 行：「{name}」重复，已保留第一条");
                continue;
            }

            var rawIp = cells.Length > 1 ? cells[1].Trim() : "";
            if (string.IsNullOrEmpty(rawIp) || !System.Net.IPAddress.TryParse(rawIp, out var parsedIp))
                throw new FormatException($"第 {i + 1} 行：「{name}」的 IP（{rawIp}）为空或格式不合法");

            var dept = cells.Length > 2 ? cells[2].Trim() : "";
            if (dept.Length > 40) dept = dept[..40];

            seen.Add(name);
            list.Add(new RosterEntry
            {
                Name = name,
                Ip = parsedIp.ToString(),
                Department = dept
            });
        }

        return (list, warnings);
    }

    public static string FormatCsv(IEnumerable<RosterEntry> entries)
    {
        var items = entries.ToList();
        bool withDept = items.Any(e => !string.IsNullOrWhiteSpace(e.Department));
        var sb = new StringBuilder();
        sb.Append(withDept ? "姓名,IP,部门\n" : "姓名,IP\n");
        foreach (var e in items)
        {
            var safeName = e.Name.Replace(",", "").Trim();
            var safeIp = e.Ip.Trim();
            if (withDept)
            {
                var safeDept = (e.Department ?? "").Replace(",", " ").Replace(";", " ").Trim();
                sb.Append($"{safeName},{safeIp},{safeDept}\n");
            }
            else
            {
                sb.Append($"{safeName},{safeIp}\n");
            }
        }
        return sb.ToString();
    }

    private static string[] SplitLine(string line)
    {
        foreach (var sep in Separators)
        {
            if (line.Contains(sep))
                return line.Split(sep).Select(c => c.Trim()).ToArray();
        }
        return [line.Trim()];
    }
}
