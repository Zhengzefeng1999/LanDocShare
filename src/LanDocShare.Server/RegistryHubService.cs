using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace LanDocShare.Server;

public sealed class RegisteredLibraryEntry
{
    public string Key { get; set; } = "";
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public int Port { get; set; }
    public bool Https { get; set; }
    public string LibName { get; set; } = "";
    /// <summary>
    /// P3：本中心里「部门共享」库的名字（';' 分隔），即注册时公告的 lib_names。
    /// 以前 Register 只把它拼进 LibName 就丢掉，桥接给对端中心时又变回单库名，
    /// 于是对端看到的花名册永远比本机少几个库。这里独立保存并随条目下发。
    /// </summary>
    public string LibNames { get; set; } = "";
    /// <summary>
    /// v1.3.7：本节点「实际对外部门共享」的分库明细（id / name / doc_count）。
    /// 客户端未升级或老中心不下发时为 null —— 此时一律按老的单库口径（LibName + DocCount）理解，保持兼容。
    /// </summary>
    public List<SharedLibraryInfo>? SharedLibraries { get; set; }
    public int DocCount { get; set; }
    public string Version { get; set; } = "";
    public string Department { get; set; } = "";
    public string Scope { get; set; } = "";
    public List<string>? AllowCidrs { get; set; }
    public List<string>? DenyCidrs { get; set; }
    public Dictionary<string, string>? AllowPeople { get; set; }
    public double LastSeenUnix { get; set; }
    public bool BridgedFromPeer { get; set; }
    /// <summary>
    /// 登记时是否证明了身份（复审 A-6）：name 属于花名册账号时，必须带该账号已绑定设备的有效签名才为 true。
    /// 旧数据没有这个字段 → 默认 true（兼容）。
    /// </summary>
    public bool Verified { get; set; } = true;
    /// <summary>v1.3.9：登记设备标识（同设备切换有线/Wi-Fi 时清理旧 IP 残留，并按设备隔离异常限制）。</summary>
    public string DeviceId { get; set; } = "";
    /// <summary>v1.3.9：中心反向探测状态：unknown | reachable | degraded | unreachable | auth_issue | tls_issue。</summary>
    public string ReachabilityState { get; set; } = "unknown";
    public int ConsecutiveProbeFailures { get; set; }
    public double FirstProbeFailureUnix { get; set; }
    public double LastProbeUnix { get; set; }
    public double LastProbeOkUnix { get; set; }
    public string LastProbeError { get; set; } = "";
    public int LastProbeLatencyMs { get; set; }
}

/// <summary>
/// 院内登记中心（Hub，默认端口 8767）：
/// - 100% 兼容原版 v0.2.x 的 /register、/libraries、/health、/api/info、/api/update、/download、/skill.zip、/roster.csv
/// - 新增 /api/anchor-challenge 院内锚点公私钥签名握手，供全院客户端验证确实处于单位内网
/// - 可在任意一台常开电脑的工作台设置里一键开启，也支持命令行 --registry 独立守护运行
/// </summary>
public sealed class RegistryHubStore
{
    public const double OnlineTtlSeconds = 300.0;
    public const double ForgetTtlSeconds = 1800.0;
    // v1.3.9：中心反向可达性探测默认参数
    public const double ProbeIntervalHealthySeconds = 180.0;
    public const double ProbeIntervalRetrySeconds = 30.0;
    public const int UnreachableFailureThreshold = 3;
    public const double UnreachableGraceSeconds = 120.0;
    public const double HubWarmupGraceSeconds = 90.0;
    public const int GlobalTripMinNodes = 3;
    public const double GlobalTripFailureRatio = 0.5;
    public const string CrossLibraryPauseMinVersion = "1.3.9";

    /// <summary>测试可注入当前时间戳（Unix 秒）；生产为空。</summary>
    internal Func<double>? NowUnixOverrideForTest { get; set; }
    /// <summary>测试可注入反向探活实现；生产使用中心签名请求 GET /api/health?probe=1。</summary>
    internal Func<RegisteredLibraryEntry, CancellationToken, Task<ReverseProbeOutcome>>? ReverseProbeOverrideForTest { get; set; }
    internal double StartedAtUnix { get; set; }
    internal double UnreachableGraceSecondsOverrideForTest { get; set; } = -1;
    internal double HubWarmupGraceSecondsOverrideForTest { get; set; } = -1;

    private double NowUnix() => NowUnixOverrideForTest?.Invoke() ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private double EffectiveUnreachableGraceSeconds() => UnreachableGraceSecondsOverrideForTest >= 0 ? UnreachableGraceSecondsOverrideForTest : UnreachableGraceSeconds;
    private double EffectiveHubWarmupGraceSeconds() => HubWarmupGraceSecondsOverrideForTest >= 0 ? HubWarmupGraceSecondsOverrideForTest : HubWarmupGraceSeconds;

    private readonly string _stateDir;
    private readonly string _registryFile;
    private readonly string _rosterFile;
    private readonly string _usersFile;
    private readonly string _rosterMetaFile;
    private readonly string _auditFile;
    internal SearchJournal Searches { get; }
    private readonly NodeIdentityStore _identity;
    /// <summary>本机配置（可选）：v2 签名目标核对需要知道本机对外域名（RegistryUrl）。</summary>
    private readonly Func<WorkspaceConfig>? _getConfig;
    private readonly ConcurrentDictionary<string, RegisteredLibraryEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, HubUserAccount> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, PendingActivationCode> _activationCodes = new();
    private readonly ConcurrentDictionary<string, long> _syncNonces = new(StringComparer.Ordinal);
    private readonly SlidingWindowRateLimiter _loginRateLimiter = new(30, 300);
    private readonly object _saveLock = new();
    private readonly object _auditLock = new();
    private readonly object _usersLock = new();
    private readonly object _releaseCacheLock = new();
    private long _rosterVersion;
    /// <summary>从对端中心同步时见过的最大花名册版本。保证本中心后续生成的版本严格高于它，
    /// 避免「两个中心各自计数、出现同版本不同内容」时客户端互相替换（复审第四轮「主备名单」项）。</summary>
    private long _peerRosterFloor;
    private (string CacheKey, ReleaseManifestDto Manifest, string Flavor)? _releaseCache;

    // P2-4：老库（搜索结果不含 doc_ref）的「合成句柄 → 库内路径」短期映射。
    // 中心自造 doc_ref 时把 (entryKey, docRef) → relPath 记在这里（15 分钟 TTL、上限 5000 条，纯内存不落盘），
    // 老库对 ?doc_ref= 返回 400/404 时，代取表自动改走 ?path=<relPath>。relPath 绝不下发给客户端，只用于中心内部代取。
    private sealed record SyntheticDocRefEntry(string RelPath, double ExpiresAtUnix);
    private readonly ConcurrentDictionary<string, SyntheticDocRefEntry> _syntheticDocRefs = new(StringComparer.Ordinal);
    private const int SyntheticDocRefCapacity = 5000;
    private const double SyntheticDocRefTtlSeconds = 900;

    public void RememberSyntheticDocRef(string entryKey, string docRef, string relPath)
    {
        var key = SyntheticDocRefCacheKey(entryKey, docRef);
        if (key.Length == 0 || string.IsNullOrWhiteSpace(relPath)) return;
        PruneSyntheticDocRefs();
        _syntheticDocRefs[key] = new SyntheticDocRefEntry(relPath, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + SyntheticDocRefTtlSeconds);
    }

    public bool TryResolveSyntheticDocRef(string entryKey, string docRef, out string relPath)
    {
        relPath = "";
        var key = SyntheticDocRefCacheKey(entryKey, docRef);
        if (key.Length == 0) return false;
        if (!_syntheticDocRefs.TryGetValue(key, out var hit)) return false;
        if (hit.ExpiresAtUnix < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
        {
            _syntheticDocRefs.TryRemove(key, out _);
            return false;
        }
        relPath = hit.RelPath;
        return true;
    }

    private static string SyntheticDocRefCacheKey(string entryKey, string docRef)
        => $"{(entryKey ?? "").Trim().ToLowerInvariant()}|{(docRef ?? "").Trim().ToLowerInvariant()}";

    private void PruneSyntheticDocRefs()
    {
        if (_syntheticDocRefs.Count < SyntheticDocRefCapacity) return;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var kv in _syntheticDocRefs)
            if (kv.Value.ExpiresAtUnix < now) _syntheticDocRefs.TryRemove(kv.Key, out _);
        while (_syntheticDocRefs.Count >= SyntheticDocRefCapacity)
        {
            // 仍超限：按到期时间逐出最旧一条（有界保证；O(n) 扫描只在触限时发生）
            SyntheticDocRefEntry? oldest = null;
            string? oldestKey = null;
            foreach (var kv in _syntheticDocRefs)
                if (oldest is null || kv.Value.ExpiresAtUnix < oldest.ExpiresAtUnix) { oldest = kv.Value; oldestKey = kv.Key; }
            if (oldestKey is null || !_syntheticDocRefs.TryRemove(oldestKey, out _)) break;
        }
    }

    private static readonly JsonSerializerOptions HubJsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public RegistryHubStore(string stateDir, NodeIdentityStore identity, Func<WorkspaceConfig>? getConfig = null)
    {
        _getConfig = getConfig;
        _stateDir = stateDir;
        Searches = new SearchJournal(Path.Combine(stateDir, "search-diagnostics"));
        Directory.CreateDirectory(_stateDir);
        _registryFile = Path.Combine(_stateDir, "registry.json");
        _rosterFile = Path.Combine(_stateDir, "roster.csv");
        _usersFile = Path.Combine(_stateDir, "users.json");
        _rosterMetaFile = Path.Combine(_stateDir, "roster_meta.json");
        _auditFile = Path.Combine(_stateDir, "hub-audit.log");
        _identity = identity;
        StartedAtUnix = NowUnix();
        LoadRosterMeta();
        LoadFromDisk();
        LoadUsersFromDisk();
    }

    public string RosterFilePath => _rosterFile;
    public string UsersFilePath => _usersFile;

    /// <summary>本中心库主的姓名（用于代 Skill 请求同事库时自称的身份）。</summary>
    public string SelfOwnerName { get; set; } = "";

    /// <summary>登录/绑定类操作的按 IP 限流（与 AuthenticateUser 共用同一只桶）。</summary>
    public bool LoginRateLimitAllows(string clientIp) => _loginRateLimiter.Allow(NetworkUtils.NormalizeIp(clientIp));
    /// <summary>中心审计日志（追加式，每行一个 JSON：ts/ip/device/user/action/result/detail）。复审 A-9。public 供端点层（RegistryHubServerHost）记录。</summary>
    public string AuditLogPath => _auditFile;

    public void Audit(string action, string? ip, string? user, string? device, string result, string? detail)
    {
        try
        {
            var d = detail ?? "";
            if (d.Length > 300) d = d[..300];
            var line = JsonSerializer.Serialize(new
            {
                ts = DateTimeOffset.Now.ToString("O"),
                ip = ip ?? "",
                device = device ?? "",
                user = user ?? "",
                action,
                result,
                detail = d
            });
            lock (_auditLock)
                File.AppendAllText(_auditFile, line + Environment.NewLine, Encoding.UTF8);
        }
        catch { } // 审计写失败绝不影响主流程
    }

    public List<string> ReadAuditLines(int max = 500)
    {
        try
        {
            if (!File.Exists(_auditFile)) return [];
            return File.ReadAllLines(_auditFile, Encoding.UTF8).Where(l => !string.IsNullOrWhiteSpace(l)).TakeLast(max).ToList();
        }
        catch { return []; }
    }

    /// <summary>对 /libraries 响应签名（供对端中心桥接时验签）。规范串：landoc-hub-libs|sha256(body)|dev|ts|nonce</summary>
    public (string Ts, string Nonce, string Sig) SignHubLibrariesResponse(byte[] responseBody)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(_identity.PrivateKeyPem);
        var canonical = HubLibrariesCanonical(Convert.ToHexString(SHA256.HashData(responseBody)).ToLowerInvariant(), _identity.DeviceId, ts, nonce);
        return (ts, nonce, Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256)));
    }

    public static string HubLibrariesCanonical(string bodySha256Lower, string dev, string ts, string nonce)
        => $"landoc-hub-libs|{bodySha256Lower.Trim().ToLowerInvariant()}|{dev.Trim()}|{ts.Trim()}|{nonce.Trim()}";

    /// <summary>激活码生成：6 位码碰撞时重新生成（最多 10 次），仍碰撞则返回空串（复审 A-7）。</summary>
    public static string GenerateActivationCode(Func<string, bool> taken)
    {
        for (int attempt = 0; attempt < 10; attempt++)
        {
            var code = RandomNumberGenerator.GetInt32(100000, 999999).ToString();
            if (!taken(code)) return code;
        }
        return "";
    }

    /// <summary>
    /// 设备标识必须能由设备公钥推导出来（复审 A-7），否则「用别人的 deviceId 给自己的钥匙」无从辨别。
    /// 与 NodeIdentityStore.LoadOrCreate 的规则一致："dev-" + SHA256(UTF-8(公钥 PEM)) 十六进制小写前 16 位；
    /// 同时接受对 PEM 去空白后、以及对 SubjectPublicKeyInfo DER 求哈希的变体（都是公钥的确定函数，不放宽安全性）。
    /// </summary>
    public static bool DeviceIdMatchesKey(string? deviceId, string? publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(publicKeyPem)) return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            static string Id(byte[] data) => "dev-" + Convert.ToHexString(SHA256.HashData(data))[..16].ToLowerInvariant();
            var candidates = new List<string> { Id(Encoding.UTF8.GetBytes(publicKeyPem)) };
            var trimmed = publicKeyPem.Trim();
            if (!ReferenceEquals(trimmed, publicKeyPem) && trimmed != publicKeyPem) candidates.Add(Id(Encoding.UTF8.GetBytes(trimmed)));
            candidates.Add(Id(ecdsa.ExportSubjectPublicKeyInfo()));
            var want = deviceId.Trim();
            return candidates.Any(c => c.Equals(want, StringComparison.OrdinalIgnoreCase));
        }
        catch { return false; }
    }

    /// <summary>把 /roster 发布的 CSV 原子落盘（tmp + Move），复审 A-9。</summary>
    public void WriteRosterFileAtomic(string content)
    {
        lock (_saveLock)
        {
            var tmp = _rosterFile + ".tmp";
            File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            File.Move(tmp, _rosterFile, overwrite: true);
        }
    }
    public NodeIdentityStore Identity => _identity;
    public long RosterVersion => Interlocked.Read(ref _rosterVersion);

    private void LoadRosterMeta()
    {
        try
        {
            if (File.Exists(_rosterMetaFile))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(_rosterMetaFile, Encoding.UTF8));
                if (doc.RootElement.TryGetProperty("rosterVersion", out var rv) && rv.TryGetInt64(out var val))
                    _rosterVersion = Math.Max(1, val);
            }
        }
        catch { }
        if (_rosterVersion <= 0) _rosterVersion = 1;
    }

    private void SaveRosterMetaUnsafe()
    {
        try
        {
            var tmp = _rosterMetaFile + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(new { rosterVersion = _rosterVersion }, HubJsonOpts), Encoding.UTF8);
            File.Move(tmp, _rosterMetaFile, overwrite: true);
        }
        catch { }
    }

    private void LoadFromDisk()
    {
        if (!File.Exists(_registryFile)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(_registryFile, Encoding.UTF8));
            if (!doc.RootElement.TryGetProperty("libraries", out var arr) || arr.ValueKind != JsonValueKind.Array)
                return;
            double now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            foreach (var item in arr.EnumerateArray())
            {
                var entry = JsonSerializer.Deserialize<RegisteredLibraryEntry>(item.GetRawText(), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (entry is null || string.IsNullOrEmpty(entry.Key)) continue;
                if (now - entry.LastSeenUnix > ForgetTtlSeconds) continue;
                _entries[entry.Key] = entry;
            }
        }
        catch { }
    }

    private void SaveToDisk()
    {
        lock (_saveLock)
        {
            try
            {
                var payload = new
                {
                    saved_at = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    libraries = _entries.Values.ToList()
                };
                var tmp = _registryFile + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
                File.Move(tmp, _registryFile, overwrite: true);
            }
            catch { }
        }
    }

    /// <summary>花名册里是否存在至少一名启用成员（= 中心已完成建库，需要严格认身份）。</summary>
    private bool HasActiveRosterUnsafe()
        => _users.Values.Any(u => u.DeletedAtUnix == 0 && u.Enabled);

    public RegisteredLibraryEntry Register(string peerIp, JsonElement payload,
        IReadOnlyDictionary<string, string>? headers = null, string method = "POST", string pathAndQuery = "/register",
        string? bodySha256 = null)
    {
        int port = payload.TryGetProperty("port", out var pProp) && pProp.TryGetInt32(out var pv) ? pv : 0;
        if (port <= 0 || port >= 65536)
            throw new ArgumentException("port 不合法");
        string name = (payload.TryGetProperty("name", out var nm) ? nm.GetString() ?? "" : "").Trim();
        if (name.Length > 40) name = name[..40];
        string libName = (payload.TryGetProperty("lib_name", out var lb) ? lb.GetString() ?? "" : "").Trim();
        if (libName.Length > 60) libName = libName[..60];
        if (string.IsNullOrEmpty(libName)) libName = $"{(string.IsNullOrEmpty(name) ? peerIp : name)}的资料库";
        // P3：lib_names（本机全部共享库名，';' 分隔）要保留下来并随条目下发。
        // 以前只在注册时拼进 lib_name 就丢掉，桥接给对端中心时又退回单库名，对端看到的库永远少几个。
        string libNames = (payload.TryGetProperty("lib_names", out var lnsP) ? lnsP.GetString() ?? "" : "").Trim();
        if (libNames.Length > 600) libNames = libNames[..600];

        // v1.3.7：分库明细（老客户端不带该字段 → null，一切照旧）
        var sharedLibraries = SanitizeSharedLibraries(payload);
        // 客户端只传了 shared_libraries 而 lib_names 为空时，顺手拼出 lib_names（保持老消费方可用）
        if (libNames.Length == 0 && sharedLibraries is { Count: > 0 })
        {
            var joined = string.Join(';', sharedLibraries.Select(x => x.Name).Where(x => x.Length > 0));
            libNames = joined.Length > 600 ? joined[..600] : joined;
        }

        int docCount = payload.TryGetProperty("doc_count", out var dc) && dc.TryGetInt32(out var dv) ? Math.Max(0, dv) : 0;
        string version = payload.TryGetProperty("version", out var ver) ? ver.GetString() ?? "" : "";
        string department = (payload.TryGetProperty("department", out var deptP) ? deptP.GetString() ?? "" : "").Trim();
        string scope = (payload.TryGetProperty("scope", out var scP) ? scP.GetString() ?? "" : "").Trim();

        List<string>? allowCidrs = null;
        if (payload.TryGetProperty("allow_cidrs", out var ac) && ac.ValueKind == JsonValueKind.Array)
            allowCidrs = ac.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).Take(64).ToList();

        List<string>? denyCidrs = null;
        if (payload.TryGetProperty("deny_cidrs", out var dnc) && dnc.ValueKind == JsonValueKind.Array)
            denyCidrs = dnc.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).Take(64).ToList();

        Dictionary<string, string>? allowPeople = null;
        if (payload.TryGetProperty("allow_people", out var ap) && ap.ValueKind == JsonValueKind.Object)
        {
            allowPeople = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var prop in ap.EnumerateObject().Take(512))
                allowPeople[prop.Name.Trim()] = (prop.Value.GetString() ?? "").Trim();
        }

        var normIp = NetworkUtils.NormalizeIp(peerIp);
        if (string.IsNullOrEmpty(department))
        {
            lock (_usersLock)
            {
                var matchedUser = FindUserByNameUnsafe(name) ??
                    _users.Values.FirstOrDefault(u => u.DeletedAtUnix == 0 && u.Enabled &&
                        u.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp));
                if (matchedUser is not null)
                    department = matchedUser.Department.Trim();
            }
        }
        var key = $"{normIp}:{port}";
        // 复审 A-6：name 属于花名册账号时，「已验证」= 来源 IP 就是该账号登记的固定 IP（台式机的常规身份），
        // 或带了该账号已绑定设备的有效签名。固定 IP 登录不再绑定设备钥匙（复审 A-1），所以不能只认签名。
        // 不在花名册里的名字维持原样（verified=true，兼容老客户端与未入册人员）。
        bool verified = true;
        bool rosterHasMember = false;
        // P0-1：与「报的名字」无关的身份证明——花名册里任何启用账号的固定 IP，或任何已绑定设备的有效签名。
        bool ipProven = false;
        bool sigProven = false;
        {
            HubUserAccount? namedUser;
            List<HubUserAccount> active;
            lock (_usersLock)
            {
                rosterHasMember = HasActiveRosterUnsafe();
                namedUser = FindUserByNameUnsafe(name);
                active = rosterHasMember
                    ? _users.Values.Where(u => u.DeletedAtUnix == 0 && u.Enabled).ToList()
                    : [];
            }
            // 验签只做一次：TryConsumeSeenRequest 会消耗掉 nonce/签名，重复调用必然第二次返回 false
            HubUserAccount? signer = null;
            if (rosterHasMember && headers is not null)
            {
                // 设备签名是权威身份（设备标识由公钥推导，无法伪造），与报的名字无关
                // 第五批·灰度兼容：/register 传 requireV2ForBody:false —— 老客户端首轮只用 v1 签名；
                // 带了 X-LanDoc-Nonce 的新客户端仍然严格按 v2 + Target + bodySha256 验（见 VerifyUserDeviceHeadersUnsafe）。
                signer = active.FirstOrDefault(u => VerifyUserDeviceHeadersUnsafe(u, method, pathAndQuery, headers, out _, bodySha256, requireV2ForBody: false));
                sigProven = signer is not null;
            }
            if (namedUser is not null)
            {
                bool ipMatched = namedUser.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp);
                bool sigMatched = signer is not null &&
                                  signer.Username.Equals(namedUser.Username, StringComparison.OrdinalIgnoreCase);
                verified = ipMatched || sigMatched;
            }
            if (rosterHasMember && !sigProven)
                ipProven = active.Any(u => u.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp));
        }

        // P0-1（安全止血）：花名册已启用时，/register **必须**先证明调用方身份，否则任何内网机器
        // 都能往全院图书馆列表里塞一条自己掌控的库（并收到所有人的查询词）。
        // 正当身份只有这几种：
        //   a) 本机工作台：严格回环 + 本机管理员令牌；
        //   b) 花名册里某个启用账号登记的固定 IP；
        //   c) 花名册里某个启用账号已绑定设备的有效签名。
        // b/c 与请求里自报的 name 无关 —— name 是发送方随便写的字段，不能拿它当身份。
        // 花名册为空（新装中心 / 未建库）时保持兼容（按老行为登记，但 Verified 仍按名字是否入册算）。
        if (rosterHasMember)
        {
            bool loopbackProven = NetworkUtils.IsLoopback(normIp) && IsLocalAdminToken(headers);
            // 本机工作台（回环 + 本机管理员令牌）本身就是最强身份，登记条目按「已验证」记
            if (loopbackProven) verified = true;
            if (!loopbackProven && !ipProven && !sigProven)
            {
                Audit("register.rejected", normIp, name, ExtractDevice(headers), "forbidden",
                    $"未认证的登记请求 key={key}（既不是本机工作台，也不是该账号的固定 IP / 已绑定设备签名）");
                throw new UnauthorizedAccessException("未认证的登记请求：请使用已入册账号的固定 IP 或已绑定设备登录后重新登记");
            }
        }
        var deviceId = ExtractDevice(headers).Trim();
        if (deviceId.Length == 0 && payload.TryGetProperty("device_id", out var devP) && devP.ValueKind == JsonValueKind.String)
            deviceId = (devP.GetString() ?? "").Trim();
        if (deviceId.Length > 80) deviceId = deviceId[..80];

        var isHttps = payload.TryGetProperty("https", out var scheme) && scheme.ValueKind == JsonValueKind.True;
        var nowUnix = NowUnix();

        // v1.3.9：同一 DeviceId 切换有线/Wi-Fi 或更换端口后，立刻清理旧 ip:port 残留条目，
        // 避免中心对旧 IP 连续超时而把用户自己锁死。
        if (!string.IsNullOrEmpty(deviceId))
        {
            foreach (var oldKv in _entries)
            {
                if (!oldKv.Key.Equals(key, StringComparison.OrdinalIgnoreCase) &&
                    !oldKv.Value.BridgedFromPeer &&
                    !string.IsNullOrWhiteSpace(oldKv.Value.DeviceId) &&
                    oldKv.Value.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase))
                {
                    _entries.TryRemove(oldKv.Key, out _);
                }
            }
        }

        _entries.TryGetValue(key, out var prevEntry);
        var entry = new RegisteredLibraryEntry
        {
            Key = key,
            Name = name,
            Ip = normIp,
            Port = port,
            Https = isHttps,
            LibName = libName,
            LibNames = libNames,
            SharedLibraries = sharedLibraries,
            DocCount = docCount,
            Version = version,
            Department = department,
            Scope = scope,
            AllowCidrs = allowCidrs,
            DenyCidrs = denyCidrs,
            AllowPeople = allowPeople,
            LastSeenUnix = nowUnix,
            BridgedFromPeer = false,
            Verified = verified,
            DeviceId = deviceId.Length > 0 ? deviceId : (prevEntry?.DeviceId ?? "")
        };

        // 同一端点续心跳且仍处于活跃共享时，继承已有的反向探测状态；
        // 若用户暂停共享、切为仅本机自用或变更协议，立即清零异常状态。
        if (prevEntry is not null && !prevEntry.BridgedFromPeer && prevEntry.Https == entry.Https && IsEntryActivelySharing(entry))
        {
            entry.ReachabilityState = string.IsNullOrWhiteSpace(prevEntry.ReachabilityState) ? "unknown" : prevEntry.ReachabilityState;
            entry.ConsecutiveProbeFailures = prevEntry.ConsecutiveProbeFailures;
            entry.FirstProbeFailureUnix = prevEntry.FirstProbeFailureUnix;
            entry.LastProbeUnix = prevEntry.LastProbeUnix;
            entry.LastProbeOkUnix = prevEntry.LastProbeOkUnix;
            entry.LastProbeError = prevEntry.LastProbeError ?? "";
            entry.LastProbeLatencyMs = prevEntry.LastProbeLatencyMs;
        }

        _entries[key] = entry;
        PruneExpired();
        SaveToDisk();
        return entry;
    }

    /// <summary>
    /// v1.3.7：解析并清理注册体里的分库明细数组（<c>shared_libraries</c> / <c>sharedLibraries</c>）。
    /// 最多 64 条；Id 截断 64、Name 截断 60（空白条目直接跳过）、DocCount 取非负。
    /// 返回 null 表示「对方根本没带这个字段」（老客户端）——调用方据此保持老语义。
    /// </summary>
    internal static List<SharedLibraryInfo>? SanitizeSharedLibraries(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        JsonElement arr;
        if (root.TryGetProperty("shared_libraries", out var snake) && snake.ValueKind == JsonValueKind.Array) arr = snake;
        else if (root.TryGetProperty("sharedLibraries", out var camel) && camel.ValueKind == JsonValueKind.Array) arr = camel;
        else return null;
        return SanitizeSharedLibraries(arr.EnumerateArray().ToList());
    }

    /// <summary>v1.3.7：同上，但输入已是解析好的条目列表（供主备中心桥接复用）。</summary>
    internal static List<SharedLibraryInfo>? SanitizeSharedLibraries(IEnumerable<SharedLibraryInfo>? items)
    {
        if (items is null) return null;
        var list = new List<SharedLibraryInfo>();
        foreach (var it in items)
        {
            if (list.Count >= 64) break;
            if (it is null) continue;
            var name = (it.Name ?? "").Trim();
            if (name.Length == 0) continue;
            if (name.Length > 60) name = name[..60];
            var id = (it.Id ?? "").Trim();
            if (id.Length > 64) id = id[..64];
            list.Add(new SharedLibraryInfo(id, name, Math.Max(0, it.DocCount)));
        }
        return list;
    }

    private static List<SharedLibraryInfo>? SanitizeSharedLibraries(List<JsonElement> items)
    {
        var list = new List<SharedLibraryInfo>();
        foreach (var item in items)
        {
            if (list.Count >= 64) break;
            if (item.ValueKind != JsonValueKind.Object) continue;
            // 注意：JsonElement 是 struct，非对象元素的 TryGetProperty 会抛 InvalidOperationException，
            // 所以上面那行 ValueKind 检查必须留在最前面，且后面所有读取都只在对象上做。
            var name = item.TryGetProperty("name", out var nmP) && nmP.ValueKind == JsonValueKind.String
                ? (nmP.GetString() ?? "").Trim() : "";
            if (name.Length == 0) continue;
            var id = item.TryGetProperty("id", out var idP) && idP.ValueKind == JsonValueKind.String ? (idP.GetString() ?? "").Trim() : "";
            int docCount = 0;
            if (item.TryGetProperty("doc_count", out var dcP) && dcP.ValueKind == JsonValueKind.Number && dcP.TryGetInt32(out var dcV)) docCount = dcV;
            else if (item.TryGetProperty("docCount", out var dcC) && dcC.ValueKind == JsonValueKind.Number && dcC.TryGetInt32(out var dcW)) docCount = dcW;
            if (id.Length > 64) id = id[..64];
            if (name.Length > 60) name = name[..60];
            list.Add(new SharedLibraryInfo(id, name, Math.Max(0, docCount)));
        }
        return list;
    }

    /// <summary>v1.3.7：把分库明细转成下发用的字典列表（无则为空列表，老客户端忽略即可）。</summary>
    internal static List<Dictionary<string, object>> ToWireSharedLibraries(List<SharedLibraryInfo>? items)
        => (items ?? [])
            .Select(s => new Dictionary<string, object>
            {
                ["id"] = s.Id,
                ["name"] = s.Name,
                ["doc_count"] = s.DocCount
            })
            .ToList();

    /// <summary>
    /// v1.3.7：库选择器是否点名了这条登记条目。
    /// 除了老有的「库主姓名 / 单库名 / lib_key」之外，还能匹配分库明细里的任一库名或库 id，
    /// 以及 lib_names 里分号切分出的任一库名 —— 否则「--lib 郑泽锋的资料库3」在中心这一跳就被滤掉了。
    /// </summary>
    internal static bool MatchesLibSelector(RegisteredLibraryEntry e, string selector)
    {
        var sel = (selector ?? "").Trim();
        if (sel.Length == 0) return false;
        var publicKey = PeerAuthService.MakePublicLibKey(e.Key);
        if (e.Name.Equals(sel, StringComparison.OrdinalIgnoreCase)) return true;
        if ((e.LibName ?? "").Equals(sel, StringComparison.OrdinalIgnoreCase)) return true;
        if (publicKey.Equals(sel, StringComparison.OrdinalIgnoreCase)) return true;
        if (publicKey.Equals("lib-" + sel, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (var s in e.SharedLibraries ?? [])
        {
            if (s.Name.Equals(sel, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrWhiteSpace(s.Id) && s.Id.Equals(sel, StringComparison.OrdinalIgnoreCase)) return true;
        }
        foreach (var part in (e.LibNames ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (part.Equals(sel, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// v1.3.7：点名到「具体子库」时，把子库名透传给目标节点，让节点只查这一座库。
    /// 命中库主姓名 / 单库名 / lib_key 时维持原来的 libSelector 语义。
    /// </summary>
    internal static string? ResolvePeerLibParam(RegisteredLibraryEntry e, string? libSelector)
    {
        var sel = (libSelector ?? "").Trim();
        if (sel.Length == 0) return null;
        if (sel.Equals(e.Name, StringComparison.OrdinalIgnoreCase)) return sel;
        if (sel.Equals(e.LibName ?? "", StringComparison.OrdinalIgnoreCase)) return sel;
        var publicKey = PeerAuthService.MakePublicLibKey(e.Key);
        if (publicKey.Equals(sel, StringComparison.OrdinalIgnoreCase) || ("lib-" + sel).Equals(publicKey, StringComparison.OrdinalIgnoreCase))
            return e.Name;
        foreach (var s in e.SharedLibraries ?? [])
        {
            if (s.Name.Equals(sel, StringComparison.OrdinalIgnoreCase)) return s.Name;
            if (!string.IsNullOrWhiteSpace(s.Id) && s.Id.Equals(sel, StringComparison.OrdinalIgnoreCase)) return s.Name;
        }
        foreach (var part in (e.LibNames ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (part.Equals(sel, StringComparison.OrdinalIgnoreCase)) return part;
        }
        return e.Name;
    }

    public List<Dictionary<string, object>> GetVisibleLibraries(
        string? viewerIp,
        string viewerName = "",
        IReadOnlyDictionary<string, string>? headers = null,
        string method = "GET",
        string pathAndQuery = "/libraries",
        IReadOnlyList<string>? allowedViewerCidrs = null)
        => GetVisibleLibrariesCore(viewerIp, viewerName, headers, method, pathAndQuery, allowedViewerCidrs, out _, out _);

    internal List<Dictionary<string, object>> GetVisibleLibrariesCore(
        string? viewerIp,
        string viewerName,
        IReadOnlyDictionary<string, string>? headers,
        string method,
        string pathAndQuery,
        IReadOnlyList<string>? allowedViewerCidrs,
        out string resolvedViewerName,
        out bool viewerProven)
    {
        if (PruneExpired() > 0) SaveToDisk();
        double now = NowUnix();
        var normViewer = viewerIp is not null ? NetworkUtils.NormalizeIp(viewerIp) : null;
        bool viewerInRoster = false;
        // 身份由「设备签名」或「固定 IP」证明，而不是 URL 里自报的姓名（复审 A-4）
        viewerProven = false;
        resolvedViewerName = (viewerName ?? "").Trim();

        if (normViewer is not null)
        {
            lock (_usersLock)
            {
                HubUserAccount? viewerAccount = null;
                if (headers is not null)
                {
                    viewerAccount = _users.Values
                        .Where(u => u.DeletedAtUnix == 0 && u.Enabled)
                        .FirstOrDefault(u => VerifyUserDeviceHeadersUnsafe(u, method, pathAndQuery, headers, out _));
                }
                viewerAccount ??= _users.Values.FirstOrDefault(u =>
                    u.DeletedAtUnix == 0 && u.Enabled &&
                    u.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normViewer));
                viewerProven = viewerAccount is not null;
                viewerAccount ??= FindUserByNameUnsafe(resolvedViewerName);
                if (viewerAccount is not null)
                {
                    viewerInRoster = true;
                    if (viewerProven)
                        resolvedViewerName = viewerAccount.Username; // 已证明的身份优先于自报姓名
                    else if (string.IsNullOrWhiteSpace(resolvedViewerName))
                        resolvedViewerName = viewerAccount.Username;
                }
                if (!viewerProven && !string.IsNullOrWhiteSpace(resolvedViewerName) && FindUserByNameUnsafe(resolvedViewerName) is not null)
                    Audit("libraries.name-unverified", normViewer, resolvedViewerName, ExtractDevice(headers), "seen", $"未验证来源按姓名查询 name={resolvedViewerName}");
            }
        }

        var list = new List<Dictionary<string, object>>();
        // P2-9：回环来源的全量可见放行必须携带本机管理令牌（见 AudienceAllows）
        bool viewerHasLocalToken = IsLocalAdminToken(headers);
        foreach (var e in _entries.Values)
        {
            if (normViewer is not null && !AudienceAllows(e, normViewer, resolvedViewerName, viewerInRoster, viewerProven, allowedViewerCidrs, viewerHasLocalToken))
                continue;

            // v1.3.9：已确认持续单向不可达的共享节点，暂时移出其他同事的正常检索目标（避免拖慢全院搜索）；
            // 本人（Ip 匹配）仍可见自身状态用于诊断。
            bool isSelfEntry = normViewer is not null && e.Ip == normViewer;
            if (!isSelfEntry && !viewerHasLocalToken && IsEntryActivelySharing(e) &&
                e.ReachabilityState.Equals("unreachable", StringComparison.OrdinalIgnoreCase))
                continue;

            double age = Math.Max(0, now - e.LastSeenUnix);
            var dt = DateTimeOffset.FromUnixTimeSeconds((long)e.LastSeenUnix).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
            bool online = age <= OnlineTtlSeconds &&
                          !(IsEntryActivelySharing(e) && e.ReachabilityState.Equals("unreachable", StringComparison.OrdinalIgnoreCase));
            list.Add(new Dictionary<string, object>
            {
                ["key"] = e.Key,
                ["name"] = e.Name,
                ["ip"] = e.Ip,
                ["port"] = e.Port,
                ["lib_name"] = e.LibName,
                ["lib_names"] = e.LibNames ?? "",
                ["shared_libraries"] = ToWireSharedLibraries(e.SharedLibraries),
                ["doc_count"] = e.DocCount,
                ["version"] = e.Version,
                ["department"] = e.Department ?? "",
                ["scope"] = e.Scope ?? "",
                ["last_seen"] = dt,
                ["age_seconds"] = Math.Round(age, 1),
                ["online"] = online,
                ["https"] = e.Https,
                ["verified"] = e.Verified,
                ["reachability"] = string.IsNullOrWhiteSpace(e.ReachabilityState) ? "unknown" : e.ReachabilityState,
                ["device_id"] = e.DeviceId ?? "",
                ["url"] = new UriBuilder(e.Https ? "https" : "http", e.Ip, e.Port).Uri.AbsoluteUri
            });
        }

        return list
            .OrderByDescending(x => (bool)x["online"])
            .ThenBy(x => (string)x["name"], StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string ExtractDevice(IReadOnlyDictionary<string, string>? headers)
        => headers is not null && headers.TryGetValue("X-LanDoc-Device", out var d) ? d : "";

    private static bool AudienceAllows(RegisteredLibraryEntry entry, string viewerIp, string viewerName,
        bool viewerInRoster = false, bool viewerProven = false, IReadOnlyList<string>? allowedViewerCidrs = null,
        bool viewerHasLocalToken = false)
    {
        if (entry.Ip == viewerIp)
            return true;
        // P2-9：回环不再天然等于「本机工作台」。挂了反向代理 / 端口转发后，外网请求的来源 IP 都是 127.0.0.1，
        // 旧逻辑让这类来源看见全部库（等于把全院索引目录交给出网口）。现在回环来源要么携带本机管理令牌，
        // 要么本身是已验身的花名册成员（签名 / 固定 IP），否则只按普通条目规则（CIDR / 部门 / 名单）判定；
        // /health、/api/update、/download 等不需要鉴权的回环探活路径不受影响（它们不经过这里）。
        if (viewerIp is "127.0.0.1" or "::1")
            return viewerProven || viewerHasLocalToken;
        // 协同中心/兼容旧中心桥接过来的在线库（复审 A-2）：allow_cidrs 为空时不再对所有人无条件放行，
        // 只给花名册成员（签名/固定 IP 证明）或中心允许内网网段内的来源；带 allow_cidrs 的按普通条目规则判定。
        if (entry.BridgedFromPeer && (entry.AllowCidrs is null || entry.AllowCidrs.Count == 0))
            // P1-2：桥接无 CIDR 条目同样要「已验身的花名册成员」才可见；仅凭未验身的 ？name= 不再下发同事 ip/port/url
            return (viewerInRoster && viewerProven) || NetworkUtils.IpMatchesCidrs(viewerIp, allowedViewerCidrs);
        if (entry.AllowCidrs is null || entry.AllowCidrs.Count == 0)
            return false;
        if (entry.DenyCidrs is { Count: > 0 } && NetworkUtils.IpMatchesCidrs(viewerIp, entry.DenyCidrs))
            return false;
        if (!NetworkUtils.IpMatchesCidrs(viewerIp, entry.AllowCidrs))
            return false;

        if (entry.Scope.Equals("Department", StringComparison.OrdinalIgnoreCase))
            // P1-2：部门共享库必须「viewerProven」——严格回环+本机令牌、登记的固定 IP 或已绑定设备有效签名；
            // 未验身的 ？name=<同事名> 一律拿不到库列表（此前 viewerInRoster 仅凭自报姓名就置 true，
            // 等于把同事库的 ip/port/url 泄给任何一个能打开网页的人）。
            return viewerInRoster && viewerProven;

        if (entry.AllowPeople is { Count: > 0 })
        {
            // 「仅指定同事」受限条目（复审 A-4）：自报姓名不再算数——
            // 要么请求带有效设备签名且签名者就在名单里，要么来源 IP 就是名单里登记的 IP（具体内容鉴权仍由库端验签决定）
            bool ipHit = entry.AllowPeople.Values.Any(v => !string.IsNullOrWhiteSpace(v) && NetworkUtils.NormalizeIp(v) == viewerIp);
            if (ipHit) return true;
            return viewerProven && !string.IsNullOrWhiteSpace(viewerName) && entry.AllowPeople.ContainsKey(viewerName.Trim());
        }

        return true;
    }

    /// <summary>单批桥接条目上限（复审 A-2）。</summary>
    public const int MaxPeerBatchEntries = 2000;

    private static string Truncate(string? s, int max)
    {
        var t = (s ?? "").Trim();
        return t.Length > max ? t[..max] : t;
    }

    public int MergePeerHubLibraries(IEnumerable<RegisteredLibraryEntry> peerLibs, string? selfActiveIp = null, int selfPort = 0,
        IReadOnlyList<string>? allowedCidrs = null, IReadOnlyList<string>? deniedCidrs = null)
    {
        double now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        int merged = 0, rejected = 0;
        var normSelfIp = string.IsNullOrWhiteSpace(selfActiveIp) ? "" : NetworkUtils.NormalizeIp(selfActiveIp);

        foreach (var item in (peerLibs ?? []).Take(MaxPeerBatchEntries))
        {
            if (string.IsNullOrWhiteSpace(item.Key) || string.IsNullOrWhiteSpace(item.Ip))
                continue;
            // 复审 A-2：对端中心下发的条目必须有合法 IP、落在允许内网段、不在拒绝段，端口与字段长度也要有界
            if (item.Port is <= 0 or > 65535 || !System.Net.IPAddress.TryParse(item.Ip, out _))
            {
                rejected++;
                continue;
            }
            if (allowedCidrs is { Count: > 0 } && !NetworkUtils.IpMatchesCidrs(item.Ip, allowedCidrs))
            {
                rejected++;
                continue;
            }
            if (deniedCidrs is { Count: > 0 } && NetworkUtils.IpMatchesCidrs(item.Ip, deniedCidrs))
            {
                rejected++;
                continue;
            }
            var normIp = NetworkUtils.NormalizeIp(item.Ip);
            var key = $"{normIp}:{item.Port}";
            if (!string.IsNullOrEmpty(normSelfIp) && normIp == normSelfIp && item.Port == selfPort)
                continue;

            if (_entries.TryGetValue(key, out var existing) &&
                !existing.BridgedFromPeer &&
                now - existing.LastSeenUnix <= OnlineTtlSeconds)
            {
                // 已经直接向本中心注册且活跃的节点不覆盖
                continue;
            }

            var fallbackLibName = string.IsNullOrWhiteSpace(item.Name)
                ? key
                : (item.Name.EndsWith("资料库") || item.Name.EndsWith("知识库") ? item.Name : $"{item.Name}的资料库");
            _entries[key] = new RegisteredLibraryEntry
            {
                Key = key,
                Name = Truncate(item.Name, 40),
                Ip = normIp,
                Port = item.Port,
                Https = item.Https,
                LibName = Truncate(string.IsNullOrWhiteSpace(item.LibName) ? fallbackLibName : item.LibName, 60),
                LibNames = Truncate(item.LibNames, 600),
                SharedLibraries = SanitizeSharedLibraries(item.SharedLibraries),
                DocCount = Math.Max(0, item.DocCount),
                Version = Truncate(item.Version, 40),
                Department = Truncate(item.Department, 40),
                Scope = Truncate(item.Scope, 40),
                AllowCidrs = item.AllowCidrs,
                DenyCidrs = item.DenyCidrs,
                AllowPeople = item.AllowPeople,
                LastSeenUnix = now,
                BridgedFromPeer = true,
                Verified = item.Verified
            };
            merged++;
        }

        if (rejected > 0)
            Audit("libraries.peer-merge", "", "", "", "rejected", $"{rejected} 条对端中心条目不在允许内网段/端口或 IP 不合法，已丢弃");
        if (merged > 0) SaveToDisk();
        return merged;
    }

    private int PruneExpired()
    {
        double now = NowUnix();
        int removed = 0;
        foreach (var kv in _entries)
        {
            if (now - kv.Value.LastSeenUnix > ForgetTtlSeconds && _entries.TryRemove(kv.Key, out _))
                removed++;
        }
        return removed;
    }

    // ==================== 全院用户目录与登录鉴权 ====================

    private void LoadUsersFromDisk()
    {
        lock (_usersLock)
        {
            if (File.Exists(_usersFile))
            {
                try
                {
                    var list = JsonSerializer.Deserialize<List<HubUserAccount>>(File.ReadAllText(_usersFile, Encoding.UTF8), HubJsonOpts);
                    if (list is not null)
                    {
                        foreach (var u in list)
                        {
                            if (!string.IsNullOrWhiteSpace(u.Username))
                                _users[u.Username.Trim()] = u;
                        }
                    }
                    return;
                }
                catch { }
            }

            if (File.Exists(_rosterFile))
            {
                try
                {
                    var csv = File.ReadAllText(_rosterFile, Encoding.UTF8);
                    ImportUsersFromCsv(csv);
                }
                catch { }
            }
        }
    }

    private void SaveUsersToDisk()
    {
        lock (_usersLock)
        {
            try
            {
                var ordered = _users.Values
                    .OrderByDescending(u => u.Role == UserRole.SuperAdmin)
                    .ThenByDescending(u => u.Role == UserRole.Admin)
                    .ThenBy(u => u.Department, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var tmp = _usersFile + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(ordered, HubJsonOpts), Encoding.UTF8);
                File.Move(tmp, _usersFile, overwrite: true);
                // 版本必须严格大于「本中心上次」和「对端中心见过的最大版本」
                var next = Math.Max(Interlocked.Read(ref _rosterVersion) + 1,
                                    Interlocked.Read(ref _peerRosterFloor) + 1);
                Interlocked.Exchange(ref _rosterVersion, next);
                SaveRosterMetaUnsafe();

                // 同步导出标准 roster.csv，保持旧版客户端 /roster.csv 拉取 100% 兼容
                var rosterEntries = ordered
                    .Where(u => u.DeletedAtUnix == 0 && u.Enabled && u.StaticIps.Count > 0)
                    .Select(u => new RosterEntry
                    {
                        Name = u.Username,
                        Ip = u.StaticIps[0],
                        Department = u.Department
                    })
                    .ToList();
                if (rosterEntries.Count > 0)
                {
                    var csvTmp = _rosterFile + ".tmp";
                    File.WriteAllText(csvTmp, RosterBookHelper.FormatCsv(rosterEntries), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
                    File.Move(csvTmp, _rosterFile, overwrite: true);
                }
            }
            catch { }
        }
    }

    public void EnsureBootstrapAdmin(string ownerName, string department, string? activeIp, NodeIdentityStore localIdentity)
    {
        var name = string.IsNullOrWhiteSpace(ownerName) ? "超级管理员" : ownerName.Trim();
        lock (_usersLock)
        {
            var hasAnySuperAdmin = _users.Values.Any(u => u.DeletedAtUnix == 0 && u.Enabled && u.Role == UserRole.SuperAdmin);
            var existing = FindUserByNameUnsafe(name);
            // P2-6：本地账号时间戳统一成毫秒。这里是全库唯一还在写「秒」的地方，
            // 而 UpsertUser / MergePeerUsers / 设备撤销墓碑都按毫秒比大小 —— 秒级时间戳比毫秒小 1000 倍，
            // 结果是本机超管的一次修改永远「比别人的旧」，多中心合并时被对端静默覆盖。
            var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (existing is null)
            {
                existing = new HubUserAccount
                {
                    Username = name,
                    Department = department?.Trim() ?? "",
                    Role = hasAnySuperAdmin ? UserRole.Admin : UserRole.SuperAdmin,
                    Enabled = true,
                    UpdatedAtUnix = nowMs
                };
                _users[name] = existing;
            }
            else if (!hasAnySuperAdmin)
            {
                existing.Role = UserRole.SuperAdmin;
                existing.Enabled = true;
                existing.DeletedAtUnix = 0;
                existing.UpdatedAtUnix = Math.Max(nowMs, NormalizeUnixMs(existing.UpdatedAtUnix) + 1);
            }

            // 把中心机的活动网卡 IP 登记为库主的固定 IP（台式机身份）。
            // 原条件写的是 !IsLoopbackOrLocal(activeIp) —— 本机网卡 IP 永远是「本机」，所以从来没登记成功过；
            // 以前靠「本机 IP = 库主」的旧逻辑兜着，第十轮把回环/本机 IP 不再当库主后就会变成 ip not registered。回环地址才不该登记。
            if (!string.IsNullOrWhiteSpace(activeIp) &&
                !NetworkUtils.IsLoopback(activeIp) &&
                !existing.StaticIps.Contains(activeIp.Trim(), StringComparer.OrdinalIgnoreCase))
            {
                existing.StaticIps.Add(activeIp.Trim());
                existing.UpdatedAtUnix = Math.Max(nowMs, NormalizeUnixMs(existing.UpdatedAtUnix) + 1);
            }

            if (!string.IsNullOrWhiteSpace(localIdentity.DeviceId) &&
                !string.IsNullOrWhiteSpace(localIdentity.PublicKeyPem))
            {
                BindDeviceToUserUnsafe(existing, localIdentity.DeviceId, $"{name}的登记中心主机", localIdentity.PublicKeyPem, activeIp ?? "127.0.0.1", "Admin", allowKeyReplacement: true);
            }
            SaveUsersToDisk();
        }
    }

    public List<HubUserAccount> ListUsers()
    {
        lock (_usersLock)
        {
            return _users.Values
                .Where(u => u.DeletedAtUnix == 0)
                .OrderByDescending(u => u.Role == UserRole.SuperAdmin)
                .ThenByDescending(u => u.Role == UserRole.Admin)
                .ThenBy(u => u.Department, StringComparer.OrdinalIgnoreCase)
                .ThenBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }

    public List<HubUserAccount> ListUsersIncludingTombstones()
    {
        lock (_usersLock)
        {
            return _users.Values.ToList();
        }
    }

    public List<object> GetDirectoryNames()
    {
        lock (_usersLock)
        {
            return _users.Values
                .Where(u => u.DeletedAtUnix == 0 && u.Enabled)
                .OrderBy(u => u.Department, StringComparer.OrdinalIgnoreCase)
                .ThenBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
                .Select(u => (object)new { username = u.Username, department = u.Department })
                .ToList();
        }
    }

    public List<RosterEntry> GetAddressBookEntries()
    {
        lock (_usersLock)
        {
            return _users.Values
                .Where(u => u.DeletedAtUnix == 0 && u.Enabled && u.StaticIps.Count > 0)
                .OrderBy(u => u.Department, StringComparer.OrdinalIgnoreCase)
                .ThenBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
                .Select(u => new RosterEntry
                {
                    Name = u.Username,
                    Ip = u.StaticIps[0],
                    Department = u.Department
                })
                .ToList();
        }
    }

    public (bool Ok, string Error, HubUserAccount? User) UpsertUser(
        string username,
        string department,
        UserRole role,
        IEnumerable<string> staticIps,
        bool enabled = true,
        UserRole actorRole = UserRole.SuperAdmin)
    {
        if (actorRole == UserRole.Member)
            return (false, "普通成员无权修改全院账号", null);

        var cleanName = (username ?? "").Trim();
        if (string.IsNullOrWhiteSpace(cleanName))
            return (false, "用户名不能为空", null);

        var cleanIps = new List<string>();
        foreach (var raw in staticIps ?? [])
        {
            var ip = raw.Trim();
            if (string.IsNullOrEmpty(ip)) continue;
            if (!System.Net.IPAddress.TryParse(ip, out _))
                return (false, $"IP 地址格式不正确：{ip}", null);
            var norm = NetworkUtils.NormalizeIp(ip);
            if (!cleanIps.Contains(norm, StringComparer.OrdinalIgnoreCase))
                cleanIps.Add(norm);
        }

        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_usersLock)
        {
            var normalizedRole = role is UserRole.Admin or UserRole.SuperAdmin ? UserRole.Admin : UserRole.Member;
            if (_users.TryGetValue(cleanName, out var existing) && existing.DeletedAtUnix == 0)
            {
                // P2-5：角色层级保护。
                // 1) 超管不能被「编辑一下部门 / 补一个 IP」静默降级成普通管理员：
                //    UpsertUser 的入参只有 Admin/Member 两档，调用方（编辑表单）本来就送不出 SuperAdmin，
                //    以前就直推到 existing.Role，于是一次「改个部门」就把院内唯一超管降成管理员，
                //    后续所有「仅超级管理员」的设置（围栏、中心、证书）从此打不开。
                // 2) 普通管理员不允许动超管：改资料、停用、删号都不能。
                bool existingIsSuper = existing.Role == UserRole.SuperAdmin;
                if (existingIsSuper)
                {
                    if (actorRole != UserRole.SuperAdmin)
                        return (false, "只有超级管理员可以修改超级管理员账号", null);
                    normalizedRole = UserRole.SuperAdmin;
                    enabled = true;   // 超管也不能被普通管理员停用；自己降自己由「必须保留一名管理员」规则兜底
                }

                bool wasActiveAdmin = existing.Enabled && existing.Role is UserRole.Admin or UserRole.SuperAdmin;
                bool willBeActiveAdmin = enabled && normalizedRole is UserRole.Admin or UserRole.SuperAdmin;
                if (wasActiveAdmin && !willBeActiveAdmin)
                {
                    int otherAdmins = _users.Values.Count(u =>
                        u.DeletedAtUnix == 0 &&
                        !u.Username.Equals(existing.Username, StringComparison.OrdinalIgnoreCase) &&
                        u.Enabled && u.Role is UserRole.Admin or UserRole.SuperAdmin);
                    if (otherAdmins == 0)
                        return (false, "系统至少需要保留一名启用的管理员，无法降级或停用最后一位管理员。", null);
                }

                existing.Department = (department ?? "").Trim();
                existing.Role = normalizedRole;
                existing.StaticIps = cleanIps;
                existing.Enabled = enabled;
                existing.DeletedAtUnix = 0;
                existing.UpdatedAtUnix = Math.Max(nowUnix, existing.UpdatedAtUnix + 1);
                SaveUsersToDisk();
                Audit("users.upsert", "", existing.Username, "", "ok", $"修改 role={normalizedRole} enabled={enabled} ips={string.Join(",", cleanIps)} by={actorRole}");
                return (true, "", existing);
            }

            var prevTs = _users.TryGetValue(cleanName, out var tomb) ? tomb.UpdatedAtUnix : 0;
            var created = new HubUserAccount
            {
                Username = cleanName,
                Department = (department ?? "").Trim(),
                Role = normalizedRole,
                StaticIps = cleanIps,
                Enabled = enabled,
                UpdatedAtUnix = Math.Max(nowUnix, prevTs + 1),
                DeletedAtUnix = 0
            };
            _users[cleanName] = created;
            SaveUsersToDisk();
            Audit("users.upsert", "", cleanName, "", "ok", $"新建 role={normalizedRole} enabled={enabled} ips={string.Join(",", cleanIps)} by={actorRole}");
            return (true, "", created);
        }
    }

    public (bool Ok, string Error, int Removed) DeleteUsers(IEnumerable<string> usernames, UserRole actorRole = UserRole.SuperAdmin)
    {
        if (actorRole == UserRole.Member)
            return (false, "普通成员无权删除账号", 0);

        var targets = new HashSet<string>(
            (usernames ?? []).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);
        if (targets.Count == 0) return (true, "", 0);

        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_usersLock)
        {
            int remainingAdmins = _users.Values.Count(u => u.DeletedAtUnix == 0 && u.Enabled && u.Role is UserRole.Admin or UserRole.SuperAdmin && !targets.Contains(u.Username));
            bool deletingAdmin = _users.Values.Any(u => u.DeletedAtUnix == 0 && u.Enabled && u.Role is UserRole.Admin or UserRole.SuperAdmin && targets.Contains(u.Username));
            if (deletingAdmin && remainingAdmins == 0)
                return (false, "系统至少需要保留一名管理员账号，不能删除最后一位管理员。", 0);
            // P2-5：普通管理员不得删超管（否则能被「先删超管再自封」夺权）
            if (actorRole != UserRole.SuperAdmin &&
                _users.Values.Any(u => u.DeletedAtUnix == 0 && u.Role == UserRole.SuperAdmin && targets.Contains(u.Username)))
                return (false, "只有超级管理员可以删除超级管理员账号", 0);

            int removed = 0;
            foreach (var name in targets)
            {
                if (_users.TryGetValue(name, out var u) && u.DeletedAtUnix == 0)
                {
                    var ts = Math.Max(nowUnix, u.UpdatedAtUnix + 1);
                    u.DeletedAtUnix = ts;
                    u.UpdatedAtUnix = ts;
                    u.Enabled = false;
                    u.StaticIps.Clear();
                    u.BoundDevices.Clear();
                    Audit("users.delete", "", u.Username, "", "ok", $"by={actorRole}");
                    removed++;
                }
            }
            if (removed > 0) SaveUsersToDisk();
            return (true, "", removed);
        }
    }

    public int MergePeerUsers(IEnumerable<HubUserAccount> incoming, long peerRosterVersion = 0)
    {
        int changed = 0;
        if (peerRosterVersion > 0)
        {
            var cur = Interlocked.Read(ref _peerRosterFloor);
            if (peerRosterVersion > cur) Interlocked.Exchange(ref _peerRosterFloor, peerRosterVersion);
        }
        lock (_usersLock)
        {
            foreach (var remote in incoming ?? [])
            {
                var name = (remote.Username ?? "").Trim();
                if (string.IsNullOrEmpty(name)) continue;

                // P2-6：历史版本（及极旧中心）写的是秒级时间戳，与毫秒混在一起比大小，
                // 秒级值必然「更旧」→ 对端一条陈年记录就能覆盖本机的新修改。
                // 读入时统一归一化到毫秒（< 1e10 视为秒，1e10 秒≈2286 年，正常毫秒值远大于它）。
                var remoteUpdated = NormalizeUnixMs(remote.UpdatedAtUnix);
                var remoteDeleted = NormalizeUnixMs(remote.DeletedAtUnix);

                if (!_users.TryGetValue(name, out var local))
                {
                    var created = new HubUserAccount
                    {
                        Username = name,
                        Department = (remote.Department ?? "").Trim(),
                        Role = remote.Role,
                        StaticIps = remoteDeleted > 0 ? [] : (remote.StaticIps?.Distinct(StringComparer.OrdinalIgnoreCase).ToList() ?? []),
                        BoundDevices = remoteDeleted > 0 ? [] : (remote.BoundDevices?.ToList() ?? []),
                        RevokedDevices = remote.RevokedDevices is not null
                            ? remote.RevokedDevices.ToDictionary(kv => kv.Key, kv => NormalizeUnixMs(kv.Value), StringComparer.OrdinalIgnoreCase)
                            : new(StringComparer.OrdinalIgnoreCase),
                        Enabled = remoteDeleted == 0 && remote.Enabled,
                        LastLoginIp = remote.LastLoginIp ?? "",
                        LastLoginAt = remote.LastLoginAt ?? "",
                        UpdatedAtUnix = remoteUpdated,
                        DeletedAtUnix = remoteDeleted
                    };
                    ApplyDeviceRevocationTombstones(created);
                    _users[name] = created;
                    changed++;
                    continue;
                }

                // 合并设备撤销墓碑（取最新撤销时间戳），并阻止旧副本复活已撤销设备
                if (remote.RevokedDevices is { Count: > 0 })
                {
                    foreach (var (devId, rawRevAt) in remote.RevokedDevices)
                    {
                        var revAt = NormalizeUnixMs(rawRevAt);
                        var curRev = local.RevokedDevices.TryGetValue(devId, out var existingRev) ? NormalizeUnixMs(existingRev) : 0;
                        if (curRev == 0 || revAt > curRev)
                        {
                            local.RevokedDevices[devId] = revAt;
                            changed++;
                        }
                    }
                }

                if (local.DeletedAtUnix == 0 && remote.DeletedAtUnix == 0)
                {
                    foreach (var dev in remote.BoundDevices ?? [])
                    {
                        if (string.IsNullOrWhiteSpace(dev.DeviceId) || string.IsNullOrWhiteSpace(dev.PublicKeyPem)) continue;
                        if (IsDeviceRevoked(local, dev)) continue;
                        if (!local.BoundDevices.Any(d => d.DeviceId.Equals(dev.DeviceId, StringComparison.OrdinalIgnoreCase)))
                        {
                            local.BoundDevices.Add(dev);
                            changed++;
                        }
                    }
                }

                if (ApplyDeviceRevocationTombstones(local) > 0)
                    changed++;

                // 按时间戳同步更新较新的删号墓碑、角色、部门、IP 与启用状态（绝不清空最后一位超管）
                if (remoteUpdated > NormalizeUnixMs(local.UpdatedAtUnix))
                {
                    bool protectLastSuper = local.DeletedAtUnix == 0 && local.Enabled && local.Role is UserRole.Admin or UserRole.SuperAdmin &&
                        (remoteDeleted > 0 || !remote.Enabled || remote.Role == UserRole.Member) &&
                        _users.Values.Count(u => u.DeletedAtUnix == 0 && !u.Username.Equals(local.Username, StringComparison.OrdinalIgnoreCase) &&
                            u.Enabled && u.Role is UserRole.Admin or UserRole.SuperAdmin) == 0;
                    if (!protectLastSuper)
                    {
                        local.Role = remote.Role;
                        local.Enabled = remoteDeleted == 0 && remote.Enabled;
                        local.DeletedAtUnix = remoteDeleted;
                        if (remoteDeleted > 0)
                        {
                            local.StaticIps.Clear();
                            local.BoundDevices.Clear();
                        }
                    }
                    if (!string.IsNullOrWhiteSpace(remote.Department)) local.Department = remote.Department.Trim();
                    if (local.DeletedAtUnix == 0)
                        local.StaticIps = remote.StaticIps?.Distinct(StringComparer.OrdinalIgnoreCase).ToList() ?? local.StaticIps;
                    local.UpdatedAtUnix = remoteUpdated;
                    changed++;
                }
            }
            if (changed > 0) SaveUsersToDisk();
        }
        return changed;
    }

    /// <summary>
    /// P2-6：时间戳统一到毫秒。历史数据（极旧中心 / 本机旧版本 EnsureBootstrapAdmin）写的是秒，
    /// 与毫秒混用于比大小会系统性判错，所以读入即归一化。<c>1e10</c> 判据：秒级 1e10 ≈ 2286 年，
    /// 而毫秒级当前值约 1.8e12，两者不会混淆；0 / 负数原样返回。
    /// </summary>
    internal static long NormalizeUnixMs(long value)
        => value > 0 && value < 10_000_000_000L ? value * 1000L : value;

    private static bool IsDeviceRevoked(HubUserAccount user, BoundDevice dev)
    {
        if (!user.RevokedDevices.TryGetValue(dev.DeviceId, out var revokedAtUnix))
            return false;
        long revokedMs = NormalizeUnixMs(revokedAtUnix);
        if (DateTimeOffset.TryParse(dev.BoundAt, out var boundAt))
            return boundAt.ToUnixTimeMilliseconds() <= revokedMs;
        return true;
    }

    private static int ApplyDeviceRevocationTombstones(HubUserAccount user)
        => user.BoundDevices.RemoveAll(d => IsDeviceRevoked(user, d));

    public (int Imported, int Total, List<string> Warnings) ImportUsersFromCsv(string csvText, UserRole actorRole = UserRole.SuperAdmin)
    {
        if (actorRole == UserRole.Member)
            return (0, ListUsers().Count, ["普通成员无权批量导入全院账号"]);

        var (entries, warnings) = RosterBookHelper.ParseCsv(csvText);
        int imported = 0;
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_usersLock)
        {
            foreach (var entry in entries)
            {
                var name = entry.Name.Trim();
                if (string.IsNullOrEmpty(name)) continue;
                var baseName = StripNote(name);
                var existing = _users.TryGetValue(name, out var exact) ? exact : FindUserByNameUnsafe(baseName);
                if (existing is not null && existing.DeletedAtUnix == 0)
                {
                    _ = actorRole;
                    if (!string.IsNullOrWhiteSpace(entry.Ip) &&
                        !existing.StaticIps.Contains(entry.Ip, StringComparer.OrdinalIgnoreCase))
                    {
                        existing.StaticIps.Add(entry.Ip);
                        existing.UpdatedAtUnix = Math.Max(nowUnix, existing.UpdatedAtUnix + 1);
                    }
                    if (!string.IsNullOrWhiteSpace(entry.Department) && string.IsNullOrWhiteSpace(existing.Department))
                    {
                        existing.Department = entry.Department;
                        existing.UpdatedAtUnix = Math.Max(nowUnix, existing.UpdatedAtUnix + 1);
                    }
                }
                else
                {
                    var prevTs = existing?.UpdatedAtUnix ?? 0;
                    _users[baseName] = new HubUserAccount
                    {
                        Username = baseName,
                        Department = entry.Department,
                        Role = UserRole.Member,
                        StaticIps = string.IsNullOrWhiteSpace(entry.Ip) ? [] : [entry.Ip],
                        Enabled = true,
                        UpdatedAtUnix = Math.Max(nowUnix, prevTs + 1),
                        DeletedAtUnix = 0
                    };
                }
                imported++;
            }
            if (imported > 0)
            {
                SaveUsersToDisk();
                Audit("users.import-csv", "", "", "", "ok", $"imported={imported} by={actorRole}");
            }
            return (imported, _users.Values.Count(u => u.DeletedAtUnix == 0), warnings);
        }
    }

    public (bool Ok, string Error, PendingActivationCode? Code) CreateActivationCode(string username, UserRole actorRole = UserRole.SuperAdmin)
    {
        var clean = (username ?? "").Trim();
        lock (_usersLock)
        {
            var user = FindUserByNameUnsafe(clean);
            if (user is null) return (false, $"未在全院账号列表中找到「{clean}」", null);
            if (!user.Enabled) return (false, $"账号「{user.Username}」已被停用", null);
            if (actorRole == UserRole.Member)
                return (false, "普通用户无权签发设备激活码", null);
            // P2-5：普通管理员不超管发激活码（发了就能给超管账号添一台自己的设备，等于接管）
            if (actorRole != UserRole.SuperAdmin && user.Role == UserRole.SuperAdmin)
                return (false, "只有超级管理员可以给超级管理员账号签发激活码", null);

            foreach (var kv in _activationCodes)
            {
                if (kv.Value.ExpiresAt <= DateTime.UtcNow || kv.Value.Username.Equals(user.Username, StringComparison.OrdinalIgnoreCase))
                    _activationCodes.TryRemove(kv.Key, out _);
            }

            // 复审 A-7：6 位码碰撞时重新生成（最多 10 次），绝不静默覆盖别人的待用码
            var code = GenerateActivationCode(c => _activationCodes.ContainsKey(c));
            if (string.IsNullOrWhiteSpace(code))
                return (false, "激活码生成冲突，请稍后重试", null);
            // P3-2：携带「已失败次数」，同一码错 5 次即作废（激活码只有 6 位数字，必须防线穷举）
            var pending = new PendingActivationCode(code, user.Username, DateTime.UtcNow.AddMinutes(10), 0);
            _activationCodes[code] = pending;
            Audit("activation-code.issue", "", user.Username, "", "ok", $"by={actorRole}");
            return (true, "", pending);
        }
    }

    public List<object> GetActiveActivationSummaries(UserRole actorRole)
    {
        var now = DateTime.UtcNow;
        lock (_usersLock)
        {
            var list = new List<object>();
            foreach (var x in _activationCodes.Values.Where(x => x.ExpiresAt > now).OrderByDescending(x => x.ExpiresAt))
            {
                var target = FindUserByNameUnsafe(x.Username);
                if (target is null || target.DeletedAtUnix > 0) continue;
                if (actorRole == UserRole.Member)
                    continue;
                list.Add(new { username = x.Username, expiresAt = x.ExpiresAt.ToString("O") });
            }
            return list;
        }
    }

    public (bool Ok, string Error) RevokeUserDevice(string username, string deviceId, UserRole actorRole = UserRole.SuperAdmin)
    {
        lock (_usersLock)
        {
            var user = FindUserByNameUnsafe(username);
            if (user is null) return (false, "未找到该账号");
            if (actorRole == UserRole.Member)
                return (false, "普通用户无权解绑设备");
            // P2-5：普通管理员不得撤销超管的已绑设备（否则能把超管全部设备踢下线，
            // 而超管账号恰好是唯一能处理围栏/中心设置的账号）。
            if (actorRole != UserRole.SuperAdmin && user.Role == UserRole.SuperAdmin)
                return (false, "只有超级管理员可以撤销超级管理员账号的设备");
            int removed = user.BoundDevices.RemoveAll(d => d.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase));
            var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (removed > 0)
            {
                var ts = Math.Max(nowUnix, user.UpdatedAtUnix + 1);
                user.RevokedDevices[deviceId.Trim()] = ts;
                user.UpdatedAtUnix = ts;
                SaveUsersToDisk();
                Audit("device.revoke", "", user.Username, deviceId.Trim(), "ok", $"by={actorRole}");
            }
            return (removed > 0, removed > 0 ? "" : "未找到该设备记录");
        }
    }

    // =====================================================================
    // 第二批 P1-9：纯 Skill 只读凭据（中心单跳 HTTPS 代理）
    //
    // 场景：同事机器上没装 LanDocShare（或没开），但想用 AI Skill 查院内资料。
    //   · 有线固定 IP → /whoami 直接按 TCP 真实来源 IP 认人，零输入（authMode=StaticIp）；
    //   · 办公 Wi-Fi 动态 IP → 管理员给一个 6 位激活码，`query.py bind --name X --code 123456`
    //     换一把 32 字节高熵只读令牌（服务端**只存 SHA-256 哈希**）。
    // 令牌记在用户名下的 BoundDevices（BoundSource=SkillActivationCode），所以现有
    // 「管理后台 → 撤销设备」一键就能将它吊销；吊销后 /whoami 立即不再认可。
    // =====================================================================

    public const string SkillBoundSource = "SkillActivationCode";
    public const int SkillTokenBytes = 32;
    /// <summary>P3-2：同一个激活码最多错这么多轮就作废，防止 6 位数字被在线穷举。</summary>
    public const int SkillCodeMaxFailures = 5;
    /// <summary>P3-2：对外统一失败提示——不区分「账号不存在 / 已停用 / 激活码无效」，避免被拿来探测花名册。</summary>
    public const string SkillBindFailureMessage =
        "姓名或激活码无法通过校验，请核对后重试；激活码连续输错 5 次即作废，请向管理员重新获取";

    /// <summary>
    /// 用一次性 6 位激活码换取只读 Skill 令牌。成功时返回**明文令牌**（仅此一次）。
    /// 设备标识由令牌哈希推导（deviceId 本身也是哈希，不含可反推信息），公钥留空以便与
    /// 「设备钥匙」区分开（空公钥的 BoundDevice 不会被当成签名设备）。
    /// </summary>
    public (bool Ok, string Error, string SkillToken, string Username, string Department) BindSkillToken(
        string clientIp, string username, string activationCode, string deviceLabel)
    {
        var normIp = NetworkUtils.NormalizeIp(clientIp);
        var cleanName = (username ?? "").Trim();
        if (string.IsNullOrWhiteSpace(cleanName))
            return (false, "请提供姓名 username", "", "", "");
        var code = (activationCode ?? "").Trim();
        if (code.Length != 6 || !code.All(char.IsAsciiDigit))
            return (false, "激活码必须是 6 位数字，请向管理员获取", "", "", "");

        lock (_usersLock)
        {
            // P3-2：三条失败分支（账号不存在 / 已停用 / 激活码无效或对不上）对外一律同一句话、同一个 401，
            // 只有服务端审计里才区分原因——否则攻击者能拿它当花名册探测器。
            var user = FindUserByNameUnsafe(cleanName);
            var codeHit = _activationCodes.TryGetValue(code, out var pending)
                          && pending is not null
                          && pending.ExpiresAt > DateTime.UtcNow;
            if (user is null || user.DeletedAtUnix > 0)
            {
                Audit("skill.bind", normIp, cleanName, "", "rejected", "账号不存在");
                return (false, SkillBindFailureMessage, "", "", "");
            }
            if (!user.Enabled)
            {
                Audit("skill.bind", normIp, cleanName, "", "rejected", "账号已停用");
                return (false, SkillBindFailureMessage, "", "", "");
            }
            if (!codeHit || !pending!.Username.Equals(user.Username, StringComparison.OrdinalIgnoreCase))
            {
                // 计数器挂在这个用户名下那条待用码上（不管对方提交的是哪个 6 位数）：
                // 否则攻击者随便填不存在的码，永远碰不到任何计数器，穷举根本挡不住。
                // 代价是别人可以拿 5 次错码把某人的待用码打废（DoS），但码只有 10 分钟寿命、
                // 管理员一条命令就能重发 —— 相比被在线穷举出令牌，这个取舍是值得的。
                var invalidated = BumpSkillCodeFailureUnsafe(user.Username);
                Audit("skill.bind", normIp, user.Username, "", "rejected",
                    invalidated ? "激活码校验失败（连续失败达上限，已作废）" : "激活码无效或过期或姓名不匹配");
                return (false, SkillBindFailureMessage, "", "", "");
            }

            // 32 字节高熵令牌；服务端只存 SHA-256 哈希
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(SkillTokenBytes)).ToLowerInvariant();
            var hash = NodeIdentityStore.Sha256Hex(token);
            var deviceId = "skill-" + hash[..20];
            var nowOffset = DateTimeOffset.UtcNow;
            var nowText = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            user.BoundDevices.RemoveAll(d => d.SkillTokenHash.Length > 0 && d.SkillTokenHash.Equals(hash, StringComparison.OrdinalIgnoreCase));
            user.BoundDevices.Add(new BoundDevice
            {
                DeviceId = deviceId,
                DeviceLabel = string.IsNullOrWhiteSpace(deviceLabel) ? "AI Skill 只读凭据" : deviceLabel.Trim(),
                PublicKeyPem = "",                       // 空公钥 = 不是签名设备，不会被当成 DeviceKey 身份
                SkillTokenHash = hash,
                BoundAt = nowOffset.ToString("O"),
                LastIp = normIp,
                LastUsedAt = nowText,
                BoundSource = SkillBoundSource
            });
            user.RevokedDevices.Remove(deviceId);
            user.UpdatedAtUnix = Math.Max(nowOffset.ToUnixTimeMilliseconds(), user.UpdatedAtUnix + 1);
            _activationCodes.TryRemove(code, out _);            // 一次性激活码：绑定成功即作废
            SaveUsersToDisk();
            Audit("skill.bind", normIp, user.Username, deviceId, "ok", "只读 Skill 凭据已签发");
            return (true, "", token, user.Username, user.Department);
        }
    }

    /// <summary>
    /// P3-2：记一次激活码校验失败；同一个用户那条待用码失败达 <see cref="SkillCodeMaxFailures"/> 次就整条作废。
    /// 调用方必须在 <see cref="_usersLock"/> 内。返回 true 表示本次把码作废了。
    /// 作废之后同一姓名再试只会拿到统一的失败提示，看不出码是被打废了还是本来就不对。
    /// </summary>
    private bool BumpSkillCodeFailureUnsafe(string username)
    {
        var name = (username ?? "").Trim();
        if (name.Length == 0) return false;
        foreach (var kv in _activationCodes)
        {
            if (!kv.Value.Username.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
            var next = kv.Value with { FailedAttempts = kv.Value.FailedAttempts + 1 };
            if (next.FailedAttempts >= SkillCodeMaxFailures)
            {
                _activationCodes.TryRemove(kv.Key, out _);
                Audit("activation-code.invalidate", "", kv.Value.Username, "", "rejected",
                    $"激活码连续校验失败 {next.FailedAttempts} 次已作废");
                return true;
            }
            _activationCodes[kv.Key] = next;
            return false;
        }
        return false;
    }

    /// <summary>校验 Skill 只读令牌（只比对哈希；已停用/已吊销/已删号一律不认）。</summary>
    public (bool Ok, string Username, string Department) ValidateSkillToken(string skillToken)
    {
        var token = (skillToken ?? "").Trim();
        if (token.Length != SkillTokenBytes * 2) return (false, "", "");
        var hash = NodeIdentityStore.Sha256Hex(token);
        lock (_usersLock)
        {
            foreach (var user in _users.Values.Where(u => u.DeletedAtUnix == 0 && u.Enabled))
            {
                var dev = user.BoundDevices.FirstOrDefault(d =>
                    d.SkillTokenHash.Length > 0 &&
                    string.Equals(d.SkillTokenHash, hash, StringComparison.OrdinalIgnoreCase));
                if (dev is null) continue;
                if (IsDeviceRevoked(user, dev))
                {
                    Audit("skill.whoami", "", user.Username, dev.DeviceId, "revoked", "凭据已吊销");
                    return (false, "", "");
                }
                return (true, user.Username, user.Department);
            }
        }
        return (false, "", "");
    }

    /// <summary>
    /// 按 TCP 真实来源 IP 认人（有线固定 IP 零输入）。
    /// 唯一命中 → 返回该成员；同 IP 命中多人 → Ambiguous + 候选人名单（只给姓名，不暴露任何凭据）。
    /// </summary>
    public (bool Ok, bool Ambiguous, string Username, string Department, List<string> Candidates) ResolveMemberByStaticIp(string clientIp)
    {
        var normIp = NetworkUtils.NormalizeIp(clientIp);
        if (string.IsNullOrWhiteSpace(normIp) || NetworkUtils.IsLoopback(normIp))
            return (false, false, "", "", []);
        lock (_usersLock)
        {
            var hits = _users.Values
                .Where(u => u.DeletedAtUnix == 0 && u.Enabled &&
                            u.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp))
                .OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (hits.Count == 0) return (false, false, "", "", []);
            if (hits.Count > 1) return (false, true, "", "", hits.Select(h => h.Username).Take(10).ToList());
            return (true, false, hits[0].Username, hits[0].Department, []);
        }
    }

    /// <summary>
    /// 中心单跳代理要用的在线部门共享库清单（**绝不包含任何同事的 ip/port/url**）。
    /// 只给 lib_key（脱敏后的）、库主人姓名、库名、篇数、在线状态、心跳秒数。
    /// </summary>
    /// <summary>
    /// 纯 Skill 只读代理可见的库（第二批 P1-9）：只给「部门共享」的在线库。
    /// 受限库 / 仅本机自用库按设计不进中心名单，这里更不许被代理顺手带出来。
    /// </summary>
    internal static bool SkillVisibleLibrary(RegisteredLibraryEntry e)
    {
        if (!string.IsNullOrWhiteSpace(e.Scope) &&
            !e.Scope.Equals("Department", StringComparison.OrdinalIgnoreCase))
            return false;
        if (e.BridgedFromPeer && !e.Verified) return false;   // 未验签的桥接条目不当检索目标
        if (IsEntryActivelySharing(e) && e.ReachabilityState.Equals("unreachable", StringComparison.OrdinalIgnoreCase))
            return false;                                     // v1.3.9：持续单向不可达节点暂时移出中心代查目标
        return true;
    }

    // ==================== v1.3.9 双向共享可达性探测与健康评估 ====================

    /// <summary>
    /// 该登记条目是否「实际声明对外部门共享」。
    /// 绝不把 0 库、全「仅本机自用」或已暂停共享的节点当成活跃共享，避免无库用户被误判拦截。
    /// </summary>
    public static bool IsEntryActivelySharing(RegisteredLibraryEntry e)
    {
        if (e.BridgedFromPeer) return false;
        if (!e.Scope.Equals("Department", StringComparison.OrdinalIgnoreCase)) return false;
        if (e.AllowCidrs is null || e.AllowCidrs.Count == 0) return false;
        if (e.SharedLibraries is not null)
            return e.SharedLibraries.Count > 0;
        return !string.IsNullOrWhiteSpace(e.LibNames) || e.DocCount > 0;
    }

    public bool ShouldProbeEntry(RegisteredLibraryEntry e, double? nowUnix = null)
    {
        var now = nowUnix ?? NowUnix();
        if (!IsEntryActivelySharing(e)) return false;
        if (now - e.LastSeenUnix > OnlineTtlSeconds) return false;
        if (e.Port is <= 0 or >= 65536 || string.IsNullOrWhiteSpace(e.Ip) || e.Ip == "0.0.0.0") return false;
        if (e.LastProbeUnix <= 0) return true;
        var interval = e.ReachabilityState.Equals("reachable", StringComparison.OrdinalIgnoreCase)
            ? ProbeIntervalHealthySeconds
            : ProbeIntervalRetrySeconds;
        return now - e.LastProbeUnix >= interval;
    }

    public void ApplyProbeOutcome(string key, ReverseProbeOutcome outcome, double? nowUnix = null, bool bypassWarmup = false)
    {
        if (!_entries.TryGetValue(key, out var e)) return;
        var now = nowUnix ?? NowUnix();
        if (!IsEntryActivelySharing(e))
        {
            e.ReachabilityState = "unknown";
            e.ConsecutiveProbeFailures = 0;
            e.FirstProbeFailureUnix = 0;
            e.LastProbeError = "";
            return;
        }

        e.LastProbeUnix = now;
        switch (outcome.Kind)
        {
            case ReverseProbeKind.Ok:
                e.ReachabilityState = "reachable";
                e.ConsecutiveProbeFailures = 0;
                e.FirstProbeFailureUnix = 0;
                e.LastProbeOkUnix = now;
                e.LastProbeError = "";
                e.LastProbeLatencyMs = Math.Max(0, outcome.LatencyMs);
                break;

            case ReverseProbeKind.AuthIssue:
                // 收到 401/403 证明 TCP/HTTP 双向网络已通，不归为防火墙单向拦截
                e.ReachabilityState = "auth_issue";
                e.ConsecutiveProbeFailures = 0;
                e.FirstProbeFailureUnix = 0;
                e.LastProbeError = outcome.ErrorCode;
                break;

            case ReverseProbeKind.TlsIssue:
                e.ReachabilityState = "tls_issue";
                e.ConsecutiveProbeFailures = 0;
                e.FirstProbeFailureUnix = 0;
                e.LastProbeError = outcome.ErrorCode;
                break;

            case ReverseProbeKind.ServiceError:
                e.ReachabilityState = "degraded";
                e.LastProbeError = outcome.ErrorCode;
                break;

            case ReverseProbeKind.NetworkError:
                if (!bypassWarmup && now - StartedAtUnix < EffectiveHubWarmupGraceSeconds())
                {
                    e.LastProbeError = outcome.ErrorCode;
                    return;
                }
                e.ConsecutiveProbeFailures++;
                if (e.FirstProbeFailureUnix <= 0) e.FirstProbeFailureUnix = now;
                e.LastProbeError = outcome.ErrorCode;
                bool graceElapsed = (now - e.FirstProbeFailureUnix) >= EffectiveUnreachableGraceSeconds();
                e.ReachabilityState = (e.ConsecutiveProbeFailures >= UnreachableFailureThreshold && graceElapsed)
                    ? "unreachable"
                    : "degraded";
                break;
        }
    }

    public async Task<ReverseProbeOutcome> ExecuteReverseProbeAsync(RegisteredLibraryEntry entry, CancellationToken ct = default)
    {
        if (ReverseProbeOverrideForTest is not null)
            return await ReverseProbeOverrideForTest(entry, ct).ConfigureAwait(false);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var scheme = entry.Https ? "https" : "http";
            var baseUri = new UriBuilder(scheme, entry.Ip, entry.Port).Uri;
            const string pathAndQuery = "/api/health?probe=1";
            var target = $"{baseUri.Host}:{baseUri.Port}".ToLowerInvariant();
            using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, pathAndQuery));
            var signed = _identity.SignOutboundHeaders("GET", pathAndQuery, SelfOwnerName, target, null);
            foreach (var (hk, hv) in signed)
                req.Headers.TryAddWithoutValidation(hk, hv);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(2500));
            using var resp = await RegistryHubServerHost.PeerProxyHttp.SendAsync(req, cts.Token).ConfigureAwait(false);
            sw.Stop();
            int status = (int)resp.StatusCode;
            if (status == 200)
            {
                var body = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                try
                {
                    using var doc = JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("service", out var svc) &&
                        string.Equals(svc.GetString(), "landoc", StringComparison.OrdinalIgnoreCase))
                        return new ReverseProbeOutcome(ReverseProbeKind.Ok, "", (int)sw.ElapsedMilliseconds);
                }
                catch { }
                return new ReverseProbeOutcome(ReverseProbeKind.ServiceError, "invalid_health_body", (int)sw.ElapsedMilliseconds);
            }
            if (status == 401) return new ReverseProbeOutcome(ReverseProbeKind.AuthIssue, "auth_401", (int)sw.ElapsedMilliseconds);
            if (status == 403) return new ReverseProbeOutcome(ReverseProbeKind.AuthIssue, "forbidden_403", (int)sw.ElapsedMilliseconds);
            return new ReverseProbeOutcome(ReverseProbeKind.ServiceError, $"http_{status}", (int)sw.ElapsedMilliseconds);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "timeout");
        }
        catch (HttpRequestException ex)
        {
            if (ContainsTlsException(ex))
                return new ReverseProbeOutcome(ReverseProbeKind.TlsIssue, "tls_error");
            return new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "connection_failed");
        }
        catch (Exception ex) when (ContainsTlsException(ex))
        {
            return new ReverseProbeOutcome(ReverseProbeKind.TlsIssue, "tls_error");
        }
        catch
        {
            return new ReverseProbeOutcome(ReverseProbeKind.NetworkError, "connection_failed");
        }
    }

    private static bool ContainsTlsException(Exception? ex)
    {
        while (ex is not null)
        {
            if (ex is System.Security.Authentication.AuthenticationException) return true;
            ex = ex.InnerException;
        }
        return false;
    }

    public async Task<int> RunReverseProbeBatchAsync(bool forceAllActive = false, CancellationToken ct = default)
    {
        var now = NowUnix();
        var candidates = _entries.Values
            .Where(e => forceAllActive
                ? (IsEntryActivelySharing(e) && now - e.LastSeenUnix <= OnlineTtlSeconds && e.Port is > 0 and < 65536 && !string.IsNullOrWhiteSpace(e.Ip) && e.Ip != "0.0.0.0")
                : ShouldProbeEntry(e, now))
            .ToList();
        if (candidates.Count == 0) return 0;

        var outcomes = new ConcurrentBag<(RegisteredLibraryEntry Entry, ReverseProbeOutcome Outcome)>();
        await Parallel.ForEachAsync(candidates, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (entry, token) =>
        {
            var outcome = await ExecuteReverseProbeAsync(entry, token).ConfigureAwait(false);
            outcomes.Add((entry, outcome));
        }).ConfigureAwait(false);

        var list = outcomes.ToList();
        int netErrors = list.Count(x => x.Outcome.Kind == ReverseProbeKind.NetworkError);
        bool globalTrip = list.Count >= GlobalTripMinNodes && ((double)netErrors / list.Count) >= GlobalTripFailureRatio;
        if (globalTrip)
        {
            Audit("reachability.global-trip", "", "", "", "skipped",
                $"中心本轮探测 {list.Count} 个活跃共享节点中 {netErrors} 个网络失败（达到熔断阈值），跳过本轮失败累计");
        }

        foreach (var (entry, outcome) in list)
        {
            if (globalTrip && outcome.Kind == ReverseProbeKind.NetworkError)
                continue;
            ApplyProbeOutcome(entry.Key, outcome, NowUnix(), bypassWarmup: false);
        }
        SaveToDisk();
        return list.Count;
    }

    public async Task<bool> ProbeSingleEntryAsync(string key, bool bypassWarmup = true, CancellationToken ct = default)
    {
        if (!_entries.TryGetValue(key, out var entry)) return false;
        if (!IsEntryActivelySharing(entry)) return false;
        var outcome = await ExecuteReverseProbeAsync(entry, ct).ConfigureAwait(false);
        ApplyProbeOutcome(key, outcome, NowUnix(), bypassWarmup: bypassWarmup);
        SaveToDisk();
        return outcome.Kind == ReverseProbeKind.Ok;
    }

    public async Task<(int Probed, SharingHealthSnapshot Health)> ProbeSelfForCallerAsync(
        string? callerIp, string? callerDeviceId, string? callerName, string? callerVersion, CancellationToken ct = default)
    {
        var now = NowUnix();
        var normIp = string.IsNullOrWhiteSpace(callerIp) ? "" : NetworkUtils.NormalizeIp(callerIp);
        var normDev = (callerDeviceId ?? "").Trim();
        static bool MatchesDeviceOrFallbackIp(RegisteredLibraryEntry e, string dev, string ip)
        {
            if (!string.IsNullOrEmpty(dev) && !string.IsNullOrWhiteSpace(e.DeviceId))
                return e.DeviceId.Equals(dev, StringComparison.OrdinalIgnoreCase);
            return !string.IsNullOrEmpty(ip) && e.Ip.Equals(ip, StringComparison.OrdinalIgnoreCase);
        }

        var targets = _entries.Values
            .Where(e => IsEntryActivelySharing(e) && now - e.LastSeenUnix <= OnlineTtlSeconds &&
                        MatchesDeviceOrFallbackIp(e, normDev, normIp))
            .ToList();
        int probed = 0;
        foreach (var t in targets)
        {
            await ProbeSingleEntryAsync(t.Key, bypassWarmup: true, ct).ConfigureAwait(false);
            probed++;
        }
        return (probed, EvaluateCallerSharingHealth(callerIp, callerDeviceId, callerName, callerVersion));
    }

    internal (bool Authorized, string CallerName) AuthorizeProbeSelfRequest(
        string? callerIp, IReadOnlyDictionary<string, string>? headers, string method, string pathAndQuery)
    {
        var normIp = string.IsNullOrWhiteSpace(callerIp) ? "" : NetworkUtils.NormalizeIp(callerIp);
        bool rosterHasMember;
        HubUserAccount? acc = null;
        lock (_usersLock)
        {
            rosterHasMember = HasActiveRosterUnsafe();
            if (rosterHasMember && headers is not null)
            {
                acc = _users.Values
                    .Where(u => u.DeletedAtUnix == 0 && u.Enabled)
                    .FirstOrDefault(u => VerifyUserDeviceHeadersUnsafe(u, method, pathAndQuery, headers, out _, null, requireV2ForBody: false));
            }
            if (acc is null && rosterHasMember && !string.IsNullOrEmpty(normIp))
            {
                acc = _users.Values.FirstOrDefault(u => u.DeletedAtUnix == 0 && u.Enabled &&
                    u.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp));
            }
        }
        if (!rosterHasMember)
            return (true, acc?.Username ?? "");
        if (NetworkUtils.IsLoopback(normIp) && IsLocalAdminToken(headers))
            return (true, acc?.Username ?? SelfOwnerName);
        if (acc is not null)
            return (true, acc.Username);
        return (false, "");
    }

    public SharingHealthSnapshot EvaluateCallerSharingHealth(
        string? callerIp,
        string? callerDeviceId,
        string? callerName,
        string? callerVersion = null,
        bool applyVersionGate = true)
    {
        var now = NowUnix();
        var normIp = string.IsNullOrWhiteSpace(callerIp) ? "" : NetworkUtils.NormalizeIp(callerIp);
        var normDev = (callerDeviceId ?? "").Trim();
        var resolvedName = (callerName ?? "").Trim();
        var checkedAt = DateTimeOffset.FromUnixTimeSeconds((long)now).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");

        var activeEntries = _entries.Values
            .Where(e => IsEntryActivelySharing(e) && now - e.LastSeenUnix <= OnlineTtlSeconds)
            .ToList();

        // 双方都携带非空 DeviceId 时严格按 DeviceId 判定，绝不因 Wi-Fi DHCP 复用同一 IP 误伤另一台设备；
        // 仅当任一方缺少 DeviceId（如纯 Skill 无设备头或老客户端）时回退按 IP 匹配。
        bool IsCurrentDeviceEntry(RegisteredLibraryEntry e)
        {
            if (!string.IsNullOrEmpty(normDev) && !string.IsNullOrWhiteSpace(e.DeviceId))
                return e.DeviceId.Equals(normDev, StringComparison.OrdinalIgnoreCase);
            return !string.IsNullOrEmpty(normIp) && e.Ip.Equals(normIp, StringComparison.OrdinalIgnoreCase);
        }

        static SharingHealthNodeInfo ToNode(RegisteredLibraryEntry e, bool isCurrent)
        {
            var probeAt = e.LastProbeUnix > 0
                ? DateTimeOffset.FromUnixTimeSeconds((long)e.LastProbeUnix).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                : "";
            return new SharingHealthNodeInfo(
                Key: e.Key,
                DeviceId: e.DeviceId ?? "",
                OwnerName: e.Name,
                LibName: e.LibName,
                Reachability: string.IsNullOrWhiteSpace(e.ReachabilityState) ? "unknown" : e.ReachabilityState,
                ConsecutiveFailures: e.ConsecutiveProbeFailures,
                LastProbeError: e.LastProbeError ?? "",
                LastProbeAt: probeAt,
                LastProbeLatencyMs: e.LastProbeLatencyMs,
                IsCurrentDevice: isCurrent);
        }

        var currentEntries = activeEntries.Where(IsCurrentDeviceEntry).ToList();
        var currentUnreachable = currentEntries
            .Where(e => e.ReachabilityState.Equals("unreachable", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (currentUnreachable.Count > 0)
        {
            var effVer = !string.IsNullOrWhiteSpace(callerVersion)
                ? callerVersion.Trim()
                : (currentUnreachable.Select(e => e.Version).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v)) ?? "");
            bool canPause = !applyVersionGate ||
                            string.IsNullOrWhiteSpace(effVer) ||
                            SemVerHelper.Compare(effVer, CrossLibraryPauseMinVersion) >= 0;
            var nodes = currentUnreachable.Select(e => ToNode(e, true)).ToList();
            var msg = canPause
                ? "您的电脑可以连接院内登记中心，但其他同事持续无法访问您已共享的资料库（常见原因：Windows 防火墙阻止入站连接、网卡为公用网络或网络隔离）。为提醒及时处理，已暂时暂停本设备的跨库检索，本机检索不受影响；修复后将自动恢复，若暂时不便修复也可先关闭共享以立即恢复查他人库。"
                : "您的资料库持续无法被其他同事访问，已暂时移出全院检索目标。请升级客户端至最新版并修复防火墙共享连接。";
            return new SharingHealthSnapshot(
                Status: canPause ? "blocked" : "degraded",
                CrossLibraryPaused: canPause,
                ReasonCode: "inbound_unreachable",
                Message: msg,
                AffectedNodes: nodes,
                CheckedAt: checkedAt);
        }

        var currentIssues = currentEntries
            .Where(e => e.ReachabilityState is "degraded" or "auth_issue" or "tls_issue")
            .ToList();
        if (currentIssues.Count > 0)
        {
            var first = currentIssues[0];
            var (reasonCode, msg) = first.ReachabilityState switch
            {
                "auth_issue" => ("auth_issue", "其他设备已能连通您的资料库，但身份校验或部门花名册同步存在异常（非防火墙拦截）。请在工作台同步部门名单后重新检测。"),
                "tls_issue" => ("tls_issue", "中心访问您的 HTTPS 资料库时遇到证书校验异常，请联系管理员核对证书配置。"),
                _ => ("inbound_degraded", $"中心反向检测您的共享资料库暂未连通（连续失败 {first.ConsecutiveProbeFailures} 次），正在复检；若持续异常将暂停本设备的跨库检索。")
            };
            return new SharingHealthSnapshot(
                Status: "degraded",
                CrossLibraryPaused: false,
                ReasonCode: reasonCode,
                Message: msg,
                AffectedNodes: currentIssues.Select(e => ToNode(e, true)).ToList(),
                CheckedAt: checkedAt);
        }

        // 同账号其他设备异常：仅提醒，绝不连坐锁死当前正常设备
        if (!string.IsNullOrEmpty(resolvedName))
        {
            var otherUnreachable = activeEntries
                .Where(e => !IsCurrentDeviceEntry(e) &&
                            IsSelfLibraryName(e.Name, resolvedName) &&
                            e.ReachabilityState.Equals("unreachable", StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (otherUnreachable.Count > 0)
            {
                var keys = string.Join("、", otherUnreachable.Select(e => e.Key));
                return new SharingHealthSnapshot(
                    Status: "degraded",
                    CrossLibraryPaused: false,
                    ReasonCode: "other_device_unreachable",
                    Message: $"您名下的另一台设备（{keys}）已开启共享但其他同事持续无法访问，已暂时移出他人检索目标；当前设备检索不受影响。",
                    AffectedNodes: otherUnreachable.Select(e => ToNode(e, false)).ToList(),
                    CheckedAt: checkedAt);
            }
        }

        return new SharingHealthSnapshot("ok", false, "", "", [], checkedAt);
    }

    public List<object> GetReachabilitySummary()
    {
        var now = NowUnix();
        return _entries.Values
            .Where(e => IsEntryActivelySharing(e) && now - e.LastSeenUnix <= OnlineTtlSeconds)
            .OrderBy(e => e.ReachabilityState.Equals("unreachable", StringComparison.OrdinalIgnoreCase) ? 0 :
                          e.ReachabilityState.Equals("degraded", StringComparison.OrdinalIgnoreCase) ? 1 : 2)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .Select(e => (object)new
            {
                key = e.Key,
                libKey = PeerAuthService.MakePublicLibKey(e.Key),
                name = e.Name,
                libName = e.LibName,
                deviceId = e.DeviceId ?? "",
                version = e.Version,
                reachability = string.IsNullOrWhiteSpace(e.ReachabilityState) ? "unknown" : e.ReachabilityState,
                consecutiveFailures = e.ConsecutiveProbeFailures,
                lastProbeError = e.LastProbeError ?? "",
                lastProbeAt = e.LastProbeUnix > 0
                    ? DateTimeOffset.FromUnixTimeSeconds((long)e.LastProbeUnix).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                    : "",
                lastProbeLatencyMs = e.LastProbeLatencyMs
            })
            .ToList();
    }

    /// <param name="verifiedSelfName">
    /// v1.3.2 #5：中心**已验真**的查询人姓名（<c>id.Name</c>，来自只读凭据或花名册静态 IP），
    /// 不是客户端自报的名字。每条库附 is_self，Skill 据此把结果分进「我的知识库」/「同事共享知识库」。
    /// 空串 = 不区分（全部按 false），并**不**回落到客户端传入名。
    /// </param>
    public List<Dictionary<string, object>> GetOnlineLibrariesForSkill(int max = 200, string verifiedSelfName = "")
    {
        if (PruneExpired() > 0) SaveToDisk();
        double now = NowUnix();
        var list = new List<Dictionary<string, object>>();
        foreach (var e in _entries.Values)
        {
            if (!SkillVisibleLibrary(e)) continue;
            double age = Math.Max(0, now - e.LastSeenUnix);
            bool online = age <= OnlineTtlSeconds;
            if (!online) continue;
            list.Add(new Dictionary<string, object>
            {
                ["lib_key"] = PeerAuthService.MakePublicLibKey(e.Key),
                ["name"] = e.Name,
                ["lib_name"] = e.LibName,
                ["lib_names"] = e.LibNames ?? "",
                ["shared_libraries"] = ToWireSharedLibraries(e.SharedLibraries),
                ["doc_count"] = e.DocCount,
                ["online"] = online,
                ["age_seconds"] = Math.Round(age, 1),
                ["is_self"] = IsSelfLibraryName(e.Name, verifiedSelfName)
            });
        }
        return list
            .OrderBy(x => (string)x["name"], StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => (string)x["lib_name"], StringComparer.OrdinalIgnoreCase)
            .Take(Math.Clamp(max, 1, 1000))
            .ToList();
    }

    /// <summary>
    /// v1.3.2 #5：这条登记条目是不是「查询人自己的库」。
    /// verifiedSelf 必须已由中心验真（令牌 / 花名册静态 IP）；空串时一律 false（fail-closed）。
    /// 比较时忽略大小写与全半角空白，且容忍“姓名（备注）”这类历史写法。
    /// </summary>
    internal static bool IsSelfLibraryName(string? entryOwnerName, string? verifiedSelf)
    {
        var self = (verifiedSelf ?? "").Trim();
        if (self.Length == 0) return false;
        var owner = (entryOwnerName ?? "").Trim();
        if (owner.Length == 0) return false;
        if (owner.Equals(self, StringComparison.OrdinalIgnoreCase)) return true;
        static string BaseName(string s)
        {
            int idx = s.IndexOfAny(['(', '（']);
            return idx > 0 ? s[..idx].Trim() : s;
        }
        return BaseName(owner).Equals(BaseName(self), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// 中心代查：返回「库标识 → 回环入口」的清单（只给服务端内部用）。
    /// 普通成员只会拿到在线部门共享库，retrieve 时再用 lib_key / 库主人名筛选。
    /// </summary>
    public List<RegisteredLibraryEntry> GetOnlineLibraryEntries(int max = 200)
    {
        if (PruneExpired() > 0) SaveToDisk();
        double now = NowUnix();
        return _entries.Values
            .Where(e => now - e.LastSeenUnix <= OnlineTtlSeconds && SkillVisibleLibrary(e))
            .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .Take(Math.Clamp(max, 1, 1000))
            .ToList();
    }

    public (bool Ok, bool NeedsActivationCode, string Message, UserAccountSession? Session) AuthenticateUser(
        string clientIp,
        string username,
        string deviceId,
        string publicKeyPem,
        string deviceLabel,
        string activationCode,
        IReadOnlyDictionary<string, string>? headers,
        string method,
        string pathAndQuery,
        string hubUrl,
        string? bodySha256 = null)
    {
        var normIp = NetworkUtils.NormalizeIp(clientIp);
        if (!_loginRateLimiter.Allow(normIp))
        {
            Audit("login", normIp, username, deviceId, "rate-limited", "登录尝试过于频繁");
            return (false, false, "登录尝试过于频繁，请稍后再试", null);
        }

        var cleanName = (username ?? "").Trim();
        if (string.IsNullOrWhiteSpace(cleanName))
        {
            Audit("login", normIp, "", deviceId, "no-username", "");
            return (false, false, "请输入您的姓名", null);
        }

        lock (_usersLock)
        {
            var user = FindUserByNameUnsafe(cleanName);
            if (user is null)
            {
                Audit("login", normIp, cleanName, deviceId, "user-not-found", "");
                return (false, false, $"全院花名册中未找到「{cleanName}」，请联系管理员添加账号", null);
            }
            if (!user.Enabled)
            {
                Audit("login", normIp, user.Username, deviceId, "disabled", "");
                return (false, false, $"账号「{user.Username}」已被停用，请联系管理员", null);
            }

            string? authMode = null;
            bool isLoopback = NetworkUtils.IsLoopback(normIp);
            // 复审第四轮 #3：中心前面一旦挂反向代理，所有外部请求的来源都会变成 loopback。
            // 因此 loopback 必须额外证明「我是本机工作台」（携带本机专用令牌），否则按普通来源处理。
            // 回环判定用严格的 IsLoopback（第十轮基础契约），不把本机网卡 IP 当 loopback。
            bool loopbackProven = isLoopback && IsLocalAdminToken(headers);
            bool devicePresent = !string.IsNullOrWhiteSpace(deviceId) && !string.IsNullOrWhiteSpace(publicKeyPem);
            var nowText = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string activationError = "";

            // 激活码绑定（管理员签发的 6 位码本身就是授权凭据）：返回 true = 绑定成功并作废该码；
            // false = 未绑定，activationError 给出原因（要不要因此拒绝登录由上层分支决定）。
            bool TryBindWithActivationCode(HubUserAccount u, string code, string? dev, string? pub, string? label, string ip, out string error)
            {
                error = "";
                var cleanCode = (code ?? "").Trim();
                if (!_activationCodes.TryGetValue(cleanCode, out var pending) ||
                    pending.ExpiresAt <= DateTime.UtcNow ||
                    !pending.Username.Equals(u.Username, StringComparison.OrdinalIgnoreCase))
                {
                    error = "6 位设备激活码无效、已过期或与当前姓名不匹配，请联系管理员重新生成";
                    return false;
                }
                if (string.IsNullOrWhiteSpace(dev) || string.IsNullOrWhiteSpace(pub))
                {
                    Audit("login", ip, u.Username, dev, "no-device-key", "");
                    error = "缺少客户端设备公钥，无法完成设备绑定";
                    return false;
                }
                // 复审 A-7：设备标识必须由公钥推导，且激活码在绑定成功后才作废
                if (!DeviceIdMatchesKey(dev, pub))
                {
                    Audit("device.bind-rejected", ip, u.Username, dev, "rejected", "设备标识与设备公钥不匹配（激活码路径）");
                    error = "设备标识与设备公钥不匹配，无法完成绑定。请使用官方客户端重新登录";
                    return false;
                }
                if (!BindDeviceToUserUnsafe(u, dev, string.IsNullOrWhiteSpace(label) ? "办公Wi-Fi笔记本" : label, pub, ip, "Activation", allowKeyReplacement: true))
                {
                    Audit("login", ip, u.Username, dev, "bind-refused", "激活码路径绑定被拒绝");
                    error = "设备绑定被拒绝，请联系管理员核对设备清单";
                    return false;
                }
                _activationCodes.TryRemove(cleanCode, out _);
                return true;
            }

            // 1) 本机工作台（loopback + 本机令牌）：这是「管理员或本机工作台」路径，允许绑定/更换设备钥匙
            if (loopbackProven)
            {
                authMode = "LocalHubBootstrap";
                if (devicePresent)
                    BindDeviceToUserUnsafe(user, deviceId, string.IsNullOrWhiteSpace(deviceLabel) ? "本机工作台" : deviceLabel, publicKeyPem, normIp, "Admin", allowKeyReplacement: true);
            }
            // 2) 已绑定漫游设备的 ECDSA 签名验证（办公 Wi-Fi 动态 IP 笔记本）
            //    第五批·灰度兼容：这里的库端心跳/刷新路径不强制 v2（老客户端首轮只发 v1 签名）；
            //    带了 X-LanDoc-Nonce 的新客户端仍按 v2 严格验。
            else if (VerifyUserDeviceHeadersUnsafe(user, method, pathAndQuery, headers, out var matchedDev, bodySha256))
            {
                authMode = "DeviceKey";
                matchedDev!.LastIp = normIp;
                matchedDev.LastUsedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            }
            // 3) 带管理员签发的 6 位激活码：激活码本身就是授权凭据，不论来源 IP 是否正好是固定 IP 都绑定设备钥匙
            //    （固定 IP 台式机上的管理员由此获得管理身份；固定 IP 本身不再绑定任何钥匙，复审 A-1）
            else if (!string.IsNullOrWhiteSpace(activationCode) &&
                     TryBindWithActivationCode(user, activationCode, deviceId, publicKeyPem, deviceLabel, normIp, out activationError))
            {
                authMode = "DeviceActivation";
            }
            // 1b) 固定 IP 一致（台式机有线网）：只认证，不再绑定任何钥匙（复审 A-1）。
            //     已绑定设备只刷新最近使用信息；请求里的 deviceId 不在该账号 BoundDevices 里就不新增。
            //     激活码无效时不在这里报错（老用户表单里可能残留旧码），按固定 IP 只读身份放行。
            else if (user.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp))
            {
                authMode = "StaticIp";
                if (!string.IsNullOrWhiteSpace(deviceId))
                {
                    var known = user.BoundDevices.FirstOrDefault(d => d.DeviceId.Equals(deviceId.Trim(), StringComparison.OrdinalIgnoreCase));
                    if (known is not null)
                    {
                        known.LastIp = normIp;
                        known.LastUsedAt = nowText;
                    }
                }
            }
            else if (!string.IsNullOrWhiteSpace(activationCode))
            {
                Audit("login", normIp, user.Username, deviceId, "activation-invalid", activationError);
                return (false, true, activationError, null);
            }
            else
            {
                Audit("login", normIp, user.Username, deviceId, "ip-mismatch", "");
                // P1-2：不再回显登记的具体固定 IP（那是账号的敏感信息，任何人输错密码都不该看到别人的 IP）
                return (false, true,
                    $"当前设备 IP（{normIp}）与「{user.Username}」登记的固定办公 IP 不一致。若使用办公 Wi-Fi 笔记本，请向管理员获取 6 位设备激活码完成首次绑定。",
                    null);
            }

            user.LastLoginIp = normIp;
            user.LastLoginAt = nowText;
            SaveUsersToDisk();

            // 会话角色：固定 IP 登录是只读身份（复审 A-1 / P1-1）——**无条件** Member。
            // 以前还看请求里自带的 deviceId + publicKeyPem 是否与 BoundDevices 匹配，但这两个值都是请求方能自由填的：
            // 拿到管理员公开过的 DeviceId/公钥（花名册下发就包含）就能从管理员固定 IP 把自己"认"成可信设备。
            // 真正持有绑定设备私钥的客户端会命中上面的 DeviceKey 验签分支，根本不会走到这里。
            var sessionRole = user.Role;
            var message = $"欢迎，{user.Username}";
            if (authMode == "StaticIp")
            {
                sessionRole = UserRole.Member;
                message += "（固定 IP 登录为只读身份，需要管理功能请用激活码绑定设备）";
            }

            var issuedAtOffset = DateTimeOffset.UtcNow;
            var issuedAt = issuedAtOffset.ToString("O");
            var expiresAt = issuedAtOffset.Add(AppConstants.AccountSessionLifetime).ToString("O");
            var effectiveDevId = string.IsNullOrWhiteSpace(deviceId) ? $"ip-{normIp}" : deviceId.Trim();
            var sig = _identity.SignAccountSession(user.Username, sessionRole, effectiveDevId, issuedAt, expiresAt);
            Audit("login", normIp, user.Username, deviceId, "ok", $"mode={authMode} role={sessionRole}");
            var session = new UserAccountSession
            {
                Username = user.Username,
                Department = user.Department,
                Role = sessionRole,
                VerifiedIp = normIp,
                AuthMode = authMode,
                HubUrl = hubUrl,
                HubPublicKeyPem = _identity.PublicKeyPem,
                IssuedAt = issuedAt,
                ExpiresAt = expiresAt,
                Signature = sig
            };
            return (true, false, message, session);
        }
    }

    public (bool Ok, bool Revoked, string Error, UserAccountSession? Session) RefreshUserSession(
        string clientIp,
        string username,
        string deviceId,
        IReadOnlyDictionary<string, string>? headers,
        string method,
        string pathAndQuery,
        string hubUrl,
        string? bodySha256 = null)
    {
        var normIp = NetworkUtils.NormalizeIp(clientIp);
        // 复审 A-12：refresh 与登录一样走按来源 IP 的限流（否则绕过登录限流暴力探测会话）
        if (!_loginRateLimiter.Allow(normIp))
        {
            Audit("session.refresh", normIp, username, deviceId, "rate-limited", "刷新过于频繁");
            return (false, false, "刷新过于频繁，请稍后再试", null);
        }
        lock (_usersLock)
        {
            var user = FindUserByNameUnsafe(username);
            if (user is null || user.DeletedAtUnix > 0 || !user.Enabled)
            {
                Audit("session.refresh", normIp, username, deviceId, "revoked", "");
                return (false, true, "该账号已被停用或已从全院花名册移除", null);
            }

            // loopback 必须带本机令牌才按「本机工作台」处理（防反向代理下全员变本机）；回环判定用严格的 IsLoopback
            bool loopbackProven = NetworkUtils.IsLoopback(normIp) && IsLocalAdminToken(headers);
            string authMode;
            BoundDevice? keyDevice = null;
            // 第五批·灰度兼容：/api/v2/auth/refresh 允许 v1 签名（老客户端首轮刷新过渡），
            // 带 X-LanDoc-Nonce 的新客户端仍按 v2 + Target + bodySha256 严格验。
            if (VerifyUserDeviceHeadersUnsafe(user, method, pathAndQuery, headers, out var matched, bodySha256, requireV2ForBody: false) && matched is not null)
            {
                authMode = "DeviceKey";
                keyDevice = matched;
                matched.LastIp = normIp;
                matched.LastUsedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            }
            else if (loopbackProven || user.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp))
            {
                authMode = loopbackProven ? "LocalHubBootstrap" : "StaticIp";
            }
            else
            {
                Audit("session.refresh", normIp, user.Username, deviceId, "denied", "IP 已不在登记范围且无设备签名");
                return (false, true, "当前设备授权已撤销或 IP 已不在登记范围，请重新登录", null);
            }

            // 与登录一致：固定 IP 只读身份（P1-1）——一律 Member，refresh 绝不新增绑定、也不看请求里自报的设备钥匙
            var sessionRole = user.Role;
            if (authMode == "StaticIp")
                sessionRole = UserRole.Member;

            var issuedAtOffset = DateTimeOffset.UtcNow;
            var issuedAt = issuedAtOffset.ToString("O");
            var expiresAt = issuedAtOffset.Add(AppConstants.AccountSessionLifetime).ToString("O");
            var effectiveDevId = string.IsNullOrWhiteSpace(deviceId) ? $"ip-{normIp}" : deviceId.Trim();
            var sig = _identity.SignAccountSession(user.Username, sessionRole, effectiveDevId, issuedAt, expiresAt);
            Audit("session.refresh", normIp, user.Username, deviceId, "ok", $"mode={authMode} role={sessionRole}");
            return (true, false, "", new UserAccountSession
            {
                Username = user.Username,
                Department = user.Department,
                Role = sessionRole,
                VerifiedIp = normIp,
                AuthMode = authMode,
                HubUrl = hubUrl,
                HubPublicKeyPem = _identity.PublicKeyPem,
                IssuedAt = issuedAt,
                ExpiresAt = expiresAt,
                Signature = sig
            });
        }
    }

    /// <summary>
    /// 判定请求者的管理角色。安全约定（第三轮复审第 2 项）：
    /// 1) 只认 ECDSA 设备签名，或本机工作台专用的 X-LanDoc-Admin 令牌；
    /// 2) 不再因为「来源 IP 是 loopback」就授予超级管理员——一旦在中心前面挂 HTTPS 反向代理，
    ///    所有外部请求的 RemoteIpAddress 都会变成 127.0.0.1，等于把整个中心交给任何能访问的人；
    /// 3) 不再因为「来源 IP 命中管理员的固定 IP」就授予管理员——同网段 ARP 欺骗可冒用该 IP。
    /// 固定 IP 只保留给「只读检索」场景（由 PeerAuthService 单独判定），管理写操作一律要签名或令牌。
    /// </summary>
    /// <summary>请求是否携带本机工作台专用令牌（只有本机 node_identity.json 里才有）。</summary>
    private bool IsLocalAdminToken(IReadOnlyDictionary<string, string>? headers)
    {
        if (headers is null) return false;
        if (!headers.TryGetValue("X-LanDoc-Admin", out var token)) return false;
        if (string.IsNullOrWhiteSpace(token)) return false;
        if (string.IsNullOrWhiteSpace(_identity.LocalAdminToken)) return false;
        // 复审 A-12：恒定时间比较
        var a = Encoding.UTF8.GetBytes(token);
        var b = Encoding.UTF8.GetBytes(_identity.LocalAdminToken);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    /// <summary>是否携带本机工作台专用令牌（端点层判定「本机请求」用；语义同 IsLocalAdminToken）。</summary>
    public bool IsLocalAdminRequest(IReadOnlyDictionary<string, string>? headers)
        => IsLocalAdminToken(headers);

    public UserRole? GetRequestActorRole(string clientIp, string method, string pathAndQuery, IReadOnlyDictionary<string, string>? headers,
        string? bodySha256 = null)
    {
        var normIp = NetworkUtils.NormalizeIp(clientIp);
        lock (_usersLock)
        {
            UserRole? matchedSigRole = null;
            string? devId = null, sig = null;
            foreach (var u in _users.Values.Where(u => u.DeletedAtUnix == 0 && u.Enabled))
            {
                if (VerifyUserDeviceHeadersUnsafe(u, method, pathAndQuery, headers, out var dev, bodySha256, consumeReplay: false) && dev is not null)
                {
                    // 复审 A-1：固定 IP 登录顺手绑定的设备钥匙只给只读检索，不授予管理角色
                    if (dev.BoundSource.Equals("StaticIp", StringComparison.OrdinalIgnoreCase)) continue;
                    if (matchedSigRole is null || u.Role > matchedSigRole)
                        matchedSigRole = u.Role;
                    devId ??= dev.DeviceId;
                    sig ??= headers?["X-LanDoc-Sig"];
                }
            }
            if (matchedSigRole is not null)
            {
                // 同一 (设备, nonce/签名) 在时间窗内只用一次（复审 A-3 / P4 / P0-2 重放）
                string? replayNonce = null;
                headers?.TryGetValue("X-LanDoc-Nonce", out replayNonce);
                if (!NodeIdentityStore.TryConsumeSeenRequest(devId, sig, nonce: replayNonce)) return null;
                return matchedSigRole;
            }
        }

        // 本机工作台：必须是严格 loopback 且携带本机管理员令牌（令牌只存在本机 node_identity.json）
        if (!NetworkUtils.IsLoopback(normIp)) return null;
        return IsLocalAdminToken(headers) ? UserRole.SuperAdmin : null;
    }

    public bool IsHubAdminRequest(string clientIp, string method, string pathAndQuery, IReadOnlyDictionary<string, string>? headers)
        => GetRequestActorRole(clientIp, method, pathAndQuery, headers) is UserRole.Admin or UserRole.SuperAdmin;

    public bool VerifyPeerHubSyncRequest(
        string method,
        string path,
        string rawBody,
        IReadOnlyDictionary<string, string> headers,
        IReadOnlyCollection<string>? trustedPeerKeys)
    {
        if (!headers.TryGetValue("X-LanDoc-Device", out var devId) ||
            !headers.TryGetValue("X-LanDoc-Ts", out var ts) ||
            !headers.TryGetValue("X-LanDoc-Nonce", out var nonce) ||
            !headers.TryGetValue("X-LanDoc-Body-Sha256", out var bodySha) ||
            !headers.TryGetValue("X-LanDoc-Sig", out var sig) ||
            string.IsNullOrWhiteSpace(devId) ||
            string.IsNullOrWhiteSpace(nonce))
            return false;

        // 安全红线（第三轮复审第 3 项）：同步节点只认「中心自身」与「显式登记的对端中心公钥」。
        // 绝不把管理员的个人设备公钥算作合法同步钥匙——否则任意一台管理员笔记本沦陷，
        // 就等于拿到了改写全院账号、角色与固定 IP 的能力。
        var candidateKeys = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(_identity.PublicKeyPem))
            candidateKeys.Add(_identity.PublicKeyPem.Trim());
        foreach (var tk in trustedPeerKeys ?? [])
        {
            if (!string.IsNullOrWhiteSpace(tk))
                candidateKeys.Add(tk.Trim());
        }

        if (!candidateKeys.Any(k => NodeIdentityStore.VerifySyncPayload(k, method, path, rawBody, devId, ts, nonce, bodySha, sig)))
            return false;

        return TryConsumeSyncNonce(devId.Trim(), nonce.Trim());
    }

    private bool TryConsumeSyncNonce(string deviceId, string nonce)
    {
        var nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (_syncNonces.Count > 512)
        {
            foreach (var kv in _syncNonces)
            {
                if (nowSec - kv.Value > 600)
                    _syncNonces.TryRemove(kv.Key, out _);
            }
        }
        return _syncNonces.TryAdd($"{deviceId}|{nonce}", nowSec);
    }

    private HubUserAccount? FindUserByNameUnsafe(string rawName)
    {
        var clean = (rawName ?? "").Trim();
        if (string.IsNullOrEmpty(clean)) return null;
        if (_users.TryGetValue(clean, out var exact) && exact.DeletedAtUnix == 0) return exact;
        var baseClean = StripNote(clean);
        return _users.Values.FirstOrDefault(u => u.DeletedAtUnix == 0 && StripNote(u.Username).Equals(baseClean, StringComparison.OrdinalIgnoreCase));
    }

    private static string StripNote(string name)
    {
        var s = (name ?? "").Trim();
        int idx = s.IndexOfAny(['(', '（']);
        return idx > 0 ? s[..idx].Trim() : s;
    }

    /// <summary>
    /// 绑定设备钥匙。返回 false = 被拒绝：设备标识与公钥不匹配（复审 A-7），或在没有激活码 / 本机令牌的情况下
    /// 试图给已绑定设备换钥匙（此时只刷新最近使用信息）。
    /// </summary>
    private bool BindDeviceToUserUnsafe(HubUserAccount user, string deviceId, string label, string publicKeyPem, string ip,
        string boundSource, bool allowKeyReplacement)
    {
        deviceId = (deviceId ?? "").Trim();
        if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(publicKeyPem)) return false;
        if (!DeviceIdMatchesKey(deviceId, publicKeyPem))
        {
            Audit("device.bind-rejected", ip, user.Username, deviceId, "rejected", "设备标识与设备公钥不匹配");
            return false;
        }
        var now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        var nowOffset = DateTimeOffset.UtcNow;
        user.RevokedDevices.Remove(deviceId);
        var existing = user.BoundDevices.FirstOrDefault(d => d.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            if (!allowKeyReplacement && !string.Equals(existing.PublicKeyPem?.Trim(), publicKeyPem.Trim(), StringComparison.Ordinal))
            {
                Audit("device.key-replace", ip, user.Username, deviceId, "ignored", "非激活码/本机令牌路径试图更换已绑定设备的公钥");
                existing.LastIp = ip;
                existing.LastUsedAt = now;
                return false;
            }
            existing.PublicKeyPem = publicKeyPem;
            if (!string.IsNullOrWhiteSpace(label)) existing.DeviceLabel = label;
            existing.BoundAt = nowOffset.ToString("O");
            existing.LastIp = ip;
            existing.LastUsedAt = now;
            if (!string.IsNullOrWhiteSpace(boundSource)) existing.BoundSource = boundSource;
        }
        else
        {
            user.BoundDevices.Add(new BoundDevice
            {
                DeviceId = deviceId,
                DeviceLabel = label,
                PublicKeyPem = publicKeyPem,
                BoundAt = nowOffset.ToString("O"),
                LastIp = ip,
                LastUsedAt = now,
                BoundSource = string.IsNullOrWhiteSpace(boundSource) ? "Legacy" : boundSource
            });
        }
        Audit("device.bind", ip, user.Username, deviceId, "ok", $"source={boundSource}");
        return true;
    }

    public (bool Ok, string Error, DepartmentRosterSnapshot? Snapshot) GetDepartmentRosterForRequest(
        string clientIp,
        string method,
        string pathAndQuery,
        IReadOnlyDictionary<string, string>? headers,
        string? requestedUser = null)
    {
        var normIp = NetworkUtils.NormalizeIp(clientIp);
        lock (_usersLock)
        {
            HubUserAccount? caller = null;
            if (headers is not null)
            {
                caller = _users.Values
                    .Where(u => u.DeletedAtUnix == 0 && u.Enabled)
                    .FirstOrDefault(u => VerifyUserDeviceHeadersUnsafe(u, method, pathAndQuery, headers, out _));
            }
            // P1-3：本机路径必须“严格回环 + 本机管理员令牌”，不再把本机网卡 IP（IsLoopbackOrLocal）当成本机。
            // 否则任何能从本机网卡定位到中心的局域网请求都能把全院花名册（含每人设备与固定 IP）拉走。
            bool localProven = NetworkUtils.IsLoopback(normIp) && IsLocalAdminToken(headers);
            if (caller is null && !localProven)
            {
                caller = _users.Values.FirstOrDefault(u =>
                    u.DeletedAtUnix == 0 && u.Enabled &&
                    u.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == normIp));
            }
            if (caller is null && localProven)
            {
                if (!string.IsNullOrWhiteSpace(requestedUser))
                    caller = FindUserByNameUnsafe(requestedUser);
                caller ??= _users.Values
                    .Where(u => u.DeletedAtUnix == 0 && u.Enabled)
                    .OrderByDescending(u => u.Role == UserRole.SuperAdmin)
                    .FirstOrDefault();
            }

            if (caller is null || caller.DeletedAtUnix > 0 || !caller.Enabled)
                return (false, "未找到已激活的院内账号或无权同步部门名单", null);

            return (true, "", BuildDepartmentSnapshotUnsafe(caller));
        }
    }

    public DepartmentRosterSnapshot? GetDepartmentRosterForUser(string username)
    {
        lock (_usersLock)
        {
            var user = FindUserByNameUnsafe(username);
            if (user is null || user.DeletedAtUnix > 0 || !user.Enabled) return null;
            return BuildDepartmentSnapshotUnsafe(user);
        }
    }

    private DepartmentRosterSnapshot BuildDepartmentSnapshotUnsafe(HubUserAccount caller)
    {
        // 「部门」指登记中心花名册中的全部启用成员（各专业所均属同一部门，专业所仅用于界面分组筛选）
        const string scopeDeptTag = "ALL";
        var matchingUsers = _users.Values
            .Where(u => u.DeletedAtUnix == 0 && u.Enabled)
            .OrderBy(u => u.Department, StringComparer.OrdinalIgnoreCase)
            .ThenBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var members = matchingUsers.Select(u => new DepartmentMemberAuth
        {
            Username = u.Username,
            Department = u.Department.Trim(),
            // 第二批 P1-9：角色随花名册下发；
            // 第五批·灰度兼容：Role 带 [JsonIgnore]，**不进 Members 的 JSON** —— 老客户端(v1.2.30~v1.2.36)
            // 的 DepartmentMemberAuth 没有 Role，丢掉这个字段再重新序列化验签会整份失败。
            // 角色改走快照外层的 MemberRoles + RolesSignature 独立签名（下面）。
            Role = u.Role,
            StaticIps = u.StaticIps.Where(s => !string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            BoundDevices = u.BoundDevices
                .Where(d => !string.IsNullOrWhiteSpace(d.DeviceId) && !string.IsNullOrWhiteSpace(d.PublicKeyPem))
                .Select(d => new BoundDevice
                {
                    DeviceId = d.DeviceId,
                    DeviceLabel = d.DeviceLabel,
                    PublicKeyPem = d.PublicKeyPem
                })
                .ToList()
        }).ToList();

        // Members 的规范字节必须与 v1.2.36 完全一致（只含 username / department / staticIps / boundDevices，
        // BoundDevice 也只写 v1.2.36 那 9 个字段）：老客户端重新序列化才能得到同一串字节、验签才能通过。
        var canonicalJson = DepartmentRosterSnapshot.SerializeMembersCanonical(members);
        var rv = RosterVersion;

        // 【第五批·灰度兼容】角色表：按用户名排序（StringComparer.OrdinalIgnoreCase）后单独签名。
        var memberRoles = new Dictionary<string, UserRole>(StringComparer.OrdinalIgnoreCase);
        foreach (var u in matchingUsers)
            memberRoles[u.Username.Trim()] = u.Role;
        var rolesJson = JsonSerializer.Serialize(
            memberRoles.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                       .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase),
            DepartmentRosterSnapshot.CanonicalOpts);

        return new DepartmentRosterSnapshot
        {
            Department = scopeDeptTag,
            RosterVersion = rv,
            SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
            HubDeviceId = _identity.DeviceId,
            Signature = _identity.SignDepartmentRoster(scopeDeptTag, rv, canonicalJson),
            Members = members,
            MemberRoles = memberRoles,
            RolesSignature = _identity.SignDepartmentRosterRoles(scopeDeptTag, rv, rolesJson)
        };
    }

    public string? ResolvePublishedPackagePath(WorkspaceConfig cfg)
    {
        if (!string.IsNullOrWhiteSpace(cfg.HubPackageZipPath) && File.Exists(cfg.HubPackageZipPath.Trim()))
            return Path.GetFullPath(cfg.HubPackageZipPath.Trim());

        foreach (var cand in new[]
                 {
                     Path.Combine(AppContext.BaseDirectory, "LanDocShare.zip"),
                     Path.Combine(AppContext.BaseDirectory, "..", "LanDocShare.zip"),
                     Path.Combine(_stateDir, "..", "LanDocShare.zip")
                 })
        {
            var full = Path.GetFullPath(cand);
            if (File.Exists(full))
                return full;
        }
        return null;
    }

    public ReleaseManifestDto GetPublishedReleaseInfo(WorkspaceConfig cfg)
    {
        string? zipPath = ResolvePublishedPackagePath(cfg);

        if (string.IsNullOrEmpty(zipPath))
        {
            return new ReleaseManifestDto
            {
                Available = false,
                Version = AppConstants.Version,
                HubDeviceId = _identity.DeviceId
            };
        }

        var zipInfo = new FileInfo(zipPath);
        var zipDir = Path.GetDirectoryName(zipPath)!;
        var latestJsonPath = File.Exists(Path.Combine(zipDir, "latest.json"))
            ? Path.Combine(zipDir, "latest.json")
            : (File.Exists(Path.Combine(zipDir, "..", "latest.json")) ? Path.GetFullPath(Path.Combine(zipDir, "..", "latest.json")) : "");
        long jsonTicks = !string.IsNullOrEmpty(latestJsonPath) && File.Exists(latestJsonPath)
            ? new FileInfo(latestJsonPath).LastWriteTimeUtc.Ticks
            : 0;
        return GetPublishedReleaseWithFlavor(cfg).Manifest;
    }

    /// <summary>同 GetPublishedReleaseInfo，但一并返回 latest.json 里的发布形态 flavor（第十轮 T9：flavor 非空时进签名串）。</summary>
    public (ReleaseManifestDto Manifest, string Flavor) GetPublishedReleaseWithFlavor(WorkspaceConfig cfg)
    {
        string? zipPath = ResolvePublishedPackagePath(cfg);

        if (string.IsNullOrEmpty(zipPath))
        {
            return (new ReleaseManifestDto
            {
                Available = false,
                Version = AppConstants.Version,
                HubDeviceId = _identity.DeviceId
            }, "");
        }

        var zipInfo = new FileInfo(zipPath);
        var zipDir = Path.GetDirectoryName(zipPath)!;
        var latestJsonPath = File.Exists(Path.Combine(zipDir, "latest.json"))
            ? Path.Combine(zipDir, "latest.json")
            : (File.Exists(Path.Combine(zipDir, "..", "latest.json")) ? Path.GetFullPath(Path.Combine(zipDir, "..", "latest.json")) : "");
        long jsonTicks = !string.IsNullOrEmpty(latestJsonPath) && File.Exists(latestJsonPath)
            ? new FileInfo(latestJsonPath).LastWriteTimeUtc.Ticks
            : 0;
        var cacheKey = $"{zipPath}|{zipInfo.Length}|{zipInfo.LastWriteTimeUtc.Ticks}|{latestJsonPath}|{jsonTicks}";

        lock (_releaseCacheLock)
        {
            if (_releaseCache is { } cached && cached.CacheKey == cacheKey)
                return (cached.Manifest, cached.Flavor);
        }

        string version = AppConstants.Version;
        string releasedAt = zipInfo.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss");
        var notes = new List<string>();
        string releaseSignature = "";
        string releaseKeyFingerprint = "";
        string flavor = "";
        if (!string.IsNullOrEmpty(latestJsonPath) && File.Exists(latestJsonPath))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(latestJsonPath, Encoding.UTF8));
                var root = doc.RootElement;
                if (root.TryGetProperty("version", out var vp) && !string.IsNullOrWhiteSpace(vp.GetString()))
                    version = vp.GetString()!.Trim();
                if (root.TryGetProperty("released_at", out var rp) && !string.IsNullOrWhiteSpace(rp.GetString()))
                    releasedAt = rp.GetString()!.Trim();
                // 发版签名由打包机上的 release_key_tool.py 写入；中心只负责原样转发。
                if (root.TryGetProperty("release_signature", out var rsp) && !string.IsNullOrWhiteSpace(rsp.GetString()))
                    releaseSignature = rsp.GetString()!.Trim();
                if (root.TryGetProperty("release_key_fingerprint", out var rkp) && !string.IsNullOrWhiteSpace(rkp.GetString()))
                    releaseKeyFingerprint = rkp.GetString()!.Trim();
                // 发布形态（第十轮 T9）：可选字段，缺省 ""；只接受合法值，非法值按缺省处理
                if (root.TryGetProperty("flavor", out var flp) && !string.IsNullOrWhiteSpace(flp.GetString()) &&
                    NodeIdentityStore.IsValidReleaseFlavor(flp.GetString()))
                    flavor = flp.GetString()!.Trim().ToLowerInvariant();
                if (root.TryGetProperty("notes", out var np))
                {
                    if (np.ValueKind == JsonValueKind.Array)
                        notes.AddRange(np.EnumerateArray().Select(x => x.GetString() ?? "").Where(s => !string.IsNullOrWhiteSpace(s)));
                    else if (np.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(np.GetString()))
                        notes.Add(np.GetString()!);
                }
            }
            catch { }
        }

        string sha256;
        using (var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            sha256 = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        long size = zipInfo.Length;
        var manifest = new ReleaseManifestDto
        {
            Available = true,
            Version = version,
            Sha256 = sha256,
            Size = size,
            ReleasedAt = releasedAt,
            Notes = notes,
            DownloadUrl = "/download",
            HubDeviceId = _identity.DeviceId,
            // 兼容路径：中心身份私钥签名（阶段1/2）。客户端在拿不到发版签名时才会回退到它。
            // flavor 非空时进签名串（第十轮 T9）；旧清单（无 flavor）签名串不变，新旧互认。
            Signature = _identity.SignReleaseManifest(version, sha256, size, flavor),
            ReleaseSignature = releaseSignature,
            ReleaseKeyFingerprint = releaseKeyFingerprint
        };

        lock (_releaseCacheLock)
            _releaseCache = (cacheKey, manifest, flavor);

        return (manifest, flavor);
    }

    /// <summary>与标准包同目录的便携版包名（打包脚本产出）。</summary>
    public const string PortableZipFileName = "LanDocShare-portable.zip";
    /// <summary>与标准包同目录的便携版清单（带发版签名，flavor = self-contained）。</summary>
    public const string PortableManifestFileName = "latest-portable.json";

    private (string CacheKey, ReleaseManifestDto? Manifest) _portableCache = ("", null);

    /// <summary>
    /// 便携版（self-contained，解压即用）的更新包。v1.2.28 起中心同时下发两种发布形态，客户端按自身安装形态选择；
    /// 以前中心只有依赖运行时的标准包，便携版要么不能一键更新，要么被标准包覆盖后留下两套运行时。
    /// 任一文件缺失、清单与实际文件不一致、或没有发版签名 → 返回 null（只提供标准包）。
    /// </summary>
    public ReleaseManifestDto? GetPublishedPortableRelease(WorkspaceConfig cfg)
    {
        string? stdZip = ResolvePublishedPackagePath(cfg);
        if (string.IsNullOrEmpty(stdZip)) return null;
        var dir = Path.GetDirectoryName(stdZip)!;
        string zipPath = Path.Combine(dir, PortableZipFileName);
        string manifestPath = Path.Combine(dir, PortableManifestFileName);
        if (!File.Exists(zipPath) || !File.Exists(manifestPath)) return null;

        var zipInfo = new FileInfo(zipPath);
        long jsonTicks = new FileInfo(manifestPath).LastWriteTimeUtc.Ticks;
        var cacheKey = $"{zipPath}|{zipInfo.Length}|{zipInfo.LastWriteTimeUtc.Ticks}|{manifestPath}|{jsonTicks}";
        lock (_releaseCacheLock)
        {
            if (_portableCache.CacheKey == cacheKey) return _portableCache.Manifest;
        }

        ReleaseManifestDto? result = null;
        try
        {
            string version = "", sha256 = "", releasedAt = zipInfo.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"), releaseSignature = "", fingerprint = "";
            var notes = new List<string>();
            using (var doc = JsonDocument.Parse(File.ReadAllText(manifestPath, Encoding.UTF8)))
            {
                var root = doc.RootElement;
                if (root.TryGetProperty("version", out var vp)) version = (vp.GetString() ?? "").Trim();
                if (root.TryGetProperty("sha256", out var sp)) sha256 = (sp.GetString() ?? "").Trim().ToLowerInvariant();
                if (root.TryGetProperty("released_at", out var rp) && !string.IsNullOrWhiteSpace(rp.GetString())) releasedAt = rp.GetString()!.Trim();
                if (root.TryGetProperty("release_signature", out var rsp)) releaseSignature = (rsp.GetString() ?? "").Trim();
                if (root.TryGetProperty("release_key_fingerprint", out var rkp)) fingerprint = (rkp.GetString() ?? "").Trim();
                if (root.TryGetProperty("notes", out var np))
                {
                    if (np.ValueKind == JsonValueKind.Array)
                        notes.AddRange(np.EnumerateArray().Select(x => x.GetString() ?? "").Where(s => !string.IsNullOrWhiteSpace(s)));
                    else if (np.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(np.GetString()))
                        notes.Add(np.GetString()!);
                }
            }
            string actualSha;
            using (var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                actualSha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            long size = zipInfo.Length;
            // 清单必须与实际文件一致且带发版签名：宁可不下发便携版更新，也不能下发一个客户端验不过的清单
            if (version.Length > 0 && sha256.Length == 64 && string.Equals(sha256, actualSha, StringComparison.OrdinalIgnoreCase) && releaseSignature.Length > 0)
            {
                result = new ReleaseManifestDto
                {
                    Available = true,
                    Version = version,
                    Sha256 = actualSha,
                    Size = size,
                    ReleasedAt = releasedAt,
                    Notes = notes,
                    DownloadUrl = "/download-portable",
                    HubDeviceId = _identity.DeviceId,
                    // 中心身份签名把 flavor 一并签进去（与发版签名同规范串）
                    Signature = _identity.SignReleaseManifest(version, actualSha, size, "self-contained"),
                    ReleaseSignature = releaseSignature,
                    ReleaseKeyFingerprint = fingerprint
                };
            }
        }
        catch
        {
            result = null;
        }

        lock (_releaseCacheLock)
            _portableCache = (cacheKey, result);
        return result;
    }

    private bool VerifyUserDeviceHeadersUnsafe(
        HubUserAccount user,
        string method,
        string pathAndQuery,
        IReadOnlyDictionary<string, string>? headers,
        out BoundDevice? matched,
        string? bodySha256 = null,
        bool consumeReplay = true,
        bool requireV2ForBody = true)
    {
        matched = null;
        if (headers is null) return false;
        if (!headers.TryGetValue("X-LanDoc-Device", out var devId) ||
            !headers.TryGetValue("X-LanDoc-Ts", out var ts) ||
            !headers.TryGetValue("X-LanDoc-Sig", out var sig) ||
            string.IsNullOrWhiteSpace(devId))
            return false;

        var bound = user.BoundDevices.FirstOrDefault(d =>
            d.DeviceId.Equals(devId, StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(d.PublicKeyPem));
        if (bound is null) return false;

        bool verified;
        headers.TryGetValue("X-LanDoc-Nonce", out var nonce);
        if (!string.IsNullOrWhiteSpace(nonce))
        {
            // v2 签名（第十轮基础契约）：签名里绑定了 nonce、「打给谁」（主机:端口）与请求体哈希（复审 A-3）。
            headers.TryGetValue("X-LanDoc-Target", out var target);
            // P1-4：v2 请求必须声明目标（以前空 Target 直接放行，等于不绑定「打给谁」）
            if (string.IsNullOrWhiteSpace(target)) return false;
            // P1-4：目标必须就是本机（本连接本地终点 / 本机网卡 IP / 本机配置对外域名）
            if (!IsSignatureTargetLocal(target, headers, KnownSelfHubUrls())) return false;
            // P1-4：带请求体时**只**按 bodySha256 验，不再允许先用 bodySha256=null 验过（那样改包重放验不出来）
            var bodyForSig = string.IsNullOrWhiteSpace(bodySha256) ? "" : bodySha256;
            verified = NodeIdentityStore.VerifyRequestSignature(bound.PublicKeyPem, method, pathAndQuery, devId, ts, sig, 300, nonce, target, bodyForSig, requireV2: true);
        }
        else
        {
            // P1-4：带请求体的请求默认不再降级到旧格式（旧格式不绑定请求体哈希）。
            // 第五批·灰度兼容：/register 与 /api/v2/auth/refresh 传 requireV2ForBody:false ——
            // v1.2.30~v1.2.36 的老客户端在首次心跳/首轮刷新时（拿到中心版本前）只会发 v1 签名，
            // 一刀切会让过渡期办公 Wi-Fi 笔记本首轮 403/401。管理写接口仍强制 true，安全强度不降。
            if (requireV2ForBody && !string.IsNullOrWhiteSpace(bodySha256)) return false;
            verified = NodeIdentityStore.VerifyRequestSignature(bound.PublicKeyPem, method, pathAndQuery, devId, ts, sig);
        }
        if (!verified) return false;
        // 同一 (设备, 签名) 在时间窗内只能用一次（复审 A-3 / P4：签名可跨来源 IP 重放）。
        // P0-2：v2 请求按一次性 nonce 去重；旧格式按低 S 规范化签名去重。
        if (consumeReplay && !NodeIdentityStore.TryConsumeSeenRequest(devId, sig, nonce: nonce)) return false;
        matched = bound;
        return true;
    }

    /// <summary>请求头字典里由端点层写入的「本连接本地终点」（ip:port）。请求头里的同名项一律被覆盖，发送方伪造不了。</summary>
    public const string LocalAuthorityKey = "__landoc_local_authority";

    private static string NormalizeAuthority(string? s)
    {
        var t = (s ?? "").Trim().ToLowerInvariant();
        if (t.EndsWith(":80", StringComparison.Ordinal) || t.EndsWith(":443", StringComparison.Ordinal))
            t = t[..t.LastIndexOf(':')];
        return t;
    }

    private static bool TrySplitHostPort(string? authority, out string host, out int port)
    {
        host = "";
        port = -1;
        var t = (authority ?? "").Trim();
        if (t.StartsWith('['))
        {
            var end = t.IndexOf(']');
            if (end < 0) return false;
            host = t[1..end];
            return end + 2 >= t.Length || (t[end + 1] == ':' && int.TryParse(t[(end + 2)..], out port));
        }
        var idx = t.LastIndexOf(':');
        if (idx < 0)
        {
            host = t;
            return true;
        }
        host = t[..idx];
        return int.TryParse(t[(idx + 1)..], out port);
    }

    /// <summary>v2 签名里声明的目标（host:port）是否就是本机（不带本机域名候选的重载）。</summary>
    internal static bool IsSignatureTargetLocal(string target, IReadOnlyDictionary<string, string> headers)
        => IsSignatureTargetLocal(target, headers, null);

    /// <summary>
    /// P1-4：签名声明的目标是否就是本机。
    /// - 与本连接的本地终点（ip:port）完全一致 → 是；
    /// - 端口一致且主机是本机某块网卡的 IP / 回环 → 是；
    /// - 主机是域名时：与本机配置的 RegistryUrl / 备用中心 URL 主机名一致也算本机
    ///   （中心用域名对外服务时，客户端签的就是域名，以前一律 false 会拒掉诚实请求）；
    /// - 拿不到本地终点（非 HTTP 调用，单元测试）→ 跳过（返回 true），判定交给签名本身。
    /// </summary>
    internal static bool IsSignatureTargetLocal(string target, IReadOnlyDictionary<string, string> headers,
        IReadOnlyList<string>? knownSelfUrls)
    {
        if (!headers.TryGetValue(LocalAuthorityKey, out var local) || string.IsNullOrWhiteSpace(local))
            return true;
        if (string.IsNullOrWhiteSpace(target)) return false;
        var decl = NormalizeAuthority(target);
        var self = NormalizeAuthority(local);
        if (string.Equals(decl, self, StringComparison.Ordinal)) return true;

        // 先拆出主机名再判 IP/域名（不能拿整个 "host:port" 去做 IPAddress.TryParse，
        // 那永远失败，所有 IP 形式都会被当成域名走下面那条分支）。
        var declHostOnly = StripPort(decl);
        // 域名形态：只认「本机配置里的中心地址主机名」与本机 host 名，其余一律拒。
        if (!System.Net.IPAddress.TryParse(StripBrackets(declHostOnly), out _))
        {
            var selfHostOnly = StripPort(self);
            if (string.Equals(declHostOnly, selfHostOnly, StringComparison.OrdinalIgnoreCase)) return true;
            foreach (var url in knownSelfUrls ?? [])
            {
                if (string.IsNullOrWhiteSpace(url)) continue;
                if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u)) continue;
                if (string.Equals(u.Host, declHostOnly, StringComparison.OrdinalIgnoreCase)) return true;
            }
            try
            {
                var machine = System.Net.Dns.GetHostName();
                if (!string.IsNullOrWhiteSpace(machine) &&
                    string.Equals(machine, declHostOnly, StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch { }
            return false;
        }

        if (!TrySplitHostPort(decl, out var declHost, out var declPort) || !TrySplitHostPort(self, out _, out var selfPort))
            return false;
        // 端口必须一致；主机必须是本机地址（多网卡机器可能从另一张网卡连进来）
        if (declPort != selfPort) return false;
        return NetworkUtils.IsLoopbackOrLocal(declHost);
    }

    private static string StripBrackets(string host)
        => host.StartsWith('[') && host.Contains(']') ? host[1..host.IndexOf(']')] : host;

    private static string StripPort(string authority)
    {
        if (authority.StartsWith('['))
        {
            var end = authority.IndexOf(']');
            return end < 0 ? authority : authority[1..end];
        }
        var idx = authority.LastIndexOf(':');
        return idx < 0 ? authority : authority[..idx];
    }

    /// <summary>本机配置里的「自己的中心地址」候选（域名比对用）。</summary>
    private List<string> KnownSelfHubUrls()
    {
        var list = new List<string>();
        try
        {
            var cfg = _getConfig?.Invoke();
            if (cfg is not null)
            {
                if (!string.IsNullOrWhiteSpace(cfg.RegistryUrl)) list.Add(cfg.RegistryUrl!);
                foreach (var b in cfg.BackupRegistryUrls ?? []) if (!string.IsNullOrWhiteSpace(b)) list.Add(b);
            }
        }
        catch { }
        return list;
    }
}

public static class RegistryHubServerHost
{
    public static WebApplication BuildHubApp(
        RegistryHubStore store,
        Func<WorkspaceConfig> getConfig,
        int port,
        System.Security.Cryptography.X509Certificates.X509Certificate2? certificate = null,
        bool enableBackgroundProbe = true)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        // 有证书就上 HTTPS（复审第 2a 项：登录会明文传一次性激活码，裸 HTTP 在同网段可被嗅探）。
        // 证书由调用方通过环境变量或设置提供，见 LanDocRuntimeHost.HubCertificate。
        builder.WebHost.ConfigureKestrel(k =>
        {
            // P3-6：在传输层就把请求体限在 4 MB（应用层另有 2 MB 的业务上限）。
            // 原来 Kestrel 默认是 30 MB，一个未经认证的 POST 就能让进程为几十 MB 的 body 分配缓冲区；
            // 传输层限死后，超限请求在读取阶段就被 413 拒掉，根本不会走进 MemoryStream。
            k.Limits.MaxRequestBodySize = 4 * 1024 * 1024;
            if (certificate is not null)
                k.ListenAnyIP(port, endpoint => endpoint.UseHttps(certificate));
            else
                k.ListenAnyIP(port);
        });

        // P3-6：中心接受的 Host 只允许三类：回环（浏览器在本机直接访问）、IP 字面量（内网用 IP 互相访问）、
        // 以及调用方显式配置的 RegistryUrl / BackupRegistryUrls 主机（用域名反代时）。
        // 其余一律 421 Misdirected Request —— 防止别人拿自己的域名解析到中心 IP、
        // 把中心页面套在仿冒站点上（DNS rebinding / 域名伪装点击劫持）。
        var allowedHubHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "localhost", "127.0.0.1", "::1" };
        try
        {
            var cfgForHosts = getConfig();
            foreach (var raw in new[] { cfgForHosts.RegistryUrl }.Concat(cfgForHosts.BackupRegistryUrls ?? []))
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                if (Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var hu) && !string.IsNullOrWhiteSpace(hu.Host))
                    allowedHubHosts.Add(hu.Host.Trim('[', ']'));
            }
        }
        catch { }
        static bool IsAllowedHubHost(HttpContext ctx, HashSet<string> allowed)
        {
            var host = ctx.Request.Host.Host;
            if (string.IsNullOrWhiteSpace(host)) return false;
            host = host.Trim('[', ']');
            if (allowed.Contains(host)) return true;
            // IP 字面量放行（内网用 IP 直连是最常见的部署形态；域名必须显式配置）
            return System.Net.IPAddress.TryParse(host, out _);
        }

        var app = builder.Build();
        if (enableBackgroundProbe)
        {
            app.Lifetime.ApplicationStarted.Register(() =>
            {
                var stopping = app.Lifetime.ApplicationStopping;
                _ = Task.Run(async () =>
                {
                    while (!stopping.IsCancellationRequested)
                    {
                        try { await Task.Delay(TimeSpan.FromSeconds(15), stopping).ConfigureAwait(false); }
                        catch (OperationCanceledException) { break; }
                        try { await store.RunReverseProbeBatchAsync(forceAllActive: false, stopping).ConfigureAwait(false); }
                        catch (OperationCanceledException) { break; }
                        catch { }
                    }
                }, stopping);
            });
        }
        // P3：中心的基础安全响应头。中心是全院唯一的信任锚，页面里既渲染库名也渲染 URL，
        // 不加 nosniff 就允许浏览器把响应当脚本执行、不加 X-Frame-Options 就能被第三方站点套 iframe
        // 做点击劫持（诱导管理员点「删除账号」）。
        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            // P3-6：基础 CSP。中心自己只返回 JSON + 一张极简静态首页（内联 style、无脚本），
            // 所以默认可以收到最紧：只要同源 + 内联样式，其余全部 none。
            // 这样即便某条响应被注入 HTML/脚本，浏览器也不会执行它、不会外联任何地方。
            ctx.Response.Headers["Content-Security-Policy"] =
                "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; " +
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
            // P3-6：Host 校验（见上方 allowedHubHosts）
            if (!IsAllowedHubHost(ctx, allowedHubHosts))
            {
                ctx.Response.StatusCode = StatusCodes.Status421MisdirectedRequest;
                ctx.Response.ContentType = "application/json; charset=utf-8";
                await ctx.Response.WriteAsync("{\"error\":\"unexpected host\"}", ctx.RequestAborted);
                return;
            }
            try
            {
                await next();
            }
            catch (BadHttpRequestException ex) when (!ctx.Response.HasStarted)
            {
                // P3：请求体超限（ReadRawBodyAsync 抛 413）在这里统一成 JSON 错误，
                // 而不是让框架回一个 500 —— 中心被大 body 打的时候，调用方要能看清是 413。
                ctx.Response.Clear();
                ctx.Response.StatusCode = ex.StatusCode;
                await ctx.Response.WriteAsJsonAsync(new { error = ex.Message });
            }
        });
        var rateLimiter = new SlidingWindowRateLimiter(150, 60);
        // /libraries 响应体的序列化选项：与 Results.Json 的默认行为一致（Web 默认 + 非 ASCII 不转义），签名与返回用的是同一份字节
        var libsJsonOpts = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };
        // 复审 A-4：同一来源每分钟超过 30 次「带 name 的 /libraries」请求 → 429（防按姓名枚举受限库元数据）
        var nameQueryLimiter = new SlidingWindowRateLimiter(30, 60);
        // P2-2：纯 Skill 代理接口按「身份」限流（SkillToken 按令牌哈希、StaticIp 按用户名各一桶，每分钟 20 次）。
        // 与 IP 级限流（GuardCidr 里的 rateLimiter）叠加、互不替代：同网段多台设备共用出口 IP 时，
        // IP 级先挡住总量，身份级保证单个凭据（比如一个失控的脚本）不能把中心代理的出站并发与带宽吃满。
        var skillIdentityLimiter = new SlidingWindowRateLimiter(20, 60);

        // 读完整请求体：既给 JSON 解析用，也算 SHA-256 供 v2 请求签名（绑定请求体）校验
        // P3：统一 JSON 解析入口 —— 以前 8 个接口直接 JsonDocument.Parse，畸形 JSON 会变成 500（还带堆栈）。
        static JsonDocument? TryParseHubJson(string bodyJson, out IResult? error)
        {
            error = null;
            try
            {
                return JsonDocument.Parse(string.IsNullOrWhiteSpace(bodyJson) ? "{}" : bodyJson);
            }
            catch (JsonException)
            {
                error = Results.Json(new { error = "请求体不是合法的 JSON" }, statusCode: 400);
                return null;
            }
        }

        // P3：请求体上限 2 MB。原来无上限 —— 未认证的 POST /api/v2/auth/login 让任何人能把中心内存吃满
        // （一次几十 MB 的 body 直接进 MemoryStream）。
        const int MaxHubBodyBytes = 2 * 1024 * 1024;
        static async Task<(string Text, string Sha256)> ReadRawBodyAsync(HttpContext ctx)
        {
            using var ms = new MemoryStream();
            var buf = new byte[16 * 1024];
            while (true)
            {
                int read = await ctx.Request.Body.ReadAsync(buf, ctx.RequestAborted);
                if (read <= 0) break;
                if (ms.Length + read > MaxHubBodyBytes)
                    throw new BadHttpRequestException("请求体超过 2 MB 上限", StatusCodes.Status413PayloadTooLarge);
                ms.Write(buf, 0, read);
            }
            var bytes = ms.ToArray();
            // 请求体哈希按「去掉 UTF-8 BOM 之后的字节」计算：v2 请求签名是对字符串的 UTF-8 字节签的（不带 BOM），
            // 某些客户端/代理会在正文前加 BOM，不去掉的话验签必然对不上（1.2.26 回归：登录/刷新静默退回按 IP 认证）
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                bytes = bytes[3..];
            return (Encoding.UTF8.GetString(bytes), Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant());
        }

        bool GuardCidr(HttpContext ctx, out string clientIp)
        {
            clientIp = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1");
            var cfg = getConfig();
            if (!NetworkUtils.IsLoopbackOrLocal(clientIp))
            {
                if (NetworkUtils.IpMatchesCidrs(clientIp, cfg.Fence.DeniedCidrs) ||
                    !NetworkUtils.IpMatchesCidrs(clientIp, cfg.Fence.AllowedIntranetCidrs))
                {
                    ctx.Response.StatusCode = 403;
                    return false;
                }
            }
            if (!rateLimiter.Allow(clientIp))
            {
                ctx.Response.StatusCode = 429;
                return false;
            }
            return true;
        }

        app.MapGet("/api/anchor-challenge", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out _)) return Results.Json(new { error = "forbidden" }, statusCode: ctx.Response.StatusCode);
            var nonce = ctx.Request.Query["nonce"].ToString();
            if (string.IsNullOrWhiteSpace(nonce)) nonce = "ping";
            return Results.Json(new
            {
                ok = true,
                hubId = store.Identity.DeviceId,
                publicKeyPem = store.Identity.PublicKeyPem,
                nonce,
                signature = store.Identity.SignAnchorChallenge(nonce),
                server_time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            });
        });

        app.MapGet("/health", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var q = NetworkUtils.ParseQueryCompat(ctx.Request.QueryString.Value);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var libs = store.GetVisibleLibraries(ip, q.GetValueOrDefault("name", ""), ExtractHeaders(ctx), ctx.Request.Method, pathAndQuery, getConfig().Fence.AllowedIntranetCidrs);
            var release = store.GetPublishedReleaseInfo(getConfig());
            return Results.Json(new
            {
                status = "online",
                service = "landoc-registry",
                version = AppConstants.Version,
                latest_version = release.Available ? release.Version : AppConstants.Version,
                update_release_signature = release.Available ? release.ReleaseSignature : "",
                update_release_key_fingerprint = release.Available ? release.ReleaseKeyFingerprint : "",
                roster_version = store.RosterVersion,
                libraries = libs.Count,
                server_time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            });
        });

        app.MapGet("/api/info", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var q = NetworkUtils.ParseQueryCompat(ctx.Request.QueryString.Value);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var libs = store.GetVisibleLibraries(ip, q.GetValueOrDefault("name", ""), ExtractHeaders(ctx), ctx.Request.Method, pathAndQuery, getConfig().Fence.AllowedIntranetCidrs);
            var release = store.GetPublishedReleaseInfo(getConfig());
            return Results.Json(new
            {
                service = "landoc-registry",
                version = AppConstants.Version,
                latest_version = release.Available ? release.Version : AppConstants.Version,
                update_release_signature = release.Available ? release.ReleaseSignature : "",
                update_release_key_fingerprint = release.Available ? release.ReleaseKeyFingerprint : "",
                roster_version = store.RosterVersion,
                libraries = libs.Count,
                roster_available = File.Exists(store.RosterFilePath)
            });
        });

        app.MapGet("/api/update", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out _)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var (release, flavor) = store.GetPublishedReleaseWithFlavor(getConfig());
            return Results.Json(new
            {
                ok = true,
                available = release.Available,
                version = release.Version,
                sha256 = release.Sha256,
                size = release.Size,
                released_at = release.ReleasedAt,
                notes = release.Notes,
                download_url = release.DownloadUrl,
                hubDeviceId = release.HubDeviceId,
                signature = release.Signature,
                releaseSignature = release.ReleaseSignature,
                releaseKeyFingerprint = release.ReleaseKeyFingerprint,
                // 发布形态（第十轮 T9）：非空时已进 signature 的签名串，客户端须用 VerifyReleaseManifest(..., flavor) 验
                flavor,
                // v1.2.30 起只有一个包，不再下发 portable 子清单（老客户端读到 null 会回落到标准清单）
                portable = (object?)null
            });
        });

        app.MapGet("/libraries", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var q = NetworkUtils.ParseQueryCompat(ctx.Request.QueryString.Value);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var name = q.GetValueOrDefault("name", "");
            // 复审 A-4：未签名的「按姓名查询」每来源每分钟最多 30 次（签名请求来自正常客户端心跳，不计）
            if (!string.IsNullOrWhiteSpace(name) && !ctx.Request.Headers.ContainsKey("X-LanDoc-Sig") && !nameQueryLimiter.Allow(ip))
                return Results.Json(new { error = "too many name queries, slow down" }, statusCode: 429);
            var headers = ExtractHeaders(ctx);
            var libs = store.GetVisibleLibrariesCore(ip, name, headers, ctx.Request.Method, pathAndQuery, getConfig().Fence.AllowedIntranetCidrs,
                out var resolvedCallerName, out var callerProven);
            var callerDev = headers.TryGetValue("X-LanDoc-Device", out var dv) ? dv : "";
            var callerVer = headers.TryGetValue("X-LanDoc-Client-Version", out var cv) ? cv : "";
            var sharingHealth = store.EvaluateCallerSharingHealth(ip, callerDev, callerProven ? resolvedCallerName : "", callerVer);
            if (sharingHealth.CrossLibraryPaused)
            {
                // 保持 200 OK + 结构化 sharing_health，避免触发客户端把 403 当成中心宕机而回退 24h 缓存；
                // 下发列表仅保留调用者自己（移除所有他人库）。
                libs = libs.Where(x => string.Equals(Convert.ToString(x["ip"]), ip, StringComparison.OrdinalIgnoreCase)).ToList();
            }
            var (release, flavor) = store.GetPublishedReleaseWithFlavor(getConfig());
            var payload = new
            {
                count = libs.Count,
                online = libs.Count(x => (bool)x["online"]),
                online_ttl_seconds = (int)RegistryHubStore.OnlineTtlSeconds,
                latest_version = release.Available ? release.Version : AppConstants.Version,
                update_release_signature = release.Available ? release.ReleaseSignature : "",
                update_release_key_fingerprint = release.Available ? release.ReleaseKeyFingerprint : "",
                update_flavor = release.Available ? flavor : "",
                roster_version = store.RosterVersion,
                server_time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                sharing_health = sharingHealth,
                libraries = libs
            };
            // 复审 A-2：响应带签名头（X-LanDoc-Device/Ts/Sig/Nonce），对端中心桥接时验签；老客户端忽略这些头
            // 序列化选项与原来的 Results.Json 完全一致（Web 默认 + 非 ASCII 不转义），否则中文库名会变成 \uXXXX；
            // 验签用的 body 哈希必须与实际返回的字节完全相同
            var body = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, libsJsonOpts));
            var (ts, nonce, sig) = store.SignHubLibrariesResponse(body);
            ctx.Response.Headers["X-LanDoc-Device"] = store.Identity.DeviceId;
            ctx.Response.Headers["X-LanDoc-Ts"] = ts;
            ctx.Response.Headers["X-LanDoc-Nonce"] = nonce;
            ctx.Response.Headers["X-LanDoc-Sig"] = sig;
            return Results.Text(Encoding.UTF8.GetString(body), "application/json");
        });

        app.MapPost("/register", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            try
            {
                var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
                using var doc = JsonDocument.Parse(bodyJson);
                var entry = store.Register(ip, doc.RootElement, ExtractHeaders(ctx), ctx.Request.Method, ctx.Request.Path + ctx.Request.QueryString.Value, bodySha);
                if (enableBackgroundProbe && RegistryHubStore.IsEntryActivelySharing(entry) && entry.LastProbeUnix <= 0)
                {
                    var keyToProbe = entry.Key;
                    _ = Task.Run(() => store.ProbeSingleEntryAsync(keyToProbe, bypassWarmup: false, app.Lifetime.ApplicationStopping));
                }
                var sharingHealth = store.EvaluateCallerSharingHealth(ip, entry.DeviceId, entry.Name, entry.Version);
                var (release, flavor) = store.GetPublishedReleaseWithFlavor(getConfig());
                var latestVer = release.Available ? release.Version : AppConstants.Version;
                bool upgrade = release.Available && SemVerHelper.Compare(latestVer, entry.Version) > 0;
                return Results.Json(new
                {
                    ok = true,
                    server_time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                    key = entry.Key,
                    latest_version = latestVer,
                    upgrade,
                    update_available = upgrade,
                    update_sha256 = release.Available ? release.Sha256 : "",
                    update_size = release.Available ? release.Size : 0,
                    update_notes = release.Available ? release.Notes : new List<string>(),
                    update_signature = release.Available ? release.Signature : "",
                    update_release_signature = release.Available ? release.ReleaseSignature : "",
                    update_release_key_fingerprint = release.Available ? release.ReleaseKeyFingerprint : "",
                    update_flavor = release.Available ? flavor : "",
                    verified = entry.Verified,
                    // 中心自己的软件版本：客户端据此决定后续请求用 v2 签名还是旧格式（老中心不认识 v2 签名）
                    hub_version = AppConstants.Version,
                    roster_version = store.RosterVersion,
                    sharing_health = sharingHealth
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                // P0-1：未认证的登记请求 —— 不写入 _entries、不广播（直接 403）
                return Results.Json(new { error = ex.Message }, statusCode: 403);
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = ex.Message }, statusCode: 400);
            }
        });

        app.MapGet("/roster.csv", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var cfg = getConfig();
            if (!cfg.HubRosterPublic && !(NetworkUtils.IsLoopback(ip) && store.IsLocalAdminRequest(ExtractHeaders(ctx))))
                return Results.Json(new { error = "roster not public" }, statusCode: 403);
            if (!File.Exists(store.RosterFilePath))
                return Results.Json(new { error = "roster not published" }, statusCode: 404);
            return Results.File(store.RosterFilePath, "text/csv; charset=utf-8", "roster.csv");
        });

        static Dictionary<string, string> ExtractHeaders(HttpContext ctx)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in ctx.Request.Headers) dict[h.Key] = h.Value.ToString();
            // 本连接的本地终点（服务端自己的地址），供 v2 请求签名核对「打给谁」；请求头里的同名项一律被覆盖
            dict[RegistryHubStore.LocalAuthorityKey] = ConnectionLocalAuthority(ctx);
            return dict;
        }

        static string ConnectionLocalAuthority(HttpContext ctx)
        {
            try
            {
                var ip = NetworkUtils.NormalizeIp(ctx.Connection.LocalIpAddress?.ToString() ?? "");
                return string.IsNullOrWhiteSpace(ip) ? "" : $"{ip}:{ctx.Connection.LocalPort}";
            }
            catch
            {
                return "";
            }
        }

        app.MapGet("/api/v2/auth/directory-names", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            return Results.Json(new
            {
                ok = true,
                currentIp = ip,
                names = store.GetDirectoryNames()
            });
        });

        app.MapGet("/api/v2/hub/department-roster", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var requestedUser = ctx.Request.Query["username"].ToString();
            var (ok, err, snapshot) = store.GetDepartmentRosterForRequest(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx), requestedUser);
            if (!ok || snapshot is null)
                return Results.Json(new { ok = false, error = err }, statusCode: 403);
            return Results.Json(new { ok = true, snapshot });
        });

        app.MapPost("/api/v2/auth/login", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
            using var doc = TryParseHubJson(bodyJson, out var badJson);
            if (doc is null) return badJson!;
            var root = doc.RootElement;
            var username = root.TryGetProperty("username", out var un) ? un.GetString() ?? "" : "";
            var deviceId = root.TryGetProperty("deviceId", out var di) ? di.GetString() ?? "" : "";
            var pubKey = root.TryGetProperty("publicKeyPem", out var pk) ? pk.GetString() ?? "" : "";
            var devLabel = root.TryGetProperty("deviceLabel", out var dl) ? dl.GetString() ?? "" : "";
            var activationCode = root.TryGetProperty("activationCode", out var ac) ? ac.GetString() ?? "" : "";
            var hostHeader = ctx.Request.Host.Value;
            var hubUrl = string.IsNullOrWhiteSpace(hostHeader) ? $"{(certificate is not null ? "https" : "http")}://127.0.0.1:{port}" : $"{ctx.Request.Scheme}://{hostHeader}";

            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (ok, needsCode, msg, session) = store.AuthenticateUser(
                ip, username, deviceId, pubKey, devLabel, activationCode,
                ExtractHeaders(ctx), ctx.Request.Method, pathAndQuery, hubUrl, bodySha);

            if (!ok)
                return Results.Json(new { ok = false, needsActivationCode = needsCode, currentIp = ip, error = msg }, statusCode: 401);

            // P1-2：通讯录（全院姓名/IP 拓扑）只下发给管理员/超管；普通成员一律空数组，
            // 不再让每个登录用户都能拿全院花名册去逐个 ？name= 探测（配合 /libraries 验身收紧）。
            var addressBook = session is { Role: UserRole.Admin or UserRole.SuperAdmin }
                ? store.GetAddressBookEntries()
                : [];
            return Results.Json(new
            {
                ok = true,
                message = msg,
                session,
                addressBook
            });
        });

        app.MapPost("/api/v2/auth/refresh", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
            using var doc = TryParseHubJson(bodyJson, out var badJson);
            if (doc is null) return badJson!;
            var root = doc.RootElement;
            var username = root.TryGetProperty("username", out var un) ? un.GetString() ?? "" : "";
            var deviceId = root.TryGetProperty("deviceId", out var di) ? di.GetString() ?? "" : "";
            var hostHeader = ctx.Request.Host.Value;
            var hubUrl = string.IsNullOrWhiteSpace(hostHeader) ? $"{(certificate is not null ? "https" : "http")}://127.0.0.1:{port}" : $"{ctx.Request.Scheme}://{hostHeader}";
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;

            var (ok, revoked, err, session) = store.RefreshUserSession(ip, username, deviceId, ExtractHeaders(ctx), ctx.Request.Method, pathAndQuery, hubUrl, bodySha);
            if (!ok || session is null)
                return Results.Json(new { ok = false, revoked, error = err }, statusCode: 403);
            return Results.Json(new { ok = true, session });
        });

        app.MapGet("/api/v2/hub/users", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var actorRole = store.GetRequestActorRole(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx));
            if (actorRole is not (UserRole.Admin or UserRole.SuperAdmin))
                return Results.Json(new { error = "仅管理员可管理全院账号与角色" }, statusCode: 403);
            // 复审第十轮 T13：不下发 boundDevices[].browserTokenHash（前端不使用；减少凭据泄露面），publicKeyPem 保留
            var users = store.ListUsers().Select(u => new
            {
                u.Username,
                u.Department,
                u.Role,
                u.StaticIps,
                boundDevices = u.BoundDevices.Select(d => new
                {
                    d.DeviceId,
                    d.DeviceLabel,
                    d.PublicKeyPem,
                    d.BoundAt,
                    d.LastIp,
                    d.LastUsedAt,
                    d.BoundSource,
                    d.BrowserTokenExpiresAt
                }),
                u.RevokedDevices,
                u.Enabled,
                u.LastLoginIp,
                u.LastLoginAt,
                u.UpdatedAtUnix,
                u.DeletedAtUnix
            }).ToList();
            return Results.Json(new
            {
                ok = true,
                users,
                activationSummaries = store.GetActiveActivationSummaries(actorRole.Value)
            });
        });

        app.MapPost("/api/v2/hub/users/upsert", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
            var actorRole = store.GetRequestActorRole(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx), bodySha);
            if (actorRole is not (UserRole.Admin or UserRole.SuperAdmin))
                return Results.Json(new { error = "仅管理员可修改全院账号" }, statusCode: 403);
            using var doc = TryParseHubJson(bodyJson, out var badJson);
            if (doc is null) return badJson!;
            var root = doc.RootElement;
            var username = root.TryGetProperty("username", out var un) ? un.GetString() ?? "" : "";
            var department = root.TryGetProperty("department", out var dp) ? dp.GetString() ?? "" : "";
            var roleStr = root.TryGetProperty("role", out var rl) ? rl.GetString() ?? "Member" : "Member";
            var role = Enum.TryParse<UserRole>(roleStr, true, out var parsedRole) ? parsedRole : UserRole.Member;
            var enabled = !root.TryGetProperty("enabled", out var en) || en.GetBoolean();
            var ips = new List<string>();
            if (root.TryGetProperty("staticIps", out var arr) && arr.ValueKind == JsonValueKind.Array)
                ips.AddRange(arr.EnumerateArray().Select(x => x.GetString() ?? ""));
            else if (root.TryGetProperty("ipsText", out var it))
                ips.AddRange((it.GetString() ?? "").Split(new[] { ',', '，', ';', '；', ' ', '\n' }, StringSplitOptions.RemoveEmptyEntries));

            var (ok, err, user) = store.UpsertUser(username, department, role, ips, enabled, actorRole.Value);
            if (!ok) return Results.Json(new { error = err }, statusCode: 400);
            return Results.Json(new { ok = true, user });
        });

        app.MapPost("/api/v2/hub/users/delete", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
            var actorRole = store.GetRequestActorRole(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx), bodySha);
            if (actorRole is not (UserRole.Admin or UserRole.SuperAdmin))
                return Results.Json(new { error = "仅管理员可删除账号" }, statusCode: 403);
            using var doc = TryParseHubJson(bodyJson, out var badJson);
            if (doc is null) return badJson!;
            var root = doc.RootElement;
            var names = new List<string>();
            if (root.TryGetProperty("username", out var un) && !string.IsNullOrWhiteSpace(un.GetString()))
                names.Add(un.GetString()!);
            if (root.TryGetProperty("usernames", out var arr) && arr.ValueKind == JsonValueKind.Array)
                names.AddRange(arr.EnumerateArray().Select(x => x.GetString() ?? ""));

            var (ok, err, removed) = store.DeleteUsers(names, actorRole.Value);
            if (!ok) return Results.Json(new { error = err }, statusCode: 400);
            return Results.Json(new { ok = true, removed });
        });

        app.MapPost("/api/v2/hub/users/import-csv", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
            var actorRole = store.GetRequestActorRole(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx), bodySha);
            if (actorRole is not (UserRole.Admin or UserRole.SuperAdmin))
                return Results.Json(new { error = "仅管理员可批量导入全院账号" }, statusCode: 403);
            using var doc = TryParseHubJson(bodyJson, out var badJson);
            if (doc is null) return badJson!;
            var csvText = doc.RootElement.TryGetProperty("csvText", out var ctProp) ? ctProp.GetString() ?? "" : "";
            var (imported, total, warnings) = store.ImportUsersFromCsv(csvText, actorRole.Value);
            if (imported == 0) return Results.Json(new { error = "未解析到有效的同事记录" }, statusCode: 400);
            return Results.Json(new { ok = true, imported, total, warnings });
        });

        app.MapPost("/api/v2/hub/users/activation-code", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
            var actorRole = store.GetRequestActorRole(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx), bodySha);
            if (actorRole is not (UserRole.Admin or UserRole.SuperAdmin))
                return Results.Json(new { error = "仅管理员可签发设备激活码" }, statusCode: 403);
            using var doc = TryParseHubJson(bodyJson, out var badJson);
            if (doc is null) return badJson!;
            var username = doc.RootElement.TryGetProperty("username", out var un) ? un.GetString() ?? "" : "";
            var (ok, err, code) = store.CreateActivationCode(username, actorRole.Value);
            if (!ok) return Results.Json(new { error = err }, statusCode: 400);
            return Results.Json(new { ok = true, activation = code });
        });

        app.MapPost("/api/v2/hub/users/revoke-device", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (bodyJson, bodySha) = await ReadRawBodyAsync(ctx);
            var actorRole = store.GetRequestActorRole(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx), bodySha);
            if (actorRole is not (UserRole.Admin or UserRole.SuperAdmin))
                return Results.Json(new { error = "仅管理员可解绑设备" }, statusCode: 403);
            using var doc = TryParseHubJson(bodyJson, out var badJson);
            if (doc is null) return badJson!;
            var username = doc.RootElement.TryGetProperty("username", out var un) ? un.GetString() ?? "" : "";
            var deviceId = doc.RootElement.TryGetProperty("deviceId", out var di) ? di.GetString() ?? "" : "";
            var (ok, err) = store.RevokeUserDevice(username, deviceId, actorRole.Value);
            return Results.Json(new { ok, error = err });
        });

        app.MapPost("/api/v2/hub/sync-users", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out _)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            // P2-8：与其它管理接口同一入口读请求体（2 MB 上限）——
            // 此前这里用裸 StreamReader.ReadToEndAsync，恶意/异常节点可以用超大 body 把中心内存吃满。
            var (rawBody, _) = await ReadRawBodyAsync(ctx);
            var reqNonceHeader = ctx.Request.Headers["X-LanDoc-Nonce"].ToString().Trim();
            if (!store.VerifyPeerHubSyncRequest(
                    ctx.Request.Method,
                    ctx.Request.Path.Value ?? "/api/v2/hub/sync-users",
                    rawBody,
                    ExtractHeaders(ctx),
                    getConfig().TrustedPeerHubPublicKeys))
            {
                return Results.Json(new { error = "仅受信任的协同中心节点合法签名且未重放请求可互相同步全院账号" }, statusCode: 403);
            }

            try
            {
                using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(rawBody) ? "{}" : rawBody);
                if (doc.RootElement.TryGetProperty("users", out var arr) && arr.ValueKind == JsonValueKind.Array)
                {
                    var incoming = JsonSerializer.Deserialize<List<HubUserAccount>>(
                        arr.GetRawText(),
                        new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? [];
                    long peerVersion = 0;
                    if (doc.RootElement.TryGetProperty("rosterVersion", out var prv) && prv.TryGetInt64(out var pv))
                        peerVersion = pv;
                    else if (doc.RootElement.TryGetProperty("roster_version", out var prv2) && prv2.TryGetInt64(out var pv2))
                        peerVersion = pv2;
                    store.MergePeerUsers(incoming, peerVersion);
                }
            }
            catch { }

            var allUsers = store.ListUsersIncludingTombstones();
            var usersJson = JsonSerializer.Serialize(allUsers, new JsonSerializerOptions
            {
                WriteIndented = false,
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                PropertyNameCaseInsensitive = true
            });
            var respNonce = Guid.NewGuid().ToString("N");
            // P2-8：响应在旧版签名之外，追加一枚「绑定签名」：除响应体外还绑定请求带来的 nonce（带了才绑）
            // 与本中心花名册版本 —— 响应不能被搬到另一次同步请求里重放，也不能被替换成旧版本名单的旧响应。
            // 旧版 signature 保持原样：老中心 / 双中心灰度共存时互操作不受影响（老客户端只验旧签名照样通过）。
            var signHeaders = store.Identity.SignSyncPayload("RESP", "/api/v2/hub/sync-users", usersJson, respNonce);
            var boundHeaders = store.Identity.SignSyncPayload("RESP", "/api/v2/hub/sync-users", usersJson, respNonce,
                bindReqNonce: reqNonceHeader.Length > 0 ? reqNonceHeader : null,
                rosterVersion: store.RosterVersion);
            return Results.Json(new
            {
                ok = true,
                usersJson,
                users = allUsers,
                rosterVersion = store.RosterVersion,
                hubDeviceId = signHeaders["X-LanDoc-Device"],
                ts = signHeaders["X-LanDoc-Ts"],
                nonce = signHeaders["X-LanDoc-Nonce"],
                bodySha256 = signHeaders["X-LanDoc-Body-Sha256"],
                signature = signHeaders["X-LanDoc-Sig"],
                // P2-8：绑定响应签名（规范串含 |req:<请求nonce>|rv:<花名册版本> 段）+ 被绑定的请求 nonce。
                // 请求没带 nonce 时绑定签名只含 |rv: 段，照样可验。
                signatureBound = boundHeaders["X-LanDoc-Sig"],
                boundReqNonce = reqNonceHeader.Length > 0 ? reqNonceHeader : null
            });
        });

        app.MapPost("/roster", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (csv, bodySha) = await ReadRawBodyAsync(ctx);
            var actorRole = store.GetRequestActorRole(ip, ctx.Request.Method, pathAndQuery, ExtractHeaders(ctx), bodySha);
            if (actorRole is not (UserRole.Admin or UserRole.SuperAdmin))
                return Results.Json(new { error = "只允许登记中心所在机器或管理员账号发布全院通讯录" }, statusCode: 403);
            try
            {
                var (entries, warnings) = RosterBookHelper.ParseCsv(csv);
                if (entries.Count == 0)
                    return Results.Json(new { error = "名单为空" }, statusCode: 400);
                var normalized = RosterBookHelper.FormatCsv(entries);
                store.WriteRosterFileAtomic(normalized); // 复审 A-9：tmp + Move，不再直写
                store.Audit("roster.publish", ip, "", "", "ok", $"count={entries.Count} by={actorRole}");
                var (_, _, importWarnings) = store.ImportUsersFromCsv(normalized, actorRole.Value);
                warnings.AddRange(importWarnings);
                return Results.Json(new
                {
                    ok = true,
                    count = entries.Count,
                    warnings,
                    server_time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                });
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = ex.Message }, statusCode: 400);
            }
        });

        // =====================================================================
        // 第二批 P1-9：纯 Skill 只读凭据 + 中心单跳 HTTPS 只读代理
        //   · /api/v2/hub/skill/bind   6 位激活码 → 32 字节只读令牌（只存哈希，记入 BoundDevices 可一键吊销）
        //   · /api/v2/hub/skill/whoami 先验 X-LanDoc-Skill-Token，再按 TCP 真实来源 IP 认人（有线零输入）
        //   · /api/v2/hub/skill/libs|search|tables 由中心代查，**绝不向客户端暴露任何同事 ip/port/url**
        // =====================================================================
        static string SkillDeptOf(string department) => string.IsNullOrWhiteSpace(department) ? "" : department.Trim();

        (bool Ok, string Name, string Dept, string Mode, string IdentityKey, IResult? Fail) ResolveSkillIdentity(HttpContext ctx, string ip)
        {
            void LogDenied(int status, string cause)
            {
                var stage = ctx.Request.Path.Value?.Split('/').Last();
                store.Audit("skill.identity", "", "", "", "rejected",
                    $"stage={stage} status={status} reason={cause}");
            }
            var headerToken = ctx.Request.Headers["X-LanDoc-Skill-Token"].ToString().Trim();
            if (headerToken.Length > 0)
            {
                var (tokOk, tokUser, tokDept) = store.ValidateSkillToken(headerToken);
                if (tokOk)
                {
                    // P2-2：身份限流的桶键用令牌哈希（绝不拿原始令牌当 key 落在内存字典里）
                    return (true, tokUser, SkillDeptOf(tokDept), "SkillToken", "skill:" + NodeIdentityStore.Sha256Hex(headerToken), null);
                }
                LogDenied(401, "credential_invalid");
                return (false, "", "", "", "", Results.Json(new
                {
                    ok = false,
                    error = "Skill 只读凭据无效、已被管理员吊销或账号已停用。" +
                            "请重新向管理员获取 6 位激活码，然后运行：python query.py bind --name <你的姓名> --code <6位激活码>"
                }, statusCode: 401));
            }

            var byIp = store.ResolveMemberByStaticIp(ip);
            if (byIp.Ok) return (true, byIp.Username, SkillDeptOf(byIp.Department), "StaticIp", "user:" + byIp.Username.Trim().ToLowerInvariant(), null);
            if (byIp.Ambiguous)
            {
                LogDenied(409, "ambiguous");
                return (false, "", "", "", "", Results.Json(new
                {
                    ok = false,
                    ambiguous = true,
                    candidates = byIp.Candidates,
                    error = "当前办公 IP 同时命中多个院内账号，请用 6 位激活码绑定：python query.py bind --name <你的姓名> --code <6位激活码>"
                }, statusCode: 409));
            }
            LogDenied(401, "source_unrecognized");
            return (false, "", "", "", "", Results.Json(new
            {
                ok = false,
                currentIp = ip,
                error = "未能识别当前设备身份。" +
                        "① 单位办公有线（固定 IP）建议把本机 IP 报给管理员登记进花名册；" +
                        "② 办公 Wi-Fi / 家里：向管理员要 6 位激活码，然后运行 python query.py bind --name <你的姓名> --code <6位激活码>"
            }, statusCode: 401));
        }

        app.MapPost("/api/v2/hub/skill/bind", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            if (!store.LoginRateLimitAllows(ip))
                return Results.Json(new { ok = false, error = "绑定尝试过于频繁，请稍后再试" }, statusCode: 429);
            if (!ctx.Request.HasJsonContentType())
                return Results.Json(new { ok = false, error = "请求必须使用 application/json" }, statusCode: 415);
            string username = "", code = "", deviceName = "";
            try
            {
                var (bodyJson, _) = await ReadRawBodyAsync(ctx);
                using var doc = JsonDocument.Parse(bodyJson);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return Results.Json(new { ok = false, error = "请求体必须是 JSON 对象" }, statusCode: 400);
                username = ReadStringProp(root, "username");
                code = ReadStringProp(root, "activationCode");
                deviceName = ReadStringProp(root, "deviceName");
            }
            catch (JsonException)
            {
                return Results.Json(new { ok = false, error = "请求体不是合法 JSON" }, statusCode: 400);
            }

            var (ok, err, token, user, dept) = store.BindSkillToken(ip, username, code, deviceName);
            if (!ok) return Results.Json(new { ok = false, error = err }, statusCode: 401);
            return Results.Json(new
            {
                ok = true,
                username = user,
                department = SkillDeptOf(dept),
                skillToken = token,               // 只在这里返回一次；客户端自己加密保存
                authMode = "SkillToken",
                readOnly = true,
                message = "已签发只读检索凭据。请把它存进本机 config.json 的 skill_token，之后不需要再输入激活码；" +
                          "如需停用，请让管理员在「管理后台 → 撤销设备」里删除这条记录。"
            });
        });

        app.MapGet("/api/v2/hub/skill/whoami", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var id = ResolveSkillIdentity(ctx, ip);
            if (id.Fail is not null) return id.Fail;
            return Results.Json(new
            {
                ok = true,
                username = id.Name,
                department = id.Dept,
                authMode = id.Mode,
                readOnly = true
            });
        });

        // Skill 端每次运行静默核对「中心下发的最新 skill 是什么版本」：**不要求身份**（还没 bind 的人也要能查），只过内网围栏。
        // skillVersion / skillDigest 与 /skill.zip 打进包里的 lan-lib-search/scripts/query.py 完全同源（见 SkillTemplateFingerprint）。
        app.MapGet("/api/v2/hub/skill/version", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out _)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var fingerprint = SkillTemplateFingerprint.Value;
            return Results.Json(new
            {
                ok = true,
                service = "landoc-registry",
                appVersion = AppConstants.Version,
                skillVersion = fingerprint.Version,
                skillDigest = fingerprint.Digest,
                skillDownloadPath = "/skill.zip"
            });
        });

        app.MapPost("/api/v2/hub/probe-self", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var headers = ExtractHeaders(ctx);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;
            var (authorized, callerName) = store.AuthorizeProbeSelfRequest(ip, headers, ctx.Request.Method, pathAndQuery);
            if (!authorized)
                return Results.Json(new { ok = false, error = "未认证的复检请求，请登录后重试" }, statusCode: 403);
            var callerDev = headers.TryGetValue("X-LanDoc-Device", out var dv) ? dv : "";
            var callerVer = headers.TryGetValue("X-LanDoc-Client-Version", out var cv) ? cv : "";
            var (probed, health) = await store.ProbeSelfForCallerAsync(ip, callerDev, callerName, callerVer, ctx.RequestAborted).ConfigureAwait(false);
            return Results.Json(new
            {
                ok = true,
                probed,
                sharing_health = health
            });
        });

        app.MapGet("/api/v2/hub/skill/libs", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var id = ResolveSkillIdentity(ctx, ip);
            if (id.Fail is not null) return id.Fail;
            var sharingHealth = store.EvaluateCallerSharingHealth(ip, null, id.Name, RegistryHubStore.CrossLibraryPauseMinVersion, applyVersionGate: false);
            var libs = store.GetOnlineLibrariesForSkill(200, id.Name);
            if (sharingHealth.CrossLibraryPaused)
                libs = libs.Where(x => x.TryGetValue("is_self", out var s) && s is bool b && b).ToList();
            return Results.Json(new
            {
                ok = true,
                username = id.Name,
                authMode = id.Mode,
                count = libs.Count,
                sharing_health = sharingHealth,
                // v1.3.2 #5：每条附 is_self（按中心已验真身份 id.Name 判定）；其余字段不变
                libraries = libs
            });
        });

        app.MapGet("/api/v2/hub/skill/search", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var id = ResolveSkillIdentity(ctx, ip);
            if (id.Fail is not null) return id.Fail;
            // P2-2：按身份限流（每分钟 20 次），超限 429
            if (!skillIdentityLimiter.Allow("search|" + id.IdentityKey))
                return Results.Json(new { ok = false, error = "该身份的检索请求过于频繁（每分钟最多 20 次），请稍后再试" }, statusCode: 429);
            var q = ctx.Request.Query;
            var query = (q["q"].ToString() ?? "").Trim();
            if (query.Length == 0) return Results.Json(new { ok = false, error = "q required" }, statusCode: 400);
            if (query.Length > 200) query = query[..200];
            var libSelector = (q["lib"].ToString() ?? "").Trim();
            var sharingHealth = store.EvaluateCallerSharingHealth(ip, null, id.Name, RegistryHubStore.CrossLibraryPauseMinVersion, applyVersionGate: false);
            if (sharingHealth.CrossLibraryPaused)
            {
                bool onlySelfSelected = !string.IsNullOrEmpty(libSelector) && RegistryHubStore.IsSelfLibraryName(libSelector, id.Name);
                if (!onlySelfSelected)
                {
                    return Results.Json(new
                    {
                        ok = false,
                        sharing_health_blocked = true,
                        sharing_health = sharingHealth,
                        error = sharingHealth.Message
                    }, statusCode: 403);
                }
            }
            var extFilter = (q["ext"].ToString() ?? "").Trim();
            int limit = int.TryParse(q["limit"].ToString(), out var lim) ? Math.Clamp(lim, 1, 20) : 8;
            // v1.3.4 #6：field=all|title。以前完全没有读这个参数——纯 Skill 通道的「仅标题」在中心这一跳被静默丢掉。
            var fieldParam = (q["field"].ToString() ?? "").Trim().ToLowerInvariant();
            bool titleOnly = fieldParam == "title";

            var entries = store.GetOnlineLibraryEntries();
            if (q["excludeSelf"] == "1")
                entries.RemoveAll(e => e.Name.Equals(id.Name, StringComparison.OrdinalIgnoreCase));
            if (libSelector.Length > 0)
            {
                // v1.3.7：除了库主姓名 / 单库名 / lib_key，还能点名分库（shared_libraries 里的库名或 id）
                entries = entries.Where(e => RegistryHubStore.MatchesLibSelector(e, libSelector)).ToList();
            }

            var results = new List<object>();
            var unreachable = new List<string>();
            int answered = 0;
            var requestId = Guid.NewGuid().ToString("N");
            var budget = TimeSpan.FromSeconds(9);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
            cts.CancelAfter(budget);
            using var gate = new SemaphoreSlim(8, 8);
            async Task<(RegisteredLibraryEntry Entry, List<Dictionary<string, object>>? Hits, SearchTrace Trace)> QueryPeer(RegisteredLibraryEntry e)
            {
                var key = PeerAuthService.MakePublicLibKey(e.Key);
                try { await gate.WaitAsync(cts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!ctx.RequestAborted.IsCancellationRequested)
                {
                    return (e, null, new PeerSearchAttempt(requestId, "hub", key, (int)clock.ElapsedMilliseconds).Finish("queue_timeout"));
                }
                var attempt = new PeerSearchAttempt(requestId, "hub", key, (int)clock.ElapsedMilliseconds);
                try
                {
                    var hits = await ProxyPeerSearchAsync(store, e, query, extFilter, limit, cts.Token,
                        attempt, budget - clock.Elapsed, libSelector.Length > 0 ? libSelector : null,
                        id.Name, id.Name, titleOnly ? "title" : "", onBehalfIp: ip).ConfigureAwait(false);
                    return (e, hits, attempt.Finish(hits == null ? "invalid_response" : "", hits?.Count ?? 0));
                }
                catch (OperationCanceledException) when (!ctx.RequestAborted.IsCancellationRequested)
                {
                    return (e, null, attempt.Finish("timeout"));
                }
                catch (HttpRequestException ex)
                {
                    return (e, null, attempt.Finish(ex.StatusCode is { } status
                        ? PeerSearchAttempt.Classify((int)status) : "connection"));
                }
                catch (Exception ex) when (ex is JsonException or UriFormatException or InvalidOperationException or IOException)
                {
                    return (e, null, attempt.Finish("invalid_response"));
                }
                finally { gate.Release(); }
            }

            var gathered = await Task.WhenAll(entries.Select(QueryPeer)).ConfigureAwait(false);
            ctx.RequestAborted.ThrowIfCancellationRequested();
            store.Searches.Append(gathered.Select(x => x.Trace));
            var failures = gathered.Select(x => x.Trace.Failure).OfType<SearchFailure>().ToArray();
            foreach (var (hitEntry, hits, _) in gathered)
            {
                if (hits is null) { unreachable.Add(hitEntry.Name); continue; }
                answered++;
                results.AddRange(hits);
            }

            // P3-2：泛搜（未指定库/文档）绝不把明文查询词写进中心审计——审计文件是全员可读的普通文本。
            // 只落「查询长度 + 词项数」这类不可反推的统计量；限定库/取表仍然记 lib/doc_ref（那是对象标识，不是正文检索词）。
            var auditDetail = libSelector.Length > 0
                ? $"q_len={query.Length} lib={libSelector} libs={entries.Count} answered={answered} hits={results.Count}"
                : $"q_len={query.Length} q_terms={query.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length} " +
                  $"libs={entries.Count} answered={answered} hits={results.Count}";
            store.Audit("skill.search", ip, id.Name, "", "ok", $"request_id={requestId} {auditDetail}");
            return Results.Json(new
            {
                ok = true,
                username = id.Name,
                authMode = id.Mode,
                query,
                requestId, failures,
                librariesQueried = entries.Count,
                librariesAnswered = answered,
                unreachable,
                count = results.Count,
                // v1.3.4 #6：告诉客户端本中心已按 field 处理（旧客户端不认这个字段也无影响）
                field = titleOnly ? "title" : "all",
                title_mode_supported = true,
                results
            });
        });

        app.MapGet("/api/v2/hub/skill/tables", async (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var id = ResolveSkillIdentity(ctx, ip);
            if (id.Fail is not null) return id.Fail;
            // P2-2：取表代理同样按身份限流（独立计数桶，每分钟 20 次）
            if (!skillIdentityLimiter.Allow("tables|" + id.IdentityKey))
                return Results.Json(new { ok = false, error = "该身份的取表请求过于频繁（每分钟最多 20 次），请稍后再试" }, statusCode: 429);
            var q = ctx.Request.Query;
            var libSelector = (q["lib"].ToString() ?? "").Trim();
            var docRef = (q["doc_ref"].ToString() ?? "").Trim();
            var path = (q["path"].ToString() ?? "").Trim();
            if (libSelector.Length == 0)
                return Results.Json(new { ok = false, error = "lib required（库主人姓名或 lib_key）" }, statusCode: 400);
            if (docRef.Length == 0 && path.Length == 0)
                return Results.Json(new { ok = false, error = "doc_ref 或 path 至少给一个" }, statusCode: 400);

            var entry = store.GetOnlineLibraryEntries().FirstOrDefault(e => RegistryHubStore.MatchesLibSelector(e, libSelector));
            if (entry is null)
                return Results.Json(new { ok = false, error = "未找到该知识库（可能已下线）" }, statusCode: 404);

            var sharingHealth = store.EvaluateCallerSharingHealth(ip, null, id.Name, RegistryHubStore.CrossLibraryPauseMinVersion, applyVersionGate: false);
            if (sharingHealth.CrossLibraryPaused && !RegistryHubStore.IsSelfLibraryName(entry.Name, id.Name))
            {
                return Results.Json(new
                {
                    ok = false,
                    sharing_health_blocked = true,
                    sharing_health = sharingHealth,
                    error = sharingHealth.Message
                }, statusCode: 403);
            }

            // P2-3：纯 Skill 中心代理一律普通成员 → 拒绝含路径分隔符的 path=（防目录名枚举预言机），
            // 不再原样转发给同事库；精确取表请用 doc_ref。
            if (path.Length > 0 && (path.Contains('/') || path.Contains('\\')))
                return Results.Json(new { ok = false, error = "path 仅支持纯文件名；目录取表请改用 doc_ref（搜索结果里有）" }, statusCode: 403);

            // P1-9b：透传目标库能解析的库选择器（lib_key 是 ip:port 哈希目标库无法反解 → 回退库主姓名），
            // 目标库据此把审计按「点名我的库」记录。P1-1：附带中心委托头，同事库审计记录真实查询人。
            // v1.3.7：点名具体子库（第二个共享库）时直接把子库名透传下去，让节点只查那一座库。
            var libParam = RegistryHubStore.ResolvePeerLibParam(entry, libSelector) ?? entry.Name;
            var payload = await ProxyPeerTablesAsync(store, ip, entry, docRef, path, libParam, ctx.RequestAborted, id.Name).ConfigureAwait(false);
            if (payload is null)
                return Results.Json(new { ok = false, error = "未能从目标知识库获取表格（路径不存在或无权限）" }, statusCode: 404);
            store.Audit("skill.tables", ip, id.Name, "", "ok", $"lib={entry.Name} doc_ref={docRef}");
            return Results.Json(new
            {
                ok = true,
                username = id.Name,
                authMode = id.Mode,
                lib_key = PeerAuthService.MakePublicLibKey(entry.Key),
                lib_owner = entry.Name,
                doc_ref = docRef,
                file = payload.Value.File,
                count = payload.Value.Count,
                tables = payload.Value.Tables
            });
        });

        app.MapGet("/skill.zip", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out _)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var cfg = getConfig();
            var host = ctx.Request.Host.Value;
            // 跟随实际监听协议（复审第七轮 #4：原来写死 http://，中心上 HTTPS 后导出的 skill 连不上）
            var scheme = certificate is not null ? "https" : "http";
            // 复审第九轮 #8b：中心地址优先取配置的 RegistryUrl（中心主机上即自己的对外地址），拿不到再用请求 Host；
            // 指纹取配置里的中心证书指纹（而不是客户端自己的信任配置）
            var regUrl = !string.IsNullOrWhiteSpace(cfg.RegistryUrl)
                ? cfg.RegistryUrl.Trim().TrimEnd('/')
                : (string.IsNullOrWhiteSpace(host) ? $"{scheme}://127.0.0.1:{port}" : $"{scheme}://{host}");
            var zipBytes = BuildClientSkillZip(regUrl, cfg.Fence.PinnedHubCertSha256);
            return Results.File(zipBytes, "application/zip", "lan-lib-search.zip");
        });

        app.MapGet("/download", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out _)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            var pkg = store.ResolvePublishedPackagePath(getConfig());
            if (string.IsNullOrWhiteSpace(pkg) || !File.Exists(pkg))
                return Results.Json(new { error = "package not available", hint = "中心尚未配置客户端安装包路径" }, statusCode: 404);
            return Results.File(Path.GetFullPath(pkg), "application/zip", Path.GetFileName(pkg), enableRangeProcessing: true);
        });

        // 便携版更新包（v1.2.28）：与 /download 同样的来源限制，只是文件换成自带给运行时的那一份
        app.MapGet("/download-portable", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out _)) return Results.Json(new { error = "cidr not allowed" }, statusCode: ctx.Response.StatusCode);
            // v1.2.30 起只有一个包：这里直接给同一个文件（老客户端的 DownloadUrl 默认值就是 /download，
            // 但如果它拿着便携版子清单的哈希去了 /download，还是会失败——所以这个别名只服务于「已经指向它」的调用方）。
            var stdAlias = store.ResolvePublishedPackagePath(getConfig());
            if (string.IsNullOrWhiteSpace(stdAlias) || !File.Exists(stdAlias))
                return Results.Json(new { error = "package not available", hint = "中心尚未配置客户端安装包路径" }, statusCode: 404);
            return Results.File(Path.GetFullPath(stdAlias), "application/zip", Path.GetFileName(stdAlias), enableRangeProcessing: true);
        });

        app.MapGet("/", (HttpContext ctx) =>
        {
            if (!GuardCidr(ctx, out var ip)) return Results.Content("403 Forbidden", "text/plain", Encoding.UTF8, ctx.Response.StatusCode);
            // P3：首页的库列表要按「中心允许的内网段」过滤（与 /libraries 一致）。
            // 之前没传 allowedViewerCidrs，桥接过来的对端库在首页会整批消失。
            var cfgForHome = getConfig();
            var libs = store.GetVisibleLibraries(ip, "", ExtractHeaders(ctx), ctx.Request.Method, "/", cfgForHome.Fence.AllowedIntranetCidrs);
            var host = ctx.Request.Host.Value;
            // P3：中心上了 HTTPS 后首页仍写死 http:// —— 用户把页面上的地址复制给别人就是一条打不通的链接
            var homeScheme = certificate is not null ? "https" : "http";
            var baseUrl = string.IsNullOrWhiteSpace(host) ? $"{homeScheme}://127.0.0.1:{port}" : $"{homeScheme}://{host}";
            var nameCounts = libs
                .GroupBy(l => Convert.ToString(l["name"]) ?? "", StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
            var rows = string.Join("", libs.Select(l =>
            {
                var ownerName = Convert.ToString(l["name"]) ?? "";
                var ownerDisplay = nameCounts.GetValueOrDefault(ownerName) > 1
                    ? $"{ownerName} <span style='color:#94a3b8;font-size:12px'>({Convert.ToString(l["ip"])})</span>"
                    : System.Net.WebUtility.HtmlEncode(ownerName);
                if (nameCounts.GetValueOrDefault(ownerName) > 1)
                    ownerDisplay = $"{System.Net.WebUtility.HtmlEncode(ownerName)} <span style='color:#94a3b8;font-size:12px'>({System.Net.WebUtility.HtmlEncode(Convert.ToString(l["ip"]))})</span>";
                var docCount = Convert.ToInt32(l["doc_count"]);
                var docDisplay = docCount > 0 ? $"{docCount} 篇" : "<span style='color:#94a3b8'>—</span>";
                return $"<tr><td>{ownerDisplay}</td>" +
                       $"<td><a href='{System.Net.WebUtility.HtmlEncode(Convert.ToString(l["url"]))}'>{System.Net.WebUtility.HtmlEncode(Convert.ToString(l["lib_name"]))}</a></td>" +
                       $"<td>{docDisplay}</td>" +
                       $"<td>{((bool)l["online"] ? "<span style='color:#16a34a'>● 在线</span>" : "<span style='color:#94a3b8'>○ 离线</span>")}" +
                       (!((bool)l["verified"]) ? " <span title='登记时未提供该账号已绑定设备的签名' style='color:#b45309;font-size:12px'>未验证</span>" : "") +
                       "</td></tr>";
            }));
            if (string.IsNullOrEmpty(rows))
                rows = "<tr><td colspan='4' style='color:#64748b;text-align:center;padding:20px'>当前没有对你的 IP 开放的在线资料库</td></tr>";

            var html = $$"""
                <!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
                <title>LanDocShare · 院内知识库登记中心</title>
                <style>
                body{margin:0;padding:40px 20px;font:15px/1.65 system-ui,"Microsoft YaHei",sans-serif;background:#f8fafc;color:#0f172a}
                main{max-width:860px;margin:0 auto}
                .card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:20px 24px;margin-bottom:16px;box-shadow:0 1px 2px rgba(15,23,42,.04)}
                h1{margin:0 0 6px;font-size:24px} h2{margin:0 0 12px;font-size:15px;color:#475569}
                .btn{display:inline-block;padding:8px 16px;border-radius:8px;background:#2563eb;color:#fff;text-decoration:none;font-weight:500;margin-right:10px}
                table{width:100%;border-collapse:collapse;font-size:14px}
                th,td{padding:10px 8px;border-bottom:1px solid #f1f5f9;text-align:left}
                th{color:#64748b;font-weight:600} a{color:#2563eb;text-decoration:none}
                code{background:#f1f5f9;padding:2px 6px;border-radius:5px;font-size:13px}
                </style></head><body><main>
                <h1>LanDocShare · 院内知识库登记中心</h1>
                <p style="color:#64748b;margin:0 0 24px">仅共享文档命中片段与内嵌表格，绝不开放原文查看与下载 · 登记中心地址：<code>{{System.Net.WebUtility.HtmlEncode(baseUrl)}}</code></p>
                <div class="card"><h2>快速获取客户端与 AI 技能包</h2>
                <a class="btn" href="/download">下载桌面工作台 (LanDocShare.zip)</a>
                <a class="btn" style="background:#0f172a" href="/skill.zip">下载 AI 检索技能包 (lan-lib-search.zip)</a>
                </div>
                <div class="card"><h2>当前对你开放的知识库（点击任一在线库可直接进入全院联合检索页）</h2>
                <table><thead><tr><th>库主人</th><th>知识库（点击进入检索）</th><th>文档数</th><th>状态</th></tr></thead><tbody>{{rows}}</tbody></table>
                </div>
                </main></body></html>
                """;
            return Results.Content(html, "text/html; charset=utf-8");
        });

        return app;
    }

    /// <summary>从 JSON 对象里安全读一个字符串字段（类型不对就当空串，绝不抛异常）。</summary>
    internal static string ReadStringProp(JsonElement root, string name)
        => root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String
            ? (el.GetString() ?? "").Trim()
            : "";

    // P2-2：中心代理转发同事库复用一条长生命周期 HttpClient（连接池，2 分钟回收闲置连接）。
    // 此前每个请求都 new HttpClient（CreateIntranetHttpClient）：高并发下每请求一套连接池，
    // 套接字 TIME_WAIT 堆积、句柄数上涨，中心机高峰期会被自己的代理拖垮。
    // 禁代理 / 禁 Cookie / 禁自动重定向与原 CreateIntranetHttpClient 语义一致；
    // 同事库自签名 HTTPS 的 TLS 校验策略也与原行为一致（不做指纹固定，交给系统信任链）。
    internal static readonly HttpClient PeerProxyHttp = new(new System.Net.Http.SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        UseProxy = false,
        Proxy = null,
        UseCookies = false,
        AllowAutoRedirect = false,
        MaxConnectionsPerServer = 16
    })
    {
        // 总超时只是兜底；单次请求的真实超时由各自的 linked CTS 控制（搜索 9s / 取表 4s）。
        Timeout = TimeSpan.FromSeconds(12),
        MaxResponseContentBufferSize = MaxPeerResponseBytes
    };

    /// <summary>
    /// P2-2：同事库响应体上限 2 MB，流式读取、超限立即中断（截断检测）——
    /// 异常 / 被控节点回一个几百 MB 的响应也不能把中心内存撑爆。超限返回 null（调用方按「该库不可达」处理）。
    /// </summary>
    private const int MaxPeerResponseBytes = 2 * 1024 * 1024;
    private static async Task<string?> ReadPeerBodyAsync(HttpContent content, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buf = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + read > MaxPeerResponseBytes) return null;
            ms.Write(buf, 0, read);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>
    /// 第二批 P1-9：中心代一个纯 Skill 用户去请求同事库的 /api/search。
    /// 中心用**自己的设备签名**发出请求（同事库按花名册里的管理员/成员身份验签），
    /// 返回给客户端的每条结果只保留「库主人 + 纯文件名 + doc_ref + lib_key」，绝不带 ip/url/目录。
    /// 失败时返回 null（该库记入 unreachable）。
    /// </summary>
    /// <summary>
    /// P1-1：给中心代理请求附加委托头。委托身份 JSON（{"user":…,"role":"Member"}）的 Base64
    /// 放 X-LanDoc-On-Behalf-Of，中心私钥对 landoc-delegation|device|ts|nonce|target|onBehalfB64 的
    /// 独立绑定签名放 X-LanDoc-On-Behalf-Sig。纯 Skill 中心代理一律 role=Member：
    /// 同事库严格按普通成员对待（隐藏目录路径），但审计记录的是真实查询人。
    /// <para>
    /// v1.3.5：额外把「真实查询人 IP」签进委托 JSON 的 <c>ip</c> 字段，目标库据此把访问流水的来源 IP
    /// 记成真实查询人而不是中心自己的 TCP IP。<b>只影响审计展示与记录</b>——目标库的所有安全判定
    /// （限流、网段、回环私有权限）仍严格按真实 TCP 来源判定，绝不受这个字段影响。
    /// 旧版本目标库不认识这个字段，JSON 里多一个键对它无害（向前兼容）。
    /// </para>
    /// </summary>
    private static void AddHubDelegationHeaders(
        RegistryHubStore store, HttpRequestMessage req, Dictionary<string, string> signed, string onBehalfUser,
        string? onBehalfIp = null)
    {
        // 只有真正能解析成一个 IP 才写进委托 JSON；拿不到/不是 IP → 保持旧格式（绝不让脏值进审计）
        var normIp = NetworkUtils.NormalizeIp(onBehalfIp ?? "");
        bool hasIp = normIp.Length is > 0 and <= 64 && System.Net.IPAddress.TryParse(normIp, out _);
        var onBehalfJson = hasIp
            ? System.Text.Json.JsonSerializer.Serialize(new { user = onBehalfUser, role = "Member", ip = normIp })
            : System.Text.Json.JsonSerializer.Serialize(new { user = onBehalfUser, role = "Member" });
        var onBehalfB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(onBehalfJson));
        signed.TryGetValue("X-LanDoc-Device", out var dev);
        signed.TryGetValue("X-LanDoc-Ts", out var ts);
        signed.TryGetValue("X-LanDoc-Nonce", out var nonce);
        signed.TryGetValue("X-LanDoc-Target", out var target);
        foreach (var (hk, hv) in store.Identity.SignDelegationHeaders(dev ?? "", ts ?? "", nonce ?? "", target ?? "", onBehalfB64))
            req.Headers.TryAddWithoutValidation(hk, hv);
    }

    private static async Task<List<Dictionary<string, object>>?> ProxyPeerSearchAsync(
        RegistryHubStore store, RegisteredLibraryEntry entry,
        string query, string extFilter, int limit, CancellationToken ct,
        PeerSearchAttempt attempt, TimeSpan remaining, string? libSelector = null, string? onBehalfUser = null, string? verifiedSelfName = null,
        string field = "", string? onBehalfIp = null)
    {
        if (!RegistryHubStore.SkillVisibleLibrary(entry)) return null;
        var scheme = entry.Https ? "https" : "http";
        var baseUri = new UriBuilder(scheme, entry.Ip, entry.Port).Uri;
        // P1-9b：纯 Skill 点名 --lib 时把目标库能解析的选择器透传（lib_key 无法反解 → 回退库主姓名），
        // 目标库据此按「点名我的库」落审计，审计里能看到真实查询人（P1-1 委托）。
        string libParam = "";
        if (!string.IsNullOrWhiteSpace(libSelector))
            libParam = RegistryHubStore.ResolvePeerLibParam(entry, libSelector) ?? entry.Name;
        // v1.3.4 #6：field=title 透传给对端 /api/search；老对端不认识就由中心按标题二次过滤
        bool wantTitle = string.Equals(field, "title", StringComparison.OrdinalIgnoreCase);
        var pathAndQuery = $"/api/search?q={Uri.EscapeDataString(query)}&limit={limit}" +
                           (string.IsNullOrWhiteSpace(extFilter) ? "" : $"&ext={Uri.EscapeDataString(extFilter)}") +
                           (libParam.Length == 0 ? "" : $"&lib={Uri.EscapeDataString(libParam)}") +
                           (wantTitle ? "&field=title" : "");
        HttpRequestMessage CreateRequest()
        {
            var req = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, pathAndQuery));
            var target = $"{baseUri.Host}:{baseUri.Port}".ToLowerInvariant();
            var signed = store.Identity.SignOutboundHeaders("GET", pathAndQuery, store.SelfOwnerName, target, null);
            foreach (var (hk, hv) in signed)
                req.Headers.TryAddWithoutValidation(hk, hv);
            // P1-1：中心代理委托 —— 同事库（≥v1.3.1）据此把审计姓名覆盖成真实查询人，且严格按普通成员对待
            // v1.3.5：同时带上真实查询人 IP（只用于目标库的访问流水，不参与任何安全判定）
            if (!string.IsNullOrWhiteSpace(onBehalfUser))
                AddHubDelegationHeaders(store, req, signed, onBehalfUser, onBehalfIp);
            return req;
        }
        using var resp = await attempt.SendAsync(PeerProxyHttp, CreateRequest, remaining, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        // P2-2：响应体 2 MB 上限（流式截断检测）；超限返回 null → 该库记入 unreachable
        var body = await ReadPeerBodyAsync(resp.Content, ct).ConfigureAwait(false);
        if (body is null) return null;
        using var doc = JsonDocument.Parse(body);
        var outRows = new List<Dictionary<string, object>>();
        // v1.3.4 #6：老对端（未声明 title_mode_supported）会按全文返回 → 中心按标题二次过滤，
        // 只看 title（与库端口径一致：include 词全中、exclude 词全不出现）。
        bool peerTitleSupported = !wantTitle
            || (doc.RootElement.TryGetProperty("title_mode_supported", out var tms) && tms.ValueKind == JsonValueKind.True);
        var titleTerms = wantTitle && !peerTitleSupported ? LanDocShare.Core.Storage.LibraryIndex.ParseSearchQuery(query) : null;
        if (!doc.RootElement.TryGetProperty("results", out var arr) || arr.ValueKind != JsonValueKind.Array) return null;
        foreach (var row in arr.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object) continue;
            if (titleTerms is not null && !LanDocShare.Core.Discovery.DiscoveryAndFederationService.TitleSatisfiesQuery(ReadStringProp(row, "title"), titleTerms))
                continue;
            var relPath = row.TryGetProperty("raw_path", out var rp) && rp.ValueKind == JsonValueKind.String
                ? rp.GetString() ?? ""
                : (row.TryGetProperty("path", out var pp) && pp.ValueKind == JsonValueKind.String ? pp.GetString() ?? "" : "");
            var docRef = row.TryGetProperty("doc_ref", out var dr) && dr.ValueKind == JsonValueKind.String ? (dr.GetString() ?? "") : "";
            if (docRef.Length == 0)
            {
                docRef = PeerAuthService.MakePublicDocRef(entry.Key, relPath);
                // P2-4：老库（v1.2.36）不回 doc_ref，中心自造句柄时记下 (entryKey, docRef)→relPath 映射，
                // 取表阶段老库对 ？doc_ref= 返回 400/404 时自动转 ？path= 代取（仅中心内部使用）。
                store.RememberSyntheticDocRef(entry.Key, docRef, relPath);
            }
            outRows.Add(new Dictionary<string, object>
            {
                ["lib_key"] = PeerAuthService.MakePublicLibKey(entry.Key),
                // P2-1：透传目标库自己标的 lib_id，取表时据此带 &lib= 消除多库歧义
                ["lib_id"] = row.TryGetProperty("lib_id", out var libIdP) && libIdP.ValueKind == JsonValueKind.String ? libIdP.GetString() ?? "" : "",
                // v1.3.2 #5：按中心已验真身份（id.Name）判定这条命中是不是用户自己的库，
                // Skill 据此分入「我的知识库」/「同事共享知识库」；绝不拿客户端自报名字判。
                ["is_self"] = RegistryHubStore.IsSelfLibraryName(entry.Name, verifiedSelfName),
                ["lib_owner"] = entry.Name,
                ["lib_name"] = entry.LibName,
                ["doc_ref"] = docRef,
                ["file"] = PeerAuthService.PureFileName(relPath),
                ["title"] = ReadStringProp(row, "title"),
                ["ext"] = ReadStringProp(row, "ext"),
                // 片段是同事文档里的文本：只在终端渲染由 query.py 统一剥 ESC/OSC，这里原样透传
                ["snippet"] = ReadStringProp(row, "snippet"),
                ["table_count"] = row.TryGetProperty("table_count", out var tc) && tc.TryGetInt32(out var tcv) ? tcv : 0
            });
        }
        return outRows;
    }

    /// <summary>
    /// 第二批 P1-9：中心代取表格。优先按 doc_ref（同事库自己反查路径），
    /// 老库不认识 doc_ref 时退回 path（纯文件名无法定位时由超时/404 失败，绝不猜目录）。
    /// v1.3.1：P1-1 附带中心委托头；P2-1 透传 &lib=；P2-4 老库拒绝 doc_ref 时按短期映射转 ？path= 代取。
    /// </summary>
    private static async Task<(string File, int Count, JsonElement Tables)?> ProxyPeerTablesAsync(
        RegistryHubStore store, string clientIp, RegisteredLibraryEntry entry,
        string docRef, string path, string? libParam, CancellationToken ct, string? onBehalfUser = null)
    {
        var scheme = entry.Https ? "https" : "http";
        var baseUri = new UriBuilder(scheme, entry.Ip, entry.Port).Uri;
        // P2-4：搜索阶段记录的合成句柄映射（仅中心内部使用，绝不回传客户端）
        string? mappedPath = store.TryResolveSyntheticDocRef(entry.Key, docRef, out var mp) ? mp : null;

        var payload = await FetchPeerTablesOnceAsync(store, baseUri, entry, docRef, path, libParam, ct, onBehalfUser, clientIp).ConfigureAwait(false);
        if (payload is null && docRef.Length > 0 && !string.IsNullOrWhiteSpace(mappedPath))
        {
            // P2-4：老库对 ？doc_ref= 返回 400/404（不认识这个字段）→ 中心内部自动转 ？path=<relPath> 代取。
            // 响应仍只向客户端返回纯文件名。
            payload = await FetchPeerTablesOnceAsync(store, baseUri, entry, "", mappedPath, libParam, ct, onBehalfUser, clientIp).ConfigureAwait(false);
        }
        return payload;
    }

    private static async Task<(string File, int Count, JsonElement Tables)?> FetchPeerTablesOnceAsync(
        RegistryHubStore store, Uri baseUri, RegisteredLibraryEntry entry,
        string docRef, string path, string? libParam, CancellationToken ct, string? onBehalfUser,
        string? onBehalfIp = null)
    {
        var pathAndQuery = docRef.Length > 0
            ? $"/api/tables?doc_ref={Uri.EscapeDataString(docRef)}"
            : $"/api/tables?path={Uri.EscapeDataString(path)}";
        // P2-1：带 lib_id 时透传给目标库，多库同句柄歧义时目标库能精确定位
        if (!string.IsNullOrWhiteSpace(libParam))
            pathAndQuery += $"&lib={Uri.EscapeDataString(libParam)}";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, pathAndQuery));
            var target = $"{baseUri.Host}:{baseUri.Port}".ToLowerInvariant();
            var signed = store.Identity.SignOutboundHeaders("GET", pathAndQuery, store.SelfOwnerName, target, null);
            foreach (var (hk, hv) in signed)
                req.Headers.TryAddWithoutValidation(hk, hv);
            if (!string.IsNullOrWhiteSpace(onBehalfUser))
                AddHubDelegationHeaders(store, req, signed, onBehalfUser, onBehalfIp);
            // P2-2：共享 HttpClient 不再带每请求超时 → 用 linked CTS 保持原来的 4 秒上限
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(4));
            using var resp = await PeerProxyHttp.SendAsync(req, timeoutCts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;
            // P2-2：响应体 2 MB 上限（流式截断检测）；读体与请求共用 4 秒超时，超限按「取不到表」处理
            var body = await ReadPeerBodyAsync(resp.Content, timeoutCts.Token).ConfigureAwait(false);
            if (body is null) return null;
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            var file = root.TryGetProperty("path", out var pp) && pp.ValueKind == JsonValueKind.String
                ? PeerAuthService.PureFileName(pp.GetString() ?? "")
                : PeerAuthService.PureFileName(path);
            var count = root.TryGetProperty("count", out var cp) && cp.TryGetInt32(out var cv) ? cv : 0;
            var tables = root.TryGetProperty("tables", out var tp) ? tp.Clone() : JsonDocument.Parse("[]").RootElement;
            return (file, count, tables);
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or UriFormatException ||
                                   ex is OperationCanceledException && !ct.IsCancellationRequested)
        {
            return null;
        }
    }

    public static byte[] BuildClientSkillZip(string registryUrl, string? pinnedHubCertSha256 = null)
    {
        using var ms = new MemoryStream();
        using (var zf = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            // skill 模板已作为嵌入资源编进程序集（发布包不再附带 skill 目录）；
            // 开发期直接跑源码时若没嵌入，则回退到磁盘上的模板目录。
            // 与 /api/v2/hub/skill/version 共用 EnumerateSkillTemplateFiles()：打进包里的 scripts/query.py
            // 与端点报出的版本 / 摘要一定是同一份字节。
            foreach (var (rel, read) in EnumerateSkillTemplateFiles())
            {
                var data = read();
                if (data is null) continue;
                // 复审第九轮 #8a：Windows 上嵌入资源的 LogicalName 带反斜杠（scripts\query.py），ZIP 条目统一用 /
                var entry = zf.CreateEntry($"lan-lib-search/{rel}");
                using var es = entry.Open();
                es.Write(data, 0, data.Length);
            }

            // 连带下发证书指纹，Python 客户端才能对自签名 HTTPS 中心做指纹校验
            var pinnedCert = NetworkUtils.NormalizeThumbprint(pinnedHubCertSha256);
            var cfgJson = JsonSerializer.Serialize(new
            {
                registry = registryUrl.TrimEnd('/'),
                hub_cert_sha256 = pinnedCert,
                // 复审第九轮 #8b：指纹只用于中心地址；各知识库节点按自身地址访问、不做指纹固定
                pin_scope = "hub"
            }, new JsonSerializerOptions { WriteIndented = true });
            var cfgEntry = zf.CreateEntry("lan-lib-search/scripts/config.json");
            using (var cs = cfgEntry.Open())
            {
                var bytes = Encoding.UTF8.GetBytes(cfgJson);
                cs.Write(bytes, 0, bytes.Length);
            }
        }
        return ms.ToArray();
    }

    /// <summary>
    /// skill 模板文件清单：相对模板根目录、统一用 / 分隔的路径 + 读原始字节的函数。
    /// 优先程序集嵌入资源；一个都没有时才回退到磁盘模板目录 FindSkillTemplateDir()（开发期直接跑源码）。
    /// /skill.zip 打包与 /api/v2/hub/skill/version 读 scripts/query.py 都走这里，不会各找各的。
    /// tests\（Python 单测）、__pycache__、.pytest_cache 一律不进下发包，判定见 IsShippedSkillTemplatePath
    /// （嵌入模式靠 csproj Remove + 这里的过滤，磁盘回退模式只靠这里的过滤，两条路径口径一致）。
    /// </summary>
    private static List<(string Rel, Func<byte[]?> Read)> EnumerateSkillTemplateFiles()
    {
        var asm = typeof(RegistryHubServerHost).Assembly;
        // 复审第九轮 #8a：Windows 上嵌入资源的 LogicalName 带反斜杠（skill/scripts\query.py），先统一换成 / 再用
        var embedded = asm.GetManifestResourceNames()
            .Where(n => n.StartsWith("skill/", StringComparison.OrdinalIgnoreCase))
            .Select(n => (Name: n, Rel: n.Substring("skill/".Length).Replace('\\', '/')))
            .Where(x => IsShippedSkillTemplatePath(x.Rel))
            .ToList();
        if (embedded.Count > 0)
        {
            return embedded.Select(x => (x.Rel, (Func<byte[]?>)(() =>
            {
                using var rs = asm.GetManifestResourceStream(x.Name);
                if (rs is null) return null;
                using var buf = new MemoryStream();
                rs.CopyTo(buf);
                return buf.ToArray();
            }))).ToList();
        }

        var skillDir = FindSkillTemplateDir();
        if (skillDir is null || !Directory.Exists(skillDir)) return [];
        return Directory.EnumerateFiles(skillDir, "*", SearchOption.AllDirectories)
            .Select(full => (Full: full,
                Rel: Path.GetRelativePath(skillDir, full).Replace(Path.DirectorySeparatorChar, '/')))
            .Where(x => IsShippedSkillTemplatePath(x.Rel))
            .Select(x => (x.Rel, (Func<byte[]?>)(() => File.Exists(x.Full) ? File.ReadAllBytes(x.Full) : null)))
            .ToList();
    }

    /// <summary>
    /// 下发的 skill 包里只该有用户需要的脚本与说明：任一路径段是 __pycache__ 或 .pytest_cache（在 skill 目录里跑
    /// pytest 留下的缓存，曾被打进 /skill.zip），或顶层目录是 tests\（Python 单测），都不算下发文件。
    /// rel 是相对模板根目录、统一用 / 分隔的路径。
    /// </summary>
    internal static bool IsShippedSkillTemplatePath(string rel)
    {
        var parts = (rel ?? "").Split('/');
        if (parts.Length == 0 || parts[0].Length == 0) return false;
        if (parts[0].Equals("tests", StringComparison.OrdinalIgnoreCase)) return false;
        return !parts.Any(p => p.Equals("__pycache__", StringComparison.OrdinalIgnoreCase)
                               || p.Equals(".pytest_cache", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>按 skill 模板内的相对路径（如 scripts/query.py）读原始字节：嵌入资源优先、其次磁盘模板目录；取不到为 null。</summary>
    internal static byte[]? TryReadSkillTemplateFile(string relPath)
    {
        relPath = relPath.Replace('\\', '/').TrimStart('/');
        foreach (var (rel, read) in EnumerateSkillTemplateFiles())
        {
            // 嵌入资源名以 skill/ 为前缀，rel 已是相对模板根目录的路径（scripts/query.py）；
            // 为稳妥也接受带 lan-lib-search/ 前缀的写法
            if (rel.Equals(relPath, StringComparison.OrdinalIgnoreCase) ||
                rel.Equals("lan-lib-search/" + relPath, StringComparison.OrdinalIgnoreCase))
                return read();
        }
        return null;
    }

    /// <summary>
    /// 嵌入的 scripts/query.py 的 (版本, 归一化摘要)，供 GET /api/v2/hub/skill/version 返回。
    /// 进程内缓存：嵌入资源在进程生命周期内不变，不必每次请求重算。取不到文件时为 ("", "")。
    /// </summary>
    private static readonly Lazy<(string Version, string Digest)> SkillTemplateFingerprint = new(() =>
    {
        var bytes = TryReadSkillTemplateFile("scripts/query.py");
        return bytes is null ? ("", "") : SkillFingerprintOf(bytes);
    }, LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly System.Text.RegularExpressions.Regex SkillVersionPattern = new(
        "^SKILL_VERSION\\s*=\\s*\"([^\"]+)\"",
        System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>
    /// skill 文本归一化（与 Python 端 skill/lan-lib-search/scripts/query.py 逐字一致，两端各自拿它算指纹）：
    /// 字节 → UTF-8 解码（非法字节按 U+FFFD 替换）→ 去掉开头一个 BOM（U+FEFF）→ "\r\n" 全部换成 "\n"，
    /// 剩余孤立的 "\r" 也换成 "\n"。仓库没有 .gitattributes：Windows 检出是 CRLF、别处可能是 LF，
    /// 不归一化的话两端指纹必然对不上。
    /// </summary>
    internal static string NormalizeSkillTextForDigest(byte[] bytes)
    {
        // UTF8Encoding(false, false)：不出 BOM、非法字节不抛而替换成 U+FFFD（同 Python bytes.decode("utf-8", "replace")）
        var text = new UTF8Encoding(false, false).GetString(bytes);
        if (text.Length > 0 && text[0] == '\uFEFF') text = text[1..];
        return text.Replace("\r\n", "\n").Replace('\r', '\n');
    }

    /// <summary>原始字节 → 归一化 → UTF-8 编码 → SHA-256 小写 hex。</summary>
    internal static string SkillDigestOf(byte[] bytes) =>
        Sha256HexLower(Encoding.UTF8.GetBytes(NormalizeSkillTextForDigest(bytes)));

    /// <summary>原始字节 → (多行正则 ^SKILL_VERSION\s*=\s*"x.y" 取到的版本号，取不到为空串；归一化摘要)。</summary>
    internal static (string Version, string Digest) SkillFingerprintOf(byte[] bytes)
    {
        var text = NormalizeSkillTextForDigest(bytes);
        var m = SkillVersionPattern.Match(text);
        return (m.Success ? m.Groups[1].Value : "", Sha256HexLower(Encoding.UTF8.GetBytes(text)));
    }

    private static string Sha256HexLower(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static string? FindSkillTemplateDir()
    {
        var baseDir = AppContext.BaseDirectory;
        foreach (var cand in new[]
                 {
                     Path.Combine(baseDir, "skill", "lan-lib-search"),
                     Path.Combine(baseDir, "..", "..", "..", "..", "..", "skill", "lan-lib-search")
                 })
        {
            var full = Path.GetFullPath(cand);
            if (Directory.Exists(full)) return full;
        }
        return null;
    }
}
