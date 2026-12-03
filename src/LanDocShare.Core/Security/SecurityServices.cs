using System.Collections.Concurrent;
using System.Diagnostics;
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
                    {
                        existing.LocalAdminToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
                        // 立即原子写回，保证进程重启后 token 稳定，不会每次重新生成
                        var tokenTmp = path + ".tmp";
                        File.WriteAllText(tokenTmp, JsonSerializer.Serialize(existing, new JsonSerializerOptions { WriteIndented = true }));
                        File.Move(tokenTmp, path, overwrite: true);
                    }
                    // P3-7：老机器上早先生成的 node_identity.json 可能继承了父目录的宽松 ACL（同机其它账号可读）。
                    // 每次加载都尽力收紧一遍，幂等且开销极小（启动时一条 icacls）。私钥就在这个文件里。
                    HardenFileAclBestEffort(path);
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
        // P3-7：私钥 + 本机管理令牌就在这个文件里，形状上是「写盘即限制 ACL」，
        // 任何失败都不致命（大不了回到继承来的默认权限，与本版之前行为一致）。
        HardenFileAclBestEffort(path);
        return created;
    }

    /// <summary>
    /// P3-7：Windows 下尽力把文件 ACL 收紧成「仅当前用户完全控制」。
    /// 用 icacls（系统自带，不引包）：<c>/inheritance:r</c> 切断继承，<c>/grant:r &lt;user&gt;:F</c> 只留自己。
    /// 非 Windows 直接返回；任何异常（找不到 icacls、用户名字带奇怪字符、权限不足）都静默忽略——
    /// 这是个加固动作，不是前置条件，绝不能因为收紧失败而让程序起不来。
    /// 返回是否执行成功，仅供测试与诊断使用。
    /// </summary>
    public static bool HardenFileAclBestEffort(string? path)
    {
        if (!OperatingSystem.IsWindows()) return false;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;
        try
        {
            var account = string.IsNullOrWhiteSpace(Environment.UserDomainName)
                ? Environment.UserName
                : $"{Environment.UserDomainName}\\{Environment.UserName}";
            if (string.IsNullOrWhiteSpace(account)) return false;
            var psi = new ProcessStartInfo("icacls")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            psi.ArgumentList.Add(path);
            psi.ArgumentList.Add("/inheritance:r");
            psi.ArgumentList.Add("/grant:r");
            psi.ArgumentList.Add(account + ":F");
            using var p = Process.Start(psi);
            if (p is null) return false;
            // 必须 WaitForExit + 读完输出流：不读的话管道缓冲满了子进程会卡住，界面启动就多一次白等。
            p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            p.WaitForExit(5000);
            return p.HasExited && p.ExitCode == 0;
        }
        catch { return false; }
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

    /// <summary>
    /// P1-1（v1.3.1）：中心代理委托签名。中心代 Skill 用户查同事库时，在主请求签名（v2，含 device/ts/nonce/target）
    /// 之外，再用自身私钥对 <c>landoc-delegation|{device}|{ts}|{nonce}|{target}|{onBehalfB64}</c> 追加一道独立绑定签名。
    /// 委托身份与主请求的 device/ts/nonce/target 绑死：中间人无法把委托头拆下来搬到别的请求重放，
    /// 也无法只改委托 JSON 不改签名。
    /// </summary>
    /// <param name="device">主请求签名里的 X-LanDoc-Device。</param>
    /// <param name="ts">主请求签名里的 X-LanDoc-Ts。</param>
    /// <param name="nonce">主请求签名里的 X-LanDoc-Nonce（必须非空，委托只认 v2 请求）。</param>
    /// <param name="target">主请求签名里的 X-LanDoc-Target（host:port）。</param>
    /// <param name="onBehalfBase64">委托身份 JSON（{"user":"张三","role":"Member"}）的 Base64。</param>
    public Dictionary<string, string> SignDelegationHeaders(
        string device, string ts, string nonce, string target, string onBehalfBase64)
    {
        var canonical = $"landoc-delegation|{(device ?? "").Trim()}|{(ts ?? "").Trim()}|{(nonce ?? "").Trim()}|{(target ?? "").Trim().ToLowerInvariant()}|{onBehalfBase64}";
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var sig = ecdsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256);
        return new Dictionary<string, string>
        {
            ["X-LanDoc-On-Behalf-Of"] = onBehalfBase64,
            ["X-LanDoc-On-Behalf-Sig"] = Convert.ToBase64String(sig)
        };
    }

    /// <summary>P1-1：库端校验中心委托签名（与 <see cref="SignDelegationHeaders"/> 配对）。</summary>
    public static bool VerifyDelegationSignature(
        string publicKeyPem, string? device, string? ts, string? nonce, string? target,
        string onBehalfBase64, string? signatureBase64)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(signatureBase64) || signatureBase64.Any(char.IsWhiteSpace)) return false;
            if (string.IsNullOrWhiteSpace(nonce)) return false;   // 委托只认 v2 主签名
            var canonical = $"landoc-delegation|{(device ?? "").Trim()}|{(ts ?? "").Trim()}|{nonce.Trim()}|{(target ?? "").Trim().ToLowerInvariant()}|{onBehalfBase64}";
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            return ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), Convert.FromBase64String(signatureBase64), HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    private static readonly ConcurrentDictionary<string, long> _seenRequests = new();

    /// <summary>P2-7：防重放缓存的硬容量上限。超过时先清过期、再按最早到期驱逐一批，绝不整体清空。</summary>
    private const int MaxSeenRequestCapacity = 200_000;

    /// <summary>
    /// 重放防护：同一 (设备, 签名) 在窗口内第二次出现返回 false。进程内有界缓存，中心与库端共用。
    /// 签名本身受时间窗约束，所以缓存条目过期后即使还在也不会误伤合法请求。
    /// </summary>
    public static bool TryConsumeSeenRequest(string? deviceId, string? signature, TimeSpan? window = null, string? nonce = null)
    {
        if (string.IsNullOrWhiteSpace(deviceId)) return true;
        var dev = deviceId.Trim().ToLowerInvariant();

        // P0-2：v2 请求（带 nonce）按 (设备, nonce) 去重。
        // 不能再按签名串去重——ECDSA 的 (r, s) 与 (r, n-s) 都是合法签名（可延展性），
        // 同一个 nonce 换一种编码就能绕过；Base64 还允许插入空白字符，
        // 同一个签名字节换种换行排版又是一把新钥匙。nonce 是一次性随机数，天然唯一。
        string replayKey;
        if (!string.IsNullOrWhiteSpace(nonce))
        {
            replayKey = Sha256Hex($"v2|{dev}|{nonce.Trim()}");
        }
        else
        {
            if (string.IsNullOrWhiteSpace(signature)) return true;
            // 旧格式（v1）没有 nonce，只能按签名去重；先做 low-S 规范化，
            // 否则 s 与 n-s 被视为两条不同签名，同一条抓到的旧签名可以重放一次。
            var normalized = signature.Trim();
            try
            {
                var raw = Convert.FromBase64String(normalized);
                if (raw.Length == 64) normalized = Convert.ToBase64String(NormalizeLowS(raw));
            }
            catch
            {
                // 不是合法 Base64：保持原样（验签那边本来就会失败）
            }
            replayKey = Sha256Hex(dev + "|" + normalized);
        }

        var now = DateTimeOffset.UtcNow.UtcTicks;
        // P2-7：默认窗口 6 分钟 → 11 分钟。签名本身的时钟偏移容限是 ±300s（共 10 分钟），
        // 旧窗口 6 分钟时，攻击者抓到的签名在「缓存条目过期后、签名尚未过期」的 4 分钟窗口内可以重放一次。
        // 11 分钟完整覆盖签名有效窗（多留 1 分钟余量容忍机器间小幅时钟偏差）。
        var expireAt = now + (window ?? TimeSpan.FromMinutes(11)).Ticks;
        if (_seenRequests.Count > 20_000)
        {
            foreach (var kv in _seenRequests)
                if (kv.Value < now) _seenRequests.TryRemove(kv.Key, out _);
            // P2-7：仍超容量上限时，驱逐「最早到期」的一批（约 1/8），绝不整体 Clear()——
            // Clear 会把刚记下的全部防重放指纹一次性丢光，等于给重放攻击开门。
            // 最早到期的条目本来也马上要过期，驱逐它们对防护窗口的削弱最小。
            if (_seenRequests.Count > MaxSeenRequestCapacity)
            {
                var evictCount = _seenRequests.Count / 8 + 1;
                foreach (var key in _seenRequests.OrderBy(kv => kv.Value).Take(evictCount).Select(kv => kv.Key).ToList())
                    _seenRequests.TryRemove(key, out _);
            }
        }
        return _seenRequests.TryAdd(replayKey, expireAt);
    }

    /// <summary>P-256 群的阶 n（secp256r1 / nistP256）。</summary>
    private static readonly byte[] P256OrderN =
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ];

    /// <summary>
    /// 把 64 字节 (r‖s) 的 ECDSA-P256 签名规范化成 low-S（s &gt; n/2 时取 n - s）。
    /// ECDSA 的可延展性：同一份数据的 (r, s) 与 (r, n-s) 都能验过，不规范化的话
    /// 「同一 (设备, 签名) 只用一次」的重放缓存可以用 n-s 变体绕过（P0-2）。
    /// </summary>
    public static byte[] NormalizeLowS(byte[] signature)
    {
        if (signature is null || signature.Length != 64) return signature!;
        var r = new byte[32];
        var s = new byte[32];
        Buffer.BlockCopy(signature, 0, r, 0, 32);
        Buffer.BlockCopy(signature, 32, s, 0, 32);

        // 只规范化 s <= n-1 的（合法的），否则原样返回让验签去拒
        if (CompareBigEndian(s, P256OrderN) >= 0) return signature;

        // halfN = floor(n / 2)：大端右移一位（每个字节右移，最低位接到下一字节的最高位）
        var halfN = new byte[32];
        var carry = 0;
        for (var i = 0; i < 32; i++)
        {
            halfN[i] = (byte)((P256OrderN[i] >> 1) | carry);
            carry = (P256OrderN[i] & 1) << 7;
        }
        if (CompareBigEndian(s, halfN) <= 0) return signature;

        // s' = n - s
        var flipped = new byte[32];
        var borrow = 0;
        for (var i = 31; i >= 0; i--)
        {
            var v = P256OrderN[i] - s[i] - borrow;
            borrow = v < 0 ? 1 : 0;
            flipped[i] = (byte)(v & 0xFF);
        }

        var result = new byte[64];
        Buffer.BlockCopy(r, 0, result, 0, 32);
        Buffer.BlockCopy(flipped, 0, result, 32, 32);
        return result;
    }

    private static int CompareBigEndian(byte[] a, byte[] b)
    {
        for (var i = 0; i < a.Length && i < b.Length; i++)
        {
            if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
        }
        return a.Length.CompareTo(b.Length);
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

    public Dictionary<string, string> SignSyncPayload(string method, string path, string bodyJson, string nonce,
        string? bindReqNonce = null, long? rosterVersion = null)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var bodySha = Sha256Hex(bodyJson ?? "");
        // P2-8：绑定参数非空时追加进规范串。顺序固定：bodySha 之后先 req 后 rv，两端实现必须一致。
        // 响应签名用（RESP）：绑请求 nonce + 花名册版本，防响应重放 / 旧响应替换；请求签名不传这两个参数，规范串与旧版逐字节一致。
        var canonical = SyncCanonical(method, path, DeviceId, ts, nonce, bodySha, bindReqNonce, rosterVersion);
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

    /// <summary>P2-8：sync 载荷的规范串（含可选的请求 nonce / 花名册版本绑定段）。</summary>
    private static string SyncCanonical(string method, string path, string deviceId, string ts, string nonce,
        string bodySha, string? bindReqNonce, long? rosterVersion)
    {
        var canonical = $"landoc-sync|{method.ToUpperInvariant()}|{path}|{deviceId.Trim()}|{ts.Trim()}|{nonce.Trim()}|{bodySha.Trim()}";
        if (!string.IsNullOrWhiteSpace(bindReqNonce)) canonical += $"|req:{bindReqNonce.Trim()}";
        if (rosterVersion is not null) canonical += $"|rv:{rosterVersion.Value}";
        return canonical;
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
        int maxSkewSeconds = 300,
        string? bindReqNonce = null,
        long? rosterVersion = null)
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
            var sig = Convert.FromBase64String(signatureBase64);
            // P2-8：调用方指定了绑定段（bindReqNonce / rosterVersion 任一非空）→ 只认「带绑定段」的规范串
            //（严格模式：校验新中心的绑定响应签名，防响应重放 / 旧响应替换）；
            // 都未指定 → 旧版无绑定规范串（老中心 / 双中心灰度共存兼容）。
            var canonical = (!string.IsNullOrWhiteSpace(bindReqNonce) || rosterVersion is not null)
                ? SyncCanonical(method, path, deviceId, tsText, nonce, bodyShaHeader, bindReqNonce, rosterVersion)
                : SyncCanonical(method, path, deviceId, tsText, nonce, bodyShaHeader, null, null);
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
        string? bodySha256 = null,
        bool requireV2 = false)
    {
        try
        {
            if (!long.TryParse(tsText, out var ts)) return false;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (Math.Abs(now - ts) > maxSkewSeconds) return false;

            // P0-2：Base64 里夹空白字符（换行/Tab/空格）也照样能解码，同一串签名字节可以有无数种写法，
            // 足以让按签名串去重的重放缓存失效。签名头必须是「干净」的 Base64，含任何空白直接拒。
            if (string.IsNullOrWhiteSpace(signatureBase64)) return false;
            if (signatureBase64.Any(char.IsWhiteSpace)) return false;

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            var sig = Convert.FromBase64String(signatureBase64);
            // 带 nonce 的是 v2 格式（绑定目标主机与请求体哈希）；否则是旧格式，兼容老客户端。
            // requireV2（管理类接口）：不认旧格式——旧格式不绑定请求体哈希，改包重放无从发现。
            if (requireV2)
            {
                if (string.IsNullOrWhiteSpace(nonce)) return false;
                if (string.IsNullOrWhiteSpace(targetHost)) return false;
            }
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

    /// <summary>
    /// 【第五批·灰度兼容】花名册角色表的独立签名。单独一个前缀，与 <c>landoc-dept-roster|</c> 互不干扰：
    /// Members 的签名字节保持 v1.2.36 原样（老客户端验得过），角色另走这一条。
    /// </summary>
    public string SignDepartmentRosterRoles(string department, long rosterVersion, string rolesJson)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(PrivateKeyPem);
        var canonical = $"landoc-dept-roles|{department.Trim()}|{rosterVersion}|{Sha256Hex(rolesJson ?? "{}")}";
        var bytes = Encoding.UTF8.GetBytes(canonical);
        return Convert.ToBase64String(ecdsa.SignData(bytes, HashAlgorithmName.SHA256));
    }

    /// <summary>【第五批·灰度兼容】校验角色表签名（fail-closed：任何异常/空参都是 false）。</summary>
    public static bool VerifyDepartmentRosterRoles(string? publicKeyPem, string department, long rosterVersion, string rolesJson, string signatureBase64)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem) || string.IsNullOrWhiteSpace(signatureBase64))
            return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem.Trim());
            var canonical = $"landoc-dept-roles|{department.Trim()}|{rosterVersion}|{Sha256Hex(rolesJson ?? "{}")}";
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
    // 并发探测合并：NetworkAddressChanged 在唤醒/切网时会连发多次事件，
    // 原来每次都 Task.Run(RefreshNow) 各自阻塞探测（HTTP 2s×候选 + TCP 1.2s×目标）。
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private int _rerunRequested;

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
                allowAutoRedirect: false, pinnedCertSha256: pinned, pinScopePolicy: _ => true);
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

    /// <summary>
    /// 刷新围栏状态。同一时刻只允许一路探测：已在探测时，其它调用只登记「需要再探一次」并等待本轮结果，
    /// 探测结束后最多补探一轮，把并发事件合并成 ≤2 次探测而不是 N 次。
    /// </summary>
    public FenceStatus RefreshNow()
    {
        if (!_refreshGate.Wait(0))
        {
            Interlocked.Exchange(ref _rerunRequested, 1);
            _refreshGate.Wait();
            try { return Current; }
            finally { _refreshGate.Release(); }
        }

        try
        {
            var status = RefreshCore();
            if (Interlocked.Exchange(ref _rerunRequested, 0) == 1)
                status = RefreshCore();
            return status;
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    private FenceStatus RefreshCore()
    {
        var cfg = _getConfig();
        var fence = cfg.Fence;
        bool isSuper = _isSuperAdmin();
        bool effectiveEnforce = !isSuper || fence.EnforceIntranetOnly;
        bool effectiveRequireAnchor = (!isSuper && !string.IsNullOrWhiteSpace(cfg.RegistryUrl)) || fence.RequireAnchorProbe;
        var adapters = _getAdapters().Where(a => !a.IsVirtual).ToList();
        // P2-4：配了中心之后，锚点验签失败 / 公钥指纹不匹配 / 未预置公钥都要 fail-closed，
        // 绝不退回「无认证的 TCP 端口探测」（同网段任何人都能开一个端口冒充「单位内网」）。
        // 这里是「配置了中心就禁止回落」的唯一判定点，ProbeIntranetAnchor 与 RefreshCore 共用。
        bool centerConfigured = !string.IsNullOrWhiteSpace(cfg.RegistryUrl) ||
                                (cfg.BackupRegistryUrls?.Any(u => !string.IsNullOrWhiteSpace(u)) ?? false);
        bool allowTcpFallback = !centerConfigured;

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
            // P2-4：双网卡 / 多网卡环境下的黑名单判断。
            // 原来只看「被选中的那一张」网卡是否命中 DeniedCidrs：插着手机热点（172.20.10.x）
            // 同时接着单位网线时，匹配到单位网卡就放行，共享流量实际可能从热点网卡出去。
            // 现在只要任一活跃物理网卡命中黑名单就整体 fail-closed 锁共享。
            var deniedAdapter = adapters.FirstOrDefault(a => NetworkUtils.IpMatchesCidrs(a.Ip, fence.DeniedCidrs));
            if (!string.IsNullOrEmpty(deniedAdapter.Ip))
            {
                lock (_lock) _lastAnchorVerifiedIp = "";
                next = new FenceStatus(
                    false,
                    "HomeOrExternalBlocked",
                    deniedAdapter.Ip,
                    deniedAdapter.AdapterName,
                    $"检测到已接入黑名单网络（{deniedAdapter.Ip}）· 已自动熔断对外共享（仅本机可检索）",
                    DateTime.Now);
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

                        if (ProbeIntranetAnchor(cfg, allowTcpFallback, out var anchorError))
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

    /// <param name="allowTcpFallback">
    /// 是否允许回落到无认证的 <see cref="IntranetFenceConfig.IntranetProbeTargets"/> TCP 探测。
    /// P2-4：配置了中心（主/备 RegistryUrl）时必须为 false —— 中心锚点验签失败、公钥指纹不符、
    /// 或本机尚未预置中心公钥，都说明「这台机器身份没证成」，此时再用「有台机器在端口 X 上监听」当内网凭证，
    /// 等于把围栏换成一句「连得上就算」。
    /// </param>
    private bool ProbeIntranetAnchor(WorkspaceConfig cfg, bool allowTcpFallback, out string error)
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

        if (!allowTcpFallback)
        {
            if (string.IsNullOrWhiteSpace(error)) error = "未配置可达的院内登记中心锚点";
            error += "（本机已配置登记中心，不再回落到无认证的 TCP 端口探测）";
            return false;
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
            var s = (hostPort ?? "").Trim();
            string host;
            int port = 80;
            int bracketEnd = s.IndexOf(']');
            if (s.StartsWith('[') && bracketEnd > 0)
            {
                // [::1]:80 / [fe80::1]:8767（复审 E-6(f)：原来按 ':' 切会把 IPv6 字面量切碎）
                host = s[1..bracketEnd];
                var rest = s[(bracketEnd + 1)..];
                if (rest.StartsWith(':') && !int.TryParse(rest[1..], out port)) return false;
            }
            else
            {
                var parts = s.Split(':');
                host = parts[0].Trim();
                if (parts.Length > 1 && int.TryParse(parts[1], out var p)) port = p;
            }
            if (string.IsNullOrWhiteSpace(host) || port is <= 0 or >= 65536) return false;

            using var client = new TcpClient();
            // 超时后必须关掉 socket：原来 BeginConnect 超时只是 return false，挂起的连接请求一直留着
            //（每个探测目标泄露一个待连接 socket，直到对端 RST 或内核超时）。
            var ar = client.BeginConnect(host, port, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(TimeSpan.FromMilliseconds(1200)))
                return false;
            client.EndConnect(ar);
            return client.Connected;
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
        _refreshGate.Dispose();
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

    private long _lastSweepTicks;
    private const int SweepThreshold = 10_000;

    public bool Allow(string ip)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
        var q = _hits.GetOrAdd(ip ?? "-", _ => new Queue<double>());
        bool allowed;
        lock (q)
        {
            while (q.Count > 0 && now - q.Peek() > _windowSeconds)
                q.Dequeue();
            allowed = q.Count < _maxPerWindow;
            if (allowed) q.Enqueue(now);
        }

        // 有界：Kestrel 监听 [::]，攻击者换一个 /64 的源地址就能拿到新桶；桶本身永不删除会让字典无限增长。
        // 超过阈值时清理「窗口内已无命中」的空桶（每 2 秒最多扫一次）。
        if (_hits.Count > SweepThreshold)
        {
            var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
            var last = Interlocked.Read(ref _lastSweepTicks);
            if (last + TimeSpan.FromSeconds(2).Ticks <= nowTicks &&
                Interlocked.CompareExchange(ref _lastSweepTicks, nowTicks, last) == last)
            {
                foreach (var kv in _hits)
                {
                    bool empty;
                    lock (kv.Value)
                    {
                        while (kv.Value.Count > 0 && now - kv.Value.Peek() > _windowSeconds)
                            kv.Value.Dequeue();
                        empty = kv.Value.Count == 0;
                    }
                    if (empty) _hits.TryRemove(kv.Key, out _);
                }
            }
        }
        return allowed;
    }

    /// <summary>当前桶数（诊断/测试用）。</summary>
    public int BucketCount => _hits.Count;
}

/// <summary>
/// 一次读访问的鉴权结论。
/// <b>IsOwner</b> = 本人/本机库主视角（回环 + 正确管理令牌，或中心本机）；
/// <b>IsAdmin</b> = 在「本人或管理员」基础上再放宽目录分层（第二批 P1-9）：
///   本人 → 由本机直接决定；远端同事 → 仅当设备钥匙验签通过且花名册里该账号角色为 Admin/SuperAdmin；
///   固定 IP（无法证明持有私钥）→ 一律 false。
/// 普通成员（两者皆 false）同人库只能拿到纯文件名 + doc_ref，不开放目录树。
/// </summary>
public sealed record AuthDecision(
    bool Allowed,
    int HttpStatus,
    string Reason,
    string AuditName,
    bool IsOwner,
    string AuthMethod, // "Owner" | "StaticIp" | "DeviceKey" | "BrowserToken" | "LanOpen" | "Denied"
    bool IsAdmin = false,
    /// <summary>
    /// v1.3.5：本库应记入访问流水（access_log）的来源 IP。仅在「中心受信公钥签名委托」且委托 JSON 里
    /// 带了合法 <c>ip</c> 字段时才有值——用于把目标库流水里的「来源 IP」记成真实查询人，而不是代理中心。
    /// <para>
    /// <b>这个字段绝不参与任何安全判定</b>：限流、网段/回环判断、权限分层全部继续用真实 TCP 来源 IP。
    /// null 表示「按真实 TCP IP 记账」（旧版委托与其它所有分支都是这种情况）。
    /// </para>
    /// </summary>
    string? AuditIp = null)
{
    /// <summary>「可看完整路径与目录树」的判定：本人或经签名证明的管理员。</summary>
    public bool CanBrowsePaths => IsOwner || IsAdmin;
}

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
    private readonly NodeIdentityStore _identity;
    private readonly Func<bool> _isOwnerAdminSession;
    private readonly Func<bool> _isSessionRequiredAndMissing;
    private readonly Func<IReadOnlyList<AuthorizedPeer>> _getDepartmentPeers;
    private readonly Func<string?>? _getSelfHostPort;
    /// <summary>P2-7：本机实际监听端口（拿不到完整 host:port 时兜底校验「声明的端口是不是本机端口」）。null = 不知道（跳过）。</summary>
    private readonly Func<int?>? _getSelfListeningPort;
    private readonly ConcurrentDictionary<string, PendingPairingCode> _pairingCodes = new();
    private readonly SlidingWindowRateLimiter _pairRateLimiter = new(10, 300);

    /// <param name="getSelfHostPort">
    /// 本机对外 host:port（小写），用于校验 v2 请求签名里绑定的目标主机；返回 null 表示拿不到，跳过该项校验。
    /// </param>
    public PeerAuthService(
        Func<WorkspaceConfig> getConfig,
        IntranetFenceService fence,
        NodeIdentityStore identity,
        Func<bool>? isOwnerAdminSession = null,
        Func<bool>? isSessionRequiredAndMissing = null,
        Func<IReadOnlyList<AuthorizedPeer>>? getDepartmentPeers = null,
        Func<string?>? getSelfHostPort = null,
        Func<int?>? getSelfListeningPort = null)
    {
        _getConfig = getConfig;
        _fence = fence;
        _identity = identity;
        _isOwnerAdminSession = isOwnerAdminSession ?? (() => true);
        _isSessionRequiredAndMissing = isSessionRequiredAndMissing ?? (() => false);
        _getDepartmentPeers = getDepartmentPeers ?? (() => Array.Empty<AuthorizedPeer>());
        _getSelfHostPort = getSelfHostPort;
        _getSelfListeningPort = getSelfListeningPort;
    }

    /// <summary>常量时间比较两串令牌（长度先比，避免长度泄露）。</summary>
    public static bool FixedTimeTokenEquals(string? presented, string? expected)
    {
        var a = Encoding.UTF8.GetBytes((presented ?? "").Trim());
        var b = Encoding.UTF8.GetBytes((expected ?? "").Trim());
        if (a.Length == 0 || b.Length == 0) return false;
        if (a.Length != b.Length)
        {
            // 仍然跑一次比较，保持耗时与长度相同时一致
            CryptographicOperations.FixedTimeEquals(a, b);
            return false;
        }
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    public static string MakePublicLibKey(string rawKey)
        => "lib-" + NodeIdentityStore.Sha256Hex((rawKey ?? "").Trim())[..12];

    /// <summary>
    /// 第二批 P1-9：跨库的不透明文档句柄。本机库用 <c>LibraryIndex.MakeDocRef(rel_path)</c>（同一个库内稳定，且不含目录名）；
    /// 老库不返回 doc_ref 时，本机用一个同样不可逆且绑定库标识的哈希，保证「不同库里的同名文件」不会被当成同一篇。
    /// 两边的值都是 16 位小写十六进制，前端/脚本不必区分。
    /// </summary>
    public static string MakePublicDocRef(string libKey, string relPath)
        => NodeIdentityStore.Sha256Hex($"docref|{(libKey ?? "").Trim().ToLowerInvariant()}|" +
                                       (relPath ?? "").Replace('\\', '/').Trim().ToLowerInvariant())[..16];

    /// <summary>去掉所有目录前缀，只留纯文件名（普通成员查同事库时的展示口径）。</summary>
    public static string PureFileName(string? pathOrRaw)
    {
        var p = (pathOrRaw ?? "").Replace('\\', '/').Trim().TrimEnd('/');
        if (p.Length == 0) return "";
        var idx = p.LastIndexOf('/');
        return idx >= 0 ? p[(idx + 1)..] : p;
    }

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

        bool isLoopback = NetworkUtils.IsLoopback(normIp);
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

    /// <param name="replayGuard">false = 同一身份已在本请求基座鉴权中消耗过 (设备, nonce)，
    /// 每库复授权时只重新完整验签、不再重复消耗（v1.3.1 P1-1：多库节点/中心委托链路必修）；
    /// 跨请求的重放仍被基座调用拦住。</param>
    public AuthDecision Authorize(
        string remoteIp,
        string httpMethod,
        string pathAndQuery,
        string? claimedName,
        string? localAdminHeader,
        IReadOnlyDictionary<string, string>? headers,
        string? browserCookieToken,
        LibraryProfile? targetLibrary = null,
        bool replayGuard = true)
    {
        var cfg = _getConfig();
        var ip = NetworkUtils.NormalizeIp(remoteIp);

        // 显式黑名单最优先（与原版保持严格一致）
        if (NetworkUtils.IpMatchesCidrs(ip, cfg.Fence.DeniedCidrs))
            return new AuthDecision(false, 403, "cidr denied", claimedName ?? "-", false, "Denied");

        // 【第十轮 T1 / B-1 / E-1】回环不再自动等于库主：
        // 原来只要是 127.0.0.1 或本机任一网卡 IP 就直接 Owner（排在围栏/暂停/LocalOnly 之前），
        // 浏览器里的恶意页面经 DNS Rebinding（http://evil.com:8766 → 127.0.0.1）就能以库主身份读 LocalOnly 库；
        // 本机网卡 IP 被当成 Owner 则让「经库主机上代理转发的请求」也变成 Owner。
        // 现在只有「严格回环 ∧ 带正确本机管理令牌（常量时间比较）」才是 Owner，其它回环请求按普通访客走完整判定。
        bool isLoopback = NetworkUtils.IsLoopback(ip);
        // 令牌既可由调用方显式传入（LibraryServerBuilder 取 X-LanDoc-Admin / admin_token），也允许从请求头字典里取——
        // 这样库端调用方未升级时，工作台带 X-LanDoc-Admin 的请求也已经是「回环 ∧ 正确令牌」才会成为 Owner。
        if (isLoopback && string.IsNullOrWhiteSpace(localAdminHeader) &&
            headers is not null && headers.TryGetValue("X-LanDoc-Admin", out var headerToken))
            localAdminHeader = headerToken;
        if (isLoopback && FixedTimeTokenEquals(localAdminHeader, _identity.LocalAdminToken))
            return new AuthDecision(true, 200, "", string.IsNullOrWhiteSpace(claimedName) ? "本机" : claimedName!, true, "Owner", IsAdmin: true);

        // 回环但没带/带错令牌：被拒时统一给这条文案，便于库端排查（真因仍走下面各分支）
        AuthDecision Deny(int status, string reason) => isLoopback
            ? new AuthDecision(false, 403, "local request requires admin token", claimedName ?? "-", false, "Denied")
            : new AuthDecision(false, status, reason, claimedName ?? "-", false, "Denied");

        // 1) 强制单位内网运行围栏检查
        if (!_fence.Current.IsAllowedToShare)
            return Deny(403, "intranet fence locked");

        // 2) 全局暂停或单库禁用检查
        if (cfg.Paused || (targetLibrary is not null && !targetLibrary.Enabled))
            return Deny(403, "sharing paused");

        var scope = GetEffectiveScope(cfg, targetLibrary, forceLocalOnly: _isSessionRequiredAndMissing());
        if (scope != ShareScope.Department)
            return Deny(403, "local only");

        // 3) 来源 IP 必须落在单位允许的内网有线/办公 Wi-Fi 网段内
        if (!NetworkUtils.IpMatchesCidrs(ip, cfg.Fence.AllowedIntranetCidrs))
            return Deny(403, "cidr not allowed");

        // P1-1（v1.3.1）：中心代理委托。中心代 Skill 用户查本库时带 X-LanDoc-On-Behalf-Of / -Sig。
        // 仅当「请求签名者公钥 ∈ 本机受信中心公钥 ∧ 委托签名验签通过」才按委托人覆盖审计姓名：
        // 同事库严格按普通成员对待（IsOwner=false；IsAdmin 仅当委托角色为管理员），
        // 点名查询的审计记录真实查询人，而不是中心自己的身份。验不过 → 返回 null 回落原有分支。
        if (headers is not null &&
            headers.TryGetValue("X-LanDoc-On-Behalf-Of", out var onBehalfB64) &&
            !string.IsNullOrWhiteSpace(onBehalfB64) &&
            TryAuthorizeHubDelegation(httpMethod, pathAndQuery, headers, onBehalfB64, cfg, replayGuard) is { } delegated)
            return delegated;

        // 4) 部门共享（中心花名册全员，含各下属专业所）：严格按中心签名花名册放行，未在名单内的 IP 一律拦截
        var peers = _getDepartmentPeers() ?? [];
        if (peers.Count == 0)
            return Deny(401, "department roster empty");

        var asked = (claimedName ?? "").Trim();

        // 4A. 静态 IP 匹配（台式机有线固定 IP，兼容原版浏览器与 lan-lib-search Skill）
        var ipMatchedPeer = peers.FirstOrDefault(p => p.StaticIps.Any(sip => NetworkUtils.NormalizeIp(sip) == ip));
        if (ipMatchedPeer is not null)
        {
            // 若对方显式报了另一个人的名字且与该 IP 登记人不一致，防冒名（允许忽略如“张三(办公台式)”的括号备注）
            if (!string.IsNullOrEmpty(asked) && !PeerNameMatches(asked, ipMatchedPeer.Name))
                return Deny(401, "ip mismatch for name");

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
                // 【第十轮 T2 / E-3 / A-3】v2 签名：带 X-LanDoc-Nonce（+ X-LanDoc-Target）时把「打给谁」也签进去，
                // 同一组签名头搬到别的库就验不过；旧格式（无 nonce）照旧可验（老客户端兼容）。
                // 两种格式都受重放缓存约束：同一 (设备, 签名) 在时间窗内只能用一次。
                headers.TryGetValue("X-LanDoc-Nonce", out var nonce);
                headers.TryGetValue("X-LanDoc-Target", out var declaredTarget);
                foreach (var peer in peers)
                {
                    var bound = peer.BoundDevices.FirstOrDefault(d =>
                        d.DeviceId.Equals(devId, StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(d.PublicKeyPem));
                    if (bound is null) continue;
                    if (!NodeIdentityStore.VerifyRequestSignature(bound.PublicKeyPem, httpMethod, pathAndQuery, devId, ts, sig,
                            nonce: nonce, targetHost: declaredTarget))
                        continue;

                    // 验签通过：签名里声明的目标必须是本机（拿不到本机 host:port 就跳过）
                    if (!string.IsNullOrWhiteSpace(nonce) && !IsSignatureTargetSelf(declaredTarget))
                        return Deny(401, "signature target mismatch");

                    // v1.3.1 P1-1：签名验证永远完整执行；只有基座调用（replayGuard=true）才消耗重放缓存。
                    // 重放保护：v2 请求按 (设备, nonce) 去重；旧格式按低 S 规范化签名去重（P0-2）
                    if (replayGuard && !NodeIdentityStore.TryConsumeSeenRequest(devId, sig, nonce: nonce))
                        return Deny(401, "replay detected");

                    bound.LastIp = ip;
                    bound.LastUsedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    // 第二批 P1-9：只有「验签通过（真持有私钥）」且花名册里该账号角色为 Admin/SuperAdmin 才算管理员。
                    // 固定 IP 分支拿不到私钥（那是可自报的字段），一律不给 IsAdmin。
                    return new AuthDecision(true, 200, "", peer.Name, false, "DeptDeviceKey", IsAdmin: peer.Role is UserRole.Admin or UserRole.SuperAdmin);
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
                return Deny(401, "name not registered");
            if (namedPeer.StaticIps.Count == 0 && namedPeer.BoundDevices.Count == 0)
                return Deny(401, "name has no IP registered");
            return Deny(401, "ip mismatch for name");
        }

        return Deny(401, "ip not registered");
    }

    /// <summary>
    /// P1-1：校验中心代理委托头。全部验证通过才返回按委托人覆盖的 AuthDecision
    /// （AuditName=委托人、IsOwner=false、IsAdmin 按委托角色），否则返回 null ——
    /// 由中心设备自己既有的固定 IP / 设备签名等身份走原有判定，委托头绝不放大权限。
    /// </summary>
    private AuthDecision? TryAuthorizeHubDelegation(
        string httpMethod,
        string pathAndQuery,
        IReadOnlyDictionary<string, string> headers,
        string onBehalfB64,
        WorkspaceConfig cfg,
        bool replayGuard)
    {
        // 本机受信中心公钥集合：钉死的中心公钥 + 显式登记的可信对端中心公钥
        var trusted = new List<string>();
        if (!string.IsNullOrWhiteSpace(cfg.Fence.PinnedHubPublicKeyPem))
            trusted.Add(cfg.Fence.PinnedHubPublicKeyPem.Trim());
        if (cfg.TrustedPeerHubPublicKeys is { Count: > 0 })
            trusted.AddRange(cfg.TrustedPeerHubPublicKeys.Where(k => !string.IsNullOrWhiteSpace(k)).Select(k => k.Trim()));
        if (trusted.Count == 0) return null;

        headers.TryGetValue("X-LanDoc-Device", out var devId);
        headers.TryGetValue("X-LanDoc-Ts", out var ts);
        headers.TryGetValue("X-LanDoc-Sig", out var sig);
        headers.TryGetValue("X-LanDoc-Nonce", out var nonce);
        headers.TryGetValue("X-LanDoc-Target", out var declaredTarget);
        headers.TryGetValue("X-LanDoc-PubKey", out var pubKeyB64);
        headers.TryGetValue("X-LanDoc-On-Behalf-Sig", out var delegSig);
        if (string.IsNullOrWhiteSpace(devId) || string.IsNullOrWhiteSpace(ts) || string.IsNullOrWhiteSpace(sig) ||
            string.IsNullOrWhiteSpace(nonce) || string.IsNullOrWhiteSpace(pubKeyB64) || string.IsNullOrWhiteSpace(delegSig))
            return null;

        string pubKeyPem;
        try { pubKeyPem = Encoding.UTF8.GetString(Convert.FromBase64String(pubKeyB64.Trim())).Trim(); }
        catch { return null; }
        // 请求签名者公钥必须就是本机受信的中心公钥（否则随便谁都能伪造委托）
        if (!trusted.Any(k => k.Equals(pubKeyPem, StringComparison.Ordinal))) return null;

        // 主请求签名必须以该公钥验签通过，且目标绑定本机
        if (!NodeIdentityStore.VerifyRequestSignature(pubKeyPem, httpMethod, pathAndQuery, devId, ts, sig,
                nonce: nonce, targetHost: declaredTarget))
            return null;
        if (!IsSignatureTargetSelf(declaredTarget)) return null;
        // 委托绑定签名：与主请求的 device/ts/nonce/target 绑死，防中间人篡改委托 JSON
        if (!NodeIdentityStore.VerifyDelegationSignature(pubKeyPem, devId, ts, nonce, declaredTarget, onBehalfB64.Trim(), delegSig))
            return null;

        // 委托身份 JSON：{"user":"张三","role":"Member"}（纯 Skill 中心代理一律 Member）
        // v1.3.5：可选的 "ip" —— 真实查询人 IP，仅用于目标库的访问流水（详见 AuthDecision.AuditIp）。
        string delegatedUser;
        var delegatedRole = UserRole.Member;
        string? delegatedIp = null;
        try
        {
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(onBehalfB64.Trim()));
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            delegatedUser = ((doc.RootElement.TryGetProperty("user", out var u) ? u.GetString() : null) ?? "").Trim();
            if (doc.RootElement.TryGetProperty("role", out var r) &&
                Enum.TryParse<UserRole>(r.GetString(), ignoreCase: true, out var parsed))
                delegatedRole = parsed;
            // ip 只是审计展示值：非法/为空一律当作「没有」（回落真实 TCP IP），绝不因此拒绝合法委托
            if (doc.RootElement.TryGetProperty("ip", out var ipEl) && ipEl.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                var normIp = NetworkUtils.NormalizeIp(ipEl.GetString() ?? "");
                if (normIp.Length is > 0 and <= 64 && System.Net.IPAddress.TryParse(normIp, out _))
                    delegatedIp = normIp;
            }
        }
        catch
        {
            return null;
        }
        if (delegatedUser.Length == 0 || delegatedUser.Length > 80) return null;

        // v1.3.1 P1-1：签名验证永远完整执行；只有基座调用（replayGuard=true）才消耗重放缓存
        if (replayGuard && !NodeIdentityStore.TryConsumeSeenRequest(devId, sig, nonce: nonce))
            return new AuthDecision(false, 401, "replay detected", delegatedUser, false, "Denied");

        // v1.3.5：AuditIp 只影响访问流水的来源 IP 展示，权限分层（IsOwner/IsAdmin）与上面完全一致
        return new AuthDecision(true, 200, "", delegatedUser, false, "HubDelegated",
            IsAdmin: delegatedRole is UserRole.Admin or UserRole.SuperAdmin,
            AuditIp: delegatedIp);
    }

    /// <summary>
    /// v2 签名里声明的目标（host:port）是否就是本机。
    /// P2-7：
    ///   · 完整 host:port 拿不到时，退而校验「声明的端口 == 本机监听端口」；连监听端口也不知道（直接 new 的单元测试）→ 保持旧「跳过」语义；
    ///   · 声明的是域名时不再无条件放行：只有匹配本机权威主机名（MachineName / 配置的 RegistryUrl 主机名）且端口一致才认。
    /// 端口必须一致；IP 主机仍然走回环 / 本机地址判定。
    /// </summary>
    private bool IsSignatureTargetSelf(string? declaredTarget)
    {
        var self = _getSelfHostPort?.Invoke();
        if (string.IsNullOrWhiteSpace(self))
        {
            // P2-7：完整地址未知，但知道本机监听端口 → 至少把端口对上；端口也不知道（老式单元测试）→ 跳过
            var selfPortOnly = _getSelfListeningPort?.Invoke();
            if (selfPortOnly is null) return true;
            if (string.IsNullOrWhiteSpace(declaredTarget)) return false;
            if (!TrySplitHostPort(declaredTarget.Trim().ToLowerInvariant(), out _, out var declaredPortOnly)) return false;
            return declaredPortOnly == selfPortOnly.Value;
        }
        if (string.IsNullOrWhiteSpace(declaredTarget)) return false;
        var decl = declaredTarget.Trim().ToLowerInvariant();
        self = self.Trim().ToLowerInvariant();
        if (string.Equals(decl, self, StringComparison.Ordinal)) return true;
        if (!TrySplitHostPort(decl, out var declHost, out var declPort) || !TrySplitHostPort(self, out _, out var selfPort))
            return false;
        // 端口必须一致（库主监听端口写在本机配置里，客户端没有可乘之机）
        if (declPort != selfPort) return false;
        // P2-7：声明的是域名时不能再无条件放行——任何知道端口的中间人都能把自己的域名写进 X-LanDoc-Target。
        // 只有匹配本机权威主机名（MachineName，或配置的 RegistryUrl / 备用中心地址对应的主机名）才认。
        if (!System.Net.IPAddress.TryParse(declHost.Trim('[', ']'), out _))
            return IsAuthoritativeSelfHostName(declHost);
        return NetworkUtils.IsLoopbackOrLocal(declHost);
    }

    /// <summary>P2-7：declHost 是域名时，判断它是不是本机的权威主机名（MachineName / 配置的中心地址对应主机名）。</summary>
    private bool IsAuthoritativeSelfHostName(string declHost)
    {
        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var machine = Environment.MachineName;
            if (!string.IsNullOrWhiteSpace(machine))
            {
                candidates.Add(machine);
                candidates.Add(machine.TrimEnd('.'));
                // FQDN 的首段通常就是 MachineName（pc-name.company.local）
                var dot = machine.IndexOf('.');
                if (dot > 0) candidates.Add(machine[..dot]);
            }
        }
        catch { }
        try
        {
            foreach (var url in new[] { _getConfig().RegistryUrl }.Concat(_getConfig().BackupRegistryUrls ?? []))
            {
                var trimmed = (url ?? "").Trim();
                if (trimmed.Length == 0) continue;
                if (Uri.TryCreate(trimmed.Contains("://") ? trimmed : "http://" + trimmed, UriKind.Absolute, out var uri) &&
                    !string.IsNullOrWhiteSpace(uri.Host) &&
                    System.Net.IPAddress.TryParse(uri.Host, out _))
                    continue;   // RegistryUrl 常见就是本机 LAN IP，不是域名；IP 分支另有判定
                if (Uri.TryCreate(trimmed.Contains("://") ? trimmed : "http://" + trimmed, UriKind.Absolute, out var uri2))
                    candidates.Add(uri2.Host.TrimEnd('.').ToLowerInvariant());
            }
        }
        catch { }
        var clean = declHost.Trim().TrimEnd('.');
        if (candidates.Contains(clean)) return true;
        // FQDN 与短名互认：声明 pc-name.company.local、本机短名 pc-name 也算同一个
        var dotIdx = clean.IndexOf('.');
        return dotIdx > 0 && candidates.Contains(clean[..dotIdx]);
    }

    private static bool TrySplitHostPort(string? hostPort, out string host, out int port)
    {
        host = "";
        port = 0;
        var s = (hostPort ?? "").Trim();
        if (s.StartsWith('['))
        {
            var end = s.IndexOf(']');
            if (end < 0) return false;
            host = s[1..end];
            return end + 1 >= s.Length || (s[end + 1] == ':' && int.TryParse(s[(end + 2)..], out port));
        }
        var idx = s.LastIndexOf(':');
        if (idx < 0) return false;
        host = s[..idx];
        return int.TryParse(s[(idx + 1)..], out port);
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

    internal static bool PeerNameMatches(string claimed, string registered)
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
