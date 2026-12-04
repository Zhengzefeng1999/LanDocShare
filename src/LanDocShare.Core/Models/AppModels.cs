using System.Text;
using System.Text.Json;
using LanDocShare.Core.Security;
using System.Text.Json.Serialization;

namespace LanDocShare.Core.Models;

public static class AppConstants
{
    public const string Version = "1.3.7";
    public const int DefaultLibraryPort = 8766;
    public const int DefaultRegistryPort = 8767;
    public const int DefaultUdpDiscoveryPort = 48766;
    public const int AuditRetainDays = 30;

    // 明确只收录文档与报告类，排除独立表格文件 (.xls / .xlsx / .csv / .et)
    public static readonly HashSet<string> SupportedDocExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".wps",
        ".ppt", ".pptx", ".dps",
        ".pdf",
        ".md", ".txt"
    };

    public static readonly HashSet<string> SkippedTableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".xls", ".xlsx", ".csv", ".et"
    };

    public static readonly HashSet<string> SkipDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "$RECYCLE.BIN", "System Volume Information", ".git", "node_modules", "__pycache__", ".vs", "bin", "obj"
    };

    // 安全死线：只输出命中片段与内嵌表格，绝不开放原文查看与下载
    public const int DefaultSnippetWindowChars = 64;
    public const int MaxSnippetsPerDoc = 3;
    public const int MaxTotalSnippetCharsPerDoc = 360;
    public const int MaxSearchLimit = 30;
    public const int MaxListLimit = 500;
    public const int MaxTablesBytes = 300_000;
    public static readonly TimeSpan BrowserPairingLifetime = TimeSpan.FromDays(30);
    public static readonly TimeSpan AccountSessionLifetime = TimeSpan.FromDays(7);
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum LibraryMode
{
    SourceFolders,
    MountedIndex
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ShareScope
{
    // P3-10：保留两个已废弃成员仅用于反序列化旧 workspace.json。
    // 消费侧统一用 IsLegacyScope() 判定，不再直接写 ShareScope.People / ShareScope.Lan
    // （否则每个引用点都会被 CS0618 扑上，真正的新告警反而被淹）。
    [Obsolete("已移除「仅指定同事共享」，仅保留反序列化旧 workspace.json 兼容；运行时统一收敛为 Department / LocalOnly")]
    People,
    Department,
    [Obsolete("已移除「单位内网全员开放」，仅保留反序列化旧 workspace.json 兼容；运行时统一收敛为 Department / LocalOnly")]
    Lan,
    LocalOnly
}

public static class ShareScopeCompat
{
    private static readonly ShareScope PeopleValue = (ShareScope)0;
    private static readonly ShareScope LanValue = (ShareScope)2;

    /// <summary>旧语义「仅指定同事」的反序列化值（仅供旧配置兼容判定用）。</summary>
    public static ShareScope LegacyPeople => PeopleValue;

    /// <summary>旧语义「单位内网全员」的反序列化值（仅供旧配置兼容判定用）。</summary>
    public static ShareScope LegacyLan => LanValue;

    /// <summary>这个值是不是需要被收敛的老语义（旧仅指定同事 / 旧内网全员）。</summary>
    public static bool IsLegacyScope(this ShareScope scope)
        => scope == PeopleValue || scope == LanValue;
}

public sealed class DepartmentMemberAuth
{
    public string Username { get; set; } = "";
    public string Department { get; set; } = "";

    /// <summary>
    /// 该成员在登记中心花名册里的角色（第二批 P1-9 / 目录分层）。
    /// 老中心不下发这个字段 → 反序列化后是 Member（最小权限），不会被误升成管理员。
    ///
    /// 【第五批·灰度兼容】Role 绝不能进 JSON：Role 是第二批才加进 Members 的字段，而 v1.2.30~v1.2.36 老客户端的
    /// DepartmentMemberAuth 没有 Role，会丢掉 role 字段再重新序列化去验签 —— 只要 Members 里带了 role，
    /// 老客户端必然验签失败、整份花名册被丢弃。所以 Members 的序列化字节必须与 v1.2.36 完全一致，
    /// 角色改走快照外层的 MemberRoles + RolesSignature 独立签名下发。
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public UserRole Role { get; set; } = UserRole.Member;

    public List<string> StaticIps { get; set; } = [];
    public List<BoundDevice> BoundDevices { get; set; } = [];
}

public sealed class DepartmentRosterSnapshot
{
    public string Department { get; set; } = "";
    public long RosterVersion { get; set; }
    public string SyncedAt { get; set; } = "";
    public string HubDeviceId { get; set; } = "";
    public string Signature { get; set; } = "";
    public List<DepartmentMemberAuth> Members { get; set; } = [];

    /// <summary>
    /// 【第五批·灰度兼容】成员角色表（用户名 → 角色），与 Members 分离。
    /// 老客户端的快照类型没有这两个字段，反序列化时直接忽略；Members 字节保持 v1.2.36 原样，
    /// 因此老客户端的 VerifyDepartmentRoster 依旧通过。新库端用 RolesSignature 单独验角色。
    /// </summary>
    public Dictionary<string, UserRole> MemberRoles { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>【第五批·灰度兼容】MemberRoles 的独立签名（landoc-dept-roles| 前缀）。</summary>
    public string RolesSignature { get; set; } = "";

    private static readonly JsonSerializerOptions DeptJsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static string DefaultFilePath(string? appDataDir = null)
        => Path.Combine(appDataDir ?? WorkspaceConfig.DefaultAppDataDir(), "dept_roster.json");

    /// <summary>Members / MemberRoles 的规范序列化选项：中心签发与库端复核必须逐字节一致。</summary>
    public static readonly JsonSerializerOptions CanonicalOpts = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    /// <summary>
    /// Members 的规范 JSON —— trim 成只含 v1.2.36 的字段集（username / department / staticIps / boundDevices），
    /// 不写 role，也不写第二批以后给 BoundDevice 新增的任何字段。
    /// 老客户端(v1.2.30~v1.2.36)就是用这四/九个字段反序列化后重新序列化去验签的。
    /// </summary>
    public string CanonicalMembersJson() => SerializeMembersCanonical(Members);

    /// <summary>把成员列表序列化成与 v1.2.36 逐字节一致的规范 JSON（中心签发与库端复核共用）。</summary>
    public static string SerializeMembersCanonical(IEnumerable<DepartmentMemberAuth>? members)
    {
        var arr = (members ?? []).Select(m => new Dictionary<string, object?>
        {
            ["username"] = m.Username ?? "",
            ["department"] = m.Department ?? "",
            ["staticIps"] = (m.StaticIps ?? []).ToList(),
            ["boundDevices"] = (m.BoundDevices ?? []).Select(d => new Dictionary<string, object?>
            {
                // 严格只写 v1.2.36 的 9 个字段，顺序也按当时类里的声明顺序
                ["deviceId"] = d.DeviceId ?? "",
                ["deviceLabel"] = d.DeviceLabel ?? "",
                ["publicKeyPem"] = d.PublicKeyPem ?? "",
                ["browserTokenHash"] = d.BrowserTokenHash ?? "",
                ["browserTokenExpiresAt"] = d.BrowserTokenExpiresAt,
                ["boundAt"] = d.BoundAt ?? "",
                ["lastIp"] = d.LastIp ?? "",
                ["lastUsedAt"] = d.LastUsedAt ?? "",
                ["boundSource"] = d.BoundSource ?? ""
            }).ToList()
        }).ToList();
        // Dictionary 的键序在 .NET 里保留插入顺序，所以出来的字段顺序就是上面这个顺序。
        return JsonSerializer.Serialize(arr, CanonicalOpts);
    }

    /// <summary>从老客户端重新序列化出来的 Members JSON 回读（只读 v1.2.36 那几个字段）。</summary>
    public static List<DepartmentMemberAuth> DeserializeMembersCanonical(string canonicalMembersJson)
    {
        var list = new List<DepartmentMemberAuth>();
        if (string.IsNullOrWhiteSpace(canonicalMembersJson)) return list;
        try
        {
            using var doc = JsonDocument.Parse(canonicalMembersJson);
            foreach (var el in doc.RootElement.EnumerateArray())
            {
                var m = new DepartmentMemberAuth
                {
                    Username = el.TryGetProperty("username", out var un) ? un.GetString() ?? "" : "",
                    Department = el.TryGetProperty("department", out var dp) ? dp.GetString() ?? "" : ""
                };
                if (el.TryGetProperty("staticIps", out var ips) && ips.ValueKind == JsonValueKind.Array)
                    m.StaticIps = ips.EnumerateArray().Select(x => x.GetString() ?? "").ToList();
                if (el.TryGetProperty("boundDevices", out var devs) && devs.ValueKind == JsonValueKind.Array)
                {
                    foreach (var d in devs.EnumerateArray())
                    {
                        m.BoundDevices.Add(new BoundDevice
                        {
                            DeviceId = d.TryGetProperty("deviceId", out var di) ? di.GetString() ?? "" : "",
                            DeviceLabel = d.TryGetProperty("deviceLabel", out var dl) ? dl.GetString() ?? "" : "",
                            PublicKeyPem = d.TryGetProperty("publicKeyPem", out var pk) ? pk.GetString() ?? "" : "",
                            BrowserTokenHash = d.TryGetProperty("browserTokenHash", out var bh) ? bh.GetString() ?? "" : "",
                            BrowserTokenExpiresAt = d.TryGetProperty("browserTokenExpiresAt", out var be) && be.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(be.GetString(), out var beVal) ? beVal : null,
                            BoundAt = d.TryGetProperty("boundAt", out var ba) ? ba.GetString() ?? "" : "",
                            LastIp = d.TryGetProperty("lastIp", out var li) ? li.GetString() ?? "" : "",
                            LastUsedAt = d.TryGetProperty("lastUsedAt", out var lu) ? lu.GetString() ?? "" : "",
                            BoundSource = d.TryGetProperty("boundSource", out var bs) ? bs.GetString() ?? "" : ""
                        });
                    }
                }
                list.Add(m);
            }
        }
        catch
        {
            list.Clear();
        }
        return list;
    }

    /// <summary>
    /// 【第五批】MemberRoles 的规范 JSON：按用户名（OrdinalIgnoreCase）排序后再序列化，
    /// 保证同样的角色集合永远得到同样的字节，签名才可比对。
    /// P3-9：先去重再去排序——直接 OrderBy+ToDictionary（带 OrdinalIgnoreCase 比较器）在字典里
    /// 同时存在“Zhang”和“zhang”时会抛 ArgumentException（an item with the same key has already been added），
    /// 而那个异常发生在签名/花名册同步路径上，会直接让整个花名册保存失败。
    /// 去重规则：大小写不敏感按名分组，组内取 OrdinalIgnoreCase 排序最靠前的那一对（确定性、与顺序无关）。
    /// </summary>
    public string CanonicalMemberRolesJson()
    {
        var deduped = (MemberRoles ?? [])
            .GroupBy(kv => kv.Key ?? "", StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Key.Length > 0)
            .Select(g => g.OrderBy(kv => kv.Key, StringComparer.Ordinal).First())
            .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .ThenBy(kv => kv.Key, StringComparer.Ordinal)
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        return JsonSerializer.Serialize(deduped, CanonicalOpts);
    }

    public static DepartmentRosterSnapshot LoadOrEmpty(string? appDataDir = null)
    {
        var path = DefaultFilePath(appDataDir);
        if (!File.Exists(path)) return new DepartmentRosterSnapshot();
        try
        {
            var snap = JsonSerializer.Deserialize<DepartmentRosterSnapshot>(File.ReadAllText(path), DeptJsonOpts)
                       ?? new DepartmentRosterSnapshot();
            snap.MemberRoles ??= new Dictionary<string, UserRole>(StringComparer.OrdinalIgnoreCase);
            snap.RolesSignature ??= "";
            return snap;
        }
        catch
        {
            return new DepartmentRosterSnapshot();
        }
    }

    public void Save(string? appDataDir = null)
    {
        var path = DefaultFilePath(appDataDir);
        var dir = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(dir);
        var tmp = path + ".tmp";
        // 【第五批】dept_roster.json 落盘保留 MemberRoles / RolesSignature，重加载时校验后回填 Role。
        // Members 里不带 role（JsonIgnore），所以这个文件的 Members 段与 v1.2.36 的写法一致。
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, DeptJsonOpts));
        File.Move(tmp, path, overwrite: true);
    }
}

public sealed class ReleaseManifestDto
{
    public bool Available { get; set; }
    public string Version { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    // 中心 /api/update 用的是下划线字段名（released_at / download_url）。此前没有映射，
    // 反序列化后一直取默认值——便携版的下载地址因此退化成 /download，拿标准包去对便携包的哈希，
    // 于是在便携版上「一键更新」永远报 SHA-256 校验未通过（2026-11-30 定位）。
    [System.Text.Json.Serialization.JsonPropertyName("released_at")]
    public string ReleasedAt { get; set; } = "";
    public List<string> Notes { get; set; } = [];
    [System.Text.Json.Serialization.JsonPropertyName("download_url")]
    public string DownloadUrl { get; set; } = "/download";
    public string HubDeviceId { get; set; } = "";

    /// <summary>
    /// 中心用【自身身份私钥】对清单做的签名（阶段1/2 的兼容路径）。
    /// 中心机器被攻破即可伪造，因此阶段3 起降级为「全部校验都不成立」时的回退。
    /// </summary>
    public string Signature { get; set; } = "";

    /// <summary>
    /// 发版私钥对清单做的签名（阶段3 起的主路径）。私钥离线保管，中心机器上不存在，
    /// 所以即使中心被攻破也签不出这个字段 —— 这是「中心沦陷也推不动恶意更新」的关键。
    /// </summary>
    public string ReleaseSignature { get; set; } = "";

    /// <summary>
    /// 发版公钥指纹（sha256 of DER SubjectPublicKeyInfo），用于客户端诊断
    /// 「我这把公钥和清单是不是同一把」，以及将来轮换密钥时区分版本。
    /// </summary>
    public string ReleaseKeyFingerprint { get; set; } = "";
}

public sealed class UpdateStatusDto
{
    public string CurrentVersion { get; set; } = AppConstants.Version;
    public string LatestVersion { get; set; } = AppConstants.Version;
    public bool HasUpdate { get; set; }
    public List<string> Notes { get; set; } = [];
    public long Size { get; set; }
    public string Sha256 { get; set; } = "";
    public string ReleasedAt { get; set; } = "";
    public string CheckedAt { get; set; } = "";
    public bool Applying { get; set; }
    public string Error { get; set; } = "";
}

public static class SemVerHelper
{
    public static int Compare(string? left, string? right)
    {
        var a = Parse(left);
        var b = Parse(right);
        for (int i = 0; i < 3; i++)
        {
            int cmp = a[i].CompareTo(b[i]);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static int[] Parse(string? raw)
    {
        var s = (raw ?? "").Trim().TrimStart('v', 'V');
        var dash = s.IndexOf('-');
        if (dash >= 0) s = s[..dash];
        var parts = s.Split('.');
        int[] nums = [0, 0, 0];
        for (int i = 0; i < 3 && i < parts.Length; i++)
        {
            if (int.TryParse(parts[i], out var v))
                nums[i] = Math.Max(0, v);
        }
        return nums;
    }
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum UserRole
{
    Member,
    Admin,
    SuperAdmin
}

public sealed class UserAccountSession
{
    public string Username { get; set; } = "";
    public string Department { get; set; } = "";
    public UserRole Role { get; set; } = UserRole.Member;
    public string VerifiedIp { get; set; } = "";
    public string AuthMode { get; set; } = ""; // "StaticIp" | "DeviceKey" | "DeviceActivation" | "LocalHubBootstrap"
    public string HubUrl { get; set; } = "";
    public string HubPublicKeyPem { get; set; } = "";
    public string IssuedAt { get; set; } = "";
    public string ExpiresAt { get; set; } = "";
    public string Signature { get; set; } = "";
}

public sealed class HubUserAccount
{
    public string Username { get; set; } = "";
    public string Department { get; set; } = "";
    public UserRole Role { get; set; } = UserRole.Member;
    public List<string> StaticIps { get; set; } = [];
    public List<BoundDevice> BoundDevices { get; set; } = [];
    public Dictionary<string, long> RevokedDevices { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public bool Enabled { get; set; } = true;
    public string LastLoginIp { get; set; } = "";
    public string LastLoginAt { get; set; } = "";
    public long UpdatedAtUnix { get; set; }
    public long DeletedAtUnix { get; set; }
}

public sealed record PendingActivationCode(
    string Code,
    string Username,
    DateTime ExpiresAt,
    int FailedAttempts = 0);

public sealed class BoundDevice
{
    public string DeviceId { get; set; } = "";
    public string DeviceLabel { get; set; } = "";
    public string PublicKeyPem { get; set; } = "";
    public string BrowserTokenHash { get; set; } = "";
    public DateTimeOffset? BrowserTokenExpiresAt { get; set; }
    public string BoundAt { get; set; } = "";
    public string LastIp { get; set; } = "";
    public string LastUsedAt { get; set; } = "";

    /// <summary>
    /// 这把设备钥匙是怎么绑上的：Activation = 6 位激活码；Admin = 管理员/本机工作台；
    /// StaticIp = 固定 IP 登录时顺手绑定（只给只读检索，不授予管理角色）；
    /// SkillActivationCode = 纯 Skill 用户用 6 位激活码换来的只读检索凭据（第二批 P1-9）；
    /// Legacy = 旧数据（没有这个字段），来源不明但按可信处理，以兼容存量安装。
    /// </summary>
    public string BoundSource { get; set; } = "Legacy";

    /// <summary>
    /// 纯 Skill 只读凭据的 SHA-256 哈希（第二批 P1-9 单跳 HTTPS 代理）。
    /// 服务端只保存哈希，明文令牌只在 /api/v2/hub/skill/bind 那一次响应里返回给客户端；
    /// 以一条 BoundDevice 记在用户名下 → 现有「管理后台 → 撤销设备」即可一键吊销。
    /// 空字符串表示这把设备不是 Skill 凭据（普通设备钥匙 / 浏览器令牌）。
    ///
    /// 【第五批·灰度兼容】它只在 v1.2.36 之后才有，**不进花名册的签名规范串**
    /// （见 DepartmentRosterSnapshot.SerializeMembersCanonical）。
    /// users.json 的读写走自己的选项，不受影响。
    /// </summary>
    public string SkillTokenHash { get; set; } = "";
}

public sealed class AuthorizedPeer
{
    public string Name { get; set; } = "";
    public string Department { get; set; } = "";

    /// <summary>花名册里该成员的角色（第二批 P1-9）：仅当设备钥匙验签通过时才用于放宽目录分层。</summary>
    public UserRole Role { get; set; } = UserRole.Member;

    public List<string> StaticIps { get; set; } = [];
    public List<BoundDevice> BoundDevices { get; set; } = [];
    public string LastActiveIp { get; set; } = "";
    public string LastSeenAt { get; set; } = "";
}

public sealed class RosterEntry
{
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Department { get; set; } = "";
}

public sealed class PairedRemoteLibrary
{
    public string Url { get; set; } = "";
    public string Name { get; set; } = "";
    public string OwnerName { get; set; } = "";
    public string PairedAt { get; set; } = "";
}

public sealed class IntranetFenceConfig
{
    /// <summary>强制仅在单位内网环境对外提供共享服务（家庭网络/外部热点自动熔断锁死）</summary>
    public bool EnforceIntranetOnly { get; set; } = true;

    /// <summary>单位办公有线网段 + 单位内部办公 Wi-Fi 网段（默认严格限定为 10.91.0.0/16，绝不放行家用 192.168.0.0/16）</summary>
    public List<string> AllowedIntranetCidrs { get; set; } = ["10.91.0.0/16"];

    /// <summary>显式黑名单网段（优先级最高，命中即 403）</summary>
    public List<string> DeniedCidrs { get; set; } = ["172.20.10.0/28"];

    /// <summary>要求探测院内锚点（登记中心签名握手或内网固定锚点），防止外部网络撞私有网段</summary>
    public bool RequireAnchorProbe { get; set; } = false;

    /// <summary>可选内网固定探测地址（如内网服务器 IP:Port 或网关）</summary>
    public List<string> IntranetProbeTargets { get; set; } = [];

    /// <summary>登记中心公钥（必须由安装包 site_defaults.json 预置，不再自动钉住）</summary>
    public string PinnedHubPublicKeyPem { get; set; } = "";

    /// <summary>
    /// 更新包发版公钥（site_defaults.json 里的 release_public_key_pem）。
    /// 与中心身份公钥分开：中心被攻破时，攻击者拿不到发版私钥，仍签不出合法更新包。
    /// 为空表示该客户端还不认识发版密钥，此时回退用 PinnedHubPublicKeyPem 验签（兼容旧安装）。
    /// </summary>
    public string PinnedReleasePublicKeyPem { get; set; } = "";

    /// <summary>
    /// 中心 HTTPS 证书的 SHA-256 指纹（十六进制，小写，无分隔符）。
    /// 院内部署用自签名证书，无法靠公共 CA 校验，改为校验固定指纹。
    /// 为空表示不校验证书链（沿用系统默认行为）。
    /// </summary>
    public string PinnedHubCertSha256 { get; set; } = "";

    /// <summary>
    /// P3-9：MemberwiseClone 是浅拷贝，AllowedIntranetCidrs / DeniedCidrs / IntranetProbeTargets
    /// 这几个 List 会与新拷贝共享实例——设置页在拷本上改网段，改的其实是全局配置（或与正在读它的
    /// 请求线程抢同一个 List 而抛 Collection was modified）。这里把集合一并深拷。
    /// </summary>
    internal IntranetFenceConfig Copy()
    {
        var copy = (IntranetFenceConfig)MemberwiseClone();
        copy.AllowedIntranetCidrs = [.. AllowedIntranetCidrs];
        copy.DeniedCidrs = [.. DeniedCidrs];
        copy.IntranetProbeTargets = [.. IntranetProbeTargets];
        return copy;
    }
}

/// <summary>
/// v1.3.2 第二批（反馈 #4）：分类型的「大文件转换上限」。
/// 全部默认沿用既有硬编码常量（升级前后行为一致），保存设置时按合法范围裁剪；
/// 单篇「提高限额并重试」用 <see cref="Relax"/> 派生一次性放宽覆盖（当前值 ×3 且至少 500 MB / 200M 字符）。
/// </summary>
public sealed record ConversionLimits(
    long PdfTextBytes,
    long PdfOcrBytes,
    long OfficeBytes,
    long LegacyOfficeBytes,
    long PlainTextBytes,
    long FlatOpcChars)
{
    // 各字段的合法范围（MB / 百万字符）。0 或负值按缺省处理。
    public const int PdfTextMbMin = 20, PdfTextMbMax = 2048;
    public const int PdfOcrMbMin = 10, PdfOcrMbMax = 1024;
    public const int OfficeMbMin = 10, OfficeMbMax = 1024;
    public const int LegacyMbMin = 10, LegacyMbMax = 1024;
    public const int PlainMbMin = 1, PlainMbMax = 256;
    public const int FlatOpcMillionMin = 16, FlatOpcMillionMax = 512;

    public const long DefaultPdfTextBytes = 200L << 20;
    public const long DefaultPdfOcrBytes = 100L << 20;
    public const long DefaultOfficeBytes = 100L << 20;
    public const long DefaultLegacyOfficeBytes = 200L << 20;
    public const long DefaultPlainTextBytes = 20L << 20;
    public const long DefaultFlatOpcChars = 128_000_000;

    /// <summary>单篇放宽的底线：字节类至少 500 MB，Flat OPC 至少 2 亿字符。</summary>
    public const long RelaxedMinBytes = 500L << 20;
    public const long RelaxedMinFlatOpcChars = 200_000_000;

    public static int ClampMb(int value, int min, int max)
        => value <= 0 ? min : Math.Clamp(value, min, max);

    public static ConversionLimits Default { get; } = new(
        DefaultPdfTextBytes, DefaultPdfOcrBytes, DefaultOfficeBytes,
        DefaultLegacyOfficeBytes, DefaultPlainTextBytes, DefaultFlatOpcChars);

    public static ConversionLimits FromConfig(WorkspaceConfig? cfg) => cfg is null
        ? Default
        : new ConversionLimits(
            (long)ClampMb(cfg.MaxPdfTextMb, PdfTextMbMin, PdfTextMbMax) << 20,
            (long)ClampMb(cfg.MaxPdfOcrMb, PdfOcrMbMin, PdfOcrMbMax) << 20,
            (long)ClampMb(cfg.MaxOfficeDocMb, OfficeMbMin, OfficeMbMax) << 20,
            (long)ClampMb(cfg.MaxLegacyOfficeMb, LegacyMbMin, LegacyMbMax) << 20,
            (long)ClampMb(cfg.MaxPlainTextMb, PlainMbMin, PlainMbMax) << 20,
            (long)ClampMb(cfg.MaxFlatOpcMillionChars, FlatOpcMillionMin, FlatOpcMillionMax) * 1_000_000L);

    /// <summary>「提高本篇限额并重试」的一次性放宽：各字节上限 ×3 且至少 500 MB；Flat OPC ×3 且至少 2 亿字符。</summary>
    public ConversionLimits Relax() => new(
        Math.Max(PdfTextBytes * 3, RelaxedMinBytes),
        Math.Max(PdfOcrBytes * 3, RelaxedMinBytes),
        Math.Max(OfficeBytes * 3, RelaxedMinBytes),
        Math.Max(LegacyOfficeBytes * 3, RelaxedMinBytes),
        Math.Max(PlainTextBytes * 3, RelaxedMinBytes),
        Math.Max(FlatOpcChars * 3, RelaxedMinFlatOpcChars));

    /// <summary>该扩展名的输入上限（字节）。未知扩展名按旧版规则落到「旧 Office 二进制」一档。</summary>
    /// <remarks>
    /// v1.3.5：<c>.pptx</c> 原先隐式依赖默认分支（又被 v1.3.4 #5 改成按原扩展名取档后，行为面变成不可预期），
    /// 现补上显式分支：与 <c>.docx</c> 同属 OOXML，统一走 <see cref="OfficeBytes"/>（MaxOfficeDocMb 档），
    /// 不再落入 <c>_ =&gt;</c> 的 <see cref="LegacyOfficeBytes"/>（MaxLegacyOfficeMb 档）。
    /// 同一个方法同时驱动 <see cref="UnblocksLimitFailure"/>，所以「调高上限后解封被拦失败记录」也随之对齐。
    /// </remarks>
    public long MaxInputBytesFor(string ext) => (ext ?? "").ToLowerInvariant() switch
    {
        ".docx" => OfficeBytes,
        ".pptx" => OfficeBytes,
        ".pdf" => PdfTextBytes,
        ".md" or ".txt" => PlainTextBytes,
        _ => LegacyOfficeBytes
    };

    /// <summary>
    /// 提高后的新限额是否放行此前被门槛挡住的失败（reason 命限额类、size 在该**扩展名对应类别**的新上限内）。
    /// <para>
    /// v1.3.4 #5：旧实现拿「四档上限里最大的那个」比对，于是把 MaxPlainTextMb 调大（20 MB → 100 MB）
    /// 会把一篇 90 MB 的 <c>.doc</c> / <c>.pdf</c> 的 too_large 记录也一并解封，可它们的类别上限根本没变——
    /// 解封后重试一次仍然超限，纯粹白跑一遍。现在必须按 <paramref name="originalExt"/> 落到它自己那一档上限上比对。
    /// </para>
    /// </summary>
    /// <param name="originalExt">源文件扩展名（含点，如 <c>.docx</c>）。rel_path 末尾的 <c>.md</c> 需由调用方去掉。</param>
    public bool UnblocksLimitFailure(string reasonCode, long srcSize, string? originalExt = null)
        => reasonCode switch
        {
            "too_large" => srcSize <= MaxInputBytesFor(originalExt ?? ""),
            "ocr_too_large" => srcSize <= PdfOcrBytes,
            "flat_opc_too_large" => true,   // 字符数不在行里存，放宽后一律重试（正文长度由转换器再次把关）
            _ => false
        };
}

/// <summary>
/// v1.3.2 第二批（反馈 #4）：转换失败的结构化诊断，落 failures 表的 stage / reason_code / engine_info 列。
/// Stage = open / export / rebuild / ocr；EngineInfo 形如「KWPS.Application hresult=0x800A175D」。
/// </summary>
public sealed record DocumentConversionDetail(string Stage, string ReasonCode, string ProgId, string HResult)
{
    public string EngineInfo()
    {
        var parts = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(ProgId)) parts.Add(ProgId);
        if (!string.IsNullOrWhiteSpace(HResult)) parts.Add("hresult=" + HResult);
        return string.Join(" ", parts);
    }
}

/// <summary>
/// v1.3.2 第二批（反馈 #7）：自建库 Markdown 副本输出目录的路径安全守卫。
/// SourceMarkdownOutputDir 对所有本机库主开放配置与迁移，因此必须独立于 DataDir 再设一道硬校验：
/// 禁止 UNC / 设备路径、禁止符号链接 / 目录联接、禁止系统目录与驱动器根目录、禁止落进任何挂载只读库目录。
/// </summary>
public static class SourceMarkdownDirPolicy
{
    /// <summary>源目录隐藏子目录的固定名称（Windows 上创建时会尝试加 Hidden 属性；扫描与监听按「点开头目录」规则天然跳过）。</summary>
    public const string HiddenSubDirName = ".landocshare-md";

    /// <summary>单源库的默认副本目录：&lt;源目录&gt;\.landocshare-md\&lt;库ID&gt;（v1.3.3 起仅供兼容/测试使用，新建库不再默认落这里）。</summary>
    public static string DefaultHiddenDirFor(string sourceFolder, string libId)
        => Path.Combine(sourceFolder, HiddenSubDirName, libId);

    /// <summary>库专属子目录名里「名称部分」的最大字符数：防 <c>D:\总目录\很长很长的库名_xxxxxxxx\md\深目录\...md</c> 超过 Windows 260 上限。</summary>
    public const int MaxSafeNameChars = 48;

    /// <summary>
    /// v1.3.3：把库名清洗成 Windows 合法、可做目录名的短名称。
    /// 去掉非法字符与控制字符，去掉尾部点/空格（Windows 会静默截断），超长截断到 <see cref="MaxSafeNameChars"/>。
    /// </summary>
    public static string SanitizeDirName(string? rawName)
    {
        var name = (rawName ?? "").Trim();
        if (name.Length == 0) return "";
        var invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(name.Length);
        foreach (var ch in name)
        {
            if (char.IsControl(ch)) continue;
            sb.Append(Array.IndexOf(invalid, ch) >= 0 ? '_' : ch);
        }
        var cleaned = sb.ToString().Trim().TrimEnd('.', ' ');
        if (cleaned.Length > MaxSafeNameChars) cleaned = cleaned[..MaxSafeNameChars].Trim().TrimEnd('.', ' ');
        return cleaned;
    }

    /// <summary>
    /// v1.3.3：多库同选一个总目录时的「分舱目录名」= &lt;安全库名&gt;_&lt;库ID&gt;。
    /// 名称部分为空时回退 <c>Library_&lt;库ID&gt;</c>，绝不返回空串（否则 Path.Combine 会退化成总目录本身）。
    /// </summary>
    public static string BuildLibrarySubDirName(string? libName, string libId)
    {
        var id = (libId ?? "").Trim();
        if (id.Length == 0) id = Guid.NewGuid().ToString("N")[..8];
        var safe = SanitizeDirName(libName);
        return (safe.Length == 0 ? "Library" : safe) + "_" + id;
    }

    /// <summary>
    /// v1.3.3：把用户选定的存储总目录解析成「本库专属目录」。
    /// 若末级目录名已经以 <c>_&lt;库ID&gt;</c> 结尾（忽略大小写），直接返回规范化后的路径 —— 幂等、防套娃
    /// （重复保存 / 迁移到自己专属目录时不会变成 <c>名称_id\名称_id</c>）。
    /// </summary>
    public static string ResolveExclusiveLibraryDir(string selectedDir, string? libName, string? libId)
    {
        var id = (libId ?? "").Trim();
        var full = Path.GetFullPath((selectedDir ?? "").Trim())
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (full.Length == 0) return full;
        if (id.Length > 0)
        {
            var leaf = Path.GetFileName(full);
            if (leaf.EndsWith("_" + id, StringComparison.OrdinalIgnoreCase)) return full;
        }
        return Path.Combine(full, BuildLibrarySubDirName(libName, id));
    }

    /// <summary>
    /// v1.3.3：多库同选同一个总目录是允许的（各自落到 <c>&lt;总目录&gt;\&lt;库名&gt;_&lt;库ID&gt;</c>，互不重叠），
    /// 但「选中了别的库的专属目录 / 与之互相包含」会让两个库争同一个 library.db，必须拦下。
    /// 返回 null 表示没问题；否则返回给界面展示的中文原因。
    /// </summary>
    public static string? CheckCollisionWithOtherLibraries(
        string selectedDir, string resolvedExclusiveDir, IEnumerable<LibraryProfile>? otherLibraries, string? selfLibId = null)
    {
        string sel, resolved;
        try
        {
            sel = Path.GetFullPath((selectedDir ?? "").Trim()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            resolved = Path.GetFullPath((resolvedExclusiveDir ?? "").Trim()).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch
        {
            return "目录路径无效，请重新选择";
        }
        if (sel.Length == 0 || resolved.Length == 0) return "目录路径无效，请重新选择";
        foreach (var other in otherLibraries ?? [])
        {
            if (other is null) continue;
            if (!string.IsNullOrWhiteSpace(selfLibId) && string.Equals(other.Id, selfLibId, StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var ownedRaw in new[] { other.DataDir, other.MarkdownRootDirOf() })
            {
                var owned = (ownedRaw ?? "").Trim();
                if (owned.Length == 0) continue;
                string ownedFull;
                try { ownedFull = Path.GetFullPath(owned).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
                catch { continue; }
                if (ownedFull.Length == 0) continue;
                // ① 总目录本身就落在别人的专属目录里（选了别人的库目录）
                if (IsSameOrUnder(sel, ownedFull))
                    return $"该目录已被知识库「{other.Name}」占用，请选择上级总目录（如 D:\\我的知识库）或另选空目录，系统会自动按库名分目录隔离存放";
                // ② 算出来的专属目录与别人相同或互相包含（同库名 + 同 ID 不可能，但迁移/手改配置会造成）
                if (IsSameOrUnder(resolved, ownedFull) || IsSameOrUnder(ownedFull, resolved))
                    return $"该目录已被知识库「{other.Name}」占用，请选择上级总目录（如 D:\\我的知识库）或另选空目录，系统会自动按库名分目录隔离存放";
            }
        }
        return null;
    }

    /// <summary>
    /// 校验用户选择的副本目录。返回 null 表示合法；否则返回给界面展示的中文原因。
    /// <paramref name="forbiddenRoots"/> 是额外的禁落区（工作区里所有挂载库的 index.db / Markdown 目录等）。
    /// </summary>
    public static string? Validate(string? rawPath, IEnumerable<string>? forbiddenRoots = null)
    {
        var p = (rawPath ?? "").Trim();
        if (p.Length == 0) return "请填写 Markdown 副本保存目录";
        if (p.StartsWith("\\\\") || p.StartsWith("//")) return "不支持网络共享路径（UNC），请选择本机硬盘目录";
        if (p.StartsWith(@"\\?\") || p.StartsWith(@"\\.\")) return "不支持设备路径，请选择普通本机目录";
        string full;
        try { full = Path.GetFullPath(p); }
        catch
        {
            return "目录路径无效，请重新选择";
        }
        if (string.IsNullOrWhiteSpace(Path.GetFileName(full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))))
            return "不能使用驱动器根目录，请在同盘选择一个子目录";

        // 系统目录（Windows / Program Files / Program Files (x86) / ProgramData / 用户目录下的 WindowsApps）
        foreach (var protectedDir in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                     Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                     Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
                 })
        {
            if (string.IsNullOrWhiteSpace(protectedDir)) continue;
            if (IsSameOrUnder(full, protectedDir))
                return "不能使用 Windows / Program Files 等系统目录";
        }

        // 已存在的路径不允许是符号链接 / 目录联接（既有的任何一级都不行）
        var probe = full;
        for (int guard = 0; guard < 24 && probe.Length > 3; guard++)
        {
            try
            {
                if (Directory.Exists(probe) && new DirectoryInfo(probe).LinkTarget is not null)
                    return "不能使用符号链接或目录联接（junction），请选择普通目录";
                if (File.Exists(probe) && new FileInfo(probe).LinkTarget is not null)
                    return "不能使用符号链接，请选择普通目录";
            }
            catch { }
            var parent = Path.GetDirectoryName(probe);
            if (parent is null || parent.Equals(probe, StringComparison.OrdinalIgnoreCase)) break;
            probe = parent;
        }

        foreach (var root in forbiddenRoots ?? [])
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            string fr;
            try { fr = Path.GetFullPath(root); } catch { continue; }
            if (IsSameOrUnder(full, fr))
                return "该目录在挂载库（只读）目录之内，请另选位置";
        }
        return null;
    }

    /// <summary>目录可写吗（真实建一个临时子文件试写，失败返回 false）。</summary>
    public static bool IsWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, $".landoc-write-probe-{Guid.NewGuid():N}.tmp");
            File.WriteAllText(probe, "1");
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>创建源目录隐藏子目录；Windows 上尽力加上 Hidden 属性（失败不阻断）。</summary>
    public static void CreateHidden(string dir)
    {
        Directory.CreateDirectory(dir);
        try
        {
            if (OperatingSystem.IsWindows())
                new DirectoryInfo(dir).Attributes |= FileAttributes.Hidden;
        }
        catch { }
    }

    private static bool IsSameOrUnder(string full, string root)
    {
        root = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (full.Equals(root, StringComparison.OrdinalIgnoreCase)) return true;
        if (full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return true;
        // root 是盘根（如 C:\）时上面两种都覆盖不到吗？full.StartsWith("C:\") 已经被根目录检查拦下；这里补一层防御
        return root.Length <= 3 && full.StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }
}

public sealed class LibraryProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "我的资料库";
    public LibraryMode Mode { get; set; } = LibraryMode.SourceFolders;

    /// <summary>自建库的索引与 md 存放目录；挂载模式下用于存放非侵入式旁路索引</summary>
    public string DataDir { get; set; } = "";

    /// <summary>
    /// v1.3.3：用户选定的「存储总目录」（如 D:\我的知识库），仅用于界面展示与再次编辑时回填；
    /// 实际生效的是 <see cref="DataDir"/> = 总目录\&lt;库名&gt;_&lt;库ID&gt;。空 = 老库/未登记（界面上按 DataDir 反推）。
    /// </summary>
    public string? StorageRootDir { get; set; } = "";

    /// <summary>v1.3.3：本库 Markdown 副本目录的期望值（DataDir\md 或 SourceMarkdownOutputDir）。供路径冲突校验使用，不改任何状态。</summary>
    public string MarkdownRootDirOf()
        => string.IsNullOrWhiteSpace(SourceMarkdownOutputDir)
            ? (string.IsNullOrWhiteSpace(DataDir) ? "" : Path.Combine(DataDir, "md"))
            : SourceMarkdownOutputDir!.Trim();

    /// <summary>
    /// v1.3.2 第二批（反馈 #7）：自建库 Markdown 副本的保存目录。
    /// 空 = 兼容沿用 DataDir/md（老库完全不动）；新建单源库默认 &lt;源目录&gt;\.landocshare-md\&lt;库ID&gt;。
    /// 对所有本机库主开放配置与迁移（DataDir 仍保持管理员/安全默认限制）。
    /// </summary>
    public string? SourceMarkdownOutputDir { get; set; } = "";

    /// <summary>SourceFolders 模式下要扫描转换的本地文档目录</summary>
    public List<string> SourceFolders { get; set; } = [];

    /// <summary>MountedIndex 模式下已有的 index.db / library.db 文件路径</summary>
    public string MountedIndexDbPath { get; set; } = "";

    /// <summary>MountedIndex 模式下已有的 markdown / md 文件夹路径</summary>
    public string MountedMarkdownDir { get; set; } = "";

    /// <summary>
    /// Markdown 目录的来源：
    /// "Auto" = 系统探测 index.db 自动填入；"Manual" = 用户自己选的；
    /// "" = 历史配置未知（老版本保存的，无法区分）。
    /// 换库时 Auto 可直接清空重探，Manual 保留，未知则需界面确认（复审第六、五轮 #4）。
    /// </summary>
    public string MountedMarkdownDirSource { get; set; } = "";

    /// <summary>
    /// 兼容旧字段。注意（复审第七轮 #5）：false 不能一律当成 "Manual" ——
    /// 老配置里 false 既可能是「用户手选」也可能是「根本没这个字段」，
    /// 硬判成 Manual 会让换库时沿用旧目录。这里只在 true 时写 "Auto"，
    /// 由服务端/前端在明确的用户动作后再写 "Manual"。
    /// </summary>
    [JsonIgnore]
    public bool MountedMarkdownDirAutoFilled
    {
        get => string.Equals(MountedMarkdownDirSource, "Auto", StringComparison.OrdinalIgnoreCase);
        set { if (value) MountedMarkdownDirSource = "Auto"; }
    }

    public bool Enabled { get; set; } = true;
    public ShareScope Scope { get; set; } = ShareScope.Department;

    /// <summary>是否单独配置本库的授权同事（false 则继承工作区全局授权名单）</summary>
    public bool UseCustomAccess { get; set; } = false;
    public List<AuthorizedPeer> CustomAllowedPeers { get; set; } = [];

    /// <summary>严格仅认静态 IP（开启后禁止已配对设备在内网 Wi-Fi 动态 IP 下漫游）</summary>
    public bool? OverrideStrictStaticIpOnly { get; set; }
}

public sealed class WorkspaceConfig
{
    public int ConfigVersion { get; set; } = 2;
    public string OwnerName { get; set; } = Environment.UserName;
    public string Department { get; set; } = "";
    public int Port { get; set; } = AppConstants.DefaultLibraryPort;
    public bool Paused { get; set; } = false;

    public ShareScope DefaultScope { get; set; } = ShareScope.Department;
    public bool StrictStaticIpOnly { get; set; } = false;
    public bool AllowIntranetHttpPairing { get; set; } = false;

    public string RegistryUrl { get; set; } = "";
    public List<string> BackupRegistryUrls { get; set; } = [];
    public List<string> TrustedPeerHubPublicKeys { get; set; } = [];
    public bool EnableLanDiscovery { get; set; } = true;

    // 内置登记中心（Hub）模式配置
    public bool EnableHubServer { get; set; } = false;
    public int HubPort { get; set; } = AppConstants.DefaultRegistryPort;
    /// <summary>
    /// /roster.csv 是否对全中心公开（P2-7：默认 false）。
    /// 花名册含全院姓名 + 固定 IP，属于可枚举的组织信息；以前默认公开，任何能访问中心端口的机器都能拉走。
    /// 现在默认只给「严格回环 + 本机管理员令牌」，需要给旧客户端用的人可在设置里显式打开。
    /// </summary>
    public bool HubRosterPublic { get; set; } = false;
    public string HubPackageZipPath { get; set; } = "";

    /// <summary>
    /// 登记中心（Hub）自身的 HTTPS 证书路径。留空则跟随环境变量 LANDOC_HUB_CERT_PATH，
    /// 都没有就走 HTTP。放在配置里是因为开机自启时进程拿不到刚写入的用户环境变量。
    /// </summary>
    public string HubCertPath { get; set; } = "";
    public string HubCertPassword { get; set; } = "";

    /// <summary>
    /// 按配置加载中心 HTTPS 证书；路径为空返回 null（走 HTTP）；路径存在但加载失败抛异常。
    /// 独立 --registry 入口与内嵌中心共用这一份逻辑（复审第五轮 #6）。
    /// </summary>
    public static System.Security.Cryptography.X509Certificates.X509Certificate2? TryLoadHubCertificate(WorkspaceConfig cfg)
    {
        var path = (cfg.HubCertPath ?? "").Trim();
        if (string.IsNullOrWhiteSpace(path)) return null;
        if (!File.Exists(path))
            throw new FileNotFoundException($"登记中心证书不存在：{path}");
        var cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(
            path, cfg.HubCertPassword ?? "",
            System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.UserKeySet);
        // 复审第八轮 #5：只有公钥的 PFX 能"导入成功"，但 Kestrel 启动会失败。
        // 预检必须确认带私钥，否则保存后才在重启时炸。
        if (!cert.HasPrivateKey)
        {
            cert.Dispose();
            throw new InvalidDataException("证书不含私钥，无法用于 HTTPS 监听（请导出时勾选「导出私钥」）。");
        }
        return cert;
    }

    // 转换与 OCR 策略
    public bool OcrScannedPdfs { get; set; } = true;
    public int OcrDpi { get; set; } = 250;
    public int OcrMaxPages { get; set; } = 60;
    public bool IdleOnlyHeavyConversion { get; set; } = false;
    public int IdleMinutes { get; set; } = 5;
    public string AcrobatToolDir { get; set; } = "";

    // v1.3.2 第二批（反馈 #4）：分类型的「大文件转换上限」。默认值与旧硬编码常量一致（升级前后行为不变）。
    /// <summary>PDF 明文（文字层）输入上限，MB，范围 20..2048。</summary>
    public int MaxPdfTextMb { get; set; } = 200;
    /// <summary>PDF 扫描件 OCR 输入上限，MB，范围 10..1024。</summary>
    public int MaxPdfOcrMb { get; set; } = 100;
    /// <summary>OOXML 文档（.docx/.pptx）输入上限，MB，范围 10..1024。</summary>
    public int MaxOfficeDocMb { get; set; } = 100;
    /// <summary>旧 Office 二进制（.doc/.wps/.ppt/.dps）输入上限，MB，范围 10..1024。</summary>
    public int MaxLegacyOfficeMb { get; set; } = 200;
    /// <summary>纯文本（.txt/.md）输入上限，MB，范围 1..256。</summary>
    public int MaxPlainTextMb { get; set; } = 20;
    /// <summary>Flat OPC XML 字符数上限（百万字符），范围 16..512。默认 128（v1.3.3 从 64 提升）。</summary>
    public int MaxFlatOpcMillionChars { get; set; } = 128;

    public IntranetFenceConfig Fence { get; set; } = new();

    /// <summary>工作区级“我授权给谁查”名单（与全院通讯录严格分离，默认 0 人！）</summary>
    public List<AuthorizedPeer> AllowedPeers { get; set; } = [];

    /// <summary>只读参考的院内通讯录地址簿（绝不直接参与放行，勾选后才加入 AllowedPeers）</summary>
    public List<RosterEntry> AddressBook { get; set; } = [];

    /// <summary>本机主动用 6 位配对码绑定过的远端同事知识库（跨 Wi-Fi 动态 IP 永久自动直连）</summary>
    public List<PairedRemoteLibrary> PairedRemotes { get; set; } = [];

    /// <summary>院内账号登录会话（由登记中心校验 IP/设备公钥后签发 ECDSA 签名，防止本地篡改角色）</summary>
    public UserAccountSession? AccountSession { get; set; }

    public List<LibraryProfile> Libraries { get; set; } = [];

    [JsonIgnore]
    public string? LoadedFromPath { get; set; }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static string DefaultAppDataDir()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(local))
            local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData", "Local");
        return Path.Combine(local, "LanDocShare");
    }

    public static string DefaultWorkspaceFile() => Path.Combine(DefaultAppDataDir(), "workspace.json");

    public WorkspaceConfig CopyForSettings()
    {
        var copy = (WorkspaceConfig)MemberwiseClone();
        copy.Fence = Fence.Copy();
        // P3-9：MemberwiseClone 是浅拷贝——上面那些 List / Dictionary 属性会与新拷贝共享同一个实例。
        // 设置页拿到的是拷贝、在拷贝上改集合，结果改的其实是全局 Config（或者在导出/序列化时
        // 与正在读它的请求线程抢同一个 List 而抛 Collection was modified）。这里逐层深拷。
        copy.BackupRegistryUrls = [.. BackupRegistryUrls];
        copy.TrustedPeerHubPublicKeys = [.. TrustedPeerHubPublicKeys];
        copy.AllowedPeers = AllowedPeers.Select(ClonePeer).ToList();
        copy.AddressBook = AddressBook.Select(a => new RosterEntry { Name = a.Name, Ip = a.Ip, Department = a.Department }).ToList();
        copy.PairedRemotes = PairedRemotes.Select(p => new PairedRemoteLibrary
        {
            Url = p.Url,
            Name = p.Name,
            OwnerName = p.OwnerName,
            PairedAt = p.PairedAt
        }).ToList();
        copy.Libraries = Libraries.Select(CloneLibrary).ToList();
        copy.AccountSession = AccountSession is null
            ? null
            : new UserAccountSession
            {
                Username = AccountSession.Username,
                Department = AccountSession.Department,
                Role = AccountSession.Role,
                VerifiedIp = AccountSession.VerifiedIp,
                AuthMode = AccountSession.AuthMode,
                HubUrl = AccountSession.HubUrl,
                HubPublicKeyPem = AccountSession.HubPublicKeyPem,
                IssuedAt = AccountSession.IssuedAt,
                ExpiresAt = AccountSession.ExpiresAt,
                Signature = AccountSession.Signature
            };
        return copy;
    }

    private static LibraryProfile CloneLibrary(LibraryProfile src) => new()
    {
        Id = src.Id,
        Name = src.Name,
        Mode = src.Mode,
        DataDir = src.DataDir,
        SourceFolders = [.. src.SourceFolders],
        MountedIndexDbPath = src.MountedIndexDbPath,
        MountedMarkdownDir = src.MountedMarkdownDir,
        MountedMarkdownDirSource = src.MountedMarkdownDirSource,
        SourceMarkdownOutputDir = src.SourceMarkdownOutputDir,
        StorageRootDir = src.StorageRootDir,
        Enabled = src.Enabled,
        Scope = src.Scope,
        UseCustomAccess = src.UseCustomAccess,
        CustomAllowedPeers = src.CustomAllowedPeers.Select(ClonePeer).ToList(),
        OverrideStrictStaticIpOnly = src.OverrideStrictStaticIpOnly
    };

    private static AuthorizedPeer ClonePeer(AuthorizedPeer src) => new()
    {
        Name = src.Name,
        Department = src.Department,
        Role = src.Role,
        StaticIps = [.. src.StaticIps],
        BoundDevices = src.BoundDevices.Select(d => new BoundDevice
        {
            DeviceId = d.DeviceId,
            DeviceLabel = d.DeviceLabel,
            PublicKeyPem = d.PublicKeyPem,
            BrowserTokenHash = d.BrowserTokenHash,
            BrowserTokenExpiresAt = d.BrowserTokenExpiresAt,
            BoundAt = d.BoundAt,
            LastIp = d.LastIp,
            LastUsedAt = d.LastUsedAt,
            BoundSource = d.BoundSource,
            SkillTokenHash = d.SkillTokenHash
        }).ToList(),
        LastActiveIp = src.LastActiveIp,
        LastSeenAt = src.LastSeenAt
    };

    public static string DefaultLibraryDir(string libName)
    {
        var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (string.IsNullOrWhiteSpace(docs))
            docs = DefaultAppDataDir();
        var safe = string.Join("_", (libName ?? "我的资料库").Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries));
        if (string.IsNullOrWhiteSpace(safe)) safe = "MyLibrary";
        return Path.Combine(docs, "LanDocShare", safe);
    }

    public void Save(string? path = null)
    {
        var target = path ?? LoadedFromPath ?? DefaultWorkspaceFile();
        LoadedFromPath = target;
        var dir = Path.GetDirectoryName(target)!;
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, $".workspace.{Guid.NewGuid():N}.tmp");
        try
        {
            // 口令等敏感字段落盘前用 DPAPI 加密（同一台机器同一用户才解得开）
            var snapshot = (WorkspaceConfig)MemberwiseClone();
            snapshot.HubCertPassword = LocalSecretProtector.Protect(HubCertPassword);
            var json = JsonSerializer.Serialize(snapshot, JsonOpts);
            File.WriteAllText(tmp, json);
            File.Move(tmp, target, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    public static WorkspaceConfig LoadOrCreate(string? path = null)
    {
        var target = path ?? DefaultWorkspaceFile();
        if (File.Exists(target))
        {
            try
            {
                var rawJson = File.ReadAllText(target);
                var loaded = JsonSerializer.Deserialize<WorkspaceConfig>(rawJson, JsonOpts);
                if (loaded is not null)
                {
                    MigrateLegacyMarkdownDirSource(loaded, rawJson);
                    loaded.HubCertPassword = LocalSecretProtector.Unprotect(loaded.HubCertPassword);
                    loaded.LoadedFromPath = target;
                    // 升级迁移（复审第四轮 #1）：老工作区会在这里直接返回，
                    // 拿不到新安装包里的中心地址/证书指纹，导致换上 1.2.0 后
                    // 仍连 http 或缺少自签名 HTTPS 所需的指纹。
                    if (MigrateShippedSiteDefaults(loaded)) loaded.Save(target);
                    return loaded;
                }
            }
            catch
            {
                // 损坏时回退新建并保留原文件备份
                try { File.Copy(target, target + ".bak", overwrite: true); } catch { }
            }
        }

        // 尝试无感迁移旧版 Python LanDocShare 的 last_lib.txt + config.json
        var migrated = TryMigrateLegacyPythonConfig();
        if (migrated is not null)
        {
            // P2-14：旧 Python 配置里没有 site_defaults 的预置项（中心地址/中心公钥/发版公钥/证书指纹），
            // 不在这里补一遍，从极旧版升级上来的机器会永远拿不到预置中心公钥 → 围栏锚点验签必然失败 →
            // 对外共享被锁死，且用户看不出原因。新建配置分支本来就会补，这边不能漏。
            MigrateShippedSiteDefaults(migrated);
            migrated.Save(target);
            return migrated;
        }

        var fresh = new WorkspaceConfig
        {
            OwnerName = Environment.UserName,
            RegistryUrl = TryReadShippedRegistryUrl(),
            BackupRegistryUrls = TryReadShippedBackupRegistryUrls(),
            TrustedPeerHubPublicKeys = TryReadShippedTrustedPeerHubPublicKeys(),
            AllowIntranetHttpPairing = TryReadShippedAllowIntranetHttpPairing(),
            LoadedFromPath = target
        };
        var shippedHubPubKey = TryReadShippedHubPublicKeyPem();
        if (!string.IsNullOrWhiteSpace(shippedHubPubKey))
            fresh.Fence.PinnedHubPublicKeyPem = shippedHubPubKey;
        var shippedReleasePubKey = TryReadShippedReleasePublicKeyPem();
        if (!string.IsNullOrWhiteSpace(shippedReleasePubKey))
            fresh.Fence.PinnedReleasePublicKeyPem = shippedReleasePubKey;
        var shippedHubCertSha = TryReadShippedHubCertSha256();
        if (!string.IsNullOrWhiteSpace(shippedHubCertSha))
            fresh.Fence.PinnedHubCertSha256 = shippedHubCertSha;
        return fresh;
    }

    public static string TryReadShippedHubPublicKeyPem()
        => ReadShippedStringProperty("hub_public_key_pem");

    public static string TryReadShippedReleasePublicKeyPem()
        => ReadShippedStringProperty("release_public_key_pem");

    public static string TryReadShippedHubCertSha256()
        => ReadShippedStringProperty("hub_cert_sha256").Replace(":", "").Replace(" ", "").ToLowerInvariant();

    public static bool TryReadShippedAllowIntranetHttpPairing()
    {
        try
        {
            var baseDir = AppContext.BaseDirectory;
            foreach (var candidate in new[]
                     {
                         Path.Combine(baseDir, "site_defaults.json"),
                         Path.Combine(baseDir, "landoc", "site_defaults.json")
                     })
            {
                if (!File.Exists(candidate)) continue;
                using var doc = JsonDocument.Parse(File.ReadAllText(candidate));
                if (doc.RootElement.TryGetProperty("allow_intranet_http_pairing", out var prop) &&
                    prop.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    return prop.GetBoolean();
            }
        }
        catch { }
        return false;
    }

    public static List<string> TryReadShippedTrustedPeerHubPublicKeys()
        => ReadShippedStringArrayProperty("trusted_peer_hub_keys", trimTrailingSlash: false);

    private static string ReadShippedStringProperty(string key)
    {
        try
        {
            var baseDir = AppContext.BaseDirectory;
            foreach (var candidate in new[]
                     {
                         Path.Combine(baseDir, "site_defaults.json"),
                         Path.Combine(baseDir, "landoc", "site_defaults.json")
                     })
            {
                if (!File.Exists(candidate)) continue;
                using var doc = JsonDocument.Parse(File.ReadAllText(candidate));
                if (doc.RootElement.TryGetProperty(key, out var prop))
                    return prop.GetString()?.Trim() ?? "";
            }
        }
        catch { }
        return "";
    }

    private static List<string> ReadShippedStringArrayProperty(string key, bool trimTrailingSlash)
    {
        var result = new List<string>();
        try
        {
            var baseDir = AppContext.BaseDirectory;
            foreach (var candidate in new[]
                     {
                         Path.Combine(baseDir, "site_defaults.json"),
                         Path.Combine(baseDir, "landoc", "site_defaults.json")
                     })
            {
                if (!File.Exists(candidate)) continue;
                using var doc = JsonDocument.Parse(File.ReadAllText(candidate));
                if (doc.RootElement.TryGetProperty(key, out var arr) && arr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in arr.EnumerateArray())
                    {
                        var val = (el.GetString() ?? "").Trim();
                        if (trimTrailingSlash) val = val.TrimEnd('/');
                        if (!string.IsNullOrEmpty(val) && !result.Contains(val, StringComparer.Ordinal))
                            result.Add(val);
                    }
                    return result;
                }
            }
        }
        catch { }
        return result;
    }

    /// <summary>
    /// 老配置里只有布尔 mountedMarkdownDirAutoFilled（现已 [JsonIgnore] 不再参与反序列化）。
    /// 复审第八轮 #2：忽略它会让「本来就是自动探测」的目录退化成「来源未知」，
    /// 服务端重新探测可能换成别的目录（甚至退回到数据库父目录）。这里只补 true → "Auto"，
    /// false 仍保持「未知」，交给用户动作去确认。
    /// </summary>
    private static void MigrateLegacyMarkdownDirSource(WorkspaceConfig cfg, string rawJson)
    {
        try
        {
            if (cfg.Libraries.Count == 0) return;
            using var doc = JsonDocument.Parse(rawJson);
            if (!doc.RootElement.TryGetProperty("libraries", out var arr) || arr.ValueKind != JsonValueKind.Array)
                return;
            int i = 0;
            foreach (var el in arr.EnumerateArray())
            {
                if (i >= cfg.Libraries.Count) break;
                var lib = cfg.Libraries[i++];
                if (!string.IsNullOrWhiteSpace(lib.MountedMarkdownDirSource)) continue;
                if (el.TryGetProperty("mountedMarkdownDirAutoFilled", out var flag) && flag.ValueKind == JsonValueKind.True)
                    lib.MountedMarkdownDirSource = "Auto";
            }
        }
        catch { }
    }

    /// <summary>
    /// 把安装包 site_defaults.json 里的中心地址与证书指纹补进已有工作区。
    /// 只在「本地缺失」或「本地是 http 而预置是 https」时覆盖，绝不把用户的 https 降回 http。
    /// </summary>
    private static bool MigrateShippedSiteDefaults(WorkspaceConfig cfg)
    {
        bool changed = false;
        try
        {
            var shippedUrl = TryReadShippedRegistryUrl();
            if (!string.IsNullOrWhiteSpace(shippedUrl))
            {
                var cur = (cfg.RegistryUrl ?? "").Trim().TrimEnd('/');
                bool curIsHttp = cur.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
                bool shippedIsHttps = shippedUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
                if (string.IsNullOrWhiteSpace(cur) || (curIsHttp && shippedIsHttps))
                {
                    cfg.RegistryUrl = shippedUrl;
                    changed = true;
                }
            }

            var shippedCert = TryReadShippedHubCertSha256();
            if (!string.IsNullOrWhiteSpace(shippedCert) &&
                string.IsNullOrWhiteSpace(cfg.Fence.PinnedHubCertSha256))
            {
                cfg.Fence.PinnedHubCertSha256 = shippedCert;
                changed = true;
            }

            var shippedHubKey = TryReadShippedHubPublicKeyPem();
            if (!string.IsNullOrWhiteSpace(shippedHubKey) &&
                string.IsNullOrWhiteSpace(cfg.Fence.PinnedHubPublicKeyPem))
            {
                cfg.Fence.PinnedHubPublicKeyPem = shippedHubKey;
                changed = true;
            }
        }
        catch { }
        return changed;
    }

    public static string TryReadShippedRegistryUrl()
        => ReadShippedStringProperty("registry_url").TrimEnd('/');

    public static List<string> TryReadShippedBackupRegistryUrls()
        => ReadShippedStringArrayProperty("backup_registry_urls", trimTrailingSlash: true);

    private static WorkspaceConfig? TryMigrateLegacyPythonConfig()
    {
        try
        {
            var marker = Path.Combine(DefaultAppDataDir(), "last_lib.txt");
            if (!File.Exists(marker)) return null;
            var legacyDir = File.ReadAllText(marker).Trim();
            var legacyCfgPath = Path.Combine(legacyDir, "config.json");
            if (!File.Exists(legacyCfgPath)) return null;

            using var doc = JsonDocument.Parse(File.ReadAllText(legacyCfgPath));
            var root = doc.RootElement;
            var name = root.TryGetProperty("name", out var n) ? n.GetString() ?? "我的资料库" : "我的资料库";
            var registryUrl = root.TryGetProperty("registry_url", out var r) ? r.GetString() ?? "" : "";
            var rosterOnly = root.TryGetProperty("roster_only", out var ro) && ro.GetBoolean();

            var folders = new List<string>();
            if (root.TryGetProperty("folders", out var fArr) && fArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in fArr.EnumerateArray())
                {
                    var s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s)) folders.Add(s);
                }
            }

            var peers = new List<AuthorizedPeer>();
            var depts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("people_departments", out var dObj) && dObj.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in dObj.EnumerateObject())
                    depts[prop.Name] = prop.Value.GetString() ?? "";
            }
            if (root.TryGetProperty("allow_people", out var pObj) && pObj.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in pObj.EnumerateObject())
                {
                    var ip = prop.Value.GetString()?.Trim() ?? "";
                    if (string.IsNullOrWhiteSpace(ip)) continue;
                    peers.Add(new AuthorizedPeer
                    {
                        Name = prop.Name.Trim(),
                        StaticIps = [ip],
                        Department = depts.GetValueOrDefault(prop.Name.Trim(), "")
                    });
                }
            }

            var existingIndexDb = Path.Combine(legacyDir, "index.db");
            bool hasExternalIndexDb = File.Exists(existingIndexDb);
            var scope = ShareScope.Department;
            var ws = new WorkspaceConfig
            {
                OwnerName = name.EndsWith("的资料库") && name.Length > 4 ? name[..^4] : Environment.UserName,
                RegistryUrl = registryUrl,
                DefaultScope = scope,
                AllowedPeers = peers,
                Libraries =
                [
                    hasExternalIndexDb
                        ? new LibraryProfile
                        {
                            Id = "main",
                            Name = name,
                            Mode = LibraryMode.MountedIndex,
                            DataDir = DefaultLibraryDir(name),
                            MountedIndexDbPath = existingIndexDb,
                            MountedMarkdownDir = legacyDir,
                            Scope = scope
                        }
                        : new LibraryProfile
                        {
                            Id = "main",
                            Name = name,
                            Mode = LibraryMode.SourceFolders,
                            DataDir = legacyDir,
                            SourceFolders = folders,
                            Scope = scope
                        }
                ]
            };

            if (root.TryGetProperty("allow_cidrs", out var cArr) && cArr.ValueKind == JsonValueKind.Array)
            {
                var cidrs = cArr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
                if (cidrs.Count == 1 && cidrs[0].StartsWith("127.0.0.1"))
                    ws.Libraries[0].Scope = ShareScope.LocalOnly;
                else if (cidrs.Count > 0)
                    ws.Fence.AllowedIntranetCidrs = cidrs;
            }
            return ws;
        }
        catch
        {
            return null;
        }
    }
}
