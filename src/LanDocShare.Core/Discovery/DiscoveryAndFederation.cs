using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;

namespace LanDocShare.Core.Discovery;

/// <summary>
/// v1.3.7：一座「实际对外部门共享」的知识库的轻量明细（id + 名字 + 篇数）。
/// 只承载对外公告需要的三个字段，绝不含路径 / 目录 / 库内统计之外的任何信息。
/// </summary>
public sealed record SharedLibraryInfo(string Id, string Name, int DocCount);

public sealed record DiscoveredLibraryDto(
    string Key,
    string OwnerName,
    string LibName,
    string Ip,
    int Port,
    int DocCount,
    string Version,
    string LastSeen,
    double AgeSeconds,
    bool Online,
    string Url,
    string Source, // "local" | "lan-udp" | "registry" | "cache"
    bool IsSelf,
    bool DirectOnly = false,
    [property: JsonIgnore] bool IsPublicAnnouncement = false,
    string Department = "",
    string Scope = "",
    bool Verified = false,
    string LibNames = "",
    /// <summary>
    /// v1.3.7：本节点各「部门共享」库的分库明细。老中心 / 老节点不下发时为 null（界面按单库回退）。
    /// </summary>
    IReadOnlyList<SharedLibraryInfo>? SharedLibraries = null);

/// <summary>折叠后保留的单个来源，带自己的库标识与路径，便于逐个打开表格。</summary>
/// <param name="DocRef">不透明文档句柄（第二批 P1-9）：普通成员查同事库时只有它 + 纯文件名可用。</param>
public sealed record FederatedHitSource(string LibOwner, string LibName, string LibKey, string? LibId, string Path, string? RawPath, int TableCount, string? DocRef = null);

public sealed record FederatedHitDto(
    string LibOwner,
    string LibName,
    string LibUrl,
    int LibDocCount,
    string Title,
    string Path,
    string Ext,
    string Snippet,
    IReadOnlyList<string> Snippets,
    int TableCount,
    double RawScore,
    double NormalizedRank,
    IReadOnlyList<string> DuplicateLocations,
    string LibKey,
    string? LibId,
    string? RawPath,
    bool IsSelf,
    IReadOnlyList<FederatedHitSource>? DuplicateSources = null,
    /// <summary>不透明文档句柄（第二批 P1-9）。库端直接给；老库不返回时由本机按 libKey + path 推导一个稳定值。本机库命中按库内 rel_path 算。</summary>
    string? DocRef = null);

public sealed record FederatedSearchResponse(
    string Query,
    int LibrariesQueried,
    int LibrariesAnswered,
    IReadOnlyList<FederatedHitDto> Results,
    IReadOnlyList<string> UnreachableLibraries,
    double ElapsedMs,
    bool AnyFallback = false,
    /// <summary>
    /// v1.3.2 #2：本次检索的字段口径（all / title）。前端据此保持切换状态。
    /// </summary>
    string Field = "all",
    /// <summary>
    /// v1.3.2 #2：本次被按「全文」返回、但已被本机按标题二次过滤的旧版节点（现网仍有 v1.2.x）。
    /// 前端拿它做一句温和提示，用户就知道这些库的标题命中是客户端补算的。
    /// </summary>
    IReadOnlyList<string>? TitleModeUnsupportedLibraries = null,
    /// <summary>
    /// v1.3.2 #11：本轮没在预算内回来的库（可「仅补查超时库」）。LibKey 已按调用者身份脱敏。
    /// </summary>
    IReadOnlyList<FederatedTimedOutTarget>? TimedOutTargets = null,
    /// <summary>
    /// v1.3.4 #4：本轮**成功应答**的远端库公开脱敏 LibKey 列表。
    /// 「仅补查超时库」合并结果时据此把这批库从 unreachable 里精确移除（只按库名模糊匹配会误删同名库）。
    /// </summary>
    IReadOnlyList<string>? AnsweredLibKeys = null,
    /// <summary>
    /// v1.3.4 #6：本次检索的「部门范围」是否真的生效（"department" / "all"）。
    /// 旧版本机桌面端会忽略 scope 参数，客户端据此判断要不要自己兜底过滤本机私库命中。
    /// </summary>
    string ScopeApplied = "all",
    string? RequestId = null,
    IReadOnlyList<SearchFailure>? Failures = null,
    bool CrossLibraryPaused = false,
    SharingHealthSnapshot? SharingHealth = null)
{
    [JsonIgnore]
    public IReadOnlyList<SearchTrace> Traces { get; init; } = [];
}

/// <summary>v1.3.2 #11：一轮联合检索里超时的目标库，供「仅补查超时库」使用。</summary>
public sealed record FederatedTimedOutTarget(string OwnerName, string LibName, string LibKey);

/// <summary>
/// 自适应库延迟簿：睡着/关机的同事库预算自动降到 600ms，不拖慢全院联合检索
/// </summary>
public sealed class LatencyBook
{
    private readonly ConcurrentDictionary<string, (double EwmaMs, int Timeouts, int ConnectFails, long LastFailUnix)> _stats = new();

    /// <summary>
    /// 没打过交道的库的首次预算。v1.3.2 #11 从 2000 ms 上调到 2500 ms：现网「偶发响应超时」的库实测
    /// 冷启动首查要 1.8~2.3 s（含 FTS 首建缓存），2.0 s 卡在边缘，用户侧表现为「有时报未响应」。
    /// </summary>
    public const double InitialMs = 2500;
    /// <summary>预算上限（整体预算见 OverallSearchBudget）。v1.3.9 上调到 7500 ms 以容忍 2~3 万篇超大库冷查。</summary>
    public const double MaxMs = 7500;
    /// <summary>「连都连不上」的库（进程没起/端口不通）的最小预算：快速跳过，不拖慢整次检索。</summary>
    public const double MinMs = 600;
    /// <summary>健康库（有历史成功记录）的下限：实测值的 3 倍，但不低于 2000 ms。</summary>
    public const double HealthyFloorMs = 2000;
    /// <summary>v1.3.9：超大库阈值（≥1 万篇文档）。冷查 1~2 字短词或大表扫描可达 4~6 s，不能被热缓存的 200 ms 拉回 2 s 下限。</summary>
    public const int LargeLibraryDocThreshold = 10_000;
    /// <summary>v1.3.9：超大库（≥1 万篇文档）的首次预算与健康下限。</summary>
    public const double LargeLibraryFloorMs = 6000;
    private const double ResetAfterSeconds = 120;

    /// <summary>
    /// 1.2.27 起「超时」和「连不上」分开对待（现网踩到的坑：一个稳定要 0.9 s 的库一次超时后预算被减半到 0.6 s，
    /// 之后 10 分钟内永远来不及应答，联合检索里一直显示未响应）：
    /// 超时 = 对方活着只是慢 → 下次给更多时间（逐步放宽到上限）；连不上 = 对方多半没起 → 缩小预算快速跳过。
    /// v1.3.9 新增 <paramref name="docCount"/>：超大库（≥1 万篇）即使刚命中过热缓存（200 ms），
    /// 预算下限也保持在 <see cref="LargeLibraryFloorMs"/>，避免换一个冷查询词立刻在 2 s 被掐断；
    /// 若该大库确实「连不上」（ConnectFails ≥ 2），依然按 <see cref="MinMs"/> 快速跳过。
    /// </summary>
    public TimeSpan GetTimeoutFor(string url, int docCount = 0)
    {
        bool isLarge = docCount >= LargeLibraryDocThreshold;
        double initial = isLarge ? LargeLibraryFloorMs : InitialMs;
        double floor = isLarge ? LargeLibraryFloorMs : HealthyFloorMs;

        if (!_stats.TryGetValue(url, out var entry))
            return TimeSpan.FromMilliseconds(initial);

        if (entry.EwmaMs > 0 && entry.LastFailUnix == 0)
            return TimeSpan.FromMilliseconds(Math.Clamp(entry.EwmaMs * 3.0, floor, MaxMs));

        if (entry.LastFailUnix > 0)
        {
            if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() - entry.LastFailUnix >= ResetAfterSeconds)
                return entry.EwmaMs > 0
                    ? TimeSpan.FromMilliseconds(Math.Clamp(entry.EwmaMs * 3.0, floor, MaxMs))
                    : TimeSpan.FromMilliseconds(initial);
            if (entry.ConnectFails >= 2)
                return TimeSpan.FromMilliseconds(Math.Max(MinMs, InitialMs / Math.Pow(2, entry.ConnectFails)));
            if (entry.ConnectFails == 1)
                return TimeSpan.FromMilliseconds(Math.Clamp(entry.EwmaMs * 3, initial, MaxMs));
            if (entry.Timeouts > 0)
                return TimeSpan.FromMilliseconds(Math.Min(MaxMs, Math.Max(initial, entry.EwmaMs * 3) * Math.Pow(1.5, entry.Timeouts)));
        }

        return TimeSpan.FromMilliseconds(initial);
    }

    /// <param name="connectFailed">true = 连接层失败（拒绝/无法路由/DNS）；false 且 ok=false = 连上了但在预算内没回（超时）。</param>
    public void Record(string url, double elapsedMs, bool ok, bool connectFailed = false)
    {
        _stats.AddOrUpdate(
            url,
            _ => ok ? (elapsedMs, 0, 0, 0) : Failure(default, elapsedMs, connectFailed),
            (_, prev) => ok
                ? (prev.EwmaMs <= 0 ? elapsedMs : prev.EwmaMs * 0.7 + elapsedMs * 0.3, 0, 0, 0)
                : Failure(prev, elapsedMs, connectFailed));
    }

    private static (double EwmaMs, int Timeouts, int ConnectFails, long LastFailUnix) Failure(
        (double EwmaMs, int Timeouts, int ConnectFails, long LastFailUnix) prev, double elapsedMs, bool connectFailed)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        // 距上次失败超过重置窗口：重新开始计数，别把很久以前的一次失败一直记着
        var stale = prev.LastFailUnix == 0 || now - prev.LastFailUnix >= ResetAfterSeconds;
        int timeouts = stale ? 0 : prev.Timeouts;
        int connectFails = stale ? 0 : prev.ConnectFails;
        if (connectFailed)
        {
            connectFails = Math.Min(connectFails + 1, 4);
        }
        else
        {
            // 超时说明这次连上了（只是没在预算内回）：之前「连不上」的记录到此为止。
            // 此前它不清零，只要库重启过一次，之后哪怕全是超时，预算也一直被压在 600–1000 ms，
            // 「超时后放宽等待时间」永远轮不到（复审 R4：1.2.27 修的慢库未响应问题在这种库上照旧）。
            connectFails = 0;
            timeouts = Math.Min(timeouts + 1, 6);
        }
        return (prev.EwmaMs, timeouts, connectFails, now);
    }
}

/// <summary>
/// 混合组网发现 + 跨库并发联邦检索引擎：
/// 1) 同子网 UDP 零配置发现（无登记中心也能在部门内互查）
/// 2) 院内登记中心（Hub）心跳上报与可见库拉取（跨子网/办公 Wi-Fi 互查）
/// 3) 24 小时离线缓存 + 并发探活兜底
/// </summary>
public sealed class DiscoveryAndFederationService : IDisposable
{
    private static readonly Regex NormKeyRegex = new(@"[\W_]+", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// 测试注入：直接提供「可见的同事库」清单（生产路径仍然是中心/UDP/配对发现）。
    /// 联合检索与拉表的逻辑本身不变，只是目标来源可替换，避免单元测试依赖真实网络。
    /// </summary>
    internal List<DiscoveredLibraryDto>? TestLibraryOverride { get; set; }

    /// <summary>测试注入：把「可访问的同事库」清单整体替换掉（见 TestLibraryOverride）。</summary>
    public void SetLibraryOverrideForTest(List<DiscoveredLibraryDto>? libraries)
        => TestLibraryOverride = libraries;
    private sealed record RemoteTablePayload(int Index, string? Kind, string? Context, string? Markdown, string? Text, bool Truncated);
    private sealed record RemoteTablesPayload(List<RemoteTablePayload> Tables);
    private sealed record RemoteTableResult(string Path, int Count, List<TableBlockDto> Tables);

    private readonly Func<WorkspaceConfig> _getConfig;
    private readonly IntranetFenceService _fence;
    private readonly NodeIdentityStore _identity;
    private readonly Func<(int Port, int TotalDocs, string PrimaryLibName)> _getSelfState;
    private readonly Func<int>? _getSharedDocs;
    /// <summary>v1.3.7：本机「实际对外部门共享」的分库明细（已按 enabled + Department 过滤，绝不含 LocalOnly）。</summary>
    private readonly Func<List<SharedLibraryInfo>>? _getSharedLibraries;
    private readonly Func<int> _getLocalPort;
    private readonly Func<bool> _isShareHttps;
    private readonly Func<bool> _isAdmin;
    private readonly Func<bool> _isSessionMissing;
    private readonly Func<IReadOnlyList<AuthorizedPeer>> _getDeptPeers;
    private HttpClient _http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5), maxConnectionsPerServer: 32, allowAutoRedirect: false);
    private string _httpPinnedFor = "";
    private readonly object _httpLock = new();
    private HttpClient? _peerHttp;
    private readonly object _peerHttpLock = new();
    private readonly LatencyBook _latency = new();
    private readonly ConcurrentDictionary<string, DiscoveredLibraryDto> _udpPeers = new();
    private static readonly TimeSpan UdpPeerExpiry = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, (string LibName, int DocCount, string Version, bool Online, DateTime FetchedAt)> _remoteHealthCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _cts = new();
    private IReadOnlyCollection<string>? _localIpOverride;
    private UdpClient? _udpListener;
    private int _beaconsSincePrune;

    /// <summary>联合检索/拉表时对端失败的具体原因（内部排查用；对外文案统一「未响应」）。</summary>
    private readonly ConcurrentQueue<string> _recentRemoteErrors = new();
    public IReadOnlyList<string> RecentRemoteErrors => _recentRemoteErrors.ToArray();

    private void NoteRemoteError(string detail)
    {
        try { Trace.TraceWarning("[landoc-federation] " + detail); } catch { }
        _recentRemoteErrors.Enqueue($"{DateTime.Now:HH:mm:ss} {detail}");
        while (_recentRemoteErrors.Count > 100 && _recentRemoteErrors.TryDequeue(out _)) { }
    }

    /// <summary>
    /// 第一个支持 v2 请求签名的版本（历史常量，保留给诊断/文档引用）。
    /// 注意：P0-1 之后出站是否发 v2 **不再**由对端自报版本决定，见 <see cref="PeerSupportsV2Signature"/>。
    /// </summary>
    public static readonly Version V2SignatureMinVersion = new(1, 2, 26);

    /// <summary>
    /// 是否给对端发 v2 签名（带 X-LanDoc-Nonce / X-LanDoc-Target）。
    ///
    /// P0-1：不再根据对端**自己上报的 version** 决定是否降级发旧格式——那个字段是对方写的，
    /// 一条伪造/陈旧的版本号就能让本机把不带 nonce 的旧签名发出去（旧签名可跨目标主机重放）。
    /// 现在只对「明确是 Python v0.2.x 老中继」跳过 v2（它们根本不看 X-LanDoc-* 头），
    /// 其余一律发 v2；不认 v2 的现代服务端只会忽略多余的头，不会因此失败。
    /// </summary>
    public static bool PeerSupportsV2Signature(string? version)
    {
        if (string.IsNullOrWhiteSpace(version)) return true;
        var digits = new string(version.Trim().SkipWhile(c => !char.IsDigit(c)).TakeWhile(c => char.IsDigit(c) || c == '.').ToArray()).TrimEnd('.');
        // 老 Python v0.2.x（含 0.x）：只认旧格式，发 v2 反而可能让它崩；这类对端照旧发旧格式。
        if (Version.TryParse(digits, out var v) && v.Major == 0) return false;
        return true;
    }

    public string LastRegistryStatus { get; private set; } = "未配置";
    public string LatestPublishedVersion { get; private set; } = "";
    /// <summary>v1.3.9：中心返回的本机双向共享健康状态（老中心缺字段时保持 Ok）。</summary>
    public SharingHealthSnapshot CurrentSharingHealth { get; private set; } = SharingHealthSnapshot.Ok;
    public event Action<SharingHealthSnapshot>? SharingHealthChanged;

    public void SetSharingHealth(SharingHealthSnapshot snapshot)
    {
        CurrentSharingHealth = snapshot ?? SharingHealthSnapshot.Ok;
        SharingHealthChanged?.Invoke(CurrentSharingHealth);
    }

    /// <summary>用户主动暂停共享或关闭所有共享库后，乐观清除本机跨库暂停态（同时立即发心跳同步中心）。</summary>
    public void ClearSharingHealthBlockOptimistically()
    {
        if (CurrentSharingHealth.CrossLibraryPaused || CurrentSharingHealth.Status != "ok")
            SetSharingHealth(SharingHealthSnapshot.Ok);
    }
    /// <summary>最近一次心跳应答里中心自报的软件版本（老中心不报 → 空串）。</summary>
    public string HubVersion { get; private set; } = "";
    /// <summary>
    /// 中心是否支持 v2 请求签名（绑定目标主机与请求体哈希）。
    /// P1-4：版本未知（还没心跳过）时也按「支持 v2」发——先信现代中心是默认值，
    /// 只有确认对端是 0.x 老中继（PeerSupportsV2Signature 判否）或老 1.2.x 中心时才降级。
    /// 冷启动第一次心跳/登录不再退化成不绑定请求体哈希的旧格式。
    /// </summary>
    public bool HubSupportsV2Signature
        => string.IsNullOrWhiteSpace(HubVersion) || SemVerHelper.Compare(HubVersion, "1.2.26") >= 0;
    public event Action<long>? HubRosterVersionObserved;
    /// <summary>(版本, sha256, 大小, 说明, 中心签名, 发版签名, 发布形态 flavor)</summary>
    public event Action<string, string, long, IReadOnlyList<string>, string, string, string>? HubUpdateObserved;

    public DiscoveryAndFederationService(
        Func<WorkspaceConfig> getConfig,
        IntranetFenceService fence,
        NodeIdentityStore identity,
        Func<(int Port, int TotalDocs, string PrimaryLibName)> getSelfState,
        Func<int>? getLocalPort = null,
        Func<bool>? isShareHttps = null,
        Func<bool>? isAdmin = null,
        Func<bool>? isSessionMissing = null,
        Func<IReadOnlyList<AuthorizedPeer>>? getDeptPeers = null,
        Func<int>? getSharedDocs = null,
        Func<List<SharedLibraryInfo>>? getSharedLibraries = null)
    {
        _getConfig = getConfig;
        _fence = fence;
        _identity = identity;
        _getSelfState = getSelfState;
        _getLocalPort = getLocalPort ?? (() => _getSelfState().Port);
        _isShareHttps = isShareHttps ?? (() => false);
        _isAdmin = isAdmin ?? (() => true);
        _isSessionMissing = isSessionMissing ?? (() => false);
        _getDeptPeers = getDeptPeers ?? (() => Array.Empty<AuthorizedPeer>());
        _getSharedDocs = getSharedDocs;
        _getSharedLibraries = getSharedLibraries;
        _http.MaxResponseContentBufferSize = 2_000_000;
    }

    /// <summary>
    /// 取当前应使用的 HttpClient。中心若切到 HTTPS + 自签名证书，
    /// 客户端必须按预置指纹校验，否则 TLS 握手会因证书不受信而失败。
    /// 指纹变化（首次加载/管理员改配置）时重建 handler。
    /// </summary>
    private HttpClient GetHttp()
    {
        var pinned = NetworkUtils.NormalizeThumbprint(_getConfig().Fence.PinnedHubCertSha256);
        lock (_httpLock)
        {
            if (string.Equals(_httpPinnedFor, pinned, StringComparison.Ordinal)) return _http;
            var old = _http;
            // 这是 Hub 专用客户端（登记/心跳/更新清单），指纹固定必须对「任何主机」生效：
            // SslStream.TargetHostName 不含端口，按 authority（带端口）匹配永远对不上（P1-2）。
            var fresh = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5), maxConnectionsPerServer: 32,
                allowAutoRedirect: false, pinnedCertSha256: pinned, pinScopePolicy: _ => true);
            // 只能在新建、尚未发请求时设置（发过请求后再改会抛 InvalidOperationException）
            fresh.MaxResponseContentBufferSize = 2_000_000;
            _http = fresh;
            _httpPinnedFor = pinned;
            // 旧 handler 不立刻 Dispose：可能还有在途请求，交给 GC 更稳妥
            _ = old;
            return _http;
        }
    }

    /// <summary>
    /// 访问「同事个人库 / 备用中心」用的客户端：**不带中心证书指纹**。
    /// 每个库可能是自己另配的证书（哪怕已被 Windows 信任），
    /// 强行套中心指纹会导致跨库联合检索和表格读取全部失效（复审第四轮 #2）。
    /// </summary>
    private HttpClient GetPeerHttp()
    {
        lock (_peerHttpLock)
        {
            if (_peerHttp is null)
            {
                // v1.3.9：单库预算上限 7.5 s、总预算 9 s → 传输层留 12 s 余量，避免混入非本库预算造成的取消。
                _peerHttp = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(12),
                    maxConnectionsPerServer: 32, allowAutoRedirect: false);
                // 只能在「尚未发起任何请求」时设置：HttpClient 一旦发过请求，
                // 再改 MaxResponseContentBufferSize 会抛 InvalidOperationException。
                // 原实现每次调用都设一次，导致联合检索第 2 个库起全部报
                // 「未响应 (InvalidOperationException)」（2026-11-29 现场截图）。
                _peerHttp.MaxResponseContentBufferSize = 2_000_000;
            }
            return _peerHttp;
        }
    }

    public void StartBackgroundLoops()
    {
        _ = Task.Run(() => RunHeartbeatLoopAsync(_cts.Token));
        _ = Task.Run(() => RunUdpBeaconLoopAsync(_cts.Token));
        _ = Task.Run(() => RunUdpListenLoopAsync(_cts.Token));
    }

    private async Task RunHeartbeatLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            _fence.RefreshNow();
            await SendHeartbeatOnceAsync(ct);
            try { await Task.Delay(TimeSpan.FromSeconds(60), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    public async Task<bool> SendHeartbeatOnceAsync(CancellationToken ct = default)
    {
        var cfg = _getConfig();
        var candidates = GetRegistryCandidates(cfg);
        if (candidates.Count == 0)
        {
            LastRegistryStatus = "未配置登记中心（使用同网段自动发现）";
            return false;
        }
        if (!_fence.Current.IsAllowedToShare)
        {
            LastRegistryStatus = "离网保护中（暂停向中心上报）";
            return false;
        }

        try
        {
            var isAdmin = _isAdmin();
            var effectiveScope = PeerAuthService.GetEffectiveScope(cfg, null, forceLocalOnly: _isSessionMissing());
            var (port, publicDocs, publicName, libNames, sharedLibs) = GetPublicAnnouncement(cfg, isAdmin);
            // v1.3.9 关键修复：0 库、全「仅本机自用」、暂停共享或未登录时，不得再因 DefaultScope=Department
            // 而向中心声明 scope=Department，避免无库用户被误判为「开了共享但连不通」。
            bool actuallySharing = !cfg.Paused &&
                                   !_isSessionMissing() &&
                                   effectiveScope == ShareScope.Department &&
                                   (sharedLibs.Count > 0 || !string.IsNullOrWhiteSpace(libNames));
            var announcedScope = actuallySharing ? ShareScope.Department : ShareScope.LocalOnly;
            var allowPeopleDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var sourcePeers = announcedScope == ShareScope.Department ? _getDeptPeers() : Array.Empty<AuthorizedPeer>();
            foreach (var p in sourcePeers)
            {
                if (string.IsNullOrWhiteSpace(p.Name)) continue;
                var ips = p.StaticIps
                    .Where(ip => !string.IsNullOrWhiteSpace(ip))
                    .Select(ip => ip.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (!string.IsNullOrWhiteSpace(p.LastActiveIp) && !ips.Contains(p.LastActiveIp.Trim(), StringComparer.OrdinalIgnoreCase))
                    ips.Add(p.LastActiveIp.Trim());

                for (int i = 0; i < ips.Count; i++)
                {
                    var keyName = i == 0 ? p.Name.Trim() : $"{p.Name.Trim()}#{i + 1}";
                    allowPeopleDict[keyName] = ips[i];
                }
            }
            if (announcedScope == ShareScope.Department &&
                allowPeopleDict.Count == 0 && !string.IsNullOrWhiteSpace(_fence.Current.ActiveIp))
            {
                // 白名单为空时写入占位键，防止旧版 v0.2.x 登记中心把空 allow_people 误判为全院公开，同时绝不抢占库主同名键
                allowPeopleDict["__self_only__"] = _fence.Current.ActiveIp;
            }

            var allowCidrs = !actuallySharing
                ? new List<string>()
                : cfg.Fence.AllowedIntranetCidrs;

            var payloadJson = JsonSerializer.Serialize(new
            {
                name = cfg.OwnerName,
                department = cfg.Department ?? "",
                scope = announcedScope.ToString(),
                device_id = _identity.DeviceId,
                lib_name = publicName,
                // 第九轮 #8c：老字段 lib_name 只带第一个共享库，Skill 把它当单库参数会漏掉同一库主的其它共享库
                lib_names = libNames,
                // v1.3.7：新增分库明细（id/name/doc_count）。老中心不认识这个字段会忽略，完全向前兼容。
                shared_libraries = sharedLibs.Select(s => new { id = s.Id, name = s.Name, doc_count = s.DocCount }),
                port,
                https = _isShareHttps(),
                doc_count = publicDocs,
                version = AppConstants.Version,
                allow_cidrs = allowCidrs,
                deny_cidrs = cfg.Fence.DeniedCidrs,
                allow_people = announcedScope == ShareScope.Department
                    ? allowPeopleDict
                    : new Dictionary<string, string>()
            });

            string lastErr = "";
            for (int i = 0; i < candidates.Count; i++)
            {
                var regUrl = candidates[i];
                try
                {
                    // 心跳本身带设备签名：中心据此把本库标成「已验证」（复审 A-6）。中心版本未知 / 过老时用旧格式签名（老中心忽略这些头）
                    var heartbeatHeaders = HubSupportsV2Signature
                        ? _identity.SignOutboundHeaders("POST", "/register", cfg.OwnerName ?? "", $"{new Uri(regUrl).Authority}".ToLowerInvariant(), NodeIdentityStore.Sha256Hex(payloadJson))
                        : _identity.SignOutboundHeaders("POST", "/register", cfg.OwnerName ?? "");
                    using var req = new HttpRequestMessage(HttpMethod.Post, $"{regUrl}/register")
                    {
                        Content = new StringContent(payloadJson, Encoding.UTF8, "application/json")
                    };
                    foreach (var (hk, hv) in heartbeatHeaders)
                        req.Headers.TryAddWithoutValidation(hk, hv);
                    using var resp = await GetHttp().SendAsync(req, ct);
                    if (!resp.IsSuccessStatusCode)
                    {
                        lastErr = $"登记中心返回 HTTP {(int)resp.StatusCode}";
                        continue;
                    }
                    var body = await resp.Content.ReadAsStringAsync(ct);
                    using var doc = JsonDocument.Parse(body);
                    var serverTime = doc.RootElement.TryGetProperty("server_time", out var st) ? st.GetString() ?? "" : DateTime.Now.ToString("HH:mm:ss");
                    if (doc.RootElement.TryGetProperty("hub_version", out var hvp) && hvp.ValueKind == JsonValueKind.String)
                        HubVersion = hvp.GetString() ?? "";
                    if (doc.RootElement.TryGetProperty("latest_version", out var lv))
                    {
                        LatestPublishedVersion = lv.GetString() ?? "";
                        var updSha = doc.RootElement.TryGetProperty("update_sha256", out var usP) ? usP.GetString() ?? "" : "";
                        var updSize = doc.RootElement.TryGetProperty("update_size", out var uzP) && uzP.TryGetInt64(out var uzV) ? uzV : 0;
                        var updSig = doc.RootElement.TryGetProperty("update_signature", out var ugP) ? ugP.GetString() ?? "" : "";
                        var updRelSig = doc.RootElement.TryGetProperty("update_release_signature", out var ursP) ? ursP.GetString() ?? "" : "";
                        var updNotes = new List<string>();
                        if (doc.RootElement.TryGetProperty("update_notes", out var unP) && unP.ValueKind == JsonValueKind.Array)
                            updNotes.AddRange(unP.EnumerateArray().Select(x => x.GetString() ?? "").Where(s => !string.IsNullOrWhiteSpace(s)));
                        // 发布形态（第十轮 T9）：老中心不带该字段 → 空串
                        var updFlavor = doc.RootElement.TryGetProperty("update_flavor", out var ufp) && ufp.ValueKind == JsonValueKind.String ? ufp.GetString() ?? "" : "";
                        HubUpdateObserved?.Invoke(LatestPublishedVersion, updSha, updSize, updNotes, updSig, updRelSig, updFlavor);
                    }
                    if (doc.RootElement.TryGetProperty("roster_version", out var rvP) && rvP.TryGetInt64(out var rv) && rv > 0)
                        HubRosterVersionObserved?.Invoke(rv);
                    if (SharingHealthSnapshot.TryParse(doc.RootElement) is { } parsedHealth)
                        SetSharingHealth(parsedHealth);

                    LastRegistryStatus = i == 0 ? $"已登记 · {serverTime}" : $"已登记至备用中心 · {serverTime}";
                    return true;
                }
                catch (Exception ex)
                {
                    lastErr = $"连接登记中心失败（{ex.GetType().Name}）";
                }
            }

            LastRegistryStatus = string.IsNullOrEmpty(lastErr) ? "连接登记中心失败" : lastErr;
            return false;
        }
        catch (Exception ex)
        {
            LastRegistryStatus = $"连接登记中心失败（{ex.GetType().Name}）";
            return false;
        }
    }

    private static List<string> GetRegistryCandidates(WorkspaceConfig cfg)
    {
        var list = new List<string>();
        var primary = (cfg.RegistryUrl ?? "").Trim().TrimEnd('/');
        if (!string.IsNullOrEmpty(primary)) list.Add(primary);
        foreach (var raw in cfg.BackupRegistryUrls ?? [])
        {
            var u = (raw ?? "").Trim().TrimEnd('/');
            if (!string.IsNullOrEmpty(u) && !list.Contains(u, StringComparer.OrdinalIgnoreCase))
                list.Add(u);
        }
        return list;
    }

    /// <summary>
    /// v1.3.9：用户点击「重新检测」或完成防火墙修复后，立刻向登记中心发一次心跳并同步触发反向探活。
    /// </summary>
    public async Task<(bool Ok, int Probed, SharingHealthSnapshot Health, string Error)> ProbeSelfOnHubAsync(CancellationToken ct = default)
    {
        var cfg = _getConfig();
        var candidates = GetRegistryCandidates(cfg);
        if (candidates.Count == 0)
            return (false, 0, CurrentSharingHealth, "未配置登记中心地址");
        if (!_fence.Current.IsAllowedToShare)
            return (false, 0, CurrentSharingHealth, "当前处于离网保护状态");

        await SendHeartbeatOnceAsync(ct).ConfigureAwait(false);
        string lastErr = "";
        foreach (var regUrl in candidates)
        {
            try
            {
                const string path = "/api/v2/hub/probe-self";
                var headers = HubSupportsV2Signature
                    ? _identity.SignOutboundHeaders("POST", path, cfg.OwnerName ?? "", $"{new Uri(regUrl).Authority}".ToLowerInvariant(), NodeIdentityStore.Sha256Hex(""))
                    : _identity.SignOutboundHeaders("POST", path, cfg.OwnerName ?? "");
                using var req = new HttpRequestMessage(HttpMethod.Post, $"{regUrl}{path}");
                foreach (var (hk, hv) in headers)
                    req.Headers.TryAddWithoutValidation(hk, hv);
                req.Headers.TryAddWithoutValidation("X-LanDoc-Client-Version", AppConstants.Version);
                using var resp = await GetHttp().SendAsync(req, ct).ConfigureAwait(false);
                var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    lastErr = $"登记中心返回 HTTP {(int)resp.StatusCode}";
                    continue;
                }
                using var doc = JsonDocument.Parse(body);
                int probed = doc.RootElement.TryGetProperty("probed", out var pp) && pp.TryGetInt32(out var pv) ? pv : 0;
                if (SharingHealthSnapshot.TryParse(doc.RootElement) is { } parsed)
                {
                    SetSharingHealth(parsed);
                    return (true, probed, parsed, "");
                }
                return (true, probed, CurrentSharingHealth, "");
            }
            catch (Exception ex)
            {
                lastErr = $"连接登记中心复检失败（{ex.GetType().Name}）";
            }
        }
        return (false, 0, CurrentSharingHealth, string.IsNullOrEmpty(lastErr) ? "登记中心暂不可达" : lastErr);
    }

    private async Task RunUdpBeaconLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var cfg = _getConfig();
                var isAdmin = _isAdmin();
                var effectiveScope = PeerAuthService.GetEffectiveScope(cfg, null, forceLocalOnly: _isSessionMissing());
                if (cfg.EnableLanDiscovery && !cfg.Paused && _fence.Current.IsAllowedToShare && effectiveScope == ShareScope.Department)
                {
                    var (port, publicDocs, publicName, libNames, _) = GetPublicAnnouncement(cfg, isAdmin);
                    var activeIp = (_fence.Current.ActiveIp ?? "").Trim();
                    if (port > 0 && !string.IsNullOrWhiteSpace(activeIp) && IPAddress.TryParse(activeIp, out var bindAddr))
                    {
                        // 【第十轮 T3 / E-2】beacon 带设备签名：规范串 landoc-beacon|{owner}|{ip}|{port}|{ts}，
                        // 接收方用「中心花名册里已信任设备」的公钥验签，并且要求签名里的 ip 就是 UDP 包的源地址。
                        // 所以这里把 socket 绑到围栏判定的那张网卡上，保证源地址 == activeIp。
                        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
                        var canonical = $"landoc-beacon|{cfg.OwnerName}|{activeIp}|{port}|{ts}";
                        string sig;
                        using (var ecdsa = ECDsa.Create())
                        {
                            ecdsa.ImportFromPem(_identity.PrivateKeyPem);
                            sig = Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256));
                        }
                        var beacon = JsonSerializer.Serialize(new
                        {
                            svc = "landoc-beacon",
                            owner = cfg.OwnerName,
                            dept = cfg.Department ?? "",
                            lib = publicName,
                            lib_names = libNames,
                            port,
                            https = _isShareHttps(),
                            docs = publicDocs,
                            ver = AppConstants.Version,
                            scope = effectiveScope.ToString(),
                            peers = Array.Empty<string>(),
                            dev = _identity.DeviceId,
                            ts,
                            sig
                        });
                        var bytes = Encoding.UTF8.GetBytes(beacon);
                        using var udp = new UdpClient { EnableBroadcast = true };
                        try { udp.Client.Bind(new IPEndPoint(bindAddr, 0)); } catch { }
                        await udp.SendAsync(bytes, bytes.Length, new IPEndPoint(IPAddress.Broadcast, AppConstants.DefaultUdpDiscoveryPort));
                    }
                }
            }
            catch { }

            try { await Task.Delay(TimeSpan.FromSeconds(25), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task RunUdpListenLoopAsync(CancellationToken ct)
    {
        try
        {
            _udpListener = new UdpClient();
            _udpListener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _udpListener.Client.Bind(new IPEndPoint(IPAddress.Any, AppConstants.DefaultUdpDiscoveryPort));
        }
        catch
        {
            return;
        }

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var res = await _udpListener.ReceiveAsync(ct);
                var senderIp = NetworkUtils.NormalizeIp(res.RemoteEndPoint.Address.ToString());
                if (!_fence.Current.IsAllowedToShare || !IsAllowedRemoteIp(senderIp)) continue;

                // 每 200 个包清一次过期条目（_udpPeers 以 ip:port 为键，原来永不清理）
                if (Interlocked.Increment(ref _beaconsSincePrune) >= 200)
                {
                    Interlocked.Exchange(ref _beaconsSincePrune, 0);
                    PruneStaleUdpPeers();
                }

                var json = Encoding.UTF8.GetString(res.Buffer);
                TryHandleBeacon(json, senderIp);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    /// <summary>
    /// 解析并记录一条 UDP beacon（原来内联在监听循环里，独立出来便于测试）。
    /// 带 dev/ts/sig 且能用「本机已信任设备」（中心花名册 BoundDevices 公钥）验签、ts 在 300 秒内、
    /// owner 等于该设备所属账号名 → Verified=true；否则（含老客户端无签名 beacon）Verified=false，
    /// 条目仍然保留（纯局域网模式仍靠它互查），但有中心花名册时不再作为检索目标。
    /// </summary>
    public bool TryHandleBeacon(string json, string senderIp, DateTimeOffset? now = null)
    {
        senderIp = NetworkUtils.NormalizeIp(senderIp);
        if (!_fence.Current.IsAllowedToShare || !IsAllowedRemoteIp(senderIp)) return false;

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("svc", out var svc) || svc.ValueKind != JsonValueKind.String || svc.GetString() != "landoc-beacon")
            return false;

        if (!TryGetInt(root, "port", out var port) || port is <= 0 or >= 65536) return false;
        var scope = root.TryGetProperty("scope", out var sc) && sc.ValueKind == JsonValueKind.String ? sc.GetString() ?? "LocalOnly" : "LocalOnly";
        if (!scope.Equals("Department", StringComparison.OrdinalIgnoreCase)) return false;

        var dept = root.TryGetProperty("dept", out var dp) && dp.ValueKind == JsonValueKind.String ? dp.GetString() ?? "" : "";
        var myIps = NetworkUtils.GetLocalIps();
        bool isSelf = (myIps.Contains(senderIp) && port == _getSelfState().Port);
        if (isSelf) return false;

        var owner = root.TryGetProperty("owner", out var ow) && ow.ValueKind == JsonValueKind.String ? ow.GetString() ?? senderIp : senderIp;
        var lib = root.TryGetProperty("lib", out var lb) && lb.ValueKind == JsonValueKind.String ? lb.GetString() : null;
        lib = string.IsNullOrWhiteSpace(lib) ? $"{owner}的资料库" : lib!;
        var libNames = root.TryGetProperty("lib_names", out var ln) && ln.ValueKind == JsonValueKind.String ? ln.GetString() ?? "" : "";
        TryGetInt(root, "docs", out var docs);
        var ver = root.TryGetProperty("ver", out var vr) && vr.ValueKind == JsonValueKind.String ? vr.GetString() ?? "" : "";
        var scheme = root.TryGetProperty("https", out var secure) && secure.ValueKind == JsonValueKind.True ? "https" : "http";

        bool verified = VerifyBeaconSignature(root, owner, senderIp, port, now ?? DateTimeOffset.UtcNow);

        var key = $"{senderIp}:{port}";
        _udpPeers[key] = new DiscoveredLibraryDto(
            key, owner, lib, senderIp, port, docs, ver,
            DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), 0, true,
            new UriBuilder(scheme, senderIp, port).Uri.AbsoluteUri, "lan-udp", isSelf,
            IsPublicAnnouncement: false, Department: dept, Scope: scope, Verified: verified, LibNames: libNames);
        return true;
    }

    /// <summary>beacon 签名校验：landoc-beacon|{owner}|{senderIp}|{port}|{ts}，公钥取自中心花名册里 deviceId 匹配的已绑定设备。</summary>
    public bool VerifyBeaconSignature(JsonElement root, string owner, string senderIp, int port, DateTimeOffset now)
    {
        if (!root.TryGetProperty("dev", out var devEl) || devEl.ValueKind != JsonValueKind.String) return false;
        if (!root.TryGetProperty("ts", out var tsEl) || tsEl.ValueKind != JsonValueKind.String && tsEl.ValueKind != JsonValueKind.Number) return false;
        if (!root.TryGetProperty("sig", out var sigEl) || sigEl.ValueKind != JsonValueKind.String) return false;
        var dev = (devEl.GetString() ?? "").Trim();
        // 上面允许 ts 是数字；对数字直接 GetString() 会抛异常而不是回落（复审 R5）
        var ts = (tsEl.ValueKind == JsonValueKind.Number ? tsEl.GetRawText() : tsEl.GetString() ?? "").Trim();
        var sig = sigEl.GetString() ?? "";
        if (dev.Length == 0 || ts.Length == 0 || sig.Length == 0) return false;
        // 区间比较而不是 Math.Abs(差值)：极端的 ts 会让差值溢出（OverflowException 发生在验签之前，谁都能触发）
        if (!long.TryParse(ts, out var tsUnix) || tsUnix <= 0) return false;
        var nowUnix = now.ToUnixTimeSeconds();
        if (tsUnix > nowUnix + 300 || tsUnix < nowUnix - 300) return false;

        var canonical = $"landoc-beacon|{owner}|{senderIp}|{port}|{ts}";
        foreach (var peer in _getDeptPeers() ?? Array.Empty<AuthorizedPeer>())
        {
            if (string.IsNullOrWhiteSpace(peer.Name) || !PeerAuthService.PeerNameMatches(owner, peer.Name)) continue;
            foreach (var bound in peer.BoundDevices)
            {
                if (!bound.DeviceId.Equals(dev, StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(bound.PublicKeyPem)) continue;
                try
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportFromPem(bound.PublicKeyPem.Trim());
                    if (ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), Convert.FromBase64String(sig), HashAlgorithmName.SHA256))
                        return true;
                }
                catch { }
            }
        }
        return false;
    }

    /// <summary>花名册优先：合并结果里已有同 key（ip:port）的条目时，UDP 条目一律丢弃；只补中心没有的 key。</summary>
    public static void ApplyUdpEntries(Dictionary<string, DiscoveredLibraryDto> merged, IEnumerable<DiscoveredLibraryDto> udpEntries)
    {
        foreach (var entry in udpEntries)
            merged.TryAdd(entry.Key, entry);
    }

    /// <summary>清掉 5 分钟没再听到的 UDP 条目（原来以 ip:port 为键永不清理）。</summary>
    public int PruneStaleUdpPeers()
    {
        int removed = 0;
        foreach (var kv in _udpPeers)
        {
            if (!DateTime.TryParse(kv.Value.LastSeen, out var lastSeen) || DateTime.Now - lastSeen > UdpPeerExpiry)
            {
                if (_udpPeers.TryRemove(kv.Key, out _)) removed++;
            }
        }
        return removed;
    }

    /// <summary>测试辅助：当前记录的 UDP 条目数。</summary>
    public int UdpPeerCount => _udpPeers.Count;

    public async Task<List<DiscoveredLibraryDto>> GetAccessibleLibrariesAsync(bool includeSelf = true, CancellationToken ct = default)
    {
        // 测试注入：整套「可访问同事库」直接替换（见 SetLibraryOverrideForTest）
        if (TestLibraryOverride is not null)
            return includeSelf ? [GetCurrentNode(true, _getSelfState().PrimaryLibName, _getSelfState().TotalDocs), .. TestLibraryOverride] : TestLibraryOverride.ToList();

        var cfg = _getConfig();
        var merged = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        var (selfPort, selfDocs, selfLibName) = _getSelfState();
        var selfIp = _fence.Current.ActiveIp;

        if (includeSelf && selfPort > 0)
        {
            var self = GetCurrentNode(isOwner: true, selfLibName, selfDocs);
            merged[self.Key] = self;
        }

        // 局域网 UDP 发现（5 分钟内活跃）：先清掉过期条目；条目先暂存，等中心花名册合并完再补进去——
        // 与花名册同 key（ip:port）的 UDP 条目丢弃，花名册优先（复审 E-2：伪造 beacon 不能盖掉中心数据）。
        PruneStaleUdpPeers();
        var udpEntries = _udpPeers.Values
            .Where(IsCurrentAnnouncement)
            .ToList();

        // 查询所有已配置的院内登记中心（主中心 + 协同/备用中心；全部失败时回退 24h 缓存 + 探活）
        var regCandidates = GetRegistryCandidates(cfg);
        var cacheFile = Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "accessible_libs_v2.json");
        bool blockedBySharingHealth = false;
        if (regCandidates.Count > 0 && _fence.Current.IsAllowedToShare)
        {
            bool anySuccess = false;
            foreach (var regUrl in regCandidates)
            {
                try
                {
                    var libsPath = string.IsNullOrWhiteSpace(cfg.OwnerName)
                        ? "/libraries"
                        : $"/libraries?name={Uri.EscapeDataString(cfg.OwnerName)}";
                    using var regReq = TryGetRemoteOrigin(regUrl + "/", out var regOrigin)
                        ? CreateRemoteReadRequest(regOrigin, libsPath, cfg.OwnerName)
                        : new HttpRequestMessage(HttpMethod.Get, $"{regUrl}{libsPath}");
                    regReq.Headers.TryAddWithoutValidation("X-LanDoc-Client-Version", AppConstants.Version);
                    using var regResp = await GetHttp().SendAsync(regReq, ct);
                    regResp.EnsureSuccessStatusCode();
                    var json = await regResp.Content.ReadAsStringAsync(ct);
                    SharingHealthSnapshot? healthFromHub = null;
                    try
                    {
                        using var hDoc = JsonDocument.Parse(json);
                        healthFromHub = SharingHealthSnapshot.TryParse(hDoc.RootElement);
                    }
                    catch { }
                    if (healthFromHub is not null)
                    {
                        SetSharingHealth(healthFromHub);
                        if (healthFromHub.CrossLibraryPaused)
                        {
                            blockedBySharingHealth = true;
                            anySuccess = true;
                            break;
                        }
                    }
                    var mergeResult = MergeRegistryPayload(json, "registry", selfIp, selfPort, merged);
                    // 结构不对（不是 JSON / 没有 libraries 数组）或条目全部类型不符 → 视为本中心失败，走缓存回退；
                    // 原来 ptP.GetInt32() 抛异常时 anySuccess 已置 true 且缓存已写，结果整轮空列表（复审 E-6(c)）。
                    if (mergeResult.StructuralFailure || (mergeResult.Total > 0 && mergeResult.Merged == 0))
                        continue;
                    if (!anySuccess)
                        File.WriteAllText(cacheFile, json, Encoding.UTF8);
                    anySuccess = true;
                }
                catch { }
            }

            if (blockedBySharingHealth || CurrentSharingHealth.CrossLibraryPaused)
            {
                // v1.3.9：中心已判定本设备单向通信异常并暂停跨库检索 ——
                // 明确禁用 24h 本地缓存回退与 UDP 同网段补录，仅返回本机库。
                return merged.Values.Where(x => x.IsSelf).ToList();
            }

            if (!anySuccess && File.Exists(cacheFile) && (DateTime.UtcNow - File.GetLastWriteTimeUtc(cacheFile)).TotalHours <= 24)
            {
                try
                {
                    var cachedJson = await File.ReadAllTextAsync(cacheFile, ct);
                    var tempMap = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
                    MergeRegistryPayload(cachedJson, "cache", selfIp, selfPort, tempMap);
                    // 并发探活缓存库
                    await Parallel.ForEachAsync(tempMap.Values.ToList(), new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = ct }, async (lib, token) =>
                    {
                        bool ok = await ProbeHealthAsync(lib.Url, token);
                        lock (merged) merged[lib.Key] = lib with { Online = ok };
                    });
                }
                catch { }
            }
        }

        // 合并本机用 6 位配对码主动绑定过的远端同事库（即使办公 Wi-Fi 换了动态 IP、旧版登记中心未下发也能直接签名联查！）
        if (cfg.PairedRemotes is { Count: > 0 } && _fence.Current.IsAllowedToShare)
        {
            foreach (var pr in cfg.PairedRemotes.ToList())
            {
                if (!TryGetRemoteOrigin(pr.Url, out var uri)) continue;
                var ip = uri.Host;
                var port = uri.Port;
                var key = $"{ip}:{port}";
                if (merged.ContainsKey(key)) continue;

                var fallbackName = string.IsNullOrWhiteSpace(pr.Name) ? key : pr.Name;
                var owner = !string.IsNullOrWhiteSpace(pr.OwnerName)
                    ? pr.OwnerName
                    : (fallbackName.EndsWith("的资料库") && fallbackName.Length > 4 ? fallbackName[..^4] : fallbackName);
                merged[key] = new DiscoveredLibraryDto(key, owner, fallbackName, ip, port, 0, "", "", 0, true, uri.AbsoluteUri, "paired", false);
            }
        }

        // 登记中心对“仅指定同事(People)”模式隐藏文档数以防未授权窥探；
        // 对本机可见的 docCount==0 远端库（含已配对远端），由本机携带签名身份探测 /api/health 补全真实库名与文档数（带 30 秒缓存）
        // 另外：中心把库标成「离线」并不代表库真离线（备用/老中心的陈旧快照、心跳间隔都会误判），
        // 因此 registry/cache 来源的离线库也要直连探活一次，探活成功即恢复为在线，避免整库从人员名单里消失。
        if (_fence.Current.IsAllowedToShare)
        {
            var toEnrich = merged.Values
                .Where(l => !l.IsSelf &&
                            ((l.Online && (l.DocCount == 0 || l.Source == "paired")) ||
                             (!l.Online && l.Source is "registry" or "cache")))
                .OrderByDescending(l => l.Online)
                .Take(24)
                .ToList();
            if (toEnrich.Count > 0)
            {
                var healthPath = string.IsNullOrWhiteSpace(cfg.OwnerName)
                    ? "/api/health"
                    : $"/api/health?name={Uri.EscapeDataString(cfg.OwnerName)}";
                await Parallel.ForEachAsync(toEnrich, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (lib, token) =>
                {
                    if (!TryGetRemoteOrigin(lib.Url, out var uri)) return;
                    if (_remoteHealthCache.TryGetValue(lib.Key, out var cached) &&
                        DateTime.UtcNow - cached.FetchedAt <= TimeSpan.FromSeconds(30))
                    {
                        lock (merged)
                        {
                            merged[lib.Key] = lib with
                            {
                                LibName = string.IsNullOrWhiteSpace(cached.LibName) ? lib.LibName : cached.LibName,
                                DocCount = cached.DocCount,
                                Version = string.IsNullOrWhiteSpace(cached.Version) ? lib.Version : cached.Version,
                                Online = lib.Source == "paired" ? cached.Online : (cached.Online || lib.Online)
                            };
                        }
                        return;
                    }

                    try
                    {
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
                        cts.CancelAfter(TimeSpan.FromMilliseconds(1500));
                        using var request = CreateRemoteReadRequest(uri, healthPath, cfg.OwnerName, PeerSupportsV2Signature(lib.Version));
                        // 打的是同事个人的库，不是中心 → 用不带中心指纹的客户端（原来用 GetHttp() 会把中心指纹套到同事库上）
                        using var response = await GetPeerHttp().SendAsync(request, cts.Token);
                        if (!response.IsSuccessStatusCode)
                        {
                            if (lib.Source == "paired" && response.StatusCode is not (HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden))
                            {
                                _remoteHealthCache[lib.Key] = (lib.LibName, 0, lib.Version, false, DateTime.UtcNow);
                                lock (merged) merged[lib.Key] = lib with { Online = false };
                            }
                            return;
                        }
                        using var hDoc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cts.Token));
                        var r = hDoc.RootElement;
                        var libName = r.TryGetProperty("name", out var nP) && !string.IsNullOrWhiteSpace(nP.GetString()) ? nP.GetString()! : lib.LibName;
                        var docs = r.TryGetProperty("doc_count", out var dP) ? dP.GetInt32() : lib.DocCount;
                        var ver = r.TryGetProperty("version", out var vP) ? vP.GetString() ?? lib.Version : lib.Version;
                        _remoteHealthCache[lib.Key] = (libName, docs, ver, true, DateTime.UtcNow);
                        lock (merged)
                        {
                            merged[lib.Key] = lib with
                            {
                                LibName = libName,
                                DocCount = docs,
                                Version = string.IsNullOrWhiteSpace(ver) ? lib.Version : ver,
                                Online = true,
                                LastSeen = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                            };
                        }
                    }
                    catch
                    {
                        if (lib.Source == "paired")
                        {
                            _remoteHealthCache[lib.Key] = (lib.LibName, 0, lib.Version, false, DateTime.UtcNow);
                            lock (merged) merged[lib.Key] = lib with { Online = false };
                        }
                    }
                });
            }
        }

        // 花名册优先：中心没有的 key 才用 UDP 条目补（跨库已暂停时不补录同网段远端库）
        if (!CurrentSharingHealth.CrossLibraryPaused)
            ApplyUdpEntries(merged, udpEntries);

        return merged.Values
            .OrderByDescending(x => x.IsSelf)
            .ThenByDescending(x => x.Online)
            .ThenBy(x => x.OwnerName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public DiscoveredLibraryDto GetCurrentNode(bool isOwner, string libraryName, int docCount)
    {
        var port = _getLocalPort();
        var cfg = _getConfig();
        var libNames = string.Join(';', GetSharedLibraryNames(cfg));
        // v1.3.7：带上分库明细。它来自 GetSharedLibraries()，已按 enabled + EffectiveScope==Department 过滤，
        // LocalOnly / 已停用 / 暂停（返回空列表）绝不会出现在这里。
        List<SharedLibraryInfo>? sharedInfos = null;
        try { sharedInfos = _getSharedLibraries?.Invoke(); } catch { sharedInfos = null; }
        return new DiscoveredLibraryDto(isOwner ? $"127.0.0.1:{port}" : "self", cfg.OwnerName, libraryName,
            isOwner ? "127.0.0.1" : "", isOwner ? port : 0, docCount, AppConstants.Version,
            DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), 0, true, isOwner ? $"http://127.0.0.1:{port}/" : "/", "local", IsSelf: true,
            Department: cfg.Department ?? "", LibNames: libNames, SharedLibraries: sharedInfos);
    }

    /// <summary>本机全部 Department 共享库名（对外公告 lib_names，';' 分隔；第九轮 #8c）。</summary>
    public List<string> GetSharedLibraryNames(WorkspaceConfig cfg)
    {
        var sessionMissing = _isSessionMissing();
        if (cfg.Paused || sessionMissing) return [];
        return cfg.Libraries
            .Where(l => l.Enabled)
            .Where(l => PeerAuthService.GetEffectiveScope(cfg, l, forceLocalOnly: sessionMissing) == ShareScope.Department)
            .Select(l => string.IsNullOrWhiteSpace(l.Name) ? "我的资料库" : l.Name.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private (int Port, int DocCount, string Name, string LibNames, List<SharedLibraryInfo> SharedLibraries) GetPublicAnnouncement(
        WorkspaceConfig cfg, bool isAdmin = true)
    {
        var (port, totalDocs, _) = _getSelfState();
        var sessionMissing = _isSessionMissing();
        // fail-closed：暂停共享 / 会话缺失时对外一律「0 库 0 篇」，绝不下发分库明细
        if (cfg.Paused || sessionMissing)
            return (port, 0, $"{cfg.OwnerName}的资料库", "", []);

        // v1.3.7 首选：由运行时直接给出「已按 enabled + EffectiveScope==Department 过滤」的分库明细。
        // 它比按 cfg.Libraries 现算更准（能带上各库真实篇数），且天然不含 LocalOnly / 已停用库。
        if (_getSharedLibraries is not null)
        {
            var sharedList = _getSharedLibraries() ?? [];
            var count = sharedList.Sum(x => Math.Max(0, x.DocCount));
            var names = sharedList
                .Select(x => string.IsNullOrWhiteSpace(x.Name) ? "我的资料库" : x.Name.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            return (port, Math.Max(0, count),
                names.FirstOrDefault() ?? $"{cfg.OwnerName}的资料库",
                string.Join(';', names), sharedList);
        }

        // 老构造（测试 / 未注入）：保持原有语义 —— 按配置算名字与总篇数
        var enabled = cfg.Libraries.Where(l => l.Enabled).ToList();
        var sharedLibraries = enabled.Where(l =>
        {
            var eff = PeerAuthService.GetEffectiveScope(cfg, l, forceLocalOnly: sessionMissing);
            return eff == ShareScope.Department;
        }).ToList();

        int legacyCount = 0;
        if (sharedLibraries.Count > 0)
        {
            legacyCount = _getSharedDocs is not null
                ? _getSharedDocs()
                : (sharedLibraries.Count == enabled.Count ? totalDocs : 0);
        }
        legacyCount = Math.Max(0, legacyCount);
        var legacyNames = sharedLibraries.Select(l => string.IsNullOrWhiteSpace(l.Name) ? "我的资料库" : l.Name.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // 单库时篇数即分库篇数；多库时分库篇数未知 —— 留空列表，让界面走「老客户端多库」回退分支（显示待升级）
        List<SharedLibraryInfo> legacyInfos = [];
        if (sharedLibraries.Count == 1)
        {
            var only = sharedLibraries[0];
            legacyInfos.Add(new SharedLibraryInfo(
                only.Id ?? "",
                string.IsNullOrWhiteSpace(only.Name) ? "我的资料库" : only.Name.Trim(),
                legacyCount));
        }
        return (port, legacyCount,
            legacyNames.FirstOrDefault() ?? $"{cfg.OwnerName}的资料库",
            string.Join(';', legacyNames), legacyInfos);
    }

    /// <summary>
    /// v1.3.7：解析中心 /register 通告里的分库明细数组（<c>shared_libraries</c> 或 camelCase）。
    /// 逐条容错：格式不对就跳过该条，任何情况下都不抛异常、不因一条坏数据丢掉整批。
    /// </summary>
    public static List<SharedLibraryInfo> ParseSharedLibraries(JsonElement root)
    {
        var list = new List<SharedLibraryInfo>();
        if (root.ValueKind != JsonValueKind.Object) return list;
        JsonElement arr;
        if (root.TryGetProperty("shared_libraries", out var snake) && snake.ValueKind == JsonValueKind.Array) arr = snake;
        else if (root.TryGetProperty("sharedLibraries", out var camel) && camel.ValueKind == JsonValueKind.Array) arr = camel;
        else return list;

        foreach (var item in arr.EnumerateArray())
        {
            if (list.Count >= 64) break;
            if (item.ValueKind != JsonValueKind.Object) continue;
            var id = item.TryGetProperty("id", out var idP) && idP.ValueKind == JsonValueKind.String ? (idP.GetString() ?? "").Trim() : "";
            var name = item.TryGetProperty("name", out var nmP) && nmP.ValueKind == JsonValueKind.String ? (nmP.GetString() ?? "").Trim() : "";
            if (name.Length == 0) continue;
            int docCount = 0;
            if (item.TryGetProperty("doc_count", out var dcP) && dcP.TryGetInt32(out var dcV)) docCount = dcV;
            else if (item.TryGetProperty("docCount", out var dcC) && dcC.TryGetInt32(out var dcW)) docCount = dcW;
            if (id.Length > 64) id = id[..64];
            if (name.Length > 60) name = name[..60];
            list.Add(new SharedLibraryInfo(id, name, Math.Max(0, docCount)));
        }
        return list;
    }

    public List<DiscoveredLibraryDto> GetDirectVisitorLibraries() =>
        TestLibraryOverride ?? DirectVisitorLibrariesCore();

    private List<DiscoveredLibraryDto> DirectVisitorLibrariesCore() =>
        _udpPeers.Values.Where(l => l.IsPublicAnnouncement && IsCurrentAnnouncement(l))
            .Select(l => l with { OwnerName = l.Ip, LibName = "同事知识库", DocCount = 0, Version = "", DirectOnly = true })
            .OrderBy(l => l.Ip, StringComparer.Ordinal)
            .ToList();

    /// <summary>
    /// 是否可作为联合检索 / 拉表的目标：
    /// - UDP 组播条目：有中心花名册时未验签的不参与（复审 E-2：伪造 beacon 不能收到库主的查询词）；
    /// - 中心（registry）条目：中心自己标了 verified=false（登记时没证明身份）的不参与（P0-1）。
    /// 没有任何中心条目（纯局域网模式）保持旧行为。
    /// </summary>
    public bool IsSearchTarget(DiscoveredLibraryDto library)
    {
        if (library.Source == "registry")
            return library.Verified;
        if (library.Source != "lan-udp" || library.Verified) return true;
        return (_getDeptPeers()?.Count ?? 0) == 0;
    }

    private bool IsCurrentAnnouncement(DiscoveredLibraryDto library) =>
        _fence.Current.IsAllowedToShare && !library.IsSelf && IsAllowedRemoteIp(library.Ip) &&
        DateTime.TryParse(library.LastSeen, out var lastSeen) && DateTime.Now - lastSeen <= UdpPeerExpiry;

    private bool IsAllowedRemoteIp(string ip)
    {
        var cfg = _getConfig();
        return _fence.Current.IsAllowedToShare && IPAddress.TryParse(ip, out var address) &&
               address.AddressFamily == AddressFamily.InterNetwork &&
               !NetworkUtils.IsLoopback(ip) && !address.Equals(IPAddress.Any) && !NetworkUtils.IsLoopbackOrLocal(ip) &&
               !NetworkUtils.IpMatchesCidrs(ip, cfg.Fence.DeniedCidrs) && NetworkUtils.IpMatchesCidrs(ip, cfg.Fence.AllowedIntranetCidrs);
    }

    private bool TryGetRemoteOrigin(string? value, out Uri origin)
    {
        if (Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" &&
            uri.Port is > 0 and < 65536 && uri.AbsolutePath == "/" &&
            string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment) &&
            IsAllowedRemoteIp(uri.Host))
        {
            origin = uri;
            return true;
        }

        origin = null!;
        return false;
    }

    /// <param name="extended">
    /// true = v2 签名（带 nonce + 目标 host:port，签名不能搬到别的库重放）；false = 旧格式（老服务端只认这个）。
    /// 对中心（/libraries）始终用旧格式：中心的版本在请求前不可知。
    /// </param>
    private HttpRequestMessage CreateRemoteReadRequest(Uri origin, string pathAndQuery, string? ownerName, bool extended = false)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, pathAndQuery));
        var target = $"{origin.Host}:{origin.Port}".ToLowerInvariant();
        foreach (var (name, value) in _identity.SignOutboundHeaders("GET", pathAndQuery, ownerName ?? "", extended ? target : null, null))
            request.Headers.TryAddWithoutValidation(name, value);
        return request;
    }

    /// <summary>
    /// 测试注入：指定「算作本机」的地址集合（默认取 NetworkUtils.GetLocalIps()）。
    /// 这样合一响应里「本机自己那条被跳过」的逻辑不依赖跑测试那台机器恰好有哪块网卡（第二批 P1-9）。
    /// </summary>
    public void SetLocalAddressesForTest(IReadOnlyCollection<string> addresses) => _localIpOverride = addresses;

    private IReadOnlyCollection<string> LocalAddresses() => _localIpOverride ?? NetworkUtils.GetLocalIps();

    /// <summary>一次中心载荷的合并结果。StructuralFailure = 不是 JSON / 根不是对象 / 没有 libraries 数组。</summary>
    public readonly record struct RegistryMergeResult(int Merged, int Skipped, int Total, bool StructuralFailure);

    private static bool TryReadBool(JsonElement el, out bool value)
    {
        value = false;
        switch (el.ValueKind)
        {
            case JsonValueKind.True:
            case JsonValueKind.False:
                value = el.ValueKind == JsonValueKind.True;
                return true;
            case JsonValueKind.Number:
                if (el.TryGetInt32(out var n)) { value = n != 0; return true; }
                return false;
            case JsonValueKind.String:
                return bool.TryParse(el.GetString(), out value);
            default:
                return false;
        }
    }

    private static bool TryGetInt(JsonElement item, string name, out int value)
    {
        value = 0;
        if (!item.TryGetProperty(name, out var el)) return false;
        if (el.ValueKind == JsonValueKind.Number) return el.TryGetInt32(out value);
        if (el.ValueKind == JsonValueKind.String) return int.TryParse(el.GetString(), out value);
        return false;
    }

    /// <summary>v1.3.7 测试钩子：直接驱动中心 /libraries 载荷的合并解析（不经过网络）。</summary>
    internal RegistryMergeResult MergeRegistryPayloadForTest(
        string json, string sourceTag, string selfIp, int selfPort,
        Dictionary<string, DiscoveredLibraryDto> target)
        => MergeRegistryPayload(json, sourceTag, selfIp, selfPort, target);

    private RegistryMergeResult MergeRegistryPayload(
        string json,
        string sourceTag,
        string selfIp,
        int selfPort,
        Dictionary<string, DiscoveredLibraryDto> target)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json); }
        catch (JsonException) { return new RegistryMergeResult(0, 0, 0, true); }
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("libraries", out var arr) || arr.ValueKind != JsonValueKind.Array)
                return new RegistryMergeResult(0, 0, 0, true);

            // 复审 E-6(c)：port/online/doc_count 等字段类型不符（如 "port":"8766"）时只跳过该条并计数，
            // 不抛异常、不丢整批。所有读取都用 TryGet…。
            int merged = 0, skipped = 0, total = 0;
            var localIps = LocalAddresses();
            foreach (var item in arr.EnumerateArray())
            {
                total++;
                if (item.ValueKind != JsonValueKind.Object) { skipped++; continue; }

                var ip = item.TryGetProperty("ip", out var ipP) && ipP.ValueKind == JsonValueKind.String ? ipP.GetString() ?? "" : "";
                if (!TryGetInt(item, "port", out var port) || port is <= 0 or >= 65536 || !IsAllowedRemoteIp(ip))
                {
                    skipped++;
                    continue;
                }
                bool isSelf = (ip == selfIp || localIps.Contains(ip)) && port == selfPort;
                if (isSelf) continue; // 本机已由 127.0.0.1 加入，避免自搜重复两遍

                bool hasOnline = item.TryGetProperty("online", out var onP);
                bool hasDocs = item.TryGetProperty("doc_count", out var dcP);
                if ((hasOnline && !TryReadBool(onP, out _)) || (hasDocs && !TryGetInt(item, "doc_count", out _)))
                {
                    skipped++;
                    continue;
                }
                bool online = !hasOnline || (TryReadBool(onP, out var on) && on);
                TryGetInt(item, "doc_count", out var docs);

                var key = $"{ip}:{port}";
                var name = item.TryGetProperty("name", out var nmP) && nmP.ValueKind == JsonValueKind.String ? nmP.GetString() ?? ip : ip;
                var libName = item.TryGetProperty("lib_name", out var lbP) && lbP.ValueKind == JsonValueKind.String ? lbP.GetString() : null;
                libName = string.IsNullOrWhiteSpace(libName) ? $"{name}的资料库" : libName!;
                var libNames = item.TryGetProperty("lib_names", out var lnP) && lnP.ValueKind == JsonValueKind.String ? lnP.GetString() ?? "" : "";
                // v1.3.7：中心可能下发分库明细；老中心没有这个字段 → 解析结果为 null（界面按单库回退）
                var sharedLibs = ParseSharedLibraries(item);
                IReadOnlyList<SharedLibraryInfo>? sharedLibsOrNull = sharedLibs.Count > 0 ? sharedLibs : null;
                var ver = item.TryGetProperty("version", out var vP) && vP.ValueKind == JsonValueKind.String ? vP.GetString() ?? "" : "";
                var dept = item.TryGetProperty("department", out var dpP) && dpP.ValueKind == JsonValueKind.String ? dpP.GetString() ?? "" : "";
                var scopeStr = item.TryGetProperty("scope", out var scP) && scP.ValueKind == JsonValueKind.String ? scP.GetString() ?? "" : "";
                var lastSeen = item.TryGetProperty("last_seen", out var lsP) && lsP.ValueKind == JsonValueKind.String ? lsP.GetString() ?? "" : "";
                var age = item.TryGetProperty("age_seconds", out var agP) && agP.TryGetDouble(out var dAge) ? dAge : 0;
                var scheme = "http";
                if (item.TryGetProperty("https", out var secure) && secure.ValueKind == JsonValueKind.True)
                    scheme = "https";
                else if (item.TryGetProperty("url", out var uP) && uP.ValueKind == JsonValueKind.String && TryGetRemoteOrigin(uP.GetString(), out var published) &&
                         published.Host == ip && published.Port == port)
                    scheme = published.Scheme;
                var url = new UriBuilder(scheme, ip, port).Uri.AbsoluteUri;
                // P0-1：中心标的 verified 决定这条能不能当检索目标。
                // 老中心不下来这个字段（或字段类型不对）→ 默认 true（兼容）；明确 false 才算未验证。
                bool verified = true;
                if (item.TryGetProperty("verified", out var verP))
                {
                    if (verP.ValueKind == JsonValueKind.False) verified = false;
                    else if (TryReadBool(verP, out var verB)) verified = verB;
                }

                // 同一个库可能被主中心与备用/协同中心重复返回。
                // 必须保留「更新鲜」的那条，否则备用中心的陈旧快照会把主中心的新鲜数据整条盖掉，
                // 表现为：库明明在线却在工作台里显示离线（连带版本号回退、lastSeen 倒退），人员名单里直接看不到人。
                if (target.TryGetValue(key, out var existing))
                {
                    bool keepExisting =
                        // 在线状态绝不回退为离线
                        (existing.Online && !online) ||
                        // 同在线状态时比较数据新鲜度（age 越小越新），相等则保留已有
                        (existing.Online == online && existing.AgeSeconds > 0 && existing.AgeSeconds <= age);
                    if (keepExisting) continue;
                }

                target[key] = new DiscoveredLibraryDto(key, name, libName, ip, port, docs, ver, lastSeen, age, online, url, sourceTag, false,
                    Department: dept, Scope: scopeStr, Verified: verified, LibNames: libNames, SharedLibraries: sharedLibsOrNull);
                merged++;
            }
            return new RegistryMergeResult(merged, skipped, total, false);
        }
    }

    private async Task<bool> ProbeHealthAsync(string baseUrl, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(1200));
            if (!TryGetRemoteOrigin(baseUrl, out var origin)) return false;
            using var request = CreateRemoteReadRequest(origin, "/api/health", _getConfig().OwnerName);
            // 健康探测打的是同事库/备用中心，不是本机登记中心：用不带中心证书指纹的客户端（P1-2）
            using var resp = await GetPeerHttp().SendAsync(request, cts.Token);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public async Task<FederatedSearchResponse> SearchAcrossLibrariesAsync(
        DiscoveredLibraryDto currentNode,
        IReadOnlyList<(LibraryProfile Profile, LibraryIndex Index)> readableLibraries,
        bool isOwner,
        string query,
        IReadOnlyCollection<string>? filterLibKeys = null,
        string? extFilter = null,
        int perLibLimit = 10,
        int take = 30,
        bool strictAnd = false,
        CancellationToken ct = default,
        TimeSpan? overallBudget = null,   // 仅供测试缩短总预算；正式调用不传
        bool pathIsolation = false,       // 第二批 P1-9：普通成员查同事库 → 路径/raw_path 只留纯文件名
        string field = LibraryIndex.SearchFieldAll,          // v1.3.2 #2：all | title
        IReadOnlyCollection<string>? retryTargets = null,    // v1.3.2 #11：「仅补查超时库」的目标
        bool originalBroadcast = false,                      // v1.3.2 #11：原查询是泛搜 → 补查也不得按点名记审计
        bool departmentScope = false, bool excludeSelf = false)
    {
        var sw = Stopwatch.StartNew();
        var fieldMode = LibraryIndex.NormalizeSearchField(field);
        bool titleOnly = fieldMode == LibraryIndex.SearchFieldTitle;
        var filters = filterLibKeys?.ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
        // v1.3.2 #11：补查目标（LibKey / 公开 LibKey / 库主姓名 均可）+ 强制只查目标。
        var retrySet = retryTargets?.ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
        bool isRetry = retrySet.Count > 0;
        static string BaseOwner(string? raw)
        {
            var s = (raw ?? "").Trim();
            int idx = s.IndexOfAny(['(', '（']);
            return idx > 0 ? s[..idx].Trim() : s;
        }
        bool MatchesNode(DiscoveredLibraryDto l) =>
            filters.Count == 0 ||
            filters.Contains(l.Key) ||
            filters.Contains(PeerAuthService.MakePublicLibKey(l.Key)) ||
            filters.Contains(l.OwnerName) ||
            filters.Contains(BaseOwner(l.OwnerName));
        bool MatchesRetry(DiscoveredLibraryDto l) =>
            !isRetry ||
            retrySet.Contains(l.Key) ||
            retrySet.Contains(PeerAuthService.MakePublicLibKey(l.Key)) ||
            retrySet.Contains(l.OwnerName) ||
            retrySet.Contains(BaseOwner(l.OwnerName));
        bool crossLibraryPaused = isOwner && CurrentSharingHealth.CrossLibraryPaused;
        var remoteLibraries = isOwner && !crossLibraryPaused
            ? await GetAccessibleLibrariesAsync(includeSelf: false, ct)
            : (crossLibraryPaused ? [] : TestLibraryOverride ?? []);
        // GetAccessibleLibrariesAsync 可能刚从中心同步到最新 paused 状态，再复核一次
        if (isOwner && CurrentSharingHealth.CrossLibraryPaused)
        {
            crossLibraryPaused = true;
            remoteLibraries = [];
        }
        // 有中心花名册时，未验签的 UDP 条目不作为检索目标（复审 E-2）
        var targets = remoteLibraries.Where(l => l.Online && MatchesNode(l) && MatchesRetry(l) && IsSearchTarget(l)).ToList();

        var cfg = _getConfig();
        var bag = new ConcurrentBag<(DiscoveredLibraryDto Lib, bool Ok, bool Fallback, string Error, List<FederatedHitDto> Hits)>();
        // 未声明 title_mode_supported 的旧节点（被本机按标题二次过滤过的）
        var titleFallbackLibs = new ConcurrentBag<string>();
        var localLibraries = (MatchesNode(currentNode) || filters.Contains("self"))
            ? readableLibraries
            : readableLibraries.Where(l => filters.Contains(l.Profile.Id) || filters.Contains(l.Profile.Name)).ToList();
        // 补查轮只重查超时到的远端库，不重跑本机库（本机结果首轮已经拿到了）。
        if (isRetry || excludeSelf) localLibraries = [];
        if (localLibraries.Count > 0)
        {
            var showPrefix = readableLibraries.Count > 1;
            bool localFallback = false;
            var rows = localLibraries.SelectMany(l =>
            {
                var r = l.Index.Search(query, "", perLibLimit, isOwner, extFilter, strictAnd: strictAnd, field: fieldMode, ct: ct);
                if (r.FellBack) localFallback = true;
                return r.Results.Select(hit => (l.Profile, l.Index, Hit: hit));
            }).OrderBy(x => x.Hit.Score).Take(perLibLimit).ToList();
            var bestScore = GetBestScore(rows.Select(x => x.Hit.Score));
            var localHits = rows.Select(x => new FederatedHitDto(
                currentNode.OwnerName, x.Profile.Name, currentNode.Url, currentNode.DocCount, x.Hit.Title,
                showPrefix ? $"{x.Profile.Name}/{x.Hit.Path}" : x.Hit.Path, x.Hit.Ext, x.Hit.Snippet, x.Hit.Snippets,
                x.Hit.TableCount, x.Hit.Score, NormalizeScore(x.Hit.Score, bestScore), [],
                currentNode.Key, x.Profile.Id, pathIsolation ? null : x.Hit.Path, IsSelf: true,
                // P1-3：doc_ref 用本库独立密钥的 HMAC（同路径跨库不再同句柄）
                DocRef: x.Index.MakeDocRef(x.Hit.Path))).ToList();
            bag.Add((currentNode, true, localFallback, "", localHits));
        }

        var parsedTerms = LibraryIndex.ParseSearchQuery(query);
        // 复审 E-6(d)：整体预算封顶。一个「活着但慢」的库能把单库超时拉到 2.2s，Parallel.ForEachAsync 又要等全部目标，
        // 每次联合检索都被拖慢；超过总预算的目标直接按「未响应」处理，先返回已到结果。
        var requestId = Guid.NewGuid().ToString("N");
        var traces = new ConcurrentBag<SearchTrace>();
        var queueClock = Stopwatch.StartNew();
        PeerSearchAttempt NewAttempt(DiscoveredLibraryDto lib) => new(requestId, "desktop",
            PeerAuthService.MakePublicLibKey(lib.Key), (int)queueClock.ElapsedMilliseconds);
        using var overallCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        overallCts.CancelAfter(overallBudget ?? OverallSearchBudget);
        // 总预算到点时 Parallel.ForEachAsync 自己会抛 OperationCanceledException——此前没人接，
        // 一次联合检索里只要目标多到排到预算之外，整次检索就报错、连已经回来的结果也一起丢了（复审 R2）。
        // FanOutWithinBudgetAsync：预算到点不再抛，没轮到的目标交给 skipped 记一条原因。
        await FanOutWithinBudgetAsync(targets, overallCts.Token, ct,
            message => NoteRemoteError(message),
            lib =>
            {
                traces.Add(NewAttempt(lib).Finish("queue_timeout"));
                bag.Add((lib, false, false, "总时间预算用完，本次未查询", []));
            },
            async (lib, token) =>
            {
                var itemSw = Stopwatch.StartNew();
                var attempt = NewAttempt(lib);
                if (!TryGetRemoteOrigin(lib.Url, out var origin))
                {
                    traces.Add(attempt.Finish("invalid_target"));
                    bag.Add((lib, false, false, "地址不可用", []));
                    return;
                }
                var strictParam = strictAnd ? "&strict=1" : "";
                // v1.3.1 P1-9b：工作台显式点名（filters 非空，如只选了某同事或某库）时，
                // 向目标库 /api/search 传 &lib=<目标库能解析的选择器>（库主姓名；lib_key 目标库无法反解），
                // 目标库据此按「点名我的库」落审计；泛搜（filters 空）不传，保持广播语义。
                string libSelectorParam = filters.Count > 0 ? BaseOwner(lib.OwnerName) : "";
                // v1.3.2 #11：「仅补查超时库」时，若原查询是泛搜（filters 为空），补查也绝不得变成点名查询——
                // 否则库主审计里会把一次泛搜补查记成「有人点名只搜我的库」，隐私口径就错了。
                if (isRetry && originalBroadcast) libSelectorParam = "";
                // v1.3.2 #2：向下游远端库透传 field=title（旧节点忽略未知参数，行为等价于全文 → 由本机二次过滤）。
                var fieldParam = titleOnly ? "&field=title" : "";
                var pathAndQuery = $"/api/search?q={Uri.EscapeDataString(query)}&limit={perLibLimit}&name={Uri.EscapeDataString(cfg.OwnerName ?? "")}&ext={Uri.EscapeDataString(extFilter ?? "")}{strictParam}{fieldParam}" +
                                   (libSelectorParam.Length == 0 ? "" : $"&lib={Uri.EscapeDataString(libSelectorParam)}");
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                // v1.3.9：按文档量区分超大库下限；用户显式「仅补查超时库」时直接给满单库上限，避免二次超时。
                var timeLimit = isRetry
                    ? TimeSpan.FromMilliseconds(LatencyBook.MaxMs)
                    : _latency.GetTimeoutFor(lib.Url, lib.DocCount);
                timeoutCts.CancelAfter(timeLimit);

                try
                {
                    // 对端版本 ≥ 1.2.26 用 v2 签名（绑定目标主机，搬到别的库验不过）；老对端只认旧格式
                    var remaining = (overallBudget ?? OverallSearchBudget) - queueClock.Elapsed;
                    using var resp = await attempt.SendAsync(GetPeerHttp(),
                        () => CreateRemoteReadRequest(origin, pathAndQuery, cfg.OwnerName, PeerSupportsV2Signature(lib.Version)),
                        remaining < timeLimit ? remaining : timeLimit, timeoutCts.Token, !isRetry);
                    var body = await resp.Content.ReadAsStringAsync(timeoutCts.Token);
                    itemSw.Stop();

                    if (!resp.IsSuccessStatusCode)
                    {
                        traces.Add(attempt.Finish(PeerSearchAttempt.Classify((int)resp.StatusCode)));
                        // 复审 E-6(a) 保留：不回显具体状态码（端口探测 oracle）；但 1.2.27 起给出粗粒度原因——
                        // 1.2.26 把所有失败都写成「未响应」，现网排查时谁也说不清是超时还是被拒。
                        bag.Add((lib, false, false, DescribeRemoteFailure(resp.StatusCode, null), []));
                        NoteRemoteError($"search {lib.OwnerName} {lib.Url} → HTTP {(int)resp.StatusCode}");
                        return;
                    }

                    using var doc = JsonDocument.Parse(body);
                    if (!doc.RootElement.TryGetProperty("results", out var resultsArray) || resultsArray.ValueKind != JsonValueKind.Array)
                        throw new JsonException("Invalid results");
                    bool remoteFallback = doc.RootElement.TryGetProperty("fallback", out var fbP) && fbP.ValueKind == JsonValueKind.True;
                    if (strictAnd && remoteFallback)
                    {
                        // 兼容旧版节点（未支持 strict=1）：若旧版自行降级 OR 且精确多词未同时出现则过滤掉，保持严格精确体验
                        traces.Add(attempt.Finish("", 0));
                        _latency.Record(lib.Url, itemSw.Elapsed.TotalMilliseconds, ok: true);
                        bag.Add((lib, true, false, "", []));
                        return;
                    }

                    // v1.3.2 #2【新老节点混跑】现网仍有 v1.2.x 节点：它们不认识 field=title，会按全文返回。
                    // 此时必须由本机按标题二次过滤，绝不能把纯正文命中的文档当作「标题命中」混进结果。
                    bool remoteDeclaresTitle = doc.RootElement.TryGetProperty("title_mode_supported", out var tmsP) && tmsP.ValueKind == JsonValueKind.True;
                    bool needClientTitleFilter = titleOnly && !remoteDeclaresTitle;
                    if (needClientTitleFilter) titleFallbackLibs.Add($"{lib.OwnerName}（{lib.LibName}）");

                    var list = new List<FederatedHitDto>();
                    if (doc.RootElement.TryGetProperty("results", out var resArr) && resArr.ValueKind == JsonValueKind.Array)
                    {
                        var rawItems = resArr.EnumerateArray().ToList();
                        var bestScore = GetBestScore(rawItems.Select(x => x.TryGetProperty("score", out var s) && s.TryGetDouble(out var value) ? value : -1.0));

                        foreach (var row in rawItems)
                        {
                            var ext = row.TryGetProperty("ext", out var eP) ? eP.GetString() ?? "" : "";
                            if (!string.IsNullOrWhiteSpace(extFilter) && !ext.TrimStart('.').Equals(extFilter.Trim().TrimStart('.'), StringComparison.OrdinalIgnoreCase))
                                continue;

                            var title = row.TryGetProperty("title", out var tP) ? tP.GetString() ?? "" : "";
                            var relPath = row.TryGetProperty("path", out var pP) ? pP.GetString() ?? "" : "";
                            // 第二批 P1-9：库端给的是不透明句柄 → 用它；老库没给 → 用「库标识 + 路径」自己推一个稳定值，
                            // 不把同事的内网 URL 或真实目录拼进句柄（否则脱敏就白做了）
                            var docRef = row.TryGetProperty("doc_ref", out var drP) && drP.ValueKind == JsonValueKind.String
                                ? (drP.GetString() ?? "").Trim()
                                : "";
                            if (docRef.Length == 0)
                                docRef = PeerAuthService.MakePublicDocRef(lib.Key, row.TryGetProperty("raw_path", out var rpP) ? rpP.GetString() ?? relPath : relPath);
                            var score = row.TryGetProperty("score", out var sP) && sP.TryGetDouble(out var sv) ? sv : -1.0;
                            var snippets = new List<string>();
                            if (row.TryGetProperty("snippets", out var snArr) && snArr.ValueKind == JsonValueKind.Array)
                                snippets.AddRange(snArr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0));
                            var singleSnippet = row.TryGetProperty("snippet", out var snP) ? snP.GetString() ?? "" : "";
                            if (snippets.Count == 0 && !string.IsNullOrEmpty(singleSnippet))
                                snippets.Add(singleSnippet);

                            if (parsedTerms.ExcludeTerms.Count > 0)
                            {
                                // v1.3.4 #6：仅标题模式下排除词**只看标题**——绝不匹配 relPath / singleSnippet / snippets，
                                // 否则正文或路径里出现排除词的文档会被标题检索误杀（与库端 title 口径不一致）。
                                var excludeHaystack = titleOnly
                                    ? title
                                    : $"{title}\n{relPath}\n{singleSnippet}\n{string.Join("\n", snippets)}";
                                if (parsedTerms.ExcludeTerms.Any(ex => excludeHaystack.Contains(ex, StringComparison.OrdinalIgnoreCase)))
                                    continue;
                            }
                            // v1.3.2 #2：旧节点没实现仅标题 → 本机按 include/exclude 词校验 title（只看标题，不看路径/正文）。
                            if (needClientTitleFilter && !TitleSatisfiesQuery(title, parsedTerms))
                                continue;
                            int tableCount = row.TryGetProperty("table_count", out var tcP) && tcP.TryGetInt32(out var tcv) ? tcv : -1;

                            list.Add(new FederatedHitDto(
                                lib.OwnerName,
                                lib.LibName,
                                lib.Url,
                                lib.DocCount,
                                title,
                                pathIsolation ? PeerAuthService.PureFileName(relPath) : relPath,
                                ext,
                                singleSnippet,
                                snippets,
                                tableCount,
                                score,
                                NormalizeScore(score, bestScore),
                                [],
                                lib.Key,
                                row.TryGetProperty("lib_id", out var libId) ? libId.GetString() : null,
                                pathIsolation ? null : (row.TryGetProperty("raw_path", out var rawPath) ? rawPath.GetString() : null),
                                IsSelf: false,
                                DocRef: docRef));
                        }
                    }
                    traces.Add(attempt.Finish("", list.Count));
                    _latency.Record(lib.Url, itemSw.Elapsed.TotalMilliseconds, ok: true);
                    bag.Add((lib, true, remoteFallback, "", list));
                }
                catch (Exception ex)
                {
                    itemSw.Stop();
                    // 是用户主动取消（点了停止 / 关了页面）：在途请求的取消异常不算这个库超时，也不记它的延迟
                    if (ct.IsCancellationRequested) throw;
                    // 是总预算先到点，不是这个库自己慢：不算它超时（否则下次给它的预算会被压小），原因也照实写
                    if (ex is OperationCanceledException && overallCts.IsCancellationRequested && !ct.IsCancellationRequested)
                    {
                        traces.Add(attempt.Finish("timeout"));
                        bag.Add((lib, false, false, "总时间预算用完，未等到结果", []));
                        return;
                    }
                    // v1.3.2 #11：修正取消归类——只有「确实是本库的超时令牌自己触发的」才算「响应超时」。
                    // 以前任何 OperationCanceledException 都归成「响应超时」（包括传输层 HttpClient 自己的超时、
                    // 清理阶段的取消），事后看日志根本分不清到底是谁慢。
                    bool ownTimeout = ex is OperationCanceledException &&
                                      timeoutCts.IsCancellationRequested &&
                                      !overallCts.IsCancellationRequested &&
                                      !ct.IsCancellationRequested;
                    bool connectFailed = ex is HttpRequestException;
                    traces.Add(attempt.Finish(ex is OperationCanceledException ? "timeout" :
                        connectFailed ? "connection" : "invalid_response"));
                    if (connectFailed || ownTimeout)
                        _latency.Record(lib.Url, itemSw.Elapsed.TotalMilliseconds, ok: false, connectFailed);
                    bag.Add((lib, false, false,
                        ownTimeout ? "响应超时" : DescribeRemoteFailure(null, ex), []));
                    NoteRemoteError($"search {lib.OwnerName} {lib.Url} → {(ownTimeout ? "own-timeout" : ex is OperationCanceledException ? "cancel(other)" : ex.GetType().Name + ": " + ex.Message)}");
                }
            });
        var allHits = bag.Where(x => x.Ok).SelectMany(x => x.Hits)
            .OrderByDescending(x => x.NormalizedRank)
            .ThenBy(x => x.LibOwner, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // 跨库重复文档折叠：只有「同一篇文档被多个库收录」才合并。
        // 复审第四轮「挂载和联合检索界面」项：原来只比 标题+扩展名+文件名，
        // 会把不同项目里的同名文件（例如各项目都有的「第4章.md」）压成一条，丢掉来源。
        // 现在要求「相对路径（去掉库名前缀后）也一致」才算同一篇。
        // 折叠键必须保留目录分隔符，否则 ab/c/draft.md 与 a/bc/draft.md 会被归一成同一个键
        //（复审第五轮 #3：NormText 用 [\W_]+ 会把 / 一起删掉）。
        // 这里改用「扩展名 + 原样相对路径（小写、仅统一分隔符）」，宁可少折叠也不合并错。
        static string FoldKeyPath(string? raw)
            => (raw ?? "").Replace(Path.DirectorySeparatorChar, '/').Replace('\\', '/').Trim().TrimStart('/').ToLowerInvariant();

        var deduped = new List<FederatedHitDto>();
        var seen = new Dictionary<string, (int Index, List<string> Locations)>(StringComparer.OrdinalIgnoreCase);
        foreach (var hit in allHits)
        {
            var foldedPath = FoldKeyPath(hit.Path);
            // 折叠键带上「库标识」：两个库各自都有 reports/draft.md 时，
            // 内容可能完全不同，不能合并成一条（复审第六轮 #3）。
            // 真正「同一库被重复收录」的情况已经在上游按 key 去重，这里不再跨库合并。
            var libTag = (hit.LibKey ?? "") + "|" + (hit.LibId ?? "");
            var docKey = foldedPath.Length > 0
                ? $"{libTag}|{NormText(hit.Ext)}|{foldedPath}"
                : $"{libTag}|{NormText(hit.Title)}|{NormText(hit.Ext)}|{FoldKeyPath(Path.GetFileName(hit.Path ?? ""))}";
            // P3-10：FederatedHitSource 的 LibKey / Path 是不可空参数，而上游 DTO 允许空——
            // 在入口处就归一化（空值转空串），别把「可能为 null」带到跨库合并与导出路径上。
            var src = new FederatedHitSource(hit.LibOwner ?? "", hit.LibName ?? "", hit.LibKey ?? "", hit.LibId,
                hit.Path ?? "", hit.RawPath, hit.TableCount, hit.DocRef);
            if (!seen.TryGetValue(docKey, out var entry))
            {
                var locs = new List<string> { $"{hit.LibOwner}:{hit.Path}" };
                seen[docKey] = (deduped.Count, locs);
                deduped.Add(hit with { DuplicateLocations = locs, DuplicateSources = [src] });
            }
            else
            {
                entry.Locations.Add($"{hit.LibOwner}:{hit.Path}");
                var idx = entry.Index;
                var existing = deduped[idx];
                var sources = (existing.DuplicateSources ?? []).ToList();
                sources.Add(src);
                deduped[idx] = existing with { DuplicateLocations = entry.Locations.ToList(), DuplicateSources = sources };
            }
        }

        var unreachable = bag.Where(x => !x.Ok).Select(x => $"{x.Lib.OwnerName}（{x.Error}）").ToList();
        bool anyFallback = bag.Any(x => x.Ok && x.Fallback);
        // v1.3.2 #11：「仅补查超时库」的目标清单——只列真正因单库预算/未响应而失败的库，
        // 用户主动拒绝（401/403）、返回内容无法解析的不算「超时」，补查也不会变好。
        // LibKey 一律用公开脱敏形式：非管理员同样不得通过它推出同事内网 IP。
        // v1.3.4 #4：整体预算耗尽导致的「未查询/未等到结果」同样属于「可以补查一次」——以前它们不进清单，
        // 用户看到「已检索 x/y」却没有任何补查入口。
        var timedOut = bag
            .Where(x => !x.Ok && !string.IsNullOrWhiteSpace(x.Error))
            .Where(x => x.Error.Contains("超时", StringComparison.Ordinal)
                        || x.Error.Contains("未响应", StringComparison.Ordinal)
                        || x.Error.Contains("总时间预算用完", StringComparison.Ordinal))
            .Select(x => new FederatedTimedOutTarget(
                x.Lib.OwnerName ?? "",
                x.Lib.LibName ?? "",
                PeerAuthService.MakePublicLibKey(x.Lib.Key)))
            .GroupBy(x => x.LibKey, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
        var titleUnsupported = titleFallbackLibs.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // v1.3.4 #4：本轮真正应答的远端库（脱敏 LibKey）——前端补查合并时据此精确移除 unreachable 条目
        var answeredKeys = bag
            .Where(x => x.Ok)
            .Select(x => PeerAuthService.MakePublicLibKey(x.Lib.Key))
            .Where(k => !string.IsNullOrWhiteSpace(k))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        sw.Stop();
        return new FederatedSearchResponse(
            query,
            targets.Count + (localLibraries.Count > 0 ? 1 : 0),
            bag.Count(x => x.Ok),
            deduped.Take(take).ToList(),
            unreachable,
            Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            anyFallback,
            fieldMode,
            titleUnsupported,
            timedOut,
            answeredKeys,
            departmentScope ? "department" : "all",
            requestId, traces.Select(t => t.Failure).OfType<SearchFailure>().ToList(),
            CrossLibraryPaused: crossLibraryPaused,
            SharingHealth: crossLibraryPaused ? CurrentSharingHealth : null)
        { Traces = traces.ToArray() };
    }

    /// <summary>
    /// v1.3.2 #2：老节点不认 field=title 时，由本机按标题二次校验。
    /// 语义与库端一致：require 词须全部出现在 title 中（忽略大小写），exclude 词一律不得出现。
    /// 只看 title——绝不把路径或正文当成「标题命中」。
    /// </summary>
    public static bool TitleSatisfiesQuery(string? title, LibraryIndex.ParsedSearchQuery terms)
    {
        var t = title ?? "";
        if (terms.ExcludeTerms.Any(ex => !string.IsNullOrEmpty(ex) && t.Contains(ex, StringComparison.OrdinalIgnoreCase)))
            return false;
        if (terms.IncludeTerms.Count == 0) return false;
        return terms.IncludeTerms.All(inc => !string.IsNullOrEmpty(inc) && t.Contains(inc, StringComparison.OrdinalIgnoreCase));
    }

    private static double GetBestScore(IEnumerable<double> scores) => scores.Where(x => x < 0).DefaultIfEmpty(-1).Min();

    /// <summary>联合检索对外统一的失败文案（兼容旧引用）。</summary>
    public const string UnreachableLabel = "未响应";

    /// <summary>
    /// 联合检索失败的粗粒度原因（给使用者看；具体状态码与异常只进内部日志 RecentRemoteErrors，不对外回显）。
    /// 1.2.26 一律显示「未响应」，现网排查「为什么只有这个库未响应」时无从判断。
    /// </summary>
    /// <summary>
    /// 并发执行一组任务，带一个「总预算」。预算到点时 Parallel.ForEachAsync 会抛 OperationCanceledException，
    /// 这里接住：已经跑完的结果由调用方在 body 里自己收集，没轮到的目标交给 <paramref name="skipped"/>。
    /// 用户主动停止（<paramref name="userToken"/> 取消）照常向上抛。
    /// 返回 true = 全部执行完；false = 总预算先到点。
    /// </summary>
    public static async Task<bool> FanOutWithinBudgetAsync<T>(
        IReadOnlyList<T> items,
        CancellationToken budgetToken,
        CancellationToken userToken,
        Action<string> message,
        Action<T> skipped,
        Func<T, CancellationToken, Task> body,
        int maxDegreeOfParallelism = 32)
    {
        var started = new ConcurrentDictionary<int, byte>();
        try
        {
            await Parallel.ForEachAsync(
                Enumerable.Range(0, items.Count),
                new ParallelOptions { MaxDegreeOfParallelism = maxDegreeOfParallelism, CancellationToken = budgetToken },
                async (index, token) =>
                {
                    started[index] = 1;
                    await body(items[index], token);
                });
            return true;
        }
        catch (OperationCanceledException) when (budgetToken.IsCancellationRequested && !userToken.IsCancellationRequested)
        {
            message("overall budget exhausted before every target was tried; returning partial results");
            for (int i = 0; i < items.Count; i++)
            {
                if (!started.ContainsKey(i)) skipped(items[i]);
            }
            return false;
        }
    }

    public static string DescribeRemoteFailure(System.Net.HttpStatusCode? status, Exception? ex)
    {
        if (status is not null)
        {
            if (status == HttpStatusCode.Unauthorized) return "拒绝访问（查询身份验证未通过）";
            if (status == HttpStatusCode.Forbidden) return "拒绝访问（权限不足）";
            if (status == HttpStatusCode.TooManyRequests) return "请求频繁";
            return "对方报错";
        }
        if (ex is OperationCanceledException) return "响应超时";
        if (ex is HttpRequestException) return "连接不上";
        if (ex is System.Text.Json.JsonException) return "返回内容无法解析";
        return "未响应";
    }

    /// <summary>
    /// v1.3.9：单库预算上限 7.5 s（见 LatencyBook.MaxMs），整体预算 9 s——两者必须配套，
    /// 否则总预算先到点时超大库冷查询会被记成「总预算用完」，用户看到的仍是一片未响应。
    /// 对端 HttpClient 超时 12 s 再给一层余量（见 GetPeerHttp）。
    /// </summary>
    public static readonly TimeSpan OverallSearchBudget = TimeSpan.FromSeconds(9);

    private static double NormalizeScore(double score, double bestScore) => Math.Round(score < 0 ? Math.Clamp(score / bestScore, 0.05, 1.0) : 0.5, 4);

    public async Task<JsonElement?> FetchRemoteTablesAsync(string selector, string docPath, string? libraryId, CancellationToken ct = default,
        string? docRef = null)
    {
        var libraries = await GetAccessibleLibrariesAsync(includeSelf: false, ct);
        // 未验签的 UDP 条目不拉表（复审 E-2：伪造库不能回灌表格内容）
        var library = libraries.FirstOrDefault(l =>
            IsSearchTarget(l) &&
            (string.Equals(l.Key, selector, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(PeerAuthService.MakePublicLibKey(l.Key), selector, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(l.Url.TrimEnd('/'), selector.TrimEnd('/'), StringComparison.OrdinalIgnoreCase)));
        if (library is null || !TryGetRemoteOrigin(library.Url, out var origin)) return null;
        var cfg = _getConfig();
        // 第二批 P1-9：优先用不透明句柄取表（同事库收到后自己反查路径，不再需要把目录传给中心/本机）
        var cleanRef = (docRef ?? "").Trim();
        var pathAndQuery = cleanRef.Length > 0
            ? $"/api/tables?doc_ref={Uri.EscapeDataString(cleanRef)}&name={Uri.EscapeDataString(cfg.OwnerName ?? "")}"
            : $"/api/tables?path={Uri.EscapeDataString(docPath)}&name={Uri.EscapeDataString(cfg.OwnerName ?? "")}";
        if (!string.IsNullOrWhiteSpace(libraryId)) pathAndQuery += $"&lib={Uri.EscapeDataString(libraryId)}";
        using var req = CreateRemoteReadRequest(origin, pathAndQuery, cfg.OwnerName, PeerSupportsV2Signature(library.Version));

        try
        {
            // 同上：这是同事库的表格接口，不走中心指纹
            using var resp = await GetPeerHttp().SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) return null;
            var result = JsonSerializer.Deserialize<RemoteTablesPayload>(await resp.Content.ReadAsStringAsync(ct), WebJson);
            if (result?.Tables is null) return null;
            var tables = result.Tables.Where(t => t is not null && (t.Markdown is not null || t.Text is not null))
                .Select(t => new TableBlockDto(t.Index, t.Kind ?? "text", t.Context ?? "", t.Markdown ?? t.Text!, t.Truncated)).ToList();
            return JsonSerializer.SerializeToElement(new RemoteTableResult(docPath, tables.Count, tables), WebJson);
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException || ex is OperationCanceledException && !ct.IsCancellationRequested)
        {
            return null;
        }
    }

    private static string NormText(string s) => NormKeyRegex.Replace((s ?? "").ToLowerInvariant(), "");

    public void Dispose()
    {
        _cts.Cancel();
        try { _peerHttp?.Dispose(); } catch { }
        try { _udpListener?.Close(); } catch { }
        GetHttp().Dispose();
    }
}
