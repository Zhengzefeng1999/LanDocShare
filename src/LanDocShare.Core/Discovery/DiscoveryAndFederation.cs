using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;

namespace LanDocShare.Core.Discovery;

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
    string Scope = "");

/// <summary>折叠后保留的单个来源，带自己的库标识与路径，便于逐个打开表格。</summary>
public sealed record FederatedHitSource(string LibOwner, string LibName, string LibKey, string? LibId, string Path, string? RawPath, int TableCount);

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
    IReadOnlyList<FederatedHitSource>? DuplicateSources = null);

public sealed record FederatedSearchResponse(
    string Query,
    int LibrariesQueried,
    int LibrariesAnswered,
    IReadOnlyList<FederatedHitDto> Results,
    IReadOnlyList<string> UnreachableLibraries,
    double ElapsedMs,
    bool AnyFallback = false);

/// <summary>
/// 自适应库延迟簿：睡着/关机的同事库预算自动降到 600ms，不拖慢全院联合检索
/// </summary>
public sealed class LatencyBook
{
    private readonly ConcurrentDictionary<string, (double EwmaMs, int Strikes, long LastFailUnix)> _stats = new();

    public TimeSpan GetTimeoutFor(string url)
    {
        if (!_stats.TryGetValue(url, out var entry))
            return TimeSpan.FromMilliseconds(1200);

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (entry.Strikes > 0)
        {
            if (now - entry.LastFailUnix >= 600) return TimeSpan.FromMilliseconds(1200);
            var ms = Math.Max(600.0, 1200.0 / Math.Pow(2, entry.Strikes));
            return TimeSpan.FromMilliseconds(ms);
        }

        if (entry.EwmaMs > 0)
            return TimeSpan.FromMilliseconds(Math.Clamp(entry.EwmaMs * 3.0, 600.0, 2200.0));

        return TimeSpan.FromMilliseconds(1200);
    }

    public void Record(string url, double elapsedMs, bool ok)
    {
        _stats.AddOrUpdate(
            url,
            _ => ok ? (elapsedMs, 0, 0) : (0, 1, DateTimeOffset.UtcNow.ToUnixTimeSeconds()),
            (_, prev) => ok
                ? (prev.EwmaMs <= 0 ? elapsedMs : prev.EwmaMs * 0.7 + elapsedMs * 0.3, 0, 0)
                : (prev.EwmaMs, prev.Strikes + 1, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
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
    private sealed record RemoteTablePayload(int Index, string? Kind, string? Context, string? Markdown, string? Text, bool Truncated);
    private sealed record RemoteTablesPayload(List<RemoteTablePayload> Tables);
    private sealed record RemoteTableResult(string Path, int Count, List<TableBlockDto> Tables);

    private readonly Func<WorkspaceConfig> _getConfig;
    private readonly IntranetFenceService _fence;
    private readonly NodeIdentityStore _identity;
    private readonly Func<(int Port, int TotalDocs, string PrimaryLibName)> _getSelfState;
    private readonly Func<int>? _getSharedDocs;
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
    private readonly ConcurrentDictionary<string, (string LibName, int DocCount, string Version, bool Online, DateTime FetchedAt)> _remoteHealthCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _cts = new();
    private UdpClient? _udpListener;

    public string LastRegistryStatus { get; private set; } = "未配置";
    public string LatestPublishedVersion { get; private set; } = "";
    public event Action<long>? HubRosterVersionObserved;
    public event Action<string, string, long, IReadOnlyList<string>, string, string>? HubUpdateObserved;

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
        Func<int>? getSharedDocs = null)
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
            var fresh = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5), maxConnectionsPerServer: 32,
                allowAutoRedirect: false, pinnedCertSha256: pinned);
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
                _peerHttp = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5),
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
            var (port, publicDocs, publicName) = GetPublicAnnouncement(cfg, isAdmin);
            var allowPeopleDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var sourcePeers = effectiveScope == ShareScope.Department ? _getDeptPeers() : Array.Empty<AuthorizedPeer>();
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
            if (effectiveScope == ShareScope.Department &&
                allowPeopleDict.Count == 0 && !string.IsNullOrWhiteSpace(_fence.Current.ActiveIp))
            {
                // 白名单为空时写入占位键，防止旧版 v0.2.x 登记中心把空 allow_people 误判为全院公开，同时绝不抢占库主同名键
                allowPeopleDict["__self_only__"] = _fence.Current.ActiveIp;
            }

            var allowCidrs = cfg.Paused || effectiveScope == ShareScope.LocalOnly
                ? new List<string>()
                : cfg.Fence.AllowedIntranetCidrs;

            var payloadJson = JsonSerializer.Serialize(new
            {
                name = cfg.OwnerName,
                department = cfg.Department ?? "",
                scope = effectiveScope.ToString(),
                lib_name = publicName,
                port,
                https = _isShareHttps(),
                doc_count = publicDocs,
                version = AppConstants.Version,
                allow_cidrs = allowCidrs,
                deny_cidrs = cfg.Fence.DeniedCidrs,
                allow_people = effectiveScope == ShareScope.Department
                    ? allowPeopleDict
                    : new Dictionary<string, string>()
            });

            string lastErr = "";
            for (int i = 0; i < candidates.Count; i++)
            {
                var regUrl = candidates[i];
                try
                {
                    using var content = new StringContent(payloadJson, Encoding.UTF8, "application/json");
                    using var resp = await GetHttp().PostAsync($"{regUrl}/register", content, ct);
                    if (!resp.IsSuccessStatusCode)
                    {
                        lastErr = $"登记中心返回 HTTP {(int)resp.StatusCode}";
                        continue;
                    }
                    var body = await resp.Content.ReadAsStringAsync(ct);
                    using var doc = JsonDocument.Parse(body);
                    var serverTime = doc.RootElement.TryGetProperty("server_time", out var st) ? st.GetString() ?? "" : DateTime.Now.ToString("HH:mm:ss");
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
                        HubUpdateObserved?.Invoke(LatestPublishedVersion, updSha, updSize, updNotes, updSig, updRelSig);
                    }
                    if (doc.RootElement.TryGetProperty("roster_version", out var rvP) && rvP.TryGetInt64(out var rv) && rv > 0)
                        HubRosterVersionObserved?.Invoke(rv);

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
                    var (port, publicDocs, publicName) = GetPublicAnnouncement(cfg, isAdmin);
                    if (port > 0)
                    {
                        var beacon = JsonSerializer.Serialize(new
                        {
                            svc = "landoc-beacon",
                            owner = cfg.OwnerName,
                            dept = cfg.Department ?? "",
                            lib = publicName,
                            port,
                            https = _isShareHttps(),
                            docs = publicDocs,
                            ver = AppConstants.Version,
                            scope = effectiveScope.ToString(),
                            peers = Array.Empty<string>()
                        });
                        var bytes = Encoding.UTF8.GetBytes(beacon);
                        using var udp = new UdpClient { EnableBroadcast = true };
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

                var json = Encoding.UTF8.GetString(res.Buffer);
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                if (!root.TryGetProperty("svc", out var svc) || svc.GetString() != "landoc-beacon") continue;

                var port = root.GetProperty("port").GetInt32();
                if (port <= 0 || port >= 65536) continue;
                var scope = root.TryGetProperty("scope", out var sc) ? sc.GetString() ?? "LocalOnly" : "LocalOnly";
                var dept = root.TryGetProperty("dept", out var dp) ? dp.GetString() ?? "" : "";
                var myIps = NetworkUtils.GetLocalIps();
                bool isSelf = myIps.Contains(senderIp) && port == _getSelfState().Port;

                if (!scope.Equals("Department", StringComparison.OrdinalIgnoreCase)) continue;

                var owner = root.TryGetProperty("owner", out var ow) ? ow.GetString() ?? senderIp : senderIp;
                var lib = root.TryGetProperty("lib", out var lb) ? lb.GetString() ?? $"{owner}的资料库" : $"{owner}的资料库";
                var docs = root.TryGetProperty("docs", out var dc) ? dc.GetInt32() : 0;
                var ver = root.TryGetProperty("ver", out var vr) ? vr.GetString() ?? "" : "";
                var key = $"{senderIp}:{port}";

                var scheme = root.TryGetProperty("https", out var secure) && secure.ValueKind == JsonValueKind.True ? "https" : "http";
                _udpPeers[key] = new DiscoveredLibraryDto(
                    key, owner, lib, senderIp, port, docs, ver,
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), 0, true,
                    new UriBuilder(scheme, senderIp, port).Uri.AbsoluteUri, "lan-udp", isSelf,
                    IsPublicAnnouncement: false, Department: dept, Scope: scope);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    public async Task<List<DiscoveredLibraryDto>> GetAccessibleLibrariesAsync(bool includeSelf = true, CancellationToken ct = default)
    {
        var cfg = _getConfig();
        var merged = new Dictionary<string, DiscoveredLibraryDto>(StringComparer.OrdinalIgnoreCase);
        var (selfPort, selfDocs, selfLibName) = _getSelfState();
        var selfIp = _fence.Current.ActiveIp;

        if (includeSelf && selfPort > 0)
        {
            var self = GetCurrentNode(isOwner: true, selfLibName, selfDocs);
            merged[self.Key] = self;
        }

        // 合并局域网 UDP 发现（5 分钟内活跃）
        foreach (var kv in _udpPeers)
        {
            if (!IsCurrentAnnouncement(kv.Value)) continue;
            merged[kv.Key] = kv.Value;
        }

        // 查询所有已配置的院内登记中心（主中心 + 协同/备用中心；全部失败时回退 24h 缓存 + 探活）
        var regCandidates = GetRegistryCandidates(cfg);
        var cacheFile = Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "accessible_libs_v2.json");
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
                    using var regResp = await GetHttp().SendAsync(regReq, ct);
                    regResp.EnsureSuccessStatusCode();
                    var json = await regResp.Content.ReadAsStringAsync(ct);
                    if (!anySuccess)
                        File.WriteAllText(cacheFile, json, Encoding.UTF8);
                    anySuccess = true;
                    MergeRegistryPayload(json, "registry", selfIp, selfPort, merged);
                }
                catch { }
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
                        using var request = CreateRemoteReadRequest(uri, healthPath, cfg.OwnerName);
                        using var response = await GetHttp().SendAsync(request, cts.Token);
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
        return new DiscoveredLibraryDto(isOwner ? $"127.0.0.1:{port}" : "self", cfg.OwnerName, libraryName,
            isOwner ? "127.0.0.1" : "", isOwner ? port : 0, docCount, AppConstants.Version,
            DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), 0, true, isOwner ? $"http://127.0.0.1:{port}/" : "/", "local", IsSelf: true,
            Department: cfg.Department ?? "");
    }

    private (int Port, int DocCount, string Name) GetPublicAnnouncement(WorkspaceConfig cfg, bool isAdmin = true)
    {
        var (port, totalDocs, _) = _getSelfState();
        var enabled = cfg.Libraries.Where(l => l.Enabled).ToList();
        var sessionMissing = _isSessionMissing();
        var sharedLibraries = cfg.Paused || sessionMissing
            ? []
            : enabled.Where(l =>
            {
                var eff = PeerAuthService.GetEffectiveScope(cfg, l, forceLocalOnly: sessionMissing);
                return eff == ShareScope.Department;
            }).ToList();

        int count = 0;
        if (sharedLibraries.Count > 0)
        {
            count = _getSharedDocs is not null
                ? _getSharedDocs()
                : (sharedLibraries.Count == enabled.Count ? totalDocs : 0);
        }
        return (port, Math.Max(0, count), sharedLibraries.FirstOrDefault()?.Name ?? $"{cfg.OwnerName}的资料库");
    }

    public List<DiscoveredLibraryDto> GetDirectVisitorLibraries() =>
        _udpPeers.Values.Where(l => l.IsPublicAnnouncement && IsCurrentAnnouncement(l))
            .Select(l => l with { OwnerName = l.Ip, LibName = "同事知识库", DocCount = 0, Version = "", DirectOnly = true })
            .OrderBy(l => l.Ip, StringComparer.Ordinal)
            .ToList();

    private bool IsCurrentAnnouncement(DiscoveredLibraryDto library) =>
        _fence.Current.IsAllowedToShare && !library.IsSelf && IsAllowedRemoteIp(library.Ip) &&
        DateTime.TryParse(library.LastSeen, out var lastSeen) && DateTime.Now - lastSeen <= TimeSpan.FromMinutes(5);

    private bool IsAllowedRemoteIp(string ip)
    {
        var cfg = _getConfig();
        return _fence.Current.IsAllowedToShare && IPAddress.TryParse(ip, out var address) &&
               address.AddressFamily == AddressFamily.InterNetwork && !NetworkUtils.IsLoopbackOrLocal(ip) &&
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

    private HttpRequestMessage CreateRemoteReadRequest(Uri origin, string pathAndQuery, string? ownerName)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, pathAndQuery));
        foreach (var (name, value) in _identity.SignOutboundHeaders("GET", pathAndQuery, ownerName ?? ""))
            request.Headers.TryAddWithoutValidation(name, value);
        return request;
    }

    private void MergeRegistryPayload(
        string json,
        string sourceTag,
        string selfIp,
        int selfPort,
        Dictionary<string, DiscoveredLibraryDto> target)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("libraries", out var arr) || arr.ValueKind != JsonValueKind.Array)
            return;

        var localIps = NetworkUtils.GetLocalIps();
        foreach (var item in arr.EnumerateArray())
        {
            var ip = item.TryGetProperty("ip", out var ipP) ? ipP.GetString() ?? "" : "";
            var port = item.TryGetProperty("port", out var ptP) ? ptP.GetInt32() : 0;
            if (port is <= 0 or >= 65536 || !IsAllowedRemoteIp(ip)) continue;
            bool isSelf = (ip == selfIp || localIps.Contains(ip)) && port == selfPort;
            if (isSelf) continue; // 本机已由 127.0.0.1 加入，避免自搜重复两遍

            var key = $"{ip}:{port}";
            var name = item.TryGetProperty("name", out var nmP) ? nmP.GetString() ?? ip : ip;
            var libName = item.TryGetProperty("lib_name", out var lbP) ? lbP.GetString() ?? $"{name}的资料库" : $"{name}的资料库";
            var docs = item.TryGetProperty("doc_count", out var dcP) ? dcP.GetInt32() : 0;
            var ver = item.TryGetProperty("version", out var vP) ? vP.GetString() ?? "" : "";
            var dept = item.TryGetProperty("department", out var dpP) ? dpP.GetString() ?? "" : "";
            var scopeStr = item.TryGetProperty("scope", out var scP) ? scP.GetString() ?? "" : "";
            var lastSeen = item.TryGetProperty("last_seen", out var lsP) ? lsP.GetString() ?? "" : "";
            var age = item.TryGetProperty("age_seconds", out var agP) && agP.TryGetDouble(out var dAge) ? dAge : 0;
            var online = !item.TryGetProperty("online", out var onP) || onP.GetBoolean();
            var scheme = "http";
            if (item.TryGetProperty("https", out var secure) && secure.ValueKind == JsonValueKind.True)
                scheme = "https";
            else if (item.TryGetProperty("url", out var uP) && TryGetRemoteOrigin(uP.GetString(), out var published) &&
                     published.Host == ip && published.Port == port)
                scheme = published.Scheme;
            var url = new UriBuilder(scheme, ip, port).Uri.AbsoluteUri;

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
                Department: dept, Scope: scopeStr);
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
            using var resp = await GetHttp().SendAsync(request, cts.Token);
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
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var filters = filterLibKeys?.ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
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
        var remoteLibraries = isOwner ? await GetAccessibleLibrariesAsync(includeSelf: false, ct) : [];
        var targets = remoteLibraries.Where(l => l.Online && MatchesNode(l)).ToList();

        var cfg = _getConfig();
        var bag = new ConcurrentBag<(DiscoveredLibraryDto Lib, bool Ok, bool Fallback, string Error, List<FederatedHitDto> Hits)>();
        var localLibraries = MatchesNode(currentNode) || filters.Contains("self")
            ? readableLibraries
            : readableLibraries.Where(l => filters.Contains(l.Profile.Id) || filters.Contains(l.Profile.Name)).ToList();
        if (localLibraries.Count > 0)
        {
            var showPrefix = readableLibraries.Count > 1;
            bool localFallback = false;
            var rows = localLibraries.SelectMany(l =>
            {
                var r = l.Index.Search(query, "", perLibLimit, isOwner, extFilter, strictAnd: strictAnd);
                if (r.FellBack) localFallback = true;
                return r.Results.Select(hit => (l.Profile, Hit: hit));
            }).OrderBy(x => x.Hit.Score).Take(perLibLimit).ToList();
            var bestScore = GetBestScore(rows.Select(x => x.Hit.Score));
            var localHits = rows.Select(x => new FederatedHitDto(
                currentNode.OwnerName, x.Profile.Name, currentNode.Url, currentNode.DocCount, x.Hit.Title,
                showPrefix ? $"{x.Profile.Name}/{x.Hit.Path}" : x.Hit.Path, x.Hit.Ext, x.Hit.Snippet, x.Hit.Snippets,
                x.Hit.TableCount, x.Hit.Score, NormalizeScore(x.Hit.Score, bestScore), [],
                currentNode.Key, x.Profile.Id, x.Hit.Path, IsSelf: true)).ToList();
            bag.Add((currentNode, true, localFallback, "", localHits));
        }

        var parsedTerms = LibraryIndex.ParseSearchQuery(query);
        await Parallel.ForEachAsync(targets, new ParallelOptions { MaxDegreeOfParallelism = 32, CancellationToken = ct }, async (lib, token) =>
        {
            var itemSw = Stopwatch.StartNew();
            if (!TryGetRemoteOrigin(lib.Url, out var origin)) return;
            var strictParam = strictAnd ? "&strict=1" : "";
            var pathAndQuery = $"/api/search?q={Uri.EscapeDataString(query)}&limit={perLibLimit}&name={Uri.EscapeDataString(cfg.OwnerName ?? "")}&ext={Uri.EscapeDataString(extFilter ?? "")}{strictParam}";
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeoutCts.CancelAfter(_latency.GetTimeoutFor(lib.Url));

            try
            {
                using var req = CreateRemoteReadRequest(origin, pathAndQuery, cfg.OwnerName);

                // 打的是同事个人的库，不是中心 → 用不带中心指纹的客户端
                using var resp = await GetPeerHttp().SendAsync(req, timeoutCts.Token);
                var body = await resp.Content.ReadAsStringAsync(timeoutCts.Token);
                itemSw.Stop();

                if (!resp.IsSuccessStatusCode)
                {
                    _latency.Record(lib.Url, itemSw.Elapsed.TotalMilliseconds, ok: true);
                    bag.Add((lib, false, false, $"HTTP {(int)resp.StatusCode}", []));
                    return;
                }

                _latency.Record(lib.Url, itemSw.Elapsed.TotalMilliseconds, ok: true);
                using var doc = JsonDocument.Parse(body);
                bool remoteFallback = doc.RootElement.TryGetProperty("fallback", out var fbP) && fbP.ValueKind == JsonValueKind.True;
                if (strictAnd && remoteFallback)
                {
                    // 兼容旧版节点（未支持 strict=1）：若旧版自行降级 OR 且精确多词未同时出现则过滤掉，保持严格精确体验
                    bag.Add((lib, true, false, "", []));
                    return;
                }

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
                        var score = row.TryGetProperty("score", out var sP) && sP.TryGetDouble(out var sv) ? sv : -1.0;
                        var snippets = new List<string>();
                        if (row.TryGetProperty("snippets", out var snArr) && snArr.ValueKind == JsonValueKind.Array)
                            snippets.AddRange(snArr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0));
                        var singleSnippet = row.TryGetProperty("snippet", out var snP) ? snP.GetString() ?? "" : "";
                        if (snippets.Count == 0 && !string.IsNullOrEmpty(singleSnippet))
                            snippets.Add(singleSnippet);

                        if (parsedTerms.ExcludeTerms.Count > 0)
                        {
                            var mergedText = $"{title}\n{relPath}\n{singleSnippet}\n{string.Join("\n", snippets)}";
                            if (parsedTerms.ExcludeTerms.Any(ex => mergedText.Contains(ex, StringComparison.OrdinalIgnoreCase)))
                                continue;
                        }
                        int tableCount = row.TryGetProperty("table_count", out var tcP) && tcP.TryGetInt32(out var tcv) ? tcv : -1;

                        list.Add(new FederatedHitDto(
                            lib.OwnerName,
                            lib.LibName,
                            lib.Url,
                            lib.DocCount,
                            title,
                            relPath,
                            ext,
                            singleSnippet,
                            snippets,
                            tableCount,
                            score,
                            NormalizeScore(score, bestScore),
                            [],
                            lib.Key,
                            row.TryGetProperty("lib_id", out var libId) ? libId.GetString() : null,
                            row.TryGetProperty("raw_path", out var rawPath) ? rawPath.GetString() : null,
                            IsSelf: false));
                    }
                }
                bag.Add((lib, true, remoteFallback, "", list));
            }
            catch (Exception ex)
            {
                itemSw.Stop();
                _latency.Record(lib.Url, itemSw.Elapsed.TotalMilliseconds, ok: false);
                bag.Add((lib, false, false, ex is OperationCanceledException ? "timeout" : ex.GetType().Name, []));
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
            var src = new FederatedHitSource(hit.LibOwner, hit.LibName, hit.LibKey, hit.LibId, hit.Path, hit.RawPath, hit.TableCount);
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
        sw.Stop();
        return new FederatedSearchResponse(
            query,
            targets.Count + (localLibraries.Count > 0 ? 1 : 0),
            bag.Count(x => x.Ok),
            deduped.Take(take).ToList(),
            unreachable,
            Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            anyFallback);
    }

    private static double GetBestScore(IEnumerable<double> scores) => scores.Where(x => x < 0).DefaultIfEmpty(-1).Min();

    private static double NormalizeScore(double score, double bestScore) => Math.Round(score < 0 ? Math.Clamp(score / bestScore, 0.05, 1.0) : 0.5, 4);

    public async Task<JsonElement?> FetchRemoteTablesAsync(string selector, string docPath, string? libraryId, CancellationToken ct = default)
    {
        var libraries = await GetAccessibleLibrariesAsync(includeSelf: false, ct);
        var library = libraries.FirstOrDefault(l =>
            string.Equals(l.Key, selector, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(PeerAuthService.MakePublicLibKey(l.Key), selector, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(l.Url.TrimEnd('/'), selector.TrimEnd('/'), StringComparison.OrdinalIgnoreCase));
        if (library is null || !TryGetRemoteOrigin(library.Url, out var origin)) return null;
        var cfg = _getConfig();
        var pathAndQuery = $"/api/tables?path={Uri.EscapeDataString(docPath)}&name={Uri.EscapeDataString(cfg.OwnerName ?? "")}";
        if (!string.IsNullOrWhiteSpace(libraryId)) pathAndQuery += $"&lib={Uri.EscapeDataString(libraryId)}";
        using var req = CreateRemoteReadRequest(origin, pathAndQuery, cfg.OwnerName);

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
