using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Security.Cryptography.X509Certificates;
using LanDocShare.Converters;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using Microsoft.AspNetCore.Builder;

namespace LanDocShare.Server;

/// <summary>
/// 运行时核心宿主：统一编排配置、内网围栏、设备鉴权、多知识库索引器、联邦检索与可选内嵌登记中心（Hub）
/// </summary>
public sealed class LanDocRuntimeHost : IAsyncDisposable
{
    public WorkspaceConfig Config { get; private set; }
    public string? ConfigFilePath { get; }
    public NodeIdentityStore Identity { get; }
    public IntranetFenceService Fence { get; }
    public PeerAuthService Auth { get; }
    public LibraryIndexingCoordinator Coordinator { get; }
    public DiscoveryAndFederationService Federation { get; }
    public RegistryHubStore HubStore { get; }

    public int ListeningPort { get; private set; }
    public int LocalListeningPort { get; private set; }
    public bool ShareUsesHttps => ShareCertificate is not null;

    /// <summary>
    /// 登记中心（Hub）的 HTTPS 证书。与共享证书一样通过环境变量注入，部署时提供 PFX 即可启用。
    /// LANDOC_HUB_CERT_PATH / LANDOC_HUB_CERT_PASSWORD
    /// </summary>
    public X509Certificate2? HubCertificate { get; private set; }
    public bool HubUsesHttps => HubCertificate is not null;
    /// <summary>
    /// 当前中心监听是否与配置期望一致：协议要一致，证书文件也要是同一个。
    /// 复审第六轮 #6：只比协议会让「HTTPS 换成另一张证书」继续沿用旧证书。
    /// </summary>
    private bool HubHttpsMatchesConfig()
    {
        var wantHttps = !string.IsNullOrWhiteSpace(Config.HubCertPath);
        if (HubUsesHttps != wantHttps) return false;
        if (!wantHttps) return true;
        // 比对证书指纹，换证必须重建
        try
        {
            using var want = WorkspaceConfig.TryLoadHubCertificate(Config);
            if (want is null) return false;
            var wantThumb = Convert.ToHexString(want.GetCertHash(System.Security.Cryptography.HashAlgorithmName.SHA256));
            var curThumb = HubCertificate is null
                ? ""
                : Convert.ToHexString(HubCertificate.GetCertHash(System.Security.Cryptography.HashAlgorithmName.SHA256));
            return string.Equals(wantThumb, curThumb, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>登记中心证书加载失败的原因（界面可提示，避免「配了证书却还是 HTTP」无从排查）。</summary>
    public string HubCertError { get; private set; } = "";

    /// <summary>中心切到 HTTPS 自签名时，按预置指纹校验；指纹变化即重建 handler。</summary>
    public HttpClient HubSyncHttp()
    {
        var pinned = NetworkUtils.NormalizeThumbprint(Config.Fence.PinnedHubCertSha256);
        lock (_hubSyncHttpLock)
        {
            if (string.Equals(_hubSyncPinnedFor, pinned, StringComparison.Ordinal)) return _hubSyncHttp;
            // P1-2：这是中心同步专用客户端。pinScopePolicy 必须对所有主机生效 ——
            // TLS 回调只拿得到主机名（没有端口），按 authority 带端口比对在非 443 端口下永远对不上。
            _hubSyncHttp = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(4),
                allowAutoRedirect: false, pinnedCertSha256: pinned, pinScopePolicy: _ => true);
            _hubSyncPinnedFor = pinned;
            return _hubSyncHttp;
        }
    }

    public bool HasValidAccountSession =>
        Config.AccountSession is { } s && NodeIdentityStore.VerifyAccountSession(s, Identity.DeviceId, Config.Fence.PinnedHubPublicKeyPem);

    public bool RequiresAccountLogin =>
        !Config.EnableHubServer &&
        !string.IsNullOrWhiteSpace(Config.RegistryUrl) &&
        !HasValidAccountSession;

    public UserRole CurrentUserRole
    {
        get
        {
            if (HasValidAccountSession) return Config.AccountSession!.Role;
            if (Config.EnableHubServer || string.IsNullOrWhiteSpace(Config.RegistryUrl)) return UserRole.SuperAdmin;
            return UserRole.Member;
        }
    }

    /// <summary>
    /// 测试注入：强制当前用户是否算管理员（null = 按真实会话/配置判定）。
    /// 只用于回归「非管理员的库主」这条脱敏/分层分支——真实环境里那个状态由中心签发的会话角色决定。
    /// </summary>
    public bool? CurrentUserAdminOverrideForTest { get; set; }

    /// <summary>
    /// v1.3.1 测试钩子：覆盖 v2 签名「目标 host:port」核对用的本机地址。
    /// 生产路径不变（Fence.ActiveIp + ListeningPort）；测试里 Kestrel 应用由 BuildLibraryWebApp 单独起在临时端口、
    /// 运行时自己的 StartAsync 未跑（ListeningPort=0），用此钩子指向真实绑定端口后才能测 v2 签名/中心委托链路。
    /// </summary>
    public Func<string>? SelfHostPortOverrideForTest { get; set; }

    public bool IsCurrentUserAdmin => CurrentUserAdminOverrideForTest ?? (CurrentUserRole is UserRole.Admin or UserRole.SuperAdmin);

    /// <summary>
    /// P2-13：超管专属围栏设置入口的判定 —— 只有 UserRole.SuperAdmin 才算，普通 Admin 不再混同。
    /// 旧实现直接用 IsCurrentUserAdmin：中心签发会话的普通管理员也能改全院围栏（内网限同等超管专属开关）。
    /// CurrentUserAdminOverrideForTest = false 时强制 false（非管理员的库主分支回归用）；= true 时按老语义视作超管。
    /// </summary>
    public bool IsCurrentUserSuperAdmin =>
        CurrentUserAdminOverrideForTest is false
            ? false
            : CurrentUserAdminOverrideForTest is true || CurrentUserRole is UserRole.SuperAdmin;

    public bool ClampMemberShareScopes()
    {
        bool changed = false;
        if (!IsCurrentUserSuperAdmin && !string.IsNullOrWhiteSpace(Config.RegistryUrl))
        {
            if (!Config.Fence.EnforceIntranetOnly)
            {
                Config.Fence.EnforceIntranetOnly = true;
                changed = true;
            }
            if (!Config.Fence.RequireAnchorProbe)
            {
                Config.Fence.RequireAnchorProbe = true;
                changed = true;
            }
        }
        // 全员统一仅保留「部门共享 (Department)」和「仅本机自用 (LocalOnly)」两档
        if (RequiresAccountLogin)
        {
            if (Config.DefaultScope != ShareScope.LocalOnly)
            {
                Config.DefaultScope = ShareScope.LocalOnly;
                changed = true;
            }
        }
        else
        {
            if (Config.DefaultScope.IsLegacyScope())
            {
                Config.DefaultScope = IsCurrentUserAdmin ? ShareScope.Department : ShareScope.LocalOnly;
                changed = true;
            }

            foreach (var lib in Config.Libraries)
            {
                // 复审第四轮 #4：旧的「仅指定同事(People)」是有意收窄到少数人的库，
                // 直接升成「部门共享」= 向全中心名单开放摘要与表格，属于隐私回归。
                // 这里一律先落为「仅本机自用」，由库主在界面里确认后再自行改成部门共享。
                if (lib.Scope.IsLegacyScope())
                {
                    // 复审第四轮 #4：旧的「仅指定同事(People)」是有意收窄到少数人的库，
                    // 直接升成「部门共享」= 向全中心名单开放摘要与表格，属于隐私回归。
                    // 所以旧 People 一律先落为「仅本机自用」并提示；旧 Lan（本就是全内网开放）收敛为部门共享不扩大范围。
                    bool wasPeople = lib.Scope == ShareScopeCompat.LegacyPeople;
                    lib.Scope = wasPeople
                        ? ShareScope.LocalOnly
                        : (IsCurrentUserAdmin ? ShareScope.Department : ShareScope.LocalOnly);
                    if (!wasPeople && lib.Scope == ShareScope.LocalOnly)
                        MigrationNotice = $"库「{lib.Name}」原为「单位内网全员」，普通成员账号下已收紧为「仅本机自用」。";
                    else if (wasPeople)
                        MigrationNotice = $"原「仅指定同事共享」的库「{lib.Name}」已收紧为「仅本机自用」，请确认后再决定是否向部门共享。";
                    changed = true;
                }
                if (lib.UseCustomAccess || lib.CustomAllowedPeers.Count > 0)
                {
                    lib.UseCustomAccess = false;
                    lib.CustomAllowedPeers.Clear();
                    changed = true;
                }
            }
        }
        if (changed) SaveConfig();
        return changed;
    }

    public void ApplySignedAccountSession(UserAccountSession session)
    {
        lock (_sessionLock)
        {
            _sessionGeneration++;
            Config.AccountSession = session;
            if (!string.IsNullOrWhiteSpace(session.Username))
                Config.OwnerName = session.Username.Trim();
            HubStore.SelfOwnerName = Config.OwnerName ?? "";
            if (!string.IsNullOrWhiteSpace(session.Department))
                Config.Department = session.Department.Trim();
            ClampMemberShareScopes();
            SaveConfig();
        }
        RuntimeStatusChanged?.Invoke();
    }

    public void ClearAccountSession()
    {
        lock (_sessionLock)
        {
            _sessionGeneration++;
            Config.AccountSession = null;
            ClampMemberShareScopes();
            SaveConfig();
        }
        RuntimeStatusChanged?.Invoke();
    }
    internal X509Certificate2? ShareCertificate { get; private set; }
    public int? ActiveHubPort { get; private set; }
    public string HubError { get; private set; } = "";

    // 由桌面端宿主注入的原生系统对话框回调（无头/测试模式下可为空）
    public Func<string, Task<string?>>? NativeFolderPicker { get; set; }
    public Func<string, string, Task<string?>>? NativeFilePicker { get; set; }
    public Func<bool>? IsAutostartEnabled { get; set; }
    public Action<bool>? SetAutostartEnabled { get; set; }
    public Action? RequestShutdownForUpdate { get; set; }
    public UpdateService Updater { get; }

    private readonly string _appDataDir;
    private WebApplication? _mainApp;
    private WebApplication? _hubApp;
    private CancellationTokenSource? _hubSyncCts;
    private CancellationTokenSource? _accountRefreshCts;
    private HttpClient _hubSyncHttp = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(4), allowAutoRedirect: false);
    private string _hubSyncPinnedFor = "";
    private readonly object _hubSyncHttpLock = new();
    private readonly SemaphoreSlim _hubLock = new(1, 1);
    private readonly SemaphoreSlim _rosterSyncLock = new(1, 1);
    private readonly object _sessionLock = new();
    private readonly object _deptRosterLock = new();
    private DepartmentRosterSnapshot _deptRoster;
    private DateTimeOffset _lastRosterSyncUtc = DateTimeOffset.MinValue;
    private long _sessionGeneration;
    /// <summary>
    /// 配置写锁（P2-12）：所有「拷贝—修改—写回」配置的动作都要持这把锁，
    /// 包括 HTTP 的 /api/v2/admin/settings 与桌面托盘的暂停开关。
    /// 公开是为了让 Desktop 程序集（不同 assembly）也能参与同一把锁 —— 托盘与设置页同时改配置时，
    /// 不持锁的一方会把另一方刚保存的字段整体覆盖掉。
    /// </summary>
    public SemaphoreSlim SettingsLock { get; } = new(1, 1);
    private bool _ownsShareCertificate;

    public event Action? RuntimeStatusChanged;

    public LanDocRuntimeHost(WorkspaceConfig? config = null, string? configFilePath = null, string? appDataDir = null,
        X509Certificate2? shareCertificate = null)
        : this(config, configFilePath, appDataDir, shareCertificate, null) { }

    internal LanDocRuntimeHost(WorkspaceConfig? config, string? configFilePath, string? appDataDir,
        X509Certificate2? shareCertificate, Func<IReadOnlyList<AdapterAddressInfo>>? getAdapters)
    {
        _appDataDir = appDataDir ?? WorkspaceConfig.DefaultAppDataDir();
        ConfigFilePath = configFilePath;
        Config = config ?? WorkspaceConfig.LoadOrCreate(configFilePath);
        ShareCertificate = shareCertificate;
        Identity = NodeIdentityStore.LoadOrCreate(_appDataDir);
        // P2-8：加载磁盘上的 dept_roster.json 前先验 Members 主签名（VerifyDepartmentRoster）——
        // 验不过（被篡改 / 换了签名钥）就丢弃快照不加载：宁可空花名册（暂时无人可查）也不加载被动手脚的名单（fail-closed）。
        // 只有本机没有预置任何可信中心公钥（新装 / 未配中心）时才保留旧的不验签行为，避免新装流程被卡死。
        var loadedRoster = DepartmentRosterSnapshot.LoadOrEmpty(_appDataDir);
        var rosterVerifyKeys = TrustedHubKeysForRoles();
        if (rosterVerifyKeys.Any(k => !string.IsNullOrWhiteSpace(k)) && loadedRoster.Members.Count > 0)
        {
            var membersJson = DepartmentRosterSnapshot.SerializeMembersCanonical(loadedRoster.Members);
            bool rosterSigOk = rosterVerifyKeys.Any(k =>
                NodeIdentityStore.VerifyDepartmentRoster(k, loadedRoster.Department, loadedRoster.RosterVersion, membersJson, loadedRoster.Signature));
            if (!rosterSigOk)
            {
                loadedRoster = new DepartmentRosterSnapshot();
                RosterSyncNote = "磁盘上的花名册快照签名校验未通过，已丢弃（等待下次同步重新拉取）";
            }
        }
        _deptRoster = loadedRoster;
        ApplyVerifiedRolesInPlace(_deptRoster, TrustedHubKeysForRoles());
        Fence = new IntranetFenceService(() => Config, () => IsCurrentUserSuperAdmin, getAdapters);
        Auth = new PeerAuthService(
            () => Config,
            Fence,
            Identity,
            () => IsCurrentUserAdmin,
            () => RequiresAccountLogin,
            GetDepartmentAuthorizedPeers,
            // 第十轮：v2 请求签名里「打给谁」要等于本机对外地址（拿不到就返回 null，跳过该项校验）
            // P2-7：拿不到完整 host:port 时，PeerAuthService 会退而校验「声明的端口是不是本机监听端口」。
            () => SelfHostPortOverrideForTest is not null
                ? SelfHostPortOverrideForTest()
                : (string.IsNullOrWhiteSpace(Fence.Current.ActiveIp) ? null : $"{Fence.Current.ActiveIp}:{ListeningPort}"),
            // P2-7：本机实际监听端口（0 = 未启动/测试环境 → 返回 null，保持旧的「跳过」语义）
            () => ListeningPort > 0 ? ListeningPort : null);
        Coordinator = new LibraryIndexingCoordinator(() => Config);
        Federation = new DiscoveryAndFederationService(
            () => Config,
            Fence,
            Identity,
            () =>
            {
                var (docs, name, _) = Coordinator.GetWorkspaceSummary();
                return (ListeningPort, docs, name);
            },
            getLocalPort: () => LocalListeningPort,
            isShareHttps: () => ShareUsesHttps,
            isAdmin: () => IsCurrentUserAdmin,
            isSessionMissing: () => RequiresAccountLogin,
            getDeptPeers: GetDepartmentAuthorizedPeers,
            getSharedDocs: GetSharedDocCount,
            getSharedLibraries: GetSharedLibraries);

        var hubStateDir = Path.Combine(_appDataDir, "hub");
        HubStore = new RegistryHubStore(hubStateDir, Identity, () => Config) { SelfOwnerName = Config.OwnerName ?? "" };
        Updater = new UpdateService(() => Config, () => Config.EnableHubServer ? HubStore.Identity : null, () => RequestShutdownForUpdate?.Invoke());

        Federation.HubRosterVersionObserved += ver =>
        {
            if (ver > GetDepartmentRosterSnapshot().RosterVersion)
                _ = SyncDepartmentRosterAsync(force: true);
        };
        Federation.HubUpdateObserved += (ver, sha, size, notes, sig, relSig, flavor) =>
        {
            Updater.ObserveFromHeartbeat(ver, sha, size, notes, sig, relSig, flavor);
        };

        Fence.StatusChanged += _ => RuntimeStatusChanged?.Invoke();
        Coordinator.StateChanged += () => RuntimeStatusChanged?.Invoke();
        Federation.SharingHealthChanged += _ => RuntimeStatusChanged?.Invoke();
    }

    public int GetSharedDocCount()
    {
        if (Config.Paused || RequiresAccountLogin) return 0;
        var isAdmin = IsCurrentUserAdmin;
        var missing = RequiresAccountLogin;
        int sum = 0;        foreach (var (profile, index, _) in Coordinator.GetAllLibraryStates())
        {
            if (!profile.Enabled) continue;
            var eff = PeerAuthService.GetEffectiveScope(Config, profile, forceLocalOnly: missing);
            bool shared = eff == ShareScope.Department;
            if (shared)
                sum += index.Stats(includeWithdrawn: false);
        }
        return sum;
    }

    /// <summary>
    /// v1.3.7：本机「实际对外部门共享」的分库明细（每座库的 id / 名字 / 篇数）。
    /// fail-closed：暂停共享 / 会话缺失 → 空列表；已停用库、有效范围不是 Department 的库
    /// （含仅本机自用）一律不进。这是对外公告与分库明细的唯一来源。
    /// </summary>
    public List<SharedLibraryInfo> GetSharedLibraries()
    {
        if (Config.Paused || RequiresAccountLogin) return [];
        var missing = RequiresAccountLogin;
        var list = new List<SharedLibraryInfo>();
        foreach (var (profile, index, _) in Coordinator.GetAllLibraryStates())
        {
            if (!profile.Enabled) continue;
            if (PeerAuthService.GetEffectiveScope(Config, profile, forceLocalOnly: missing) != ShareScope.Department)
                continue;
            var name = string.IsNullOrWhiteSpace(profile.Name) ? "我的资料库" : profile.Name.Trim();
            list.Add(new SharedLibraryInfo(profile.Id, name, Math.Max(0, index.Stats(includeWithdrawn: false))));
        }
        return list;
    }

    /// <summary>最近一次花名册同步的异常说明（版本倒退被拒等），供界面提示。</summary>
    public string RosterSyncNote { get; private set; } = "";

    /// <summary>旧配置迁移的一次性提示（如「仅指定同事」库被收紧为仅本机自用）。</summary>
    public string MigrationNotice { get; private set; } = "";

    /// <summary>
    /// 【第五批】角色表签名可信任的中心公钥集合（与花名册同步用的是同一套：配置/随包预置的中心公钥 + 备用中心）。
    /// 取不到就返回空集 → 角色一律回退 Member，宁丢失管理能力也不误授权。
    /// </summary>
    private List<string> TrustedHubKeysForRoles()
    {
        var keys = new List<string>();
        try
        {
            var pinned = (Config.Fence.PinnedHubPublicKeyPem ?? "").Trim();
            if (pinned.Length == 0) pinned = WorkspaceConfig.TryReadShippedHubPublicKeyPem().Trim();
            if (pinned.Length > 0) keys.Add(pinned);
            if (Config.TrustedPeerHubPublicKeys is { Count: > 0 })
                keys.AddRange(Config.TrustedPeerHubPublicKeys.Where(k => !string.IsNullOrWhiteSpace(k)));
            // 本机就是登记中心时，花名册是本机自己的身份签的 —— 它也是可信签发者，否则重启后角色会静默退回 Member
            if (Config.EnableHubServer && !string.IsNullOrWhiteSpace(Identity.PublicKeyPem))
                keys.Add(Identity.PublicKeyPem);
        }
        catch { }
        return keys;
    }

    public DepartmentRosterSnapshot GetDepartmentRosterSnapshot()
    {
        lock (_deptRosterLock) return _deptRoster;
    }

    /// <summary>
    /// 【第五批·灰度兼容】把已验签的 MemberRoles 回填到 Members 的 Role 上（原地修改）。
    /// 规则：
    ///   1) snap.Members 的签名校验（VerifyDepartmentRoster）必须已经通过才能调用本方法；
    ///   2) 只有 RolesSignature 也验过（且 MemberRoles 非空）才按名字回填角色；
    ///   3) 没验过、为空、被篡改、名字对不上 —— 一律回退 UserRole.Member（fail-closed）。
    /// 只用于“库端自己消费”的快照，绝不把原快照直接回传（老客户端拿到多出来的字段只会忽略，但没必要）。
    /// </summary>
    public void ApplyVerifiedRolesInPlace(DepartmentRosterSnapshot snap, IEnumerable<string?> trustedHubKeys)
    {
        var roles = snap.MemberRoles;
        var rolesSig = snap.RolesSignature;
        bool rolesOk = false;
        if (roles is { Count: > 0 } && !string.IsNullOrWhiteSpace(rolesSig))
        {
            var rolesJson = snap.CanonicalMemberRolesJson();
            rolesOk = trustedHubKeys
                .Where(k => !string.IsNullOrWhiteSpace(k))
                .Any(k => NodeIdentityStore.VerifyDepartmentRosterRoles(k, snap.Department, snap.RosterVersion, rolesJson, rolesSig));
        }
        foreach (var m in snap.Members)
        {
            m.Role = rolesOk && !string.IsNullOrWhiteSpace(m.Username) &&
                     roles.TryGetValue(m.Username.Trim(), out var role)
                ? role
                : UserRole.Member;
        }
    }

    /// <summary>
    /// 直接替换内存里的部门花名册（测试/离线导入用）。
    /// 生产路径仍然只走中心签名同步（SyncDepartmentRosterAsync + 验签）。
    /// </summary>
    public void ApplyDepartmentRosterForTest(DepartmentRosterSnapshot snapshot)
    {
        lock (_deptRosterLock) _deptRoster = snapshot;
        RuntimeStatusChanged?.Invoke();
    }

    public IReadOnlyList<AuthorizedPeer> GetDepartmentAuthorizedPeers()
    {
        var snap = GetDepartmentRosterSnapshot();
        var localByName = Config.AllowedPeers
            .GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        return snap.Members.Select(m =>
        {
            var devices = m.BoundDevices.ToList();
            if (localByName.TryGetValue(m.Username, out var localPeer))
            {
                foreach (var d in localPeer.BoundDevices)
                {
                    if (!string.IsNullOrWhiteSpace(d.BrowserTokenHash) &&
                        !devices.Any(x => x.DeviceId.Equals(d.DeviceId, StringComparison.OrdinalIgnoreCase)))
                        devices.Add(d);
                }
            }
            return new AuthorizedPeer
            {
                Name = m.Username,
                Department = m.Department,
                // 第二批 P1-9：角色跟着花名册一起下发到库端，库端才能区分「普通成员」与「管理员」；
                // 老中心不下发角色 → 反序列化/回填后都是 Member（最小权限）。
                // 第五批·灰度兼容：Role 由 ApplyVerifiedRolesInPlace 按 RolesSignature 验过后回填，
                // 验不过就是 Member。
                Role = m.Role,
                StaticIps = m.StaticIps.ToList(),
                BoundDevices = devices
            };
        }).ToList();
    }

    public async Task<bool> SyncDepartmentRosterAsync(bool force = false, CancellationToken ct = default)
    {
        if (!force && DateTimeOffset.UtcNow - _lastRosterSyncUtc < TimeSpan.FromSeconds(10))
            return false;

        if (!await _rosterSyncLock.WaitAsync(0, ct))
        {
            await _rosterSyncLock.WaitAsync(ct);
            _rosterSyncLock.Release();
            return true;
        }

        try
        {
            if (!force && DateTimeOffset.UtcNow - _lastRosterSyncUtc < TimeSpan.FromSeconds(10))
                return false;

            if (Config.EnableHubServer)
            {
                var snap = HubStore.GetDepartmentRosterForUser(Config.OwnerName);
                if (snap is null) return false;
                // 中心就在本进程内，它自己刚签的 RolesSignature 必然成立；依旧走一遍校验（fail-closed）
                ApplyVerifiedRolesInPlace(snap, [ Identity.PublicKeyPem ]);
                lock (_deptRosterLock) _deptRoster = snap;
                snap.Save(_appDataDir);
                _lastRosterSyncUtc = DateTimeOffset.UtcNow;
                return true;
            }

            if (RequiresAccountLogin) return false;
            var candidates = new List<string>();
            var primary = (Config.RegistryUrl ?? "").Trim().TrimEnd('/');
            if (!string.IsNullOrEmpty(primary)) candidates.Add(primary);
            foreach (var b in Config.BackupRegistryUrls ?? [])
            {
                var u = (b ?? "").Trim().TrimEnd('/');
                if (!string.IsNullOrEmpty(u) && !candidates.Contains(u, StringComparer.OrdinalIgnoreCase))
                    candidates.Add(u);
            }
            if (candidates.Count == 0) return false;

            var pinnedKey = (Config.Fence.PinnedHubPublicKeyPem ?? "").Trim();
            if (string.IsNullOrEmpty(pinnedKey))
                pinnedKey = WorkspaceConfig.TryReadShippedHubPublicKeyPem().Trim();
            if (string.IsNullOrEmpty(pinnedKey)) return false;

            var path = string.IsNullOrWhiteSpace(Config.OwnerName)
                ? "/api/v2/hub/department-roster"
                : $"/api/v2/hub/department-roster?username={Uri.EscapeDataString(Config.OwnerName)}";
            foreach (var regUrl in candidates)
            {
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(TimeSpan.FromSeconds(3));
                    using var req = new HttpRequestMessage(HttpMethod.Get, $"{regUrl}{path}");
                    foreach (var (hk, hv) in HubRequestSigning.Sign(Identity, Federation.HubSupportsV2Signature, "GET", path, Config.OwnerName, regUrl))
                        req.Headers.TryAddWithoutValidation(hk, hv);
                    using var resp = await HubSyncHttp().SendAsync(req, cts.Token);
                    if (!resp.IsSuccessStatusCode) continue;

                    var body = await resp.Content.ReadAsStringAsync(cts.Token);
                    using var doc = System.Text.Json.JsonDocument.Parse(body);
                    if (!doc.RootElement.TryGetProperty("snapshot", out var snapEl)) continue;
                    var snap = System.Text.Json.JsonSerializer.Deserialize<DepartmentRosterSnapshot>(
                        snapEl.GetRawText(), new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (snap is null) continue;

                    // 【第五批·灰度兼容】Members 的规范 JSON 必须与中心签名时逐字节一致（= 只含 v1.2.36 的字段集）：
                    // 用与中心同一个序列化器重建，而不是直接拿当前类的字段集（后者带着第二批新增字段）。
                    var membersJson = DepartmentRosterSnapshot.SerializeMembersCanonical(snap.Members);
                    var trustedKeys = new List<string> { pinnedKey };
                    if (Config.TrustedPeerHubPublicKeys is { Count: > 0 })
                        trustedKeys.AddRange(Config.TrustedPeerHubPublicKeys);

                    bool verified = trustedKeys.Any(k =>
                        NodeIdentityStore.VerifyDepartmentRoster(k, snap.Department, snap.RosterVersion, membersJson, snap.Signature));
                    if (!verified) continue;

                    // 【第五批·灰度兼容】Members 验过后，再独立校角色表（RolesSignature），
                    // 验不过/为空/被篡改 → 全员回退 Member（fail-closed），不因为角色校验失败丢掉整份花名册。
                    ApplyVerifiedRolesInPlace(snap, trustedKeys);

                    // 快照有效期：签名有效但过旧的快照也不该被当成新数据（复审第四轮「主备名单」项）
                    if (!string.IsNullOrWhiteSpace(snap.SyncedAt) &&
                        DateTime.TryParse(snap.SyncedAt, out var snapAt) &&
                        DateTime.Now - snapAt > TimeSpan.FromDays(7))
                    {
                        RosterSyncNote = $"已跳过过期花名册快照（生成于 {snap.SyncedAt}）";
                        continue;
                    }

                    // 安全红线（第三轮复审第 3 项）：花名册版本必须单调递增。
                    // 否则主备中心未同步完时，客户端可能收到一份「版本更旧但签名有效」的快照并直接替换，
                    // 使已撤销访问权限的人重新出现在可查名单里。
                    var currentRoster = GetDepartmentRosterSnapshot();
                    if (currentRoster is not null && snap.RosterVersion < currentRoster.RosterVersion)
                    {
                        RosterSyncNote = $"已忽略版本倒退的花名册（收到 v{snap.RosterVersion} < 本地 v{currentRoster.RosterVersion}）";
                        continue;
                    }

                    snap.SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    lock (_deptRosterLock) _deptRoster = snap;
                    snap.Save(_appDataDir);
                    RosterSyncNote = "";
                    var selfMember = snap.Members.FirstOrDefault(m =>
                        m.Username.Equals(Config.OwnerName.Trim(), StringComparison.OrdinalIgnoreCase));
                    if (selfMember is not null && !string.IsNullOrWhiteSpace(selfMember.Department) &&
                        !selfMember.Department.Trim().Equals(Config.Department.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        Config.Department = selfMember.Department.Trim();
                        SaveConfig();
                    }
                    _lastRosterSyncUtc = DateTimeOffset.UtcNow;
                    RuntimeStatusChanged?.Invoke();
                    return true;
                }
                catch { }
            }
            return false;
        }
        finally
        {
            _rosterSyncLock.Release();
        }
    }

    /// <summary>
    /// 保存配置。P2-12：后台线程（花名册同步、会话刷新、协同桥接）与 HTTP 设置接口/托盘都会改 Config，
    /// 写入是「写同路径的 .tmp → Move 覆盖」。两个线程同时落盘时用的是同一个 .tmp 路径，
    /// 先 Move 的一方会把文件拿走，后一方 Move 直接 IOException —— 那次修改静默丢失。
    /// 这里统一持 <see cref="SettingsLock"/> 串行化落盘，也顺带让「拷贝—修改—写回」整段互斥。
    /// 注意：调用方若已持有 SettingsLock（HTTP settings 分支），走 <see cref="SaveConfigUnlocked"/> 以免自锁。
    /// </summary>
    public void SaveConfig()
    {
        if (!SettingsLock.Wait(TimeSpan.FromSeconds(10)))
        {
            // 拿不到锁也不能把改动丢了：直接写（文件写入本身是原子替换，最坏是后写覆盖先写）
            Config.Save(ConfigFilePath);
            return;
        }
        try { Config.Save(ConfigFilePath); }
        finally { SettingsLock.Release(); }
    }

    /// <summary>调用方已持有 <see cref="SettingsLock"/> 时使用（SemaphoreSlim 不可重入，重复 Wait 会死锁）。</summary>
    internal void SaveConfigUnlocked() => Config.Save(ConfigFilePath);

    /// <summary>P2-12：调用方必须已持有 <see cref="SettingsLock"/>（HTTP settings 分支即如此）。</summary>
    internal void ApplySettings(WorkspaceConfig settings)
    {
        Config = settings;
        SaveConfigUnlocked();
    }

    public async Task StartAsync(int? overridePort = null, CancellationToken ct = default)
    {
        var certificatePath = Environment.GetEnvironmentVariable("LANDOC_SHARE_CERT_PATH");
        if (ShareCertificate is null && !string.IsNullOrWhiteSpace(certificatePath))
        {
            ShareCertificate = new X509Certificate2(certificatePath,
                Environment.GetEnvironmentVariable("LANDOC_SHARE_CERT_PASSWORD"), X509KeyStorageFlags.UserKeySet);
            _ownsShareCertificate = true;
        }

        int preferred = overridePort ?? Config.Port;
        ListeningPort = preferred == 0 ? 0 : NetworkUtils.PickAvailablePort(preferred, AppConstants.DefaultRegistryPort);
        LocalListeningPort = ShareUsesHttps && preferred != 0
            ? NetworkUtils.PickAvailablePort(8765, ListeningPort, Config.HubPort)
            : 0;
        _mainApp = LibraryServerBuilder.BuildLibraryWebApp(this, ListeningPort);
        await _mainApp.StartAsync(ct);

        var addresses = _mainApp.Urls.Select(address => new Uri(address)).ToArray();
        ListeningPort = addresses.First(uri => uri.Scheme == (ShareUsesHttps ? "https" : "http")).Port;
        LocalListeningPort = addresses.First(uri => uri.Scheme == "http").Port;

        Coordinator.Start();
        Federation.StartBackgroundLoops();

        if (Config.EnableHubServer)
        {
            await EnsureHubStateAsync(true, Config.HubPort, ct);
            ClampMemberShareScopes();
            _ = SyncDepartmentRosterAsync(force: true);
        }
        else
        {
            ClampMemberShareScopes();
            Fence.RefreshNow();
            _accountRefreshCts = new CancellationTokenSource();
            _ = Task.Run(() => RunAccountRefreshLoopAsync(_accountRefreshCts.Token));
            _ = Task.Run(() => SyncDepartmentRosterAsync(force: true));
            _ = Task.Run(() => Updater.CheckNowAsync());
        }

        RuntimeStatusChanged?.Invoke();
        WriteReadyMarker();
    }

    /// <summary>
    /// 启动就绪后写一份 .landoc-ready（版本 + 实际监听地址 + 进程号）。
    /// 一键更新脚本据此判断「新版本是否真的起来了」，不必再猜端口
    /// （复审第五轮 #1：固定候选端口会漏掉自定义端口）。
    /// v1.3.1 P1-5a：两份写入各自独立 try/catch，且先写用户数据目录、再写安装目录 ——
    /// 安装到只读 Program Files 时安装目录那份写不进去，也不能拖累/丢失本机就绪文件
    /// （纯 Skill 通道靠 %LOCALAPPDATA% 那份拿真实回环端口，丢了会退回中心通道甚至报 0 条）。
    /// </summary>
    private void WriteReadyMarker()
    {
        string json;
        try
        {
            var url = GetShareUrl();
            if (string.IsNullOrWhiteSpace(url)) return;
            json = System.Text.Json.JsonSerializer.Serialize(new
            {
                version = AppConstants.Version,
                // 更新脚本据此确认「就绪提示确实来自本次启动的进程」（复审第七轮 #1）
                pid = Environment.ProcessId,
                url,
                // 第二批 P1-9：纯 Skill 通道要「本机真实回环 HTTP 端口」才能走本机联邦检索。
                // HTTPS 共享模式会顺延出独立的回环 HTTP 端口，所以这里两个都写清楚。
                localPort = LocalListeningPort > 0 ? LocalListeningPort : ListeningPort,
                localUrl = $"http://127.0.0.1:{(LocalListeningPort > 0 ? LocalListeningPort : ListeningPort)}",
                ownerName = Config.OwnerName ?? "",
                hubUrl = ActiveHubPort is { } hp ? $"{(HubUsesHttps ? "https" : "http")}://127.0.0.1:{hp}" : "",
                at = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            });
        }
        catch
        {
            return;
        }

        // P1-5a：先写用户数据目录（纯 Skill 通道读这份；旧路径不变，避免破坏既有部署），独立容错
        try
        {
            Directory.CreateDirectory(_appDataDir);
            File.WriteAllText(Path.Combine(_appDataDir, ".landoc-ready"), json, new System.Text.UTF8Encoding(false));
        }
        catch { }

        // P1-5a：再写安装目录（更新脚本读这份；只读安装目录写失败不影响上一份），独立容错
        try
        {
            File.WriteAllText(Path.Combine(AppContext.BaseDirectory, ".landoc-ready"), json, new System.Text.UTF8Encoding(false));
        }
        catch { }
    }

    public async Task EnsureHubStateAsync(bool enable, int port, CancellationToken ct = default)
    {
        await _hubLock.WaitAsync(ct);
        try
        {
            if (!enable)
            {
                _hubSyncCts?.Cancel();
                _hubSyncCts?.Dispose();
                _hubSyncCts = null;
                if (_hubApp is not null)
                {
                    await _hubApp.StopAsync(ct);
                    await _hubApp.DisposeAsync();
                    _hubApp = null;
                }
                ActiveHubPort = null;
                HubError = "";
                return;
            }

            // 复审第五轮 #6：配置里指定了证书但当前跑的还是 HTTP（或反过来），
            // 不能因为端口没变就直接 return，否则「保存证书后不生效」。
            if (_hubApp is not null && ActiveHubPort == port && HubHttpsMatchesConfig())
                return;

            // 复审第七轮 #4：先验证新证书能否加载，再决定是否停掉旧监听。
            // 原实现先 Stop 再加载，填错路径/口令会直接把中心停掉，活动端口被清空。
            if (!HubHttpsMatchesConfig())
            {
                try
                {
                    var probe = WorkspaceConfig.TryLoadHubCertificate(Config);
                    if (probe is not null)
                    {
                        HubCertificate?.Dispose();
                        HubCertificate = probe;
                        HubCertError = "";
                    }
                    else if (HubCertificate is not null && string.IsNullOrWhiteSpace(Config.HubCertPath))
                    {
                        HubCertificate.Dispose();
                        HubCertificate = null;
                        HubCertError = "";
                    }
                }
                catch (Exception ex)
                {
                    // 新证书不可用：保持现有监听不动，只记录原因
                    HubCertError = $"登记中心证书加载失败（{ex.Message}），已保持原有监听不变。";
                    RuntimeStatusChanged?.Invoke();
                    return;
                }
            }

            _hubSyncCts?.Cancel();
            _hubSyncCts?.Dispose();
            _hubSyncCts = null;
            if (_hubApp is not null)
            {
                await _hubApp.StopAsync(ct);
                await _hubApp.DisposeAsync();
                _hubApp = null;
            }

            try
            {
                if (HubCertificate is null)
                {
                    // 只读配置：开机自启由 Explorer 拉起时进程环境可能还没带上环境变量，
                    // 而且环境变量会让单元测试互相污染（本来跑 HTTP 的用例被拉成 HTTPS）。
                    var hubCertPath = (Config.HubCertPath ?? "").Trim();
                    var hubCertPassword = Config.HubCertPassword ?? "";
                    if (!string.IsNullOrWhiteSpace(hubCertPath) && File.Exists(hubCertPath))
                    {
                        HubCertificate = new X509Certificate2(hubCertPath,
                            hubCertPassword,
                            X509KeyStorageFlags.UserKeySet);
                        HubCertError = "";
                    }
                    else if (!string.IsNullOrWhiteSpace(hubCertPath))
                    {
                        // 复审第四轮 #1：配了 HTTPS 却静默回退 HTTP，等于让激活码继续明文过网。
                        // 宁可让中心不启动，也不悄悄降级。
                        HubCertError = $"登记中心证书加载失败（路径：{hubCertPath}），为避免降级为明文 HTTP，本次未启动中心。";
                        ActiveHubPort = null;
                        RuntimeStatusChanged?.Invoke();
                        return;
                    }
                }
                var hub = RegistryHubServerHost.BuildHubApp(HubStore, () => Config, port, HubCertificate);
                await hub.StartAsync(ct);
                _hubApp = hub;
                ActiveHubPort = port;
                HubError = "";

                if (string.IsNullOrWhiteSpace(Config.RegistryUrl))
                {
                    var lanIp = Fence.Current.ActiveIp;
                    Config.RegistryUrl = $"{(HubUsesHttps ? "https" : "http")}://{lanIp}:{port}";
                    SaveConfig();
                }

                // 登记中心主机：确保至少有一名超级管理员；先钉住本机中心公钥，再签发带 7 天有效期的 SuperAdmin 会话
                if (string.IsNullOrWhiteSpace(Config.Fence.PinnedHubPublicKeyPem))
                    Config.Fence.PinnedHubPublicKeyPem = HubStore.Identity.PublicKeyPem;
                HubStore.EnsureBootstrapAdmin(Config.OwnerName, Config.Department, Fence.Current.ActiveIp, Identity);
                if (!HasValidAccountSession)
                {
                    var issuedAtOffset = DateTimeOffset.UtcNow;
                    var issuedAt = issuedAtOffset.ToString("O");
                    var expiresAt = issuedAtOffset.Add(AppConstants.AccountSessionLifetime).ToString("O");
                    var sig = HubStore.Identity.SignAccountSession(Config.OwnerName, UserRole.SuperAdmin, Identity.DeviceId, issuedAt, expiresAt);
                    lock (_sessionLock)
                    {
                        _sessionGeneration++;
                        Config.AccountSession = new UserAccountSession
                        {
                            Username = Config.OwnerName,
                            Department = Config.Department,
                            Role = UserRole.SuperAdmin,
                            VerifiedIp = Fence.Current.ActiveIp,
                            AuthMode = "LocalHubBootstrap",
                            HubUrl = Config.RegistryUrl,
                            HubPublicKeyPem = HubStore.Identity.PublicKeyPem,
                            IssuedAt = issuedAt,
                            ExpiresAt = expiresAt,
                            Signature = sig
                        };
                        SaveConfig();
                    }
                }

                _hubSyncCts = new CancellationTokenSource();
                _ = Task.Run(() => RunHubPeerSyncLoopAsync(_hubSyncCts.Token));
            }
            catch (Exception ex)
            {
                ActiveHubPort = null;
                HubError = $"端口 {port} 启动失败：{ex.Message}";
            }
        }
        finally
        {
            _hubLock.Release();
            RuntimeStatusChanged?.Invoke();
        }
    }

    public string GetWorkbenchUrl()
        => $"http://127.0.0.1:{LocalListeningPort}/?admin_token={Identity.LocalAdminToken}";

    public string GetShareUrl()
    {
        var ip = Fence.Current.ActiveIp;
        return new UriBuilder(ShareUsesHttps ? "https" : "http", ip, ListeningPort).Uri.AbsoluteUri;
    }

    public static bool RevealOrOpenLocalPath(string fullPath, bool revealInExplorer)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        // 复审第十轮 T12：路径里含引号/换行时 explorer 参数拼接会被拆开（参数注入），直接拒绝；
        // 参数改走 ArgumentList，不再手工拼引号
        if (fullPath.IndexOfAny(['"', '\r', '\n']) >= 0) return false;
        try
        {
            if (revealInExplorer)
            {
                if (File.Exists(fullPath))
                {
                    using var _ = Process.Start(new ProcessStartInfo("explorer.exe") { UseShellExecute = true, ArgumentList = { "/select,", fullPath } });
                    return true;
                }
                if (Directory.Exists(fullPath))
                {
                    using var _ = Process.Start(new ProcessStartInfo("explorer.exe") { UseShellExecute = true, ArgumentList = { fullPath } });
                    return true;
                }
                return false;
            }

            if (File.Exists(fullPath) || Directory.Exists(fullPath))
            {
                Process.Start(new ProcessStartInfo(fullPath) { UseShellExecute = true });
                return true;
            }
        }
        catch { }
        return false;
    }

    private async Task RunHubPeerSyncLoopAsync(CancellationToken ct)
    {
        try { await Task.Delay(800, ct); } catch { return; }
        while (!ct.IsCancellationRequested)
        {
            await SyncWithPeerHubsOnceAsync(ct);
            try { await Task.Delay(TimeSpan.FromSeconds(30), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    public async Task SyncWithPeerHubsOnceAsync(CancellationToken ct = default)
    {
        if (!Config.EnableHubServer || ActiveHubPort is null) return;
        var peers = GetDistinctPeerHubUrls();
        if (peers.Count == 0) return;

        var selfIp = Fence.Current.ActiveIp;
        var localPort = ListeningPort;
        var jsonOpts = new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true };

        foreach (var peerUrl in peers)
        {
            if (ct.IsCancellationRequested) break;
            try
            {
                // 1) 桥接另一个（协同/备用）中心的在线知识库目录，兼容 snake_case 与 camelCase
                // 复审 A-2：对端响应带签名头（X-LanDoc-Device/Ts/Sig/Nonce）时必须用受信任的对端中心公钥验签，
                // 验不过整批丢弃。
                // P2-12：**已经配置了受信任的协同中心公钥之后，绝不再接受未签名响应**。
                // 原来「老对端不带签名 → 保持现状合并」是给升级期留的兼容窗口，但攻击者不需要老版本：
                // 只要在同网段起一个假中心、挂在一个备用地址上，回应里故意不带 X-LanDoc-Sig，
                // 就能把「全院图书馆目录」整批替换成他自己掌控的条目（随后所有人的检索词都会发给他）。
                // 所以只要有信任公钥，缺签名一律丢弃。
                using var libReq = new HttpRequestMessage(HttpMethod.Get, $"{peerUrl}/libraries");
                using var libResp = await HubSyncHttp().SendAsync(libReq, ct);
                if (!libResp.IsSuccessStatusCode)
                {
                    LastPeerBridgeNote = $"对端 {peerUrl} /libraries 返回 HTTP {(int)libResp.StatusCode}";
                }
                else
                {
                    var body = await libResp.Content.ReadAsByteArrayAsync(ct);
                    var respHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var h in libResp.Headers) respHeaders[h.Key] = string.Join(",", h.Value);
                    bool merged = false;
                    var peerTrustedKeys = new List<string>();
                    if (Config.TrustedPeerHubPublicKeys is { Count: > 0 })
                        peerTrustedKeys.AddRange(Config.TrustedPeerHubPublicKeys);
                    if (!string.IsNullOrWhiteSpace(Config.Fence.PinnedHubPublicKeyPem))
                        peerTrustedKeys.Add(Config.Fence.PinnedHubPublicKeyPem);
                    // 安全红线（P2-12）：信任集非空 → 必须验签，缺签名直接丢弃，不再「兼容合并」
                    bool trustConfigured = peerTrustedKeys.Count > 0;
                    if (respHeaders.ContainsKey("X-LanDoc-Sig"))
                    {
                        if (!VerifyPeerHubLibrariesSignature(respHeaders, body, peerTrustedKeys))
                        {
                            LastPeerBridgeNote = $"已丢弃对端 {peerUrl} 的库目录：签名校验失败（{(respHeaders.GetValueOrDefault("X-LanDoc-Device") ?? "?")}）";
                            libResp.Dispose();
                            continue;
                        }
                    }
                    else if (trustConfigured)
                    {
                        LastPeerBridgeNote = $"已丢弃对端 {peerUrl} 的库目录：本机已配置受信任的协同中心公钥，但该响应未签名";
                        libResp.Dispose();
                        continue;
                    }
                    else
                    {
                        LastPeerBridgeNote = $"未签名桥接：对端 {peerUrl} 的 /libraries 响应不带签名头（旧版对端），已按允许网段过滤后合并";
                    }
                    using var doc = System.Text.Json.JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("libraries", out var arr) && arr.ValueKind == System.Text.Json.JsonValueKind.Array)
                    {
                        var items = ParsePeerHubLibraries(arr);
                        if (items.Count > 0)
                            merged = HubStore.MergePeerHubLibraries(items, selfIp, localPort, Config.Fence.AllowedIntranetCidrs, Config.Fence.DeniedCidrs) > 0;
                    }
                    if (merged) RuntimeStatusChanged?.Invoke();
                }
            }
            catch (Exception ex) { LastPeerBridgeNote = $"桥接 {peerUrl} 失败：{ex.Message}"; }

            try
            {
                // 2) 与新版协同中心互相同步全院账号与角色（请求体 SHA-256 + ECDSA + nonce 防重放；严格验签响应后再合并）
                const string syncPath = "/api/v2/hub/sync-users";
                // 带上本中心的花名册版本，供对端抬高它的版本下限（防「同版本不同内容」互换）
                var payloadJson = System.Text.Json.JsonSerializer.Serialize(
                    new { users = HubStore.ListUsersIncludingTombstones(), rosterVersion = HubStore.RosterVersion }, jsonOpts);
                var reqNonce = Guid.NewGuid().ToString("N");
                using var req = new HttpRequestMessage(HttpMethod.Post, $"{peerUrl}{syncPath}");
                foreach (var (hk, hv) in Identity.SignSyncPayload("POST", syncPath, payloadJson, reqNonce))
                    req.Headers.TryAddWithoutValidation(hk, hv);
                req.Content = new StringContent(payloadJson, System.Text.Encoding.UTF8, "application/json");
                using var resp = await HubSyncHttp().SendAsync(req, ct);
                if (resp.IsSuccessStatusCode)
                {
                    var body = await resp.Content.ReadAsStringAsync(ct);
                    using var uDoc = System.Text.Json.JsonDocument.Parse(body);
                    var r = uDoc.RootElement;
                    var respUsersJson = r.TryGetProperty("usersJson", out var ujP) ? ujP.GetString() ?? "" : "";
                    var respDev = r.TryGetProperty("hubDeviceId", out var hdP) ? hdP.GetString() ?? "" : "";
                    var respTs = r.TryGetProperty("ts", out var tsP) ? tsP.GetString() ?? "" : "";
                    var respNonce = r.TryGetProperty("nonce", out var nP) ? nP.GetString() ?? "" : "";
                    var respSha = r.TryGetProperty("bodySha256", out var shP) ? shP.GetString() ?? "" : "";
                    var respSig = r.TryGetProperty("signature", out var sgP) ? sgP.GetString() ?? "" : "";

                    var trustedKeys = new List<string>();
                    if (Config.TrustedPeerHubPublicKeys is { Count: > 0 })
                        trustedKeys.AddRange(Config.TrustedPeerHubPublicKeys);
                    if (!string.IsNullOrWhiteSpace(Config.Fence.PinnedHubPublicKeyPem))
                        trustedKeys.Add(Config.Fence.PinnedHubPublicKeyPem);

                    // P2-8：优先验「绑定响应签名」（绑定本次请求的 nonce + 对端花名册版本，防响应重放/替换），
                    // 对端是老中心（没有 signatureBound）时回退旧版无绑定签名，双中心灰度共存不受影响。
                    var respBoundSig = r.TryGetProperty("signatureBound", out var sbP) ? sbP.GetString() ?? "" : "";
                    long boundRosterVersion = 0;
                    if (r.TryGetProperty("rosterVersion", out var brvP) && brvP.TryGetInt64(out var brv)) boundRosterVersion = brv;
                    else if (r.TryGetProperty("roster_version", out var brvP2) && brvP2.TryGetInt64(out var brv2)) boundRosterVersion = brv2;
                    bool verified = false;
                    if (!string.IsNullOrWhiteSpace(respBoundSig))
                    {
                        verified = trustedKeys.Any(k => NodeIdentityStore.VerifySyncPayload(
                            k, "RESP", syncPath, respUsersJson, respDev, respTs, respNonce, respSha, respBoundSig,
                            bindReqNonce: string.IsNullOrWhiteSpace(reqNonce) ? null : reqNonce,
                            rosterVersion: boundRosterVersion));
                    }
                    if (!verified)
                    {
                        verified = trustedKeys.Any(k => NodeIdentityStore.VerifySyncPayload(
                            k, "RESP", syncPath, respUsersJson, respDev, respTs, respNonce, respSha, respSig));
                    }
                    if (verified && !string.IsNullOrWhiteSpace(respUsersJson))
                    {
                        var remoteUsers = System.Text.Json.JsonSerializer.Deserialize<List<HubUserAccount>>(respUsersJson, jsonOpts);
                        long remoteRosterVersion = 0;
                        if (r.TryGetProperty("rosterVersion", out var rrvP) && rrvP.TryGetInt64(out var rrv)) remoteRosterVersion = rrv;
                        else if (r.TryGetProperty("roster_version", out var rrvP2) && rrvP2.TryGetInt64(out var rrv2)) remoteRosterVersion = rrv2;
                        if (remoteUsers is { Count: > 0 })
                            HubStore.MergePeerUsers(remoteUsers, remoteRosterVersion);
                    }
                }
            }
            catch { }
        }
    }

    /// <summary>最近一次对端中心库目录桥接的结果说明（丢弃/未签名/失败），供界面与诊断查看。</summary>
    public string LastPeerBridgeNote { get; private set; } = "";

    /// <summary>
    /// 验证对端中心 /libraries 响应签名（复审 A-2）：规范串 landoc-hub-libs|sha256(body)|dev|ts|nonce，
    /// 只认 Config.TrustedPeerHubPublicKeys 与 Config.Fence.PinnedHubPublicKeyPem，绝不认管理员个人设备钥匙。
    /// </summary>
    public static bool VerifyPeerHubLibrariesSignature(IReadOnlyDictionary<string, string> headers, byte[] responseBody, IEnumerable<string>? trustedKeys)
    {
        if (headers is null || responseBody is null) return false;
        if (!headers.TryGetValue("X-LanDoc-Device", out var dev) || !headers.TryGetValue("X-LanDoc-Ts", out var ts) ||
            !headers.TryGetValue("X-LanDoc-Sig", out var sig) || !headers.TryGetValue("X-LanDoc-Nonce", out var nonce) ||
            string.IsNullOrWhiteSpace(dev) || string.IsNullOrWhiteSpace(ts) || string.IsNullOrWhiteSpace(sig) || string.IsNullOrWhiteSpace(nonce))
            return false;
        if (!long.TryParse(ts.Trim(), out var tsSec) || Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - tsSec) > 300) return false;
        try
        {
            var canonical = RegistryHubStore.HubLibrariesCanonical(Convert.ToHexString(SHA256.HashData(responseBody)).ToLowerInvariant(), dev, ts, nonce);
            var sigBytes = Convert.FromBase64String(sig.Trim());
            foreach (var pem in trustedKeys ?? [])
            {
                if (string.IsNullOrWhiteSpace(pem)) continue;
                try
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportFromPem(pem.Trim());
                    if (ecdsa.VerifyData(Encoding.UTF8.GetBytes(canonical), sigBytes, HashAlgorithmName.SHA256)) return true;
                }
                catch { }
            }
        }
        catch { }
        return false;
    }

    public static List<RegisteredLibraryEntry> ParsePeerHubLibraries(System.Text.Json.JsonElement arr)
    {
        static string GetStr(System.Text.Json.JsonElement el, params string[] names)
        {
            foreach (var n in names)
            {
                if (el.TryGetProperty(n, out var p) && p.ValueKind == System.Text.Json.JsonValueKind.String)
                    return (p.GetString() ?? "").Trim();
            }
            return "";
        }
        static int GetInt(System.Text.Json.JsonElement el, params string[] names)
        {
            foreach (var n in names)
            {
                if (el.TryGetProperty(n, out var p) && p.TryGetInt32(out var v))
                    return v;
            }
            return 0;
        }
        static List<string>? GetStrList(System.Text.Json.JsonElement el, params string[] names)
        {
            foreach (var n in names)
            {
                if (el.TryGetProperty(n, out var p) && p.ValueKind == System.Text.Json.JsonValueKind.Array)
                    return p.EnumerateArray().Select(x => x.GetString() ?? "").Where(s => s.Length > 0).ToList();
            }
            return null;
        }
        static Dictionary<string, string>? GetStrMap(System.Text.Json.JsonElement el, params string[] names)
        {
            foreach (var n in names)
            {
                if (el.TryGetProperty(n, out var p) && p.ValueKind == System.Text.Json.JsonValueKind.Object)
                {
                    var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var prop in p.EnumerateObject())
                        map[prop.Name.Trim()] = (prop.Value.GetString() ?? "").Trim();
                    return map;
                }
            }
            return null;
        }
        // v1.3.7：主备中心桥接时一并保留分库明细（缺失则 null，老中心照旧）
        static List<SharedLibraryInfo>? GetSharedLibraries(System.Text.Json.JsonElement el)
        {
            foreach (var n in new[] { "shared_libraries", "sharedLibraries", "SharedLibraries" })
            {
                if (!el.TryGetProperty(n, out var p) || p.ValueKind != System.Text.Json.JsonValueKind.Array) continue;
                var list = new List<SharedLibraryInfo>();
                foreach (var it in p.EnumerateArray())
                {
                    if (list.Count >= 64) break;
                    if (it.ValueKind != System.Text.Json.JsonValueKind.Object) continue;
                    var name = it.TryGetProperty("name", out var nmP) && nmP.ValueKind == System.Text.Json.JsonValueKind.String
                        ? (nmP.GetString() ?? "").Trim() : "";
                    if (name.Length == 0) continue;
                    var id = it.TryGetProperty("id", out var idP) && idP.ValueKind == System.Text.Json.JsonValueKind.String
                        ? (idP.GetString() ?? "").Trim() : "";
                    int dc = 0;
                    if (it.TryGetProperty("doc_count", out var dcP) && dcP.TryGetInt32(out var dcV)) dc = dcV;
                    else if (it.TryGetProperty("docCount", out var dcC) && dcC.TryGetInt32(out var dcW)) dc = dcW;
                    if (id.Length > 64) id = id[..64];
                    if (name.Length > 60) name = name[..60];
                    list.Add(new SharedLibraryInfo(id, name, Math.Max(0, dc)));
                }
                return list;
            }
            return null;
        }

        var list = new List<RegisteredLibraryEntry>();
        if (arr.ValueKind != System.Text.Json.JsonValueKind.Array) return list;
        foreach (var el in arr.EnumerateArray())
        {
            var ip = GetStr(el, "ip", "Ip");
            var port = GetInt(el, "port", "Port");
            var key = GetStr(el, "key", "Key");
            if (string.IsNullOrEmpty(key) && !string.IsNullOrEmpty(ip) && port > 0)
                key = $"{ip}:{port}";
            if (string.IsNullOrEmpty(key) || string.IsNullOrEmpty(ip) || port <= 0)
                continue;

            var https = el.TryGetProperty("https", out var hp) && hp.ValueKind == System.Text.Json.JsonValueKind.True;
            list.Add(new RegisteredLibraryEntry
            {
                Key = key,
                Name = GetStr(el, "name", "Name"),
                Ip = ip,
                Port = port,
                Https = https,
                LibName = GetStr(el, "lib_name", "libName", "LibName"),
                LibNames = GetStr(el, "lib_names", "libNames", "LibNames"),
                SharedLibraries = GetSharedLibraries(el),
                DocCount = Math.Max(0, GetInt(el, "doc_count", "docCount", "DocCount")),
                Version = GetStr(el, "version", "Version"),
                Department = GetStr(el, "department", "Department"),
                Scope = GetStr(el, "scope", "Scope"),
                AllowCidrs = GetStrList(el, "allow_cidrs", "allowCidrs", "AllowCidrs"),
                DenyCidrs = GetStrList(el, "deny_cidrs", "denyCidrs", "DenyCidrs"),
                AllowPeople = GetStrMap(el, "allow_people", "allowPeople", "AllowPeople"),
                BridgedFromPeer = true
            });
        }
        return list;
    }

    private List<string> GetDistinctPeerHubUrls()
    {
        var list = new List<string>();
        var scheme = HubUsesHttps ? "https" : "http";
        var selfAuthority = string.IsNullOrWhiteSpace(Fence.Current.ActiveIp) || ActiveHubPort is null
            ? ""
            : $"{scheme}://{Fence.Current.ActiveIp}:{ActiveHubPort}";
        var localAuthority = ActiveHubPort is null ? "" : $"{scheme}://127.0.0.1:{ActiveHubPort}";
        // 兼容：切换到 HTTPS 后，历史配置里可能还留着 http:// 的同机地址，也要当作自己排除掉
        var legacySelf = string.IsNullOrWhiteSpace(Fence.Current.ActiveIp) || ActiveHubPort is null
            ? ""
            : $"http://{Fence.Current.ActiveIp}:{ActiveHubPort}";
        var legacyLocal = ActiveHubPort is null ? "" : $"http://127.0.0.1:{ActiveHubPort}";

        void AddIfPeer(string? raw)
        {
            var u = (raw ?? "").Trim().TrimEnd('/');
            if (string.IsNullOrEmpty(u)) return;
            if (u.Equals(selfAuthority, StringComparison.OrdinalIgnoreCase) ||
                u.Equals(localAuthority, StringComparison.OrdinalIgnoreCase) ||
                u.Equals(legacySelf, StringComparison.OrdinalIgnoreCase) ||
                u.Equals(legacyLocal, StringComparison.OrdinalIgnoreCase))
                return;
            if (!list.Contains(u, StringComparer.OrdinalIgnoreCase))
                list.Add(u);
        }

        AddIfPeer(Config.RegistryUrl);
        foreach (var b in Config.BackupRegistryUrls ?? [])
            AddIfPeer(b);
        return list;
    }

    private async Task RunAccountRefreshLoopAsync(CancellationToken ct)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(2), ct); } catch { return; }
        while (!ct.IsCancellationRequested)
        {
            await RefreshAccountSessionOnceAsync(ct);
            try { await Task.Delay(TimeSpan.FromMinutes(10), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    public async Task RefreshAccountSessionOnceAsync(CancellationToken ct = default)
    {
        if (Config.EnableHubServer) return;
        UserAccountSession? cur;
        long startGen;
        lock (_sessionLock)
        {
            cur = Config.AccountSession;
            startGen = _sessionGeneration;
            if (!HasValidAccountSession)
                ClampMemberShareScopes();
        }
        if (cur is null || string.IsNullOrWhiteSpace(cur.Username))
            return;

        var hubUrl = (cur.HubUrl ?? Config.RegistryUrl ?? "").Trim().TrimEnd('/');
        if (string.IsNullOrEmpty(hubUrl)) return;

        try
        {
            const string refreshPath = "/api/v2/auth/refresh";
            var refreshBody = System.Text.Json.JsonSerializer.Serialize(new { username = cur.Username, deviceId = Identity.DeviceId });
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{hubUrl}{refreshPath}");
            foreach (var (hk, hv) in HubRequestSigning.Sign(Identity, Federation.HubSupportsV2Signature, "POST", refreshPath, cur.Username, hubUrl, refreshBody))
                req.Headers.TryAddWithoutValidation(hk, hv);
            req.Content = new StringContent(refreshBody, System.Text.Encoding.UTF8, "application/json");

            using var resp = await HubSyncHttp().SendAsync(req, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            if ((int)resp.StatusCode == 403)
            {
                using var errDoc = System.Text.Json.JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
                if (errDoc.RootElement.TryGetProperty("revoked", out var rv) && rv.GetBoolean())
                {
                    lock (_sessionLock)
                    {
                        if (_sessionGeneration != startGen) return;
                        _sessionGeneration++;
                        Config.AccountSession = null;
                        ClampMemberShareScopes();
                        SaveConfig();
                    }
                    RuntimeStatusChanged?.Invoke();
                }
                return;
            }
            if (!resp.IsSuccessStatusCode) return;

            using var okDoc = System.Text.Json.JsonDocument.Parse(body);
            if (!okDoc.RootElement.TryGetProperty("session", out var sEl)) return;
            var fresh = System.Text.Json.JsonSerializer.Deserialize<UserAccountSession>(
                sEl.GetRawText(), new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (fresh is null || !NodeIdentityStore.VerifyAccountSession(fresh, Identity.DeviceId, Config.Fence.PinnedHubPublicKeyPem))
                return;

            fresh.HubUrl = hubUrl;
            lock (_sessionLock)
            {
                if (_sessionGeneration != startGen) return;
                _sessionGeneration++;
                Config.AccountSession = fresh;
                if (!string.IsNullOrWhiteSpace(fresh.Username))
                    Config.OwnerName = fresh.Username.Trim();
                if (!string.IsNullOrWhiteSpace(fresh.Department))
                    Config.Department = fresh.Department.Trim();
                ClampMemberShareScopes();
                SaveConfig();
            }
            RuntimeStatusChanged?.Invoke();
        }
        catch { }
    }

    public async ValueTask DisposeAsync()
    {
        _accountRefreshCts?.Cancel();
        _accountRefreshCts?.Dispose();
        _hubSyncCts?.Cancel();
        _hubSyncCts?.Dispose();
        HubSyncHttp().Dispose();
        Federation.Dispose();
        Coordinator.Dispose();
        Fence.Dispose();
        if (_hubApp is not null)
        {
            try { await _hubApp.StopAsync(); await _hubApp.DisposeAsync(); } catch { }
        }
        if (_mainApp is not null)
        {
            try { await _mainApp.StopAsync(); await _mainApp.DisposeAsync(); } catch { }
        }
        if (_ownsShareCertificate) ShareCertificate?.Dispose();
        _hubLock.Dispose();
        SettingsLock.Dispose();
    }
}
