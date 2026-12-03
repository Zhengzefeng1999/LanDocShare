using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Text;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;

namespace LanDocShare.Converters;

public sealed record LibraryRuntimeProgress(
    string LibraryId,
    string Phase, // "serving" | "converting" | "paused" | "mounted" | "queued" | "error"
    int TotalDocs,
    int VisibleDocs,
    int ConvertedThisRun,
    int PendingDocs,
    int EtaSeconds,
    int FailedDocs,
    int GoneDocs,
    int WithdrawnDocs,
    string LastScanAt,
    string CurrentFile,
    string Message,
    long ScanDoneTick = 0,   // 这个库最近一次「一轮处理结束」的时刻（Unix 毫秒）。界面据此判断「我点的更新做完了没有」，不再靠猜
    // P2-2：这一轮到底成没成。此前界面只看 ScanDoneTick 变新，挂载源读不出来时时间戳照样变新，卡片就误报「已完成更新」。
    string LastScanOutcome = "",   // "ok" | "failed" | "cancelled" | "partial"，空 = 还没跑过
    string LastScanMessage = "",
    // v1.3.2：已忽略（持久跳过直到显式恢复）的失败文档数，与活跃失败分开展示。
    int IgnoredFailedDocs = 0);

/// <summary>
/// v1.3.2 #10：本机「库共享状态」的统一口径。
/// 左上角面板与「共享与成员管理」页都只能读它，不得再各自数一遍。
/// </summary>
/// <param name="DeptSharedConfigured">已配置且启用的部门共享库数（暂停时也保留真实配置数）。</param>
/// <param name="DeptSharedActive">实际对外共享中的库数（暂停 / 围栏锁定 → 0）。</param>
/// <param name="LocalOnlyCount">已配置且启用的「仅本机自用」库数。</param>
/// <param name="DisabledCount">已停用（profile.Enabled == false）的库数。</param>
/// <param name="UnavailableCount">已启用但打不开 / 索引异常的库数。</param>
/// <param name="SharingPaused">对外共享是否已被暂停（含围栏锁定）。</param>
public sealed record LibrarySharingSummary(
    int DeptSharedConfigured,
    int DeptSharedActive,
    int LocalOnlyCount,
    int DisabledCount,
    int UnavailableCount,
    bool SharingPaused)
{
    /// <summary>已配置库总数（含停用与不可用），用于自检「没漏数」。 </summary>
    public int TotalConfigured => DeptSharedConfigured + LocalOnlyCount + DisabledCount + UnavailableCount;
}

/// <summary>
/// 多知识库索引与实时监听总协调器：
/// 1) 维护所有 LibraryIndex 实例（含自建库与挂载的外部 index.db 库）
/// 2) 对自建库的明文文件（.md/.txt/.docx/.pptx/文字层.pdf）通过 FileSystemWatcher 实现秒级静默增量入库！
/// 3) 对挂载库的 markdown 目录同样实时监听增量同步
/// 4) 对透明加密/旧 OLE/扫描件自动排入后台工作线程，支持「空闲转换」或「立即全量更新 / 随时停止」
///
/// 复审第十轮（D 报告）加固：
/// - D-1：OLE 复合文档含 VBA 存储 → 不交给 Office COM，记失败 macro_suspicious
/// - D-4：按扩展名的输入大小上限（too_large）；zip/PDF/OCR 上限在各自转换器里
/// - D-6：Office 崩溃 → 重建 COM 会话而不是整轮失败（OfficeComCrashedException）
/// - D-7/D-8：跳过 reparse point（junction/符号链接）；源目录包含 DataDir 时把 DataDir 排除
/// - D-9：自建库也订阅 Deleted/Renamed，立刻打 source_missing 标记并唤醒增量刷新
/// - D-10：单个挂载 index.db 损坏只让该库不可用，不再拖垮整个宿主
/// - D-11：文本编码先看 BOM（UTF-8/UTF-16 LE/BE），GBK 退路用 GB18030，不再依赖别的类的静态构造副作用
/// - D-15：监听器快速通道与全量扫描共用同一份目录跳过规则
/// </summary>
public sealed class LibraryIndexingCoordinator : IDisposable
{
    static LibraryIndexingCoordinator()
    {
        // GB18030/GBK 代码页必须先注册（D-11：原来依赖 NetworkUtils 的静态构造先执行）
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    // ---------------- 输入上限（D-4；v1.3.2 #4 起按「大文件转换上限」设置可配，以下常量仅为缺省值） ----------------
    /// <summary>OOXML（zip）文档上限（缺省）。</summary>
    public const long MaxOoxmlInputBytes = 100L << 20;
    /// <summary>PDF 上限（缺省；文字层抽取与 OCR 各自还有更严的内部上限）。</summary>
    public const long MaxPdfInputBytes = 200L << 20;
    /// <summary>纯文本上限（缺省）。</summary>
    public const long MaxTextInputBytes = 20L << 20;
    /// <summary>其它（.doc/.ppt/.wps/.dps 等走 COM 的二进制文档）上限（缺省）。</summary>
    public const long MaxBinaryInputBytes = 200L << 20;

    /// <summary>缺省限额（未传 ConversionLimits 时的行为，与 v1.3.1 完全一致）。</summary>
    public static long MaxInputBytesFor(string ext) => ConversionLimits.Default.MaxInputBytesFor(ext);

    /// <summary>单篇「提高限额并重试」的一次性放宽覆盖：key = libId|relMd → 放宽后的限额。转换该篇时生效一次后移除。</summary>
    private readonly ConcurrentDictionary<string, ConversionLimits> _relaxedOverrides = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// 测试缝：主队列与「单篇切备选组件」共用的 COM 会话工厂。
    /// 默认 null = 真实构造；测试注入后用 instanceFactory 会话（不启动真实 Office）验证选组件与 failover 逻辑。
    /// </summary>
    internal static Func<string[], string[], StaComSession>? ComSessionFactoryForTests { get; set; }

    private static StaComSession CreateComSession(string[] progIds, string[] procNames)
        => ComSessionFactoryForTests is not null ? ComSessionFactoryForTests(progIds, procNames) : new StaComSession(progIds, procNames);

    private readonly Func<WorkspaceConfig> _getConfig;
    private readonly ConcurrentDictionary<string, LibraryIndex> _indices = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, LibraryRuntimeProgress> _progress = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _unavailable = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, (string LibId, string FullPath, DateTime DueAt, bool Deleted)> _debouncedChanges = new(StringComparer.OrdinalIgnoreCase);
    private readonly ManualResetEventSlim _wakeWorker = new(false);
    private readonly CancellationTokenSource _cts = new();

    private volatile bool _forceImmediateRun;
    /// <summary>挂载库是否已经同步过（启动后第一次要同步；之后只在显式扫描或源文件变动时同步）。</summary>
    private volatile bool _mountSyncedOnce;
    /// <summary>监听到源文件 / 索引有变动：直到真的同步过一次才清。队列本身 1.2 秒就清空了，不能直接拿它判断。</summary>
    private volatile bool _mountDirty;
    // P2-10：按库的自建库脏标记（替代旧的全局单一 _sourceDirty）。
    // 旧实现的问题：忙碌期手动点 A 库「立即更新」，那轮定向扫描结束时全局认领把 _sourceDirty 清掉，
    // B 库在忙碌期攒下的待办也被一并抹掉，文档永远转换不了。现在每个库自己的变动只标自己，
    // 并且只有这个库真正扫完（Completed / PartialUnreachable）才移除；被中断就留着，下轮重扫。
    private readonly ConcurrentDictionary<string, byte> _dirtySourceLibs = new(StringComparer.OrdinalIgnoreCase);
    // v1.3.2：每个自建库的单调递增变更代次。文件事件/防抖只把代次 +1，不清标记；
    // 一轮扫描开始前记下 claimedGen，扫完后【只有代次仍然等于 claimedGen】才允许清脏标记——
    // 否则（扫描期间来了新事件）标记保留给下一轮，绝不丢。
    private readonly ConcurrentDictionary<string, long> _dirtySourceGen = new(StringComparer.OrdinalIgnoreCase);
    // v1.3.2：启动 / 升级 / 新建自建库时的补扫标记：走一轮轻量增量扫描，把「盘上已有但还没入库」的文档补进来。
    // 完整扫完（Completed / PartialUnreachable）才移出；中断就留着，恢复后自动继续。
    private readonly ConcurrentDictionary<string, byte> _sourceNeedsInitialScan = new(StringComparer.OrdinalIgnoreCase);
    // v1.3.2：当前正在执行转换 / 挂载同步的库 Id（单工作线程顺序处理，同一时刻至多一个）。
    // 空串 = 空闲。用于：① 快照保护（活跃进度不被「忽略/重试/保存设置」覆盖）；② scan-one 的 running/queued 判定。
    private string _activeWorkingLibId = "";
    // v1.3.2：已受理但还在排队等别的库扫完的「立即更新」请求；快照据此把卡片标成 phase="queued"。
    private readonly ConcurrentDictionary<string, byte> _queuedScanLibs = new(StringComparer.OrdinalIgnoreCase);
    // 每个库最近一次「一轮处理结束」的时刻。卡片上的「立即更新」点下去之后，界面等的就是它变新。
    private readonly ConcurrentDictionary<string, long> _scanDone = new(StringComparer.Ordinal);
    // 运行中新建（或换了来源）的挂载库：还没同步过一次，要等下一轮主循环来同步。
    // 不记下来的话它哪条同步条件都不占（程序早就启动过了、没人点扫描、新目录上的监听器还没收到事件），
    // 卡片就一直 0 篇、「等待校验来源」（2026-12-01 笔记本真机实测：普通成员第一次用「挂载已有知识库」）。
    private readonly ConcurrentDictionary<string, byte> _mountNeedsFirstSync = new(StringComparer.Ordinal);
    /// <summary>被单独点「重试」的库：下一轮只对它们跑一遍（非强制），不牵连别的库。</summary>
    private readonly ConcurrentDictionary<string, byte> _pendingRetryLibs = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>本轮扫描因为 Office 卡住而提前结束的原因（worker 循环用它改写「已完成」的提示，避免误报「已是最新」）。</summary>
    private string? _passAbortedReason;
    private volatile bool _abortCurrentRun;
    private readonly object _watcherLock = new();
    private readonly object _reloadLock = new();
    /// <summary>
    /// v1.3.4 #3：正在整库迁移（复制/切换）中的库。迁移期间绝不能重新打开旧 DataDir——
    /// ReloadLibraries / TryRecoverUnavailableLibraries 必须跳过它们，卡片快照也要如实标 phase="migrating"。
    /// 由 TryDetachLibraryForMigration 登记、ReattachAfterMigration 的 finally 清除。
    /// </summary>
    private readonly ConcurrentDictionary<string, byte> _migratingLibs = new(StringComparer.OrdinalIgnoreCase);

    public event Action? StateChanged;
    public event Action<string>? NotificationRequested;

    /// <summary>v1.3.2：某库此刻是否正在转换 / 挂载同步（活跃工作占位）。</summary>
    public bool IsLibraryActivelyWorking(string libId)
    {
        var cur = Volatile.Read(ref _activeWorkingLibId);
        return !string.IsNullOrEmpty(cur) && cur.Equals(libId, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>v1.3.4 #3：该库是否正在整库迁移中（复制/切换期间绝不允许重开旧目录或接受并发写操作）。</summary>
    public bool IsLibraryMigrating(string libId)
        => !string.IsNullOrWhiteSpace(libId) && _migratingLibs.ContainsKey(libId);

    /// <summary>v1.3.4 #3：当前处于迁移中的库 Id（快照 / 只读展示用）。</summary>
    public IReadOnlyCollection<string> MigratingLibraryIds => _migratingLibs.Keys.ToList();

    /// <summary>
    /// v1.3.4 #3：迁移中的库在摘库（Dispose 索引）之后就不在 <c>_indices</c> 里了，
    /// 但界面仍需看到这张卡片（显示「正在迁移…」并禁用编辑 / 迁移 / 删除）。
    /// 这里合成一份 phase="migrating" 的只读进度快照，沿用摘库前的计数（数字不会突然归零）；
    /// 该库已不在配置里（迁移中被人删掉）时返回 null。
    /// </summary>
    public LibraryRuntimeProgress? GetMigratingLibraryProgress(string libId)
    {
        if (string.IsNullOrWhiteSpace(libId) || !_migratingLibs.ContainsKey(libId)) return null;
        if (!_getConfig().Libraries.Any(l => l.Id.Equals(libId, StringComparison.OrdinalIgnoreCase))) return null;
        _progress.TryGetValue(libId, out var snap);
        return new LibraryRuntimeProgress(
            libId,
            "migrating",
            snap?.TotalDocs ?? 0,
            snap?.VisibleDocs ?? 0,
            0, 0, 0,
            snap?.FailedDocs ?? 0,
            snap?.GoneDocs ?? 0,
            snap?.WithdrawnDocs ?? 0,
            snap?.LastScanAt ?? "",
            "",
            "该知识库正在整库搬迁，请等待完成",
            ScanDoneTick: _scanDone.GetValueOrDefault(libId),
            LastScanOutcome: snap?.LastScanOutcome ?? "",
            LastScanMessage: "正在迁移存储位置…");
    }

    private void SetActiveWorkingLibrary(string? libId)
    {
        Volatile.Write(ref _activeWorkingLibId, libId ?? "");
        if (!string.IsNullOrEmpty(libId)) _queuedScanLibs.TryRemove(libId, out _);
    }

    /// <summary>构造失败（如挂载的 index.db 不是 SQLite）而被标记为不可用的库：libId → 可读原因（D-10）。</summary>
    public IReadOnlyDictionary<string, string> UnavailableLibraries
        => new ReadOnlyDictionary<string, string>(_unavailable.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase));

    public LibraryIndexingCoordinator(Func<WorkspaceConfig> getConfig)
    {
        _getConfig = getConfig;
        ReloadLibraries();
    }

    public void Start()
    {
        _ = Task.Run(() => BackgroundWorkerLoopAsync(_cts.Token));
        _ = Task.Run(() => DebounceFlushLoopAsync(_cts.Token));
    }

    public void ReloadLibraries()
    {
        lock (_reloadLock)
        {
            var profiles = _getConfig().Libraries.ToArray();
            var activeIds = profiles.Select(l => l.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var staleId in _indices.Keys.Where(k => !activeIds.Contains(k)))
            {
                if (_indices.TryRemove(staleId, out var oldIdx)) oldIdx.Dispose();
                _mountNeedsFirstSync.TryRemove(staleId, out _);
                _progress.TryRemove(staleId, out _);
                _dirtySourceLibs.TryRemove(staleId, out _);
                _dirtySourceGen.TryRemove(staleId, out _);
                _sourceNeedsInitialScan.TryRemove(staleId, out _);
                _pendingRetryLibs.TryRemove(staleId, out _);
                _queuedScanLibs.TryRemove(staleId, out _);
            }
            foreach (var staleId in _unavailable.Keys.Where(k => !activeIds.Contains(k)).ToList())
            {
                _unavailable.TryRemove(staleId, out _);
                _progress.TryRemove(staleId, out _);
            }

            foreach (var lib in profiles)
            {
                // v1.3.4 #3：正在整库迁移中的库「绝不重开」——此时旧 DataDir 的文件锁已释放，
                // 一旦在这里按配置重开，就会在复制途中把旧库又挂回来，迁移完切配置后留下两套索引。
                if (_migratingLibs.ContainsKey(lib.Id)) continue;
                LibraryIndex? index = null;
                if (_indices.TryGetValue(lib.Id, out var existing))
                {
                    if (existing.Profile.Mode != lib.Mode ||
                        existing.Profile.DataDir != lib.DataDir ||
                        existing.Profile.MountedIndexDbPath != lib.MountedIndexDbPath ||
                        existing.Profile.MountedMarkdownDir != lib.MountedMarkdownDir ||
                        !string.Equals(NormalizeDirForCompare(existing.Profile.SourceMarkdownOutputDir),
                                       NormalizeDirForCompare(lib.SourceMarkdownOutputDir), StringComparison.OrdinalIgnoreCase))
                    {
                        existing.Dispose();
                        _indices.TryRemove(lib.Id, out _);
                    }
                    else
                    {
                        existing.UpdateProfile(lib);
                        index = existing;
                    }
                }

                // P2-1：只有「新构造出来的」索引才需要首扫。复用已有实例时反复置位，会让每次保存设置
                // 都把一个 1.4 万篇的挂载库重新排进同步队列。
                bool createdNew = index is null;
                if (index is null && !TryOpenLibrary(lib, out index, out var openError))
                {
                    // D-10：单个库（典型：挂载的 index.db 被截断/替换成非 SQLite）不能拖垮整个宿主
                    MarkLibraryUnavailable(lib, openError ?? "未知错误");
                    continue;
                }
                _unavailable.TryRemove(lib.Id, out _);
                _indices[lib.Id] = index!;
                if (createdNew && lib.Mode == LibraryMode.MountedIndex) _mountNeedsFirstSync[lib.Id] = 1;   // 新建或换了来源：等下一轮同步
                // v1.3.2：新建（或升级后首次出现的）自建库登记「补扫」：走一轮轻量增量扫描，
                // 跳过已入库且未变化的文件，把已有但未入库的文档补进来；完整扫完后移出。
                // 这样启动/升级后不需要有人手动点「立即扫描更新」，已有的文档也不会被漏掉。
                if (createdNew && lib.Mode == LibraryMode.SourceFolders) _sourceNeedsInitialScan[lib.Id] = 1;
                RefreshSnapshotForLibrary(index!);
            }

            RebuildWatchers();
            _wakeWorker.Set();
        }
        StateChanged?.Invoke();
    }

    private static bool TryOpenLibrary(LibraryProfile lib, out LibraryIndex? index, out string? error)
    {
        index = null;
        error = null;
        try
        {
            index = new LibraryIndex(lib, deferInitialMountSync: true);
            return true;
        }
        catch (Exception ex)
        {
            error = $"index_db_corrupt: 无法打开{DescribeLibraryTarget(lib)}（{ex.GetType().Name}: {TrimMessage(ex.Message, 120)}）";
            return false;
        }
    }

    private static string DescribeLibraryTarget(LibraryProfile lib)
        => lib.Mode == LibraryMode.MountedIndex ? $"挂载的索引库 {Path.GetFileName(lib.MountedIndexDbPath ?? "")}" : $"知识库「{lib.Name}」的数据目录";

    private static string TrimMessage(string? message, int max)
    {
        if (string.IsNullOrWhiteSpace(message)) return "";
        var oneLine = message.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return oneLine.Length <= max ? oneLine : oneLine[..max] + "…";
    }

    private void MarkLibraryUnavailable(LibraryProfile lib, string reason)
    {
        _unavailable[lib.Id] = reason;
        _progress[lib.Id] = new LibraryRuntimeProgress(lib.Id, "error", 0, 0, 0, 0, 0, 0, 0, 0, "", "", reason);
        LastScanError = $"{lib.Name}：{reason}";
    }

    /// <summary>后台每轮顺带重试不可用的库（用户替换/修好 index.db 后不必重启）。</summary>
    private void TryRecoverUnavailableLibraries()
    {
        if (_unavailable.IsEmpty) return;
        var profiles = _getConfig().Libraries;
        bool recovered = false;
        foreach (var lib in profiles)
        {
            if (!_unavailable.ContainsKey(lib.Id)) continue;
            // v1.3.4 #3：迁移中的库不参与自动恢复（否则复制期间会按旧配置重开）
            if (_migratingLibs.ContainsKey(lib.Id)) continue;
            if (TryOpenLibrary(lib, out var index, out var error))
            {
                _indices[lib.Id] = index!;
                _unavailable.TryRemove(lib.Id, out _);
                RefreshSnapshotForLibrary(index!);
                recovered = true;
            }
            else
            {
                _unavailable[lib.Id] = error ?? "未知错误";
            }
        }
        if (recovered)
        {
            if (_unavailable.IsEmpty) LastScanError = "";
            else LastScanError = string.Join("；", _unavailable.Select(kv => $"{profiles.FirstOrDefault(l => l.Id == kv.Key)?.Name ?? kv.Key}：{kv.Value}"));
            lock (_watcherLock) RebuildWatchers();
            StateChanged?.Invoke();
        }
    }

    public LibraryIndex? GetPrimaryOrById(string? libId = null)
    {
        var cfg = _getConfig();
        if (!string.IsNullOrWhiteSpace(libId) && _indices.TryGetValue(libId!, out var found))
            return found;
        var firstEnabled = cfg.Libraries.FirstOrDefault(l => l.Enabled) ?? cfg.Libraries.FirstOrDefault();
        if (firstEnabled is not null && _indices.TryGetValue(firstEnabled.Id, out var primary))
            return primary;
        return _indices.Values.FirstOrDefault();
    }

    public IReadOnlyList<(LibraryProfile Profile, LibraryIndex Index, LibraryRuntimeProgress Progress)> GetAllLibraryStates()
    {
        var cfg = _getConfig();
        var list = new List<(LibraryProfile, LibraryIndex, LibraryRuntimeProgress)>();
        foreach (var lib in cfg.Libraries)
        {
            if (!_indices.TryGetValue(lib.Id, out var idx) || !ReferenceEquals(lib, idx.Profile)) continue;
            var prog = _progress.GetValueOrDefault(lib.Id) ?? RefreshSnapshotForLibrary(idx);
            list.Add((lib, idx, prog));
        }
        return list;
    }

    /// <summary>
    /// v1.3.2 #10（院内反馈）：左上角与「共享与成员管理」页必须用同一口径报库数。
    /// 以前左上角按界面上可见的库算、共享页按 profile.enabled/scope 算，两处对不上——
    /// 尤其是「已停用」「挂载失败不可用」的库，一处算进去一处不算。
    /// 这里统一基于**全部已配置库**（合并 _indices / _unavailable / Enabled == false）计算，
    /// 且 DeptSharedActive 把暂停与围栏锁定都算成 0（配置数保留，好让用户知道“本来共享了几个”）。
    /// </summary>
    /// <param name="fenceAllowed">内网围栏当前是否允许对外共享（由调用方从 Fence.Current.IsAllowedToShare 传入）。</param>
    public LibrarySharingSummary GetLibrarySharingSummary(bool fenceAllowed)
    {
        var cfg = _getConfig();
        bool paused = cfg.Paused || !fenceAllowed;
        int deptConfigured = 0, deptActive = 0, localOnly = 0, disabled = 0, unavailable = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var lib in cfg.Libraries)
        {
            var libId = lib.Id ?? "";
            if (!seen.Add(libId)) continue;
            bool openable = _indices.ContainsKey(libId);
            if (!lib.Enabled)
            {
                disabled++;
                continue;
            }
            // 已启用但打不开（挂载的 index.db 坏了 / 不是 SQLite）→ 既不算共享也不算自用，单列一项。
            if (!openable)
            {
                unavailable++;
                continue;
            }
            if (lib.Scope == ShareScope.Department)
            {
                deptConfigured++;
                if (!paused) deptActive++;
            }
            else
            {
                localOnly++;
            }
        }
        // 配置里有、但既不在 _indices 也不在 _unavailable 的（重载瞬间的过渡态）：上面已按 unavailable 记，
        // 这里只保证「已启用库总数 = 部门共享 + 仅本机自用 + 不可用」，不会凭空少报。
        return new LibrarySharingSummary(deptConfigured, deptActive, localOnly, disabled, unavailable, paused);
    }

    public (int TotalVisibleDocs, string PrimaryName, bool AnyBuilding) GetWorkspaceSummary()
    {
        var all = GetAllLibraryStates();
        int docs = all.Where(x => x.Profile.Enabled).Sum(x => x.Progress.VisibleDocs);
        string name = all.FirstOrDefault().Profile?.Name ?? $"{_getConfig().OwnerName}的资料库";
        bool building = all.Any(x => x.Progress.Phase == "converting");
        return (docs, name, building);
    }

    /// <summary>最近一次单库扫描失败的原因（单库隔离，不影响其他库继续建库）。界面可提示。</summary>
    public string LastScanError { get; private set; } = "";

    public void TriggerImmediateScanAll()
    {
        _abortCurrentRun = false;
        _forceImmediateRun = true;
        _wakeWorker.Set();
    }

    /// <summary>
    /// 只重试指定库的转换失败项：清掉这个库的失败标记（单篇或全部），再让后台对这一个库跑一轮非强制扫描。
    /// 不碰别的库——此前重试走的是全局扫描，挂载库会被顺带强制整库重读一遍。
    /// </summary>
    public void RetryFailures(string libId, string? relPath = null)
    {
        if (string.IsNullOrWhiteSpace(libId) || !_indices.TryGetValue(libId, out var idx)) return;
        if (idx.Profile.Mode == LibraryMode.MountedIndex) return;   // 挂载库没有转换失败，忽略
        idx.ClearFailureForRetry(string.IsNullOrWhiteSpace(relPath) ? null : relPath);
        _pendingRetryLibs[libId] = 1;
        _wakeWorker.Set();
        RefreshSnapshotForLibrary(idx);
    }

    /// <summary>
    /// 只扫这一个库（用户在某张卡片上点「立即更新」）：不碰其它库。挂载库也只做一次增量同步。
    /// </summary>
    /// <summary>测试用：替换「用户是否空闲」的判断。null = 用真实的 SystemIdleDetector。</summary>
    public Func<bool>? IsUserIdleOverrideForTests { get => _isUserIdleOverride; set => _isUserIdleOverride = value; }
    private Func<bool>? _isUserIdleOverride;

    public void ScanLibrary(string libId)
    {
        ScanLibraryWithState(libId);
    }

    /// <summary>
    /// v1.3.2：只扫这一个库，返回 (TaskId, State)。
    /// State = "running"（当前空闲 / 就是在转这个库）或 "queued"（已有其它库在转换中，本次请求已排进队列）。
    /// 排队中的库在快照里标 phase="queued"，前端据此展示「已加入更新队列」。
    /// </summary>
    public (string TaskId, string State) ScanLibraryWithState(string libId)
    {
        if (string.IsNullOrWhiteSpace(libId) || !_indices.ContainsKey(libId)) return ("", "unknown");
        _pendingRetryLibs[libId] = 1;
        _wakeWorker.Set();
        var taskId = $"{libId}-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds():x}-{Guid.NewGuid().ToString("N")[..6]}";
        bool busyElsewhere = !IsLibraryActivelyWorking(libId) && !string.IsNullOrEmpty(Volatile.Read(ref _activeWorkingLibId));
        if (busyElsewhere)
        {
            _queuedScanLibs[libId] = 1;
            // 立刻重建快照，让前端马上看到「排队中」，而不是等下一轮刷新
            if (_indices.TryGetValue(libId, out var idx)) RefreshSnapshotForLibrary(idx);
            return (taskId, "queued");
        }
        return (taskId, "running");
    }

    /// <summary>
    /// v1.3.2：「恢复并重试」单篇被忽略 / 失败的文档：删除该文件的失败记录与忽略标记（连同 size+mtime 指纹），
    /// 然后只把这一个库排进定向队列——其它库完全不受影响。
    /// </summary>
    public bool RestoreAndRetryFailure(string libId, string relPath)
    {
        if (string.IsNullOrWhiteSpace(libId) || !_indices.TryGetValue(libId, out var idx)) return false;
        if (idx.Profile.Mode == LibraryMode.MountedIndex) return false;   // 挂载库没有转换失败
        bool removed = idx.RestoreFailureForRetry(relPath);
        _pendingRetryLibs[libId] = 1;
        _wakeWorker.Set();
        RefreshSnapshotForLibrary(idx);
        return removed;
    }

    /// <summary>
    /// v1.3.2 #4：「提高本篇限额并重试」——为该 (libId, relPath) 登记一次性放宽覆盖
    ///（当前配置上限 ×3 且至少 500 MB / 200M 字符），清除该文件的失败记录（含 size+mtime 指纹，
    /// 绕过同版本跳过）并单库定向入队。覆盖在该篇下一次转换时生效一次后移除。
    /// </summary>
    public bool RetryRelaxed(string libId, string relPath)
    {
        if (string.IsNullOrWhiteSpace(libId) || !_indices.TryGetValue(libId, out var idx)) return false;
        if (idx.Profile.Mode == LibraryMode.MountedIndex) return false;
        var relaxed = ConversionLimits.FromConfig(_getConfig()).Relax();
        _relaxedOverrides[RelaxedOverrideKey(libId, relPath)] = relaxed;
        idx.RestoreFailureForRetry(relPath);
        _pendingRetryLibs[libId] = 1;
        _wakeWorker.Set();
        RefreshSnapshotForLibrary(idx);
        return true;
    }

    private static string RelaxedOverrideKey(string libId, string relMd)
        => $"{libId}|{(relMd ?? "").Replace('\\', '/').Trim()}";

    /// <summary>测试缝：查看某篇的一次性放宽覆盖。</summary>
    internal ConversionLimits? GetRelaxedOverrideForTests(string libId, string relMd)
        => _relaxedOverrides.GetValueOrDefault(RelaxedOverrideKey(libId, relMd));

    /// <summary>
    /// v1.3.2 #4：用户调高任一「大文件转换上限」并保存设置后，自动清理受旧门槛拦截的
    /// too_large / ocr_too_large / flat_opc_too_large 失败记录，并把对应自建库排进增量扫。
    /// <paramref name="previous"/> 是保存前的配置（确认上限确实被调高才动作）。
    /// </summary>
    public void RequeueFailuresUnblockedByLimits(WorkspaceConfig? previous)
    {
        var current = ConversionLimits.FromConfig(_getConfig());
        if (previous is not null)
        {
            var old = ConversionLimits.FromConfig(previous);
            bool anyRaised = current.PdfTextBytes > old.PdfTextBytes || current.PdfOcrBytes > old.PdfOcrBytes ||
                             current.OfficeBytes > old.OfficeBytes || current.LegacyOfficeBytes > old.LegacyOfficeBytes ||
                             current.PlainTextBytes > old.PlainTextBytes || current.FlatOpcChars > old.FlatOpcChars;
            if (!anyRaised) return;
        }
        foreach (var (libId, idx) in _indices)
        {
            if (idx.Profile.Mode != LibraryMode.SourceFolders) continue;
            var cleared = idx.ClearFailuresUnblockedByLimits(current);
            if (cleared.Count == 0) continue;
            _dirtySourceLibs[libId] = 1;
            _wakeWorker.Set();
            RefreshSnapshotForLibrary(idx);
        }
    }

    /// <summary>该库是否正忙（正在转换 / 已在队列）：副本迁移前必须确认无并发写入。</summary>
    public bool IsLibraryBusyOrQueued(string libId)
        => IsLibraryActivelyWorking(libId) || _queuedScanLibs.ContainsKey(libId);

    /// <summary>
    /// 等待某库空闲（安全迁移第 2 步：停止/等待该库当前扫描，确保无并发写入）。
    /// 超时仍忙返回 false（调用方提示「请先停止扫描」）；ct 取消同样返回 false。
    /// </summary>
    public bool WaitLibraryIdle(string libId, TimeSpan timeout, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (!IsLibraryBusyOrQueued(libId)) return true;
            try { ct.WaitHandle.WaitOne(250); } catch { }
            if (ct.IsCancellationRequested) return false;
        }
        return !IsLibraryBusyOrQueued(libId);
    }

    /// <summary>这一轮是否「定向」（有人点名了某几个库）。</summary>
    private bool HasNamedLibraries => !_pendingRetryLibs.IsEmpty;

    public void StopCurrentScan()
    {
        _forceImmediateRun = false;
        _abortCurrentRun = true;
        // 让正在跑的挂载同步立刻收到取消信号（复审第五轮 #5）
        AbortCurrentPass();
    }

    /// <summary>
    /// P2-12：_abortCts 的创建 / 取消 / 释放统一走这把锁。旧实现在 worker 循环里裸 Dispose 再重建，
    /// StopCurrentScan 同时 Cancel 时可能拿到已释放的对象，要么抛 ObjectDisposedException，
    /// 要么 Cancel 打在新一轮的 token 上把下一轮扫描误停。
    /// </summary>
    private readonly object _abortCtsLock = new();

    private CancellationTokenSource? _abortCts;

    private void AbortCurrentPass()
    {
        lock (_abortCtsLock)
        {
            try { _abortCts?.Cancel(); } catch { }
        }
    }

    private CancellationTokenSource? ReplaceAbortCts(CancellationToken ct)
    {
        lock (_abortCtsLock)
        {
            _abortCts?.Dispose();
            _abortCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            return _abortCts;
        }
    }

    private CancellationToken CurrentAbortTokenOrDefault(CancellationToken ct)
    {
        lock (_abortCtsLock)
        {
            try { return _abortCts?.Token ?? ct; }
            catch (ObjectDisposedException) { return ct; }
        }
    }

    public static (string? ConflictMessage, List<string> DuplicateNames) CheckDuplicateTopFolders(IEnumerable<string> folders)
    {
        var seen = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var dups = new List<string>();
        foreach (var raw in folders)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var full = Path.GetFullPath(raw);
            var top = GetFolderTopName(full);
            if (!seen.TryGetValue(top, out var first))
                seen[top] = full;
            else if (!first.Equals(full, StringComparison.OrdinalIgnoreCase) && !dups.Contains(top))
                dups.Add(top);
        }
        if (dups.Count == 0) return (null, []);
        return ($"存在同名顶层文件夹（{string.Join("、", dups)}），库内相对路径会冲突，请改名或直接选上级目录。", dups);
    }

    public static string GetFolderTopName(string folderPath)
    {
        var trimmed = folderPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var name = Path.GetFileName(trimmed);
        if (!string.IsNullOrWhiteSpace(name)) return name;
        var root = Path.GetPathRoot(folderPath)?.TrimEnd(':', '\\', '/') ?? "root";
        return string.IsNullOrWhiteSpace(root) ? "root" : root;
    }

    // ---------------- 目录规则（D-7 / D-8 / D-15：全量扫描与监听器共用） ----------------

    private static readonly EnumerationOptions SafeEnumOptions = new()
    {
        RecurseSubdirectories = false,
        AttributesToSkip = FileAttributes.ReparsePoint,
        // P1-10：这里【不能】是 true。IgnoreInaccessible=true 会把「访问被拒」的子目录静默跳过，
        // 扫描结果看起来一切正常，那些目录里的文档随后就被当成「盘上没有」标缺失，
        // 管理员一点「清理缺失源」索引和 Markdown 副本就全没了。
        // 改成 false 后由下面按目录独立 try/catch 接住异常，把这个目录精确记进 unreachable。
        IgnoreInaccessible = false,
        MatchType = MatchType.Win32,
        MatchCasing = MatchCasing.PlatformDefault
    };

    /// <summary>目录名级规则：以 . 开头、$RECYCLE.BIN/node_modules 等系统与依赖目录。</summary>
    public static bool IsSkippedDirectoryName(string name)
        => name.StartsWith('.') || AppConstants.SkipDirNames.Contains(name);

    /// <summary>相对路径（相对源根目录）里任一层目录命中跳过规则 → 全量扫描与监听器都不收。</summary>
    public static bool HasSkippedPathSegment(string baseFolder, string fullPath)
    {
        var rel = Path.GetRelativePath(baseFolder, fullPath);
        if (rel == "." || rel.StartsWith("..")) return true;
        foreach (var seg in rel.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).SkipLast(1))
        {
            if (IsSkippedDirectoryName(seg)) return true;
        }
        return false;
    }

    /// <summary>DataDir / MarkdownRootDir（默认在「文档」下）落在源目录里时，md 副本不能反过来当成文档（D-8 链式自吞）。</summary>
    public static bool IsUnderAnyRoot(string fullPath, IEnumerable<string> roots)
    {
        var full = Path.GetFullPath(fullPath);
        foreach (var raw in roots)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string root;
            try { root = Path.GetFullPath(raw); } catch { continue; }
            root = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (full.Equals(root, StringComparison.OrdinalIgnoreCase) ||
                full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>
    /// 文件自身或其任一级父目录（到 baseFolder 为止）是真正的符号链接 / 目录联接 → 跳过（D-7：越界读取、循环递归）。
    /// P2-13：判断改用 <c>LinkTarget is not null</c>，与 <c>LibraryIndex.IsLink</c> 口径一致。
    /// 原来的做法是查 <c>FileAttributes.ReparsePoint</c>，而 OneDrive「按需下载」的占位文件、
    /// WPS 云盘的占位文件同样带这个属性位 —— 于是把整个云同步目录里的知识库当成链接全部跳过，
    /// 用户看到的现象是「我的 OneDrive 库一篇都索引不到」。真正的链接一定会暴露 LinkTarget。
    /// </summary>
    public static bool HasReparsePointInChain(string baseFolder, string fullPath)
    {
        try
        {
            var full = Path.GetFullPath(fullPath);
            var stop = Path.GetFullPath(baseFolder).TrimEnd(Path.DirectorySeparatorChar);
            if (IsLinkPath(full)) return true;
            var dir = Path.GetDirectoryName(full);
            int guard = 0;
            while (!string.IsNullOrEmpty(dir) && guard++ < 128)
            {
                if (IsLinkPath(dir)) return true;
                if (dir.TrimEnd(Path.DirectorySeparatorChar).Equals(stop, StringComparison.OrdinalIgnoreCase)) break;
                dir = Path.GetDirectoryName(dir);
            }
            return false;
        }
        catch
        {
            // 文件已不存在/不可访问：按「非链接」处理，交给后续逻辑
            return false;
        }
    }

    /// <summary>
    /// 是否为符号链接 / 目录联接。用 LinkTarget 而不是 ReparsePoint 属性位：
    /// 后者在 OneDrive / WPS 云盘占位文件上也为 true，按它判会把正常的云同步知识库整体废掉。
    /// 判断不了时按「是链接」处理（fail-closed，不让越界读取）。
    /// </summary>
    private static bool IsLinkPath(string path)
    {
        try
        {
            if (Directory.Exists(path)) return new DirectoryInfo(path).LinkTarget is not null;
            if (File.Exists(path)) return new FileInfo(path).LinkTarget is not null;
            return false;
        }
        catch
        {
            return true;
        }
    }

    private static string NormalizeDirForCompare(string? raw)
    {
        var t = (raw ?? "").Trim();
        if (t.Length == 0) return "";
        try { return Path.GetFullPath(t).TrimEnd('\\', '/').ToLowerInvariant(); } catch { return t.ToLowerInvariant(); }
    }

    /// <summary>单库自身的排除根（DataDir + MarkdownRootDir），保留给静态调用方与测试。</summary>
    private static string[] ExcludedRootsFor(LibraryIndex idx)
        => new[] { idx.Profile.DataDir, idx.MarkdownRootDir }.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r!).ToArray();

    /// <summary>
    /// v1.3.2 #7：跨库全局排除——工作区内【所有库】的 DataDir、MarkdownRootDir、SourceMarkdownOutputDir。
    /// 防止多库源目录重叠时互相扫入对方的 md 副本（自吞 / 链式吞）。.landocshare-md 隐藏子目录
    /// 另由「点开头目录名」规则统一跳过（IsSkippedDirectoryName）。
    /// </summary>
    internal string[] ExcludedRootsForAll()
    {
        var roots = new List<string>();
        foreach (var lib in _getConfig().Libraries)
        {
            if (!string.IsNullOrWhiteSpace(lib.DataDir)) roots.Add(lib.DataDir);
            if (!string.IsNullOrWhiteSpace(lib.SourceMarkdownOutputDir)) roots.Add(lib.SourceMarkdownOutputDir);
            // v1.3.3：v1.3.3 起新建库可能是 DataDir\md（SourceMarkdownOutputDir 为空），
            // 索引还没加载时也要把这条路径算进排除根，否则另一个库扫同一目录会把它吞进去。
            var mdOf = lib.MarkdownRootDirOf();
            if (!string.IsNullOrWhiteSpace(mdOf)) roots.Add(mdOf);
        }
        foreach (var idx in _indices.Values)
        {
            if (!string.IsNullOrWhiteSpace(idx.MarkdownRootDir)) roots.Add(idx.MarkdownRootDir);
        }
        return roots
            .Select(r =>
            {
                try { return Path.GetFullPath(r.Trim()); } catch { return r.Trim(); }
            })
            .Where(r => r.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>监听器收到的事件是否应当完全忽略（D-8 自吞、D-15 目录规则、D-7 链接）。</summary>
    public static bool ShouldIgnoreWatchedPath(LibraryIndex idx, string fullPath)
        => ShouldIgnoreWatchedPath(idx, fullPath, null);

    /// <summary>带跨库全局排除根的完整判定（协调器实例调用方传入 ExcludedRootsForAll()；两参重载保留兼容）。</summary>
    public static bool ShouldIgnoreWatchedPath(LibraryIndex idx, string fullPath, IReadOnlyList<string>? allOwnedRoots)
    {
        if (IsUnderAnyRoot(fullPath, allOwnedRoots ?? ExcludedRootsFor(idx))) return true;
        var baseFolder = TryGetBaseFolder(idx.Profile, fullPath);
        if (baseFolder is null) return true;
        if (HasSkippedPathSegment(baseFolder, fullPath)) return true;
        if (HasReparsePointInChain(baseFolder, fullPath)) return true;
        return false;
    }

    /// <summary>
    /// P1-12：挂载库 Markdown 目录的监听器判定。
    /// 以前这里复用了自建库那套 ShouldIgnoreWatchedPath，而它第一句就是
    /// 「路径落在 ExcludedRootsFor 下 → 忽略」，ExcludedRootsFor 恰好包含 MarkdownRootDir；
    /// 再加上挂载库的 SourceFolders 是空的（TryGetBaseFolder 直接返回 null），
    /// 于是 MarkdownRootDir 上挂的 FileSystemWatcher 一个事件都进不来，成了纯死代码。
    /// 现在按挂载语义单独判：相对路径必须在 MarkdownRootDir 之下、只排除与它不同的 DataDir，
    /// 不再套用目录名规则（挂载过来的是别人整理好的目录，我们无权替人筛）也不跟符号链接。
    /// </summary>
    public static bool ShouldIgnoreMountedMarkdownPath(LibraryIndex idx, string fullPath)
    {
        if (string.IsNullOrWhiteSpace(idx.MarkdownRootDir)) return true;
        string full, root, dataDir;
        try
        {
            full = Path.GetFullPath(fullPath);
            root = Path.GetFullPath(idx.MarkdownRootDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            dataDir = string.IsNullOrWhiteSpace(idx.Profile.DataDir)
                ? ""
                : Path.GetFullPath(idx.Profile.DataDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch { return true; }

        // 只排除「与 MarkdownRootDir 不同」的 DataDir（同一个目录时按挂载库处理，不能整个屏蔽掉）
        if (dataDir.Length > 0 && !dataDir.Equals(root, StringComparison.OrdinalIgnoreCase) &&
            IsUnderAnyRoot(full, [dataDir]))
            return true;

        if (!(full.Equals(root, StringComparison.OrdinalIgnoreCase) ||
              full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
            return true;

        // 经过符号链接 / 目录联接进来的路径不采信（与 EnumerateMarkdownFilesWithoutLinks 一致）
        return LibraryIndex.PathPassesThroughLink(root, full);
    }

    private static string? TryGetBaseFolder(LibraryProfile profile, string fullPath)
    {
        string full;
        try { full = Path.GetFullPath(fullPath); } catch { return null; }
        return profile.SourceFolders
            .Select(Path.GetFullPath)
            .FirstOrDefault(f => full.StartsWith(f.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>自建库文件 → 库内相对路径（含顶层目录名前缀，不带 .md）。</summary>
    public static string? TryGetRelPath(LibraryProfile profile, string fullPath)
    {
        var baseFolder = TryGetBaseFolder(profile, fullPath);
        if (baseFolder is null) return null;
        var top = GetFolderTopName(baseFolder);
        return $"{top}/{Path.GetRelativePath(baseFolder, fullPath).Replace('\\', '/')}";
    }

    private void DisposeWatchers()
    {
        lock (_watcherLock)
        {
            foreach (var w in _watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            _watchers.Clear();
        }
    }

    private void RebuildWatchers()
    {
        DisposeWatchers();
        lock (_watcherLock)
        {
            var cfg = _getConfig();
            foreach (var lib in cfg.Libraries)
            {
                if (lib.Mode == LibraryMode.SourceFolders)
                {
                    foreach (var folder in lib.SourceFolders.Where(Directory.Exists))
                        TryAttachWatcher(lib.Id, folder);
                }
                else if (lib.Mode == LibraryMode.MountedIndex && _indices.TryGetValue(lib.Id, out var mounted))
                {
                    if (Directory.Exists(mounted.MarkdownRootDir))
                        TryAttachWatcher(lib.Id, mounted.MarkdownRootDir, mounted: true);
                    if (!string.IsNullOrWhiteSpace(lib.MountedIndexDbPath))
                    {
                        var databasePath = Path.GetFullPath(lib.MountedIndexDbPath.Trim());
                        TryAttachWatcher(lib.Id, Path.GetDirectoryName(databasePath)!, mounted: true, databaseName: Path.GetFileName(databasePath));
                    }
                }
            }
        }
    }

    private void TryAttachWatcher(string libId, string directory, bool mounted = false, string? databaseName = null)
    {
        try
        {
            var watcher = new FileSystemWatcher(directory)
            {
                IncludeSubdirectories = databaseName is null,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
            };
            void OnFsEvent(object _, FileSystemEventArgs e) => EnqueueFsEvent(libId, e.FullPath, deleted: false, directory, mounted, databaseName);
            void OnFsDeleted(object _, FileSystemEventArgs e) => EnqueueFsEvent(libId, e.FullPath, deleted: true, directory, mounted, databaseName);
            watcher.Created += OnFsEvent;
            watcher.Changed += OnFsEvent;
            // D-9：自建库也订阅 Deleted / Renamed（旧名字按删除处理），已删/改名的文档立刻打 source_missing 标记
            watcher.Deleted += OnFsDeleted;
            watcher.Renamed += (s, e) =>
            {
                OnFsDeleted(s, new FileSystemEventArgs(WatcherChangeTypes.Deleted, directory, e.OldName));
                OnFsEvent(s, e);
            };
            watcher.Error += (_, _) => { };
            watcher.EnableRaisingEvents = true;
            _watchers.Add(watcher);
        }
        catch { }
    }

    private void EnqueueFsEvent(string libId, string fullPath, bool deleted, string directory, bool mounted, string? databaseName)
    {
        try
        {
            if (string.IsNullOrEmpty(fullPath)) return;
            var name = Path.GetFileName(fullPath);
            if (databaseName is not null)
            {
                if (!name.Equals(databaseName, StringComparison.OrdinalIgnoreCase) &&
                    !name.Equals(databaseName + "-wal", StringComparison.OrdinalIgnoreCase)) return;
            }
            else if (mounted)
            {
                // P1-12：挂载库的 Markdown 目录：只认 .md（同步逻辑本来也只读 *.md），
                // 其余一律按「挂载语义」判定，不套自建库的目录名规则。
                if (name.StartsWith("~$") || name.StartsWith('.')) return;
                if (!name.EndsWith(".md", StringComparison.OrdinalIgnoreCase)) return;
                if (_indices.TryGetValue(libId, out var mIdx) && ShouldIgnoreMountedMarkdownPath(mIdx, fullPath)) return;
            }
            else
            {
                if (name.StartsWith("~$") || name.StartsWith('.')) return;
                if (!deleted && !AppConstants.SupportedDocExtensions.Contains(Path.GetExtension(name))) return;
                // D-8/D-15/D-7：监听器与全量扫描共用同一份规则（DataDir 自吞、node_modules 等、junction）；
                // v1.3.2 #7：跨库全局排除（所有库的 DataDir / md 副本 / SourceMarkdownOutputDir）
                if (_indices.TryGetValue(libId, out var index) && ShouldIgnoreWatchedPath(index, fullPath, ExcludedRootsForAll())) return;
            }
            // 过滤之后才置脏：临时文件（~$…、点开头）、不支持的扩展名、数据目录里的自产文件都不算「有变动」
            // P2-1：两个标记必须分开——挂载库的变动只该让挂载同步跑，不该顺带把自建库整轮 diff 一遍；
            // 反过来自建库改一个文件也不该让挂载库每 30 秒同步一次。
            // P2-10：自建库按「库」置脏，不再置全局标记。
            // v1.3.2：同时把该库的变更代次 +1。代次只会单调增长、永不在事件侧清零；
            // 扫描线程只有确认「扫完后代次没变」才允许清脏标记，扫描期间新到的事件绝不丢失。
            if (mounted) _mountDirty = true;
            else
            {
                _dirtySourceLibs[libId] = 1;
                _dirtySourceGen.AddOrUpdate(libId, 1, (_, v) => v + 1);
            }
            var key = mounted ? libId : $"{libId}|{fullPath}";
            if (mounted && _indices.TryGetValue(libId, out var idx)) idx.InvalidateMountedSnapshot();
            _debouncedChanges[key] = (libId, fullPath, DateTime.UtcNow.AddSeconds(1.8), deleted);
        }
        catch { }
    }

    private async Task DebounceFlushLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var now = DateTime.UtcNow;
                var ready = _debouncedChanges.Where(kv => kv.Value.DueAt <= now).ToList();
                bool anyUpdated = false;
                foreach (var kv in ready)
                {
                    if (!_debouncedChanges.TryRemove(kv)) continue;
                    var item = kv.Value;
                    if (!_indices.TryGetValue(item.LibId, out var idx)) continue;

                    if (idx.Profile.Mode == LibraryMode.MountedIndex)
                    {
                        // 文件监听只是「有改动」，走增量即可；强制全量重读留给手动「立即刷新」
                        //（复审第六轮 #2：原来默认 force=true，改一个文件就全库读取+重写）
                        idx.RefreshMountedLibrary(force: false, ct: ct);
                        RefreshSnapshotForLibrary(idx);
                        anyUpdated = true;
                        continue;
                    }

                    if (item.Deleted)
                    {
                        // D-9：已删除/改名 → 立刻打 source_missing 标记（不做自动 prune，清理由管理员「清理」或下一轮增量刷新完成）
                        MarkSourceFileGone(idx, item.FullPath);
                        RefreshSnapshotForLibrary(idx);
                        _wakeWorker.Set();
                        anyUpdated = true;
                        continue;
                    }

                    // 实时监听快速通道：仅对纯明文、无需启动 Office/Acrobat/OCR 的文件立即秒级入库！
                    if (TryFastConvertPlainFile(idx, item.FullPath))
                    {
                        RefreshSnapshotForLibrary(idx);
                        anyUpdated = true;
                    }
                    else
                    {
                        // 加密文档或扫描件交给后台主队列按策略处理
                        _wakeWorker.Set();
                    }
                }
                if (anyUpdated) StateChanged?.Invoke();
            }
            catch { }

            try { await Task.Delay(1200, ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>
    /// 对被删除/改名的自建库文件打「源已缺失」标记：复用 LibraryIndex.UpdateMissingAndWithdrawnFlags，
    /// 传「已知文档 − 这一个」作为当前扫描集合；其余缺失状态由随后唤醒的增量刷新按真实磁盘情况纠正。
    /// </summary>
    public static bool MarkSourceFileGone(LibraryIndex idx, string fullPath)
    {
        try
        {
            var rel = TryGetRelPath(idx.Profile, fullPath);
            if (rel is null) return false;
            var known = idx.ReadKnownStates();
            // documents.rel_path 的键就是 UpsertDocument 收到的相对路径；有的库对转换件补了 .md 后缀，两种都认
            string? key = known.ContainsKey(rel) ? rel : (known.ContainsKey(rel + ".md") ? rel + ".md" : null);
            if (key is null) return false;
            // 只标这一篇。此前把「其余所有已知文档」当作一次完整扫描结果交给 UpdateMissingAndWithdrawnFlags：
            // 那些本来已经标了缺失的文档也在集合里，于是被当成「在盘上」，缺失标记全被清掉（复审 R6）。
            idx.MarkSourceMissing(key, known[key].SourcePath);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private bool TryFastConvertPlainFile(LibraryIndex idx, string fullPath)
    {
        try
        {
            if (!File.Exists(fullPath)) return false;
            if (ShouldIgnoreWatchedPath(idx, fullPath, ExcludedRootsForAll())) return false;
            var baseFolder = TryGetBaseFolder(idx.Profile, fullPath);
            if (baseFolder is null) return false;

            // v1.3.2：已忽略的失败文档在明文快速通道同样持续跳过（持久忽略语义）。
            // 必须在转换前查，否则用户刚点「忽略」，保存一下文件又被转回来。
            var topForIgnore = GetFolderTopName(baseFolder);
            var relDocForIgnore = $"{topForIgnore}/{Path.GetRelativePath(baseFolder, fullPath).Replace('\\', '/')}.md";
            if (idx.IsFailureIgnored(relDocForIgnore)) return false;

            var ext = Path.GetExtension(fullPath).ToLowerInvariant();

            // v1.3.4 #5：先确认「这个文件确实走明文快速通道」，再决定要不要动用一次性提限额度。
            // 旧实现在判断通道之前就 TryRemove 掉了 _relaxedOverrides：`.doc` / `.wps` / 加密文档 / 扫描件 PDF
            // 一进这里就把「提高本篇限额并重试」的额度白白吃掉，然后 return false 退回主队列时已经没有额度可用。
            var probe = FileProbe.ClassifyDetailed(fullPath);
            bool plainFastPath =
                probe.Kind == FileContentKind.Plain &&
                (ext is ".md" or ".txt"
                 || (ext is ".docx" or ".pptx" && FileProbe.IsOoxmlZip(fullPath))
                 || ext == ".pdf");
            if (!plainFastPath) return false;   // 归还主队列：提限额度原样保留

            // 只有真走快路径时才「读取」提限覆盖（读不消费；消费点在下方的成功 / 明确拒收分支）
            var overrideKey = RelaxedOverrideKey(idx.Profile.Id, relDocForIgnore);
            _relaxedOverrides.TryGetValue(overrideKey, out var relaxed);
            var limits = relaxed ?? ConversionLimits.FromConfig(_getConfig());

            try { EnsureWithinInputLimit(fullPath, ext, limits); }
            catch (DocumentRejectedException)
            {
                // 快路径自己明确拒收（超限）：额度已经用在这一档上了 → 消费掉，避免主队列再拿它重试一次仍超限
                if (relaxed is not null) _relaxedOverrides.TryRemove(overrideKey, out _);
                throw;
            }

            string? md = null;
            if (ext is ".md" or ".txt")
            {
                md = ReadTextAutoEncoding(fullPath);
            }
            else if (ext == ".docx" && FileProbe.IsOoxmlZip(fullPath))
            {
                md = OpenXmlConverters.ConvertDocxBytesToMarkdown(File.ReadAllBytes(fullPath));
            }
            else if (ext == ".pptx" && FileProbe.IsOoxmlZip(fullPath))
            {
                md = OpenXmlConverters.ConvertPlainPptxToMarkdown(fullPath);
            }
            else if (ext == ".pdf")
            {
                var pdfRes = PdfAndOcrEngine.ExtractPdf(fullPath, new WorkspaceConfig { OcrScannedPdfs = false }, limits: limits);
                if (!string.IsNullOrEmpty(pdfRes.ErrorReason) && pdfRes.ErrorReason != "no_text_layer" && pdfRes.ErrorReason != "no_ocr")
                {
                    RecordRejection(idx, fullPath, baseFolder, pdfRes.ErrorReason);
                    // v1.3.4 #5：PDF 引擎自己明确拒收（例如 ocr_too_large）→ 快路径已用过本额度，消费掉
                    if (relaxed is not null) _relaxedOverrides.TryRemove(overrideKey, out _);
                    return false;
                }
                if (pdfRes.Text.Trim().Length >= PdfAndOcrEngine.MinPdfTextChars)
                    md = pdfRes.Text;
            }

            // 没有可用正文（扫描件 PDF 这类）：退回主队列，提限额度必须原样保留给它用
            if (string.IsNullOrWhiteSpace(md)) return false;

            var info = new FileInfo(fullPath);
            var top = GetFolderTopName(baseFolder);
            var relDoc = $"{top}/{Path.GetRelativePath(baseFolder, fullPath).Replace('\\', '/')}.md";
            if (!idx.UpsertDocument(relDoc, Path.GetFileNameWithoutExtension(fullPath), ext, fullPath, info.Length,
                    new DateTimeOffset(info.LastWriteTimeUtc).ToUnixTimeSeconds(), md!, writeMarkdownCopy: true))
                return false;
            // v1.3.4 #5：快路径真正处理完成 → 这一篇的一次性提限额度到此消费完毕
            if (relaxed is not null) _relaxedOverrides.TryRemove(overrideKey, out _);
            idx.SetMeta("last_scan", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            return true;
        }
        catch (DocumentRejectedException ex)
        {
            RecordRejection(idx, fullPath, null, ex.Message);
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static void RecordRejection(LibraryIndex idx, string fullPath, string? baseFolder, string reason)
    {
        try
        {
            var rel = TryGetRelPath(idx.Profile, fullPath);
            if (rel is null) return;
            var info = new FileInfo(fullPath);
            idx.RecordFailure(rel + ".md", fullPath, info.Length, new DateTimeOffset(info.LastWriteTimeUtc).ToUnixTimeSeconds(), reason);
        }
        catch { }
    }

    private async Task BackgroundWorkerLoopAsync(CancellationToken ct)
    {
        try { await Task.Delay(300, ct); } catch { return; }

        while (!ct.IsCancellationRequested)
        {
            // 兜底：任何未预期异常都不能让后台扫描线程永久退出（否则此后所有库都不再更新）
            try
            {
                TryRecoverUnavailableLibraries();

                var cfg = _getConfig();

                // v1.3.2（反馈 #1/#8）：暂停期间什么都不排程，也【绝不】提前消费任何待办标记。
                // 旧实现在暂停分支外先把 _forceImmediateRun 吞掉，暂停中的「立即扫描更新」每 30 秒被清一次，
                // 恢复后凭空消失；现在只有真的进入非暂停轮才消费它，恢复后队列自动继续执行。
                // _pendingRetryLibs / _mountNeedsFirstSync / _sourceNeedsInitialScan / _dirtySourceLibs
                // 的消费点本来就全在这个分支里，暂停期间原样保留。
                if (cfg.Paused)
                {
                    if (_activeWorkingLibId.Length > 0) SetActiveWorkingLibrary(null);
                    if (!_queuedScanLibs.IsEmpty)
                    {
                        // 暂停时没有「正在转换」的库，「排队中」不再成立：先出队，再重建快照回真实状态
                        _queuedScanLibs.Clear();
                        foreach (var qid in _indices.Keys) if (_progress.ContainsKey(qid)) RefreshSnapshotForLibrary(_indices[qid]);
                        StateChanged?.Invoke();
                    }
                }
                else
                {
                bool forced = _forceImmediateRun;
                _forceImmediateRun = false;
                // 这里【不能】清 _abortCurrentRun：那是用户点「停止扫描」的信号。一轮扫描可能要几分钟，
                // 中间每次轮询都把它清零，等于「停止」按钮时灵时不灵。改到一轮结束（下面）再清。
                if (forced) _abortCurrentRun = false;
                    // 1) 挂载已有知识库（MountedIndex）无需启动 Office/OCR，不受空闲转换限制。
                    //    只在三种情况下同步：用户点了「立即扫描更新」、启动后第一次、监听到源文件/索引有变动。
                    //    此前是每轮定时轮询（30 秒）都同步一次、且带 force（强制重读正文）：1.4 万篇的库因此每半分钟
                    //    被整库重读一遍，连带把「重试一篇失败的文档」也拖成整库重扫（2026-11-30 用户实测）。
                    bool directed = HasNamedLibraries;   // 有人点名了某几个库：这一轮只碰它们
                    bool mountDirty = _mountDirty;
                    // P2-1：全局强制扫描（右上角「立即扫描更新」）不能被「点名」压制——
                    // 否则只要上一次卡片「立即更新」留下了一个没消掉的点名，整个全局刷新就只扫那一个库。
                    bool directedOnly = directed && !forced;
                    // 被点名的挂载库（卡片上的「立即更新」）也要进这个循环——循环体里本来就只处理被点名的那些。
                    // 此前漏了这一条：首次同步之后点「立即更新」，挂载库根本不会被同步，点名还一直挂着，
                    // 顺带让下一次全量扫描漏掉其它挂载库（2026-12-01 第三方审查 A3）。
                    bool mountNeedsFirst = !_mountNeedsFirstSync.IsEmpty;
                    bool runMountPass = forced || !_mountSyncedOnce || mountDirty || directedOnly || mountNeedsFirst;
                    // P2-12：_abortCts 的释放/重建在锁内完成，与 StopCurrentScan 的 Cancel 互不踩踏
                    // P3-10：ReplaceAbortCts 声明返回可空；这里没有它就不可能继续跑，直接给出非空保证。
                    var mountCts = ReplaceAbortCts(ct) ?? throw new InvalidOperationException("abort CTS 创建失败");
                    var mountToken = mountCts.Token;
                    foreach (var (_, idx) in (runMountPass ? _indices : []))
                    {
                        if (_abortCurrentRun || ct.IsCancellationRequested) break;
                        if (idx.Profile.Mode != LibraryMode.MountedIndex) continue;
                        // 定向扫描（某张卡片的「立即更新」/ 某条失败的重试）：没点名的挂载库完全不动
                        if (directedOnly && !_pendingRetryLibs.ContainsKey(idx.Profile.Id) &&
                            !_mountNeedsFirstSync.ContainsKey(idx.Profile.Id)) continue;      // 新建的那一个不受「点名」限制
                        // v1.3.2：标记「这个库正在同步」，占用活跃工作位（进度保护 + scan-one 排队判定）
                        SetActiveWorkingLibrary(idx.Profile.Id);
                        LibraryIndex.MountSyncOutcome mountOutcome = LibraryIndex.MountSyncOutcome.Failed;
                        try
                        {
                        // 默认 5 分钟节流（只看 index.db 的 100 字节头）：显式扫描或监听到变动时才不受节流。
                        // 这样挂载库不会因为下面某个自建库有文件改动，被每 30 秒轮询一次整库重读。
                        idx.RefreshMountedLibraryWithOutcome((done, total, curRel) =>
                        {
                            _progress[idx.Profile.Id] = new LibraryRuntimeProgress(
                                idx.Profile.Id,
                                "converting",
                                total,
                                done,
                                done,
                                Math.Max(0, total - done),
                                0,
                                0,
                                0,
                                0,
                                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                                curRel,
                                $"正在无损同步已有知识库索引（{done}/{total}，原 index.db 0 改动）…");
                            StateChanged?.Invoke();
                        // 只有右上角「立即扫描更新」才整库重读；监听到变动、或卡片上的「立即更新」都只做增量
                           // 用户明确点的更新（卡片「立即更新」/ 右上角「立即扫描更新」）不受「2 分钟内同步过就跳过」的限制，
                           // 但卡片那个仍然是增量、不重读正文。
                           // P2-1：全局强制扫描一律 force——此前还要求 IsMountSyncDue(Zero)（「源签名变了才重读」），
                           // 等长替换且保留 mtime 的挂载正文签名不变，点了「立即扫描更新」也读不到新正文。
                           }, force: forced, ct: mountToken, userInitiated: forced || directedOnly, out mountOutcome);
                        if (directedOnly) _pendingRetryLibs.TryRemove(idx.Profile.Id, out _);
                        if (mountOutcome == LibraryIndex.MountSyncOutcome.Failed)
                            LastScanError = $"{idx.Profile.Name}：{idx.LastScanMessage}";
                        }
                        catch (OperationCanceledException)
                        {
                            // 用户点了「停止扫描」：保留上一次完整索引，本轮结果整体丢弃；
                            // 进度必须刷新回真实的停止状态，不能停留在「正在转换」（复审第九轮 #1 第三点）
                            LastScanError = "已停止本次挂载同步";
                            try { idx.SetScanOutcome("cancelled", "本次挂载同步已停止，已保留上一次完整索引"); } catch { }
                            try { RefreshSnapshotForLibrary(idx); } catch { }
                            StateChanged?.Invoke();
                            break;
                        }
                        finally
                        {
                            // 不管这一轮怎么结束的（同步完、被停止、抛了别的异常），都告诉界面「处理结束了」
                            _scanDone[idx.Profile.Id] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                            // v1.3.2：释放活跃工作位。只有这时才允许把快照刷回 mounted/serving（preserve=false），
                            // 同步期间的进度绝不被「保存设置 / 忽略 / 重试」触发的快照刷新覆盖。
                            SetActiveWorkingLibrary(null);
                            try { RefreshSnapshotForLibrary(idx, preserveActiveProgress: false); } catch { }
                            // P2-10：只有挂载同步真正成功才移出「待首次同步」；失败/被取消都保留，
                            // 下一轮主循环看到条目还在就会重试（旧实现在 finally 里无条件移除，首次同步失败的库就永远停在 0 篇）。
                            if (mountOutcome == LibraryIndex.MountSyncOutcome.Ok)
                                _mountNeedsFirstSync.TryRemove(idx.Profile.Id, out _);
                        }
                        StateChanged?.Invoke();
                    }

                    // 2) 自建库（SourceFolders）按空闲或强制策略执行重型转换
                    // 用户明确点的更新（右上角「立即扫描更新」、卡片「立即更新」、重试）不该被「仅空闲时转换」推迟：
                    // 他此刻就是要它跑。只有文件变动带来的后台工作才等空闲。
                    bool canRunHeavy = forced || directedOnly || !cfg.IdleOnlyHeavyConversion
                        || (_isUserIdleOverride?.Invoke() ?? SystemIdleDetector.IsUserIdleOrLocked(cfg.IdleMinutes));
                    // 轮询本身不跑自建库的一轮：只在「显式扫描」「有文件变动」「有人点了重试」「有待补扫的新库」时才跑。
                    // 否则每次 30 秒轮询都会把所有自建库全量 diff 一遍（目录大的库同样很慢）。
                    // P2-10：sourceDirty 现在是「按库」的脏集合——有任何一个库待扫就进这一段，逐库再筛。
                    // v1.3.2：启动 / 升级 / 新建的自建库还有一份「补扫待办」（轻量增量，把盘上已有但未入库的文档补进来）。
                    bool sourceDirty = !_dirtySourceLibs.IsEmpty;
                    bool anySourceWork = forced || mountDirty || directed || sourceDirty || !_sourceNeedsInitialScan.IsEmpty;
                    if (canRunHeavy && anySourceWork)
                    {
                        // P2-10：不再「全局认领」——认领即清空会把别的库的待办一并抹掉。
                        // 每个库的脏标记由它自己的扫描结果决定去留：真正扫完才移除，中断就留到下一轮。
                        int totalConverted = 0;
                        CancellationToken passToken;
                        try { passToken = CurrentAbortTokenOrDefault(ct); }
                        catch (ObjectDisposedException) { passToken = ct; }

                        foreach (var (_, idx) in _indices)
                        {
                            if (_abortCurrentRun || ct.IsCancellationRequested) break;
                            if (idx.Profile.Mode == LibraryMode.MountedIndex) continue;
                            // 这一轮要跑这个库吗：显式扫描 / 重试点名 / 这个库自己有文件变动 / 有待补扫。
                            bool named = _pendingRetryLibs.TryRemove(idx.Profile.Id, out _);
                            bool needsInitial = _sourceNeedsInitialScan.ContainsKey(idx.Profile.Id);
                            // P2-1：全局强制扫描（forced）要跑所有自建库；只有「只点名了某几个库」时才按名字筛。
                            // P2-10：非定向轮里，只有「这个库自己有变动 / 有待补扫」才跑——挂载库的变动（mountDirty）
                            // 不再顺带把所有自建库全量 diff 一遍。
                            if (!ShouldRunSourceLibrary(directedOnly, forced, named,
                                    _dirtySourceLibs.ContainsKey(idx.Profile.Id), needsInitial)) continue;
                            // v1.3.2：记下本轮开始前的变更代次。扫描期间新到的事件会把代次推高，
                            // 那样即使本轮报 Completed 也不清脏标记——新事件绝不丢，留给下一轮增量。
                            long claimedGen = _dirtySourceGen.GetValueOrDefault(idx.Profile.Id);
                            // v1.3.2：占用活跃工作位（进度保护 + scan-one 排队判定），同时摘掉「排队中」标牌
                            SetActiveWorkingLibrary(idx.Profile.Id);
                            // 单库故障必须隔离：一个库扫描抛异常不能让其余库和后台线程一起死掉
                            try
                            {
                                // 重试的库用非强制：失败标记已清，diff 会自己挑出那些文件；强制会让它整库重读
                                var (converted, passOutcome) = RunSourceLibraryPass(idx, cfg, forced, passToken, userInitiated: named);
                                totalConverted += converted;
                                // P2-10：扫描结果三态。中断不是完成、部分目录不可达不能默默报 ok。
                                switch (passOutcome)
                                {
                                    case SourcePassOutcome.Completed:
                                        idx.SetScanOutcome("ok", "");
                                        CompleteSourcePassBookkeeping(idx, claimedGen);
                                        break;
                                    case SourcePassOutcome.PartialUnreachable:
                                        // 扫完了，但有源目录没访问到：如实告知，不算完全成功也不算失败
                                        idx.SetScanOutcome("partial", LastScanError);
                                        CompleteSourcePassBookkeeping(idx, claimedGen);
                                        break;
                                    default:
                                        // Interrupted：脏标记保留，下一轮接着扫；界面明说「没扫完」而不是「已完成更新」
                                        idx.SetScanOutcome("cancelled", _abortCurrentRun || ct.IsCancellationRequested
                                            ? "本次扫描已停止，已收录文档照常可查"
                                            : "本轮转换被暂停（等待空闲或全局暂停），已有变动会在下轮继续");
                                        break;
                                }
                            }
                            catch (OperationCanceledException)
                            {
                                // P2-2：「取消」不是「完成」，界面要能区分
                                try { idx.SetScanOutcome("cancelled", "本次扫描已停止，已收录文档照常可查"); } catch { }
                                break;
                            }
                            catch (Exception ex)
                            {
                                LastScanError = $"{idx.Profile.Name}：{ex.GetType().Name} {ex.Message}";
                                // P2-2：扫描真的失败了，卡片不能再显示「已完成更新」
                                try { idx.SetScanOutcome("failed", LastScanError); } catch { }
                            }
                            finally
                            {
                                // 必须在这里发「处理结束」信号：RunSourceLibraryPass 在「没有新文档」时会提前 return，
                                // 不经过它自己的收尾段。2026-12-01 发 1.2.33 后在工作台实测：卡片点「立即更新」后
                                // 一直显示「更新中」，后台其实几毫秒就处理完了，只是没发信号。
                                _scanDone[idx.Profile.Id] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                                // v1.3.2：释放活跃工作位；只有一轮真正结束（完成/中断/异常）才把快照恢复成非转换状态
                                SetActiveWorkingLibrary(null);
                                try { RefreshSnapshotForLibrary(idx, preserveActiveProgress: false); } catch { }
                            }
                        }

                        if (forced)
                        {
                            if (_passAbortedReason is not null)
                            {
                                NotificationRequested?.Invoke("索引更新提前结束：" + _passAbortedReason);
                                _passAbortedReason = null;
                            }
                            else NotificationRequested?.Invoke(totalConverted > 0
                                ? $"已完成索引更新：新增/更新 {totalConverted} 篇文档"
                                : (_abortCurrentRun ? "已停止建库，已收录文档照常可查" : "知识库已是最新，没有待转换的新文档"));
                        }
                        StateChanged?.Invoke();
                    }
                    if (runMountPass && !directed) _mountDirty = false;   // 普通轮询里同步过才清；定向那一轮不算
                    _mountSyncedOnce = true;
                    _abortCurrentRun = false;   // 一轮跑完（或没有要跑的），「停止」的信号到此作废
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                LastScanError = $"后台扫描异常：{ex.GetType().Name} {ex.Message}";
            }

            try { _wakeWorker.Wait(TimeSpan.FromSeconds(30), ct); }
            catch (OperationCanceledException) { break; }
            _wakeWorker.Reset();
        }
    }

    /// <summary>
    /// v1.3.4 #4：一轮自建库扫描里「这个库要不要跑」的判定。
    /// <para>
    /// 旧实现在非定向轮里只看「强制 / 有脏标记 / 有待补扫」，**漏掉了 named（被点名的库）**。
    /// 而 <c>named</c> 是在上一行就从 <c>_pendingRetryLibs</c> 里 TryRemove 出来的（待办一旦取走就不是待办了），
    /// 于是「A 库普通扫描期间用户点 B 库立即更新」的请求会被白白消费：B 不跑、待办也没了，卡片永远卡在 queued。
    /// </para>
    /// </summary>
    /// <param name="directedOnly">本轮是否只跑被点名的库（定向轮）。</param>
    /// <param name="forced">右上角「立即扫描更新」这类全局强制扫描。</param>
    /// <param name="named">该库被点名（重试 / 卡片立即更新 / ReloadLibraries 后补扫）。</param>
    /// <param name="dirty">该库自己有文件变动。</param>
    /// <param name="needsInitial">该库有待补扫（启动 / 升级 / 新建）。</param>
    internal static bool ShouldRunSourceLibrary(bool directedOnly, bool forced, bool named, bool dirty, bool needsInitial)
        => directedOnly
            ? named || needsInitial
            : forced || named || dirty || needsInitial;

    /// <summary>
    /// v1.3.2：一轮自建库扫描完整结束（Completed / PartialUnreachable）后的记账：
    /// 清脏标记【仅当】变更代次仍等于本轮认领的 claimedGen——扫描期间新到的事件已把代次推高，
    /// 标记必须保留给下一轮；待补扫标记在完整扫完后移出。
    /// </summary>
    private void CompleteSourcePassBookkeeping(LibraryIndex idx, long claimedGen)
    {
        if (_dirtySourceGen.GetValueOrDefault(idx.Profile.Id) == claimedGen)
            _dirtySourceLibs.TryRemove(idx.Profile.Id, out _);
        // 即使代次变了也允许摘掉「待补扫」：本轮已经完整扫过一遍盘，后续新事件走增量脏标记。
        _sourceNeedsInitialScan.TryRemove(idx.Profile.Id, out _);
    }

    /// <summary>
    /// v1.3.2：该库「扫描结构」的指纹：Mode、Enabled、DataDir、SourceFolders 归一化列表、MountedIndexDbPath、
    /// MountedMarkdownDir。一轮扫描开始时记下指纹，循环里逐个文档比对；只有这些真正影响扫描结果的东西变了
    /// 才停旧任务。用户保存全局设置（CloneLibrary 换引用）或只改库名 / 共享范围 / 授权名单时指纹不变，
    /// 正在转换的库绝不被掘断（旧实现比较 ReferenceEquals，任何保存都会误停）。
    /// </summary>
    internal static string ComputeScanStructureFingerprint(LibraryProfile p)
    {
        static string NormDir(string? raw)
        {
            var t = (raw ?? "").Trim();
            if (t.Length == 0) return "";
            try { return Path.GetFullPath(t).TrimEnd('\\', '/').ToLowerInvariant(); }
            catch { return t.ToLowerInvariant(); }
        }
        var folders = string.Join("|", p.SourceFolders
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(NormDir));
        return string.Join("\n",
            p.Mode.ToString(),
            p.Enabled ? "1" : "0",
            NormDir(p.DataDir),
            folders,
            NormDir(p.MountedIndexDbPath),
            NormDir(p.MountedMarkdownDir));
    }

    private (int Converted, SourcePassOutcome Outcome) RunSourceLibraryPass(LibraryIndex idx, WorkspaceConfig cfg, bool forced, CancellationToken ct, bool userInitiated = false)
    {
        var profile = idx.Profile;
        var structureFingerprint = ComputeScanStructureFingerprint(profile);
        // v1.3.2 #7：排除根升级为跨库全局（所有库的 DataDir / md 副本 / SourceMarkdownOutputDir）
        var scan = ScanCandidateFilesEx(profile.SourceFolders, ExcludedRootsForAll());
        var candidates = scan.Files;
        var known = idx.ReadKnownStates();
        var failures = idx.ReadFailuresMap();
        var currentRelSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new List<(string FullPath, string RelMd, string Ext, long Size, double Mtime)>();

        foreach (var (fullPath, relRaw) in candidates)
        {
            var relMd = relRaw + ".md";
            currentRelSet.Add(relMd);
            // 文件在枚举与读取之间被改名/删除/独占是很常见的，任何一次异常都不能越过整轮扫描
            long fileSize;
            double mtime;
            try
            {
                var fi = new FileInfo(fullPath);
                fileSize = fi.Length;
                mtime = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeSeconds();
            }
            catch (FileNotFoundException) { continue; }
            catch (DirectoryNotFoundException) { continue; }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }

            if (known.TryGetValue(relMd, out var k) && k.Size == fileSize && Math.Abs(k.Mtime - mtime) < 1.0 && !k.Withdrawn)
                continue;

            // v1.3.2：「忽略」是持久跳过直到显式恢复——必须先于 forced 分支检查，
            // 否则用户点「立即扫描更新」会把刚忽略的失败文档又转一遍。
            if (failures.TryGetValue(relMd, out var f))
            {
                if (f.Ignored) continue;
                if (!forced)
                {
                    bool sameVer = f.Size == fileSize && Math.Abs(f.Mtime - mtime) < 1.0;
                    if (sameVer || f.Attempts >= 3) continue;
                }
            }

            pending.Add((fullPath, relMd, Path.GetExtension(fullPath).ToLowerInvariant(), fileSize, mtime));
        }

        idx.UpdateMissingAndWithdrawnFlags(currentRelSet, idx.Profile, scan.UnreachableDirs);
        if (scan.UnreachableDirs.Count > 0)
        {
            // 让人看得见：这些目录这次没扫到，里面的文档暂不判缺失（也不会被「清理缺失源」清掉）
            LastScanError = $"{profile.Name}：有 {scan.UnreachableDirs.Count} 个源目录这次没访问到（{scan.UnreachableDirs[0]}），可能是共享盘掉线或移动硬盘没插；其中的文档暂不判定缺失";
        }
        // P2-10：本轮的有效源目录集合是「有访问失败」时不算完整——后面即使没文档要转，也要如实上报三态。
        var unreachableThisPass = scan.UnreachableDirs.Count > 0;
        if (pending.Count == 0)
        {
            idx.SetMeta("last_scan", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            RefreshSnapshotForLibrary(idx);
            return (0, unreachableThisPass ? SourcePassOutcome.PartialUnreachable : SourcePassOutcome.Completed);
        }

        StaComSession? writerCom = null;
        StaComSession? pptCom = null;
        StaComSession? pdfCom = null;
        int converted = 0;
        var sw = Stopwatch.StartNew();
        // v1.3.2 #4：本轮生效的分类型限额（设置里可配）；单篇放宽覆盖在其转换时临时替换
        var passLimits = ConversionLimits.FromConfig(cfg);
        // P2-10：默认按「被中断」记，完整跑完才改回 Completed/PartialUnreachable。
        // 循环里任何一处提前 break（停止/暂停/空闲门/Office 卡死/取消）都保持 Interrupted。
        var outcome = SourcePassOutcome.Interrupted;

        try
        {
            bool completedAll = true;
            for (int i = 0; i < pending.Count; i++)
            {
                // v1.3.2：不再比较 Profile 引用（任何保存设置都会 CloneLibrary 换引用、误停无关转换），
                // 改为比较扫描结构指纹：只有源目录 / 模式 / 数据目录 / 挂载来源变化或库被禁用时才停旧任务。
                if (_abortCurrentRun || ct.IsCancellationRequested || _getConfig().Paused ||
                    !string.Equals(structureFingerprint, ComputeScanStructureFingerprint(idx.Profile), StringComparison.Ordinal))
                {
                    completedAll = false;
                    break;
                }
                if (!forced && !userInitiated && cfg.IdleOnlyHeavyConversion && !(_isUserIdleOverride?.Invoke() ?? SystemIdleDetector.IsUserIdleOrLocked(cfg.IdleMinutes)))
                {
                    completedAll = false;
                    break;
                }

                var item = pending[i];
                int remaining = pending.Count - i;
                double avgSec = converted > 0 ? sw.Elapsed.TotalSeconds / (i + 1) : 1.5;
                UpdateProgress(idx, "converting", converted, remaining, (int)(remaining * avgSec), Path.GetFileName(item.FullPath), "");

                // v1.3.2 #4：取走（消费）本篇的一次性放宽覆盖。「提高限额并重试」只生效一次。
                _relaxedOverrides.TryRemove(RelaxedOverrideKey(idx.Profile.Id, item.RelMd), out var relaxed);
                var limits = relaxed ?? passLimits;

                try
            {
                    var md = ConvertSingleDocumentWithFailover(idx, item, cfg, ct, limits, ref writerCom, ref pptCom, ref pdfCom);
                    if (string.IsNullOrWhiteSpace(md))
                    {
                        idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, "empty_text");
                        continue;
                    }

                    if (idx.UpsertDocument(item.RelMd, Path.GetFileNameWithoutExtension(item.FullPath), item.Ext, item.FullPath,
                            item.Size, item.Mtime, md, writeMarkdownCopy: true))
                        converted++;
                }
                catch (PasswordProtectedDocumentException ex)
                {
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, "password_protected",
                        DetailFromException(ex, item.Ext));
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                }
                catch (DocumentConversionTimeoutException ex)
                {
                    // 原因写清楚是哪一种（卡在弹窗 / 没响应 / 文档太大），不再只有一句「超过 120 秒」
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, $"timeout: {ex.Message}",
                        DetailFromException(ex, item.Ext));
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                }
                catch (OfficeComStuckException ex)
                {
                    // Office 实例附着在用户已开的 WPS / Word 上并且卡住了：杀不掉，后面每一篇都会白等一个超时。
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, ex.Message,
                        DetailFromException(ex, item.Ext));
                    _passAbortedReason = ex.Message;
                    LastScanError = ex.Message;
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                    completedAll = false;
                    break;   // P2-10：提前结束 → 保持 Interrupted，不能报 ok
                }
                catch (OfficeComCrashedException ex)
                {
                    // D-6：Office 进程崩溃 → 本篇记失败，会话已作废，下一篇自动重建实例
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime,
                        "office_crashed: Office 服务进程中途崩溃，本篇跳过，会话已重建",
                        DetailFromException(ex, item.Ext));
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                }
                catch (ConverterUnavailableException ex)
                {
                    // 两种：找不到组件（no_office）；组件设不上「强制禁用宏」（macro_guard_unavailable，见 EnsureApp）。原因原样进失败清单
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime,
                        ex.Message.StartsWith(StaComSession.MacroGuardUnavailablePrefix, StringComparison.Ordinal)
                            ? ex.Message
                            : "no_office",
                        DetailFromException(ex, item.Ext));
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                }
                catch (DocumentRejectedException ex)
                {
                    // too_large / zip_limits_exceeded / macro_suspicious / too_many_pages…：可读原因直接进失败清单
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, ex.Message,
                        DetailFromException(ex, item.Ext));
                }
                catch (OperationCanceledException)
                {
                    // 用户点了「停止扫描」（或宿主退出）：当前文档不记失败，会话作废，本轮到此为止
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                    completedAll = false;
                    break;   // P2-10：保持 Interrupted，不能报 ok
                }
                catch (Exception ex)
                {
                    // v1.3.2 #4：COM 相关异常会毒化后面复用的会话实例（后续每篇都在同一个坏实例上失败）——
                    // 通用异常分支同样重置会话，防一篇坏文档拖死整轮。
                    if (ComFailureDiagnostics.IsRetryableComCompatibilityFailure(ex))
                        ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime,
                        ex.Message.Length > 60 ? ex.GetType().Name : ex.Message,
                        DetailFromException(ex, item.Ext));
                }
            }
            // P2-10：完整跑完队列才叫 Completed；有目录没访问到就降级为 PartialUnreachable（扫完了但有盲区）；
            // 任何提前退出都保持初始的 Interrupted。
            if (completedAll)
                outcome = unreachableThisPass ? SourcePassOutcome.PartialUnreachable : SourcePassOutcome.Completed;
        }
        finally
        {
            writerCom?.Dispose();
            pptCom?.Dispose();
            pdfCom?.Dispose();
            idx.SetMeta("last_scan", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            // 停止/完成都回到真实快照（不在「正在转换」里停留）
            RefreshSnapshotForLibrary(idx);
        }

        return (converted, outcome);
    }

    /// <summary>P2-10：一轮自建库扫描的明确结果。调用方据此决定脏标记去留与 scanOutcome 文案。</summary>
    public enum SourcePassOutcome
    {
        /// <summary>完整扫完（pending 队列处理到尾，或本来就没有待处理文档）。</summary>
        Completed,
        /// <summary>扫完了，但有源目录这次没访问到（共享盘掉线等）——不算完全成功。</summary>
        PartialUnreachable,
        /// <summary>中途被停止 / 暂停 / 点名打断，本轮没扫完。绝不能报成 ok。</summary>
        Interrupted
    }

    private static void EnsureWithinInputLimit(string fullPath, string ext, ConversionLimits limits)
    {
        var size = new FileInfo(fullPath).Length;
        var max = limits.MaxInputBytesFor(ext);
        if (size > max)
            throw new DocumentRejectedException("too_large",
                $"{Path.GetFileName(fullPath)} 为 {size / (1024 * 1024)} MB，超过 {ext} 文档上限 {max / (1024 * 1024)} MB（可在设置「大文件转换上限」里调整，或对这一篇用「提高本篇限额并重试」）");
    }

    /// <summary>
    /// v1.3.2 #4：单篇 COM 兼容失败自动切换另一可用组件重试一次。
    /// WPS「命令失败」等 COMException（非口令/非超时/非取消/非崩溃）时，若候选里还有没试过的组件
    ///（KWPS.Application → Word.Application / KWPP.Application → PowerPoint.Application），
    /// 对该篇用备选组件新会话重试——新会话构造时同样强制验证宏禁用通过（fail-closed，验不过直接报
    /// macro_guard_unavailable，绝不送文档）。
    /// </summary>
    private string ConvertSingleDocumentWithFailover(
        LibraryIndex idx,
        (string FullPath, string RelMd, string Ext, long Size, double Mtime) item,
        WorkspaceConfig cfg,
        CancellationToken ct,
        ConversionLimits limits,
        ref StaComSession? writerSession,
        ref StaComSession? pptSession,
        ref StaComSession? pdfSession)
    {
        try
        {
            return ConvertSingleDocument(item.FullPath, item.Ext, cfg, ct, limits, ref writerSession, ref pptSession, ref pdfSession);
        }
        catch (Exception ex) when (ComFailureDiagnostics.IsRetryableComCompatibilityFailure(ex))
        {
            bool isPresentation = item.Ext is ".ppt" or ".pptx" or ".dps";
            var failedSession = isPresentation ? pptSession : writerSession;
            var candidates = isPresentation
                ? new[] { "KWPP.Application", "PowerPoint.Application" }   // 保持 WPS 优先
                : new[] { "KWPS.Application", "Word.Application" };
            var tried = failedSession?.TriedProgIds ?? (IReadOnlyCollection<string>)Array.Empty<string>();
            string? alternate = ComFailureDiagnostics.SelectAlternateProgId(
                candidates.Where(c => !tried.Contains(c, StringComparer.OrdinalIgnoreCase)).ToList(),
                failedSession?.ActiveProgId);
            if (alternate is null)
                throw;   // 没有未试过的备选组件：原样抛出（原 catch 分支记失败）

            // 原始失败先落一条（带诊断）；重试成功后 UpsertDocument 会自动清掉它
            idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime,
                ex.Message.Length > 60 ? ex.GetType().Name : ex.Message,
                ComFailureDiagnostics.BuildDetail(ex, "open", "com_error", failedSession?.ActiveProgId ?? ""));

            // 换备选组件：旧会话（含可能已毒化的实例）一并作废；新会话在 EnsureApp 里重新验证宏禁用
            var procNames = isPresentation ? new[] { "wpp", "POWERPNT" } : new[] { "wps", "WINWORD" };
            ResetOneSession(ref writerSession, ref pptSession, ref pdfSession, isPresentation);
            StaComSession fallback = ComSessionFactoryForTests is not null
                ? ComSessionFactoryForTests([alternate], procNames)
                : new StaComSession([alternate], procNames);
            if (isPresentation) pptSession = fallback; else writerSession = fallback;

            try
            {
                return ConvertSingleDocument(item.FullPath, item.Ext, cfg, ct, limits, ref writerSession, ref pptSession, ref pdfSession);
            }
            catch (OperationCanceledException) { throw; }
            catch (ConverterUnavailableException)
            {
                // 备选组件验不过「强制禁用宏」（fail-closed）：原样抛出，由循环的对应分支按 macro_guard_unavailable/no_office 记录
                throw;
            }
            catch (Exception ex2)
            {
                // 备选组件也失败：合并两段诊断（HRESULT 取备选组件的），信息里说清两个组件都试过
                var detail = ComFailureDiagnostics.BuildDetail(ex2, "open", "com_error", alternate);
                throw new DocumentConversionDetailException(
                    $"主组件 {failedSession?.ActiveProgId ?? "（未启动）"} 与备选组件 {alternate} 都无法转换这篇文档：{ex2.Message}",
                    detail, ex2);
            }
        }
    }

    /// <summary>只重置 failover 那一路的会话，另一路（如 PDF 会话）不动。</summary>
    private static void ResetOneSession(ref StaComSession? writerSession, ref StaComSession? pptSession, ref StaComSession? pdfSession, bool presentation)
    {
        if (presentation)
        {
            try { pptSession?.Dispose(); } catch { }
            pptSession = null;
        }
        else
        {
            try { writerSession?.Dispose(); } catch { }
            writerSession = null;
        }
    }

    /// <summary>
    /// v1.3.2 #4：从异常推导结构化诊断（阶段 / 原因码）。组件与 HRESULT 在 COM 路径上由
    /// <see cref="ComFailureDiagnostics.BuildDetail"/> 补齐；这里只给可从异常类型推出的部分。
    /// </summary>
    private static DocumentConversionDetail? DetailFromException(Exception ex, string ext)
    {
        string stage = ext == ".pdf" ? "ocr" : "open";
        switch (ex)
        {
            case DocumentConversionDetailException d:
                return d.Detail;
            case PasswordProtectedDocumentException:
                return new DocumentConversionDetail(stage, "password_protected", "", "");
            case DocumentConversionTimeoutException:
                return new DocumentConversionDetail(stage, "timeout", "", "");
            case OfficeComStuckException:
                return new DocumentConversionDetail(stage, "office_stuck", "", "");
            case OfficeComCrashedException:
                return new DocumentConversionDetail(stage, "office_crashed", "", "");
            case DocumentRejectedException dre:
            {
                var st = dre.Token switch
                {
                    "flat_opc_too_large" => "rebuild",
                    "zip_limits_exceeded" => "open",
                    "unsupported_header" => "open",
                    "ocr_too_large" => "ocr",
                    _ => ext == ".pdf" && dre.Token.StartsWith("ocr", StringComparison.Ordinal) ? "ocr" : "export"
                };
                return new DocumentConversionDetail(st, dre.Token, "", "");
            }
            case ConverterUnavailableException:
                return new DocumentConversionDetail("",
                    ex.Message.StartsWith(StaComSession.MacroGuardUnavailablePrefix, StringComparison.Ordinal)
                        ? "macro_guard_unavailable"
                        : "no_office", "", "");
            default:
            {
                string reason = ComFailureDiagnostics.IsRetryableComCompatibilityFailure(ex) ? "com_error" : "internal_error";
                return ComFailureDiagnostics.BuildDetail(ex, stage, reason, "");
            }
        }
    }

    private static string ConvertSingleDocument(
        string fullPath,
        string ext,
        WorkspaceConfig cfg,
        CancellationToken ct,
        ConversionLimits limits,
        ref StaComSession? writerSession,
        ref StaComSession? pptSession,
        ref StaComSession? pdfSession)
    {
        // v1.3.3：区分「真不可读/0 字节」与「头部不识别」——后者不再被当成 0 字节报，
        // 而且能走 COM 的老式 WPS/RTF/Word-XML 伪装文件直接放行（见 FileProbe.ClassifyDetailed）。
        var probed = FileProbe.ClassifyDetailed(fullPath);
        if (probed.Kind == FileContentKind.Blocked)
            throw new IOException("unreadable");
        if (probed.Kind == FileContentKind.UnsupportedHeader)
            throw new DocumentRejectedException("unsupported_header",
                probed.Reason["unsupported_header: ".Length..]);
        var kind = probed.Kind;

        EnsureWithinInputLimit(fullPath, ext, limits);

        if (ext is ".md" or ".txt")
        {
            if (kind == FileContentKind.Encrypted)
            {
                // 含宏不再跳过（见 DescribeMacroBearing 的说明）：只记下命中的存储名，正文照常提取
                NoteMacroBearing(fullPath);
                writerSession ??= CreateComSession(["KWPS.Application", "Word.Application"], ["wps", "WINWORD"]);
                var xml = writerSession.ExtractWordFlatOpcXml(fullPath, TimeSpan.FromSeconds(60), ct);
                return OpenXmlConverters.ConvertDocxBytesToMarkdown(OpenXmlConverters.RebuildDocxFromFlatOpcXml(xml, limits.FlatOpcChars));
            }
            return ReadTextAutoEncoding(fullPath);
        }

        if (ext is ".doc" or ".docx" or ".wps")
        {
            bool needCom = kind == FileContentKind.Encrypted || !FileProbe.IsOoxmlZip(fullPath);
            if (!needCom)
                return OpenXmlConverters.ConvertDocxBytesToMarkdown(File.ReadAllBytes(fullPath));   // 内部自带 zip 限额校验

            NoteMacroBearing(fullPath);
            writerSession ??= CreateComSession(["KWPS.Application", "Word.Application"], ["wps", "WINWORD"]);
            var flatXml = writerSession.ExtractWordFlatOpcXml(fullPath, TimeSpan.FromSeconds(120), ct);
            var rebuilt = OpenXmlConverters.RebuildDocxFromFlatOpcXml(flatXml, limits.FlatOpcChars);
            return OpenXmlConverters.ConvertDocxBytesToMarkdown(rebuilt);
        }

        if (ext is ".ppt" or ".pptx" or ".dps")
        {
            bool needCom = kind == FileContentKind.Encrypted || !FileProbe.IsOoxmlZip(fullPath);
            if (!needCom)
                return OpenXmlConverters.ConvertPlainPptxToMarkdown(fullPath);

            NoteMacroBearing(fullPath);
            pptSession ??= CreateComSession(["KWPP.Application", "PowerPoint.Application"], ["wpp", "POWERPNT"]);
            return pptSession.ExtractPresentationMarkdown(fullPath, TimeSpan.FromSeconds(120), ct);
        }

        if (ext == ".pdf")
        {
            if (kind == FileContentKind.Encrypted && FileProbe.HasAdobeAcrobat())
            {
                if (pdfSession is not null && pdfSession.ProcessedCount >= 400)
                {
                    pdfSession.Dispose();
                    pdfSession = null;
                }
                pdfSession ??= new StaComSession(["AcroExch.App"], ["Acrobat", "AcroRd32"]);
            }
            var res = PdfAndOcrEngine.ExtractPdf(fullPath, cfg, pdfSession, ct, limits);
            if (!string.IsNullOrEmpty(res.ErrorReason))
                throw PdfAndOcrEngine.ToRejection(res.ErrorReason);   // 原因与细节原样进失败清单，不再被截成一个类型名
            return res.Text;
        }

        throw new NotSupportedException("unsupported_extension");
    }

    /// <summary>
    /// D-1 原规则是「OLE 复合文档含 VBA 存储 → 直接跳过」。实测（2026-11-30）：用户那份 .doc 里是 Word 的
    /// "Macros" 工程（很可能被宏病毒感染），但正文完全正常，一律跳过等于把正常文档也丢了。
    /// 现在改为「照常提取正文，但绝不执行宏」：
    ///   · Office COM 实例的 AutomationSecurity = msoAutomationSecurityForceDisable（见 OfficeComHardening.Apply）
    ///   · AutomationSecurity 之外的兜底：VBA 工程不可信、以宏禁用方式打开、文件以只读方式打开
    ///   · 只读、不改原文件；提取的是正文（WordOpenXML / 纯文本），不触碰宏代码
    /// 命中的存储名写入失败原因/日志，便于事后复核。
    /// </summary>
    /// <summary>
    /// 命中宏存储时记一笔，但不阻止提取。所属的 ConvertSingleDocument 是静态方法，这里同样静态：
    /// 写一行到程序数据目录的 logs/macro-documents.log（不碰 coordinator 的实例状态）。
    /// </summary>
    private static void NoteMacroBearing(string fullPath)
    {
        var macros = DescribeMacroBearing(fullPath);
        if (macros is null) return;
        try
        {
            var dir = Path.Combine(AppContext.BaseDirectory, "logs");
            Directory.CreateDirectory(dir);
            var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}\t{macros}\t{fullPath}\r\n";
            File.AppendAllText(Path.Combine(dir, "macro-documents.log"), line, Encoding.UTF8);
        }
        catch { }
    }

    private static string? DescribeMacroBearing(string fullPath)
    {
        if (!FileProbe.HasOleHeader(fullPath)) return null;
        var hits = FileProbe.FindVbaStorageNames(fullPath);
        return hits.Count == 0 ? null : string.Join(",", hits);
    }

    private static void ResetDeadComSessions(ref StaComSession? w, ref StaComSession? p, ref StaComSession? a)
    {
        try { w?.Dispose(); } catch { }
        try { p?.Dispose(); } catch { }
        try { a?.Dispose(); } catch { }
        w = null; p = null; a = null;
    }

    private static string ReadTextAutoEncoding(string path)
        => DecodeTextBytes(File.ReadAllBytes(path));

    /// <summary>D-11：先看 BOM（UTF-8 / UTF-16 LE / UTF-16 BE / UTF-32），再严格 UTF-8，再 GB18030（GBK 超集），最后宽松 UTF-8。</summary>
    public static string DecodeTextBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return Encoding.UTF8.GetString(bytes[3..]);
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            if (bytes.Length >= 4 && bytes[2] == 0x00 && bytes[3] == 0x00)
                return new UTF32Encoding(bigEndian: false, byteOrderMark: false).GetString(bytes[4..]);   // FF FE 00 00 = UTF-32 LE
            return Encoding.Unicode.GetString(bytes[2..]);
        }
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            // FE FF = UTF-16 BE（UTF-32 BE 的 BOM 是 00 00 FE FF，已在上面处理）
            return Encoding.BigEndianUnicode.GetString(bytes[2..]);
        }

        // UTF-32 BE：BOM 是 00 00 FE FF。此前写成了检查 FE FF 00 00（那是 UTF-16 BE BOM 后面跟一个 NUL 字符），
        // 真正的 UTF-32 BE 文件根本匹配不上，掉进下面的宽松解码变成乱码（复审 R6）。
        if (bytes.Length >= 4 && bytes[0] == 0x00 && bytes[1] == 0x00 && bytes[2] == 0xFE && bytes[3] == 0xFF)
            return new UTF32Encoding(bigEndian: true, byteOrderMark: false).GetString(bytes[4..]);

        var utf8 = new UTF8Encoding(false, throwOnInvalidBytes: true);
        try { return utf8.GetString(bytes); }
        catch
        {
            try { return Encoding.GetEncoding("GB18030").GetString(bytes); }
            catch { return Encoding.UTF8.GetString(bytes); }
        }
    }

    /// <summary>一次目录枚举：找到的文件，以及这次没能枚举到的目录（根目录不存在 / 枚举时访问被拒、设备未就绪）。</summary>
    public sealed record ScanResult(List<(string FullPath, string RelWithoutMd)> Files, List<string> UnreachableDirs);

    public static List<(string FullPath, string RelWithoutMd)> ScanCandidateFiles(IEnumerable<string> folders, IEnumerable<string>? excludedRoots = null)
        => ScanCandidateFilesEx(folders, excludedRoots).Files;

    public static ScanResult ScanCandidateFilesEx(IEnumerable<string> folders, IEnumerable<string>? excludedRoots = null)
    {
        var results = new List<(string, string)>();
        var unreachable = new List<string>();
        var seenTops = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var excluded = excludedRoots?.ToList() ?? [];

        foreach (var rawFolder in folders)
        {
            if (string.IsNullOrWhiteSpace(rawFolder)) continue;
            if (!Directory.Exists(rawFolder))
            {
                // 共享盘掉线、移动硬盘没插、路径写错：记下来。这个目录下的已知文档不能因为「这次没看到」就被判缺失
                //（随后点「清理缺失源」就把整批索引删了，2026-12-01 审查 A2）。
                string missing;
                try { missing = Path.GetFullPath(rawFolder); } catch { missing = rawFolder; }
                if (!unreachable.Contains(missing, StringComparer.OrdinalIgnoreCase)) unreachable.Add(missing);
                continue;
            }
            var root = Path.GetFullPath(rawFolder);
            var top = GetFolderTopName(root);
            if (!seenTops.Add(top)) continue;

            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                var dir = stack.Pop();
                // P1-10：枚举拆成「子目录」「文件」两段各自 try/catch。IgnoreInaccessible=false 之后，
                // 一段失败不能把另一段已经拿到的东西一起丢掉；更要紧的是能把失败精确归到某个目录上。
                try
                {
                    // D-7：AttributesToSkip = ReparsePoint → junction / 符号链接目录与文件一律不枚举（防越界读取与循环递归）
                    foreach (var sub in Directory.EnumerateDirectories(dir, "*", SafeEnumOptions))
                    {
                        var dName = Path.GetFileName(sub);
                        if (IsSkippedDirectoryName(dName)) continue;
                        if (IsUnderAnyRoot(sub, excluded)) continue; // D-8：DataDir / md 副本目录不进扫描
                        stack.Push(sub);
                    }
                }
                catch
                {
                    // 这个目录本身列不出子目录（访问被拒 / 设备未就绪）：它下面的已知文档不判缺失
                    if (!unreachable.Contains(dir, StringComparer.OrdinalIgnoreCase)) unreachable.Add(dir);
                }

                try
                {
                    foreach (var file in Directory.EnumerateFiles(dir, "*", SafeEnumOptions))
                    {
                        var fName = Path.GetFileName(file);
                        if (fName.StartsWith("~$") || fName.StartsWith('.')) continue;
                        var ext = Path.GetExtension(fName);
                        // 严格跳过表格文件 (.xls / .xlsx / .csv / .et)，只纳入支持的文档类型
                        if (AppConstants.SkippedTableExtensions.Contains(ext)) continue;
                        if (!AppConstants.SupportedDocExtensions.Contains(ext)) continue;

                        var rel = $"{top}/{Path.GetRelativePath(root, file).Replace('\\', '/')}";
                        results.Add((file, rel));
                    }
                }
                catch
                {
                    // 文件那一层列不出来（访问被拒 / 设备未就绪）：同样记下来，里面的文档不判缺失
                    if (!unreachable.Contains(dir, StringComparer.OrdinalIgnoreCase)) unreachable.Add(dir);
                }
            }
        }
        results.Sort((a, b) => string.Compare(a.Item2, b.Item2, StringComparison.OrdinalIgnoreCase));
        return new ScanResult(results, unreachable);
    }

    /// <summary>
    /// 重建某个库的缓存快照。
    /// v1.3.2（反馈 #1）：preserveActiveProgress=true（默认）且该库正在转换 / 挂载同步时，
    /// 只更新计数类字段（总数 / 可检索 / 失败 / 忽略 / 缺失 / 撤回），
    /// 【绝不覆盖】Phase / ConvertedThisRun / PendingDocs / EtaSeconds / CurrentFile / StatusMessage——
    /// 这样「忽略」「重试」「清理缺失源」「ReloadLibraries」触发的刷新都不会抹掉正在进行的进度条。
    /// 只有工作线程一轮真正结束 / 取消 / 异常的 finally 里才传 false，把快照恢复成 serving / mounted / paused。
    /// </summary>
    public LibraryRuntimeProgress RefreshSnapshotForLibrary(LibraryIndex idx, bool preserveActiveProgress = true)
    {
        var counts = idx.DetailedCounts();
        var lastScan = idx.GetMeta("last_scan", idx.Profile.Mode == LibraryMode.MountedIndex ? "直接挂载库" : "尚未扫描");
        var phase = _getConfig().Paused || !idx.Profile.Enabled
            ? "paused"
            : (idx.Profile.Mode == LibraryMode.MountedIndex ? "mounted" : "serving");
        // v1.3.2（反馈 #8）：已受理「立即更新」但还在等别的库扫完的库，标成 queued
        if (phase != "paused" && _queuedScanLibs.ContainsKey(idx.Profile.Id) && !IsLibraryActivelyWorking(idx.Profile.Id))
            phase = "queued";
        // v1.3.4 #3：整库迁移中 → 卡片显示「正在迁移…」并禁用编辑/迁移/删除，避免用户在复制期间再提交一次
        if (_migratingLibs.ContainsKey(idx.Profile.Id))
            phase = "migrating";

        // v1.3.2：活跃库的进度保护——只刷新计数，不碰进行中的进度字段
        if (preserveActiveProgress && phase != "paused" && IsLibraryActivelyWorking(idx.Profile.Id) &&
            _progress.TryGetValue(idx.Profile.Id, out var prev) && prev.Phase == "converting")
        {
            var preserved = prev with
            {
                TotalDocs = counts.Total,
                VisibleDocs = counts.Visible,
                FailedDocs = counts.Failed,
                IgnoredFailedDocs = counts.IgnoredFailed,
                GoneDocs = counts.Gone,
                WithdrawnDocs = counts.Withdrawn
            };
            _progress[idx.Profile.Id] = preserved;
            return preserved;
        }

        var snap = new LibraryRuntimeProgress(
            idx.Profile.Id,
            phase,
            counts.Total,
            counts.Visible,
            0,
            0,
            0,
            counts.Failed,
            counts.Gone,
            counts.Withdrawn,
            lastScan,
            "",
            idx.MountStatusNote,
            ScanDoneTick: _scanDone.GetValueOrDefault(idx.Profile.Id),
            LastScanOutcome: idx.LastScanOutcome,
            LastScanMessage: idx.LastScanMessage,
            IgnoredFailedDocs: counts.IgnoredFailed);
        _progress[idx.Profile.Id] = snap;
        return snap;
    }

    private void UpdateProgress(LibraryIndex idx, string phase, int converted, int pending, int etaSec, string currentFile, string msg)
    {
        var counts = idx.DetailedCounts();
        _progress[idx.Profile.Id] = new LibraryRuntimeProgress(
            idx.Profile.Id,
            phase,
            counts.Total,
            counts.Visible,
            converted,
            pending,
            etaSec,
            counts.Failed,
            counts.Gone,
            counts.Withdrawn,
            idx.GetMeta("last_scan", ""),
            currentFile,
            msg,
            LastScanOutcome: idx.LastScanOutcome,
            LastScanMessage: idx.LastScanMessage,
            IgnoredFailedDocs: counts.IgnoredFailed);
        StateChanged?.Invoke();
    }

    /// <summary>
    /// v1.3.3（模块 B-3）：整库迁移前的「安全挂起」。依次做：
    /// ① 等该库空闲（无转换/无排队）；② 等该库索引的写锁拿得到（快速通道正在写也不行）；
    /// ③ <c>CheckpointForMove()</c> 把 WAL 刷回主库；④ 从 <c>_indices</c> 摘下、卸监听器、
    /// Dispose 索引并 <c>SqliteConnection.ClearAllPools()</c> 释放 Windows 文件句柄。
    /// 任何一步失败都原样恢复（重新挂回去），保证调用方拿到的要么是「真的可以搬」的状态，
    /// 要么是「什么都没变」的状态。
    /// </summary>
    public bool TryDetachLibraryForMigration(string libId, TimeSpan waitTimeout, CancellationToken ct,
        out LibraryIndex? detached, out string error)
    {
        detached = null;
        error = "";
        if (string.IsNullOrWhiteSpace(libId)) { error = "缺少库 ID"; return false; }
        if (!WaitLibraryIdle(libId, waitTimeout, ct))
        {
            error = "该库正在扫描（或排队），请先点「停止扫描」或稍后再试";
            return false;
        }
        if (ct.IsCancellationRequested) { error = "已取消"; return false; }

        // 摘除期间的「重新挂载」会被挡在这把锁外面（ReloadLibraries 也用它），避免搬一半被重建
        lock (_reloadLock)
        {
            // v1.3.4 #3：登记「迁移中」，并在整个复制/切换期间持续保持——
            // 期间任何 ReloadLibraries / 恢复重试都会跳过这个库，绝不在复制途中把旧 DataDir 又挂回来。
            // 标记由调用方在 ReattachAfterMigration 的 finally 里清除（失败/异常路径也一定会清）。
            if (!_migratingLibs.TryAdd(libId, 1))
            {
                error = "该知识库正在迁移中，请勿重复提交";
                return false;
            }

            if (!_indices.TryGetValue(libId, out var idx) || idx is null)
            {
                error = "该库当前不可用（索引未加载）";
                _migratingLibs.TryRemove(libId, out _);
                return false;
            }

            // 快速通道 / 实时监听可能绕过队列直接写：拿到写锁才算真的没人写
            var sw = Stopwatch.StartNew();
            var gotLock = false;
            while (sw.Elapsed < waitTimeout)
            {
                if (idx.IsIdleForMigration()) { gotLock = true; break; }
                if (ct.IsCancellationRequested) break;
                Thread.Sleep(100);
            }
            if (!gotLock)
            {
                error = "该库还有写入正在进行（实时监听消化中），请稍后再试";
                _migratingLibs.TryRemove(libId, out _);
                return false;
            }

            try
            {
                try { idx.CheckpointForMove(); }
                finally { idx.ReleaseMigrationLock(); }

                // 卸监听器：迁移期间不能有文件事件把已摘除的库又拉回来
                DisposeWatchers();

                if (!_indices.TryRemove(libId, out var removed) || removed is null)
                {
                    error = "该库索引刚刚被移除，请刷新后重试";
                    _migratingLibs.TryRemove(libId, out _);
                    return false;
                }
                try { removed.Dispose(); } catch { }
                try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
                detached = removed;
                _progress.TryRemove(libId, out _);
                return true;
            }
            catch (Exception ex)
            {
                try { idx.ReleaseMigrationLock(); } catch { }
                error = "迁移前释锁失败：" + ex.Message;
                _migratingLibs.TryRemove(libId, out _);
                return false;
            }
            finally
            {
                // 无论成没成，监听器都要重建（成功时监听的是旧目录，也已失效）
                RebuildWatchers();
                StateChanged?.Invoke();
            }
        }
    }

    /// <summary>
    /// v1.3.3：迁移完成（或回滚）后重新挂载该库：重载索引、重建监听器并刷一次快照。
    /// 配置必须已经改好（DataDir / SourceMarkdownOutputDir）。
    /// </summary>
    public void ReattachAfterMigration(string libId)
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        try
        {
            // 迁移只动了磁盘位置，内容未变：做一次轻量增量扫把「新目录下已有的 md」对齐（已知文档全跳过）
            if (_indices.TryGetValue(libId, out var idx) && idx is not null)
            {
                RefreshSnapshotForLibrary(idx);
                _pendingRetryLibs[libId] = 1;
                _wakeWorker.Set();
            }
        }
        finally
        {
            // v1.3.4 #3：先把「迁移中」标记清掉再重载——ReloadLibraries 会跳过处于迁移中的库，
            // 顺序反了就会让这个库永远挂不回来。放 finally 里保证失败/异常路径也一定清标记。
            _migratingLibs.TryRemove(libId, out _);
            try { ReloadLibraries(); } catch { }
            StateChanged?.Invoke();
        }
        // 重载是同步的，这里再刷一次快照拿到最终计数（迁移后文档数必须与迁移前一致）
        if (_indices.TryGetValue(libId, out var after) && after is not null)
            RefreshSnapshotForLibrary(after);
    }

    public void Dispose()
    {
        _cts.Cancel();
        AbortCurrentPass();
        lock (_watcherLock)
        {
            foreach (var w in _watchers)
            {
                try { w.Dispose(); } catch { }
            }
            _watchers.Clear();
        }
        foreach (var idx in _indices.Values)
            idx.Dispose();
    }
}
