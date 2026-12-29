using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using Microsoft.Data.Sqlite;

namespace LanDocShare.Core.Storage;

public sealed record SearchHitDto(
    string Path,
    string Title,
    string Ext,
    double Score,
    string Snippet,
    IReadOnlyList<string> Snippets,
    int TableCount,
    bool Withdrawn);

public sealed record TreeNodeDto(string Name, int Count, string Path);
/// <param name="IndexedAt">入库时间（documents.indexed_at，可能为空串，老库没有这列时为 null）。
/// /api/recent 多库合并时按它排序——不排序就按库顺序把 A 库的 50 条排前面，
/// B 库更新的文档永远进不了第一页。</param>
public sealed record FileRowDto(string Path, string Title, string Ext, long Size, int TableCount, bool Withdrawn, string? IndexedAt = null);
public sealed record TableBlockDto(int Index, string Kind, string Context, string Markdown, bool Truncated);
    /// <summary>自建库统一失败行 DTO。v1.3.2 #4：新增可选诊断字段（老库无这些列时为空）。</summary>
    public sealed record FailureRowDto(
        string RelPath, string SourcePath, string Reason, int Attempts, string LastTry, bool SourceMissing,
        string Stage = "", string ReasonCode = "", string EngineInfo = "", bool Ignored = false);
/// <summary>
/// 一条检索审计记录。
/// Scope = 调用方明确指定的库（/api/search?...&amp;lib=xxx 时的 lib 参数），空表示泛搜（搜了本机所有可读库）。
/// 非管理员查看审计时，只有「别人明确指定只搜我的库」的记录才允许显示访问人与查询词。
/// </summary>
public sealed record AuditEventDto(long Id, string Ts, string Ip, string Name, string Api, int Status, string Query, string Dir, int Count, bool Fallback, string Scope = "");
public sealed record ZeroHitTermDto(string Query, int MissCount, string LastAskedAt);
public sealed record AuditQueryFilter(
    string Range = "7d",
    string FromDate = "",
    string ToDate = "",
    string Visitor = "",
    string Ip = "",
    string QueryText = "",
    string HitFilter = "all",
    string StatusFilter = "all",
    int Page = 1,
    int PageSize = 50,
    bool IncludeDenied = true,
    /// <summary>
    /// P2-8：非管理员查询时只匹配「点名我自己库」的记录（scope 命中本库 id 或库名）。
    /// 不传表示不做这层限制（管理员 / 内部调用）。
    /// 不加这一层的后果是一个隐私预言机：拿明文 visitor/q 去泛搜全库、再看脱敏后的计数，
    /// 就能逐字节猜出「某人搜过什么」——每行都脱敏了，聚合计数仍然把明文答案吐了出来。
    /// </summary>
    IReadOnlyList<string>? OwnScopeTokens = null,
    /// <summary>P2-8：明细行同样只保留 scope 命中本库的记录（否则分页里仍混进别人的泛搜行）。</summary>
    bool RequireOwnScope = false);
public sealed record AuditQueryResult(
    List<AuditEventDto> Events,
    int TotalCount,
    List<string> DistinctVisitors,
    List<AuditEventDto> DeniedEvents,
    List<ZeroHitTermDto> ZeroHitTerms);

/// <summary>
/// 统一 SQLite FTS5 检索引擎：
/// 1) 支持自建库（SourceFolders 模式，单库统一收口 documents + FTS5 trigram + failures + audit）
/// 2) 支持非侵入式直接挂载已有知识库（MountedIndex 模式：index.db + markdown 文件夹，绝不改动原 index.db！）
/// </summary>
public sealed class LibraryIndex : IDisposable
{
    private static readonly Regex SepLineRegex = new(@"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$", RegexOptions.Compiled);
    private static readonly Regex HtmlTableRegex = new(@"<table[\s\S]*?</table>", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex QuotedTermRegex = new(@"""([^""]+)""", RegexOptions.Compiled);
    private static readonly Regex WhitespaceRegex = new(@"\s+", RegexOptions.Compiled);
    private static readonly Regex CjkSpaceRegex = new(@"(?<=[\u4e00-\u9fff])\s+(?=[\u4e00-\u9fff])", RegexOptions.Compiled);
    private const int MaxIndexedContentChars = 250_000;

    public LibraryProfile Profile { get; private set; }
    public string PrimaryDbPath { get; private set; } = "";
    public string MarkdownRootDir { get; private set; } = "";
    public bool IsReadOnlyDirectTrigramMount { get; private set; }
    public bool NeedsInitialMountSync { get; private set; }
    public string MountStatusNote { get; private set; } = "";

    /// <summary>
    /// 这个库最近一次扫描 / 挂载同步的结果（P2-2）："ok" | "failed" | "cancelled"，空 = 还没跑过。
    /// 此前界面只认 scanDoneTick 变新，挂载源读取失败时时间戳同样会变新，卡片就误报「已完成更新」。
    /// </summary>
    public string LastScanOutcome { get; private set; } = "";
    /// <summary>与 <see cref="LastScanOutcome"/> 配套的、可以直接展示给用户的原因。</summary>
    public string LastScanMessage { get; private set; } = "";

    public void SetScanOutcome(string outcome, string message)
    {
        LastScanOutcome = outcome ?? "";
        LastScanMessage = message ?? "";
    }

    private readonly string _adminDbPath;
    private readonly object _writeLock = new();
    private readonly ConcurrentDictionary<(string Query, string Dir, int Limit, bool Withdrawn, string Ext, bool StrictAnd, string Field, long Version),
        (List<SearchHitDto> Rows, bool Fallback, long Tick)> _shortCache = new();

    /// <summary>
    /// v1.3.2 #11：挂载库（旁路 mounted_overlay.db 或原位只读 index.db）的短词检索结果缓存。
    /// 挂载库正文由别人产出、我们只读；1.4 万篇的大库上每次 1~2 字查询都要全表扫 content，
    /// 是「联合检索偶发响应超时」的主要来源。用 (mtime, 文件长度) 指纹做键：源库一变指纹就变，
    /// 旧缓存自然失效，不会返回过期正文。TTL 30s 只是兜底。
    /// </summary>
    private readonly ConcurrentDictionary<(string Fingerprint, string Query, string Dir, int Limit, bool Withdrawn, string Ext, bool StrictAnd, string Field),
        (List<SearchHitDto> Rows, bool Fallback, long Tick)> _mountedShortCache = new();
    private const int MountedShortCacheTtlMs = 30_000;
    private long _searchVersion;
    private long _mountedSourceVersion;
    private long _validatedMountVersion;
    private long _lastMountedSyncTick;
    private volatile bool _mountedSnapshotReady;
    private volatile bool _disposed;
    private bool CanReadDocuments => !_disposed &&
        (Profile.Mode != LibraryMode.MountedIndex || (_mountedSnapshotReady &&
            (IsReadOnlyDirectTrigramMount || Interlocked.Read(ref _mountedSourceVersion) == Interlocked.Read(ref _validatedMountVersion)) &&
            (string.IsNullOrWhiteSpace(Profile.MountedIndexDbPath) || File.Exists(Profile.MountedIndexDbPath.Trim()))));
    private readonly string _accessLogPath;
    private readonly object _jsonlLock = new();
    private long _lastAuditPruneTicks;

    public LibraryIndex(LibraryProfile profile, bool deferInitialMountSync = false)
    {
        Profile = profile;
        var baseDataDir = string.IsNullOrWhiteSpace(profile.DataDir)
            ? WorkspaceConfig.DefaultLibraryDir(profile.Name)
            : profile.DataDir;
        // 保护原知识库目录：若挂载模式下 DataDir 误与原 index.db 所在目录相同，自动迁到独立应用数据目录，保证原知识库目录 0 写入
        if (profile.Mode == LibraryMode.MountedIndex && !string.IsNullOrWhiteSpace(profile.MountedIndexDbPath))
        {
            var srcParent = Path.GetDirectoryName(Path.GetFullPath(profile.MountedIndexDbPath))?.TrimEnd('\\', '/') ?? "";
            var curFull = Path.GetFullPath(baseDataDir).TrimEnd('\\', '/');
            if (srcParent.Equals(curFull, StringComparison.OrdinalIgnoreCase))
                baseDataDir = WorkspaceConfig.DefaultLibraryDir(profile.Name);
        }
        // P1-15：纯 Markdown 挂载（没有 index.db）同样不能把 DataDir 落进被挂载的 Markdown 目录里。
        // 否则旁路库、logs、access_log.jsonl 会写进别人的共享目录：既污染对方的库，
        // 又会让下一次同步把自己产出的文件当成文档索引进来。
        if (profile.Mode == LibraryMode.MountedIndex && !string.IsNullOrWhiteSpace(profile.MountedMarkdownDir))
        {
            string curFull = "", mdFull = "";
            try
            {
                curFull = Path.GetFullPath(baseDataDir).TrimEnd('\\', '/');
                mdFull = Path.GetFullPath(profile.MountedMarkdownDir.Trim()).TrimEnd('\\', '/');
            }
            catch { }
            if (curFull.Length > 0 && curFull.Equals(mdFull, StringComparison.OrdinalIgnoreCase))
                baseDataDir = WorkspaceConfig.DefaultLibraryDir(profile.Name);
        }
        Directory.CreateDirectory(baseDataDir);
        Profile.DataDir = baseDataDir;

        _accessLogPath = Path.Combine(baseDataDir, "logs", "access_log.jsonl");
        _adminDbPath = Path.Combine(baseDataDir, "landoc_meta.db");
        EnsureAdminSchema();

        if (profile.Mode == LibraryMode.MountedIndex)
        {
            InitializeMountedLibrary(baseDataDir, deferInitialMountSync);
        }
        else
        {
            PrimaryDbPath = Path.Combine(baseDataDir, "library.db");
            // v1.3.2 #7：Markdown 副本目录优先用库配置的 SourceMarkdownOutputDir（&lt;源目录&gt;\.landocshare-md\&lt;库ID&gt;）；
            // 老库该字段为空 → 兼容沿用 DataDir/md，完全不动已有副本。
            MarkdownRootDir = string.IsNullOrWhiteSpace(profile.SourceMarkdownOutputDir)
                ? Path.Combine(baseDataDir, "md")
                : profile.SourceMarkdownOutputDir.Trim();
            Directory.CreateDirectory(MarkdownRootDir);
            EnsureManagedLibrarySchema(PrimaryDbPath);
            MountStatusNote = "自建知识库（实时监听 + 智能转换）";
            if (Profile.SourceFolders.Count > 0)
                WithdrawUnconfiguredSources(Profile.SourceFolders);
        }
    }

    /// <summary>
    /// v1.3.2 #7：热切换 Markdown 副本目录（安全迁移用）。索引 rel_path 不变、零重转；
    /// 目录必须已存在（迁移接口先完成复制再切换）。只对自建库生效。
    /// </summary>
    public void SwitchMarkdownRootDir(string newRootDir)
    {
        if (Profile.Mode != LibraryMode.SourceFolders) return;
        if (string.IsNullOrWhiteSpace(newRootDir)) return;
        var full = Path.GetFullPath(newRootDir.Trim());
        Directory.CreateDirectory(full);
        lock (_writeLock)
        {
            MarkdownRootDir = full;
            InvalidateShortCache();
        }
    }

    /// <summary>
    /// v1.3.3：整库迁移前的刷盘 + 释锁。对 library.db 与 landoc_meta.db 各做一次
    /// <c>PRAGMA wal_checkpoint(TRUNCATE)</c>，把 WAL 里的改动写回主库并清空 -wal / -shm，
    /// 之后才能安全地「搬文件」。
    /// </summary>
    public void CheckpointForMove()
    {
        if (_disposed) return;
        lock (_writeLock)
        {
            foreach (var dbPath in new[] { PrimaryDbPath, _adminDbPath })
            {
                if (string.IsNullOrWhiteSpace(dbPath) || !File.Exists(dbPath)) continue;
                try
                {
                    using var conn = new SqliteConnection(new SqliteConnectionStringBuilder
                    {
                        DataSource = dbPath,
                        Mode = SqliteOpenMode.ReadWrite,
                        DefaultTimeout = 10
                    }.ToString());
                    conn.Open();
                    ExecuteNonQuery(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
                }
                catch
                {
                    // 只读挂载（原位 index.db）压根不该走到这里；失败不阻断，由迁移方做文件级校验兜底
                }
            }
        }
    }

    /// <summary>
    /// v1.3.3：迁移前确认「真的没人还在写我」——除了协调器的转换队列，
    /// 还有快速通道（监听 → 明文秒级入库）会绕过队列直接调写接口。
    /// 这里试着拿一次写锁：拿不到就说明有写入正在进行，调用方应稍后重试而不是硬搬文件。
    /// </summary>
    public bool IsIdleForMigration()
        => !_disposed && Monitor.TryEnter(_writeLock, 0);

    /// <summary>与 <see cref="IsIdleForMigration"/> 配对释放（拿到锁才需要释放）。</summary>
    public void ReleaseMigrationLock()
    {
        try { Monitor.Exit(_writeLock); } catch { }
    }

    public static (string? DetectedMarkdownDir, int DocCount, string ModeHint, string? Error) InspectExistingIndexDb(string dbFilePath)
    {
        if (string.IsNullOrWhiteSpace(dbFilePath) || !File.Exists(dbFilePath))
            return (null, 0, "", "指定的索引数据库文件不存在");

        try
        {
            var fullDb = Path.GetFullPath(dbFilePath);
            var cs = new SqliteConnectionStringBuilder
            {
                DataSource = fullDb,
                Mode = SqliteOpenMode.ReadOnly
            }.ToString();
            using var conn = new SqliteConnection(cs);
            conn.Open();

            bool hasDocs = HasTable(conn, "documents");
            if (!hasDocs)
                return (null, 0, "", "该 SQLite 文件中不包含 documents 表，不是有效的个人知识库索引");

            var detectedMd = DetectMarkdownRootForIndexDb(conn, fullDb);
            int count = Convert.ToInt32(ExecuteScalar(conn, "SELECT COUNT(*) FROM documents") ?? 0);
            string ftsSql = Convert.ToString(ExecuteScalar(conn, "SELECT sql FROM sqlite_master WHERE type='table' AND name='documents_fts'")) ?? "";
            bool hasTrigram = ftsSql.Contains("trigram", StringComparison.OrdinalIgnoreCase);

            var hint = hasTrigram
                ? $"检测到原生 trigram 索引（共 {count} 篇），可直接零拷贝原位只读挂载"
                : $"检测到已有分词知识库索引（共 {count} 篇），将自动读取原始 Markdown 建立非侵入式旁路 trigram 索引（原 index.db 保持 0 字节改动）";

            return (detectedMd, count, hint, null);
        }
        catch (Exception ex)
        {
            return (null, 0, "", $"无法读取该数据库文件：{ex.Message}");
        }
    }

    private static string? DetectMarkdownRootForIndexDb(SqliteConnection roConn, string fullDbPath)
    {
        var parent = Path.GetDirectoryName(fullDbPath) ?? "";
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(parent))
        {
            candidates.Add(parent);
            foreach (var sub in new[] { "markdown", "md", "docs", "articles" })
                candidates.Add(Path.Combine(parent, sub));
        }

        // 用 documents 表里的真实样本相对路径探测哪个目录真正对得上磁盘上的 .md 文件
        var cols = GetColumns(roConn, "documents");
        string relCol = cols.Contains("rel_path") ? "rel_path" : (cols.Contains("path") ? "path" : "");
        if (!string.IsNullOrEmpty(relCol))
        {
            var samples = new List<string>();
            using (var cmd = roConn.CreateCommand())
            {
                cmd.CommandText = $"SELECT {relCol} FROM documents WHERE {relCol} IS NOT NULL AND {relCol} <> '' LIMIT 8";
                using var r = cmd.ExecuteReader();
                while (r.Read()) samples.Add(NormalizeRelPath(r.GetString(0)));
            }
            foreach (var cand in candidates.Where(Directory.Exists))
            {
                if (samples.Any(s => File.Exists(Path.Combine(cand, s.Replace('/', Path.DirectorySeparatorChar)))))
                    return cand;
            }
        }

        foreach (var sub in new[] { "markdown", "md", "docs", "articles" })
        {
            var cand = Path.Combine(parent, sub);
            if (Directory.Exists(cand)) return cand;
        }
        return Directory.Exists(parent) ? parent : null;
    }

    private void InitializeMountedLibrary(string overlayDir, bool deferInitialMountSync)
    {
        var extDb = (Profile.MountedIndexDbPath ?? "").Trim();
        var extMd = (Profile.MountedMarkdownDir ?? "").Trim();

        if (!string.IsNullOrWhiteSpace(extDb) && File.Exists(extDb))
        {
            var roCs = new SqliteConnectionStringBuilder { DataSource = extDb, Mode = SqliteOpenMode.ReadOnly }.ToString();
            using var roConn = new SqliteConnection(roCs);
            roConn.Open();
            if (string.IsNullOrWhiteSpace(extMd))
                extMd = DetectMarkdownRootForIndexDb(roConn, Path.GetFullPath(extDb)) ?? "";
            MarkdownRootDir = extMd;

            var ftsSql = Convert.ToString(ExecuteScalar(roConn, "SELECT sql FROM sqlite_master WHERE type='table' AND name='documents_fts'")) ?? "";
            var cols = GetColumns(roConn, "documents");

            if (ftsSql.Contains("trigram", StringComparison.OrdinalIgnoreCase) &&
                cols.Contains("rel_path") && cols.Contains("title") && cols.Contains("ext") && cols.Contains("content"))
            {
                PrimaryDbPath = extDb;
                IsReadOnlyDirectTrigramMount = true;
                _mountedSnapshotReady = true;
                MountStatusNote = "原位只读挂载（原生 trigram 索引，0 改动原库）";
                return;
            }

            // 非侵入式旁路衍生库：不修改职工原有 index.db，自动同步到独立目录的旁路 trigram 库
            PrimaryDbPath = Path.Combine(overlayDir, "mounted_overlay.db");
            IsReadOnlyDirectTrigramMount = false;
            EnsureManagedLibrarySchema(PrimaryDbPath);
            NeedsInitialMountSync = true;
            MountStatusNote = "无损旁路挂载（正在校验源索引）";
            if (!deferInitialMountSync) RefreshMountedLibrary();
            return;
        }

        MarkdownRootDir = extMd;
        PrimaryDbPath = Path.Combine(overlayDir, "mounted_overlay.db");
        IsReadOnlyDirectTrigramMount = false;
        EnsureManagedLibrarySchema(PrimaryDbPath);
        NeedsInitialMountSync = true;
        MountStatusNote = "挂载索引（等待校验来源）";
        if (!deferInitialMountSync) RefreshMountedLibrary();
    }

    /// <summary>
    /// 磁盘上的旁路快照是不是为【当前数据源】建的（第九轮 #1）：挂载 index.db 时比对已保存的来源标识，
    /// 纯 Markdown 目录时比对已保存的目录签名。证明不了就不算——否则换了源之后取消首次同步，会对外提供上一个源的旧正文。
    /// </summary>
    private bool OnDiskSnapshotBelongsToCurrentSource(string extDbPath, out string whyNot)
    {
        whyNot = "";
        try
        {
            using var conn = OpenPrimaryConnection(readOnly: true);
            string ReadMeta(string key) => Convert.ToString(ExecuteScalar(conn, "SELECT value FROM meta WHERE key = $k", ("$k", key))) ?? "";
            int rows = Convert.ToInt32(ExecuteScalar(conn, "SELECT COUNT(*) FROM documents") ?? 0);
            if (rows == 0)
            {
                whyNot = "缓存里还没有文档";
                return false;
            }
            if (string.IsNullOrEmpty(extDbPath))
            {
                var savedMd = ReadMeta("mounted_md_sig");
                var curMd = ComputeMarkdownDirSignature(string.IsNullOrWhiteSpace(MarkdownRootDir) ? "" : Path.GetFullPath(MarkdownRootDir));
                if (string.IsNullOrEmpty(savedMd) || !string.Equals(savedMd, curMd, StringComparison.Ordinal))
                {
                    whyNot = "缓存不是为当前 Markdown 目录建的，或目录已变化";
                    return false;
                }
                return true;
            }
            var savedId = ReadMeta("mounted_src_db_id");
            var curId = ComputeSourceDbIdentity(extDbPath);
            if (string.IsNullOrEmpty(savedId) || string.IsNullOrEmpty(curId) ||
                !string.Equals(savedId, curId, StringComparison.OrdinalIgnoreCase))
            {
                whyNot = "缓存不是为当前 index.db 建的（来源标识缺失或不同）";
                return false;
            }
            return true;
        }
        catch
        {
            whyNot = "无法读取缓存元数据";
            return false;
        }
    }

    public void InvalidateMountedSnapshot()
    {
        if (Profile.Mode == LibraryMode.MountedIndex && !IsReadOnlyDirectTrigramMount)
            Interlocked.Increment(ref _mountedSourceVersion);
    }

    /// <summary>
    /// 挂载库是否到了该同步的时候（默认 5 分钟内不重复同步）。只读一次 index.db 的 100 字节头，毫秒级。
    /// 同一次同步里还会给「下面某个自建库有文件变动」买单——挂载库动辄上万篇，不能跟着一起反复整库重读。
    /// </summary>
    public bool IsMountSyncDue(TimeSpan minInterval)
    {
        if (Profile.Mode != LibraryMode.MountedIndex) return false;
        if (_disposed) return false;
        try
        {
            var extDb = (Profile.MountedIndexDbPath ?? "").Trim();
            if (string.IsNullOrEmpty(extDb))
                return Environment.TickCount64 - _lastMountedSyncTick >= (long)minInterval.TotalMilliseconds;
            if (Environment.TickCount64 - _lastMountedSyncTick < (long)minInterval.TotalMilliseconds) return false;
            using var conn = OpenPrimaryConnection(readOnly: true);
            var saved = Convert.ToString(ExecuteScalar(conn, "SELECT value FROM meta WHERE key = 'mounted_src_db_sig'")) ?? "";
            // 只比 index.db（100 字节头 + -wal 头）：源库没动就不用同步，md 目录的改动由文件监听负责触发。
            // 存的是完整签名「index.db签名|md目录|md签名」，所以按前缀比；老的存法只有第一段，也认。
            // 此前拿整串去等值比较 → 永远不等 → 恒真，5 分钟节流形同虚设，「立即扫描更新」每次都整库重读（2026-12-01 审查 N5）。
            var dbSig = ComputeExternalDbSignature(extDb);
            return string.IsNullOrEmpty(dbSig) || (saved != dbSig && !saved.StartsWith(dbSig + "|", StringComparison.Ordinal));
        }
        catch
        {
            return true;   // 判断不了就当该同步（宁可多同步一次，也不要让索引长期停在旧状态）
        }
    }

    /// <summary>
    /// 挂载库同步结果分类（P2-2）：成功 ok；被用户「停止扫描」/ 宿主退出 cancelled；
    /// 源目录掉线、index.db 读不动、磁盘满等失败 failed。调用方（协调器）据此上报给界面，
    /// 不再用「时间戳变了」当成「更新成功」。
    /// </summary>
    public enum MountSyncOutcome { Ok, Failed, Cancelled }

    /// <param name="onProgress">进度回调。</param>
    /// <param name="force">true = 整库重读正文（手动「立即刷新」）；false = 只做增量。</param>
    /// <param name="ct">取消令牌（用户点「停止扫描」）。</param>
    /// <param name="userInitiated">用户明确点的更新：不受「刚同步过就跳过」的节流（节流是给文件事件和定时轮询用的）。</param>
    public int RefreshMountedLibrary(Action<int, int, string>? onProgress = null, bool force = true,
        CancellationToken ct = default, bool userInitiated = false)
        => RefreshMountedLibraryCore(onProgress, force, ct, userInitiated, out _);

    /// <summary>同 <see cref="RefreshMountedLibrary"/>，但把本次结果（成功/失败/取消）一并返回，供界面准确提示。</summary>
    public int RefreshMountedLibraryWithOutcome(Action<int, int, string>? onProgress, bool force,
        CancellationToken ct, bool userInitiated, out MountSyncOutcome outcome)
        => RefreshMountedLibraryCore(onProgress, force, ct, userInitiated, out outcome);

    private int RefreshMountedLibraryCore(Action<int, int, string>? onProgress, bool force,
        CancellationToken ct, bool userInitiated, out MountSyncOutcome outcome)
    {
        outcome = MountSyncOutcome.Ok;
        if (Profile.Mode != LibraryMode.MountedIndex || _disposed) return 0;
        if (IsReadOnlyDirectTrigramMount)
        {
            outcome = MountSyncOutcome.Ok;
            return Stats(includeWithdrawn: true);
        }
        lock (_writeLock)
        {
            if (_disposed) return 0;
            if (!force && !userInitiated && CanReadDocuments && Environment.TickCount64 - _lastMountedSyncTick < 120_000)
                return Stats(includeWithdrawn: true);
            var extDb = (Profile.MountedIndexDbPath ?? "").Trim();
            var sourceVersion = Interlocked.Read(ref _mountedSourceVersion);
            try
            {
                // 入口先看一次：小批次（<200 篇纯 Markdown）此前要等进入循环才检查，
                // 已取消的令牌也会照常把整轮跑完（复审第七轮 #3）。
                // 必须放在 try 内，才能走到下面的 OperationCanceledException 分支
                // 把快照重新标为有效（否则界面会把已建好的索引显示成 0 篇）。
                ct.ThrowIfCancellationRequested();
                var count = string.IsNullOrEmpty(extDb)
                    ? SyncMarkdownDirectoryOnly(MarkdownRootDir, force, ct, onProgress)
                    : SyncFromExternalDbAndMarkdown(extDb, MarkdownRootDir, onProgress, force, ct);
                Interlocked.Exchange(ref _validatedMountVersion, sourceVersion);
                _lastMountedSyncTick = Environment.TickCount64;
                _mountedSnapshotReady = true;
                NeedsInitialMountSync = false;
                InvalidateShortCache();
                MountStatusNote = string.IsNullOrEmpty(extDb)
                    ? $"Markdown 目录直挂（已索引 {count} 篇）"
                    : $"无损旁路挂载（已就绪 {count} 篇，原 index.db 保持只读）";
                outcome = MountSyncOutcome.Ok;
                SetScanOutcome("ok", MountStatusNote);
                return count;
            }
            catch (OperationCanceledException)
            {
                // 用户主动「停止扫描」：事务已回滚，库内容仍是上一次完整结果。
                // 快照本来就是为【当前数据源】建的（同一版本）→ 重新标为有效，避免界面把已建好的索引显示成 0 篇
                //（复审第五轮 #5：取消不应让库变成「半成品」或不可读）。
                // 但换了数据源（A→B）后首次同步被取消时，磁盘上留下的还是 A 的正文，不能当成 B 的有效快照
                //（第九轮 #1：否则暂停搜索的 B 库仍能返回 A 的结果）。
                NeedsInitialMountSync = true;
                // 「上次完整结果」是不是【当前数据源】的，要看磁盘上的来源标识，而不是内存里的版本计数：
                // 新建的 LibraryIndex（换源后重载）两个计数器初值都是 0，单看它们会把 A 的旧快照当成 B 的。
                if (OnDiskSnapshotBelongsToCurrentSource(extDb, out string whyNot))
                {
                    Interlocked.Exchange(ref _validatedMountVersion, Interlocked.Read(ref _mountedSourceVersion));
                    _mountedSnapshotReady = true;
                    MountStatusNote = "本次挂载同步已停止（保留上一次完整索引，可重新开始）";
                }
                else
                {
                    MountStatusNote = $"本次首次同步已停止：库内容尚未就绪（{whyNot}），请点「立即刷新」重新开始";
                }
                outcome = MountSyncOutcome.Cancelled;
                SetScanOutcome("cancelled", MountStatusNote);
                throw;
            }
            catch (Exception ex) when (ex is IOException or SqliteException or InvalidDataException or UnauthorizedAccessException)
            {
                _mountedSnapshotReady = false;
                NeedsInitialMountSync = true;
                var reason = $"无法校验挂载来源（{ex.GetType().Name}：{TrimForNote(ex.Message)}），已暂停此库检索，请检查索引和目录是否可访问。";
                MountStatusNote = reason;
                // P2-2：源目录掉线 / index.db 读不动时，时间戳同样会变新，卡片不能因此报「已完成更新」
                outcome = MountSyncOutcome.Failed;
                SetScanOutcome("failed", reason);
                return 0;
            }
        }
    }

    private static string TrimForNote(string? message)
        => string.IsNullOrWhiteSpace(message) ? "" : (message.Length <= 120 ? message.Replace('\n', ' ') : message[..120].Replace('\n', ' ') + "…");

    /// <summary>
    /// Markdown 目录签名：按「相对路径 | 大小 | 修改时间」逐文件参与滚动哈希。
    /// 源 index.db 未变、但职工改了 markdown 正文时必须靠它触发重新同步。
    /// 注意（复审第四轮 #6）：只统计「文件数 + 总字节 + 最大 mtime」抓不到
    /// 「等长替换 + 保留旧时间戳」这类同步工具常见行为，会永久漏更新，
    /// 因此改成逐文件参与哈希。
    /// </summary>
    private static string ComputeMarkdownDirSignature(string mdDir)
    {
        if (string.IsNullOrWhiteSpace(mdDir) || !Directory.Exists(mdDir)) return "";
        try
        {
            var fullRoot = Path.GetFullPath(mdDir);
            var sb = new StringBuilder();
            // P1-15：不跟随目录联接（此前用 SearchOption.AllDirectories，链接指向的别处目录也会参与签名，
            // 既拖慢速度，又让“签名变了”代表不了自己的库内容变了）。
            foreach (var f in EnumerateMarkdownFilesWithoutLinks(fullRoot)
                                      .OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                var fi = new FileInfo(f);
                sb.Append(Path.GetRelativePath(fullRoot, f).Replace(Path.DirectorySeparatorChar, '/')).Append('|')
                  .Append(fi.Length).Append('|')
                  .Append(fi.LastWriteTimeUtc.Ticks).Append("\n");
            }
            using var sha = System.Security.Cryptography.SHA256.Create();
            var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(sb.ToString()));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch
        {
            return "";
        }
    }

    /// <summary>
    /// 源数据库的「身份」：完整路径 + 文件创建时间。
    /// 复审第八轮 #1：换挂载源时，两个库可能有完全相同的行元数据（路径/标题/大小/mtime），
    /// 逐行 Diff 会全部判定「没变」而跳过，旧正文就留在旁路索引里，
    /// 新词搜不到、旧词还能搜到。身份变化时必须整体重读，不能只比行元数据。
    /// </summary>
    private static string ComputeSourceDbIdentity(string extDbPath)
    {
        try
        {
            var full = Path.GetFullPath(extDbPath);
            var fi = new FileInfo(full);
            if (!fi.Exists) return "";
            return $"{full}|{fi.CreationTimeUtc.Ticks}";
        }
        catch
        {
            return "";
        }
    }

    /// <summary>
    /// index.db 自身的签名（100 字节头 + -wal 长度/时间/头部）。**不含** md 目录签名——
    /// 算 md 目录签名要枚举上万个文件（1.4 万个约 1 秒），只应在真要同步时做。
    /// </summary>
    private static string ComputeExternalDbSignature(string extDbPath)
    {
        var fullDb = Path.GetFullPath(extDbPath);
        var dbInfo = new FileInfo(fullDb);
        if (!dbInfo.Exists) return "";

        byte[] header = new byte[100];
        int read;
        using (var fs = new FileStream(fullDb, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            read = fs.Read(header, 0, header.Length);
        }
        uint changeCounter = read >= 28 ? BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(24, 4)) : 0;
        uint versionValidFor = read >= 96 ? BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(92, 4)) : 0;

        long walLen = 0;
        long walTicks = 0;
        string walHeadHex = "";
        var walPath = fullDb + "-wal";
        if (File.Exists(walPath))
        {
            var walInfo = new FileInfo(walPath);
            walLen = walInfo.Length;
            walTicks = walInfo.LastWriteTimeUtc.Ticks;
            byte[] walBuf = new byte[32];
            using var wfs = new FileStream(walPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            int wRead = wfs.Read(walBuf, 0, walBuf.Length);
            walHeadHex = Convert.ToHexString(walBuf, 0, wRead);
        }

        return $"{fullDb}|{dbInfo.Length}|{dbInfo.LastWriteTimeUtc.Ticks}|{changeCounter}|{versionValidFor}|{walLen}|{walTicks}|{walHeadHex}";
    }

    /// <summary>完整签名 = index.db 签名 + md 目录签名。同步流程用它判断「要不要重读正文」。</summary>
    private static string ComputeExternalDbSignature(string extDbPath, string mdDir, string mdSignature)
        => $"{ComputeExternalDbSignature(extDbPath)}|{(string.IsNullOrWhiteSpace(mdDir) ? "" : Path.GetFullPath(mdDir))}|{mdSignature}";

    /// <summary>
    /// 校验 FTS 与 documents 行数是否一致；不一致（典型：扫库中断留下空 FTS）就地重建。
    /// 只做一次 COUNT 比对，开销可忽略。
    /// </summary>
    /// <summary>
    /// FTS 是否需要重建。判定与 EnsureFtsHealthy 完全一致（含老库没有标记时的计数回退）：
    ///   有 fts_ready 标记（1/0）→ 只看它；没有 → 比 fts_doc_count 与 documents 行数。
    /// 快路径与自愈必须用同一套判据，否则「库签名没变但 FTS 是空的」会被快路径一直挡在门外。
    /// </summary>
    private static bool FtsNeedsRebuild(SqliteConnection dst, int docCount)
    {
        try
        {
            var ready = Convert.ToString(ExecuteScalar(dst, "SELECT value FROM meta WHERE key = 'fts_ready'"));
            if (ready is "1" or "0") return ready == "0";
            var readyCount = Convert.ToInt32(ExecuteScalar(dst, "SELECT value FROM meta WHERE key = 'fts_doc_count'") ?? -1);
            return readyCount != docCount;
        }
        catch
        {
            return true;   // 判断不了就当要重建（宁可多重建一次）
        }
    }

    private static void EnsureFtsHealthy(SqliteConnection dst, int docCount)
    {
        try
        {
            // 注意：documents_fts 是 content='documents' 的外部内容表，
            // 直接 COUNT(*) 读的是 documents，永远相等，检测不出「FTS 为空」。
            if (!FtsNeedsRebuild(dst, docCount)) return;

            ExecuteNonQuery(dst, "INSERT INTO documents_fts(documents_fts) VALUES('rebuild');");
            ExecuteNonQuery(dst,
                "INSERT INTO meta (key, value) VALUES ('fts_doc_count', $v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("$v", docCount.ToString()));
            ExecuteNonQuery(dst,
                "INSERT INTO meta (key, value) VALUES ('fts_ready', '1') ON CONFLICT(key) DO UPDATE SET value='1'");
        }
        catch { }
    }

    private int SyncFromExternalDbAndMarkdown(string extDbPath, string mdDir, Action<int, int, string>? onProgress = null,
        bool force = false, CancellationToken ct = default)
    {
        lock (_writeLock)
        {
            var dbSig = ComputeExternalDbSignature(extDbPath);
            using var dst = OpenPrimaryConnection(readOnly: false);

            // 热启动快路径先走：只比 index.db 自己的签名（100 字节头 + -wal 头，毫秒级）。
            // 算 md 目录签名要枚举上万个文件（1.4 万个约 1 秒多），只有真要同步时才算——
            // 此前每轮轮询都算两次全量签名，挂载库因此长期占着写锁（2026-11-30）。
            if (!force && !string.IsNullOrEmpty(dbSig))
            {
                var savedDbSig = Convert.ToString(ExecuteScalar(dst, "SELECT value FROM meta WHERE key = 'mounted_src_db_sig'"));
                if (!string.IsNullOrEmpty(savedDbSig) && savedDbSig.StartsWith(dbSig + "|", StringComparison.Ordinal))
                {
                    int cachedCount0 = Convert.ToInt32(ExecuteScalar(dst, "SELECT COUNT(*) FROM documents") ?? 0);
                    // 还要：① md 目录签名与上次一致——只改了 markdown 正文、源 index.db 没动时不能当「没变」；
                    // ② FTS 没坏（上次建到一半被杀会留下空 FTS）。老库没有 md 签名快照时信任库签名，
                    //    否则升级后第一次要把上万篇文档重读一遍。
                    var savedMd0 = Convert.ToString(ExecuteScalar(dst, "SELECT value FROM meta WHERE key = 'mounted_md_sig'")) ?? "";
                    var curMd0 = ComputeMarkdownDirSignature(string.IsNullOrWhiteSpace(mdDir) ? "" : Path.GetFullPath(mdDir));
                    bool mdUnchanged = string.IsNullOrEmpty(savedMd0) || string.Equals(savedMd0, curMd0, StringComparison.Ordinal);
                    if (cachedCount0 > 0 && mdUnchanged && !FtsNeedsRebuild(dst, cachedCount0)) return cachedCount0;
                }
            }

            var currentMdSig = ComputeMarkdownDirSignature(string.IsNullOrWhiteSpace(mdDir) ? "" : Path.GetFullPath(mdDir));
            var currentSig = ComputeExternalDbSignature(extDbPath, mdDir, currentMdSig);

            // 源 index.db 未变、但 markdown 正文被改过时，逐行的元数据 Diff（只比 db 里的 4 个字段）
            // 会认为「没变」而 skip，导致新正文永远搜不到（复审报告第 6 项）。
            // 这里单独记一份 md 目录签名，变化时强制重读正文，其余情况保持零磁盘读取的极速路径。
            // 源库身份变化（换了 index.db，或同名文件被替换）→ 必须整体重读正文
            var currentDbId = ComputeSourceDbIdentity(extDbPath);
            var savedDbId = Convert.ToString(ExecuteScalar(dst, "SELECT value FROM meta WHERE key = 'mounted_src_db_id'")) ?? "";
            bool sourceDbChanged = !string.IsNullOrEmpty(savedDbId)
                                   && !string.IsNullOrEmpty(currentDbId)
                                   && !string.Equals(savedDbId, currentDbId, StringComparison.OrdinalIgnoreCase);
            // 第九轮 #1：老版本建的缓存没有来源标识（mounted_src_db_id 为空），无法证明缓存里的正文来自当前这个 index.db。
            // 走到全量同步（签名已变或手动刷新）且缓存里已有文档 → 按「换了源」处理，整体重读正文；
            // 热启动快路径（源库没动）不受影响。否则 A、B 两库有同路径、等长、元数据一致的文档时，换到 B 仍返回 A 的旧正文。
            bool sourceIdentityUnknown = string.IsNullOrEmpty(savedDbId) && !string.IsNullOrEmpty(currentDbId);

            var savedMdSig = Convert.ToString(ExecuteScalar(dst, "SELECT value FROM meta WHERE key = 'mounted_md_sig'")) ?? "";
            // 首次升级到带 md 签名的版本时 savedMdSig 为空：此时只登记当前签名，不强制全量重读，
            // 否则每个老用户升级后都要把上万篇文档重读一遍（实测 14k 篇要跑十几分钟）。
            // force=true（手动「立即刷新」）时无视「首次未初始化」的限制，直接按签名比对，
            // 否则用户手动点了刷新却发现等长改动没被读到（复审第四轮 #6）。
            bool mdDirChanged = !string.IsNullOrEmpty(currentMdSig) &&
                                (!string.Equals(savedMdSig, currentMdSig, StringComparison.Ordinal)) &&
                                (!string.IsNullOrEmpty(savedMdSig) || force);

            // 先做一次「上次是否完整建完」的自愈检查，无论走不走快路径。
            // 复审第四轮 #5：签名现在是在 FTS 重建之后才写，若在中间被杀，
            // 签名对不上会走全量同步；但如果文档内容没变，逐行 Diff 会把所有行都跳过，
            // 于是仍留下空 FTS。这里在任何分支前先补一次。
            {
                int existingCount = Convert.ToInt32(ExecuteScalar(dst, "SELECT COUNT(*) FROM documents") ?? 0);
                if (existingCount > 0) EnsureFtsHealthy(dst, existingCount);
                if (sourceIdentityUnknown && existingCount > 0) sourceDbChanged = true;
            }

            var roCs = new SqliteConnectionStringBuilder { DataSource = extDbPath, Mode = SqliteOpenMode.ReadOnly }.ToString();
            using var src = new SqliteConnection(roCs);
            src.Open();
            var cols = GetColumns(src, "documents");
            string relCol = cols.Contains("rel_path") ? "rel_path" : (cols.Contains("path") ? "path" : "");
            if (string.IsNullOrEmpty(relCol) || !cols.Contains("content"))
                throw new InvalidDataException("挂载索引缺少文档路径或正文列。");

            int srcTotal = Convert.ToInt32(ExecuteScalar(src, "SELECT COUNT(*) FROM documents") ?? 0);
            string titleExpr = cols.Contains("title") ? "COALESCE(title, '')" : "''";
            string extExpr = cols.Contains("ext") ? "COALESCE(ext, 'md')" : "'md'";
            string srcPathExpr = cols.Contains("source_path") ? "COALESCE(source_path, '')" : "''";
            string sizeExpr = cols.Contains("src_size") ? "COALESCE(src_size, length(content))" : "length(content)";
            string mtimeExpr = cols.Contains("src_mtime") ? "COALESCE(src_mtime, 0)" : "0";
            string idxAtExpr = cols.Contains("indexed_at") ? "COALESCE(indexed_at, '')" : "''";
            string withdrawnExpr = cols.Contains("withdrawn") ? "CASE WHEN COALESCE(withdrawn, 0) <> 0 THEN 1 ELSE 0 END" : "0";

            var existing = new Dictionary<string, (string Title, string Ext, string SourcePath, long Size, double Mtime, string IndexedAt, int Withdrawn, int SourceMissing)>(StringComparer.Ordinal);
            using (var curCmd = dst.CreateCommand())
            {
                curCmd.CommandText = "SELECT rel_path, COALESCE(title,''), COALESCE(ext,''), COALESCE(source_path,''), src_size, src_mtime, COALESCE(indexed_at,''), withdrawn, source_missing FROM documents";
                using var r = curCmd.ExecuteReader();
                while (r.Read())
                {
                    existing[r.GetString(0)] = (
                        r.GetString(1),
                        r.GetString(2),
                        r.GetString(3),
                        r.GetInt64(4),
                        r.GetDouble(5),
                        r.GetString(6),
                        r.GetInt32(7),
                        r.GetInt32(8));
                }
            }
            var obsolete = new HashSet<string>(existing.Keys, StringComparer.Ordinal);

            // 源库换了：即便文档数量相同，也必须重建全文索引，否则旧正文的 trigram 会残留
            bool bulkRebuildMode = (existing.Count == 0 && srcTotal > 200) || sourceDbChanged;
            if (bulkRebuildMode)
            {
                ExecuteNonQuery(dst, "PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; DROP TRIGGER IF EXISTS documents_ai;");
            }

            var nowStr = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            int scanned = 0;
            try
            {
                using var tx = dst.BeginTransaction();
                using var insCmd = dst.CreateCommand();
                insCmd.Transaction = tx;
                insCmd.CommandText = """
                    INSERT INTO documents (rel_path, title, ext, source_path, src_size, src_mtime, content, indexed_at, withdrawn, table_count, source_missing)
                    VALUES ($rel, $title, $ext, $src, $size, $mtime, $content, $now, $withdrawn, $tc, 0)
                    ON CONFLICT(rel_path) DO UPDATE SET
                        title=excluded.title, ext=excluded.ext, source_path=excluded.source_path,
                        src_size=excluded.src_size, src_mtime=excluded.src_mtime,
                        content=excluded.content, indexed_at=excluded.indexed_at,
                        withdrawn=excluded.withdrawn, table_count=excluded.table_count, source_missing=0
                    WHERE documents.title IS NOT excluded.title OR documents.ext IS NOT excluded.ext
                       OR documents.source_path IS NOT excluded.source_path OR documents.src_size IS NOT excluded.src_size
                       OR documents.src_mtime IS NOT excluded.src_mtime OR documents.content IS NOT excluded.content
                       OR documents.withdrawn IS NOT excluded.withdrawn OR documents.table_count IS NOT excluded.table_count
                       OR documents.source_missing <> 0;
                    """;
                var pRel = insCmd.Parameters.Add("$rel", SqliteType.Text);
                var pTitle = insCmd.Parameters.Add("$title", SqliteType.Text);
                var pExt = insCmd.Parameters.Add("$ext", SqliteType.Text);
                var pSrc = insCmd.Parameters.Add("$src", SqliteType.Text);
                var pSize = insCmd.Parameters.Add("$size", SqliteType.Integer);
                var pMtime = insCmd.Parameters.Add("$mtime", SqliteType.Real);
                var pContent = insCmd.Parameters.Add("$content", SqliteType.Text);
                var pNow = insCmd.Parameters.Add("$now", SqliteType.Text);
                var pTc = insCmd.Parameters.Add("$tc", SqliteType.Integer);
                var pWithdrawn = insCmd.Parameters.Add("$withdrawn", SqliteType.Integer);

                using var updWithdrawnCmd = dst.CreateCommand();
                updWithdrawnCmd.Transaction = tx;
                updWithdrawnCmd.CommandText = "UPDATE documents SET withdrawn = $w WHERE rel_path = $rel";
                var pUpdW = updWithdrawnCmd.Parameters.Add("$w", SqliteType.Integer);
                var pUpdRel = updWithdrawnCmd.Parameters.Add("$rel", SqliteType.Text);

                using var fetchContentCmd = src.CreateCommand();
                fetchContentCmd.CommandText = $"SELECT content FROM documents WHERE {relCol} = $rawRel LIMIT 1";
                var pFetchRel = fetchContentCmd.Parameters.Add("$rawRel", SqliteType.Text);

                using var sel = src.CreateCommand();
                sel.CommandText = bulkRebuildMode
                    ? $"SELECT {relCol}, {titleExpr}, {extExpr}, {srcPathExpr}, {sizeExpr}, {mtimeExpr}, {idxAtExpr}, {withdrawnExpr}, content FROM documents"
                    : $"SELECT {relCol}, {titleExpr}, {extExpr}, {srcPathExpr}, {sizeExpr}, {mtimeExpr}, {idxAtExpr}, {withdrawnExpr} FROM documents";
                using var reader = sel.ExecuteReader();
                while (reader.Read())
                {
                    scanned++;
                    var rawRel = reader.IsDBNull(0) ? "" : reader.GetString(0);
                    var rel = NormalizeRelPath(rawRel);
                    if (string.IsNullOrEmpty(rel)) continue;
                    var topSeg = rel.Split('/', 2)[0];
                    if (topSeg.Equals("_state", StringComparison.OrdinalIgnoreCase) || topSeg.Equals("logs", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var srcPath = reader.IsDBNull(3) ? "" : reader.GetString(3).Trim().Trim('\'', '"');
                    // 严格贯彻“不纳入独立表格文件 (.xlsx/.xls/.csv/.et)”原则
                    var srcExtRaw = !string.IsNullOrEmpty(srcPath) ? Path.GetExtension(srcPath) : "";
                    if (!string.IsNullOrEmpty(srcExtRaw) && AppConstants.SkippedTableExtensions.Contains(srcExtRaw))
                        continue;

                    var title = reader.IsDBNull(1) ? "" : reader.GetString(1);
                    if (string.IsNullOrWhiteSpace(title)) title = Path.GetFileNameWithoutExtension(rel);

                    var ext = reader.IsDBNull(2) ? "md" : reader.GetString(2).TrimStart('.').ToLowerInvariant();
                    if ((ext == "md" || string.IsNullOrEmpty(ext)) && !string.IsNullOrEmpty(srcExtRaw))
                        ext = srcExtRaw.TrimStart('.').ToLowerInvariant();
                    if (AppConstants.SkippedTableExtensions.Contains("." + ext)) continue;
                    obsolete.Remove(rel);

                    long size = reader.IsDBNull(4) ? 0L : reader.GetInt64(4);
                    double mtime = reader.IsDBNull(5) ? 0.0 : reader.GetDouble(5);
                    var indexedAt = reader.IsDBNull(6) ? "" : reader.GetString(6);
                    int withdrawn = reader.GetInt32(7);

                    // D-5：按 rel_path 读盘只读 Markdown（非 .md 不读）；在这里先算好，Diff 与后面的取正文共用
                    var diskMd = SafeResolveMarkdownFile(rel);
                    bool diskMdIsMarkdown = diskMd is not null && File.Exists(diskMd) &&
                                            diskMd.EndsWith(".md", StringComparison.OrdinalIgnoreCase);

                    // 增量元数据 Diff：若已有旁路记录且元数据未变，零磁盘读取、零正文重写；仅撤回状态变化时极速原地更新 withdrawn
                    if (!bulkRebuildMode && existing.TryGetValue(rel, out var cur))
                    {
                        // force=true（手动「立即刷新」）一律重读正文：
                        // 逐文件 path|size|mtime 签名抓不到「等长替换 + 保留旧时间戳」，
                        // 只有真读一遍才能保证手动刷新一定看到最新正文（复审第四轮 #6）。
                        // 第九轮 #1（旧格式库原地更新）：源表没有逐行修改时间（src_mtime 恒为 0）时，等长改正文后
                    // 元数据完全一样，逐行 Diff 会当成没变而跳过。能走到这里说明源库签名已经变了（否则走快路径），
                    // 就把这些行逐条比对正文（旁路库主键点查，毫秒级），不一样才重读。
                    bool legacySourceRows = !cols.Contains("src_mtime");
                    bool sourceDbSigChanged = force || !string.Equals(Convert.ToString(ExecuteScalar(dst, "SELECT value FROM meta WHERE key = 'mounted_src_db_sig'")) ?? "", currentSig, StringComparison.Ordinal);
                    bool metaSame = !mdDirChanged && !sourceDbChanged && !force && cur.SourceMissing == 0
                            && string.Equals(cur.Title, title, StringComparison.Ordinal)
                            && string.Equals(cur.Ext, ext, StringComparison.Ordinal)
                            && string.Equals(cur.SourcePath, srcPath, StringComparison.Ordinal)
                            && cur.Size == size
                            && Math.Abs(cur.Mtime - mtime) < 0.001
                            && (string.IsNullOrWhiteSpace(indexedAt) || string.Equals(cur.IndexedAt, indexedAt, StringComparison.Ordinal));
                        if (metaSame && legacySourceRows && sourceDbSigChanged && !diskMdIsMarkdown)
                        {
                            pFetchRel.Value = rawRel;
                            var srcContent = Convert.ToString(fetchContentCmd.ExecuteScalar()) ?? "";
                            var normalized = CjkSpaceRegex.Replace(StripFrontmatter(srcContent), "");
                            if (normalized.Length > MaxIndexedContentChars) normalized = normalized[..MaxIndexedContentChars];
                            var cachedContent = Convert.ToString(ExecuteScalar(dst, "SELECT content FROM documents WHERE rel_path = $r", ("$r", rel))) ?? "";
                            metaSame = string.Equals(cachedContent, normalized, StringComparison.Ordinal);
                        }
                        if (metaSame)
                        {
                            if (cur.Withdrawn != withdrawn)
                            {
                                pUpdW.Value = withdrawn;
                                pUpdRel.Value = rel;
                                updWithdrawnCmd.ExecuteNonQuery();
                            }
                            if (scanned % 2000 == 0)
                                onProgress?.Invoke(scanned, srcTotal, rel);
                            continue;
                        }
                    }

                    // 优先直接读取磁盘上的原始未分词 Markdown（避免旧库 jieba 空格切碎“水面线”等专名及破坏表格）
                    // 复审第十轮 D-5：diskMdIsMarkdown 已在 Diff 前算好（非 .md 不读，防恶意 index.db 把任意文本文件索引进库）
                    string? rawMd = null;
                    if (diskMdIsMarkdown && diskMd is not null)
                    {
                        try { rawMd = File.ReadAllText(diskMd, Encoding.UTF8); } catch { }
                    }
                    string cleanBody;
                    if (!string.IsNullOrWhiteSpace(rawMd))
                    {
                        cleanBody = StripFrontmatter(rawMd);
                    }
                    else
                    {
                        string rawDbContent;
                        if (bulkRebuildMode)
                        {
                            rawDbContent = reader.IsDBNull(8) ? "" : reader.GetString(8);
                        }
                        else
                        {
                            pFetchRel.Value = rawRel;
                            rawDbContent = Convert.ToString(fetchContentCmd.ExecuteScalar()) ?? "";
                        }
                        var dbContent = StripFrontmatter(rawDbContent);
                        cleanBody = CjkSpaceRegex.Replace(dbContent, "");
                    }

                    int tc = CountTablesFast(cleanBody);
                    if (cleanBody.Length > MaxIndexedContentChars)
                        cleanBody = cleanBody[..MaxIndexedContentChars];

                    pRel.Value = rel;
                    pTitle.Value = title;
                    pExt.Value = ext;
                    pSrc.Value = srcPath;
                    pSize.Value = size;
                    pMtime.Value = mtime;
                    pContent.Value = cleanBody;
                    pNow.Value = string.IsNullOrWhiteSpace(indexedAt) ? nowStr : indexedAt;
                    pTc.Value = tc;
                    pWithdrawn.Value = withdrawn;
                    insCmd.ExecuteNonQuery();

                    if (scanned % 400 == 0)
                    {
                        // 「停止扫描」要能在大型挂载进行中生效（复审第五轮 #5）。
                        // 取消时抛出去，由上层保持上一次完整索引（事务未提交）。
                        ct.ThrowIfCancellationRequested();
                        onProgress?.Invoke(scanned, srcTotal, rel);
                    }
                }
                // 提交前最后一次检查：若取消发生在最后一批回调里（检查点在回调之前），
                // 这里会把本轮整体丢弃，不会提交半截索引（复审第七轮 #3）
                ct.ThrowIfCancellationRequested();
                DeleteObsoleteMountedDocuments(dst, tx, obsolete);
                // 关键（复审第四轮 #5）：事务提交前先把「FTS 未就绪」写进同一事务。
                // 这样即使进程在「提交后、重建前」被杀，重启也一定走重建分支，
                // 不会出现「篇数正常、正文搜不到、且签名还没写所以自愈不触发」的病态库。
                ExecuteNonQuery(dst, tx,
                    "INSERT INTO meta (key, value) VALUES ('fts_ready', '0') ON CONFLICT(key) DO UPDATE SET value='0'");
                tx.Commit();

                // 注意：mounted_src_db_sig 必须等 FTS 重建成功后才写！
                // 若写在事务里，一旦在「事务已提交、FTS 尚未 rebuild」之间被中断，
                // 重启时热启动快路径会因签名匹配 + 文档表非空而直接跳过同步，
                // 结果篇数显示正常、正文却一律搜不到（复审报告第 5 项）。
                if (bulkRebuildMode)
                {
                    onProgress?.Invoke(srcTotal, srcTotal, "正在构建全文 trigram 倒排索引…");
                    ExecuteNonQuery(dst, """
                        INSERT INTO documents_fts(documents_fts) VALUES('rebuild');
                        CREATE TRIGGER IF NOT EXISTS documents_ai AFTER INSERT ON documents BEGIN
                            INSERT INTO documents_fts(rowid, title, content) VALUES (new.rowid, new.title, new.content);
                        END;
                        PRAGMA synchronous=NORMAL;
                        """);
                }
                // FTS 已就绪（或本次非批量模式，触发器已在事务中同步维护），此时才落签名
                if (!string.IsNullOrEmpty(currentSig))
                {
                    ExecuteNonQuery(dst,
                        "INSERT INTO meta (key, value) VALUES ('mounted_src_db_sig', $v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        ("$v", currentSig));
                }
                if (!string.IsNullOrEmpty(currentMdSig))
                {
                    ExecuteNonQuery(dst,
                        "INSERT INTO meta (key, value) VALUES ('mounted_md_sig', $v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        ("$v", currentMdSig));
                }
                if (!string.IsNullOrEmpty(currentDbId))
                {
                    ExecuteNonQuery(dst,
                        "INSERT INTO meta (key, value) VALUES ('mounted_src_db_id', $v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        ("$v", currentDbId));
                }
                // 记录本次 FTS 已就绪的文档数，供下次热启动自愈比对
                var finalCount = Convert.ToInt32(ExecuteScalar(dst, "SELECT COUNT(*) FROM documents") ?? 0);
                ExecuteNonQuery(dst,
                    "INSERT INTO meta (key, value) VALUES ('fts_doc_count', $v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    ("$v", finalCount.ToString()));
                ExecuteNonQuery(dst,
                    "INSERT INTO meta (key, value) VALUES ('fts_ready', '1') ON CONFLICT(key) DO UPDATE SET value='1'");
            }
            finally
            {
                if (bulkRebuildMode)
                {
                    try
                    {
                        ExecuteNonQuery(dst, """
                            CREATE TRIGGER IF NOT EXISTS documents_ai AFTER INSERT ON documents BEGIN
                                INSERT INTO documents_fts(rowid, title, content) VALUES (new.rowid, new.title, new.content);
                            END;
                            PRAGMA synchronous=NORMAL;
                            """);
                    }
                    catch { }
                }
            }

            return Convert.ToInt32(ExecuteScalar(dst, "SELECT COUNT(*) FROM documents") ?? 0);
        }
    }

    private int SyncMarkdownDirectoryOnly(string mdDir, bool force = false, CancellationToken ct = default,
        Action<int, int, string>? onProgress = null)
    {
        if (string.IsNullOrWhiteSpace(mdDir) || !Directory.Exists(mdDir))
            throw new DirectoryNotFoundException("Markdown 目录不可访问。");
        lock (_writeLock)
        {
            using var dst = OpenPrimaryConnection(readOnly: false);
            // 手动「立即刷新」(force=true) 必须真正重读正文：
            // 纯 Markdown 模式只比 大小 + 秒级 mtime，等长替换+保留时间戳会永久漏掉
            // （复审第五轮 #2）。增量按 _mountedSnapshotReady && !force 才算数。
            var mdSig = ComputeMarkdownDirSignature(Path.GetFullPath(mdDir));
            // 传入进度回调：纯 Markdown 挂载同样要能让工作台显示「停止扫描」
            SyncMarkdownFiles(dst, mdDir, _mountedSnapshotReady && !force, ct, onProgress);
            // 快照是「同步开始时」的目录建的：签名在同步前算、成功后落盘（与带 index.db 的分支一致）。
            // 此前这个分支从不写 mounted_md_sig，于是手动刷新一被「停止」，磁盘上的快照就证明不了属于当前目录，
            // 整个库被判成未就绪、暂停检索，直到再完整刷新一次（复审 R7）。
            if (!string.IsNullOrEmpty(mdSig))
            {
                ExecuteNonQuery(dst,
                    "INSERT INTO meta (key, value) VALUES ('mounted_md_sig', $v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    ("$v", mdSig));
            }
            return Convert.ToInt32(ExecuteScalar(dst, "SELECT COUNT(*) FROM documents") ?? 0);
        }
    }

    private static void SyncMarkdownFiles(SqliteConnection dst, string mdDir, bool incremental,
        CancellationToken ct = default, Action<int, int, string>? onProgress = null)
    {
        var fullRoot = Path.GetFullPath(mdDir);
        var known = new Dictionary<string, (long Size, double Mtime)>(StringComparer.OrdinalIgnoreCase);
        using (var cmd = dst.CreateCommand())
        {
            cmd.CommandText = "SELECT rel_path, src_size, src_mtime FROM documents";
            using var r = cmd.ExecuteReader();
            while (r.Read()) known[r.GetString(0)] = (r.GetInt64(1), r.GetDouble(2));
        }

        // P1-10：这次没能枚举到的子目录。共享盘短暂掉线、别人把某个子目录权限改了、
        // 同步工具正在搬文件，都会让枚举失败。以前失败的那个子目录直接 continue，
        // 于是它下面的旧记录全落进 obsolete，被 DeleteObsoleteMountedDocuments 静默删掉——
        // 正文没了，卡片上却一切正常。现在把不可达目录收集起来，只删除「不属于任何不可达目录」的旧记录。
        var unreachableDirs = new List<string>();
        using var tx = dst.BeginTransaction();
        int seen = 0;
        foreach (var file in EnumerateMarkdownFilesWithoutLinks(fullRoot, unreachableDirs))
        {
            // 纯 Markdown 分支也要能「停止扫描」（复审第六轮 #2 / 第七轮 #3）
            ct.ThrowIfCancellationRequested();
            var rel = NormalizeRelPath(Path.GetRelativePath(fullRoot, file));
            if (++seen % 100 == 0) onProgress?.Invoke(seen, 0, rel);
            var stem = Path.GetFileNameWithoutExtension(rel);
            var innerExt = Path.GetExtension(stem).TrimStart('.');
            if (AppConstants.SkippedTableExtensions.Contains("." + innerExt)) continue;
            var wasKnown = known.Remove(rel, out var prev);
            var info = new FileInfo(file);
            var mtime = new DateTimeOffset(info.LastWriteTimeUtc).ToUnixTimeSeconds();
            if (incremental && wasKnown && prev.Size == info.Length && Math.Abs(prev.Mtime - mtime) < 1.0)
                continue;

            var raw = File.ReadAllText(file, Encoding.UTF8);
            var body = StripFrontmatter(raw);
            if (string.IsNullOrWhiteSpace(body))
            {
                if (wasKnown) known[rel] = prev;
                continue;
            }
            if (!string.IsNullOrEmpty(innerExt)) stem = Path.GetFileNameWithoutExtension(stem);
            UpsertInternal(dst, rel, stem, string.IsNullOrEmpty(innerExt) ? "md" : innerExt, "", info.Length, mtime, body, CountTablesFast(body), null, tx);
        }
        ct.ThrowIfCancellationRequested();   // 提交前再确认一次
        // 不可达子目录里的旧记录不删：它们只是这一轮没看到，不代表源文件没了
        DeleteObsoleteMountedDocuments(dst, tx, FilterObsoleteOutsideUnreachable(fullRoot, known.Keys, unreachableDirs));
        tx.Commit();
    }

    /// <summary>
    /// P1-10：从「本轮没在盘上看到的旧记录」里，排除掉落在不可达子目录下的那些。
    /// 共享盘短暂掉线、别人的子目录权限被改，都会让枚举失败；那些记录只是这次没看到，不是被删了。
    /// 以前直接全删，索引和正文就静默丢了（卡片上还一切正常）。
    /// </summary>
    public static List<string> FilterObsoleteOutsideUnreachable(string fullRoot, IEnumerable<string> obsoleteRels,
        IReadOnlyCollection<string>? unreachableDirs)
    {
        var list = obsoleteRels as IList<string> ?? obsoleteRels.ToList();
        if (unreachableDirs is null || unreachableDirs.Count == 0) return list as List<string> ?? list.ToList();
        return list
            .Where(rel => !IsUnderAnyOf(Path.Combine(fullRoot, rel.Replace('/', Path.DirectorySeparatorChar)), unreachableDirs))
            .ToList();
    }

    private static void DeleteObsoleteMountedDocuments(SqliteConnection connection, SqliteTransaction transaction, IEnumerable<string> obsolete)
    {
        using var delete = connection.CreateCommand();
        delete.Transaction = transaction;
        delete.CommandText = "DELETE FROM documents WHERE rel_path = $rel";
        var path = delete.Parameters.Add("$rel", SqliteType.Text);
        foreach (var rel in obsolete)
        {
            path.Value = rel;
            delete.ExecuteNonQuery();
        }
    }

    private static void EnsureManagedLibrarySchema(string dbPath)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString());
        conn.Open();
        ExecuteNonQuery(conn, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;");

        // 兼容升级旧版 Python LanDocShare 的 library.db
        bool hadOldNonExternalFts = false;
        var ftsSql = Convert.ToString(ExecuteScalar(conn, "SELECT sql FROM sqlite_master WHERE type='table' AND name='documents_fts'")) ?? "";
        if (!string.IsNullOrEmpty(ftsSql) && !ftsSql.Contains("content='documents'", StringComparison.OrdinalIgnoreCase))
        {
            ExecuteNonQuery(conn, "DROP TABLE IF EXISTS documents_fts; DROP TRIGGER IF EXISTS documents_ai; DROP TRIGGER IF EXISTS documents_ad; DROP TRIGGER IF EXISTS documents_au;");
            hadOldNonExternalFts = true;
        }

        const string schema = """
            CREATE TABLE IF NOT EXISTS documents (
                rowid       INTEGER PRIMARY KEY AUTOINCREMENT,
                rel_path    TEXT UNIQUE NOT NULL,
                title       TEXT NOT NULL,
                ext         TEXT,
                source_path TEXT,
                src_size    INTEGER NOT NULL,
                src_mtime   REAL NOT NULL,
                content     TEXT NOT NULL,
                indexed_at  TEXT,
                withdrawn   INTEGER NOT NULL DEFAULT 0,
                table_count INTEGER NOT NULL DEFAULT 0,
                source_missing INTEGER NOT NULL DEFAULT 0
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
                title, content,
                content='documents', content_rowid='rowid',
                tokenize='trigram'
            );
            CREATE TRIGGER IF NOT EXISTS documents_ai AFTER INSERT ON documents BEGIN
                INSERT INTO documents_fts(rowid, title, content) VALUES (new.rowid, new.title, new.content);
            END;
            CREATE TRIGGER IF NOT EXISTS documents_ad AFTER DELETE ON documents BEGIN
                INSERT INTO documents_fts(documents_fts, rowid, title, content)
                    VALUES ('delete', old.rowid, old.title, old.content);
            END;
            CREATE TRIGGER IF NOT EXISTS documents_au AFTER UPDATE OF title, content ON documents BEGIN
                INSERT INTO documents_fts(documents_fts, rowid, title, content)
                    VALUES ('delete', old.rowid, old.title, old.content);
                INSERT INTO documents_fts(rowid, title, content) VALUES (new.rowid, new.title, new.content);
            END;
            CREATE TABLE IF NOT EXISTS failures (
                rel_path       TEXT PRIMARY KEY,
                source_path    TEXT,
                src_size       INTEGER NOT NULL DEFAULT 0,
                src_mtime      REAL NOT NULL DEFAULT 0,
                reason         TEXT NOT NULL,
                attempts       INTEGER NOT NULL DEFAULT 1,
                last_try       TEXT NOT NULL,
                ignored        INTEGER NOT NULL DEFAULT 0,
                source_missing INTEGER NOT NULL DEFAULT 0,
                stage          TEXT NOT NULL DEFAULT '',
                reason_code    TEXT NOT NULL DEFAULT '',
                engine_info    TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT
            );
            """;
        ExecuteNonQuery(conn, schema);

        var cols = GetColumns(conn, "documents");
        if (!cols.Contains("withdrawn"))
            ExecuteNonQuery(conn, "ALTER TABLE documents ADD COLUMN withdrawn INTEGER NOT NULL DEFAULT 0;");
        if (!cols.Contains("table_count"))
        {
            ExecuteNonQuery(conn, "ALTER TABLE documents ADD COLUMN table_count INTEGER NOT NULL DEFAULT -1;");
        }
        if (!cols.Contains("source_missing"))
            ExecuteNonQuery(conn, "ALTER TABLE documents ADD COLUMN source_missing INTEGER NOT NULL DEFAULT 0;");

        // v1.3.2 #2：仅标题检索（feedback #2）用不上 FTS 正文表，靠 documents.title 上的轻量索引加速。
        // 放在补列之后：老库可能没有 withdrawn 列，先补再建联合索引。
        try { ExecuteNonQuery(conn, "CREATE INDEX IF NOT EXISTS idx_documents_withdrawn_title ON documents(withdrawn, title);"); }
        catch { /* 只读库 / 并发迁移：缺索引只是慢，不影响正确性 */ }

        // v1.3.2 #4：老库 failures 表无损迁移诊断列（stage / reason_code / engine_info）
        var failCols = GetColumns(conn, "failures");
        foreach (var (col, ddl) in new[]
                 {
                     ("stage", "ALTER TABLE failures ADD COLUMN stage TEXT NOT NULL DEFAULT '';"),
                     ("reason_code", "ALTER TABLE failures ADD COLUMN reason_code TEXT NOT NULL DEFAULT '';"),
                     ("engine_info", "ALTER TABLE failures ADD COLUMN engine_info TEXT NOT NULL DEFAULT '';")
                 })
        {
            if (!failCols.Contains(col))
            {
                try { ExecuteNonQuery(conn, ddl); }
                catch { /* 并发迁移 / 只读库：读取处已兼容空列 */ }
            }
        }

        // 注意：优化 UPDATE 触发器只监听 OF title, content！修改 withdrawn 或 source_missing 再也不会触发全表 FTS 重写（根治原版 2.1 WAL 暴涨 Bug）！
        if (hadOldNonExternalFts)
            ExecuteNonQuery(conn, "INSERT INTO documents_fts(documents_fts) VALUES('rebuild');");
    }

    private void EnsureAdminSchema()
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _adminDbPath }.ToString());
        conn.Open();
        ExecuteNonQuery(conn, """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS audit_events (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                ts       TEXT NOT NULL,
                ip       TEXT NOT NULL,
                name     TEXT NOT NULL,
                api      TEXT NOT NULL,
                status   INTEGER NOT NULL,
                q        TEXT NOT NULL DEFAULT '',
                dir      TEXT NOT NULL DEFAULT '',
                count    INTEGER NOT NULL DEFAULT 0,
                fallback INTEGER NOT NULL DEFAULT 0,
                scope    TEXT NOT NULL DEFAULT '',
                elapsed_ms REAL NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(id DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_q ON audit_events(api, count);
            """);

        // 老库升级：1.2.21 之前没有 scope 列。补齐后再置位 _hasAuditScopeColumn，
        // 否则 RecordAudit 会退化成不写 scope（旧行为），审计可见性判断就永远拿到空值。
        var auditCols = GetColumns(conn, "audit_events");
        if (!auditCols.Contains("scope"))
        {
            try { ExecuteNonQuery(conn, "ALTER TABLE audit_events ADD COLUMN scope TEXT NOT NULL DEFAULT '';"); }
            catch { }
        }
        _hasAuditScopeColumn = GetColumns(conn, "audit_events").Contains("scope");

        // v1.3.2 #11：单次检索耗时（毫秒）——定位“哪个库慢”靠它，旧库补列后为 0（未记录）。
        if (!GetColumns(conn, "audit_events").Contains("elapsed_ms"))
        {
            try { ExecuteNonQuery(conn, "ALTER TABLE audit_events ADD COLUMN elapsed_ms REAL NOT NULL DEFAULT 0;"); }
            catch { }
        }
        _hasAuditElapsedColumn = GetColumns(conn, "audit_events").Contains("elapsed_ms");

        PruneOldAuditRecords(AppConstants.AuditRetainDays);
    }

    private SqliteConnection OpenPrimaryConnection(bool readOnly)
    {
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = PrimaryDbPath,
            Mode = (readOnly && IsReadOnlyDirectTrigramMount) ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate,
            DefaultTimeout = 5
        };
        var conn = new SqliteConnection(builder.ToString());
        conn.Open();
        // v1.3.9：为连接配置 32 MB 内存页缓存与内存临时排序（纯进程内堆内存，无 mmap 文件句柄占用风险），
        // 明显降低 2~3 万篇超大库在冷查及多轮 FTS/短词排序时的磁盘回读。
        ExecuteNonQuery(conn, "PRAGMA cache_size=-32768; PRAGMA temp_store=MEMORY;");
        return conn;
    }

    // ---------------- 写入与状态维护（自建库 / 旁路库） ----------------

    public bool UpsertDocument(
        string relPath,
        string title,
        string ext,
        string sourcePath,
        long srcSize,
        double srcMtime,
        string markdownBody,
        bool writeMarkdownCopy = false)
    {
        if (IsReadOnlyDirectTrigramMount) return false;
        var cleanRel = NormalizeRelPath(relPath);
        var cleanBody = StripFrontmatter(markdownBody ?? "");
        // 复审第十轮 D-4：自建库也截断（以前只有挂载路径截断，超大正文原样进 content 与 FTS 索引）
        if (cleanBody.Length > MaxIndexedContentChars)
            cleanBody = cleanBody[..MaxIndexedContentChars];
        var tableCount = CountTablesFast(cleanBody);
        lock (_writeLock)
        {
            if (_disposed || (writeMarkdownCopy && !IsConfiguredSource(sourcePath, Profile.SourceFolders)))
                return false;
            using var conn = OpenPrimaryConnection(readOnly: false);
            if (writeMarkdownCopy)
                WriteSourceMarkdownCopy(cleanRel, markdownBody ?? "", sourcePath);
            UpsertInternal(conn, cleanRel, title, ext, sourcePath, srcSize, srcMtime, cleanBody, tableCount, null);
            ExecuteNonQuery(conn, "DELETE FROM failures WHERE rel_path = $r", ("$r", cleanRel));
            InvalidateShortCache();
            return true;
        }
    }

    private void WriteSourceMarkdownCopy(string relPath, string markdownBody, string sourcePath)
    {
        var target = SafeResolveMarkdownFile(relPath) ?? throw new IOException("无法解析索引副本路径。");
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var front = $"---\nsource_path: {sourcePath}\nconverted_at: {DateTime.Now:yyyy-MM-dd HH:mm:ss}\n---\n\n";
        var temporary = target + $".{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(temporary, front + markdownBody, Encoding.UTF8);
            File.Move(temporary, target, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    public void UpdateProfile(LibraryProfile profile)
    {
        // 只有「自建库换了源文件夹」才需要动数据库；其余情况只是换一个配置对象，直接赋值。
        // 不能整体套写锁：挂载库的同步从头到尾占着这把锁，套进去会让「保存 / 新建知识库」
        // 一直卡到同步结束（2026-11-30 用户实测）。引用赋值本身是原子的，扫描循环靠 ReferenceEquals 发现配置换了。
        if (profile.Mode == LibraryMode.SourceFolders &&
            !profile.SourceFolders.SequenceEqual(Profile.SourceFolders, StringComparer.OrdinalIgnoreCase))
        {
            lock (_writeLock)
            {
                WithdrawUnconfiguredSources(profile.SourceFolders);
            }
        }
        Profile = profile;
    }

    /// <summary>
    /// v1.3.3（模块 A）：源文件夹被改名 / 移动后的「零重转重定位」（单目录入口，等价于 1 元素批）。
    /// </summary>
    /// <returns>成功返回 (改写文档数, 改写失败记录数, 是否实际搬了 md 目录)；不适用（挂载库/已释放/参数无效）返回 null。</returns>
    public (int UpdatedDocs, int UpdatedFailures, bool MovedMdDir)? RelocateSourceFolder(
        string oldFolder, string newFolder, string oldTop, string newTop)
        => RelocateSourceFoldersBatch([(oldFolder, newFolder, oldTop, newTop)]);

    /// <summary>
    /// v1.3.4 #2：批量「零重转重定位」——两阶段原子改写，支持 A↔B 顶层目录名互换、一批多对多。
    /// <para>
    /// 磁盘：阶段 1 把所有需要改名的 <c>&lt;MarkdownRootDir&gt;\&lt;oldTop&gt;</c> 搬到唯一临时目录
    /// <c>.__reloc_tmp_&lt;guid&gt;_&lt;i&gt;</c>（互不相撞）；阶段 2 再搬入 <c>&lt;newTop&gt;</c>——
    /// 目标已存在同名残留旧副本时，用本批正在生效的副本覆盖（<c>File.Move(..., overwrite: true)</c>），
    /// 保证检索正文、取表、打开副本三处 100% 一致。
    /// </para>
    /// <para>
    /// 索引：单个事务里两阶段改写。阶段 1 把本批所有需改 <c>rel_path</c> 的行先改到唯一中转值
    /// <c>__reloc_tmp_&lt;guid&gt;/&lt;k&gt;/&lt;rowId&gt;</c>；阶段 2 删掉任何「非本批」却占着目标 rel_path 的
    /// 已撤回/陈旧冲突行，再把本批行一次性改到最终值。<b>故意不动 title / content</b>——
    /// documents_au 触发器只监听 OF title, content，所以不触发 FTS5 重建，秒级生效，且零丢行。
    /// </para>
    /// <para>调用方必须先 <c>WaitLibraryIdle</c> 确保该库没在扫，否则可能与扫描写事务撞车。</para>
    /// </summary>
    public (int UpdatedDocs, int UpdatedFailures, bool MovedMdDir)? RelocateSourceFoldersBatch(
        IReadOnlyList<(string OldFolder, string NewFolder, string OldTop, string NewTop)> items)
    {
        if (_disposed) return null;
        if (Profile.Mode != LibraryMode.SourceFolders) return null;
        if (items is null || items.Count == 0) return null;

        // ---- 参数归一化：过滤掉无效项，并给每项算好旧根/新根/旧顶层/新顶层 ----
        var work = new List<(string OldRoot, string NewRoot, string OldTopRel, string NewTopRel, bool TopChanged)>();
        foreach (var (of, nf, ot, nt) in items)
        {
            if (string.IsNullOrWhiteSpace(of) || string.IsNullOrWhiteSpace(nf)) continue;
            string oldRoot, newRoot;
            try
            {
                oldRoot = NormDir(Path.GetFullPath(of.Trim()));
                newRoot = NormDir(Path.GetFullPath(nf.Trim()));
            }
            catch { continue; }
            if (oldRoot.Length == 0 || newRoot.Length == 0) continue;
            var oldTopRel = NormalizeRelPath(ot ?? "").Trim('/');
            var newTopRel = NormalizeRelPath(nt ?? "").Trim('/');
            work.Add((oldRoot, newRoot, oldTopRel, newTopRel,
                !string.Equals(oldTopRel, newTopRel, StringComparison.OrdinalIgnoreCase)));
        }
        if (work.Count == 0) return null;

        var token = "__reloc_tmp_" + Guid.NewGuid().ToString("N");

        lock (_writeLock)
        {
            if (_disposed) return null;

            // ---------- 1) 磁盘 md 顶层目录：两阶段搬移（先全搬到临时目录，再统一落位）----------
            bool movedMd = false;
            var mdRoot = MarkdownRootDir;
            var tempDirs = new List<(string Temp, string Final)>();
            if (!string.IsNullOrWhiteSpace(mdRoot))
            {
                // 阶段 1：oldTop → 唯一临时目录（A↔B 互换时绝不碰撞）
                for (int i = 0; i < work.Count; i++)
                {
                    var (_, _, oldTopRel, newTopRel, topChanged) = work[i];
                    if (!topChanged || oldTopRel.Length == 0 || newTopRel.Length == 0) continue;
                    var oldMdSub = Path.Combine(mdRoot, oldTopRel);
                    if (!Directory.Exists(oldMdSub)) continue;
                    var tmp = Path.Combine(mdRoot, $"{token}_{i}");
                    try
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(tmp)!);
                        Directory.Move(oldMdSub, tmp);
                        tempDirs.Add((tmp, Path.Combine(mdRoot, newTopRel)));
                    }
                    catch
                    {
                        // 跨卷 / 被占用：退回「复制 + 保留旧目录」，索引改写照常进行
                        try
                        {
                            CopyTreeBestEffort(oldMdSub, tmp);
                            tempDirs.Add((tmp, Path.Combine(mdRoot, newTopRel)));
                        }
                        catch { }
                    }
                }

                // 阶段 2：临时目录 → 最终目录
                foreach (var (tmp, final) in tempDirs)
                {
                    try
                    {
                        if (!Directory.Exists(tmp)) continue;
                        Directory.CreateDirectory(Path.GetDirectoryName(final)!);
                        if (!Directory.Exists(final))
                        {
                            Directory.Move(tmp, final);
                        }
                        else
                        {
                            // 目标已有残留同名旧副本：用本批正在生效的副本覆盖（保证正文与索引一致）
                            foreach (var file in Directory.EnumerateFiles(tmp, "*", SearchOption.AllDirectories))
                            {
                                var rel = Path.GetRelativePath(tmp, file);
                                var dest = Path.Combine(final, rel);
                                try
                                {
                                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                                    File.Move(file, dest, overwrite: true);
                                }
                                catch { /* 单个文件搬不动不阻断整体，索引里已指向最终路径 */ }
                            }
                            TryDeleteEmptyTree(tmp);
                        }
                        movedMd = true;
                    }
                    catch { /* 尽力而为：索引已就绪，副本可由增量扫描补齐 */ }
                }
            }

            // ---------- 2) SQLite 单事务、两阶段就地改写 ----------
            using var conn = OpenPrimaryConnection(readOnly: false);
            using var tx = conn.BeginTransaction();
            int updatedDocs = 0, updatedFailures = 0;

            // 2a) documents：先一次性快照本批全部匹配行（记下归属批下标 k 与最终 newRel/newSrc）
            var docPlan = new List<(long RowId, int Batch, string Rel, string Src, string NewRel, string NewSrc, bool Changed)>();
            using (var sel = conn.CreateCommand())
            {
                sel.Transaction = tx;
                sel.CommandText = "SELECT rowid, ifnull(rel_path, ''), ifnull(source_path, '') FROM documents";
                using var r = sel.ExecuteReader();
                while (r.Read())
                {
                    var rel = r.IsDBNull(1) ? "" : r.GetString(1);
                    var src = r.IsDBNull(2) ? "" : r.GetString(2);
                    // 一行只归属第一个匹配的批：批内不重不漏
                    for (int k = 0; k < work.Count; k++)
                    {
                        var (oldRoot, newRoot, oldTopRel, newTopRel, topChanged) = work[k];
                        if (!UnderOldRoot(src, oldRoot) && !UnderOldTop(rel, oldTopRel, topChanged)) continue;
                        var newRel = RemapRelPath(rel, oldTopRel, newTopRel, topChanged);
                        docPlan.Add((r.GetInt64(0), k, rel, src, newRel,
                            RemapSourcePath(src, oldRoot, newRoot),
                            !string.Equals(newRel, rel, StringComparison.Ordinal)));
                        break;
                    }
                }
            }

            // 阶段 1：所有需改 rel_path 的行先挪到唯一中转值（避免 A↔B 互换时撞 UNIQUE 约束）
            foreach (var p in docPlan)
            {
                if (!p.Changed) continue;
                ExecuteNonQuery(conn, tx,
                    "UPDATE documents SET rel_path = $tmp WHERE rowid = $id",
                    ("$tmp", $"{token}/{p.Batch}/{p.RowId}"), ("$id", p.RowId));
            }

            // 阶段 2a：清掉「非本批」却占着目标 rel_path 的冲突行（陈旧/已撤回的重复行）
            var planRowIds = docPlan.Select(p => p.RowId).ToHashSet();
            foreach (var p in docPlan)
            {
                if (!p.Changed) continue;
                var stale = new List<long>();
                using (var sel = conn.CreateCommand())
                {
                    sel.Transaction = tx;
                    sel.CommandText = "SELECT rowid FROM documents WHERE rel_path = $r AND rowid != $id";
                    sel.Parameters.AddWithValue("$r", p.NewRel);
                    sel.Parameters.AddWithValue("$id", p.RowId);
                    using var rr = sel.ExecuteReader();
                    while (rr.Read()) stale.Add(rr.GetInt64(0));
                }
                foreach (var rowId in stale.Where(id => !planRowIds.Contains(id)))
                    ExecuteNonQuery(conn, tx, "DELETE FROM documents WHERE rowid = $id", ("$id", rowId));
            }

            // 阶段 2b：本批行一次性落位到最终 rel_path / source_path，并清撤回与缺失标记
            foreach (var p in docPlan)
            {
                // 只动路径与标记：title / content 一列不碰 → documents_au 不触发，FTS5 零重建
                updatedDocs += ExecuteNonQuery(conn, tx,
                    "UPDATE documents SET rel_path = $rel, source_path = $src, withdrawn = 0, source_missing = 0 " +
                    "WHERE rowid = $id AND (rel_path != $rel OR source_path != $src OR ifnull(withdrawn,0) != 0 OR ifnull(source_missing,0) != 0)",
                    ("$rel", p.NewRel), ("$src", p.NewSrc), ("$id", p.RowId));
            }

            // 2c) failures：同款两阶段（rel_path 是主键，互换时同样会撞）
            if (HasTable(conn, "failures"))
            {
                var failPlan = new List<(string Rel, int Batch, string NewRel, string NewSrc, bool Changed)>();
                using (var sel = conn.CreateCommand())
                {
                    sel.Transaction = tx;
                    sel.CommandText = "SELECT ifnull(rel_path, ''), ifnull(source_path, '') FROM failures";
                    using var r = sel.ExecuteReader();
                    while (r.Read())
                    {
                        var rel = r.IsDBNull(0) ? "" : r.GetString(0);
                        var src = r.IsDBNull(1) ? "" : r.GetString(1);
                        for (int k = 0; k < work.Count; k++)
                        {
                            var (oldRoot, newRoot, oldTopRel, newTopRel, topChanged) = work[k];
                            if (!UnderOldRoot(src, oldRoot) && !UnderOldTop(rel, oldTopRel, topChanged)) continue;
                            var newRel = RemapRelPath(rel, oldTopRel, newTopRel, topChanged);
                            failPlan.Add((rel, k, newRel, RemapSourcePath(src, oldRoot, newRoot),
                                !string.Equals(newRel, rel, StringComparison.Ordinal)));
                            break;
                        }
                    }
                }

                // 阶段 1：改到唯一中转值
                foreach (var p in failPlan)
                {
                    if (!p.Changed) continue;
                    ExecuteNonQuery(conn, tx,
                        "UPDATE failures SET rel_path = $tmp WHERE rel_path = $r",
                        ("$tmp", FailRelTemp(token, p.Batch, p.Rel)), ("$r", p.Rel));
                }
                // 阶段 2a：清掉占着目标 rel_path 的旧行（以本批为准）
                foreach (var p in failPlan)
                {
                    if (!p.Changed) continue;
                    ExecuteNonQuery(conn, tx, "DELETE FROM failures WHERE rel_path = $r", ("$r", p.NewRel));
                }
                // 阶段 2b：落位到最终值并清 missing
                foreach (var p in failPlan)
                {
                    var fromRel = p.Changed ? FailRelTemp(token, p.Batch, p.Rel) : p.Rel;
                    updatedFailures += ExecuteNonQuery(conn, tx,
                        "UPDATE failures SET rel_path = $nr, source_path = $src, source_missing = 0 WHERE rel_path = $or",
                        ("$nr", p.NewRel), ("$src", p.NewSrc), ("$or", fromRel));
                }
            }

            tx.Commit();
            InvalidateShortCache();
            return (updatedDocs, updatedFailures, movedMd);
        }
    }

    /// <summary>failures 两阶段中转值的稳定命名（同一 rel 在阶段 1/2 用同一个值）。</summary>
    private static string FailRelTemp(string token, int batch, string rel)
        => $"{token}/f{batch}/{StableHash(rel)}";

    /// <summary>稳定短哈希：让中转值在同一次批处理里对同一 rel 恒定（避免两行互相覆盖）。</summary>
    private static string StableHash(string? s)
    {
        uint h = 2166136261u;
        foreach (var ch in s ?? "")
        {
            h ^= ch;
            h *= 16777619u;
        }
        return h.ToString("x8");
    }

    /// <summary>路径归一化（去尾分隔符、反斜杠统一），用于「旧根前缀」比较。</summary>
    private static string NormDir(string full)
        => (full ?? "").Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    /// <summary>source_path 是否落在旧源目录之下（兼容正反斜杠，忽略大小写）。</summary>
    private static bool UnderOldRoot(string sourcePath, string oldRoot)
    {
        if (string.IsNullOrWhiteSpace(sourcePath)) return false;
        var normSrc = NormDir(sourcePath);
        var normRoot = NormDir(oldRoot);
        if (normSrc.Equals(normRoot, StringComparison.OrdinalIgnoreCase)) return true;
        return normSrc.StartsWith(normRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>rel_path 是否以旧顶层目录名开头（<paramref name="topChanged"/> 为 false 时恒 false）。</summary>
    private static bool UnderOldTop(string relPath, string oldTopRel, bool topChanged)
    {
        if (!topChanged || oldTopRel.Length == 0 || string.IsNullOrWhiteSpace(relPath)) return false;
        var normRel = NormalizeRelPath(relPath).Trim('/');
        return normRel.Equals(oldTopRel, StringComparison.OrdinalIgnoreCase)
            || normRel.StartsWith(oldTopRel + "/", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>把旧源目录前缀替换成新源目录前缀（保留分隔符风格）。</summary>
    private static string RemapSourcePath(string sourcePath, string oldRoot, string newRoot)
    {
        if (string.IsNullOrWhiteSpace(sourcePath)) return sourcePath ?? "";
        var normSrc = NormDir(sourcePath);
        var normRoot = NormDir(oldRoot);
        if (normSrc.Equals(normRoot, StringComparison.OrdinalIgnoreCase)) return newRoot;
        if (!normSrc.StartsWith(normRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            return sourcePath;
        var tail = normSrc[normRoot.Length..];
        return newRoot + tail;
    }

    /// <summary>把 rel_path 的旧顶层目录前缀换成新的（<paramref name="oldTopRel"/> 为空时原样返回）。</summary>
    private static string RemapRelPath(string relPath, string oldTopRel, string newTopRel, bool topChanged)
    {
        if (!topChanged || oldTopRel.Length == 0 || newTopRel.Length == 0 || string.IsNullOrWhiteSpace(relPath))
            return relPath;
        var normRel = NormalizeRelPath(relPath).Trim('/');
        var prefix = oldTopRel + "/";
        if (normRel.Equals(oldTopRel, StringComparison.OrdinalIgnoreCase)) return newTopRel;
        if (!normRel.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return relPath;
        return newTopRel + normRel[oldTopRel.Length..];
    }

    /// <summary>跨卷 / 被占用时的兜底：递归复制（尽力而为，失败不抛）。</summary>
    private static void CopyTreeBestEffort(string sourceDir, string destDir)
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(sourceDir, file);
                var dest = Path.Combine(destDir, rel);
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    if (!File.Exists(dest)) File.Copy(file, dest);
                }
                catch { }
            }
        }
        catch { }
    }

    /// <summary>逐层清理空目录（非空目录保留；尽力而为，失败不抛）。</summary>
    private static void TryDeleteEmptyTree(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            foreach (var sub in Directory.EnumerateDirectories(dir, "*", SearchOption.AllDirectories)
                         .OrderByDescending(d => d.Length))
            {
                try { if (!Directory.EnumerateFileSystemEntries(sub).Any()) Directory.Delete(sub); } catch { }
            }
            if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
        }
        catch { }
    }

    private void WithdrawUnconfiguredSources(IReadOnlyList<string> folders)
    {
        using var connection = OpenPrimaryConnection(readOnly: false);
        using var transaction = connection.BeginTransaction();
        var foldersFull = folders.Select(Path.GetFullPath).ToList();
        foreach (var (rel, row) in ReadKnownStates())
        {
            if (!row.Withdrawn && !IsConfiguredSource(row.SourcePath, foldersFull))
                ExecuteNonQuery(connection, transaction, "UPDATE documents SET withdrawn = 1 WHERE rel_path = $r", ("$r", rel));
        }

        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT rel_path, source_path FROM failures";
        using var reader = command.ExecuteReader();
        var obsolete = new List<string>();
        while (reader.Read())
            if (!IsConfiguredSource(reader.GetString(1), foldersFull))
                obsolete.Add(reader.GetString(0));
        reader.Close();
        foreach (var rel in obsolete)
            ExecuteNonQuery(connection, transaction, "DELETE FROM failures WHERE rel_path = $r", ("$r", rel));

        transaction.Commit();
        InvalidateShortCache();
    }

    private static bool IsConfiguredSource(string sourcePath, IReadOnlyList<string> folders)
    {
        if (!Path.IsPathFullyQualified(sourcePath)) return false;
        string fullPath;
        try { fullPath = Path.GetFullPath(sourcePath); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
        return folders.Any(folder =>
        {
            var fullFolder = Path.GetFullPath(folder);
            var prefix = Path.EndsInDirectorySeparator(fullFolder) ? fullFolder : fullFolder + Path.DirectorySeparatorChar;
            return fullPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        });
    }

    private static void UpsertInternal(
        SqliteConnection conn,
        string relPath,
        string title,
        string ext,
        string sourcePath,
        long srcSize,
        double srcMtime,
        string content,
        int tableCount,
        string? indexedAt,
        SqliteTransaction? transaction = null)
    {
        var now = string.IsNullOrWhiteSpace(indexedAt) ? DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") : indexedAt!;
        using var cmd = conn.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO documents (rel_path, title, ext, source_path, src_size, src_mtime, content, indexed_at, withdrawn, table_count, source_missing)
            VALUES ($rel, $title, $ext, $src, $size, $mtime, $content, $now, 0, $tc, 0)
            ON CONFLICT(rel_path) DO UPDATE SET
                title=excluded.title, ext=excluded.ext, source_path=excluded.source_path,
                src_size=excluded.src_size, src_mtime=excluded.src_mtime,
                content=excluded.content, indexed_at=excluded.indexed_at,
                withdrawn=0, table_count=excluded.table_count, source_missing=0;
            """;
        cmd.Parameters.AddWithValue("$rel", relPath);
        cmd.Parameters.AddWithValue("$title", title);
        cmd.Parameters.AddWithValue("$ext", ext.TrimStart('.').ToLowerInvariant());
        cmd.Parameters.AddWithValue("$src", sourcePath ?? "");
        cmd.Parameters.AddWithValue("$size", srcSize);
        cmd.Parameters.AddWithValue("$mtime", srcMtime);
        cmd.Parameters.AddWithValue("$content", content);
        cmd.Parameters.AddWithValue("$now", now);
        cmd.Parameters.AddWithValue("$tc", tableCount);
        cmd.ExecuteNonQuery();
    }

    /// <summary>记一条转换失败。v1.3.2 #4：可选携带结构化诊断（stage / reason_code / engine_info 列，老库自动迁移无损兼容）。</summary>
    public void RecordFailure(string relPath, string sourcePath, long size, double mtime, string reason,
        DocumentConversionDetail? detail = null)
    {
        if (IsReadOnlyDirectTrigramMount) return;
        var cleanRel = NormalizeRelPath(relPath);
        lock (_writeLock)
        {
            if (_disposed || !IsConfiguredSource(sourcePath, Profile.SourceFolders)) return;
            using var conn = OpenPrimaryConnection(readOnly: false);
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO failures (rel_path, source_path, src_size, src_mtime, reason, attempts, last_try, ignored, source_missing, stage, reason_code, engine_info)
                VALUES ($rel, $src, $sz, $mt, $reason, 1, $now, 0, 0, $stage, $rcode, $einfo)
                ON CONFLICT(rel_path) DO UPDATE SET
                    source_path=excluded.source_path, src_size=excluded.src_size, src_mtime=excluded.src_mtime,
                    reason=excluded.reason, attempts=failures.attempts + 1, last_try=excluded.last_try, source_missing=0,
                    stage=excluded.stage, reason_code=excluded.reason_code, engine_info=excluded.engine_info;
                """;
            cmd.Parameters.AddWithValue("$rel", cleanRel);
            cmd.Parameters.AddWithValue("$src", sourcePath);
            cmd.Parameters.AddWithValue("$sz", size);
            cmd.Parameters.AddWithValue("$mt", mtime);
            cmd.Parameters.AddWithValue("$reason", reason);
            cmd.Parameters.AddWithValue("$now", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            cmd.Parameters.AddWithValue("$stage", detail?.Stage ?? "");
            cmd.Parameters.AddWithValue("$rcode", detail?.ReasonCode ?? "");
            cmd.Parameters.AddWithValue("$einfo", detail?.EngineInfo() ?? "");
            cmd.ExecuteNonQuery();
        }
    }

    public Dictionary<string, (long Size, double Mtime, bool Withdrawn, bool SourceMissing, string SourcePath)> ReadKnownStates()
    {
        var map = new Dictionary<string, (long, double, bool, bool, string)>(StringComparer.OrdinalIgnoreCase);
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        string wExpr = cols.Contains("withdrawn") ? "withdrawn" : "0";
        string mExpr = cols.Contains("source_missing") ? "source_missing" : "0";
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT rel_path, src_size, src_mtime, {wExpr}, {mExpr}, source_path FROM documents";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            map[r.GetString(0)] = (
                r.IsDBNull(1) ? 0L : r.GetInt64(1),
                r.IsDBNull(2) ? 0.0 : r.GetDouble(2),
                !r.IsDBNull(3) && r.GetInt32(3) != 0,
                !r.IsDBNull(4) && r.GetInt32(4) != 0,
                r.IsDBNull(5) ? "" : r.GetString(5));
        }
        return map;
    }

    public Dictionary<string, (long Size, double Mtime, int Attempts, bool Ignored, string Reason)> ReadFailuresMap()
    {
        var map = new Dictionary<string, (long, double, int, bool, string)>(StringComparer.OrdinalIgnoreCase);
        if (IsReadOnlyDirectTrigramMount) return map;
        using var conn = OpenPrimaryConnection(readOnly: true);
        if (!HasTable(conn, "failures")) return map;
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT rel_path, src_size, src_mtime, attempts, ignored, reason FROM failures";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            map[r.GetString(0)] = (
                r.GetInt64(1),
                r.GetDouble(2),
                r.GetInt32(3),
                r.GetInt32(4) != 0,
                r.GetString(5));
        }
        return map;
    }

    /// <summary>
    /// 实时监听到某个源文件被删 / 改名：只把这一篇标成 source_missing，不碰其它文档的标记。
    /// 与 <see cref="UpdateMissingAndWithdrawnFlags"/> 的区别：那个函数把传入的集合当作「一次完整扫描的结果」，
    /// 不在集合里的都算不在盘上；实时删除场景没有完整扫描结果，不能用它。
    /// </summary>
    public void MarkSourceMissing(string relPath, string sourcePath)
    {
        if (IsReadOnlyDirectTrigramMount) return;
        var cleanRel = NormalizeRelPath(relPath);
        lock (_writeLock)
        {
            if (_disposed) return;
            // 源目录已经不在配置里：这篇由 UpdateMissingAndWithdrawnFlags 统一「撤回」，这里不重复处理
            if (!IsConfiguredSource(sourcePath, Profile.SourceFolders)) return;
            using var conn = OpenPrimaryConnection(readOnly: false);
            using var tx = conn.BeginTransaction();
            ExecuteNonQuery(conn, tx, "UPDATE documents SET source_missing = 1 WHERE rel_path = $r", ("$r", cleanRel));
            ExecuteNonQuery(conn, tx, "UPDATE failures SET source_missing = 1 WHERE rel_path = $r", ("$r", cleanRel));
            tx.Commit();
            InvalidateShortCache();
        }
    }

    /// <param name="unreachableDirs">这次没能枚举到的目录（共享盘掉线、设备未就绪、访问被拒）。其中的已知文档保持原样：</param>
    public void UpdateMissingAndWithdrawnFlags(IReadOnlySet<string> currentScannedRels, LibraryProfile scannedProfile,
        IReadOnlyCollection<string>? unreachableDirs = null)
    {
        if (IsReadOnlyDirectTrigramMount) return;
        lock (_writeLock)
        {
            if (_disposed || !ReferenceEquals(Profile, scannedProfile)) return;
            using var conn = OpenPrimaryConnection(readOnly: false);
            var states = ReadKnownStates();
            using var tx = conn.BeginTransaction();
            foreach (var (rel, info) in states)
            {
                bool onDisk = currentScannedRels.Contains(rel);
                bool sourceConfigured = IsConfiguredSource(info.SourcePath, Profile.SourceFolders);
                bool wantWithdrawn = info.Withdrawn || !sourceConfigured;
                bool wantMissing = sourceConfigured && !onDisk;
                // 这次没能枚举到的目录里的文档，不能因为「没在盘上看到」就判缺失——保持原样。
                // 此前整批被标缺失，管理员随后点「清理缺失源」，索引和 Markdown 副本就全删了（2026-12-01 审查 A2）。
                if (wantMissing && !info.SourceMissing && unreachableDirs is not null && IsUnderAnyOf(info.SourcePath, unreachableDirs))
                    continue;

                if (info.Withdrawn != wantWithdrawn || info.SourceMissing != wantMissing)
                {
                    ExecuteNonQuery(conn, tx,
                        "UPDATE documents SET withdrawn = $w, source_missing = $m WHERE rel_path = $r",
                        ("$w", wantWithdrawn ? 1 : 0),
                        ("$m", wantMissing ? 1 : 0),
                        ("$r", rel));
                }
            }

            {
                var failRels = new List<(string Rel, string Source)>();
                using (var fc = conn.CreateCommand())
                {
                    fc.Transaction = tx;
                    fc.CommandText = "SELECT rel_path, source_path FROM failures";
                    using var r = fc.ExecuteReader();
                    while (r.Read()) failRels.Add((r.GetString(0), r.GetString(1)));
                }
                foreach (var (fRel, source) in failRels)
                {
                    if (!IsConfiguredSource(source, Profile.SourceFolders))
                        ExecuteNonQuery(conn, tx, "DELETE FROM failures WHERE rel_path = $r", ("$r", fRel));
                    else if (!currentScannedRels.Contains(fRel))
                    {
                        // P1-10：与 documents 一致——落在这次没能枚举到的目录里的失败记录也不能判缺失，
                        // 否则“清理缺失源”会把这些文件从失败清单里一并抹掉，盘恢复后也看不到真正的原因。
                        if (!SourceInUnreachable(source, unreachableDirs))
                            ExecuteNonQuery(conn, tx, "UPDATE failures SET source_missing = 1 WHERE rel_path = $r", ("$r", fRel));
                    }
                }
            }
            tx.Commit();
            InvalidateShortCache();
        }
    }

    /// <summary>有没有现在访问不到的源目录 / 挂载来源目录（共享盘掉线、移动硬盘没插、路径写错）。</summary>
    public bool HasUnreachableSourceFolder(out string firstUnreachable)
    {
        firstUnreachable = "";
        if (Profile.Mode == LibraryMode.SourceFolders)
        {
            foreach (var f in Profile.SourceFolders)
            {
                if (string.IsNullOrWhiteSpace(f)) continue;
                if (!Directory.Exists(f)) { firstUnreachable = f; return true; }
            }
        }
        else if (Profile.Mode == LibraryMode.MountedIndex)
        {
            var md = MarkdownRootDir;
            if (!string.IsNullOrWhiteSpace(md) && !Directory.Exists(md)) { firstUnreachable = md; return true; }
            var db = (Profile.MountedIndexDbPath ?? "").Trim();
            if (!string.IsNullOrWhiteSpace(db))
            {
                string? dir = null;
                try { dir = Path.GetDirectoryName(Path.GetFullPath(db)); } catch { }
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) { firstUnreachable = dir; return true; }
            }
        }
        return false;
    }

    /// <summary>P1-10：有一条失败记录位于「这次没能枚举到的目录」里吗？是则本轮不改它的 source_missing。</summary>
    private static bool SourceInUnreachable(string? sourcePath, IReadOnlyCollection<string>? unreachableDirs)
    {
        if (unreachableDirs is null || unreachableDirs.Count == 0) return false;
        if (string.IsNullOrWhiteSpace(sourcePath)) return false;
        return IsUnderAnyOf(sourcePath!, unreachableDirs);
    }

    private static bool IsUnderAnyOf(string fullPath, IEnumerable<string> dirs)
    {
        string full;
        try { full = Path.GetFullPath(fullPath); } catch { return false; }
        foreach (var raw in dirs)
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

    public int PruneGoneDocuments()
    {
        if (IsReadOnlyDirectTrigramMount) return 0;
        // 有源目录现在访问不到时不清：表里的「缺失」可能只是因为这次没扫到（2026-12-01 审查 A2）
        if (HasUnreachableSourceFolder(out _)) return 0;
        lock (_writeLock)
        {
            using var conn = OpenPrimaryConnection(readOnly: false);
            var goneRels = new List<string>();
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT rel_path FROM documents WHERE source_missing = 1 AND withdrawn = 0";
                using var r = cmd.ExecuteReader();
                while (r.Read()) goneRels.Add(r.GetString(0));
            }

            using var tx = conn.BeginTransaction();
            foreach (var rel in goneRels)
            {
                ExecuteNonQuery(conn, tx, "DELETE FROM documents WHERE rel_path = $r", ("$r", rel));
                var mdFile = SafeResolveMarkdownFile(rel);
                if (mdFile is not null && File.Exists(mdFile) && Profile.Mode == LibraryMode.SourceFolders)
                {
                    try { File.Delete(mdFile); } catch { }
                }
            }
            ExecuteNonQuery(conn, tx, "DELETE FROM failures WHERE source_missing = 1");
            tx.Commit();
            InvalidateShortCache();
            return goneRels.Count;
        }
    }

    public void ClearFailureForRetry(string? relPath = null)
    {
        if (IsReadOnlyDirectTrigramMount) return;
        lock (_writeLock)
        {
            using var conn = OpenPrimaryConnection(readOnly: false);
            if (!HasTable(conn, "failures")) return;
            if (string.IsNullOrWhiteSpace(relPath))
                ExecuteNonQuery(conn, "DELETE FROM failures WHERE ignored = 0");
            else
                ExecuteNonQuery(conn, "DELETE FROM failures WHERE rel_path = $r", ("$r", NormalizeRelPath(relPath)));
        }
    }

    public void SetFailureIgnored(string relPath, bool ignored)
    {
        if (IsReadOnlyDirectTrigramMount) return;
        lock (_writeLock)
        {
            using var conn = OpenPrimaryConnection(readOnly: false);
            if (!HasTable(conn, "failures")) return;
            ExecuteNonQuery(conn, "UPDATE failures SET ignored = $i WHERE rel_path = $r", ("$i", ignored ? 1 : 0), ("$r", NormalizeRelPath(relPath)));
        }
    }

    /// <summary>
    /// 某篇失败文档是否被「忽略」（持久跳过直到显式恢复）。转换前与扫描 diff 前都要问它一次，
    /// 否则监听快速通道会把刚忽略的明文文件又转回来。
    /// </summary>
    public bool IsFailureIgnored(string relPath)
    {
        if (IsReadOnlyDirectTrigramMount) return false;
        using var conn = OpenPrimaryConnection(readOnly: true);
        if (!HasTable(conn, "failures")) return false;
        return Convert.ToInt32(ExecuteScalar(conn,
            "SELECT COALESCE((SELECT ignored FROM failures WHERE rel_path = $r), 0)",
            ("$r", NormalizeRelPath(relPath))) ?? 0) != 0;
    }

    /// <summary>已忽略（持久跳过）的失败文档清单，最新尝试的排前面。</summary>
    public List<FailureRowDto> ReadIgnoredFailures(int limit = 200)
    {
        var rows = new List<FailureRowDto>();
        if (IsReadOnlyDirectTrigramMount || !CanReadDocuments) return rows;
        using var conn = OpenPrimaryConnection(readOnly: true);
        if (!HasTable(conn, "failures")) return rows;
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT rel_path, COALESCE(source_path,''), reason, attempts, last_try, source_missing, COALESCE(stage,''), COALESCE(reason_code,''), COALESCE(engine_info,'') FROM failures WHERE ignored = 1 ORDER BY last_try DESC LIMIT $lim";
        cmd.Parameters.AddWithValue("$lim", Math.Max(1, limit));
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            rows.Add(ReadFailureRow(r, ignored: true));
        }
        return rows;
    }

    /// <summary>
    /// 「恢复并重试」：删除该文件的整条失败记录（连同 size+mtime 指纹与忽略标记）。
    /// 只清 ignored=0 的话，同一版本会因 sameVer / attempts≥3 被继续跳过；删行后下一轮增量 diff
    /// 必然把这篇重新排进待转队列。返回删除前是否存在记录（用于提示「没有这条记录」）。
    /// </summary>
    public bool RestoreFailureForRetry(string relPath)
    {
        if (IsReadOnlyDirectTrigramMount) return false;
        var cleanRel = NormalizeRelPath(relPath);
        lock (_writeLock)
        {
            using var conn = OpenPrimaryConnection(readOnly: false);
            if (!HasTable(conn, "failures")) return false;
            int affected = ExecuteNonQuery(conn, "DELETE FROM failures WHERE rel_path = $r", ("$r", cleanRel));
            InvalidateShortCache();
            return affected > 0;
        }
    }

    /// <summary>
    /// v1.3.2 #4：用户调高任一转换上限后，自动清理被旧门槛拦截的 too_large / ocr_too_large / flat_opc_too_large 失败记录，
    /// 返回被清理的 rel_path 清单（调用方据此把对应库排进增量扫）。同一失败重试后若仍超限，会重新记一条失败，不丢信息。
    /// </summary>
    public List<string> ClearFailuresUnblockedByLimits(ConversionLimits limits)
    {
        var cleared = new List<string>();
        if (IsReadOnlyDirectTrigramMount) return cleared;
        lock (_writeLock)
        {
            using var conn = OpenPrimaryConnection(readOnly: false);
            if (!HasTable(conn, "failures")) return cleared;
            var toDelete = new List<string>();
            using (var cmd = conn.CreateCommand())
            {
                // v1.3.4 #5：只看 ignored = 0 —— 用户手动「忽略」的失败记录绝不因为调高上限被清掉
                cmd.CommandText = "SELECT rel_path, reason, src_size, COALESCE(reason_code,'') FROM failures WHERE ifnull(ignored,0) = 0";
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    var relPath = r.GetString(0);
                    var reasonCode = r.IsDBNull(3) ? "" : r.GetString(3);
                    var reason = r.GetString(1);
                    if (string.IsNullOrWhiteSpace(reasonCode))
                    {
                        int split = reason.IndexOf(": ", StringComparison.Ordinal);
                        reasonCode = split > 0 ? reason[..split] : reason;
                    }
                    // v1.3.4 #5：按「原文件扩展名」对应的类别上限比对（rel_path 末尾的 .md 要去掉）。
                    // 调高 MaxPlainTextMb 只该解封 .txt/.md，绝不影响 .doc/.docx/.pdf/.pptx。
                    // ocr_too_large 记录的文件可能同时超过新的文字层上限吗？可能性极低（OCR 上限 ≤ 文字层上限），重试后自然再判
                    if (limits.UnblocksLimitFailure(reasonCode, r.GetInt64(2), OriginalExtensionOf(relPath)))
                        toDelete.Add(relPath);
                }
            }
            foreach (var rel in toDelete)
            {
                if (ExecuteNonQuery(conn, "DELETE FROM failures WHERE rel_path = $r", ("$r", rel)) > 0)
                    cleared.Add(rel);
            }
            if (cleared.Count > 0) InvalidateShortCache();
            return cleared;
        }
    }

    public string? GetOwnerSourcePath(string relPath)
    {
        if (!CanReadDocuments) return null;
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        if (!cols.Contains("source_path")) return null;
        return Convert.ToString(ExecuteScalar(conn, "SELECT source_path FROM documents WHERE rel_path = $r", ("$r", NormalizeRelPath(relPath))));
    }

    public void SetMeta(string key, string value)
    {
        if (IsReadOnlyDirectTrigramMount) return;
        lock (_writeLock)
        {
            using var conn = OpenPrimaryConnection(readOnly: false);
            ExecuteNonQuery(conn,
                "INSERT INTO meta (key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("$k", key), ("$v", value));
        }
    }

    public string GetMeta(string key, string defaultValue = "")
    {
        using var conn = OpenPrimaryConnection(readOnly: true);
        if (!HasTable(conn, "meta")) return defaultValue;
        return Convert.ToString(ExecuteScalar(conn, "SELECT value FROM meta WHERE key = $k", ("$k", key))) ?? defaultValue;
    }

    // ---------------- 只读检索接口（严格安全边界：仅片段与表格） ----------------

    public int Stats(bool includeWithdrawn = false)
    {
        if (!CanReadDocuments) return 0;
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        var conds = new List<string>();
        if (!includeWithdrawn && cols.Contains("withdrawn")) conds.Add("withdrawn = 0");
        var tableFilter = DirectMountTableFilterSql(cols).Replace("documents.", "");
        if (tableFilter.Length > 0) conds.Add(tableFilter.Substring(tableFilter.IndexOf("NOT", StringComparison.Ordinal)));
        var where = conds.Count == 0 ? "" : " WHERE " + string.Join(" AND ", conds);
        return Convert.ToInt32(ExecuteScalar(conn, $"SELECT COUNT(*) FROM documents{where}") ?? 0);
    }

    /// <summary>
    /// 详细计数。<paramref name="ignoredFailures"/> 是「已忽略（持久跳过直到显式恢复）」的清单，
    /// 与活跃失败分开返回，界面据此展示可展开的「已忽略（N）」列表。
    /// </summary>
    public (int Total, int Visible, int Withdrawn, int Gone, int Failed, int IgnoredFailed,
        List<FailureRowDto> Failures, List<FailureRowDto> IgnoredFailures) DetailedCounts()
    {
        if (!CanReadDocuments) return (0, 0, 0, 0, 0, 0, [], []);
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        int total = Convert.ToInt32(ExecuteScalar(conn, "SELECT COUNT(*) FROM documents") ?? 0);
        int visible = cols.Contains("withdrawn")
            ? Convert.ToInt32(ExecuteScalar(conn, "SELECT COUNT(*) FROM documents WHERE withdrawn = 0") ?? 0)
            : total;
        int gone = cols.Contains("source_missing")
            ? Convert.ToInt32(ExecuteScalar(conn, "SELECT COUNT(*) FROM documents WHERE source_missing = 1 AND withdrawn = 0") ?? 0)
            : 0;

        var failRows = new List<FailureRowDto>();
        if (!IsReadOnlyDirectTrigramMount && HasTable(conn, "failures"))
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT rel_path, COALESCE(source_path,''), reason, attempts, last_try, source_missing, COALESCE(stage,''), COALESCE(reason_code,''), COALESCE(engine_info,'') FROM failures WHERE ignored = 0 AND source_missing = 0 ORDER BY last_try DESC LIMIT 200";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                failRows.Add(ReadFailureRow(r, ignored: false));
            }
        }
        int ignoredFailed = 0;
        var ignoredRows = new List<FailureRowDto>();
        if (!IsReadOnlyDirectTrigramMount && HasTable(conn, "failures"))
        {
            ignoredFailed = Convert.ToInt32(ExecuteScalar(conn, "SELECT COUNT(*) FROM failures WHERE ignored = 1") ?? 0);
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT rel_path, COALESCE(source_path,''), reason, attempts, last_try, source_missing, COALESCE(stage,''), COALESCE(reason_code,''), COALESCE(engine_info,'') FROM failures WHERE ignored = 1 ORDER BY last_try DESC LIMIT 200";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                ignoredRows.Add(ReadFailureRow(r, ignored: true));
            }
        }
        return (total, visible, Math.Max(0, total - visible), gone, failRows.Count, ignoredFailed, failRows, ignoredRows);
    }

    /// <summary>
    /// v1.3.4 #5：从 rel_path 反推「原文件扩展名」（去掉末尾的 .md，如
    /// <c>资料/a/report.docx.md</c> → <c>.docx</c>；<c>资料/a/notes.txt.md</c> → <c>.txt</c>）。
    /// 用于「调高上限后按类别解封失败记录」——四档上限各管各的扩展名，不能拿最大的一档去比。
    /// </summary>
    internal static string OriginalExtensionOf(string? relPath)
    {
        var p = NormalizeRelPath(relPath ?? "").TrimEnd('/');
        if (p.EndsWith(".md", StringComparison.OrdinalIgnoreCase)) p = p[..^3];
        var ext = Path.GetExtension(p);
        return string.IsNullOrWhiteSpace(ext) ? "" : ext.ToLowerInvariant();
    }

    /// <summary>读一行失败记录（含 v1.3.2 #4 诊断列；老库无列时 COALESCE 返回空串）。reason_code 为空时从 reason 前缀推断。</summary>
    private static FailureRowDto ReadFailureRow(SqliteDataReader r, bool ignored)
    {
        var reason = r.GetString(2);
        var reasonCode = r.IsDBNull(7) ? "" : r.GetString(7);
        if (string.IsNullOrWhiteSpace(reasonCode))
        {
            int split = reason.IndexOf(": ", StringComparison.Ordinal);
            reasonCode = split > 0 ? reason[..split] : reason;
        }
        return new FailureRowDto(
            r.GetString(0), r.GetString(1), reason, r.GetInt32(3), r.GetString(4), r.GetInt32(5) != 0,
            r.IsDBNull(6) ? "" : r.GetString(6),
            reasonCode,
            r.IsDBNull(8) ? "" : r.GetString(8),
            ignored);
    }

    public sealed record ParsedSearchQuery(IReadOnlyList<string> IncludeTerms, IReadOnlyList<string> ExcludeTerms);

    public static ParsedSearchQuery ParseSearchQuery(string? query)
    {
        var raw = query ?? "";
        var include = new List<string>();
        var exclude = new List<string>();
        var seenInc = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenExc = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        int i = 0;
        while (i < raw.Length)
        {
            while (i < raw.Length && IsQueryWhitespace(raw[i])) i++;
            if (i >= raw.Length) break;

            bool isExclude = false;
            if (raw[i] == '-' && i + 1 < raw.Length && !IsQueryWhitespace(raw[i + 1]))
            {
                isExclude = true;
                i++;
            }

            string token;
            if (i < raw.Length && IsOpenQuote(raw[i]))
            {
                char openQ = raw[i];
                char closeQ = openQ == '“' ? '”' : openQ;
                i++;
                int start = i;
                while (i < raw.Length && raw[i] != closeQ && raw[i] != '"') i++;
                token = raw[start..i].Trim();
                if (i < raw.Length) i++;
            }
            else
            {
                int start = i;
                while (i < raw.Length && !IsQueryWhitespace(raw[i]) && !IsOpenQuote(raw[i]) && raw[i] != '”') i++;
                token = raw[start..i].Trim();
                if (i < raw.Length && (raw[i] == '"' || raw[i] == '”')) i++;
            }

            if (string.IsNullOrEmpty(token) || token == "-") continue;
            if (isExclude)
            {
                if (seenExc.Add(token)) exclude.Add(token);
            }
            else
            {
                if (seenInc.Add(token)) include.Add(token);
            }
        }

        // 复审第十轮 D-3 / B-9：词数与词长有界。每个词都会变成一次全表 instr(lower(content))，
        // 一条 200 字的查询能塞进约 100 个词，等于让库主机器为一个请求扫 100 遍全库。
        const int MaxIncludeTerms = 8, MaxExcludeTerms = 4, MaxTermLength = 64;
        if (include.Count > MaxIncludeTerms) include.RemoveRange(MaxIncludeTerms, include.Count - MaxIncludeTerms);
        if (exclude.Count > MaxExcludeTerms) exclude.RemoveRange(MaxExcludeTerms, exclude.Count - MaxExcludeTerms);
        for (int k = 0; k < include.Count; k++) if (include[k].Length > MaxTermLength) include[k] = include[k][..MaxTermLength];
        for (int k = 0; k < exclude.Count; k++) if (exclude[k].Length > MaxTermLength) exclude[k] = exclude[k][..MaxTermLength];
        return new ParsedSearchQuery(include, exclude);
    }

    private static bool IsQueryWhitespace(char ch) => char.IsWhiteSpace(ch) || ch == '\u3000';
    private static bool IsOpenQuote(char ch) => ch is '"' or '“';

    /// <summary>同一知识库同一时刻最多 2 个检索在跑：慢查询排队，而不是把 CPU 打满、拖垮建索引与工作台（复审第十轮 D-3）。</summary>
    private readonly SemaphoreSlim _searchGate = new(2, 2);

    /// <summary>检索字段口径（v1.3.2 #2）：「all」= 标题 + 路径 + 正文（原有语义，缺省）；「title」= 仅标题。</summary>
    public const string SearchFieldAll = "all";
    public const string SearchFieldTitle = "title";

    /// <summary>把外部传入的 field 参数收敛成受支持的两个值（非法值一律回落 all）。</summary>
    public static string NormalizeSearchField(string? field)
        => string.Equals((field ?? "").Trim(), SearchFieldTitle, StringComparison.OrdinalIgnoreCase)
            ? SearchFieldTitle
            : SearchFieldAll;

    public (List<SearchHitDto> Results, bool FellBack) Search(
        string query,
        string dirFilter = "",
        int limit = 20,
        bool includeWithdrawn = false,
        string? extFilter = null,
        bool strictAnd = false,
        string field = SearchFieldAll,
        CancellationToken ct = default)
    {
        if (!CanReadDocuments) return ([], false);
        // v1.3.2 #11：请求断开 / 超时立刻释放并发槽并停止 SQLite 扫描。
        // 原来 _searchGate.Wait() 不看取消令牌，一个 1.4 万篇大库上的慢查询会把整个工作台拖住。
        try
        {
            _searchGate.Wait(ct);
        }
        catch (OperationCanceledException)
        {
            return ([], false);
        }

        try
        {
            return SearchCore(query, dirFilter, limit, includeWithdrawn, extFilter, strictAnd, field, ct);
        }
        finally
        {
            _searchGate.Release();
        }
    }

    private (List<SearchHitDto> Results, bool FellBack) SearchCore(
        string query,
        string dirFilter = "",
        int limit = 20,
        bool includeWithdrawn = false,
        string? extFilter = null,
        bool strictAnd = false,
        string field = SearchFieldAll,
        CancellationToken ct = default)
    {
        if (!CanReadDocuments) return ([], false);
        limit = Math.Clamp(limit, 1, AppConstants.MaxSearchLimit);
        var extension = (extFilter ?? "").Trim().TrimStart('.').ToLowerInvariant();
        var fieldMode = NormalizeSearchField(field);
        bool titleOnly = fieldMode == SearchFieldTitle;
        var parsed = ParseSearchQuery(query);
        if (parsed.IncludeTerms.Count == 0) return ([], false);

        var include = parsed.IncludeTerms.ToArray();
        var exclude = parsed.ExcludeTerms.ToArray();
        // 仅标题模式下长/短词划分不变，但所有 SQL 只碰 documents.title（绝不扫 rel_path / content）
        var longTerms = include.Where(t => t.Length >= 3).ToArray();
        var shortTerms = include.Where(t => t.Length < 3).ToArray();

        if (longTerms.Length == 0)
        {
            var cacheKey = ((query ?? "").Trim(), dirFilter, limit, includeWithdrawn, extension, strictAnd, fieldMode, Interlocked.Read(ref _searchVersion));
            var mountedKey = (MountedFingerprint(), cacheKey.Item1, dirFilter, limit, includeWithdrawn, extension, strictAnd, fieldMode);
            if (TryGetShortCache(cacheKey, mountedKey, out var cachedRows, out var cachedFallback))
                return (cachedRows, cachedFallback);

            var andRows = RunSubstringSearch(include, exclude, dirFilter, limit, useOr: false, includeWithdrawn, extension, titleOnly, ct);
            (List<SearchHitDto> Rows, bool Fallback) res;
            if (andRows.Count > 0 || include.Length == 1 || strictAnd)
            {
                res = (andRows, false);
            }
            else
            {
                res = (RunSubstringSearch(include, exclude, dirFilter, limit, useOr: true, includeWithdrawn, extension, titleOnly, ct), true);
            }

            StoreShortCache(cacheKey, mountedKey, res.Rows, res.Fallback);
            return res;
        }

        int candidateCap = Math.Max(limit * 6, 120);
        var collected = new Dictionary<string, (string Title, string Ext, double Score, string Content, bool Withdrawn, int TableCount)>(StringComparer.OrdinalIgnoreCase);

        string FtsPhrase(string term)
            => titleOnly ? $"title : \"{term.Replace("\"", "\"\"")}\"" : $"\"{term.Replace("\"", "\"\"")}\"";

        // 1) FTS5 主索引精确 AND 查询：longTerms 已由 FTS5 trigram MATCH 精确命中 title/content，
        //    只需在 SQL WHERE 中补验 shortTerms（<3 字）和排除词，避免对所有 FTS 候选逐行扫描 documents.content。
        var matchAnd = string.Join(" AND ", longTerms.Select(FtsPhrase));
        foreach (var row in RunFtsCandidateQuery(matchAnd, shortTerms, exclude, dirFilter, candidateCap, includeWithdrawn, extension, titleOnly, ct))
            collected.TryAdd(row.RelPath, (row.Title, row.Ext, row.Score, row.Content, row.Withdrawn, row.TableCount));

        // 2) 若有长词出现在文件夹路径（rel_path，不在 FTS 正文表里）中且命中不足，补跑一次 FTS5 OR 候选 + 全词（含路径）AND 过滤
        //    仅标题模式跳过：标题模式下路径不是检索字段。
        if (!titleOnly && collected.Count < limit && longTerms.Length >= 2)
        {
            var matchOrForAnd = string.Join(" OR ", longTerms.Select(FtsPhrase));
            foreach (var row in RunFtsCandidateQuery(matchOrForAnd, include, exclude, dirFilter, Math.Max(limit * 20, 400), includeWithdrawn, extension, titleOnly, ct))
                collected.TryAdd(row.RelPath, (row.Title, row.Ext, row.Score, row.Content, row.Withdrawn, row.TableCount));
        }

        // 3) 即使已有正文命中但未达到 limit，仍需补查“长词仅命中文件夹路径(rel_path)”的文档（例如单/多词仅在目录名出现时，确保与正文命中一并召回！）
        if (!titleOnly && collected.Count < limit)
        {
            foreach (var row in RunPathMatchedCandidateQuery(longTerms, include, exclude, dirFilter, limit, includeWithdrawn, extension, ct))
                collected.TryAdd(row.RelPath, (row.Title, row.Ext, row.Score, row.Content, row.Withdrawn, row.TableCount));
        }

        if (collected.Count > 0)
        {
            var ranked = RankCandidates(collected, include, limit);
            return (ranked, false);
        }

        if (include.Length == 1 || strictAnd)
            return ([], false);

        // 4) 仅在非精确模式（strictAnd == false）且全命中为空时，允许放宽为任一词 OR 匹配（仍严格应用 -排除词）
        var fallbackCollected = new Dictionary<string, (string Title, string Ext, double Score, string Content, bool Withdrawn, int TableCount)>(StringComparer.OrdinalIgnoreCase);
        var matchOr = string.Join(" OR ", longTerms.Select(FtsPhrase));
        foreach (var row in RunFtsCandidateQuery(matchOr, [], exclude, dirFilter, candidateCap, includeWithdrawn, extension, titleOnly, ct))
            fallbackCollected.TryAdd(row.RelPath, (row.Title, row.Ext, row.Score, row.Content, row.Withdrawn, row.TableCount));
        // 第九轮 #7a：放宽成「任一词」后，长词只出现在文件夹路径里的文档（rel_path 不在 FTS 正文表里）也要进来——
        // 否则「丰城河道 火星术语」返回了含「火星术语」的文档，却漏掉了精确搜「丰城河道」能命中的目录命中
        // v1.3.2 #2：仅标题模式下不补路径命中（那是全文口径的行为，不能混进标题结果）。
        if (!titleOnly && longTerms.Length > 0 && fallbackCollected.Count < limit)
        {
            foreach (var row in RunPathMatchedCandidateQuery(longTerms, [], exclude, dirFilter, limit, includeWithdrawn, extension, ct))
                fallbackCollected.TryAdd(row.RelPath, (row.Title, row.Ext, row.Score, row.Content, row.Withdrawn, row.TableCount));
        }

        if (shortTerms.Length > 0 && fallbackCollected.Count < limit)
        {
            foreach (var hit in RunSubstringSearch(shortTerms, exclude, dirFilter, limit, useOr: true, includeWithdrawn, extension, titleOnly, ct))
                fallbackCollected.TryAdd(hit.Path, (hit.Title, hit.Ext, hit.Score, hit.Snippet, hit.Withdrawn, hit.TableCount));
        }

        var orRanked = RankCandidates(fallbackCollected, include, limit);
        return (orRanked, true);
    }

    private List<FtsCandidateRow> RunPathMatchedCandidateQuery(
        string[] longTerms,
        string[] requiredAllTerms,
        string[] excludeTerms,
        string dirFilter,
        int limit,
        bool includeWithdrawn,
        string extension,
        CancellationToken ct = default)
    {
        var outList = new List<FtsCandidateRow>();
        if (longTerms.Length == 0) return outList;

        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        bool hasWithdrawn = cols.Contains("withdrawn");
        bool hasTableCount = cols.Contains("table_count");

        using var cmd = conn.CreateCommand();
        var pathLongClauses = new List<string>();
        for (int i = 0; i < longTerms.Length; i++)
        {
            var p = $"$pl{i}";
            pathLongClauses.Add(InstrExpr("documents.rel_path", p, longTerms[i]));
            cmd.Parameters.AddWithValue(p, longTerms[i]);
        }

        var sbWhere = new StringBuilder("(" + string.Join(" OR ", pathLongClauses) + ")");
        for (int i = 0; i < requiredAllTerms.Length; i++)
        {
            var p = $"$req{i}";
            sbWhere.Append($" AND {TermMatchClause(p, requiredAllTerms[i], titleOnly: false)}");
            cmd.Parameters.AddWithValue(p, requiredAllTerms[i]);
        }
        for (int i = 0; i < excludeTerms.Length; i++)
        {
            var p = $"$exc{i}";
            sbWhere.Append($" AND NOT ({TermMatchClause(p, excludeTerms[i], titleOnly: false)})");
            cmd.Parameters.AddWithValue(p, excludeTerms[i]);
        }
        if (!string.IsNullOrWhiteSpace(dirFilter))
        {
            sbWhere.Append(" AND instr(documents.rel_path, $dir) = 1");
            cmd.Parameters.AddWithValue("$dir", dirFilter.Trim('/', '\\') + "/");
        }
        if (!includeWithdrawn && hasWithdrawn)
            sbWhere.Append(" AND documents.withdrawn = 0");
        AddExtensionFilter(cmd, sbWhere, extension);
        sbWhere.Append(DirectMountTableFilterSql(cols));   // P1-15：直连挂载时统一过滤表格类文件

        string wCol = hasWithdrawn ? "documents.withdrawn" : "0";
        string tcCol = hasTableCount ? "documents.table_count" : "-1";

        cmd.CommandText = $"""
            SELECT documents.rel_path, documents.title, COALESCE(documents.ext, ''),
                   documents.content, {wCol}, {tcCol}
            FROM documents
            WHERE {sbWhere}
            ORDER BY length(documents.rel_path) ASC
            LIMIT $limit
            """;
        cmd.Parameters.AddWithValue("$limit", Math.Max(limit * 4, 80));

        using var r = ExecuteReaderCancellable(cmd, ct);
        while (r.Read())
        {
            var rawContent = r.IsDBNull(3) ? "" : r.GetString(3);
            int tc = r.GetInt32(5);
            if (tc < 0) tc = CountTablesFast(rawContent);
            outList.Add(new FtsCandidateRow(
                r.GetString(0),
                r.GetString(1),
                r.GetString(2),
                -2.0,
                rawContent,
                r.GetInt32(4) != 0,
                tc));
        }
        return outList;
    }

    private sealed record FtsCandidateRow(string RelPath, string Title, string Ext, double Score, string Content, bool Withdrawn, int TableCount);

    private List<FtsCandidateRow> RunFtsCandidateQuery(
        string matchExpr,
        string[] requiredAllTerms,
        string[] excludeTerms,
        string dirFilter,
        int limit,
        bool includeWithdrawn,
        string extension,
        bool titleOnly = false,
        CancellationToken ct = default)
    {
        var outList = new List<FtsCandidateRow>();
        try
        {
            using var conn = OpenPrimaryConnection(readOnly: true);
            var cols = GetColumns(conn, "documents");
            bool hasWithdrawn = cols.Contains("withdrawn");
            bool hasTableCount = cols.Contains("table_count");

            var sbWhere = new StringBuilder("documents_fts MATCH $match");
            using var cmd = conn.CreateCommand();
            cmd.Parameters.AddWithValue("$match", matchExpr);

            for (int i = 0; i < requiredAllTerms.Length; i++)
            {
                var p = $"$req{i}";
                sbWhere.Append($" AND {TermMatchClause(p, requiredAllTerms[i], titleOnly)}");
                cmd.Parameters.AddWithValue(p, requiredAllTerms[i]);
            }
            for (int i = 0; i < excludeTerms.Length; i++)
            {
                var p = $"$exc{i}";
                sbWhere.Append($" AND NOT ({TermMatchClause(p, excludeTerms[i], titleOnly)})");
                cmd.Parameters.AddWithValue(p, excludeTerms[i]);
            }

            if (!string.IsNullOrWhiteSpace(dirFilter))
            {
                sbWhere.Append(" AND instr(documents.rel_path, $dir) = 1");
                cmd.Parameters.AddWithValue("$dir", dirFilter.Trim('/', '\\') + "/");
            }
            if (!includeWithdrawn && hasWithdrawn)
                sbWhere.Append(" AND documents.withdrawn = 0");
            AddExtensionFilter(cmd, sbWhere, extension);
            sbWhere.Append(DirectMountTableFilterSql(cols));   // P1-15：直连挂载时统一过滤表格类文件

            string wCol = hasWithdrawn ? "documents.withdrawn" : "0";
            string tcCol = hasTableCount ? "documents.table_count" : "-1";

            cmd.CommandText = $"""
                SELECT documents.rel_path, documents.title, COALESCE(documents.ext, ''),
                       bm25(documents_fts, 10.0, 1.0) AS score,
                       documents.content,
                       {wCol},
                       {tcCol}
                FROM documents_fts
                JOIN documents ON documents.rowid = documents_fts.rowid
                WHERE {sbWhere}
                ORDER BY score
                LIMIT $limit
                """;
            cmd.Parameters.AddWithValue("$limit", limit);

            using var r = ExecuteReaderCancellable(cmd, ct);
            while (r.Read())
            {
                var rawContent = r.IsDBNull(4) ? "" : r.GetString(4);
                int tc = r.GetInt32(6);
                if (tc < 0) tc = CountTablesFast(rawContent);
                outList.Add(new FtsCandidateRow(
                    r.GetString(0),
                    r.GetString(1),
                    r.GetString(2),
                    r.GetDouble(3),
                    rawContent,
                    r.GetInt32(5) != 0,
                    tc));
            }
        }
        catch (SqliteException)
        {
            return [];
        }
        return outList;
    }

    private static List<SearchHitDto> RankCandidates(
        Dictionary<string, (string Title, string Ext, double Score, string Content, bool Withdrawn, int TableCount)> candidates,
        string[] includeTerms,
        int limit)
    {
        var scored = new List<SearchHitDto>(candidates.Count);
        foreach (var (rel, info) in candidates)
        {
            double adjusted = info.Score;
            if (includeTerms.Length > 0)
            {
                foreach (var t in includeTerms)
                {
                    if (info.Title.Contains(t, StringComparison.OrdinalIgnoreCase)) adjusted -= 3.0;
                    else if (rel.Contains(t, StringComparison.OrdinalIgnoreCase)) adjusted -= 1.5;
                }
                int maxCooccur = ComputeMaxWindowDistinctTerms(info.Content, includeTerms, windowChars: 220);
                if (maxCooccur >= 2)
                    adjusted -= 4.5 * (maxCooccur - 1);
            }

            var snippets = BuildMultiWindowSnippets(info.Content, includeTerms);
            scored.Add(new SearchHitDto(
                rel,
                info.Title,
                info.Ext,
                Math.Round(adjusted, 2),
                string.Join(" … ", snippets),
                snippets,
                info.TableCount,
                info.Withdrawn));
        }

        return scored
            .OrderBy(x => x.Score)
            .Take(limit)
            .ToList();
    }

    private static int ComputeMaxWindowDistinctTerms(string content, string[] terms, int windowChars)
    {
        if (string.IsNullOrEmpty(content) || terms.Length < 2) return 0;
        var hits = new List<(int Pos, int TermIdx)>();
        for (int ti = 0; ti < terms.Length; ti++)
        {
            var term = terms[ti];
            if (string.IsNullOrEmpty(term)) continue;
            int idx = 0, perTerm = 0;
            while (perTerm < 20 && idx < content.Length)
            {
                int found = content.IndexOf(term, idx, StringComparison.OrdinalIgnoreCase);
                if (found < 0) break;
                hits.Add((found, ti));
                perTerm++;
                idx = found + Math.Max(1, term.Length);
            }
        }
        if (hits.Count < 2) return 0;
        hits.Sort((a, b) => a.Pos.CompareTo(b.Pos));

        int maxDistinct = 1;
        var counts = new int[terms.Length];
        int distinct = 0;
        int left = 0;
        for (int right = 0; right < hits.Count; right++)
        {
            if (counts[hits[right].TermIdx]++ == 0) distinct++;
            while (hits[right].Pos - hits[left].Pos > windowChars)
            {
                if (--counts[hits[left].TermIdx] == 0) distinct--;
                left++;
            }
            if (distinct > maxDistinct) maxDistinct = distinct;
        }
        return maxDistinct;
    }

    /// <summary>
    /// 1~2 字短词及路径子串检索：支持标题/文件夹路径/正文混合命中、-排除词过滤，以及同段共现与标题密度加权排序
    /// </summary>
    private List<SearchHitDto> RunSubstringSearch(string[] terms, string[] excludeTerms, string dirFilter, int limit, bool useOr, bool includeWithdrawn, string extension,
        bool titleOnly = false, CancellationToken ct = default)
    {
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        bool hasWithdrawn = cols.Contains("withdrawn");
        bool hasTableCount = cols.Contains("table_count");
        string wCol = hasWithdrawn ? "documents.withdrawn" : "0";
        string tcCol = hasTableCount ? "documents.table_count" : "-1";

        int scanCap = Math.Max(limit * 8, 200);
        var scored = new List<SearchHitDto>();
        var titleHitT0 = InstrExpr("documents.title", "$t0", terms[0]);

        void CollectSubstringRows(string whereClause, string orderByClause, int rowLimit)
        {
            if (rowLimit <= 0) return;
            using var cmd = conn.CreateCommand();
            for (int i = 0; i < terms.Length; i++)
                cmd.Parameters.AddWithValue($"$t{i}", terms[i]);
            for (int i = 0; i < excludeTerms.Length; i++)
                cmd.Parameters.AddWithValue($"$ex{i}", excludeTerms[i]);
            if (!string.IsNullOrWhiteSpace(dirFilter))
                cmd.Parameters.AddWithValue("$dir", dirFilter.Trim('/', '\\') + "/");
            if (extension.Length > 0)
                cmd.Parameters.AddWithValue("$ext", extension);
            cmd.Parameters.AddWithValue("$scanCap", rowLimit);

            cmd.CommandText = $"""
                SELECT documents.rel_path, documents.title, COALESCE(documents.ext, ''),
                       documents.content, {wCol}, {tcCol}
                FROM documents
                WHERE {whereClause}
                ORDER BY {orderByClause}
                LIMIT $scanCap
                """;

            using var r = ExecuteReaderCancellable(cmd, ct);
            while (r.Read())
            {
                var rel = r.GetString(0);
                var title = r.GetString(1);
                var ext = r.GetString(2);
                var raw = r.IsDBNull(3) ? "" : r.GetString(3);
                bool withdrawn = r.GetInt32(4) != 0;
                int tc = r.GetInt32(5);
                if (tc < 0) tc = CountTablesFast(raw);

                double relevance = 0;
                foreach (var term in terms)
                {
                    if (title.Equals(term, StringComparison.OrdinalIgnoreCase)) relevance += 18.0;
                    else if (title.Contains(term, StringComparison.OrdinalIgnoreCase)) relevance += 10.0;
                    else if (!titleOnly && rel.Contains(term, StringComparison.OrdinalIgnoreCase)) relevance += 5.0;
                    if (!titleOnly)
                    {
                        int bodyHits = CountOccurrencesBounded(raw, term, maxCount: 25);
                        relevance += Math.Log2(1 + bodyHits) * 2.5;
                    }
                }
                // v1.3.2 #2：仅标题模式下不拿正文算共现/摘要，避免把正文内容当成“标题命中”的依据。
                var snippets = titleOnly ? [$"<<{title}>>"] : BuildMultiWindowSnippets(raw, terms);
                if (!titleOnly)
                {
                    int maxCooccur = ComputeMaxWindowDistinctTerms(raw, terms, windowChars: 220);
                    if (maxCooccur >= 2) relevance += 4.5 * (maxCooccur - 1);
                }

                double bm25LikeScore = -Math.Round(Math.Max(1.0, relevance), 2);
                scored.Add(new SearchHitDto(rel, title, ext, bm25LikeScore, titleOnly ? title : string.Join(" … ", snippets), snippets, tc, withdrawn));
            }
        }

        var sharedTail = new StringBuilder();
        for (int i = 0; i < excludeTerms.Length; i++)
            sharedTail.Append($" AND NOT ({TermMatchClause($"$ex{i}", excludeTerms[i], titleOnly)})");
        if (!string.IsNullOrWhiteSpace(dirFilter))
            sharedTail.Append(" AND instr(documents.rel_path, $dir) = 1");
        if (!includeWithdrawn && hasWithdrawn)
            sharedTail.Append(" AND documents.withdrawn = 0");
        if (extension.Length > 0)
            sharedTail.Append(" AND ltrim(lower(documents.ext), '.') = $ext");
        sharedTail.Append(DirectMountTableFilterSql(cols));   // P1-15：直连挂载时统一过滤表格类文件

        if (!titleOnly && !useOr)
        {
            // v1.3.9：两阶段标题优先扫描（与原 ORDER BY (title命中$t0) DESC, length(content) ASC LIMIT $scanCap 严格等价）：
            // 阶段 1 先只筛选标题命中 $t0 的文档——SQLite 无需为其余 98% 不命中标题的文档读出巨大的 content 溢出页；
            // 若已攒满 scanCap（例如大库高频词「防洪」「水库」），直接跳过阶段 2 全表正文扫描。
            var phase1Where = new StringBuilder(titleHitT0);
            for (int i = 1; i < terms.Length; i++)
                phase1Where.Append($" AND {TermMatchClause($"$t{i}", terms[i], titleOnly: false)}");
            phase1Where.Append(sharedTail);
            CollectSubstringRows(phase1Where.ToString(), "length(documents.content) ASC", scanCap);

            int remaining = scanCap - scored.Count;
            if (remaining > 0)
            {
                var termClauses = new List<string> { $"({InstrExpr("documents.rel_path", "$t0", terms[0])} OR {InstrExpr("documents.content", "$t0", terms[0])})" };
                for (int i = 1; i < terms.Length; i++)
                    termClauses.Add(TermMatchClause($"$t{i}", terms[i], titleOnly: false));
                var phase2Where = $"NOT ({titleHitT0}) AND (" + string.Join(" AND ", termClauses) + ")" + sharedTail;
                CollectSubstringRows(phase2Where, "length(documents.content) ASC", remaining);
            }
        }
        else
        {
            var termClauses = new List<string>();
            for (int i = 0; i < terms.Length; i++)
                termClauses.Add(TermMatchClause($"$t{i}", terms[i], titleOnly));
            var where = "(" + string.Join(useOr ? " OR " : " AND ", termClauses) + ")" + sharedTail;
            CollectSubstringRows(where, $"({titleHitT0}) DESC, length(documents.content) ASC", scanCap);
        }

        return scored
            .OrderBy(x => x.Score)
            .Take(limit)
            .ToList();
    }

    private static void AddExtensionFilter(SqliteCommand cmd, StringBuilder where, string extension)
    {
        if (extension.Length == 0) return;
        where.Append(" AND ltrim(lower(documents.ext), '.') = $ext");
        cmd.Parameters.AddWithValue("$ext", extension);
    }

    /// <summary>
    /// v1.3.9：SQLite 内置 lower() 仅折叠 ASCII A-Z；若检索词不含 ASCII 字母（如纯中文/数字词），
    /// 直接用 instr(col, param) 与 instr(lower(col), lower(param)) 完全等价，且避免对整篇正文拷贝转小写。
    /// </summary>
    private static bool HasAsciiLetter(string s)
    {
        foreach (var ch in s)
            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))
                return true;
        return false;
    }

    private static string InstrExpr(string column, string param, string term)
        => HasAsciiLetter(term)
            ? $"instr(lower({column}), lower({param})) > 0"
            : $"instr({column}, {param}) > 0";

    /// <summary>
    /// v1.3.2 #2：词命中条件（全文 / 仅标题两种口径）。
    /// 仅标题模式只碰 documents.title——路径与正文绝不参与，否则“仅标题”就成了摆设。
    /// </summary>
    private static string TermMatchClause(string param, string term, bool titleOnly)
        => titleOnly
            ? InstrExpr("documents.title", param, term)
            : $"({InstrExpr("documents.title", param, term)} OR {InstrExpr("documents.rel_path", param, term)} OR {InstrExpr("documents.content", param, term)})";

    /// <summary>
    /// v1.3.2 #11：带取消令牌的读取。请求超时 / 客户端断开时 <paramref name="ct"/> 取消 → cmd.Cancel()，
    /// SQLite 扫描立即中止（以前要等整表扫完，一个 1.4 万篇大库能把整个工作台拖住）。
    /// 取消时返回空读取器（已释放），由 <see cref="ExecuteReader"/> 抛出 OperationCanceledException 的上层处理。
    /// </summary>
    private static SqliteDataReader ExecuteReaderCancellable(SqliteCommand cmd, CancellationToken ct)
    {
        if (!ct.CanBeCanceled) return cmd.ExecuteReader();
        ct.ThrowIfCancellationRequested();
        using var reg = ct.Register(() => { try { cmd.Cancel(); } catch { } });
        return cmd.ExecuteReader();
    }

    /// <summary>
    /// P1-15：直连 trigram 挂载（原样只读别人已有的 index.db）时，我们并不接管对方的建库流程；
    /// 对方库里若把 .xls/.xlsx/.csv/.et 也收了下来，就必须在**所有**检索出口统一滤掉——
    /// 已发布的安全红线是「不索引独立表格文件」，不能因为走了「直接挂载」就破例。
    /// </summary>
    private string DirectMountTableFilterSql(HashSet<string> cols)
    {
        if (!IsReadOnlyDirectTrigramMount) return "";
        var clauses = new List<string>();
        foreach (var ext in AppConstants.SkippedTableExtensions)
            clauses.Add($"ltrim(lower(COALESCE(documents.ext,'')), '.') = '{ext.TrimStart('.')}'");
        if (cols.Contains("source_path"))
        {
            foreach (var ext in AppConstants.SkippedTableExtensions)
                clauses.Add($"lower(COALESCE(documents.source_path,'')) LIKE '%{ext}'");
        }
        return clauses.Count == 0 ? "" : " AND NOT (" + string.Join(" OR ", clauses) + ")";
    }

    /// <summary>P1-15：直连 trigram 挂载时，ext 本身就是表格类（.\.xls 等）直接当不允许。</summary>
    private bool IsSkippedTableExtFilter(string rawExtOrInnerExt)
        => IsReadOnlyDirectTrigramMount && AppConstants.SkippedTableExtensions.Contains("." + rawExtOrInnerExt.Trim().TrimStart('.'));

    /// <summary>
    /// 同篇多处命中窗口抽取（最多 3 处不重叠高密度窗口，严格总长度封顶防拼凑全文，且支持 GIS / HEC-RAS 全大写高亮）
    /// </summary>
    public static List<string> BuildMultiWindowSnippets(string rawContent, IReadOnlyList<string> terms, int windowChars = AppConstants.DefaultSnippetWindowChars)
    {
        var cleanText = WhitespaceRegex.Replace(StripHeadingHashes(StripFrontmatter(rawContent ?? "")), " ").Trim();
        if (string.IsNullOrEmpty(cleanText)) return [""];

        var validTerms = terms.Where(t => !string.IsNullOrWhiteSpace(t)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (validTerms.Count == 0)
        {
            var head = cleanText.Length <= windowChars * 2 ? cleanText : cleanText[..(windowChars * 2)] + "…";
            return [head];
        }

        // 收集所有命中区间并按窗口密度选最多 3 段不重叠区间
        var hitPositions = new List<(int Pos, int Len, int TermIdx)>();
        for (int ti = 0; ti < validTerms.Count; ti++)
        {
            var term = validTerms[ti];
            int idx = 0;
            while (idx < cleanText.Length && hitPositions.Count < 160)
            {
                int found = cleanText.IndexOf(term, idx, StringComparison.OrdinalIgnoreCase);
                if (found < 0) break;
                hitPositions.Add((found, term.Length, ti));
                idx = found + Math.Max(1, term.Length);
            }
        }

        if (hitPositions.Count == 0)
        {
            var head = cleanText.Length <= windowChars * 2 ? cleanText : cleanText[..(windowChars * 2)] + "…";
            return [head];
        }

        hitPositions.Sort((a, b) => a.Pos.CompareTo(b.Pos));
        var windows = new List<(int Start, int End, int DistinctTerms, int Density)>();
        foreach (var h in hitPositions)
        {
            int wStart = Math.Max(0, h.Pos - windowChars);
            int wEnd = Math.Min(cleanText.Length, h.Pos + h.Len + windowChars);
            int density = 0;
            long mask = 0;
            foreach (var x in hitPositions)
            {
                if (x.Pos >= wStart && x.Pos < wEnd)
                {
                    density++;
                    if (x.TermIdx < 63) mask |= 1L << x.TermIdx;
                }
            }
            int distinctCount = System.Numerics.BitOperations.PopCount((ulong)mask);
            windows.Add((wStart, wEnd, distinctCount, density));
        }

        // 优先展示同时覆盖最多不同关键词的段落，其次按密度选取不重叠区间
        var chosenRanges = new List<(int Start, int End)>();
        foreach (var cand in windows.OrderByDescending(w => w.DistinctTerms).ThenByDescending(w => w.Density).ThenBy(w => w.Start))
        {
            if (chosenRanges.Count >= AppConstants.MaxSnippetsPerDoc) break;
            if (chosenRanges.Any(r => !(cand.End <= r.Start || cand.Start >= r.End)))
                continue;
            chosenRanges.Add((cand.Start, cand.End));
        }
        chosenRanges.Sort((a, b) => a.Start.CompareTo(b.Start));

        var regexPattern = string.Join("|", validTerms.OrderByDescending(t => t.Length).Select(Regex.Escape));
        var hlRegex = new Regex(regexPattern, RegexOptions.IgnoreCase);

        var result = new List<string>();
        int totalChars = 0;
        foreach (var (start, end) in chosenRanges)
        {
            int allowedLen = Math.Min(end - start, AppConstants.MaxTotalSnippetCharsPerDoc - totalChars);
            if (allowedLen <= 16) break;
            var slice = cleanText.Substring(start, allowedLen);
            // 复审第十轮 F-16：正文里字面的 << / >> 会和高亮定界符混淆（前端按 <<词>> 切分）→ 片段里改成单书名号
            slice = slice.Replace("<<", "‹‹").Replace(">>", "››");
            totalChars += slice.Length;
            var highlighted = hlRegex.Replace(slice, m => $"<<{m.Value}>>");
            var prefix = start > 0 ? "…" : "";
            var suffix = (start + allowedLen) < cleanText.Length ? "…" : "";
            result.Add($"{prefix}{highlighted}{suffix}");
        }

        return result.Count > 0 ? result : [cleanText[..Math.Min(cleanText.Length, 120)]];
    }

    public List<TreeNodeDto> GetTree(string relPrefix = "", bool includeWithdrawn = false)
    {
        if (!CanReadDocuments) return [];
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        var prefix = (relPrefix ?? "").Replace('\\', '/').Trim('/');
        var needle = string.IsNullOrEmpty(prefix) ? "" : prefix + "/";

        using var cmd = conn.CreateCommand();
        var where = "instr(documents.rel_path, $needle) = 1";
        if (!includeWithdrawn && cols.Contains("withdrawn"))
            where += " AND documents.withdrawn = 0";
        where += DirectMountTableFilterSql(cols);   // P1-15：直连挂载时表格类不进目录树计数
        cmd.CommandText = $"SELECT rel_path FROM documents WHERE {where}";
        cmd.Parameters.AddWithValue("$needle", needle);

        var counts = new SortedDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int offset = string.IsNullOrEmpty(prefix) ? 0 : prefix.Length + 1;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var rp = r.GetString(0);
            if (rp.Length <= offset) continue;
            var rest = rp[offset..];
            var slash = rest.IndexOf('/');
            if (slash > 0)
            {
                var childName = rest[..slash];
                counts[childName] = counts.GetValueOrDefault(childName) + 1;
            }
        }

        return counts
            .Select(kv => new TreeNodeDto(kv.Key, kv.Value, string.IsNullOrEmpty(prefix) ? kv.Key : $"{prefix}/{kv.Key}"))
            .ToList();
    }

    public List<FileRowDto> ListDirectory(string relPrefix = "", int limit = AppConstants.MaxListLimit, bool includeWithdrawn = false)
    {
        if (!CanReadDocuments) return [];
        limit = Math.Clamp(limit, 1, AppConstants.MaxListLimit);
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        bool hasW = cols.Contains("withdrawn");
        bool hasTc = cols.Contains("table_count");
        bool hasIdx = cols.Contains("indexed_at");

        var prefix = (relPrefix ?? "").Replace('\\', '/').Trim('/');
        var needle = string.IsNullOrEmpty(prefix) ? "" : prefix + "/";
        int subStart = string.IsNullOrEmpty(prefix) ? 1 : prefix.Length + 2;

        var cond = "instr(documents.rel_path, $needle) = 1 AND instr(substr(documents.rel_path, $sub), '/') = 0";
        if (!includeWithdrawn && hasW) cond += " AND documents.withdrawn = 0";
        cond += DirectMountTableFilterSql(cols);   // P1-15：直连挂载时表格类不列出

        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT rel_path, title, COALESCE(ext,''), COALESCE(src_size,0), {(hasTc ? "table_count" : "0")}, {(hasW ? "withdrawn" : "0")}, {(hasIdx ? "COALESCE(indexed_at,'')" : "''")}
            FROM documents
            WHERE rowid IN (SELECT rowid FROM documents WHERE {cond})
            ORDER BY title
            LIMIT $lim
            """;
        cmd.Parameters.AddWithValue("$needle", needle);
        cmd.Parameters.AddWithValue("$sub", subStart);
        cmd.Parameters.AddWithValue("$lim", limit);

        var list = new List<FileRowDto>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new FileRowDto(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3), Math.Max(0, r.GetInt32(4)), r.GetInt32(5) != 0,
                hasIdx ? r.GetString(6) : null));
        }
        return list;
    }

    public List<FileRowDto> GetRecent(int limit = 50, bool includeWithdrawn = false)
    {
        if (!CanReadDocuments) return [];
        limit = Math.Clamp(limit, 1, 100);
        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        bool hasW = cols.Contains("withdrawn");
        bool hasTc = cols.Contains("table_count");
        bool hasIdx = cols.Contains("indexed_at");

        var cond = (!includeWithdrawn && hasW) ? "documents.withdrawn = 0" : "1=1";
        cond += DirectMountTableFilterSql(cols);   // P1-15：直连挂载时表格类不进最近列表
        var order = hasIdx ? "COALESCE(documents.indexed_at, '') DESC, documents.rowid DESC" : "documents.rowid DESC";

        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT rel_path, title, COALESCE(ext,''), COALESCE(src_size,0), {(hasTc ? "table_count" : "0")}, {(hasW ? "withdrawn" : "0")}, {(hasIdx ? "COALESCE(indexed_at,'')" : "''")}
            FROM documents
            WHERE {cond}
            ORDER BY {order}
            LIMIT $lim
            """;
        cmd.Parameters.AddWithValue("$lim", limit);

        var list = new List<FileRowDto>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new FileRowDto(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3), Math.Max(0, r.GetInt32(4)), r.GetInt32(5) != 0,
                hasIdx ? r.GetString(6) : null));
        }
        return list;
    }

    public List<TableBlockDto>? ExtractTables(string relPath, bool includeWithdrawn = false)
    {
        if (!CanReadDocuments) return null;
        var cleanRel = NormalizeRelPath(relPath);
        if (string.IsNullOrEmpty(cleanRel)) return null;
        // P1-15：取表只对 Markdown 正文做——非 .md 的记录（含别人库里混进来的 .xls/.csv 等表格、
        // 或恶意 index.db 里指向任意文本文件的 rel_path）一律不解析。
        // 调用方漏写 .md 时这里补上再判断（与下面 matchedRel 的兜底一致）。
        var relForCheck = cleanRel.EndsWith(".md", StringComparison.OrdinalIgnoreCase) ? cleanRel : cleanRel + ".md";
        if (!relForCheck.EndsWith(".md", StringComparison.OrdinalIgnoreCase)) return null;
        var innerExt = Path.GetExtension(Path.GetFileNameWithoutExtension(relForCheck));
        if (AppConstants.SkippedTableExtensions.Contains(innerExt)) return null;

        using var conn = OpenPrimaryConnection(readOnly: true);
        var cols = GetColumns(conn, "documents");
        var cond = (!includeWithdrawn && cols.Contains("withdrawn"))
            ? "rel_path = $r AND withdrawn = 0"
            : "rel_path = $r";
        cond += DirectMountTableFilterSql(cols);   // P1-15：直连挂载时表格类不给取表

        // 兼容处理：调用方漏写 .md 后缀时自动尝试补 .md
        string? matchedRel = ExecuteScalar(conn, $"SELECT rel_path FROM documents WHERE {cond}", ("$r", cleanRel)) as string;
        if (matchedRel is null && !cleanRel.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
        {
            matchedRel = ExecuteScalar(conn, $"SELECT rel_path FROM documents WHERE {cond}", ("$r", cleanRel + ".md")) as string;
        }
        if (matchedRel is null) return null;
        // P1-15：命中的记录本身也必须是 .md（防别人库里 rel_path 写成 .xlsx/.csv 之类）
        if (!matchedRel.EndsWith(".md", StringComparison.OrdinalIgnoreCase)) return null;

        string? text = null;
        var mdFile = Profile.Mode == LibraryMode.MountedIndex ? SafeResolveMarkdownFile(matchedRel) : null;
        if (mdFile is not null && File.Exists(mdFile) && mdFile.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
        {
            try { text = File.ReadAllText(mdFile, Encoding.UTF8); } catch { }
        }
        if (text is null)
        {
            text = ExecuteScalar(conn, $"SELECT COALESCE(content, '') FROM documents WHERE {cond}", ("$r", matchedRel)) as string;
        }
        if (text is null) return null;

        return ParseTablesFromMarkdown(StripFrontmatter(text), AppConstants.MaxTablesBytes);
    }

    public static List<TableBlockDto> ParseTablesFromMarkdown(string text, int maxBytes = AppConstants.MaxTablesBytes)
    {
        var rawFound = new List<(string Kind, string Context, string Markdown)>();
        foreach (Match m in HtmlTableRegex.Matches(text))
            rawFound.Add(("html", "", m.Value));

        var lines = text.Replace("\r\n", "\n").Split('\n');
        string context = "";
        int i = 0;
        while (i < lines.Length)
        {
            var line = lines[i];
            if (line.TrimStart().StartsWith('#'))
                context = line.Trim();
            if (line.Contains('|') && i + 1 < lines.Length && SepLineRegex.IsMatch(lines[i + 1]))
            {
                var block = new List<string> { line, lines[i + 1] };
                int j = i + 2;
                while (j < lines.Length && !string.IsNullOrWhiteSpace(lines[j]) && lines[j].Contains('|'))
                {
                    block.Add(lines[j]);
                    j++;
                }
                rawFound.Add(("gfm", context, string.Join("\n", block)));
                i = j;
                continue;
            }
            i++;
        }

        var result = new List<TableBlockDto>();
        int total = 0;
        int idx = 1;
        foreach (var item in rawFound)
        {
            if (total + item.Markdown.Length > maxBytes)
            {
                var cut = item.Markdown[..Math.Max(0, maxBytes - total)];
                result.Add(new TableBlockDto(idx++, item.Kind, item.Context, cut, Truncated: true));
                break;
            }
            result.Add(new TableBlockDto(idx++, item.Kind, item.Context, item.Markdown, Truncated: false));
            total += item.Markdown.Length;
        }
        return result;
    }

    public static int CountTablesFast(string text)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        int count = HtmlTableRegex.Matches(text).Count;
        var lines = text.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i + 1 < lines.Length; i++)
        {
            if (lines[i].Contains('|') && SepLineRegex.IsMatch(lines[i + 1]))
            {
                count++;
                i += 2;
                while (i < lines.Length && !string.IsNullOrWhiteSpace(lines[i]) && lines[i].Contains('|'))
                    i++;
            }
        }
        return count;
    }

    // ---------------- 审计日志与资料缺口统计 ----------------

    /// <param name="elapsedMs">v1.3.2 #11：单次请求耗时（毫秒，&lt;0 表示未测）。仅落审计供排查“哪个库慢”，不影响业务语义。</param>
    public void RecordAudit(string ip, string name, string api, int status, string query = "", string dir = "", int count = 0, bool fallback = false, string scope = "", double elapsedMs = -1,
        string? requestId = null, string? errorReason = null)
    {
        var now = DateTime.Now;
        var ts = now.ToString("yyyy-MM-dd HH:mm:ss");
        // 1) 按天写 JSONL 归档（最多保留 30 天）
        try
        {
            var payload = new Dictionary<string, object?>
            {
                ["ts"] = ts,
                ["ip"] = ip,
                ["name"] = string.IsNullOrWhiteSpace(name) ? "-" : name,
                ["api"] = api,
                ["status"] = status,
                ["count"] = count
            };
            if (!string.IsNullOrEmpty(query))
            {
                payload["q"] = query;
                payload["dir"] = dir ?? "";
                payload["fallback"] = fallback;
            }
            if (!string.IsNullOrEmpty(scope))
                payload["scope"] = scope;
            if (!string.IsNullOrEmpty(requestId)) payload["request_id"] = requestId;
            if (!string.IsNullOrEmpty(errorReason)) payload["error_reason"] = errorReason;
            if (elapsedMs >= 0)
                payload["elapsed_ms"] = Math.Round(elapsedMs, 1);
            var line = JsonSerializer.Serialize(payload) + "\n";
            var logDir = Path.GetDirectoryName(_accessLogPath)!;
            var dailyPath = Path.Combine(logDir, $"access_log-{now:yyyyMMdd}.jsonl");
            lock (_jsonlLock)
            {
                Directory.CreateDirectory(logDir);
                File.AppendAllText(dailyPath, line, Encoding.UTF8);
            }
        }
        catch { }

        // 2) 写结构化 SQLite 审计表供工作台秒级可视化
        try
        {
            using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _adminDbPath }.ToString());
            conn.Open();
            var columns = "ts, ip, name, api, status, q, dir, count, fallback";
            var values = "$ts, $ip, $nm, $api, $st, $q, $dir, $cnt, $fb";
            var args = new List<(string, object?)>
            {
                ("$ts", ts), ("$ip", ip), ("$nm", string.IsNullOrWhiteSpace(name) ? "-" : name),
                ("$api", api), ("$st", status), ("$q", query ?? ""), ("$dir", dir ?? ""),
                ("$cnt", count), ("$fb", fallback ? 1 : 0)
            };
            if (_hasAuditScopeColumn)
            {
                columns += ", scope";
                values += ", $scp";
                args.Add(("$scp", scope ?? ""));
            }
            if (_hasAuditElapsedColumn)
            {
                columns += ", elapsed_ms";
                values += ", $ms";
                args.Add(("$ms", elapsedMs >= 0 ? Math.Round(elapsedMs, 1) : 0));
            }
            ExecuteNonQuery(conn, $"INSERT INTO audit_events ({columns}) VALUES ({values})", [.. args]);
        }
        catch { }

        var tickNow = Environment.TickCount64;
        var lastTick = Interlocked.Read(ref _lastAuditPruneTicks);
        if (lastTick == 0 || tickNow - lastTick >= 3_600_000)
        {
            if (Interlocked.CompareExchange(ref _lastAuditPruneTicks, tickNow, lastTick) == lastTick)
                PruneOldAuditRecords(AppConstants.AuditRetainDays);
        }
    }

    public int PruneOldAuditRecords(int retainDays = AppConstants.AuditRetainDays)
    {
        retainDays = Math.Clamp(retainDays, 1, 365);
        int deletedRows = 0;
        var cutoff = DateTime.Now.Date.AddDays(-(retainDays - 1)).ToString("yyyy-MM-dd 00:00:00");
        try
        {
            using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _adminDbPath }.ToString());
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM audit_events WHERE ts < $cutoff";
            cmd.Parameters.AddWithValue("$cutoff", cutoff);
            deletedRows = cmd.ExecuteNonQuery();
        }
        catch { }

        try
        {
            var logDir = Path.GetDirectoryName(_accessLogPath);
            if (!string.IsNullOrEmpty(logDir) && Directory.Exists(logDir))
            {
                var fileCutoffUtc = DateTime.UtcNow.AddDays(-retainDays);
                foreach (var file in Directory.EnumerateFiles(logDir, "access_log*.jsonl"))
                {
                    try
                    {
                        if (File.GetLastWriteTimeUtc(file) < fileCutoffUtc)
                            File.Delete(file);
                    }
                    catch { }
                }
            }
        }
        catch { }

        Interlocked.Exchange(ref _lastAuditPruneTicks, Environment.TickCount64);
        return deletedRows;
    }

    /// <summary>audit_events 是否已具备 scope 列（老库需迁移后才写）</summary>
    private bool _hasAuditScopeColumn = true;

    /// <summary>audit_events 是否已具备 elapsed_ms 列（v1.3.2 #11 老库迁移后才写）</summary>
    private bool _hasAuditElapsedColumn = true;

    public AuditQueryResult QueryAudit(AuditQueryFilter filter)
    {
        var events = new List<AuditEventDto>();
        var denied = new List<AuditEventDto>();
        var zeroHits = new List<ZeroHitTermDto>();
        var visitors = new List<string>();
        int totalCount = 0;

        var today = DateTime.Now.Date;
        var earliestDate = today.AddDays(-(AppConstants.AuditRetainDays - 1));
        DateTime startDate = (filter.Range ?? "7d").Trim().ToLowerInvariant() switch
        {
            "today" or "1d" => today,
            "3d" => today.AddDays(-2),
            "7d" => today.AddDays(-6),
            "30d" => earliestDate,
            "custom" => DateTime.TryParse(filter.FromDate, out var fd) ? (fd.Date < earliestDate ? earliestDate : fd.Date) : today.AddDays(-6),
            _ => today.AddDays(-6)
        };
        DateTime endDate = (filter.Range ?? "").Equals("custom", StringComparison.OrdinalIgnoreCase) &&
                           DateTime.TryParse(filter.ToDate, out var td)
            ? td.Date
            : today;
        if (endDate < startDate) endDate = startDate;
        var fromTs = startDate.ToString("yyyy-MM-dd 00:00:00");
        var toTs = endDate.ToString("yyyy-MM-dd 23:59:59");
        var earliestTs = earliestDate.ToString("yyyy-MM-dd 00:00:00");

        int pageSize = Math.Clamp(filter.PageSize, 10, 200);
        int page = Math.Max(1, filter.Page);
        int offset = (page - 1) * pageSize;

        try
        {
            using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _adminDbPath, Mode = SqliteOpenMode.ReadOnly }.ToString());
            conn.Open();

            var clauses = new List<string> { "ts >= $fromTs", "ts <= $toTs" };
            var parameters = new List<(string Name, object Value)>
            {
                ("$fromTs", fromTs),
                ("$toTs", toTs),
                ("$earliestTs", earliestTs)
            };

            if (filter.IncludeDenied)
            {
                clauses.Add($"({SearchApiInClause} OR status >= 400)");
            }
            else
            {
                clauses.Add($"{SearchApiInClause} AND status < 400");
            }

            if (!string.IsNullOrWhiteSpace(filter.Visitor))
            {
                clauses.Add("name LIKE $visitor ESCAPE '\\'");
                parameters.Add(("$visitor", $"%{EscapeLikePattern(filter.Visitor.Trim())}%"));
            }

            if (filter.IncludeDenied && !string.IsNullOrWhiteSpace(filter.Ip))
            {
                clauses.Add("ip LIKE $ip ESCAPE '\\'");
                parameters.Add(("$ip", $"%{EscapeLikePattern(filter.Ip.Trim())}%"));
            }

            if (!string.IsNullOrWhiteSpace(filter.QueryText))
            {
                clauses.Add("(q LIKE $qt ESCAPE '\\' OR api LIKE $qt ESCAPE '\\')");
                parameters.Add(("$qt", $"%{EscapeLikePattern(filter.QueryText.Trim())}%"));
            }

            // P2-8：非管理员只能看「点名自己库」的行，且这层限制必须进 SQL（在过滤之前生效），
            // 而不是「先泛搜再脱敏」—— 后者传 visitor/q 仍能从 totalCount 反推出明文命中。
            if (filter.RequireOwnScope)
            {
                var ownTokens = (filter.OwnScopeTokens ?? [])
                    .Where(t => !string.IsNullOrWhiteSpace(t))
                    .Select(t => t.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (ownTokens.Count == 0)
                {
                    // 本机一个库都没有 → 没有任何记录算「点名我的库」
                    clauses.Add("1 = 0");
                }
                else
                {
                    var names = ownTokens.Select((_, i) => $"$own{i}").ToList();
                    clauses.Add($"scope COLLATE NOCASE IN ({string.Join(",", names)})");
                    for (int i = 0; i < ownTokens.Count; i++) parameters.Add((names[i], ownTokens[i]));
                }
            }

            switch ((filter.HitFilter ?? "all").Trim().ToLowerInvariant())
            {
                case "hits":
                    clauses.Add($"{SearchApiInClause} AND status < 400 AND count > 0");
                    break;
                case "zero":
                    clauses.Add($"{SearchApiInClause} AND status < 400 AND count = 0");
                    break;
            }

            if (filter.IncludeDenied)
            {
                switch ((filter.StatusFilter ?? "all").Trim().ToLowerInvariant())
                {
                    case "ok":
                        clauses.Add("status < 400");
                        break;
                    case "denied":
                    case "error":
                        clauses.Add("status >= 400");
                        break;
                }
            }

            var whereSql = string.Join(" AND ", clauses);

            using (var cntCmd = conn.CreateCommand())
            {
                cntCmd.CommandText = $"SELECT COUNT(*) FROM audit_events WHERE {whereSql}";
                foreach (var (pn, pv) in parameters) cntCmd.Parameters.AddWithValue(pn, pv);
                totalCount = Convert.ToInt32(cntCmd.ExecuteScalar() ?? 0);
            }

            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = $"SELECT {AuditSelectColumns} FROM audit_events WHERE {whereSql} ORDER BY id DESC LIMIT $lim OFFSET $off";
                foreach (var (pn, pv) in parameters) cmd.Parameters.AddWithValue(pn, pv);
                cmd.Parameters.AddWithValue("$lim", pageSize);
                cmd.Parameters.AddWithValue("$off", offset);
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    events.Add(new AuditEventDto(
                        r.GetInt64(0),
                        r.GetString(1),
                        filter.IncludeDenied ? r.GetString(2) : "",
                        r.GetString(3),
                        r.GetString(4),
                        r.GetInt32(5),
                        r.GetString(6),
                        r.GetString(7),
                        r.GetInt32(8),
                        r.GetInt32(9) != 0,
                        ReadAuditScope(r, filter.IncludeDenied)));
                }
            }

            // P3-3：只有管理员（IncludeDenied）才会看到「谁找过我 / 零命中词 / 被拒记录」三个块，
            // 普通成员拿到的永远是空数组——那就别再跑这几条聚合 SQL（DISTINCT 全表扫 + GROUP BY 分组，
            // 在 30 天审计表上是最贵的两条）。既不改变任何返回字段的形状，也不影响任何过滤语义。
            if (filter.IncludeDenied)
            {
                using (var visCmd = conn.CreateCommand())
                {
                    visCmd.CommandText = "SELECT DISTINCT name FROM audit_events WHERE ts >= $earliestTs AND name <> '-' AND name <> '' ORDER BY name LIMIT 200";
                    visCmd.Parameters.AddWithValue("$earliestTs", earliestTs);
                    using var vr = visCmd.ExecuteReader();
                    while (vr.Read()) visitors.Add(vr.GetString(0));
                }

                using (var zCmd = conn.CreateCommand())
                {
                    zCmd.CommandText = $"""
                        SELECT q, COUNT(*) AS misses, MAX(ts) AS last_ts
                        FROM audit_events
                        WHERE ts >= $fromTs AND ts <= $toTs AND {SearchApiInClause} AND status = 200 AND count = 0 AND q <> ''
                        GROUP BY q
                        ORDER BY misses DESC, last_ts DESC
                        LIMIT 25
                        """;
                    zCmd.Parameters.AddWithValue("$fromTs", fromTs);
                    zCmd.Parameters.AddWithValue("$toTs", toTs);
                    using var zr = zCmd.ExecuteReader();
                    while (zr.Read())
                        zeroHits.Add(new ZeroHitTermDto(zr.GetString(0), zr.GetInt32(1), zr.GetString(2)));
                }

                using var dCmd = conn.CreateCommand();
                dCmd.CommandText = $"SELECT {AuditSelectColumns} FROM audit_events WHERE ts >= $earliestTs AND status IN (401, 403, 429) ORDER BY id DESC LIMIT 40";
                dCmd.Parameters.AddWithValue("$earliestTs", earliestTs);
                using var dr = dCmd.ExecuteReader();
                while (dr.Read())
                    denied.Add(new AuditEventDto(dr.GetInt64(0), dr.GetString(1), dr.GetString(2), dr.GetString(3), dr.GetString(4), dr.GetInt32(5), dr.GetString(6), dr.GetString(7), dr.GetInt32(8), dr.GetInt32(9) != 0, ReadAuditScope(dr, true)));
            }
        }
        catch { }

        return new AuditQueryResult(events, totalCount, visitors, denied, zeroHits);
    }

    public (List<AuditEventDto> RecentEvents, List<AuditEventDto> DeniedEvents, List<ZeroHitTermDto> ZeroHitTerms) GetAuditSummary(int limit = 80)
    {
        var res = QueryAudit(new AuditQueryFilter(Range: "30d", Page: 1, PageSize: limit, IncludeDenied: true));
        return (res.Events, res.DeniedEvents, res.ZeroHitTerms);
    }

    /// <summary>
    /// 工作台「访问审计」页统计的检索类接口（复审第十轮 B-2）：v1 检索、MCP 检索工具、联合检索。
    /// 这些接口的记录此前只写不显示（查询写死 api = '/api/search'），库主看不到别人经 MCP / 联合检索查了什么。
    /// </summary>
    private const string SearchApiInClause = "api IN ('/api/search', '/mcp search_lan_knowledge', '/api/v2/federated/search')";

    private const string AuditSelectColumns = "id, ts, ip, name, api, status, q, dir, count, fallback, scope";

    /// <summary>读 scope 列；老库还没迁移到这列时返回空串，不抛异常。</summary>
    private static string ReadAuditScope(SqliteDataReader r, bool includeIp)
    {
        try { return r.IsDBNull(10) ? "" : r.GetString(10); }
        catch { return ""; }
    }

    private static string EscapeLikePattern(string s)
        => (s ?? "").Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

    // ---------------- 工具辅助 ----------------

    public string? SafeResolveMarkdownFile(string relPath)
    {
        if (string.IsNullOrWhiteSpace(MarkdownRootDir) || !Directory.Exists(MarkdownRootDir))
            return null;
        var parts = (relPath ?? "").Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts.Any(p => p is "." or ".." || p.Contains(':')))
            return null;

        try
        {
            var rootFull = NormalizeRootPath(MarkdownRootDir);
            var combined = Path.GetFullPath(Path.Combine([rootFull, .. parts]));
            if (!combined.StartsWith(rootFull.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return null;
            // 字符串上在根目录下还不够：中途任何一级是符号链接 / 目录联接，实际读到的就是别处（2026-12-01 审查 H9）
            if (PathPassesThroughLink(rootFull, combined)) return null;
            // 注意：这里只负责「算路径」（WriteSourceMarkdownCopy 也用它算写入目标），「只读 .md」的限制放在读取处。
            if (File.Exists(combined)) return combined;
            // P1-15：补 .md 后再算出来的路径同样要过链接链检查（否则 link/secret + ".md" 会绕过上一行的校验）
            if (!combined.EndsWith(".md", StringComparison.OrdinalIgnoreCase) && File.Exists(combined + ".md"))
            {
                var withMd = combined + ".md";
                return PathPassesThroughLink(rootFull, withMd) ? null : withMd;
            }
            return combined;
        }
        catch
        {
            return null;
        }
    }

    public static string NormalizeRelPath(string raw)
    {
        var parts = (raw ?? "").Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return string.Join("/", parts.Where(p => p != "." && p != ".."));
    }

    // =====================================================================
    // 不透明文档句柄 doc_ref（第二批 P1-9 / 目录分层；v1.3.1 P1-3 改为每库独立密钥的 HMAC）
    // 背景：普通成员查同事库时不许看到目录结构，但「同名文件在不同目录」靠纯文件名区分不了，
    // 取表也必须有稳定的定位。
    // P1-3：旧实现 SHA256("docref|"+path) 是全局同构的 —— 同一节点上多座库里的同路径文档
    // 会得到同一个 doc_ref，句柄会串库。现在改为 HMAC-SHA256(每库独立密钥, "docref|"+path)：
    // 密钥持久化在每库自己的 landoc_meta.db（meta 表 doc_ref_secret），重启稳定、不同库天然不同。
    // =====================================================================

    public const string DocRefPrefix = "docref|";
    public const int DocRefLength = 16;

    private const string DocRefSecretMetaKey = "doc_ref_secret";
    private string? _docRefSecret;
    private readonly object _docRefSecretLock = new();

    /// <summary>
    /// 本库专属的 doc_ref 密钥（64 位十六进制 = 32 字节）。首次使用时生成并写入本库
    /// landoc_meta.db 的 meta 表；已存在则直接复用 —— 重启稳定，且不同库天然不同、
    /// 不可离线词典枚举。只读直连挂载写不进 meta 时退化为进程内易失密钥（doc_ref 随重启变化，功能可用）。
    /// </summary>
    internal string DocRefSecret
    {
        get
        {
            if (_docRefSecret is not null) return _docRefSecret;
            lock (_docRefSecretLock)
            {
                if (_docRefSecret is not null) return _docRefSecret;
                string stored = "";
                try { stored = GetMeta(DocRefSecretMetaKey, "").Trim(); } catch { }
                if (stored.Length != 64 || !stored.All(Uri.IsHexDigit))
                {
                    stored = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
                    try { SetMeta(DocRefSecretMetaKey, stored); } catch { }
                }
                _docRefSecret = stored;
                return _docRefSecret;
            }
        }
    }

    /// <summary>由库内相对路径推导不透明句柄（稳定、不可逆、不含目录信息；每库独立密钥）。</summary>
    public string MakeDocRef(string relPath)
    {
        var key = DocRefPrefix + NormalizeRelPath(relPath).ToLowerInvariant();
        using var hmac = new System.Security.Cryptography.HMACSHA256(Encoding.UTF8.GetBytes(DocRefSecret));
        var mac = hmac.ComputeHash(Encoding.UTF8.GetBytes(key));
        return Convert.ToHexString(mac, 0, 8).ToLowerInvariant();   // 前 8 字节 = 16 位小写十六进制
    }

    private readonly object _docRefCacheLock = new();
    private Dictionary<string, string>? _docRefCache;
    private long _docRefCacheVersion = -1;

    /// <summary>
    /// 反查 doc_ref → rel_path。命中返回库内相对路径（含 .md 后缀），未命中返回 null。
    /// 映射按检索版本缓存：只在库变更后重建一次，不会成为每条请求的 O(n) 扫描。
    /// </summary>
    public string? ResolveDocRef(string docRef)
    {
        var wanted = (docRef ?? "").Trim().ToLowerInvariant();
        if (wanted.Length != DocRefLength || !wanted.All(Uri.IsHexDigit)) return null;
        if (!CanReadDocuments) return null;

        var version = Interlocked.Read(ref _searchVersion);
        Dictionary<string, string>? cache;
        lock (_docRefCacheLock)
        {
            if (_docRefCache is null || _docRefCacheVersion != version)
            {
                _docRefCache = BuildDocRefMap(out var duplicate);
                _docRefCacheVersion = version;
            }
            cache = _docRefCache;
        }
        return cache is not null && cache.TryGetValue(wanted, out var rel) ? rel : null;
    }

    private Dictionary<string, string> BuildDocRefMap(out bool duplicate)
    {
        duplicate = false;
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!CanReadDocuments) return map;
        try
        {
            using var conn = OpenPrimaryConnection(readOnly: true);
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT rel_path FROM documents";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var rel = r.GetString(0);
                var key = MakeDocRef(rel);
                if (!map.TryAdd(key, rel)) duplicate = true;   // 哈希前缀碰?概率极低；碰了也只后果是取不到（fail-closed）
            }
        }
        catch
        {
            // 映射建不起来时宁可拿不到表，也不回退成「按纯文件名猜」
        }
        return map;
    }

    /// <summary>
    /// 【第五批·灰度兼容】按「纯文件名」找候选 rel_path（不带目录、带或不带 .md 均可），
    /// 供混跑期老桌面端 / 老 query.py 用 path=&lt;纯文件名&gt; 取表时做兜底。
    /// 只返回路径**字符串**（不向调用方泄露，由调用方判唯一性后再取表）：
    /// 只有全库唯一命中时才允许返回，多目录同名的一律由上层失败关闭。
    /// 安全约束同 ExtractTables：只认 .md 记录，直连挂载的表格类文件一律不给。
    /// </summary>
    public List<string> FindDocumentPathsByPureFileName(string pureFileName, bool includeWithdrawn = false)
    {
        var empty = new List<string>();
        if (!CanReadDocuments) return empty;
        var name = (pureFileName ?? "").Replace('\\', '/').Trim();
        if (name.Length == 0) return empty;
        // 带了目录分隔符就说明调用方是在试“路径”，不该走纯文件名兜底
        if (name.Contains('/') || name.Contains('\\')) return empty;
        var withMd = name.EndsWith(".md", StringComparison.OrdinalIgnoreCase) ? name : name + ".md";
        // 外层扩展名（规程.xlsx.md 这种）不能是表格类
        var innerExt = Path.GetExtension(Path.GetFileNameWithoutExtension(withMd));
        if (AppConstants.SkippedTableExtensions.Contains(innerExt)) return empty;

        // 自建库索引里的 rel_path 是「源相对路径 + .md」（规程.md → 规程.md.md），
        // 所以候选末尾可能是 <name> / <name>.md / <name>.md.md 三种；粗筛用两种 LIKE 兜住，精确判定放在内存里做。

        try
        {
            using var conn = OpenPrimaryConnection(readOnly: true);
            var cols = GetColumns(conn, "documents");
            var cond = (!includeWithdrawn && cols.Contains("withdrawn")) ? " AND withdrawn = 0" : "";
            cond += DirectMountTableFilterSql(cols);

            // P2-11：SQL 粗筛改为「精确后缀匹配」——要么整条 rel_path 等于目标名（挂载库根目录），
            // 要么以「/<名>」结尾。旧实现用 %<名> 双侧通配：任何 *前缀同名.md（如「XX规程.md」）都能挤进候选，
            // 结果多的库能把 LIMIT 64 占满，真正的同名文件反而被挤出粗筛（fail-closed 变成 fail-empty）。
            // 自建库的 rel_path 是「源相对路径 + .md」（规程.md → 规程.md.md），所以候选末尾可能是
            // <名> / <名>.md / <名>.md.md 三种；全部带 ESCAPE 转义，防文件名里的 % _ 当通配符。
            // 精确的同名判定仍然放在内存里做（fail-closed）。
            var likeName = EscapeLikePattern(name.ToLowerInvariant());
            var likeWithMd = EscapeLikePattern(withMd.ToLowerInvariant());
            var likeWithMdMd = EscapeLikePattern(withMd.ToLowerInvariant() + ".md");
            var sql = "SELECT rel_path FROM documents WHERE (" +
                      "lower(COALESCE(rel_path,'')) = $exact1 OR lower(COALESCE(rel_path,'')) = $exact2 OR lower(COALESCE(rel_path,'')) = $exact3 OR " +
                      "lower(COALESCE(rel_path,'')) LIKE $suf1 ESCAPE '\\' OR lower(COALESCE(rel_path,'')) LIKE $suf2 ESCAPE '\\' OR lower(COALESCE(rel_path,'')) LIKE $suf3 ESCAPE '\\')" + cond;
            var hits = new List<string>();
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = sql;
                cmd.Parameters.AddWithValue("$exact1", name.ToLowerInvariant());
                cmd.Parameters.AddWithValue("$exact2", withMd.ToLowerInvariant());
                cmd.Parameters.AddWithValue("$exact3", withMd.ToLowerInvariant() + ".md");
                cmd.Parameters.AddWithValue("$suf1", "%/" + likeName);
                cmd.Parameters.AddWithValue("$suf2", "%/" + likeWithMd);
                cmd.Parameters.AddWithValue("$suf3", "%/" + likeWithMdMd);
                using var r = cmd.ExecuteReader();
                while (r.Read() && hits.Count <= 64) hits.Add(r.GetString(0));
            }
            if (hits.Count == 0) return empty;

            var wanted = Path.GetFileName(withMd);
            // 自建库的 rel_path 是「源相对路径 + .md」（规程.md → 规程.md.md），老客户端拿到/记住的纯文件名是「规程.md」。
            // 同名判定时把候选末尾的一个 .md 去掉再比对，两种写法都能命中。
            static string StripOneMd(string s)
                => s.EndsWith(".md", StringComparison.OrdinalIgnoreCase) ? s[..^3] : s;
            return hits
                .Select(h => NormalizeRelPath(h))
                .Where(h => h.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
                .Where(h =>
                {
                    var fileName = Path.GetFileName(h);
                    return string.Equals(fileName, wanted, StringComparison.OrdinalIgnoreCase) ||
                           string.Equals(StripOneMd(fileName), wanted, StringComparison.OrdinalIgnoreCase);
                })
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch
        {
            return empty;
        }
    }

    /// <summary>当前库内是否存在该 rel_path（取表前做一次存在性确认，避免拿 doc_ref 探测不存在的路径）。</summary>
    public bool HasDocument(string relPath, bool includeWithdrawn = false)
    {
        if (!CanReadDocuments) return false;
        var clean = NormalizeRelPath(relPath);
        if (clean.Length == 0) return false;
        try
        {
            using var conn = OpenPrimaryConnection(readOnly: true);
            var cols = GetColumns(conn, "documents");
            var cond = (!includeWithdrawn && cols.Contains("withdrawn")) ? "rel_path = $r AND withdrawn = 0" : "rel_path = $r";
            var hit = ExecuteScalar(conn, $"SELECT rel_path FROM documents WHERE {cond}", ("$r", clean)) as string;
            if (hit is not null) return true;
            return !clean.EndsWith(".md", StringComparison.OrdinalIgnoreCase) &&
                   ExecuteScalar(conn, $"SELECT rel_path FROM documents WHERE {cond}", ("$r", clean + ".md")) is string;
        }
        catch
        {
            return false;
        }
    }

    public static string StripFrontmatter(string text)
    {
        if (string.IsNullOrEmpty(text) || !text.StartsWith("---")) return text ?? "";
        var lines = text.Split('\n');
        // P3：上限从 35 行放宽到 100 行。YAML frontmatter 里有 tags / authors / abstract 时很容易过 35 行，
        // 超过后原实现直接认为「没有 frontmatter」，整段 YAML 被当成正文进索引，检索结果里就会出现 title/tags 噪声。
        // 仍保留上限：正文第一行恰好是 --- 的文档不会把全文当 frontmatter 扫。
        for (int i = 1; i < Math.Min(lines.Length, 100); i++)
        {
            if (lines[i].Trim() == "---")
                return string.Join("\n", lines[(i + 1)..]).TrimStart('\r', '\n');
        }
        return text;
    }

    private static string StripHeadingHashes(string text)
        => Regex.Replace(text, @"(^|\s)#{1,6}\s+", " ");

    private static int CountOccurrencesBounded(string haystack, string needle, int maxCount)
    {
        if (string.IsNullOrEmpty(haystack) || string.IsNullOrEmpty(needle)) return 0;
        int count = 0, idx = 0;
        while (count < maxCount && (idx = haystack.IndexOf(needle, idx, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            count++;
            idx += needle.Length;
        }
        return count;
    }

    private static bool HasTable(SqliteConnection conn, string tableName)
        => ExecuteScalar(conn, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=$n", ("$n", tableName)) is not null;

    private static HashSet<string> GetColumns(SqliteConnection conn, string tableName)
    {
        var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info({tableName})";
        using var r = cmd.ExecuteReader();
        while (r.Read()) cols.Add(r.GetString(1));
        return cols;
    }

    private static object? ExecuteScalar(SqliteConnection conn, string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, val) in parameters) cmd.Parameters.AddWithValue(name, val);
        return cmd.ExecuteScalar();
    }

    private static int ExecuteNonQuery(SqliteConnection conn, string sql, params (string Name, object Value)[] parameters)
        => ExecuteNonQuery(conn, null, sql, parameters);

    private static int ExecuteNonQuery(SqliteConnection conn, SqliteTransaction? transaction, string sql, params (string Name, object Value)[] parameters)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = sql;
        foreach (var (name, val) in parameters) cmd.Parameters.AddWithValue(name, val);
        return cmd.ExecuteNonQuery();
    }

    public void Dispose()
    {
        lock (_writeLock)
        {
            _disposed = true;
            InvalidateShortCache();
        }
    }

    private void InvalidateShortCache()
    {
        Interlocked.Increment(ref _searchVersion);
        _shortCache.Clear();
        _mountedShortCache.Clear();
    }

    /// <summary>
    /// v1.3.2 #11：挂载源库指纹（mtime + 文件长度）。源库一变指纹就变，短词缓存自然失效；
    /// 纯 Markdown 目录挂载没有 index.db → 空串（不参与挂载缓存）。
    /// </summary>
    private string MountedFingerprint()
    {
        if (Profile.Mode != LibraryMode.MountedIndex) return "";
        var db = (Profile.MountedIndexDbPath ?? "").Trim();
        if (string.IsNullOrEmpty(db)) return "markdown:" + Interlocked.Read(ref _mountedSourceVersion).ToString();
        try
        {
            var fi = new FileInfo(db);
            if (!fi.Exists) return "missing";
            return $"{fi.LastWriteTimeUtc.Ticks}:{fi.Length}";
        }
        catch
        {
            return "unreadable";
        }
    }

    /// <summary>
    /// 短词缓存读取：自建库用进程内版本号（<see cref="InvalidateShortCache"/> 时清），
    /// 挂载库另外用 (mtime, 长度) 指纹 + 30 s TTL（不再每次 1~2 字查询都全表扫 1.4 万篇正文）。
    /// </summary>
    private bool TryGetShortCache(
        (string Query, string Dir, int Limit, bool Withdrawn, string Ext, bool StrictAnd, string Field, long Version) key,
        (string Fingerprint, string Query, string Dir, int Limit, bool Withdrawn, string Ext, bool StrictAnd, string Field) mountedKey,
        out List<SearchHitDto> rows,
        out bool fallback)
    {
        rows = [];
        fallback = false;
        if (Profile.Mode == LibraryMode.SourceFolders)
        {
            if (_shortCache.TryGetValue(key, out var cached) && Environment.TickCount64 - cached.Tick < 120_000)
            {
                rows = cached.Rows;
                fallback = cached.Fallback;
                return true;
            }
            return false;
        }

        if (mountedKey.Fingerprint.Length == 0) return false;
        if (!_mountedShortCache.TryGetValue(mountedKey, out var mc)) return false;
        if (Environment.TickCount64 - mc.Tick >= MountedShortCacheTtlMs)
        {
            _mountedShortCache.TryRemove(mountedKey, out _);
            return false;
        }
        rows = mc.Rows;
        fallback = mc.Fallback;
        return true;
    }

    private void StoreShortCache(
        (string Query, string Dir, int Limit, bool Withdrawn, string Ext, bool StrictAnd, string Field, long Version) key,
        (string Fingerprint, string Query, string Dir, int Limit, bool Withdrawn, string Ext, bool StrictAnd, string Field) mountedKey,
        List<SearchHitDto> rows,
        bool fallback)
    {
        var tick = Environment.TickCount64;
        if (Profile.Mode == LibraryMode.SourceFolders)
        {
            if (_shortCache.Count > 128) _shortCache.Clear();
            _shortCache[key] = (rows, fallback, tick);
            return;
        }
        if (mountedKey.Fingerprint.Length == 0) return;
        // 指纹已变 = 上一轮缓存的条目全是过期数据，整批丢掉（挂载库的短词请求本来就很少）。
        foreach (var stale in _mountedShortCache.Keys.Where(k => !string.Equals(k.Fingerprint, mountedKey.Fingerprint, StringComparison.Ordinal)).ToList())
            _mountedShortCache.TryRemove(stale, out _);
        _mountedShortCache[mountedKey] = (rows, fallback, tick);
    }


    /// <summary>挂载库的 .md 目录枚举：不进入符号链接 / 目录联接（别人共享的目录里若混进一个指向库主本机别处的链接，就会把别处的文件索引进来）。
    /// 枚举失败的子目录记入 <paramref name="unreachable"/>（P1-10），调用方据此避免把“这次没看到”当成“已经删了”。</summary>
    private static IEnumerable<string> EnumerateMarkdownFilesWithoutLinks(string root, List<string>? unreachable = null)
    {
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            string[] subDirs;
            string[] files;
            try { subDirs = Directory.GetDirectories(dir); }
            catch
            {
                unreachable?.Add(dir);   // 访问被拒 / 设备未就绪：这个目录下的旧记录本轮不得判为已删
                continue;
            }
            try { files = Directory.GetFiles(dir, "*.md"); }
            catch
            {
                // P2-11：文件枚举失败同样是「这次没看到」而不是「目录空了」。旧逻辑回退成空数组，
                // 调用方会把该目录下所有旧索引当成已删除清掉 —— 共享盘抖一下就把整棵子树的索引抹没了。
                // 与 GetDirectories 失败同口径：记 unreachable 并跳过整个目录（子树都不判缺失）。
                unreachable?.Add(dir);
                continue;
            }
            foreach (var sub in subDirs)
            {
                if (!IsLink(sub)) pending.Push(sub);
            }
            foreach (var f in files)
            {
                if (IsLink(f)) continue;          // 文件本身是符号链接的也不要
                yield return f;
            }
        }
    }

    /// <summary>这个路径是不是符号链接 / 目录联接。用 LinkTarget 判断而不是 ReparsePoint 属性位：
    /// 后者 OneDrive / WPS 云盘的同步文件也带，按它判会把云同步文件夹里的知识库整个废掉。</summary>
    private static bool IsLink(string path)
    {
        try
        {
            if (Directory.Exists(path)) return new DirectoryInfo(path).LinkTarget is not null;
            if (File.Exists(path)) return new FileInfo(path).LinkTarget is not null;
            return false;
        }
        catch { return true; }   // 判断不了就当是链接（不让读）
    }

    /// <summary>
    /// 从 <paramref name="root"/>（不含它自己）通往 <paramref name="full"/> 的每一级里，有没有符号链接 / 目录联接。
    /// 调用方已经保证 full 字符串上在 root 之下。判断不了一律按「有」算。
    /// </summary>
    public static bool PathPassesThroughLink(string root, string full)
    {
        try
        {
            var r = NormalizeRootPath(root);
            var f = Path.GetFullPath(full);
            // 磁盘根（C:\）去掉末尾斜杠就变成「C:」——那是个完全不同的相对驱动器路径，
            // GetRelativePath("C:", "C:\a") 会算成 "a" 而 GetRelativePath("C:", "D:\a") 算成 "D:\a"，
            // 判断随之失效。所以根路径保留末尾分隔符（P1-17/P1-15）。
            var rel = Path.GetRelativePath(r, f);
            if (rel == "." || rel.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(rel)) return false;
            var cur = r;
            foreach (var part in rel.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
            {
                cur = Path.Combine(cur, part);
                if (IsLink(cur)) return true;
            }
            return false;
        }
        catch { return true; }
    }

    /// <summary>归一化根路径：磁盘根保留末尾分隔符（C:\），其余去掉末尾分隔符。</summary>
    private static string NormalizeRootPath(string root)
    {
        var r = Path.GetFullPath(root);
        var parent = Path.GetDirectoryName(r);
        if (string.IsNullOrEmpty(parent)) return r;   // C:\ 这类磁盘根：保留 "C:\"
        return r.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }
}
