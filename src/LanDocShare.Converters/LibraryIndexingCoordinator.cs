using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;

namespace LanDocShare.Converters;

public sealed record LibraryRuntimeProgress(
    string LibraryId,
    string Phase, // "serving" | "converting" | "paused" | "mounted" | "error"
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
    string Message);

/// <summary>
/// 多知识库索引与实时监听总协调器：
/// 1) 维护所有 LibraryIndex 实例（含自建库与挂载的外部 index.db 库）
/// 2) 对自建库的明文文件（.md/.txt/.docx/.pptx/文字层.pdf）通过 FileSystemWatcher 实现秒级静默增量入库！
/// 3) 对挂载库的 markdown 目录同样实时监听增量同步
/// 4) 对透明加密/旧 OLE/扫描件自动排入后台工作线程，支持「空闲转换」或「立即全量更新 / 随时停止」
/// </summary>
public sealed class LibraryIndexingCoordinator : IDisposable
{
    private readonly Func<WorkspaceConfig> _getConfig;
    private readonly ConcurrentDictionary<string, LibraryIndex> _indices = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, LibraryRuntimeProgress> _progress = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, (string LibId, string FullPath, DateTime DueAt)> _debouncedChanges = new(StringComparer.OrdinalIgnoreCase);
    private readonly ManualResetEventSlim _wakeWorker = new(false);
    private readonly CancellationTokenSource _cts = new();

    private volatile bool _forceImmediateRun;
    private volatile bool _abortCurrentRun;
    private readonly object _watcherLock = new();
    private readonly object _reloadLock = new();

    public event Action? StateChanged;
    public event Action<string>? NotificationRequested;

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
                _progress.TryRemove(staleId, out _);
            }

            foreach (var lib in profiles)
            {
                if (_indices.TryGetValue(lib.Id, out var index))
                {
                    if (index.Profile.Mode != lib.Mode ||
                        index.Profile.DataDir != lib.DataDir ||
                        index.Profile.MountedIndexDbPath != lib.MountedIndexDbPath ||
                        index.Profile.MountedMarkdownDir != lib.MountedMarkdownDir)
                    {
                        index.Dispose();
                        index = new LibraryIndex(lib, deferInitialMountSync: true);
                        _indices[lib.Id] = index;
                    }
                    else
                    {
                        index.UpdateProfile(lib);
                    }
                }
                else
                {
                    index = new LibraryIndex(lib, deferInitialMountSync: true);
                    _indices[lib.Id] = index;
                }
                RefreshSnapshotForLibrary(index);
            }

            RebuildWatchers();
            _wakeWorker.Set();
        }
        StateChanged?.Invoke();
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

    public void StopCurrentScan()
    {
        _forceImmediateRun = false;
        _abortCurrentRun = true;
        // 让正在跑的挂载同步立刻收到取消信号（复审第五轮 #5）
        try { _abortCts?.Cancel(); } catch { }
    }

    private CancellationTokenSource? _abortCts;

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

    private void RebuildWatchers()
    {
        lock (_watcherLock)
        {
            foreach (var w in _watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            _watchers.Clear();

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
            void OnFsEvent(object _, FileSystemEventArgs e)
            {
                if (string.IsNullOrEmpty(e.FullPath)) return;
                var name = Path.GetFileName(e.FullPath);
                if (databaseName is not null)
                {
                    if (!name.Equals(databaseName, StringComparison.OrdinalIgnoreCase) &&
                        !name.Equals(databaseName + "-wal", StringComparison.OrdinalIgnoreCase)) return;
                }
                else
                {
                    if (name.StartsWith("~$") || name.StartsWith('.')) return;
                    if (!AppConstants.SupportedDocExtensions.Contains(Path.GetExtension(name))) return;
                }
                var key = mounted ? libId : $"{libId}|{e.FullPath}";
                if (mounted && _indices.TryGetValue(libId, out var index)) index.InvalidateMountedSnapshot();
                _debouncedChanges[key] = (libId, e.FullPath, DateTime.UtcNow.AddSeconds(1.8));
            }
            watcher.Created += OnFsEvent;
            watcher.Changed += OnFsEvent;
            watcher.Renamed += (s, e) =>
            {
                if (mounted) OnFsEvent(s, new FileSystemEventArgs(WatcherChangeTypes.Deleted, directory, e.OldName));
                OnFsEvent(s, e);
            };
            if (mounted) watcher.Deleted += OnFsEvent;
            watcher.EnableRaisingEvents = true;
            _watchers.Add(watcher);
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

    private bool TryFastConvertPlainFile(LibraryIndex idx, string fullPath)
    {
        try
        {
            if (!File.Exists(fullPath)) return false;
            var baseFolder = idx.Profile.SourceFolders
                .Select(Path.GetFullPath)
                .FirstOrDefault(f => fullPath.StartsWith(f.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));
            if (baseFolder is null) return false;

            var kind = FileProbe.Classify(fullPath);
            if (kind != FileContentKind.Plain) return false;

            var ext = Path.GetExtension(fullPath).ToLowerInvariant();
            string? md = null;
            if (ext is ".md" or ".txt")
            {
                md = File.ReadAllText(fullPath, Encoding.UTF8);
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
                var pdfRes = PdfAndOcrEngine.ExtractPdf(fullPath, new WorkspaceConfig { OcrScannedPdfs = false });
                if (pdfRes.Text.Trim().Length >= PdfAndOcrEngine.MinPdfTextChars)
                    md = pdfRes.Text;
            }

            if (string.IsNullOrWhiteSpace(md)) return false;

            var info = new FileInfo(fullPath);
            var top = GetFolderTopName(baseFolder);
            var relDoc = $"{top}/{Path.GetRelativePath(baseFolder, fullPath).Replace('\\', '/')}.md";
            if (!idx.UpsertDocument(relDoc, Path.GetFileNameWithoutExtension(fullPath), ext, fullPath, info.Length,
                    new DateTimeOffset(info.LastWriteTimeUtc).ToUnixTimeSeconds(), md!, writeMarkdownCopy: true))
                return false;
            idx.SetMeta("last_scan", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            return true;
        }
        catch
        {
            return false;
        }
    }

    private async Task BackgroundWorkerLoopAsync(CancellationToken ct)
    {
        try { await Task.Delay(300, ct); } catch { return; }

        while (!ct.IsCancellationRequested)
        {
            // 兜底：任何未预期异常都不能让后台扫描线程永久退出（否则此后所有库都不再更新）
            try
            {
                var cfg = _getConfig();
                bool forced = _forceImmediateRun;
                _forceImmediateRun = false;
                _abortCurrentRun = false;

                if (!cfg.Paused)
                {
                    // 1) 挂载已有知识库（MountedIndex）无需启动 Office/OCR，不受“空闲转换”限制，启动后立即在后台增量同步
                    _abortCts?.Dispose();
                    _abortCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    var mountToken = _abortCts.Token;
                    foreach (var (_, idx) in _indices)
                    {
                        if (_abortCurrentRun || ct.IsCancellationRequested) break;
                        if (idx.Profile.Mode != LibraryMode.MountedIndex) continue;
                        try
                        {
                        idx.RefreshMountedLibrary((done, total, curRel) =>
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
                        }, force: forced, ct: mountToken);
                        }
                        catch (OperationCanceledException)
                        {
                            // 用户点了「停止扫描」：保留上一次完整索引，本轮结果整体丢弃
                            LastScanError = "已停止本次挂载同步";
                            break;
                        }
                        RefreshSnapshotForLibrary(idx);
                        StateChanged?.Invoke();
                    }

                    // 2) 自建库（SourceFolders）按空闲或强制策略执行重型转换
                    bool canRunHeavy = forced || !cfg.IdleOnlyHeavyConversion || SystemIdleDetector.IsUserIdleOrLocked(cfg.IdleMinutes);
                    if (canRunHeavy)
                    {
                        int totalConverted = 0;
                        foreach (var (_, idx) in _indices)
                        {
                            if (_abortCurrentRun || ct.IsCancellationRequested) break;
                            if (idx.Profile.Mode == LibraryMode.MountedIndex) continue;
                            // 单库故障必须隔离：一个库扫描抛异常不能让其余库和后台线程一起死掉
                            try
                            {
                                totalConverted += RunSourceLibraryPass(idx, cfg, forced, ct);
                            }
                            catch (OperationCanceledException) { break; }
                            catch (Exception ex)
                            {
                                LastScanError = $"{idx.Profile.Name}：{ex.GetType().Name} {ex.Message}";
                            }
                        }

                        if (forced)
                        {
                            NotificationRequested?.Invoke(totalConverted > 0
                                ? $"已完成索引更新：新增/更新 {totalConverted} 篇文档"
                                : (_abortCurrentRun ? "已停止建库，已收录文档照常可查" : "知识库已是最新，没有待转换的新文档"));
                        }
                        StateChanged?.Invoke();
                    }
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

    private int RunSourceLibraryPass(LibraryIndex idx, WorkspaceConfig cfg, bool forced, CancellationToken ct)
    {
        var profile = idx.Profile;
        var candidates = ScanCandidateFiles(profile.SourceFolders);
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

            if (!forced && failures.TryGetValue(relMd, out var f))
            {
                if (f.Ignored) continue;
                bool sameVer = f.Size == fileSize && Math.Abs(f.Mtime - mtime) < 1.0;
                if (sameVer || f.Attempts >= 3) continue;
            }

            pending.Add((fullPath, relMd, Path.GetExtension(fullPath).ToLowerInvariant(), fileSize, mtime));
        }

        idx.UpdateMissingAndWithdrawnFlags(currentRelSet, profile);
        if (pending.Count == 0)
        {
            idx.SetMeta("last_scan", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            RefreshSnapshotForLibrary(idx);
            return 0;
        }

        StaComSession? writerCom = null;
        StaComSession? pptCom = null;
        StaComSession? pdfCom = null;
        int converted = 0;
        var sw = Stopwatch.StartNew();

        try
        {
            for (int i = 0; i < pending.Count; i++)
            {
                if (_abortCurrentRun || ct.IsCancellationRequested || _getConfig().Paused || !ReferenceEquals(profile, idx.Profile))
                    break;
                if (!forced && cfg.IdleOnlyHeavyConversion && !SystemIdleDetector.IsUserIdleOrLocked(cfg.IdleMinutes))
                    break;

                var item = pending[i];
                int remaining = pending.Count - i;
                double avgSec = converted > 0 ? sw.Elapsed.TotalSeconds / (i + 1) : 1.5;
                UpdateProgress(idx, "converting", converted, remaining, (int)(remaining * avgSec), Path.GetFileName(item.FullPath), "");

                try
            {
                    var md = ConvertSingleDocument(item.FullPath, item.Ext, cfg, ref writerCom, ref pptCom, ref pdfCom);
                    if (string.IsNullOrWhiteSpace(md))
                    {
                        idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, "empty_text");
                        continue;
                    }

                    if (idx.UpsertDocument(item.RelMd, Path.GetFileNameWithoutExtension(item.FullPath), item.Ext, item.FullPath,
                            item.Size, item.Mtime, md, writeMarkdownCopy: true))
                        converted++;
                }
                catch (PasswordProtectedDocumentException)
                {
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, "password_protected");
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                }
                catch (DocumentConversionTimeoutException)
                {
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, "timeout");
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                }
                catch (ConverterUnavailableException)
                {
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, "no_office");
                    ResetDeadComSessions(ref writerCom, ref pptCom, ref pdfCom);
                }
                catch (Exception ex)
                {
                    idx.RecordFailure(item.RelMd, item.FullPath, item.Size, item.Mtime, ex.Message.Length > 60 ? ex.GetType().Name : ex.Message);
                }
            }
        }
        finally
        {
            writerCom?.Dispose();
            pptCom?.Dispose();
            pdfCom?.Dispose();
            idx.SetMeta("last_scan", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            RefreshSnapshotForLibrary(idx);
        }

        return converted;
    }

    private static string ConvertSingleDocument(
        string fullPath,
        string ext,
        WorkspaceConfig cfg,
        ref StaComSession? writerSession,
        ref StaComSession? pptSession,
        ref StaComSession? pdfSession)
    {
        var kind = FileProbe.Classify(fullPath);
        if (kind == FileContentKind.Blocked)
            throw new IOException("unreadable");

        if (ext is ".md" or ".txt")
        {
            if (kind == FileContentKind.Encrypted)
            {
                writerSession ??= new StaComSession(["KWPS.Application", "Word.Application"], ["wps", "WINWORD"]);
                var xml = writerSession.ExtractWordFlatOpcXml(fullPath, TimeSpan.FromSeconds(60));
                return OpenXmlConverters.ConvertDocxBytesToMarkdown(OpenXmlConverters.RebuildDocxFromFlatOpcXml(xml));
            }
            return ReadTextAutoEncoding(fullPath);
        }

        if (ext is ".doc" or ".docx" or ".wps")
        {
            bool needCom = kind == FileContentKind.Encrypted || !FileProbe.IsOoxmlZip(fullPath);
            if (!needCom)
                return OpenXmlConverters.ConvertDocxBytesToMarkdown(File.ReadAllBytes(fullPath));

            writerSession ??= new StaComSession(["KWPS.Application", "Word.Application"], ["wps", "WINWORD"]);
            var flatXml = writerSession.ExtractWordFlatOpcXml(fullPath, TimeSpan.FromSeconds(120));
            var docxBytes = OpenXmlConverters.RebuildDocxFromFlatOpcXml(flatXml);
            return OpenXmlConverters.ConvertDocxBytesToMarkdown(docxBytes);
        }

        if (ext is ".ppt" or ".pptx" or ".dps")
        {
            bool needCom = kind == FileContentKind.Encrypted || !FileProbe.IsOoxmlZip(fullPath);
            if (!needCom)
                return OpenXmlConverters.ConvertPlainPptxToMarkdown(fullPath);

            pptSession ??= new StaComSession(["KWPP.Application", "PowerPoint.Application"], ["wpp", "POWERPNT"]);
            return pptSession.ExtractPresentationMarkdown(fullPath, TimeSpan.FromSeconds(120));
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
            var res = PdfAndOcrEngine.ExtractPdf(fullPath, cfg, pdfSession);
            if (!string.IsNullOrEmpty(res.ErrorReason))
                throw new InvalidOperationException(res.ErrorReason);
            return res.Text;
        }

        throw new NotSupportedException("unsupported_extension");
    }

    private static void ResetDeadComSessions(ref StaComSession? w, ref StaComSession? p, ref StaComSession? a)
    {
        try { w?.Dispose(); } catch { }
        try { p?.Dispose(); } catch { }
        try { a?.Dispose(); } catch { }
        w = null; p = null; a = null;
    }

    private static string ReadTextAutoEncoding(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var utf8 = new UTF8Encoding(false, throwOnInvalidBytes: true);
        try { return utf8.GetString(bytes); }
        catch
        {
            try { return Encoding.GetEncoding("GBK").GetString(bytes); }
            catch { return Encoding.UTF8.GetString(bytes); }
        }
    }

    private static List<(string FullPath, string RelWithoutMd)> ScanCandidateFiles(IEnumerable<string> folders)
    {
        var results = new List<(string, string)>();
        var seenTops = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawFolder in folders)
        {
            if (string.IsNullOrWhiteSpace(rawFolder) || !Directory.Exists(rawFolder)) continue;
            var root = Path.GetFullPath(rawFolder);
            var top = GetFolderTopName(root);
            if (!seenTops.Add(top)) continue;

            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                var dir = stack.Pop();
                try
            {
                    foreach (var sub in Directory.EnumerateDirectories(dir))
                    {
                        var dName = Path.GetFileName(sub);
                        if (dName.StartsWith('.') || AppConstants.SkipDirNames.Contains(dName)) continue;
                        stack.Push(sub);
                    }

                    foreach (var file in Directory.EnumerateFiles(dir))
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
                catch { }
            }
        }
        results.Sort((a, b) => string.Compare(a.Item2, b.Item2, StringComparison.OrdinalIgnoreCase));
        return results;
    }

    public LibraryRuntimeProgress RefreshSnapshotForLibrary(LibraryIndex idx)
    {
        var counts = idx.DetailedCounts();
        var lastScan = idx.GetMeta("last_scan", idx.Profile.Mode == LibraryMode.MountedIndex ? "直接挂载库" : "尚未扫描");
        var phase = _getConfig().Paused || !idx.Profile.Enabled
            ? "paused"
            : (idx.Profile.Mode == LibraryMode.MountedIndex ? "mounted" : "serving");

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
            idx.MountStatusNote);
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
            msg);
        StateChanged?.Invoke();
    }

    public void Dispose()
    {
        _cts.Cancel();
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
