using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;

namespace LanDocShare.Server;

public sealed class UpdateService
{
    private const long MaxPackageBytes = 200 * 1024 * 1024;
    // 复审第十轮 T7（C-10）：ZIP 预检上限，防 zip bomb
    internal const int MaxZipEntries = 2000;
    internal const long MaxZipTotalUncompressed = 400L * 1024 * 1024;
    internal const long MaxZipEntryUncompressed = 150L * 1024 * 1024;
    private readonly Func<WorkspaceConfig> _getConfig;
    private readonly Func<NodeIdentityStore?> _getLocalHubIdentity;
    private readonly Action? _requestShutdown;
    private HttpClient _http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(15), allowAutoRedirect: false);
    private string _httpPinnedFor = "";
    private readonly object _httpLock = new();
    private readonly object _stateLock = new();
    private readonly SemaphoreSlim _applyLock = new(1, 1);

    private UpdateStatusDto _status = new();

    public UpdateService(
        Func<WorkspaceConfig> getConfig,
        Func<NodeIdentityStore?>? getLocalHubIdentity = null,
        Action? requestShutdown = null)
    {
        _getConfig = getConfig;
        _getLocalHubIdentity = getLocalHubIdentity ?? (() => null);
        _requestShutdown = requestShutdown;
    }

    /// <summary>中心 HTTPS 自签名：按预置指纹校验，指纹变了就重建。</summary>
    private HttpClient GetHttp()
    {
        var pinned = NetworkUtils.NormalizeThumbprint(_getConfig().Fence.PinnedHubCertSha256);
        lock (_httpLock)
        {
            if (string.Equals(_httpPinnedFor, pinned, StringComparison.Ordinal)) return _http;
            _http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(15),
                allowAutoRedirect: false, pinnedCertSha256: pinned, pinScopePolicy: _ => true);
            _httpPinnedFor = pinned;
            return _http;
        }
    }

    public UpdateStatusDto CurrentStatus
    {
        get
        {
            lock (_stateLock)
            {
                return new UpdateStatusDto
                {
                    CurrentVersion = _status.CurrentVersion,
                    LatestVersion = _status.LatestVersion,
                    HasUpdate = _status.HasUpdate,
                    Notes = [.. _status.Notes],
                    Size = _status.Size,
                    Sha256 = _status.Sha256,
                    ReleasedAt = _status.ReleasedAt,
                    CheckedAt = _status.CheckedAt,
                    Applying = _status.Applying,
                    Error = _status.Error
                };
            }
        }
    }

    public void ObserveFromHeartbeat(
        string? version,
        string? sha256,
        long size,
        IReadOnlyList<string>? notes,
        string? signature,
        string? releaseSignature = null,
        string? flavor = null)
    {
        if (string.IsNullOrWhiteSpace(version)) return;
        var cfg = _getConfig();
        var fl = (flavor ?? "").Trim().ToLowerInvariant();
        bool validManifest = !string.IsNullOrWhiteSpace(sha256) && size > 0 &&
                             VerifyAnySignature(cfg, version, sha256!, size, signature, releaseSignature, fl);
        if (!validManifest) return;

        bool hasUpdate = SemVerHelper.Compare(version, AppConstants.Version) > 0;
        // 心跳带回来的清单也要过形态校验（复审 R8）：否则便携版装在只发标准包的中心下，横幅天天提示「立即更新」，
        // 点了才被拒。形态不匹配时不显示「有更新」，原因写在错误栏（与 CheckNowAsync 一致）。
        var flavorCheck = CheckFlavorCompat(fl, IsSelfContained(AppContext.BaseDirectory));
        lock (_stateLock)
        {
            _status.LatestVersion = version.Trim();
            _status.HasUpdate = hasUpdate && flavorCheck.Ok;
            _status.Sha256 = hasUpdate ? sha256! : "";
            _status.Size = hasUpdate ? size : 0;
            _status.Notes = hasUpdate && notes is not null ? [.. notes] : [];
            _status.CheckedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            _status.Error = hasUpdate && !flavorCheck.Ok ? flavorCheck.Message : "";
        }
    }

    public async Task<UpdateStatusDto> CheckNowAsync(CancellationToken ct = default)
    {
        var cfg = _getConfig();
        var candidates = GetHubUrls(cfg);
        if (candidates.Count == 0)
        {
            lock (_stateLock)
            {
                _status.CheckedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                _status.Error = "尚未配置院内登记中心地址";
            }
            return CurrentStatus;
        }

        var trustedKeys = ResolveTrustedReleaseKeys(cfg);
        // v1.3.4 #7：主备两个中心之间取「版本号最高」的合格清单，而不是第一个能连上的
        var (_, manifest, manifestFlavor, lastErr) = await SelectBestManifestAsync(
            cfg, candidates, trustedKeys, IsSelfContained(AppContext.BaseDirectory), ct);

        if (manifest is null)
        {
            lock (_stateLock)
            {
                _status.CheckedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                _status.Error = lastErr;
            }
            return CurrentStatus;
        }

        bool hasUpdate = SemVerHelper.Compare(manifest.Version, AppConstants.Version) > 0;
        var flavorCheck = CheckFlavorCompat(manifestFlavor, IsSelfContained(AppContext.BaseDirectory));
        lock (_stateLock)
        {
            _status.LatestVersion = manifest.Version;
            _status.HasUpdate = hasUpdate && flavorCheck.Ok;
            _status.Notes = [.. manifest.Notes];
            _status.Size = manifest.Size;
            _status.Sha256 = manifest.Sha256;
            _status.ReleasedAt = manifest.ReleasedAt;
            _status.CheckedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            // 形态不匹配时不下发「有更新」，错误栏给出手动更新提示（复审第十轮 T8）
            _status.Error = hasUpdate && !flavorCheck.Ok ? flavorCheck.Message : "";
        }
        return CurrentStatus;
    }

    public async Task<(bool Ok, string Message)> ApplyUpdateAsync(CancellationToken ct = default)
    {
        if (!await _applyLock.WaitAsync(0, ct))
            return (false, "正在下载并准备应用更新，请稍候…");

        try
        {
            var cfg = _getConfig();
            if (cfg.EnableHubServer)
                return (false, "当前电脑正在运行院内登记中心，请先通过发布包停机脚本升级中心主机。");

            var trustedKeys = ResolveTrustedReleaseKeys(cfg);
            if (trustedKeys.Count == 0)
                return (false, "缺少已锁定的院内登记中心公钥，无法安全校验更新包。");

            var candidates = GetHubUrls(cfg);
            if (candidates.Count == 0)
                return (false, "尚未配置院内登记中心地址。");

            lock (_stateLock)
            {
                _status.Applying = true;
                _status.Error = "";
            }

            bool selfContained = IsSelfContained(AppContext.BaseDirectory);
            // v1.3.4 #7：与 CheckNowAsync 共用同一套择优逻辑（版本号最高的合格清单）
            var (chosenHub, manifest, manifestFlavor, fetchErr) = await SelectBestManifestAsync(
                cfg, candidates, trustedKeys, selfContained, ct);
            if (manifest is null || chosenHub is null)
                return FailApply(string.IsNullOrWhiteSpace(fetchErr)
                    ? "登记中心暂未提供通过签名校验的更新包。"
                    : $"没能从登记中心拿到可用的更新：{fetchErr}");

            if (SemVerHelper.Compare(manifest.Version, AppConstants.Version) <= 0)
                return FailApply($"当前已是最新版本 v{AppConstants.Version}，无需更新。");

            if (manifest.Size <= 0 || manifest.Size > MaxPackageBytes)
                return FailApply("更新包大小超出安全限制。");

            // 复审第十轮 T8（C-6）：发布形态（fx-dependent / self-contained）必须与本机安装形态一致，否则在下载前就拒绝
            var flavorCheck = CheckFlavorCompat(manifestFlavor, IsSelfContained(AppContext.BaseDirectory));
            if (!flavorCheck.Ok)
                return FailApply(flavorCheck.Message);

            var appDir = AppContext.BaseDirectory.TrimEnd('\\', '/');
            var exePath = Path.Combine(appDir, "LanDocShare.exe");
            if (!File.Exists(exePath))
                return FailApply("当前运行环境为开发/非标准安装目录，请直接下载新安装包手动解压覆盖。");

            var updatesDir = Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "updates");
            Directory.CreateDirectory(updatesDir);
            var safeVer = string.Join("_", manifest.Version.Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries));
            var zipPath = Path.Combine(updatesDir, $"LanDocShare-{safeVer}.zip");
            var downloadPath = manifest.DownloadUrl.StartsWith('/') ? manifest.DownloadUrl : "/download";

            using (var dlCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                dlCts.CancelAfter(TimeSpan.FromMinutes(3));
                using var resp = await GetHttp().GetAsync($"{chosenHub}{downloadPath}", HttpCompletionOption.ResponseHeadersRead, dlCts.Token);
                if (!resp.IsSuccessStatusCode)
                    return FailApply($"下载更新包失败（HTTP {(int)resp.StatusCode}）。");

                await using var netStream = await resp.Content.ReadAsStreamAsync(dlCts.Token);
                await using var fileStream = new FileStream(zipPath, FileMode.Create, FileAccess.Write, FileShare.None);
                var buffer = new byte[81920];
                long totalRead = 0;
                int read;
                while ((read = await netStream.ReadAsync(buffer, dlCts.Token)) > 0)
                {
                    totalRead += read;
                    if (totalRead > MaxPackageBytes)
                        return FailApply("更新包下载体积超过 200 MB 安全限制，已中止。");
                    await fileStream.WriteAsync(buffer.AsMemory(0, read), dlCts.Token);
                }
            }

            string actualSha;
            await using (var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                actualSha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
            }
            if (!actualSha.Equals(manifest.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                long actualSize = 0;
                try { actualSize = new FileInfo(zipPath).Length; } catch { }
                try { File.Delete(zipPath); } catch { }
                // 把实际/期望都写出来：一眼能区分「下错包」（大小差很多）和「传坏了」（大小一致、哈希不同）
                return FailApply($"更新包校验未通过：实际 {actualSize / 1048576.0:F1} MB / 期望 {manifest.Size / 1048576.0:F1} MB，" +
                    $"下载地址 {downloadPath}。文件可能被安全软件改动，或下载到了另一个包。");
            }

            var scriptPath = Path.Combine(updatesDir, "apply_update.ps1");
            var stagingDir = Path.Combine(updatesDir, $"staging-{safeVer}");

            // 校验 ZIP 结构（P1-16）：路径穿越 / 盘符路径 / 条目数与解压总量上限，
            // 并且真的解压一遍按实际字节计数（头部声明的大小可以伪造）。失败即删掉下载的坏包。
            var zipCheck = ValidateUpdatePackageZip(zipPath, stagingDir);
            if (!zipCheck.Ok)
            {
                try { File.Delete(zipPath); } catch { }
                return FailApply(zipCheck.Message);
            }
            // 升级前把当前目录整体快照到这个备份目录，失败可直接回滚
            var backupDir = Path.Combine(updatesDir, $"backup-{AppConstants.Version}-{DateTime.Now:yyyyMMddHHmmss}");
            var logPath = Path.Combine(updatesDir, "update.log");
            // 目标版本必须来自「已通过签名校验的发布清单」，不能用当前运行版本（复审第五轮 #1）
            var targetVersion = manifest.Version;
            // 端口从当前配置的实际监听推断，避免自定义端口被漏掉
            var probeCfg = _getConfig();
            var probePorts = new List<int> { probeCfg.Port };
            if (probeCfg.HubPort > 0) probePorts.Add(probeCfg.HubPort);
            foreach (var extra in new[] { 8766, 8767 }) if (!probePorts.Contains(extra)) probePorts.Add(extra);
            var script = BuildUpdaterScript(Environment.ProcessId, zipPath, stagingDir, appDir, exePath, logPath, backupDir,
                targetVersion, probePorts, actualSha);
            await File.WriteAllTextAsync(scriptPath, script, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct);

            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
                CreateNoWindow = true,
                UseShellExecute = false
            };
            System.Diagnostics.Process.Start(psi);

            if (_requestShutdown is not null)
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(600);
                    _requestShutdown();
                });
            }

            return (true, $"已校验 v{manifest.Version}（{Math.Round(manifest.Size / 1048576.0, 2)} MB），软件将在 1 秒后自动重启并完成更新。");
        }
        catch (Exception ex)
        {
            return FailApply($"更新失败：{ex.Message}");
        }
        finally
        {
            _applyLock.Release();
        }
    }

    /// <summary>
    /// 校验更新包 ZIP（P1-16）：
    ///   · 拒绝绝对路径 / Windows 盘符路径 / UNC / 带 ':' 的条目名（Linux 的 Path.IsPathRooted 认不出 "C:"）；
    ///   · 拒绝任何含 ".." 段的路径，并在 Path.GetFullPath 归一化后再确认落在解压根之内；
    ///   · 条目数、单条与总量（声明值 + **实际解压字节**）三重上限。
    /// 只信 entry.Length 挡不住 zip bomb：头部可以声明得很小、实际解出几 GB，所以这里逐条真实解压计数，
    /// 超限立即中止（不落盘），由调用方清理坏包。
    /// </summary>
    internal static (bool Ok, string Message) ValidateUpdatePackageZip(string zipPath, string extractRoot)
    {
        static string Reject(string why) => $"更新包{why}，已拒绝安装。";
        var rootFull = Path.GetFullPath(extractRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rootPrefix = rootFull + Path.DirectorySeparatorChar;
        try
        {
            using var za = ZipFile.OpenRead(zipPath);
            if (za.Entries.Count > MaxZipEntries)
                return (false, Reject($"条目数超过 {MaxZipEntries} 个上限"));
            var hasExe = false;
            long declaredTotal = 0, actualTotal = 0;
            var buffer = new byte[81920];
            foreach (var entry in za.Entries)
            {
                var name = entry.FullName ?? "";
                var norm = name.Replace('\\', '/');
                if (norm.Length == 0 || norm.StartsWith('/') || norm.Contains(':') || Path.IsPathRooted(name))
                    return (false, Reject($"存在非法绝对路径（{name}）"));
                if (norm.Split('/').Any(seg => seg == ".."))
                    return (false, Reject($"存在路径穿越（{name}）"));
                string targetFull;
                try { targetFull = Path.GetFullPath(Path.Combine(rootFull, norm)); }
                catch { return (false, Reject($"条目路径无法归一化（{name}）")); }
                if (!targetFull.Equals(rootFull, StringComparison.OrdinalIgnoreCase) &&
                    !targetFull.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                    return (false, Reject($"条目路径越界（{name}）"));

                if (norm.TrimEnd('/').Equals("LanDocShare.exe", StringComparison.OrdinalIgnoreCase))
                    hasExe = true;

                if (entry.Length > MaxZipEntryUncompressed)
                    return (false, Reject($"内 {norm} 声明解压后超过 150 MB 上限"));
                declaredTotal += entry.Length;
                if (declaredTotal > MaxZipTotalUncompressed)
                    return (false, Reject("声明解压后总大小超过 400 MB 上限"));

                if (name.EndsWith('/') || name.EndsWith('\\')) continue;   // 目录项
                long entryActual = 0;
                using var es = entry.Open();
                int read;
                while ((read = es.Read(buffer, 0, buffer.Length)) > 0)
                {
                    entryActual += read;
                    actualTotal += read;
                    if (entryActual > MaxZipEntryUncompressed)
                        return (false, Reject($"内 {norm} 实际解压超过 150 MB 上限"));
                    if (actualTotal > MaxZipTotalUncompressed)
                        return (false, Reject("实际解压总量超过 400 MB 上限（疑似伪造头部的 zip bomb）"));
                }
            }
            if (!hasExe)
                return (false, "更新包中未包含 LanDocShare.exe 主程序。");
            return (true, "");
        }
        catch (InvalidDataException ex)
        {
            return (false, $"更新包不是有效的 ZIP：{ex.Message}");
        }
        catch (Exception ex)
        {
            return (false, $"更新包校验失败：{ex.Message}");
        }
    }

    private (bool Ok, string Message) FailApply(string msg)
    {
        lock (_stateLock)
        {
            _status.Applying = false;
            _status.Error = msg;
        }
        return (false, msg);
    }

    /// <summary>中心 /api/update 的两份清单：标准包（依赖运行时）与可选的便携版子清单（v1.2.28 起，flavor = self-contained）。</summary>
    internal sealed record FetchedManifest(ReleaseManifestDto? Standard, string Flavor, ReleaseManifestDto? Portable, string PortableFlavor)
    {
        /// <summary>按自身安装形态选用哪一份。便携版安装优先用便携版子清单；中心没提供时退回标准清单（由形态校验给出手动更新提示）。</summary>
        internal (ReleaseManifestDto? Manifest, string Flavor) Select(bool selfContained)
            => selfContained && Portable is { Available: true } ? (Portable, PortableFlavor) : (Standard, Flavor);
    }

    /// <summary>
    /// v1.3.4 #7：主备中心的共同择优逻辑——遍历全部配置的中心 URL，
    /// 在「可达 + 验签通过 + 形态兼容」的候选里取**版本号最高**的那一份（版本相同优先列表靠前的中心）。
    /// CheckForUpdateAsync 与 ApplyUpdateAsync 共用本方法，避免两处各自 break 在第一家可用中心上，
    /// 导致「主中心还没发新版、备中心已经发了」时永远看不到、也升不上去。
    /// </summary>
    /// <returns>选中的 (中心地址, 清单, 形态) 与最后一条失败原因。</returns>
    private async Task<(string? Hub, ReleaseManifestDto? Manifest, string Flavor, string Error)> SelectBestManifestAsync(
        WorkspaceConfig cfg, IReadOnlyList<string> candidates, IReadOnlyCollection<string> trustedKeys, bool selfContained,
        CancellationToken ct)
    {
        string? bestHub = null;
        ReleaseManifestDto? bestManifest = null;
        var bestFlavor = "";
        string lastErr = "";

        foreach (var regUrl in candidates)
        {
            try
            {
                var fetched = await FetchManifestAsync(regUrl, ct);
                var (manifest, manifestFlavor) = fetched.Select(selfContained);
                if (manifest is null || !manifest.Available)
                {
                    lastErr = "中心尚未发布可更新安装包";
                    continue;
                }
                if (trustedKeys.Count == 0)
                {
                    lastErr = "客户端未锁定登记中心公钥，已跳过未验签更新清单";
                    continue;
                }
                if (!VerifyAnySignature(cfg, manifest.Version, manifest.Sha256, manifest.Size,
                        manifest.Signature, manifest.ReleaseSignature, manifestFlavor))
                {
                    lastErr = "登记中心更新清单签名校验失败";
                    continue;
                }
                var flavorCheck = CheckFlavorCompat(manifestFlavor, selfContained);
                if (!flavorCheck.Ok)
                {
                    // 形态不匹配：这家中心给不了适合本机的包，接着问下一家（复审 R8）
                    lastErr = flavorCheck.Message;
                    continue;
                }
                // 版本号最高的胜出；版本相同则保留先遇到的（= 列表靠前的中心）
                if (bestManifest is null || SemVerHelper.Compare(manifest.Version, bestManifest.Version) > 0)
                {
                    bestHub = regUrl;
                    bestManifest = manifest;
                    bestFlavor = manifestFlavor;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastErr = $"连接登记中心检查更新失败（{ex.Message}）";
            }
        }

        return (bestHub, bestManifest, bestFlavor, lastErr);
    }

    private async Task<FetchedManifest> FetchManifestAsync(string regUrl, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{regUrl}/api/update");
        using var resp = await GetHttp().SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return new FetchedManifest(null, "", null, "");
        var json = await resp.Content.ReadAsStringAsync(ct);
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var manifest = JsonSerializer.Deserialize<ReleaseManifestDto>(json, options);
        if (manifest is null) return new FetchedManifest(null, "", null, "");
        // flavor 单独读取（DTO 里没有这个字段；缺省 = 老中心 = 空串）
        string flavor = "", portableFlavor = "";
        ReleaseManifestDto? portable = null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (doc.RootElement.TryGetProperty("flavor", out var fEl) && fEl.ValueKind == JsonValueKind.String)
                    flavor = (fEl.GetString() ?? "").Trim();
                // 兜一层：即使将来字段名再变、或遇到老中心，也把下载地址/released_at 显式读出来
                FillText(doc.RootElement, "download_url", v => manifest.DownloadUrl = v);
                FillText(doc.RootElement, "released_at", v => manifest.ReleasedAt = v);
                if (!string.IsNullOrWhiteSpace(manifest.DownloadUrl) == false) manifest.DownloadUrl = "/download";
                if (doc.RootElement.TryGetProperty("portable", out var pEl) && pEl.ValueKind == JsonValueKind.Object)
                {
                    portable = JsonSerializer.Deserialize<ReleaseManifestDto>(pEl.GetRawText(), options);
                    if (portable is not null)
                    {
                        FillText(pEl, "download_url", v => portable.DownloadUrl = v);
                        FillText(pEl, "released_at", v => portable.ReleasedAt = v);
                        if (string.IsNullOrWhiteSpace(portable.DownloadUrl)) portable.DownloadUrl = "/download-portable";
                        if (pEl.TryGetProperty("flavor", out var pfEl) && pfEl.ValueKind == JsonValueKind.String)
                            portableFlavor = (pfEl.GetString() ?? "").Trim();
                    }
                }
            }
        }
        catch (JsonException) { }
        return new FetchedManifest(manifest, flavor, portable, portableFlavor);
    }

    /// <summary>从 JSON 元素里读一个字符串字段（两种命名都认），读到就交给 setter。</summary>
    /// <remarks>internal：老中心/字段改名时的兜底解析逻辑单独可测（见 ManifestParsingTests）。</remarks>
    internal static void FillText(JsonElement el, string name, Action<string> setter)
    {
        foreach (var candidate in new[] { name, name.Replace("_", ""), Camel(name) })
        {
            if (!el.TryGetProperty(candidate, out var v) || v.ValueKind != JsonValueKind.String) continue;
            var text = (v.GetString() ?? "").Trim();
            if (text.Length > 0) { setter(text); return; }
        }

        static string Camel(string s)
        {
            var parts = s.Split('_', StringSplitOptions.RemoveEmptyEntries);
            return parts.Length <= 1 ? s : parts[0] + string.Concat(parts.Skip(1).Select(p => char.ToUpperInvariant(p[0]) + p[1..]));
        }
    }

    /// <summary>自身安装形态：目录里带 coreclr.dll / hostpolicy.dll 即 self-contained（便携版），否则依赖框架。</summary>
    internal static bool IsSelfContained(string baseDirectory)
        => File.Exists(Path.Combine(baseDirectory, "coreclr.dll")) || File.Exists(Path.Combine(baseDirectory, "hostpolicy.dll"));

    /// <summary>
    /// 复审第十轮 T8（C-6）：清单 flavor 与自身形态必须一致；
    /// flavor 为空（老中心）时仅当自身不是 self-contained 才继续（便携版不能被 framework-dependent 包覆盖）。
    /// </summary>
    internal static (bool Ok, string Message) CheckFlavorCompat(string? flavor, bool selfContained)
    {
        var fl = (flavor ?? "").Trim().ToLowerInvariant();
        if (fl.Length == 0)
        {
            // v1.2.30 起只发布一种包（自带运行时），清单不再带 flavor。
            // 此前便携版在「清单不带 flavor」时会被判为不匹配——那是 v1.2.28 便携版升不上去的第二道坎。
            return (true, "");
        }
        if (!NodeIdentityStore.IsValidReleaseFlavor(fl) || (fl != "fx-dependent" && fl != "self-contained"))
            return (false, $"更新清单的发布形态（flavor）无效：{fl}，已拒绝自动更新。");
        if ((fl == "self-contained") != selfContained)
            return (false, $"此更新包（{fl}）与当前安装形态不匹配；请到 GitHub Releases 下载对应版本手动覆盖。");
        return (true, "");
    }

    /// <summary>
    /// 收集可用于校验「更新包清单」签名的公钥（去重，发版公钥优先）。
    ///
    /// 两把钥匙的分工：
    ///   - 发版公钥（release_public_key_pem）：只用于签更新清单，私钥离线保管，中心拿不到。
    ///   - 中心身份公钥（hub_public_key_pem）：中心日常签会话/花名册，中心机器上就有私钥。
    /// 两者都列出来是为了兼容：老安装只有中心公钥；成为中心的机器用自己本地身份签。
    /// </summary>
    private List<string> ResolveTrustedReleaseKeys(WorkspaceConfig cfg)
    {
        var keys = new List<string>();
        void Add(string? pem)
        {
            var v = (pem ?? "").Trim();
            if (v.Length == 0) return;
            if (!keys.Contains(v, StringComparer.Ordinal)) keys.Add(v);
        }

        Add(cfg.Fence.PinnedReleasePublicKeyPem);
        if (cfg.EnableHubServer && _getLocalHubIdentity() is { } localId)
            Add(localId.PublicKeyPem);
        Add(cfg.Fence.PinnedHubPublicKeyPem);
        Add(WorkspaceConfig.TryReadShippedReleasePublicKeyPem());
        Add(WorkspaceConfig.TryReadShippedHubPublicKeyPem());
        return keys;
    }

    private static bool VerifyReleaseSignature(List<string> keys, string version, string sha256, long size, string signature, string flavor)
    {
        foreach (var key in keys)
        {
            if (NodeIdentityStore.VerifyReleaseManifest(key, version, sha256, size, signature, flavor))
                return true;
            // 不再回退到「不带 flavor」去验（复审 R1 / H7）：清单写了 flavor，签名就必须覆盖它。
            // 此前的回退让被攻陷的中心可以拿「合法签名、不带 flavor 的标准包清单」冒充便携版清单，
            // 把自带运行时的便携版降级覆盖成依赖运行时的标准包（没装 .NET 的机器上直接起不来）。
            // 老中心 / 老发版工具签的清单本来就不带 flavor 字段，走上面那条即可，不需要回退。
        }
        return false;
    }

    private bool VerifyReleaseSignature(WorkspaceConfig cfg, string version, string sha256, long size, string signature, string flavor)
        => VerifyReleaseSignature(ResolveTrustedReleaseKeys(cfg), version, sha256, size, signature, flavor);

    /// <summary>
    /// 校验一份清单。
    ///
    /// 判定规则（刻意做成「有发版公钥就不许回退」）：
    ///   · 客户端持有发版公钥（= 装的是 1.2.23 及以后）→ 只认发版签名，缺了或验不过一律拒绝。
    ///     这是必须的：否则攻击者拿到中心私钥后，只要把发版签名删掉、
    ///     再附一个自己签的中心签名，就能绕过整套拆分。
    ///   · 客户端没有发版公钥（1.2.22 及更早）→ 走原有中心签名校验，保证升级链不断。
    ///
    /// 代价：发版私钥丢失后没有任何回退路径（已写进恢复说明）。
    /// 这个代价是有意接受的 —— 可回退的签名校验不叫签名校验。
    /// </summary>
    private bool VerifyAnySignature(
        WorkspaceConfig cfg,
        string version,
        string sha256,
        long size,
        string? identitySignature,
        string? releaseSignature,
        string flavor = "")
    {
        var releaseKeys = ResolveReleaseOnlyKeys(cfg);
        if (releaseKeys.Count > 0)
        {
            // 严格模式：只认发版签名
            return !string.IsNullOrWhiteSpace(releaseSignature) &&
                   VerifyReleaseSignature(releaseKeys, version, sha256, size, releaseSignature!, flavor);
        }

        // 走到这里只可能是二进制里的内置发版公钥读不出来（构建出错）。
        // 「用中心身份签名兜底」的兼容路径只存在于 1.2.25 及更早的老二进制里；这里必须拒绝而不是降级。
        return false;
    }

    /// <summary>
    /// 只含发版公钥的信任集（不含中心身份公钥），用于「发版签名优先」判定。
    /// P1-5：二进制内置发版公钥存在时**只**信任它。磁盘上的 cfg.Fence.PinnedReleasePublicKeyPem（workspace.json）
    /// 与 TryReadShippedReleasePublicKeyPem()（exe 旁的 site_defaults.json）都是普通用户可写文件，
    /// 把它们并入信任集等于把发版签名降级成「改个 json 就能推恶意更新」。
    /// </summary>
    private List<string> ResolveReleaseOnlyKeys(WorkspaceConfig cfg)
    {
        var keys = new List<string>();
        void Add(string? pem)
        {
            var v = (pem ?? "").Trim();
            if (v.Length == 0) return;
            if (!keys.Contains(v, StringComparer.Ordinal)) keys.Add(v);
        }

        // 测试钩子（internal，仅内存）：注入临时发版公钥，避开「内置公钥是生产钥匙」的限制。
        // 生产路径恒为 null → 只认二进制内置的那把。
        var embedded = !string.IsNullOrWhiteSpace(ReleasePublicKeyOverride)
            ? ReleasePublicKeyOverride!.Trim()
            : (EmbeddedReleasePublicKeyPem.Value ?? "").Trim();
        Add(embedded);

        // 内置公钥读不出来（构建异常）时返回空集：调用方（VerifyAnySignature）会直接拒，
        // 绝不用磁盘上的 workspace.json / site_defaults.json 兜底——那两个文件普通用户可写。
        return keys;
    }

    /// <summary>
    /// 编进二进制的发版公钥（packaging/release_public_key.pem）。复审第十轮 C-2：以前「严格还是兼容」取决于
    /// 机器上有没有发版公钥数据（workspace.json / exe 旁的 site_defaults.json），干净 clone 打出的包、
    /// 或该文件被清理的安装会静默退回「中心公钥验签」。1.2.26 起每个二进制都自带这把钥匙，永远是严格模式；
    /// 丢文件的结果是「验不过」，不是「降级」。轮换钥匙 = 新版本同时内置新旧两把。
    /// （P1-5：字段名保持不变，单测通过反射重写它来注入临时发版密钥对；生产路径只读这里，不读磁盘配置。）
    /// </summary>
    private static readonly Lazy<string?> EmbeddedReleasePublicKeyPem = new(() =>
    {
        try
        {
            using var stream = typeof(UpdateService).Assembly.GetManifestResourceStream("release_public_key.pem");
            if (stream is null) return null;
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
            return reader.ReadToEnd().Trim();
        }
        catch
        {
            return null;
        }
    });

    /// <summary>测试钩子：注入临时发版公钥（仅内存）。生产路径保持 null，永远只认二进制内置公钥。</summary>
    internal string? ReleasePublicKeyOverride { get; set; }

    private static List<string> GetHubUrls(WorkspaceConfig cfg)
    {
        var list = new List<string>();
        var p = (cfg.RegistryUrl ?? "").Trim().TrimEnd('/');
        if (!string.IsNullOrEmpty(p)) list.Add(p);
        foreach (var b in cfg.BackupRegistryUrls ?? [])
        {
            var u = (b ?? "").Trim().TrimEnd('/');
            if (!string.IsNullOrEmpty(u) && !list.Contains(u, StringComparer.OrdinalIgnoreCase))
                list.Add(u);
        }
        return list;
    }

    /// <summary>
    /// 安装包（Inno Setup）的 AppId，一经发布不可改。它现在写在三处：这里、packaging/installer/LanDocShare.iss、
    /// packaging/build-installer.ps1；VersionConsistencyTests 把三处钉在一起。
    /// </summary>
    internal const string InstallerAppId = "{2D47CDC9-8C80-4FF9-AA73-37A7C1E9C914}";

    /// <summary>「应用和功能」里那条卸载项在注册表里的位置（相对 HKCU:/HKLM:）。Inno Setup 固定在 AppId 后加 _is1。</summary>
    internal const string InstallerUninstallSubKey =
        @"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + InstallerAppId + "_is1";

    private static string BuildUpdaterScript(int pid, string zipPath, string stagingDir, string appDir, string exePath,
        string logPath, string backupDir, string targetVersion, IReadOnlyList<int> probePorts, string zipSha256 = "")
    {
        // P1-16：动态路径/参数不再拼进 PowerShell 单引号字符串，改为「JSON → UTF8 → Base64」传参，
        // 脚本里用 ConvertFrom-Json 还原。这样路径里的 Unicode 引号（‘ ’ ‚ ‛）、ASCII 单引号、[ ]、
        // 反斜杠、$ 和反引号都不可能再影响脚本解析。sha256 是确定格式，先做 hex 白名单过滤。
        var expectedSha = (zipSha256 ?? "").Trim().ToLowerInvariant();
        if (expectedSha.Length > 0 && expectedSha.Any(ch => !Uri.IsHexDigit(ch))) expectedSha = "";
        var paramsJson = JsonSerializer.Serialize(new
        {
            zipPath,
            staging = stagingDir,
            appDir,
            exePath,
            logPath,
            backup = backupDir,
            targetVersion,
            probePorts = probePorts.Distinct().ToArray(),
            expectedSha
        });
        var paramsB64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(paramsJson));
        return $$"""
            $ErrorActionPreference = 'Stop'
            # 兜底：脚本自身任何未捕获异常都尝试恢复并重启旧版，避免「文件已覆盖却没人启动」。
            # （恢复函数在后面定义，这里用 Get-Command 判断可用性。）
            trap {
                try {
                    $m = "UNCAUGHT: " + $_.Exception.Message
                    if (Get-Command Write-Log -ErrorAction SilentlyContinue) { Write-Log $m }
                    if (Get-Command Restore-Previous -ErrorAction SilentlyContinue) { Restore-Previous $m }
                } catch { }
                exit 1
            }
            # === updater-tls: begin ===
            # 回环上的健康检查可能走 https（自签名证书）；PS 5.1 没有 -SkipCertificateCheck，只能用回调放行。
            # 必须用编译好的 .NET 委托，不能用 PowerShell 脚本块：.NET 在别的线程上回调它，那个线程没有运行空间，
            # 回调会崩（表现为「基础连接已经关闭」；实测脚本块 0/20、委托 20/20）。
            # 委托源码直接内联在下面：不从安装目录读文件，也不依赖任何还没赋值的变量。
            # v1.2.32 把它放在 $appDir 定义之前，Join-Path $null 必抛异常，于是每台机器都退回了会崩的脚本块
            # （用 HTTPS 监听的库因此升级必回滚）。
            try {
                [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
                if (-not ('LanDocUpdate.Cert' -as [type])) {
                    # 下面这段 C# 的大括号各占一行：整份脚本处在 C# 的原始内插字符串里，连续两个大括号会被当成插值定界。
                    $certSrc = 'using System;using System.Net;using System.Net.Security;using System.Security.Cryptography.X509Certificates;
                    namespace LanDocUpdate {
                    public static class Cert {
                    public static readonly RemoteCertificateValidationCallback Accept = new RemoteCertificateValidationCallback(AcceptAny);
                    public static bool AcceptAny(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
                    return true;
                    }
                    }
                    }'
                    Add-Type -TypeDefinition $certSrc -Language CSharp -ErrorAction Stop
                }
                [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [LanDocUpdate.Cert]::Accept
            } catch {
                # 编译不了（极少见）才退回脚本块
                [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
            }
            # === updater-tls: end ===

            $targetPid = {{pid}}
            # P1-16：路径/参数一律走「JSON → UTF8 → Base64 → ConvertFrom-Json」，不拼进单引号字符串。
            # （单引号里只有 ' 需要双写，但 Unicode 引号在某些 locale/字体下会被误认；[ ] 还会被无 -LiteralPath 的 cmdlet 当通配符。）
            $paramB64 = '{{paramsB64}}'
            $__p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($paramB64)) | ConvertFrom-Json
            $zipPath = [string]$__p.zipPath
            $staging = [string]$__p.staging
            $appDir = [string]$__p.appDir
            $exePath = [string]$__p.exePath
            $logPath = [string]$__p.logPath
            $targetVersion = [string]$__p.targetVersion
            $probePorts = @($__p.probePorts | ForEach-Object { [int]$_ })
            # 复审第十轮 C-9：解压前重算 zip 的 sha256（C# 校验到脚本解压之间有 TOCTOU 窗口）
            $expectedSha = [string]$__p.expectedSha

            # 日志是尽力记录：写不进去绝不能打断升级/回滚（复审第七轮 #1）。
            # 原实现受全局 ErrorActionPreference='Stop' 约束，日志目录不可写就会让脚本当场终止，
            # 出现「文件已覆盖但新旧程序都没起来、也没回滚」的最坏情况。
            function Write-Log($msg) {
                try {
                    Add-Content -LiteralPath $logPath -Value ("[" + (Get-Date -Format "yyyy-MM-dd HH:mm:ss") + "] " + $msg) -Encoding UTF8 -ErrorAction SilentlyContinue
                } catch { }
            }
            # P1-16：所有路径都走 -LiteralPath（目录名里的 [ ] 不会被当成通配符）。
            # 原本用 "Join-Path $dir '*'" 传 -Path 的「拷目录内容」改成先逐项枚举再 -LiteralPath 拷贝。
            function Copy-Tree([string]$src, [string]$dst) {
                if (-not (Test-Path -LiteralPath $src)) { return }
                if (-not (Test-Path -LiteralPath $dst)) { New-Item -ItemType Directory -Force -Path $dst -ErrorAction Stop | Out-Null }
                foreach ($item in @(Get-ChildItem -LiteralPath $src -Force -ErrorAction Stop)) {
                    Copy-Item -LiteralPath $item.FullName -Destination $dst -Recurse -Force -ErrorAction Stop
                }
            }

            Write-Log "Waiting for PID $targetPid to exit..."
            for ($i = 0; $i -lt 60; $i++) {
                $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
                if (-not $proc) { break }
                Start-Sleep -Milliseconds 500
            }
            $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
            if ($proc) {
                # 复审第十轮 C-13：强杀前确认该 PID 仍是目标 exe（防 30s 内 PID 被复用误杀无关进程）
                $isTarget = $false
                try {
                    $procPath = $null
                    try { $procPath = (Get-Process -Id $targetPid -ErrorAction Stop).Path } catch { }
                    if ($procPath -and [string]::Equals($procPath, $exePath, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $isTarget = $true
                    } elseif (-not $procPath -and $proc.ProcessName -ieq [System.IO.Path]::GetFileNameWithoutExtension($exePath)) {
                        $isTarget = $true   # 读不到 Path（权限）时退回进程名比对
                    }
                } catch { }
                if ($isTarget) {
                    try { Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue } catch {}
                    Start-Sleep -Seconds 1
                } else {
                    Write-Log "PID $targetPid is no longer the target process; skip force-kill."
                }
            }

            # 统一恢复出口：无论解包/复制/启动在哪一步失败，都回到旧版本
            $backup = [string]$__p.backup
            $appDirFull = [System.IO.Path]::GetFullPath($appDir).TrimEnd([char]92, [char]47)
            $backupFull = [System.IO.Path]::GetFullPath($backup).TrimEnd([char]92, [char]47)
            $script:startedPid = 0
            # 相对路径：先做不区分大小写的前缀比对再 Substring，绝不因异常跳过整个拷回（复审第十轮 C-5）
            function Get-RelPath([string]$rootFull, [string]$fullName) {
                if ([string]::IsNullOrEmpty($fullName)) { return $null }
                if ($fullName.Length -gt $rootFull.Length -and
                    [string]::Equals($fullName.Substring(0, $rootFull.Length), $rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                    return $fullName.Substring($rootFull.Length).TrimStart([char]92, [char]47)
                }
                return $null
            }
            function Restore-Previous([string]$reason) {
                Write-Log ("ROLLBACK: " + $reason)
                # 只停「本次启动的那个进程」，不能按进程名全杀 ——
                # 同机可能还跑着独立登记中心实例（复审第六轮 #1）。
                if ($script:startedPid -gt 0) {
                    try { Stop-Process -Id $script:startedPid -Force -ErrorAction SilentlyContinue } catch {}
                }
                Start-Sleep -Seconds 2
                if (Test-Path -LiteralPath $backup) {
                    # 复审第十轮 C-5：先逐文件把 backup\\* 拷回 appDir（计失败数），再删「备份中没有的文件」；
                    # 顺序反过来会在拷回中途失败时留下「部分旧 + 部分新 - 新增」的混装目录。
                    $copyFailures = 0
                    $backupNames = @{}
                    try {
                        Get-ChildItem -LiteralPath $backupFull -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                            $rel = Get-RelPath $backupFull $_.FullName
                            if ($null -eq $rel) {
                                $copyFailures = $copyFailures + 1
                                Write-Log ("Rollback: cannot map backup file " + $_.FullName)
                                return
                            }
                            $backupNames[$rel] = $true
                            $dest = Join-Path $appDirFull $rel
                            try {
                                $destDir = Split-Path -Parent $dest
                                if (-not (Test-Path -LiteralPath $destDir)) {
                                    New-Item -ItemType Directory -Force -Path $destDir -ErrorAction Stop | Out-Null
                                }
                                Copy-Item -LiteralPath $_.FullName -Destination $dest -Force -ErrorAction Stop
                            } catch {
                                $copyFailures = $copyFailures + 1
                                Write-Log ("Rollback: copy failed for " + $rel + ": " + $_.Exception.Message)
                            }
                        }
                        Get-ChildItem -LiteralPath $appDirFull -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                            $rel = Get-RelPath $appDirFull $_.FullName
                            if ($null -ne $rel -and -not $backupNames.ContainsKey($rel)) {
                                try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } catch { }
                            }
                        }
                        if ($copyFailures -gt 0) {
                            $q = [string][char]34
                            Write-Log ("ROLLBACK INCOMPLETE: " + $copyFailures + " file(s) could not be restored from " + $backupFull + ". Manual recovery: robocopy " + $q + $backupFull + $q + " " + $q + $appDirFull + $q + " /MIR  (then start " + $exePath + ")")
                        } else {
                            Write-Log "Rollback done."
                        }
                    } catch {
                        $q = [string][char]34
                        Write-Log ("Rollback failed: " + $_.Exception.Message + ". Manual recovery: robocopy " + $q + $backupFull + $q + " " + $q + $appDirFull + $q + " /MIR")
                    }
                } else {
                    Write-Log "No backup available, cannot rollback."
                }
                # 回滚后清理暂存目录：否则坏包回滚会在 updates 下留一份 14MB 残留（端到端测试发现）
                try { if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
                try { Start-Process -FilePath $exePath -WorkingDirectory $appDir } catch { }
                exit 1
            }

            try {
                if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
                if ($expectedSha) {
                    $actualSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($actualSha -ne $expectedSha) {
                        Restore-Previous ("更新包哈希不匹配（解压前复核）：expected " + $expectedSha + " actual " + $actualSha)
                    }
                }
                Expand-Archive -LiteralPath $zipPath -DestinationPath $staging -Force
            } catch {
                Restore-Previous ("解包失败: " + $_.Exception.Message)
            }
            if (-not (Test-Path -LiteralPath (Join-Path $staging 'LanDocShare.exe'))) {
                Restore-Previous "解包结果缺少 LanDocShare.exe"
            }

            # 先整体快照当前版本，失败可回滚
            # 复审第六轮 #1：目录创建也算在「可能失败且此时原进程已退出」的范围内，
            # 必须进 try，否则异常会让脚本原地终止、旧版再也不被拉起。
            try {
                if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction Stop }
                New-Item -ItemType Directory -Force -Path $backup -ErrorAction Stop | Out-Null
                Copy-Tree $appDir $backup
                Write-Log "Snapshot current version to $backup"
            } catch {
                # 连快照都做不了：什么都没改，直接启动旧版本即可
                Write-Log "Snapshot failed: $($_.Exception.Message). Aborting update (nothing changed)."
                try { Start-Process -FilePath $exePath -WorkingDirectory $appDir } catch { }
                exit 1
            }

            Write-Log "Copying staged files to $appDir..."

            $copyFailed = $false
            for ($retry = 0; $retry -lt 5; $retry++) {
                try {
                    Copy-Tree $staging $appDir
                    # 不能只看「没抛异常」：实测 Copy-Item 偶尔会静默漏拷子目录（笔记本上第一轮
                    # tools/ 与 工具/ 都没落地）。逐文件比对文件数与大小，对不上就重试。
                    $stagedFiles = @(Get-ChildItem -LiteralPath $staging -Recurse -File -ErrorAction SilentlyContinue)
                    $missing = 0
                    foreach ($sf in $stagedFiles) {
                        $rel = Get-RelPath $staging $sf.FullName
                        if ($null -eq $rel) { continue }
                        $dst = Join-Path $appDir $rel
                        if (-not (Test-Path -LiteralPath $dst)) { $missing++; continue }
                        try { if ((Get-Item -LiteralPath $dst).Length -ne $sf.Length) { $missing++ } } catch { $missing++ }
                    }
                    if ($missing -gt 0) {
                        Write-Log ("Copy verification: " + $missing + " of " + $stagedFiles.Count + " file(s) missing after copy (retry " + ($retry + 1) + ")")
                        throw ("copy verification failed: " + $missing + " file(s) missing")
                    }
                    Write-Log ("Copy verification passed: " + $stagedFiles.Count + " file(s)")
                    $copyFailed = $false
                    break
                } catch {
                    $copyFailed = $true
                    Start-Sleep -Seconds 1
                }
            }
            if ($copyFailed) {
                Restore-Previous "拷贝新版本文件失败"
            }

            # 健康检查带本机管理令牌：从 1.2.26 起 /api/health 对回环来源也要令牌（第十轮 P0-5）。
            # 不带的话永远 403，健康检查永远不过，启动成功的新版本会被回滚（2026-11-30 实测 41.41 回滚 5 次）。
            $adminToken = ''
            try {
                $idFile = Join-Path $env:LOCALAPPDATA 'LanDocShare\node_identity.json'
                if (Test-Path -LiteralPath $idFile) {
                    $idJson = Get-Content -LiteralPath $idFile -Raw -Encoding UTF8 | ConvertFrom-Json
                    $adminToken = [string]$idJson.LocalAdminToken
                }
            } catch { }
            $healthHeaders = @{}
            if (-not [string]::IsNullOrWhiteSpace($adminToken)) { $healthHeaders['X-LanDoc-Admin'] = $adminToken }

            # === uninstall-version-sync: begin ===
            # 安装版（Inno Setup）在「应用和功能」里显示的版本，读的是注册表卸载项的 DisplayVersion；
            # 那是安装包写的，在线更新只换程序文件 → 升过级的人看到的还是装的时候的版本号（2026-11-30，41.41 升到 1.2.32 仍显示 1.2.30）。
            # 只认「安装位置 == 本次更新的目录」的那一项；便携版没有这个项，什么都不做。
            function Sync-UninstallVersion {
                param([string]$AppDir, [string]$Version, [string]$SubKey)
                $appFull = [IO.Path]::GetFullPath($AppDir).TrimEnd('\')
                $result = 'no uninstall entry for this directory'
                foreach ($hive in @('HKCU:', 'HKLM:')) {
                    $k = Join-Path $hive $SubKey
                    if (-not (Test-Path -LiteralPath $k)) { continue }
                    $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
                    $loc = [string]$props.InstallLocation
                    if ([string]::IsNullOrWhiteSpace($loc)) { continue }
                    try { $locFull = [IO.Path]::GetFullPath($loc).TrimEnd('\') } catch { continue }
                    if (-not $locFull.Equals($appFull, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $cur = [string]$props.DisplayVersion
                    if ($cur -eq $Version) { return "uninstall entry already shows $Version" }
                    Set-ItemProperty -LiteralPath $k -Name DisplayVersion -Value $Version -ErrorAction Stop
                    $result = "uninstall entry version updated: [$cur] -> [$Version]"
                    # 同一条卸载项里还记着主/次版本号和估计大小（都是安装包写的），一并对上，否则会和新版本号互相矛盾：
                    # 比如版本显示 1.3.0 而主/次版本号还是 1/2；「应用和功能」的「大小」列一直停在装机时的数字。
                    # 只改本来就有的值（不新建）；这几步任何一步出错都不影响上面已经改好的结果。
                    $parts = $Version.Split('.')
                    $major = 0; $minor = 0
                    if ($parts.Length -ge 2 -and [int]::TryParse($parts[0], [ref]$major) -and [int]::TryParse($parts[1], [ref]$minor)) {
                        foreach ($n in 'VersionMajor', 'MajorVersion') {
                            if ($null -ne $props.$n) { try { Set-ItemProperty -LiteralPath $k -Name $n -Value $major -Type DWord -ErrorAction Stop } catch { } }
                        }
                        foreach ($n in 'VersionMinor', 'MinorVersion') {
                            if ($null -ne $props.$n) { try { Set-ItemProperty -LiteralPath $k -Name $n -Value $minor -Type DWord -ErrorAction Stop } catch { } }
                        }
                    }
                    if ($null -ne $props.EstimatedSize) {
                        try {
                            # 与安装包的算法一致：总字节数整除 1024
                            $bytes = (Get-ChildItem -LiteralPath $appFull -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
                            if ($bytes) { Set-ItemProperty -LiteralPath $k -Name EstimatedSize -Value ([int][math]::Floor($bytes / 1024)) -Type DWord -ErrorAction Stop }
                        } catch { }
                    }
                }
                return $result
            }
            # === uninstall-version-sync: end ===

            Write-Log "Files copied. Starting new version for health check..."
            # 关键顺序（复审第六轮 #1）：必须在 Start-Process 之前清理旧的就绪标记。
            # 原实现先启动、后清理，若新进程启动很快、已经写好标记（而端口又不在候选列表里），
            # 就会被这里的 Remove-Item 删掉，健康检查永远读不到 → 健康的新版本被回滚。
            $readyFile = Join-Path $appDir '.landoc-ready'
            # P1-16：删除动作统一走 -LiteralPath（目录名里的 [ ] 不会被当成通配符）。
            # 这里的 Test-Path 仍用普通路径：带 [ ] 的目录会判 false → 只是跳过删除，不会误删；
            # 而残留标记也过不了后面的 pid / 版本 / 时间三重核对，不可能被当成健康信号。
            # 顺序不变：必须先删旧标记、再启动（复审第六轮 #1）。
            try { if (Test-Path $readyFile) { Remove-Item -LiteralPath $readyFile -Force } } catch { }
            $launchAt = Get-Date
            $script:startedPid = 0
            # Start-Process 本身也会失败（exe 不是有效可执行文件 / 被占用），
            # 在 $ErrorActionPreference='Stop' 下会直接终止脚本、跳过回滚。
            # 真实端到端测试就踩到这条：坏包更新后程序起不来且没有自动恢复。
            $proc = $null
            try {
                $proc = Start-Process -FilePath $exePath -WorkingDirectory $appDir -PassThru -ErrorAction Stop
            } catch {
                Restore-Previous ("启动新版本失败: " + $_.Exception.Message)
            }
            if ($null -eq $proc) {
                Restore-Previous "启动新版本未返回进程句柄"
            }
            $script:startedPid = $proc.Id
            $healthy = $false
            # 健康判定优先读「新进程自己写的就绪文件」（含真实监听地址），
            # 读不到再退回候选端口探测 —— 自定义端口/端口冲突换端口都能覆盖。
            $expectedVersion = $targetVersion
            for ($i = 0; $i -lt 40; $i++) {
                Start-Sleep -Seconds 1
                if ($proc.HasExited) { break }

                if (Test-Path -LiteralPath $readyFile) {
                    try {
                        # 只认本次启动之后写的标记，避免读到上一次的残留
                        if ((Get-Item -LiteralPath $readyFile).LastWriteTime -lt $launchAt.AddSeconds(-2)) { throw 'stale ready file' }
                        $info = Get-Content -LiteralPath $readyFile -Raw | ConvertFrom-Json
                        # P1-16：和回退分支一致 —— pid 必须非空且等于本次启动的进程。
                        # 原实现只要标记文件存在且 version/url 对得上就算健康，同版本的其它实例（或残留）能替坏包「作证」。
                        if ([string]::IsNullOrWhiteSpace([string]$info.pid))
                        {
                            throw 'ready file has no pid'
                        }
                        if ("$($info.pid)" -ne "$($script:startedPid)") {
                            throw ("ready file belongs to pid $($info.pid), not $($script:startedPid)")
                        }
                        if ($info.version -eq $expectedVersion -and $info.url) {
                            try {
                                # P2-9：ready 文件里的 url 必须是回环地址才允许携带本机管理令牌 ——
                                # ready 文件内容可被同目录写入方操控；若 url 被改成任意远程地址，
                                # 令牌就会随健康检查发出去。非回环 → 不带令牌探测（必然 403、走回滚），绝不外发。
                                $readyUrlStr = [string]$info.url
                                $readyIsLoopback = $false
                                try { $readyIsLoopback = ([Uri]$readyUrlStr).IsLoopback } catch { }
                                $readyHeaders = $healthHeaders
                                if (-not $readyIsLoopback) { $readyHeaders = @{} }
                                $rj = Invoke-WebRequest -Uri ($readyUrlStr.TrimEnd('/') + '/api/health') -Headers $readyHeaders -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
                                $jj = $rj.Content | ConvertFrom-Json
                                # 同样核对进程号（新版本都会带 pid）：响应必须来自本次启动的进程，而不是同版本的其它实例；缺 pid 一律不认
                                if ([string]::IsNullOrWhiteSpace([string]$jj.pid) -or "$($jj.pid)" -ne "$($script:startedPid)") { throw 'health answered by another process' }
                                if ($jj.service -eq 'landoc' -and $jj.version -eq $expectedVersion) { $healthy = $true; break }
                            } catch { }
                        }
                    } catch { }
                }

                foreach ($p in $probePorts) {
                    foreach ($scheme in @('http','https')) {
                        try {
                            if ($scheme -eq 'https') {
                                [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
                            }
                            $resp = Invoke-WebRequest -Uri "$($scheme)://127.0.0.1:$($p)/api/health" -Headers $healthHeaders -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
                            if ($resp.StatusCode -ne 200) { continue }
                            $j = $resp.Content | ConvertFrom-Json
                            # 必须确认「响应确实来自本次启动的进程」：
                            # 只比 service+version 会被同版本的其它实例冒充（复审第八轮 #4）；
                            # 缺 pid 的响应（老版本库）一律不认，否则同版本老实例会替坏包「作证」（复审第十轮 C-3）。
                            if ($j.service -ne 'landoc' -or $j.version -ne $expectedVersion) { continue }
                            if (-not $j.pid -or "$($j.pid)" -ne "$($script:startedPid)") { continue }
                            $healthy = $true; break
                        } catch { }
                    }
                    if ($healthy) { break }
                }
                if ($healthy) { break }
            }

            if (-not $healthy) {
                Restore-Previous "新版本健康检查未通过（目标 $expectedVersion）"
            }

            Write-Log "Update verified healthy. Snapshot kept at $backup"
            # 安装版：把「应用和功能」里显示的版本号同步成新版本。放在健康检查通过之后——回滚了就不能改。
            # 这一步失败不影响更新结果，只记日志。
            try {
                $syncMsg = Sync-UninstallVersion -AppDir $appDir -Version $targetVersion -SubKey '{{InstallerUninstallSubKey}}'
                Write-Log $syncMsg
            } catch { Write-Log ("uninstall entry version not updated: " + $_.Exception.Message) }
            try { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue } catch {}
            # 复审第十轮 C-12：成功后只保留最近 1 个 backup 目录，更早的 backup-* 与已安装的 zip 一并清理
            try {
                $updatesRoot = Split-Path -Parent $backupFull
                $keptBackup = $backupFull.TrimEnd([char]92, [char]47)
                Get-ChildItem -LiteralPath $updatesRoot -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue | ForEach-Object {
                    $dirFull = [System.IO.Path]::GetFullPath($_.FullName).TrimEnd([char]92, [char]47)
                    if (-not [string]::Equals($dirFull, $keptBackup, [System.StringComparison]::OrdinalIgnoreCase)) {
                        Write-Log ("Removing old backup " + $dirFull)
                        try { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue } catch { }
                    }
                }
                if ($expectedSha) {
                    try { Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue } catch { }
                }
            } catch { }
            """;
    }
}
