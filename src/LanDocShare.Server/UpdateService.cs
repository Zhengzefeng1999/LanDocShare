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
                allowAutoRedirect: false, pinnedCertSha256: pinned);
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
        string? releaseSignature = null)
    {
        if (string.IsNullOrWhiteSpace(version)) return;
        var cfg = _getConfig();
        bool validManifest = !string.IsNullOrWhiteSpace(sha256) && size > 0 &&
                             VerifyAnySignature(cfg, version, sha256!, size, signature, releaseSignature);
        if (!validManifest) return;

        bool hasUpdate = SemVerHelper.Compare(version, AppConstants.Version) > 0;
        lock (_stateLock)
        {
            _status.LatestVersion = version.Trim();
            _status.HasUpdate = hasUpdate;
            _status.Sha256 = hasUpdate ? sha256! : "";
            _status.Size = hasUpdate ? size : 0;
            _status.Notes = hasUpdate && notes is not null ? [.. notes] : [];
            _status.CheckedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            _status.Error = "";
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
        string lastErr = "";
        foreach (var regUrl in candidates)
        {
            try
            {
                var manifest = await FetchManifestAsync(regUrl, ct);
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

                if (!VerifyAnySignature(cfg, manifest.Version, manifest.Sha256, manifest.Size, manifest.Signature, manifest.ReleaseSignature))
                {
                    lastErr = "登记中心更新清单签名校验失败";
                    continue;
                }

                bool hasUpdate = SemVerHelper.Compare(manifest.Version, AppConstants.Version) > 0;
                lock (_stateLock)
                {
                    _status.LatestVersion = manifest.Version;
                    _status.HasUpdate = hasUpdate;
                    _status.Notes = [.. manifest.Notes];
                    _status.Size = manifest.Size;
                    _status.Sha256 = manifest.Sha256;
                    _status.ReleasedAt = manifest.ReleasedAt;
                    _status.CheckedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    _status.Error = "";
                }
                return CurrentStatus;
            }
            catch (Exception ex)
            {
                lastErr = $"连接登记中心检查更新失败（{ex.Message}）";
            }
        }

        lock (_stateLock)
        {
            _status.CheckedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            _status.Error = lastErr;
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

            string? chosenHub = null;
            ReleaseManifestDto? manifest = null;
            string fetchErr = "";
            foreach (var regUrl in candidates)
            {
                try
                {
                    var m = await FetchManifestAsync(regUrl, ct);
                    if (m is not null && m.Available &&
                        VerifyAnySignature(cfg, m.Version, m.Sha256, m.Size, m.Signature, m.ReleaseSignature))
                    {
                        chosenHub = regUrl;
                        manifest = m;
                        break;
                    }
                }
                catch (Exception ex)
                {
                    fetchErr = ex.Message;
                }
            }

            if (manifest is null || chosenHub is null)
                return FailApply(string.IsNullOrWhiteSpace(fetchErr) ? "登记中心暂未提供通过签名校验的更新包。" : $"获取更新清单失败：{fetchErr}");

            if (SemVerHelper.Compare(manifest.Version, AppConstants.Version) <= 0)
                return FailApply($"当前已是最新版本 v{AppConstants.Version}，无需更新。");

            if (manifest.Size <= 0 || manifest.Size > MaxPackageBytes)
                return FailApply("更新包大小超出安全限制。");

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
                try { File.Delete(zipPath); } catch { }
                return FailApply("更新包 SHA-256 校验未通过，文件可能损坏或被篡改。");
            }

            // 校验 ZIP 结构：拒绝路径穿越并确认包含主程序 LanDocShare.exe
            bool hasExe = false;
            using (var za = ZipFile.OpenRead(zipPath))
            {
                foreach (var entry in za.Entries)
                {
                    var norm = entry.FullName.Replace('\\', '/');
                    if (norm.StartsWith('/') || norm.Contains(".."))
                        return FailApply("更新包存在非法相对路径，已拒绝安装。");
                    if (norm.Equals("LanDocShare.exe", StringComparison.OrdinalIgnoreCase))
                        hasExe = true;
                }
            }
            if (!hasExe)
                return FailApply("更新包中未包含 LanDocShare.exe 主程序。");

            var appDir = AppContext.BaseDirectory.TrimEnd('\\', '/');
            var exePath = Path.Combine(appDir, "LanDocShare.exe");
            if (!File.Exists(exePath))
                return FailApply("当前运行环境为开发/非标准安装目录，请直接下载新安装包手动解压覆盖。");

            var scriptPath = Path.Combine(updatesDir, "apply_update.ps1");
            var stagingDir = Path.Combine(updatesDir, $"staging-{safeVer}");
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
                targetVersion, probePorts);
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

    private (bool Ok, string Message) FailApply(string msg)
    {
        lock (_stateLock)
        {
            _status.Applying = false;
            _status.Error = msg;
        }
        return (false, msg);
    }

    private async Task<ReleaseManifestDto?> FetchManifestAsync(string regUrl, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{regUrl}/api/update");
        using var resp = await GetHttp().SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;
        var json = await resp.Content.ReadAsStringAsync(ct);
        return JsonSerializer.Deserialize<ReleaseManifestDto>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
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

    private static bool VerifyReleaseSignature(List<string> keys, string version, string sha256, long size, string signature)
    {
        foreach (var key in keys)
        {
            if (NodeIdentityStore.VerifyReleaseManifest(key, version, sha256, size, signature))
                return true;
        }
        return false;
    }

    private bool VerifyReleaseSignature(WorkspaceConfig cfg, string version, string sha256, long size, string signature)
        => VerifyReleaseSignature(ResolveTrustedReleaseKeys(cfg), version, sha256, size, signature);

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
        string? releaseSignature)
    {
        var releaseKeys = ResolveReleaseOnlyKeys(cfg);
        if (releaseKeys.Count > 0)
        {
            // 严格模式：只认发版签名
            return !string.IsNullOrWhiteSpace(releaseSignature) &&
                   VerifyReleaseSignature(releaseKeys, version, sha256, size, releaseSignature!);
        }

        // 兼容模式：老安装不认识发版密钥，继续用中心身份公钥
        return !string.IsNullOrWhiteSpace(identitySignature) &&
               VerifyReleaseSignature(ResolveTrustedReleaseKeys(cfg), version, sha256, size, identitySignature!);
    }

    /// <summary>只含发版公钥的信任集（不含中心身份公钥），用于「发版签名优先」判定。</summary>
    private List<string> ResolveReleaseOnlyKeys(WorkspaceConfig cfg)
    {
        var keys = new List<string>();
        void Add(string? pem)
        {
            var v = (pem ?? "").Trim();
            if (v.Length == 0) return;
            if (!keys.Contains(v, StringComparer.Ordinal)) keys.Add(v);
        }
        Add(cfg.Fence.PinnedReleasePublicKeyPem);
        Add(WorkspaceConfig.TryReadShippedReleasePublicKeyPem());
        return keys;
    }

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

    private static string BuildUpdaterScript(int pid, string zipPath, string stagingDir, string appDir, string exePath,
        string logPath, string backupDir, string targetVersion, IReadOnlyList<int> probePorts)
    {
        static string Esc(string s) => s.Replace("'", "''");
        var portsLiteral = "@(" + string.Join(",", probePorts.Distinct()) + ")";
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
            $targetPid = {{pid}}
            $zipPath = '{{Esc(zipPath)}}'
            $staging = '{{Esc(stagingDir)}}'
            $appDir = '{{Esc(appDir)}}'
            $exePath = '{{Esc(exePath)}}'
            $logPath = '{{Esc(logPath)}}'
            $targetVersion = '{{Esc(targetVersion)}}'
            $probePorts = {{portsLiteral}}

            # 日志是尽力记录：写不进去绝不能打断升级/回滚（复审第七轮 #1）。
            # 原实现受全局 ErrorActionPreference='Stop' 约束，日志目录不可写就会让脚本当场终止，
            # 出现「文件已覆盖但新旧程序都没起来、也没回滚」的最坏情况。
            function Write-Log($msg) {
                try {
                    Add-Content -Path $logPath -Value ("[" + (Get-Date -Format "yyyy-MM-dd HH:mm:ss") + "] " + $msg) -Encoding UTF8 -ErrorAction SilentlyContinue
                } catch { }
            }

            Write-Log "Waiting for PID $targetPid to exit..."
            for ($i = 0; $i -lt 60; $i++) {
                $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
                if (-not $proc) { break }
                Start-Sleep -Milliseconds 500
            }
            $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
            if ($proc) {
                try { Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue } catch {}
                Start-Sleep -Seconds 1
            }

            # 统一恢复出口：无论解包/复制/启动在哪一步失败，都回到旧版本
            $backup = '{{Esc(backupDir)}}'
            $script:startedPid = 0
            function Restore-Previous([string]$reason) {
                Write-Log ("ROLLBACK: " + $reason)
                # 只停「本次启动的那个进程」，不能按进程名全杀 ——
                # 同机可能还跑着独立登记中心实例（复审第六轮 #1）。
                if ($script:startedPid -gt 0) {
                    try { Stop-Process -Id $script:startedPid -Force -ErrorAction SilentlyContinue } catch {}
                }
                Start-Sleep -Seconds 2
                if (Test-Path $backup) {
                    try {
                        # 先删掉「备份里没有、但升级新增」的文件，避免新旧混装
                        $backupNames = @{}
                        Get-ChildItem -LiteralPath $backup -Recurse -File -ErrorAction SilentlyContinue |
                            ForEach-Object { $backupNames[$_.FullName.Substring($backup.Length).TrimStart([char]92)] = $true }
                        Get-ChildItem -LiteralPath $appDir -Recurse -File -ErrorAction SilentlyContinue |
                            ForEach-Object {
                                $rel = $_.FullName.Substring($appDir.Length).TrimStart([char]92)
                                if (-not $backupNames.ContainsKey($rel)) {
                                    try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } catch { }
                                }
                            }
                        Copy-Item -Path (Join-Path $backup '*') -Destination $appDir -Recurse -Force
                        Write-Log "Rollback done."
                    } catch {
                        Write-Log ("Rollback failed: " + $_.Exception.Message)
                    }
                } else {
                    Write-Log "No backup available, cannot rollback."
                }
                # 回滚后清理暂存目录：否则坏包回滚会在 updates 下留一份 14MB 残留（端到端测试发现）
                try { if (Test-Path $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
                try { Start-Process -FilePath $exePath -WorkingDirectory $appDir } catch { }
                exit 1
            }

            try {
                if (Test-Path $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
                Expand-Archive -LiteralPath $zipPath -DestinationPath $staging -Force
            } catch {
                Restore-Previous ("解包失败: " + $_.Exception.Message)
            }
            if (-not (Test-Path (Join-Path $staging 'LanDocShare.exe'))) {
                Restore-Previous "解包结果缺少 LanDocShare.exe"
            }

            # 先整体快照当前版本，失败可回滚
            # 复审第六轮 #1：目录创建也算在「可能失败且此时原进程已退出」的范围内，
            # 必须进 try，否则异常会让脚本原地终止、旧版再也不被拉起。
            try {
                if (Test-Path $backup) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction Stop }
                New-Item -ItemType Directory -Force -Path $backup -ErrorAction Stop | Out-Null
                Copy-Item -Path (Join-Path $appDir '*') -Destination $backup -Recurse -Force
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
                    Copy-Item -Path (Join-Path $staging '*') -Destination $appDir -Recurse -Force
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

            Write-Log "Files copied. Starting new version for health check..."
            # 关键顺序（复审第六轮 #1）：必须在 Start-Process 之前清理旧的就绪标记。
            # 原实现先启动、后清理，若新进程启动很快、已经写好标记（而端口又不在候选列表里），
            # 就会被这里的 Remove-Item 删掉，健康检查永远读不到 → 健康的新版本被回滚。
            $readyFile = Join-Path $appDir '.landoc-ready'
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

                if (Test-Path $readyFile) {
                    try {
                        # 只认本次启动之后写的标记，避免读到上一次的残留
                        if ((Get-Item -LiteralPath $readyFile).LastWriteTime -lt $launchAt.AddSeconds(-2)) { throw 'stale ready file' }
                        $info = Get-Content -LiteralPath $readyFile -Raw | ConvertFrom-Json
                        # 必须来自本次启动的进程（PID 相符），避免读到上一次的残留
                        if ($script:startedPid -gt 0 -and $info.pid -and "$($info.pid)" -ne "$($script:startedPid)") {
                            throw ("ready file belongs to pid $($info.pid), not $($script:startedPid)")
                        }
                        if ($info.version -eq $expectedVersion -and $info.url) {
                            try {
                                $rj = Invoke-WebRequest -Uri ($info.url.TrimEnd('/') + '/api/health') -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
                                $jj = $rj.Content | ConvertFrom-Json
                                if ($jj.service -eq 'landoc' -and $jj.version -eq $expectedVersion) { $healthy = $true; break }
                            } catch { }
                        }
                    } catch { }
                }

                foreach ($p in $probePorts) {
                    foreach ($scheme in @('http','https')) {
                        try {
                            if ($scheme -eq 'https') {
                                # PS 5.1 没有 -SkipCertificateCheck，本机回环用委托放行
                                [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
                                [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
                            }
                            $resp = Invoke-WebRequest -Uri "$($scheme)://127.0.0.1:$($p)/api/health" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
                            if ($resp.StatusCode -ne 200) { continue }
                            $j = $resp.Content | ConvertFrom-Json
                            # 必须确认「响应确实来自本次启动的进程」：
                            # 只比 service+version 会被同版本的其它实例冒充（复审第八轮 #4）。
                            if ($j.service -ne 'landoc' -or $j.version -ne $expectedVersion) { continue }
                            if ($j.pid -and "$($j.pid)" -ne "$($script:startedPid)") { continue }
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
            try { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue } catch {}
            """;
    }
}
