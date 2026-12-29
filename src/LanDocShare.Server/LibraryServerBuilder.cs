using System.Collections.Concurrent;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Converters;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;

namespace LanDocShare.Server;

public static class LibraryServerBuilder
{
    private const string BrowserTokenCookieName = "__Host-landoc_peer_token";
    private const string HttpBrowserTokenCookieName = "landoc_peer_token";

    /// <summary>复审第十轮 F-1：API JSON 与静态文件/SPA 统一的安全响应头（前端产物兼容性由 web 分支核对）。</summary>
    /// <remarks>
    /// P2-10：connect-src 从 `'self' http: https:` 收紧为 `'self'`。
    /// 工作台的请求全是同源 /api/*；放开 http:/https: 等于「一旦页面被注入脚本，
    /// 就能把检索词与令牌 POST 到外网任意域名」。
    /// </remarks>
    internal const string SecurityCsp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
                                      "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; " +
                                      "base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

    internal const int MaxAdminTokenLength = 64;
    internal const int MaxClaimedNameLength = 64;

    // 复审第十轮 T3（B-3）：拒绝/限流审计按 IP 聚合，同一 IP 每分钟最多落 1 条；字典有界。
    private const int DeniedAuditWindowMs = 60_000;
    private const int MaxDeniedAuditBuckets = 4096;
    private static readonly ConcurrentDictionary<string, (int Count, long FirstTick)> DeniedAuditBuckets = new();

    /// <summary>open-local 允许打开的文档扩展名（复审第十轮 T4 / B-4）。</summary>
    internal static readonly HashSet<string> OpenableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".ppt", ".pptx", ".wps", ".dps", ".md", ".txt", ".xls", ".xlsx", ".et"
    };

    public static WebApplication BuildLibraryWebApp(LanDocRuntimeHost host, int port)
    {
        var webRoot = ResolveWwwRoot();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            WebRootPath = webRoot
        });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            if (host.ShareCertificate is { } certificate)
            {
                k.ListenAnyIP(port, endpoint => endpoint.UseHttps(certificate));
                k.Listen(System.Net.IPAddress.Loopback, host.LocalListeningPort);
            }
            else
            {
                k.ListenAnyIP(port);
            }
        });

        var app = builder.Build();
        var rateLimiter = new SlidingWindowRateLimiter(90, 60);

        app.Use(async (ctx, next) =>
        {
            // 复审第十轮 F-1：全站安全响应头（API JSON 与静态文件/SPA 都经这里）
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["Cache-Control"] = "no-store";
            ctx.Response.Headers["Content-Security-Policy"] = SecurityCsp;
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";

            // 复审第十轮 T1（B-1 / E-1）DNS Rebinding 防线一：Host 只认 IP 字面量或 localhost（端口不校验）
            if (!IsAllowedRequestHost(ctx.Request.Host.Host))
            {
                ctx.Response.StatusCode = 403;
                await ctx.Response.WriteAsJsonAsync(new { error = "host not allowed" });
                return;
            }
            // 防线二：回环来源带 Origin 时，Origin 的 host 必须是回环（WebView2 工作台与同源页面不受影响）
            var remoteIp = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "");
            if (NetworkUtils.IsLoopback(remoteIp) && !IsAllowedLoopbackOrigin(ctx.Request.Headers.Origin.ToString()))
            {
                ctx.Response.StatusCode = 403;
                await ctx.Response.WriteAsJsonAsync(new { error = "origin not allowed" });
                return;
            }
            await next();
        });

        if (Directory.Exists(webRoot))
        {
            var provider = new PhysicalFileProvider(webRoot);
            app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = provider });
            app.UseStaticFiles(new StaticFileOptions { FileProvider = provider });
        }

        // ---------------- 辅助鉴权 ----------------
        var readableLibrariesKey = new object();

        async Task<(bool Allowed, AuthDecision Decision, string ClientIp, Dictionary<string, string> Query)> CheckReadAccessAsync(HttpContext ctx)
        {
            var clientIp = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "");
            var query = NetworkUtils.ParseQueryCompat(ctx.Request.QueryString.Value);
            var claimedName = query.GetValueOrDefault("name", "");
            // 复审第十轮 T3（B-3）：匿名自报的 name 截断，绝不原样进审计
            if (claimedName.Length > MaxClaimedNameLength) claimedName = claimedName[..MaxClaimedNameLength];

            if (!rateLimiter.Allow(clientIp))
            {
                RecordDenied(clientIp, "-", ctx.Request.Path, 429, host, SearchRequestId(ctx), "rate_limited");
                return (false, new AuthDecision(false, 429, "rate limit exceeded", "-", false, "Denied"), clientIp, query);
            }

            var hdrDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in ctx.Request.Headers)
                hdrDict[h.Key] = h.Value.ToString();

            var cookieToken = ctx.Request.IsHttps
                ? ctx.Request.Cookies[BrowserTokenCookieName]
                : (!host.ShareUsesHttps && host.Config.AllowIntranetHttpPairing ? ctx.Request.Cookies[HttpBrowserTokenCookieName] : null);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;

            // 复审第十轮 T1：回环来源要当 Owner 必须带本机管理令牌（PeerAuthService 据此判定）；非回环一律传 null
            var localAdminToken = GetLocalAdminToken(ctx);
            AuthDecision Authorize(LibraryProfile? profile, bool replayGuard = true) => host.Auth.Authorize(
                clientIp, ctx.Request.Method, pathAndQuery, claimedName,
                NetworkUtils.IsLoopback(clientIp) ? localAdminToken : null, hdrDict, cookieToken, profile, replayGuard);

            (AuthDecision Decision, List<(LibraryProfile Profile, LibraryIndex Index)> Libraries) EvaluateAll()
            {
                var baseDec = Authorize(null);
                // v1.3.1 P1-1：基座已用消耗型鉴权（v2 设备签名 / 中心委托）证明身份 → 每库复授权不再重复消耗
                // (设备, nonce)，否则多库节点只见第一座库、中心委托直接误判重放。签名验证每次都完整执行；
                // 换一条请求的重放仍被基座调用拦住。
                bool identityEstablished = baseDec.Allowed && baseDec.AuthMethod is "DeptDeviceKey" or "HubDelegated";
                AuthDecision? libraryDenial = null;
                var libs = new List<(LibraryProfile Profile, LibraryIndex Index)>();
                var isAdminOwner = host.IsCurrentUserAdmin;
                var sessionMissing = host.RequiresAccountLogin;
                foreach (var (profile, index, _) in host.Coordinator.GetAllLibraryStates())
                {
                    var libraryDecision = baseDec.IsOwner ? baseDec : Authorize(profile, replayGuard: !identityEstablished);
                    if (!libraryDecision.Allowed)
                    {
                        if (profile.Enabled && PeerAuthService.GetEffectiveScope(host.Config, profile, isAdminOwner, isAdminOwner, sessionMissing) != ShareScope.LocalOnly)
                            libraryDenial ??= libraryDecision;
                        continue;
                    }
                    libs.Add((profile, index));
                    if (!baseDec.Allowed || baseDec.AuthMethod == "LanOpen") baseDec = libraryDecision;
                }
                if (!baseDec.IsOwner && baseDec.Allowed && libs.Count == 0 && host.Config.Libraries.Count > 0)
                    baseDec = libraryDenial ?? new AuthDecision(false, 403, "local only", claimedName, false, "Denied");
                return (baseDec, libs);
            }

            var (decision, libraries) = EvaluateAll();

            // 复审第十轮 T1 纵深：回环来源即使被判为 Owner，也必须持有正确令牌，否则按匿名处理（403）。
            // 正常情况下 PeerAuthService.Authorize 已按令牌判定；这里保证「本文件单独合并」时不变量同样成立。
            if (decision.IsOwner && NetworkUtils.IsLoopback(clientIp) &&
                !IsCorrectAdminToken(localAdminToken, host.Identity.LocalAdminToken))
            {
                decision = new AuthDecision(false, 403, "local request requires admin token", "-", false, "Denied");
                libraries = [];
            }

            // 部门共享按需即时同步兜底：若遇到未命中的 10.91 内网成员（例如新入部同事刚加入），先轻量向中心拉一次最新部门名单再复核一次
            if (!decision.Allowed &&
                decision.HttpStatus == 401 &&
                !NetworkUtils.IsLoopback(clientIp) &&
                host.Fence.Current.IsAllowedToShare &&
                NetworkUtils.IpMatchesCidrs(clientIp, host.Config.Fence.AllowedIntranetCidrs) &&
                !NetworkUtils.IpMatchesCidrs(clientIp, host.Config.Fence.DeniedCidrs) &&
                HasAnyDepartmentLibrary(host))
            {
                if (await host.SyncDepartmentRosterAsync(force: false, ctx.RequestAborted))
                    (decision, libraries) = EvaluateAll();
            }

            ctx.Items[readableLibrariesKey] = libraries;

            if (!decision.Allowed)
                RecordDenied(clientIp, SanitizeDeniedName(decision.AuditName, claimedName), ctx.Request.Path, decision.HttpStatus, host, SearchRequestId(ctx), decision.Reason);

            // v1.3.5：只有「放行 + 中心签名委托带了合法查询人 IP」才把审计/查看者 IP 换成真实查询人。
            // 上面所有安全判断（限流 / 鉴权 / 回环绕令牌 / 网段）用的全是真实 TCP clientIp，不受这个值影响；
            // 这里只决定「写进访问流水与 viewerIp 的来源 IP」。
            var auditIp = decision.Allowed && !string.IsNullOrWhiteSpace(decision.AuditIp) ? decision.AuditIp! : clientIp;

            return (decision.Allowed, decision, auditIp, query);
        }

        bool IsLocalOwnerAdmin(HttpContext ctx)
        {
            var ip = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "");
            if (!NetworkUtils.IsLoopback(ip)) return false;
            return IsCorrectAdminToken(GetLocalAdminToken(ctx), host.Identity.LocalAdminToken);
        }

        List<(LibraryProfile Profile, LibraryIndex Index)> GetAuthorizedLocalLibraries(HttpContext ctx, string? requestedLibId = null)
        {
            if (ctx.Items[readableLibrariesKey] is not List<(LibraryProfile Profile, LibraryIndex Index)> libraries)
                return [];
            if (string.IsNullOrWhiteSpace(requestedLibId)) return libraries;
            var exact = libraries.FirstOrDefault(l => l.Profile.Id.Equals(requestedLibId, StringComparison.OrdinalIgnoreCase));
            if (exact.Index is not null) return [exact];
            // P1-9b：跨端点名「库主姓名」→ 返回本机全部已授权共享库。
            // 以前库名 ≠ 库主名（如「部门资料库」）时，同事拿库主姓名点名会得到空集合，
            // 检索静默落空、审计也记不上「点名我的库」。
            var wanted = requestedLibId.Trim();
            if (!string.IsNullOrWhiteSpace(host.Config.OwnerName) &&
                host.Config.OwnerName.Trim().Equals(wanted, StringComparison.OrdinalIgnoreCase))
                return libraries;
            return libraries.Where(l => l.Profile.Name.Equals(wanted, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        DiscoveredLibraryDto GetCurrentNode(HttpContext ctx, bool isOwner)
        {
            var libraries = GetAuthorizedLocalLibraries(ctx);
            var name = libraries.FirstOrDefault().Profile?.Name ?? $"{host.Config.OwnerName}的资料库";
            return host.Federation.GetCurrentNode(isOwner, name, libraries.Sum(l => l.Index.Stats(includeWithdrawn: false)));
        }

        // =========================================================================
        // 1. 100% 向下兼容 v0.2.x 的只读检索接口（严格安全死线：仅返回命中片段与表格）
        //
        // 【第二批 P1-9 目录分层】dec.IsOwner || dec.IsAdmin = 可看完整相对路径与目录树；
        // 普通成员（查同事库）= 路径只给纯文件名 + 不透明 doc_ref，且忽略 dir= 过滤。
        // =========================================================================

        /// <summary>普通成员不可用目录树/目录平铺（返回 403）。</summary>
        static IResult DirectoryBrowsingForbidden() =>
            Results.Json(new { error = "普通成员仅支持关键词检索，不开放同事目录树浏览" }, statusCode: 403);

        app.MapGet("/api/info", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, _) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            host.Coordinator.GetPrimaryOrById()?.RecordAudit(ip, dec.AuditName, "/api/info", 200);
            return Results.Json(new
            {
                service = "landoc",
                status = "online",
                version = AppConstants.Version,
                note = "个人知识库内网共享服务：严格只提供关键词检索命中片段与文档内嵌表格，绝不开放原文查看或下载。"
            });
        });

        app.MapGet("/api/health", async (HttpContext ctx) =>
        {
            // 本机回环、没带令牌的请求（更新脚本的健康检查就是这样的）：直接给「活着 + 版本 + 进程号」，
            // 不进鉴权判定——否则每次升级都会在审计里留下一条误导人的 403「拒绝」记录（2026-12-01 审查 L3）。
            var loopIp = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "");
            if (NetworkUtils.IsLoopback(loopIp) && string.IsNullOrEmpty(GetLocalAdminToken(ctx)))
                return Results.Json(new { status = "online", service = "landoc", version = AppConstants.Version, pid = Environment.ProcessId });
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok)
            {
                // 本机回环、没带管理令牌：只回「活着 + 版本 + 进程号」，不带任何库信息。
                // 这是更新脚本的健康检查（它从本机、不带令牌来问）。2026-11-30 实测：第十轮 P0-5 把这里一并拦成 403，
                // 导致新版本启动成功却被判「不健康」而回滚（41.41 上连回滚 5 次）。
                // doc_count 等仍然只给带令牌的库主，加固面不变。
                if (NetworkUtils.IsLoopback(ip))
                    return Results.Json(new { status = "online", service = "landoc", version = AppConstants.Version, pid = Environment.ProcessId });
                return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            }
            var libs = GetAuthorizedLocalLibraries(ctx, q.GetValueOrDefault("lib", ""));
            int total = libs.Sum(x => x.Index.Stats(includeWithdrawn: dec.IsOwner));
            var primary = libs.FirstOrDefault().Index;
            // v1.3.9：中心周期性反向探活携带 probe=1，不写入普通访问审计流水避免刷屏
            bool isProbe = q.GetValueOrDefault("probe", "").Trim() == "1";
            if (!isProbe)
                primary?.RecordAudit(ip, dec.AuditName, "/api/health", 200, count: total);
            return Results.Json(new
            {
                status = "online",
                service = "landoc",
                version = AppConstants.Version,
                pid = Environment.ProcessId,   // 复审第十轮 T6（C-3）：更新脚本兜底健康检查据此确认「响应来自本次启动的进程」
                doc_count = total,
                name = libs.FirstOrDefault().Profile?.Name ?? $"{host.Config.OwnerName}的资料库",
                last_scan = primary?.GetMeta("last_scan", "") ?? ""
            });
        });

        app.MapGet("/api/meta", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var libs = GetAuthorizedLocalLibraries(ctx, q.GetValueOrDefault("lib", ""));
            int total = libs.Sum(x => x.Index.Stats(includeWithdrawn: dec.IsOwner));
            libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/meta", 200);
            return Results.Json(new
            {
                name = libs.FirstOrDefault().Profile?.Name ?? $"{host.Config.OwnerName}的资料库",
                owner = host.Config.OwnerName,
                service = "landoc",
                version = AppConstants.Version,
                doc_count = total,
                allow_cidrs = host.Config.Fence.AllowedIntranetCidrs,
                deny_cidrs = host.Config.Fence.DeniedCidrs,
                name_required = false,
                port = host.ListeningPort,
                libraries = libs.Select(l => new { id = l.Profile.Id, name = l.Profile.Name, count = l.Index.Stats(dec.IsOwner) })
            });
        });

        app.MapGet("/api/stats", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var libs = GetAuthorizedLocalLibraries(ctx, q.GetValueOrDefault("lib", ""));
            int total = libs.Sum(x => x.Index.Stats(includeWithdrawn: dec.IsOwner));
            libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/stats", 200, count: total);
            return Results.Json(new { total, service = "landoc", version = AppConstants.Version });
        });

        app.MapGet("/api/search", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);

            var queryText = q.GetValueOrDefault("q", "").Trim();
            if (queryText.Length > 200) queryText = queryText[..200];
            if (string.IsNullOrEmpty(queryText))
                return Results.Json(new { error = "q required" }, statusCode: 400);

            int limit = int.TryParse(q.GetValueOrDefault("limit", "20"), out var lim)
                ? Math.Clamp(lim, 1, AppConstants.MaxSearchLimit)
                : 20;
            var dirFilter = q.GetValueOrDefault("dir", "");
            var libFilter = q.GetValueOrDefault("lib", "");
            var strictParam = q.GetValueOrDefault("strict", "").Trim();
            bool strictAnd = strictParam is "1" or "true" or "yes";
            // v1.3.2 #2：field=all|title（默认 all）——「仅标题」模式绝不扫路径与正文。
            var fieldMode = LibraryIndex.NormalizeSearchField(q.GetValueOrDefault("field", ""));
            // 第二批 P1-9：普通成员（非本人、非管理员）查同事库 → 忽略 dir=，路径只给纯文件名
            bool fullPaths = dec.IsOwner || dec.IsAdmin;
            if (!fullPaths) dirFilter = "";
            var searchSw = System.Diagnostics.Stopwatch.StartNew();

            var libs = GetAuthorizedLocalLibraries(ctx, libFilter);
            bool multiLibPrefix = libs.Count > 1 && string.IsNullOrEmpty(libFilter);

            var combined = new List<object>();
            var scoredRows = new List<(double Score, object Payload)>();
            bool anyFallback = false;

            foreach (var (prof, idx) in libs)
            {
                string subDir = dirFilter;
                if (multiLibPrefix && !string.IsNullOrEmpty(dirFilter))
                {
                    var parts = dirFilter.Trim('/').Split('/', 2);
                    if (!parts[0].Equals(prof.Name, StringComparison.OrdinalIgnoreCase) &&
                        !parts[0].Equals(prof.Id, StringComparison.OrdinalIgnoreCase))
                        continue;
                    subDir = parts.Length > 1 ? parts[1] : "";
                }

                var (rows, fellBack) = idx.Search(queryText, subDir, limit, includeWithdrawn: dec.IsOwner, extFilter: q.GetValueOrDefault("ext", ""), strictAnd: strictAnd, field: fieldMode, ct: ctx.RequestAborted);
                if (fellBack) anyFallback = true;

                foreach (var r in rows)
                {
                    var outPath = multiLibPrefix ? $"{prof.Name}/{r.Path}" : r.Path;
                    // P1-3：doc_ref 用本库独立密钥的 HMAC 计算 —— 同一节点上多座库里的同路径文档不再拿到同一个句柄
                    var docRef = idx.MakeDocRef(r.Path);
                    if (!fullPaths)
                    {
                        // 普通成员：不暴露任何子目录名，同名文件靠 doc_ref 区分
                        scoredRows.Add((r.Score, new
                        {
                            path = PeerAuthService.PureFileName(r.Path),
                            raw_path = PeerAuthService.PureFileName(r.Path),
                            doc_ref = docRef,
                            lib_id = prof.Id,
                            lib_name = prof.Name,
                            title = r.Title,
                            ext = r.Ext,
                            score = r.Score,
                            snippet = r.Snippet,
                            snippets = r.Snippets,
                            table_count = r.TableCount,
                            withdrawn = r.Withdrawn
                        }));
                        continue;
                    }
                    scoredRows.Add((r.Score, new
                    {
                        path = outPath,
                        raw_path = r.Path,
                        doc_ref = docRef,
                        lib_id = prof.Id,
                        lib_name = prof.Name,
                        title = r.Title,
                        ext = r.Ext,
                        score = r.Score,
                        snippet = r.Snippet,
                        snippets = r.Snippets,
                        table_count = r.TableCount,
                        withdrawn = r.Withdrawn
                    }));
                }
            }

            foreach (var item in scoredRows.OrderBy(x => x.Score).Take(limit))
                combined.Add(item.Payload);

            searchSw.Stop();
            double elapsedMs = Math.Round(searchSw.Elapsed.TotalMilliseconds, 1);
            libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/search", 200, queryText, dirFilter, combined.Count, anyFallback, libFilter, elapsedMs, requestId: SearchRequestId(ctx));
            return Results.Json(new
            {
                query = queryText,
                count = combined.Count,
                fallback = anyFallback,
                // v1.3.2 #2：声明本节点支持仅标题检索（旧节点无此字段 → 联合检索侧据此做客户端标题过滤）
                field = fieldMode,
                title_mode_supported = true,
                // 普通成员拿到的是「只给文件名 + doc_ref」的受限视图，前端据此调整展示口径
                path_mode = fullPaths ? "full" : "filename",
                results = combined
            });
        });

        app.MapGet("/api/tree", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            // 第二批 P1-9：普通成员（非本人、非管理员）不开放同事目录树
            if (!dec.IsOwner && !dec.IsAdmin) return DirectoryBrowsingForbidden();
            var path = q.GetValueOrDefault("path", "").Trim('/');
            var libFilter = q.GetValueOrDefault("lib", "");
            var libs = GetAuthorizedLocalLibraries(ctx, libFilter);

            if (libs.Count > 1 && string.IsNullOrEmpty(libFilter))
            {
                if (string.IsNullOrEmpty(path))
                {
                    var topNodes = libs.Select(l => new TreeNodeDto(l.Profile.Name, l.Index.Stats(dec.IsOwner), l.Profile.Name)).ToList();
                    return Results.Json(new { path = "", children = topNodes.Select(n => new { name = n.Name, count = n.Count, path = n.Path }) });
                }
                var segs = path.Split('/', 2);
                var matchedLib = libs.FirstOrDefault(l => l.Profile.Name.Equals(segs[0], StringComparison.OrdinalIgnoreCase));
                if (matchedLib.Index is null)
                    return Results.Json(new { path, children = Array.Empty<object>() });
                var sub = segs.Length > 1 ? segs[1] : "";
                var nodes = matchedLib.Index.GetTree(sub, dec.IsOwner)
                    .Select(n => new { name = n.Name, count = n.Count, path = $"{matchedLib.Profile.Name}/{n.Path}" });
                return Results.Json(new { path, children = nodes });
            }

            var single = libs.FirstOrDefault().Index;
            var children = single?.GetTree(path, dec.IsOwner) ?? [];
            single?.RecordAudit(ip, dec.AuditName, "/api/tree", 200, count: children.Count);
            return Results.Json(new
            {
                path,
                children = children.Select(n => new { name = n.Name, count = n.Count, path = n.Path })
            });
        });

        app.MapGet("/api/list", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            // 第二批 P1-9：普通成员（非本人、非管理员）不开放同事目录平铺
            if (!dec.IsOwner && !dec.IsAdmin) return DirectoryBrowsingForbidden();
            var path = q.GetValueOrDefault("path", "").Trim('/');
            var libFilter = q.GetValueOrDefault("lib", "");
            var libs = GetAuthorizedLocalLibraries(ctx, libFilter);

            if (libs.Count > 1 && string.IsNullOrEmpty(libFilter))
            {
                if (string.IsNullOrEmpty(path))
                {
                    var topDirs = libs.Select(l => new { name = l.Profile.Name, count = l.Index.Stats(dec.IsOwner), path = l.Profile.Name });
                    return Results.Json(new { path = "", count = 0, files = Array.Empty<object>(), dirs = topDirs });
                }
                var segs = path.Split('/', 2);
                var matchedLib = libs.FirstOrDefault(l => l.Profile.Name.Equals(segs[0], StringComparison.OrdinalIgnoreCase));
                if (matchedLib.Index is null)
                    return Results.Json(new { path, count = 0, files = Array.Empty<object>(), dirs = Array.Empty<object>() });
                var sub = segs.Length > 1 ? segs[1] : "";
                var files = matchedLib.Index.ListDirectory(sub, AppConstants.MaxListLimit, dec.IsOwner)
                    .Select(f => new { path = $"{matchedLib.Profile.Name}/{f.Path}", raw_path = f.Path, lib_id = matchedLib.Profile.Id, title = f.Title, ext = f.Ext, size = f.Size, table_count = f.TableCount, withdrawn = f.Withdrawn }).ToList();
                var dirs = matchedLib.Index.GetTree(sub, dec.IsOwner)
                    .Select(d => new { name = d.Name, count = d.Count, path = $"{matchedLib.Profile.Name}/{d.Path}" }).ToList();
                return Results.Json(new { path, count = files.Count, files, dirs });
            }

            var (profile, idx) = libs.FirstOrDefault();
            var fileRows = idx?.ListDirectory(path, AppConstants.MaxListLimit, dec.IsOwner) ?? [];
            var dirRows = idx?.GetTree(path, dec.IsOwner) ?? [];
            idx?.RecordAudit(ip, dec.AuditName, "/api/list", 200, count: fileRows.Count);
            return Results.Json(new
            {
                path,
                count = fileRows.Count,
                files = fileRows.Select(f => new { path = f.Path, raw_path = f.Path, lib_id = profile.Id, title = f.Title, ext = f.Ext, size = f.Size, table_count = f.TableCount, withdrawn = f.Withdrawn }),
                dirs = dirRows.Select(d => new { name = d.Name, count = d.Count, path = d.Path })
            });
        });

        app.MapGet("/api/recent", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            // 「最近入库」本质上是目录平铺的另一种形态，普通成员同样不开放（第二批 P1-9）
            if (!dec.IsOwner && !dec.IsAdmin) return DirectoryBrowsingForbidden();
            int limit = int.TryParse(q.GetValueOrDefault("limit", "50"), out var lim) ? Math.Clamp(lim, 1, 100) : 50;
            var libFilter = q.GetValueOrDefault("lib", "");
            var libs = GetAuthorizedLocalLibraries(ctx, libFilter);
            bool multi = libs.Count > 1 && string.IsNullOrEmpty(libFilter);

            var files = new List<(string SortKey, long Seq, object Row)>();
            long seq = 0;
            foreach (var (prof, idx) in libs)
            {
                foreach (var f in idx.GetRecent(limit, dec.IsOwner))
                {
                    // P3-9：多库合并必须按「入库时间倒序」重排，否则只是把第一座库的 limit 条排在前面，
                    // 后面库更晚入库的文档永远进不了第一页。无 indexed_at 的老库（null）按空串处理，自然沉底。
                    var row = new
                    {
                        path = multi ? $"{prof.Name}/{f.Path}" : f.Path,
                        raw_path = f.Path,
                        lib_id = prof.Id,
                        lib_name = prof.Name,
                        title = f.Title,
                        ext = f.Ext,
                        size = f.Size,
                        table_count = f.TableCount,
                        withdrawn = f.Withdrawn
                    };
                    files.Add((f.IndexedAt ?? "", seq++, row));
                }
            }
            var capped = files
                .OrderByDescending(x => x.SortKey, StringComparer.Ordinal)
                .ThenBy(x => x.Seq)
                .Take(limit)
                .Select(x => x.Row)
                .ToList();
            libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/recent", 200, count: capped.Count);
            return Results.Json(new { count = capped.Count, files = capped });
        });

        app.MapGet("/api/tables", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            // 第二批 P1-9：支持 doc_ref=（不透明句柄，普通成员唯一路径）+ 兼容 path=（本人/管理员/老客户端）
            var docRef = q.GetValueOrDefault("doc_ref", "").Trim();
            var reqPath = q.GetValueOrDefault("path", "").Trim();
            if (string.IsNullOrEmpty(reqPath) && string.IsNullOrEmpty(docRef))
                return Results.Json(new { error = "path or doc_ref required" }, statusCode: 400);

            var libFilter = q.GetValueOrDefault("lib", "").Trim();
            var libs = GetAuthorizedLocalLibraries(ctx, libFilter);
            bool fullPaths = dec.IsOwner || dec.IsAdmin;

            if (!string.IsNullOrEmpty(docRef))
            {
                // 句柄优先：只有本库能反查，反查不到不计入命中；P1-3 后多库同句柄歧义几乎不可能（每库独立密钥），
                // 但万一发生（HMAC 前缀碰撞/旧数据残留）绝不静默返回第一座库的表格，而是明确 409 让调用方带 &lib= 消歧。
                var (resolved, byIndex, refMatches) = ResolveDocRefToPath(libs, docRef);
                if (resolved is null)
                {
                    libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/tables", 404);
                    return Results.Json(new { error = "document not in this library" }, statusCode: 404);
                }
                if (refMatches > 1 && string.IsNullOrEmpty(libFilter))
                {
                    libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/tables", 409);
                    return Results.Json(new { error = "doc_ref 在多座库同时命中（歧义）：请带 &lib=<库 id 或库名> 指定库" }, statusCode: 409);
                }
                var foundRef = byIndex!.ExtractTables(resolved, includeWithdrawn: dec.IsOwner);
                if (foundRef is null)
                {
                    byIndex.RecordAudit(ip, dec.AuditName, "/api/tables", 404);
                    return Results.Json(new { error = "document not in this library" }, statusCode: 404);
                }
                byIndex.RecordAudit(ip, dec.AuditName, "/api/tables", 200, count: foundRef.Count);
                return Results.Json(new
                {
                    doc_ref = docRef.ToLowerInvariant(),
                    path = fullPaths ? resolved : PeerAuthService.PureFileName(resolved),
                    count = foundRef.Count,
                    tables = foundRef.Select(t => new
                    {
                        index = t.Index,
                        kind = t.Kind,
                        context = t.Context,
                        markdown = t.Markdown,
                        truncated = t.Truncated
                    })
                });
            }

            // P2-3：普通成员禁止含路径分隔符的 path= —— 同事目录名的 200/404 差异是目录名枚举预言机，直接 403。
            if (!fullPaths && (reqPath.Contains('/') || reqPath.Contains('\\')))
            {
                libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/tables", 403);
                return Results.Json(new { error = "普通成员仅支持纯文件名或 doc_ref 取表，不开放目录路径" }, statusCode: 403);
            }

            var (found, hitIdx, resolvedRel) = FindTables(libs, reqPath, dec.IsOwner, dec.IsAdmin, legacyPath: libFilter.Length == 0);

            if (found is null)
            {
                libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/tables", 404);
                return Results.Json(new { error = "document not in this library" }, statusCode: 404);
            }

            hitIdx?.RecordAudit(ip, dec.AuditName, "/api/tables", 200, count: found.Count);
            return Results.Json(new
            {
                // P2-3：doc_ref 用实际命中库的独立密钥按「解析出的真实库内路径」计算，
                // 不再拿入参纯文件名算假句柄（同一节点多库同名时假句柄会取错库）。
                // path 回显保持旧契约：普通成员只回他请求的纯文件名（老客户端兼容），本人/管理员回解析出的完整路径
                doc_ref = hitIdx is not null && !string.IsNullOrEmpty(resolvedRel) ? hitIdx.MakeDocRef(resolvedRel) : "",
                path = fullPaths ? (resolvedRel ?? reqPath) : PeerAuthService.PureFileName(reqPath),
                count = found.Count,
                tables = found.Select(t => new
                {
                    index = t.Index,
                    kind = t.Kind,
                    context = t.Context,
                    markdown = t.Markdown,
                    truncated = t.Truncated
                })
            });
        });

        // =========================================================================
        // 2. MCP Server 接口 (/mcp)
        // =========================================================================
        app.MapPost("/mcp", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, _) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { jsonrpc = "2.0", error = new { code = -32001, message = dec.Reason } }, statusCode: dec.HttpStatus);
            // 复审第十轮 T2（B-2）：MCP 工具调用与网页检索同样落审计（api 形如 "/mcp search_lan_knowledge"）
            var audit = new List<McpEndpointHandler.AuditEntry>();
            var result = await McpEndpointHandler.HandleAsync(ctx, GetAuthorizedLocalLibraries(ctx), GetCurrentNode(ctx, dec.IsOwner), host.Federation, dec.IsOwner, audit, dec.IsAdmin);
            foreach (var a in audit)
                GetAuthorizedLocalLibraries(ctx).FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, a.Api, 200, a.Query, "", a.Count, a.Fallback, a.Scope);
            return result;
        });

        // =========================================================================
        // 3. V2 会话识别、办公 Wi-Fi 配对与跨库联合检索接口
        // =========================================================================
        app.MapGet("/api/v2/session", async (HttpContext ctx) =>
        {
            bool isWorkbench = IsLocalOwnerAdmin(ctx);
            var (_, dec, ip, _) = await CheckReadAccessAsync(ctx);
            // 复审第十轮 B-5：匿名（非 Owner、未登录）只回最小字段集，不再下发库主姓名/库名/围栏/拒绝原因
            if (!dec.Allowed && !isWorkbench)
            {
                return Results.Json(new
                {
                    requiresLogin = host.RequiresAccountLogin,
                    viewerName = "",
                    serverVersion = AppConstants.Version,
                    version = AppConstants.Version,
                    strictStaticIpOnly = host.Config.StrictStaticIpOnly,
                    pairingRetired = true
                });
            }
            var node = GetCurrentNode(ctx, dec.IsOwner);
            var building = dec.IsOwner && host.Coordinator.GetWorkspaceSummary().AnyBuilding;
            var fence = host.Fence.Current;
            return Results.Json(new
            {
                version = AppConstants.Version,
                isOwnerWorkbench = isWorkbench,
                isAuthorized = dec.Allowed,
                viewerName = dec.AuditName,
                viewerIp = ip,
                authMethod = dec.AuthMethod,
                denialReason = dec.Reason,
                ownerName = host.Config.OwnerName,
                primaryLibraryName = node.LibName,
                totalDocs = node.DocCount,
                building,
                // 浏览器配对码机制已下线（2026-11-29），保留字段仅为兼容旧前端
                pairingRetired = true,
                pairingRequiresHttps = false,
                pairingProtocol = ctx.Request.IsHttps ? "HTTPS" : "HTTP",
                strictStaticIpOnly = host.Config.StrictStaticIpOnly,
                account = dec.IsOwner ? BuildAccountState(host) : null,
                fence = dec.IsOwner ? fence : fence with
                {
                    ActiveIp = "",
                    AdapterName = "",
                    Reason = fence.IsAllowedToShare ? "当前可按授权范围检索" : "库主人当前不在允许的内网"
                }
            });
        });

        // 「浏览器配对码」机制已下线（复审第七轮起生成入口 410，但页面还在提示，误导用户
        // 把「Wi-Fi 设备激活码」填进来 —— 见 2026-11-29 现场反馈）。
        // 正确路径有两条：① 先在本人 LanDocShare 登录页用激活码绑定设备；② 让库主把 IP 登记进花名册。
        app.MapPost("/api/v2/auth/pair", () =>
            Results.Json(new
            {
                ok = false,
                message = "浏览器配对码已停用。请在本人 LanDocShare 登录页用「Wi-Fi 设备激活码」绑定设备，" +
                          "或把你的内网 IP 发给库主登记进花名册。",
                retired = true
            }, statusCode: 410));

        app.MapGet("/api/v2/federated/libraries", async (HttpContext ctx) =>
        {
            var (ok, dec, _, _) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var libs = dec.IsOwner
                ? await host.Federation.GetAccessibleLibrariesAsync(includeSelf: true, ctx.RequestAborted)
                : [GetCurrentNode(ctx, isOwner: false), .. host.Federation.GetDirectVisitorLibraries()];
            if (dec.IsOwner && !host.IsCurrentUserAdmin)
            {
                // 非管理员只能看到“哪几个库”与各库篇数（v1.3.7 分库明细 id/name/docCount 自然保留），
                // 但拿不到任何远端 IP/端口/URL；Key 也脱敏成不可反解的 lib-key。
                libs = libs.Select(l => l.IsSelf
                    ? l
                    : l with
                    {
                        Key = PeerAuthService.MakePublicLibKey(l.Key),
                        Ip = "",
                        Port = 0,
                        Url = ""
                    }).ToList();
            }
            string? directoryUrl = null;
            if (!dec.IsOwner && Uri.TryCreate(host.Config.RegistryUrl, UriKind.Absolute, out var directory) &&
                directory.Scheme is "http" or "https" && string.IsNullOrEmpty(directory.UserInfo))
                directoryUrl = directory.AbsoluteUri;
            return Results.Json(new
            {
                count = libs.Count,
                libraries = libs,
                directoryUrl,
                sharingHealth = dec.IsOwner ? host.Federation.CurrentSharingHealth : null
            });
        });

        app.MapGet("/api/v2/federated/search", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var query = q.GetValueOrDefault("q", "").Trim();
            if (string.IsNullOrEmpty(query))
                return Results.Json(new { error = "q required" }, statusCode: 400);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var libsParam = q.GetValueOrDefault("libs", "");
            var ownersParam = q.GetValueOrDefault("owners", "");
            var extFilter = q.GetValueOrDefault("ext", "");
            var strictParam = q.GetValueOrDefault("strict", "").Trim();
            bool strictAnd = strictParam is "1" or "true" or "yes";
            // v1.3.2 #2：field=all|title，向下游远端库透传 field=title（旧节点忽略，由本机二次过滤）。
            var fieldMode = LibraryIndex.NormalizeSearchField(q.GetValueOrDefault("field", ""));
            // v1.3.2 #5：scope=all|department。department = 本机只纳入「已启用的部门共享库」（排除仅本机自用私库），
            // 同时仍联合查询所有可访问的同事部门共享库。Paused / 围栏锁定 → 本机共享库为空。
            var scopeParam = (q.GetValueOrDefault("scope", "") ?? "").Trim();
            bool departmentOnly = scopeParam.Equals("department", StringComparison.OrdinalIgnoreCase);
            bool excludeSelf = scopeParam.Equals("others", StringComparison.OrdinalIgnoreCase);
            var filterTokens = new List<string>();
            if (!string.IsNullOrWhiteSpace(libsParam))
                filterTokens.AddRange(libsParam.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            if (!string.IsNullOrWhiteSpace(ownersParam))
                filterTokens.AddRange(ownersParam.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            IReadOnlyCollection<string>? filter = filterTokens.Count == 0 ? null : filterTokens;

            // v1.3.9：本设备因单向通信异常暂停跨库检索时：
            // 1) 明确只查他人（scope=others 或仅点名了非本机同事库）直接返回 403 + 结构化提示；
            // 2) 默认联合检索仍返回本机结果，但跳过远端库并带 crossLibraryPaused=true + sharingHealth 供界面与 Skill 提示。
            if (dec.IsOwner && host.Federation.CurrentSharingHealth.CrossLibraryPaused)
            {
                var selfOwner = (host.Config.OwnerName ?? "").Trim();
                var selfNode = GetCurrentNode(ctx, true);
                var selfLibNames = GetAuthorizedLocalLibraries(ctx)
                    .SelectMany(l => new[] { l.Profile.Id, l.Profile.Name })
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                bool targetsOnlyRemote = excludeSelf ||
                    (filterTokens.Count > 0 && filterTokens.All(tok =>
                        !tok.Equals("self", StringComparison.OrdinalIgnoreCase) &&
                        !tok.Equals(selfNode.Key, StringComparison.OrdinalIgnoreCase) &&
                        !tok.Equals(selfOwner, StringComparison.OrdinalIgnoreCase) &&
                        !selfLibNames.Contains(tok)));
                if (targetsOnlyRemote)
                {
                    var sh = host.Federation.CurrentSharingHealth;
                    return Results.Json(new
                    {
                        ok = false,
                        error = sh.Message,
                        sharing_health_blocked = true,
                        sharingHealth = sh
                    }, statusCode: 403);
                }
            }

            // v1.3.2 #11：「仅补查超时库」——retryTimedOut=1 + retryTargets=<逗号分隔 LibKey/库主姓名>
            // + originalBroadcast=1（原查询是泛搜 → 补查也不得按点名记审计）。
            bool retryTimedOut = q.GetValueOrDefault("retryTimedOut", "").Trim() is "1" or "true" or "yes";
            var retryParam = q.GetValueOrDefault("retryTargets", "").Trim();
            List<string>? retryTargets = null;
            if (retryTimedOut)
            {
                retryTargets = retryParam.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                // 没给目标等于什么都没补——宁可当普通查询跑，也不能静默返回空。
                if (retryTargets.Count == 0) retryTimedOut = false;
            }
            bool originalBroadcast = q.GetValueOrDefault("originalBroadcast", "").Trim() is "1" or "true" or "yes";

            if (query.Length > 200) query = query[..200];
            // 第二批 P1-9：普通成员（本人或管理员之外）→ 忽略 dir 过滤、只回纯文件名；
            // 且普通成员发起的联邦检索只查本机可读库（同事库由它们自己按自己的策略鉴权）。
            bool fullPaths = dec.IsOwner || dec.IsAdmin;
            var allLocal = GetAuthorizedLocalLibraries(ctx);
            var localForScope = allLocal;
            if (departmentOnly)
            {
                // 已验真的本机身份口径：Paused / 围栏锁定 → 本机共享库为空（fail-closed）。
                bool canShare = !host.Config.Paused && host.Fence.Current.IsAllowedToShare;
                localForScope = canShare
                    ? allLocal.Where(l => l.Profile.Enabled && l.Profile.Scope == ShareScope.Department).ToList()
                    : [];
            }
            var resp = await host.Federation.SearchAcrossLibrariesAsync(
                GetCurrentNode(ctx, dec.IsOwner), localForScope, dec.IsOwner, query, filter, extFilter, 10, 30, strictAnd, ctx.RequestAborted,
                pathIsolation: !fullPaths, field: fieldMode, retryTargets: retryTargets, originalBroadcast: originalBroadcast,
                // v1.3.4 #6：回传 scopeApplied——旧版 Skill 客户端据此判断本机端到底有没有真的按 department 过滤
                departmentScope: departmentOnly, excludeSelf: scopeParam.Equals("others", StringComparison.OrdinalIgnoreCase));
            if (dec.IsOwner) host.HubStore.Searches.Append(resp.Traces);
            // P1-7：非管理员（库主视角但不是管理员）→ 顶层 LibUrl 清空、LibKey 脱敏，
            // 并把 DuplicateSources 里非本机来源的 LibKey 一并脱敏（以前漏了这里，同事的内网 IP 会经联合检索响应泄露）
            if (dec.IsOwner && !host.IsCurrentUserAdmin || !fullPaths)
            {
                resp = resp with { Results = MaskPeerHits(resp.Results) };
            }
            sw.Stop();
            // 复审第十轮 T2（B-2）：联合检索落审计；scope 规则与 /api/search 一致（点名 lib 才记）
            // P2-17：libs 为空但 owners 非空时同样要点名（否则按 owner 定向的检索被当成泛搜，
            // 「是不是只搜我的库」的审计可见性会判错）。
            // v1.3.2 #11：泛搜补查（originalBroadcast）审计 scope 保持为空，绝不误记成首次点名查询。
            bool suppressScope = retryTimedOut && originalBroadcast;
            string auditScope = suppressScope ? "" : (!string.IsNullOrWhiteSpace(libsParam) ? libsParam : ownersParam);
            allLocal.FirstOrDefault().Index?.RecordAudit(
                ip, dec.AuditName, "/api/v2/federated/search", 200, query, "", resp.Results.Count, fallback: false,
                scope: auditScope, elapsedMs: Math.Round(sw.Elapsed.TotalMilliseconds, 1), requestId: resp.RequestId);
            return Results.Json(resp);
        });

        app.MapGet("/api/v2/federated/tables", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var selector = q.GetValueOrDefault("libKey", "").Trim();
            if (selector.Length == 0) selector = q.GetValueOrDefault("libUrl", "").Trim();
            var libraryId = q.GetValueOrDefault("lib", "").Trim();
            var docPath = q.GetValueOrDefault("path", "").Trim();
            // 第二批 P1-9：doc_ref= 可用于精确定位（普通成员唯一路径）；path= 继续兼容本人/管理员/老客户端
            var docRef = q.GetValueOrDefault("doc_ref", "").Trim();
            if (string.IsNullOrEmpty(docPath) && string.IsNullOrEmpty(docRef))
                return Results.Json(new { error = "path or doc_ref required" }, statusCode: 400);

            var current = GetCurrentNode(ctx, dec.IsOwner);
            bool fullPaths = dec.IsOwner || dec.IsAdmin;
            // 复审第十轮 T2（B-2）：表格提取落审计；scope 规则与 /api/search 一致（点名 lib 才记）
            void RecordTablesAudit(int count) => GetAuthorizedLocalLibraries(ctx).FirstOrDefault().Index?.RecordAudit(
                ip, dec.AuditName, "/api/v2/federated/tables", 200, "", "", count, fallback: false, scope: libraryId);

            if (IsCurrentNode(current, selector))
            {
                var localLibs = GetAuthorizedLocalLibraries(ctx, libraryId);
                if (docRef.Length > 0)
                {
                    var (resolvedLocal, refIndex, refMatches) = ResolveDocRefToPath(localLibs, docRef);
                    // P2-1：未带 &lib= 且多库同时命中同一句柄 → 明确 409 歧义，绝不静默拿第一座库的表
                    if (refMatches > 1 && string.IsNullOrEmpty(libraryId))
                    {
                        RecordTablesAudit(0);
                        return Results.Json(new { error = "doc_ref 在多座库同时命中（歧义）：请带 &lib=<库 id 或库名> 指定库" }, statusCode: 409);
                    }
                    var refTables = resolvedLocal is null ? null : refIndex!.ExtractTables(resolvedLocal, includeWithdrawn: dec.IsOwner);
                    RecordTablesAudit(refTables?.Count ?? 0);
                    return refTables is null
                        ? Results.Json(new { error = "document not in this library" }, statusCode: 404)
                        : Results.Json(new
                        {
                            doc_ref = docRef.ToLowerInvariant(),
                            path = fullPaths ? resolvedLocal : PeerAuthService.PureFileName(resolvedLocal),
                            count = refTables.Count,
                            tables = refTables
                        });
                }
                // P2-3：普通成员同样禁止含路径分隔符的 path=（与 /api/tables 同口径）
                if (!fullPaths && (docPath.Contains('/') || docPath.Contains('\\')))
                {
                    RecordTablesAudit(0);
                    return Results.Json(new { error = "普通成员仅支持纯文件名或 doc_ref 取表，不开放目录路径" }, statusCode: 403);
                }
                var (tables, tablesIdx, resolvedRel) = FindTables(localLibs, docPath, dec.IsOwner, dec.IsAdmin, legacyPath: libraryId.Length == 0);
                RecordTablesAudit(tables?.Count ?? 0);
                return tables is null
                    ? Results.Json(new { error = "document not in this library" }, statusCode: 404)
                    : Results.Json(new
                    {
                        // P2-3：doc_ref 用实际命中库的独立密钥按解析出的真实路径算；path 回显保持旧契约
                        doc_ref = tablesIdx is not null && !string.IsNullOrEmpty(resolvedRel) ? tablesIdx.MakeDocRef(resolvedRel) : "",
                        path = fullPaths ? (resolvedRel ?? docPath) : PeerAuthService.PureFileName(docPath),
                        count = tables.Count,
                        tables
                    });
            }

            if (!dec.IsOwner)
                return Results.Json(new { error = "请直接打开目标知识库，由目标库验证访问权限" }, statusCode: 403);

            if (host.Federation.CurrentSharingHealth.CrossLibraryPaused)
            {
                var sh = host.Federation.CurrentSharingHealth;
                return Results.Json(new
                {
                    ok = false,
                    error = sh.Message,
                    sharing_health_blocked = true,
                    sharingHealth = sh
                }, statusCode: 403);
            }

            var remote = await host.Federation.FetchRemoteTablesAsync(selector, docPath, libraryId, ctx.RequestAborted, docRef);
            if (remote is null)
            {
                RecordTablesAudit(0);
                return Results.Json(new { error = "remote table fetch failed" }, statusCode: 404);
            }
            RecordTablesAudit(1);
            if (fullPaths) return Results.Json(remote.Value);
            // 普通成员：远端返回体只保留文件名 + 句柄，把 path 洗成纯文件名
            return Results.Json(ScrubRemoteTablePayload(remote.Value, docRef, docPath));
        });

        // =========================================================================
        // 4. 本机主人管理后台接口 (/api/v2/admin/*，严格仅限本机进程 AdminToken 调用)
        // =========================================================================
        MapAdminRoutes(app, host, IsLocalOwnerAdmin);

        // SPA 回退路由（未匹配的 /api/* 严格返回 404 JSON，绝不回退到 index.html）
        app.MapFallback((HttpContext ctx) =>
        {
            if (ctx.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
                return Results.Json(new { error = "not found: full-text preview and file download APIs are disabled by security policy" }, statusCode: 404);
            var indexFile = Path.Combine(webRoot, "index.html");
            if (File.Exists(indexFile))
                return Results.File(indexFile, "text/html; charset=utf-8");
            return Results.Json(new { service = "landoc", status = "online", version = AppConstants.Version, pid = Environment.ProcessId });
        });

        return app;
    }

    /// <summary>Host 头只认 IP 字面量（含 IPv6）或 localhost；主机名一律拒绝（复审第十轮 T1）。</summary>
    internal static bool IsAllowedRequestHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        var h = host.Trim().Trim('[', ']');
        if (h.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return System.Net.IPAddress.TryParse(h, out _);
    }

    /// <summary>回环来源的 Origin（无 Origin 头视为同源导航/非浏览器，放行）：host 必须是 localhost 或回环地址。</summary>
    internal static bool IsAllowedLoopbackOrigin(string? origin)
    {
        if (string.IsNullOrWhiteSpace(origin)) return true;
        if (!Uri.TryCreate(origin.Trim(), UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        var h = uri.Host.Trim('[', ']');
        return h.Equals("localhost", StringComparison.OrdinalIgnoreCase) || NetworkUtils.IsLoopback(h);
    }

    /// <summary>本机管理令牌：优先 X-LanDoc-Admin 头，缺失时回退 admin_token 查询参数（旧工作台链接兼容）；超长一律视为无效。</summary>
    internal static string GetLocalAdminToken(HttpContext ctx)
    {
        var token = ctx.Request.Headers["X-LanDoc-Admin"].ToString().Trim();
        if (token.Length == 0) token = ctx.Request.Query["admin_token"].ToString().Trim();
        return token.Length <= MaxAdminTokenLength ? token : "";
    }

    internal static bool IsCorrectAdminToken(string? presented, string? expected)
    {
        if (string.IsNullOrEmpty(presented) || string.IsNullOrEmpty(expected) || presented.Length > MaxAdminTokenLength) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(presented), Encoding.UTF8.GetBytes(expected));
    }

    /// <summary>被拒决策的审计名：只保留经花名册解析出来的名字；等于调用方自报的 name、为空或超长一律写 "-"（复审第十轮 T3 / B-3）。</summary>
    internal static string SanitizeDeniedName(string? auditName, string claimedName)
    {
        var n = (auditName ?? "").Trim();
        if (n.Length == 0 || n == "-") return "-";
        var claimed = (claimedName ?? "").Trim();
        if (claimed.Length > 0 && n.Equals(claimed, StringComparison.OrdinalIgnoreCase)) return "-";
        if (n.Length > MaxClaimedNameLength) return "-";
        return n;
    }

    /// <summary>
    /// 拒绝/限流审计按 IP 聚合：窗口内第一条落盘（count=1），窗口内后续被拒只计数不落盘，
    /// 窗口过期后的第一条落盘并带上一窗口的计数（count=上一窗口条数+1）。字典有界（超限先清过期项，仍超限则整体重置）。
    /// </summary>
    internal static (bool Write, int Count) AcquireDeniedAuditSlot(string ip, long? nowTicks = null)
    {
        var now = nowTicks ?? Environment.TickCount64;
        var key = string.IsNullOrWhiteSpace(ip) ? "-" : ip;
        while (true)
        {
            if (DeniedAuditBuckets.TryGetValue(key, out var b))
            {
                if (now - b.FirstTick < DeniedAuditWindowMs)
                {
                    if (DeniedAuditBuckets.TryUpdate(key, (b.Count + 1, b.FirstTick), b)) return (false, b.Count + 1);
                    continue;
                }
                if (DeniedAuditBuckets.TryUpdate(key, (1, now), b)) return (true, b.Count + 1);
                continue;
            }
            if (DeniedAuditBuckets.Count >= MaxDeniedAuditBuckets && !PurgeExpiredDeniedBuckets(now))
                DeniedAuditBuckets.Clear();
            DeniedAuditBuckets.TryAdd(key, (1, now));
            return (true, 1);
        }
    }

    private static bool PurgeExpiredDeniedBuckets(long now)
    {
        foreach (var kv in DeniedAuditBuckets)
        {
            if (now - kv.Value.FirstTick >= DeniedAuditWindowMs)
                DeniedAuditBuckets.TryRemove(kv.Key, out _);
        }
        return DeniedAuditBuckets.Count < MaxDeniedAuditBuckets;
    }

    private static string? SearchRequestId(HttpContext ctx) =>
        ctx.Request.Path == "/api/search" && Guid.TryParseExact(ctx.Request.Headers[PeerSearchAttempt.Header].ToString(), "N", out var id)
            ? id.ToString("N") : null;

    private static void RecordDenied(string ip, string name, string path, int status, LanDocRuntimeHost host,
        string? requestId, string reason)
    {
        var (write, count) = AcquireDeniedAuditSlot(ip);
        if (!write) return;
        host.Coordinator.GetPrimaryOrById()?.RecordAudit(ip, name, path, status, count: count, requestId: requestId, errorReason: PeerSearchAttempt.ReasonCode(reason));
    }

    /// <summary>
    /// open-local 的 fullPath（调用方直接给出的绝对路径）必须位于任一已登记库的源目录 / DataDir / Markdown 根目录之下，
    /// 且扩展名在文档白名单内；拒绝 UNC、file:、引号与换行（复审第十轮 T4 / B-4）。
    /// </summary>
    internal static (bool Ok, string Error) ValidateOpenLocalPath(LanDocRuntimeHost host, string fullPath, bool reveal)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return (false, "路径为空");
        var raw = fullPath.Trim();
        if (raw.StartsWith(@"\\") || raw.StartsWith("//")) return (false, "不支持网络共享路径");
        if (raw.StartsWith("file:", StringComparison.OrdinalIgnoreCase)) return (false, "不支持 file: 协议");
        if (raw.IndexOfAny(['"', '\'', '\r', '\n']) >= 0) return (false, "路径含有非法字符");
        string full;
        try { full = Path.GetFullPath(raw); } catch { return (false, "路径无效"); }
        if (!Path.IsPathRooted(full)) return (false, "必须是绝对路径");

        bool under = false;
        string? owningRoot = null;
        foreach (var (profile, index, _) in host.Coordinator.GetAllLibraryStates())
        {
            foreach (var root in EnumerateLibraryRoots(profile, index))
            {
                if (IsUnderDirectory(full, root)) { under = true; owningRoot = root; break; }
            }
            if (under) break;
        }
        if (!under) return (false, "只能打开已登记知识库目录（源文件夹 / 数据目录 / Markdown 目录）内的文件");
        // 字符串上在库目录下还不够：中途任何一级是符号链接 / 目录联接，实际打开的就是别处（2026-12-01 审查 H8/H9）
        if (LibraryIndex.PathPassesThroughLink(owningRoot!, full))
            return (false, "路径经过符号链接或目录联接，不支持打开");

        if (Directory.Exists(full))
            return reveal ? (true, "") : (false, "不支持直接打开目录，请使用「在资源管理器中显示」");
        if (!File.Exists(full)) return (false, "文件不存在");
        var ext = Path.GetExtension(full);
        if (!OpenableExtensions.Contains(ext)) return (false, $"不支持打开 {ext} 文件（仅限文档类型）");
        return (true, "");
    }

    private static IEnumerable<string> EnumerateLibraryRoots(LibraryProfile profile, LibraryIndex index)
    {
        foreach (var f in profile.SourceFolders) if (!string.IsNullOrWhiteSpace(f)) yield return f;
        if (!string.IsNullOrWhiteSpace(profile.DataDir)) yield return profile.DataDir;
        if (!string.IsNullOrWhiteSpace(profile.MountedMarkdownDir)) yield return profile.MountedMarkdownDir;
        if (!string.IsNullOrWhiteSpace(index.MarkdownRootDir)) yield return index.MarkdownRootDir;
    }

    /// <summary>v1.3.2：保存库时比较路径差异用的归一化（绝对路径、小写、去尾分隔符）。</summary>
    /// <summary>
    /// v1.3.3（模块 A）：算出「应用重定位之后」的源文件夹列表。
    /// 以请求里提交的列表为准做 old→new 替换；若某一组重定位的旧目录已不在列表里（前端只发了新目录），
    /// 也把新目录补进来，避免用户的迁移意图被静默丢掉。
    /// </summary>
    internal static List<string> projectedFolderList(
        List<string>? requested, List<string>? existing, List<(string OldFull, string NewFull)> relocations)
    {
        bool Same(string a, string b) => string.Equals(
            NormalizePathForCompare(a), NormalizePathForCompare(b), StringComparison.OrdinalIgnoreCase);
        var result = new List<string>();
        foreach (var raw in requested ?? [])
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var match = relocations.FirstOrDefault(r => Same(raw, r.OldFull));
            var value = string.IsNullOrWhiteSpace(match.NewFull) ? raw.Trim() : match.NewFull;
            if (!result.Any(x => Same(x, value))) result.Add(value);
        }
        foreach (var r in relocations)
        {
            if (result.Any(x => Same(x, r.OldFull))) continue;
            if (result.Any(x => Same(x, r.NewFull))) continue;
            if ((existing ?? []).Any(f => Same(f, r.OldFull))) result.Add(r.NewFull);
        }
        return result;
    }

    /// <summary>v1.3.3：目录存在性探测——非法路径 / 掉线共享盘都不抛异常（dashboard 绝不能因此 500）。</summary>
    internal static bool SafeDirectoryExists(string? path)
    {
        var p = (path ?? "").Trim();
        if (p.Length == 0) return false;
        try { return Directory.Exists(p); } catch { return false; }
    }

    internal static string NormalizePathForCompare(string? raw)
    {
        var t = (raw ?? "").Trim();
        if (t.Length == 0) return "";
        try { return Path.GetFullPath(t).TrimEnd('\\', '/').ToLowerInvariant(); }
        catch { return t.ToLowerInvariant(); }
    }

    /// <summary>v1.3.2：两个源文件夹集合（去空、归一化后）是否相同（与顺序无关）。</summary>
    internal static bool SameFolderSet(List<string>? a, List<string>? b)
    {
        var sa = (a ?? []).Where(s => !string.IsNullOrWhiteSpace(s)).Select(NormalizePathForCompare).ToHashSet(StringComparer.Ordinal);
        var sb = (b ?? []).Where(s => !string.IsNullOrWhiteSpace(s)).Select(NormalizePathForCompare).ToHashSet(StringComparer.Ordinal);
        return sa.SetEquals(sb);
    }

    /// <summary>
    /// v1.3.2（反馈 #9）：按「指定库」校验一个待打开的候选路径：绝对路径、禁 UNC / file: / 非法字符、
    /// 必须落在【该库】登记根内（源目录 / DataDir / Markdown 目录）、非符号链接 / 目录联接、
    /// 文件存在且扩展名在白名单内。同名同路径跨库时，只有落在目标库登记根内的候选才会被放行。
    /// </summary>
    internal static (bool Ok, string Error) ValidateOpenCandidateForLibrary(
        LibraryProfile profile, LibraryIndex index, string candidatePath, bool reveal)
    {
        if (string.IsNullOrWhiteSpace(candidatePath)) return (false, "路径为空");
        var raw = candidatePath.Trim();
        if (raw.StartsWith(@"\\") || raw.StartsWith("//")) return (false, "不支持网络共享路径");
        if (raw.StartsWith("file:", StringComparison.OrdinalIgnoreCase)) return (false, "不支持 file: 协议");
        if (raw.IndexOfAny(['"', '\'', '\r', '\n']) >= 0) return (false, "路径含有非法字符");
        string full;
        try { full = Path.GetFullPath(raw); } catch { return (false, "路径无效"); }
        if (!Path.IsPathRooted(full)) return (false, "必须是绝对路径");

        string? owningRoot = null;
        foreach (var root in EnumerateLibraryRoots(profile, index))
        {
            if (IsUnderDirectory(full, root)) { owningRoot = root; break; }
        }
        if (owningRoot is null) return (false, "该文件不在这个知识库已登记的目录（源文件夹 / 数据目录 / Markdown 目录）内");
        // 字符串上在库目录下还不够：中途任何一级是符号链接 / 目录联接，实际打开的就是别处
        if (LibraryIndex.PathPassesThroughLink(owningRoot, full))
            return (false, "路径经过符号链接或目录联接，不支持打开");

        if (Directory.Exists(full))
            return reveal ? (true, "") : (false, "不支持直接打开目录，请使用「在资源管理器中显示」");
        if (!File.Exists(full)) return (false, "文件不存在");
        var ext = Path.GetExtension(full);
        if (!OpenableExtensions.Contains(ext)) return (false, $"不支持打开 {ext} 文件（仅限文档类型）");
        return (true, "");
    }

    private static bool IsUnderDirectory(string full, string root)
    {
        try
        {
            var r = Path.GetFullPath(root).TrimEnd('\\', '/');
            return full.Equals(r, StringComparison.OrdinalIgnoreCase)
                || full.StartsWith(r + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    /// <summary>复审第十轮 B-7：管理 POST 统一要求 application/json（text/plain 等简单请求不再进入 JSON 解析）。</summary>
    internal static IResult JsonRequired() => Results.Json(new { error = "请求必须使用 application/json" }, statusCode: 415);

    internal static Task WriteJsonRequiredAsync(HttpContext ctx) => JsonRequired().ExecuteAsync(ctx);

    internal static bool HasJsonBody(HttpContext ctx) => ctx.Request.HasJsonContentType();

    /// <summary>
    /// P2-9：拒绝 UNC / 设备路径（两个反斜杠开头、两个斜杠开头，含 UNC 的设备写法）。
    /// 这些路径交给 File.Exists / Directory.Exists / SQLite 会直接发起出站 SMB 连接或打开设备对象：
    /// 既是内网横向探测的现成跳板，也能让普通成员用「挂载已有知识库」把服务卡在超时上。
    /// 只按字符前缀判断，不落盘、不解析，调用方拿到 400 即可。
    /// </summary>
    /// <summary>P2-9：UNC / 设备路径判定与拒绝响应。</summary>
    internal static bool IsUnsafeLocalPath(string? path)
    {
        var p = (path ?? "").Trim();
        if (p.Length < 2) return false;
        // 反斜杠开头：UNC 共享与设备路径（问号 / 点号前缀）都归这一类
        if (p[0] == (char)92 && p[1] == (char)92) return true;
        // 斜杠开头：//server、//?/
        if (p[0] == '/' && p[1] == '/') return true;
        return false;
    }

    /// <summary>
    /// v1.3.2 #7：Markdown 副本目录的额外禁落区——工作区内所有【挂载只读库】的登记目录
    ///（index.db 所在目录与 Markdown 目录），以及其它库已占用的 DataDir / 副本目录。
    /// </summary>
    internal static List<string> MountedForbiddenRoots(LanDocRuntimeHost host, string selfLibId)
    {
        var roots = new List<string>();
        foreach (var lib in host.Config.Libraries)
        {
            if (lib.Mode != LibraryMode.MountedIndex) continue;
            foreach (var raw in new[] { lib.MountedIndexDbPath, lib.MountedMarkdownDir })
            {
                var p = (raw ?? "").Trim();
                if (p.Length == 0) continue;
                try
                {
                    var full = Path.GetFullPath(p);
                    var dir = File.Exists(full) ? Path.GetDirectoryName(full) : full;
                    if (!string.IsNullOrWhiteSpace(dir)) roots.Add(dir);
                }
                catch { }
            }
        }
        foreach (var lib in host.Config.Libraries)
        {
            if (lib.Id.Equals(selfLibId, StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.IsNullOrWhiteSpace(lib.SourceMarkdownOutputDir))
            {
                try { roots.Add(Path.GetFullPath(lib.SourceMarkdownOutputDir.Trim())); } catch { }
            }
        }
        return roots;
    }

    internal static IResult UnsafePathError(string path)
        => Results.Json(new { error = $"不支持网络共享路径或设备路径（{path}），请选择本机硬盘上的位置" }, statusCode: 400);

    /// <summary>P2-9：Hub 代理写接口的最大请求体（2 MB）。超限返回 null，调用方回 413。</summary>
    internal const int HubAdminMaxBodyBytes = 2 * 1024 * 1024;

    /// <summary>P2-9：限长读请求体。超过 <paramref name="maxBytes"/> 立刻返回 null，绝不把巨型 body 全读进内存。</summary>
    internal static async Task<string?> ReadLimitedBodyAsync(HttpContext ctx, int maxBytes)
    {
        var buf = new byte[16 * 1024];
        using var ms = new MemoryStream();
        while (true)
        {
            int read = await ctx.Request.Body.ReadAsync(buf, ctx.RequestAborted);
            if (read <= 0) break;
            if (ms.Length + read > maxBytes) return null;
            ms.Write(buf, 0, read);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    internal static bool IsCurrentNode(DiscoveredLibraryDto node, string selector) =>
        string.IsNullOrWhiteSpace(selector) || selector.Equals("self", StringComparison.OrdinalIgnoreCase) ||
        selector.Equals(node.Key, StringComparison.OrdinalIgnoreCase) ||
        selector.TrimEnd('/').Equals(node.Url.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    internal static (List<TableBlockDto>? Tables, LibraryIndex? Index, string? ResolvedRelPath) FindTables(
        IReadOnlyList<(LibraryProfile Profile, LibraryIndex Index)> libraries,
        string documentPath, bool isOwner, bool isAdmin, bool legacyPath)
    {
        foreach (var (profile, index) in libraries)
        {
            var candidate = documentPath;
            if (legacyPath && candidate.StartsWith(profile.Name + "/", StringComparison.OrdinalIgnoreCase))
                candidate = candidate[(profile.Name.Length + 1)..];
            var tables = index.ExtractTables(candidate, includeWithdrawn: isOwner);
            if (tables is not null) return (tables, index, candidate);
        }

        // 【第五批·灰度兼容 → v1.3.1 P2-3 收紧】混跑期兜底：老桌面端 / 老 query.py 拿不到 doc_ref，
        // 只能拿纯文件名来 /api/tables?path=<纯文件名>。启用条件收紧为「普通成员（!isOwner && !isAdmin）」——
        // 库主/管理员看得到目录，按完整路径取表，静默改按文件名猜反而会拿错文件。
        // 且在调 PureFileName 之前先检查原始 documentPath 不含任何路径分隔符：带目录的探测一律不猜。
        // 命中要求全部已授权库内只有 1 篇同名文档，多目录同名歧义一律不猜（保持 404，引导用 doc_ref），
        // 命中时同时返回实际命中的 resolvedRelPath，让上层用命中库的独立密钥算真 doc_ref。
        if (isOwner || isAdmin) return (null, null, null);
        if (documentPath.Contains('/') || documentPath.Contains('\\')) return (null, null, null);
        var pureName = PeerAuthService.PureFileName(documentPath);
        if (pureName.Length == 0) return (null, null, null);
        if (pureName.Contains('/') || pureName.Contains('\\')) return (null, null, null);

        List<TableBlockDto>? uniqueTables = null;
        LibraryIndex? uniqueIndex = null;
        string? uniqueRelPath = null;
        int matches = 0;
        foreach (var (_, index) in libraries)
        {
            foreach (var rel in index.FindDocumentPathsByPureFileName(pureName, includeWithdrawn: isOwner))
            {
                var tables = index.ExtractTables(rel, includeWithdrawn: isOwner);
                if (tables is null) continue;
                matches++;
                if (matches > 1) return (null, null, null);   // 同名歧义：不猜，交给 doc_ref
                uniqueTables = tables;
                uniqueIndex = index;
                uniqueRelPath = rel;
            }
        }
        return matches == 1 ? (uniqueTables, uniqueIndex, uniqueRelPath) : (null, null, null);
    }

    /// <summary>
    /// P1-7：联合检索响应里，非本机命中的脱敏口径（库主非管理员、或普通成员视角）：
    ///   · 顶层 LibUrl 一律清空（同事的内网地址绝不下发）；
    ///   · LibKey 换成 <see cref="PeerAuthService.MakePublicLibKey"/> 的稳定别名（仍可用于取表定位，但反推不出 IP:端口）；
    ///   · RawPath 清空、Path 只留纯文件名（别人的目录结构同样是隐私）；
    ///   · DuplicateSources（同一篇文档的其余来源）逐条同样处理——这里以前漏了，同事内网 IP 会经它泄露。
    /// 本机命中的 IsSelf=true 条目不处理（那是调用方自己的库）。
    /// </summary>
    internal static List<FederatedHitDto> MaskPeerHits(IEnumerable<FederatedHitDto> hits)
        => hits.Select(h => h.IsSelf
            ? h
            : h with
            {
                LibUrl = "",
                LibKey = PeerAuthService.MakePublicLibKey(h.LibKey),
                RawPath = null,
                Path = PeerAuthService.PureFileName(h.Path),
                DuplicateSources = (h.DuplicateSources ?? [])
                    .Select(s => s with
                    {
                        LibKey = PeerAuthService.MakePublicLibKey(s.LibKey),
                        RawPath = null,
                        Path = PeerAuthService.PureFileName(s.Path)
                    })
                    .ToList()
            }).ToList();

    /// <summary>
    /// 第二批 P1-9：普通成员经中心/本机代理取同事库表格时，远端响应里的 path 只能是纯文件名。
    /// tables 的内容（表头/单元格）不动：那本来就是「只给表格」的安全口径。
    /// </summary>
    internal static object ScrubRemoteTablePayload(JsonElement payload, string docRef, string requestedPath)
    {
        var list = new List<object>();
        int count = 0;
        if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("tables", out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var t in arr.EnumerateArray())
            {
                if (t.ValueKind != JsonValueKind.Object) continue;
                count++;
                list.Add(new
                {
                    index = t.TryGetProperty("index", out var ip) && ip.TryGetInt32(out var iv) ? iv : count,
                    kind = t.TryGetProperty("kind", out var kp) ? kp.GetString() ?? "text" : "text",
                    context = t.TryGetProperty("context", out var cp) ? cp.GetString() ?? "" : "",
                    markdown = t.TryGetProperty("markdown", out var mp) ? mp.GetString() ?? "" : "",
                    truncated = t.TryGetProperty("truncated", out var tp) && tp.ValueKind == JsonValueKind.True
                });
            }
        }
        return new
        {
            doc_ref = (docRef ?? "").Trim().ToLowerInvariant(),
            path = PeerAuthService.PureFileName(requestedPath),
            count,
            tables = list
        };
    }

    /// <summary>
    /// 第二批 P1-9：把不透明 doc_ref 反查成库内相对路径。只在本机库内反查（句柄里没有任何目录信息，
    /// 由哈希匹配出来），绝不拿调用方给的文件名去拼接目录猜路径。
    /// v1.3.1 P2-1：同时返回命中库数 Matches —— 未带 &lib= 且多库同时命中时上层必须 409 明确歧义，
    /// 绝不静默返回第一座库的表格。
    /// </summary>
    internal static (string? RelPath, LibraryIndex? HitIndex, int Matches) ResolveDocRefToPath(
        IReadOnlyList<(LibraryProfile Profile, LibraryIndex Index)> libraries,
        string docRef)
    {
        var wanted = (docRef ?? "").Trim().ToLowerInvariant();
        if (wanted.Length == 0) return (null, null, 0);
        string? firstRel = null;
        LibraryIndex? firstIndex = null;
        int matches = 0;
        foreach (var (_, index) in libraries)
        {
            var rel = index.ResolveDocRef(wanted);
            if (rel is null) continue;
            matches++;
            if (firstRel is null)
            {
                firstRel = rel;
                firstIndex = index;
            }
        }
        return matches > 0 ? (firstRel, firstIndex, matches) : (null, null, 0);
    }

    /// <summary>
    /// 审计响应的统一出口：先按查看者权限脱敏，再序列化。
    ///
    /// 脱敏规则（复审第九轮 #1，用户提出）：
    ///   管理员 —— 保持原样，访问人、IP、查询词、缺口榜全都可见。
    ///   普通用户 —— 只有「别人明确指定只搜我的库」（/api/search?...&amp;lib=我的库）的记录
    ///             才显示访问人与查询词；泛搜记录一律显示「已保护隐私」并清空敏感字段。
    ///             访问人清单与被拦截记录本身也是「谁来找过我」，非管理员一概不下发；
    ///             缺口榜等价于「别人搜了什么」，同样不下发。
    /// 目的：让被访问方能做审计，同时不把同事的检索行为随便暴露给任何登录用户。
    /// </summary>
    private static Dictionary<string, object?> BuildAuditPayload(
        IReadOnlyList<AuditEventDto> events,
        IReadOnlyList<AuditEventDto> denied,
        IReadOnlyList<ZeroHitTermDto> zero,
        IReadOnlyList<string> visitors,
        int totalCount,
        int page,
        int pageSize,
        bool includeDenied,
        Func<AuditEventDto, bool> canShowDetail,
        Dictionary<string, object?>? extra = null)
    {
        int masked = 0;
        var safeEvents = new List<AuditEventDto>(events.Count);
        foreach (var ev in events)
        {
            // v1.3.1 P1-9a：普通用户视角下无法展示详情的事件直接跳过，
            // 不再生成 Name = "已保护隐私" 的脱敏占位行（列表/计数已由 SQL 级 RequireOwnScope 严格限定）。
            if (!canShowDetail(ev))
            {
                masked++;
                continue;
            }
            safeEvents.Add(ev);
        }

        var payload = new Dictionary<string, object?>
        {
            ["recentEvents"] = safeEvents,
            ["totalCount"] = totalCount,
            ["page"] = page,
            ["pageSize"] = pageSize,
            ["distinctVisitors"] = includeDenied ? visitors : [],
            ["deniedEvents"] = includeDenied ? denied : [],
            ["zeroHitTerms"] = includeDenied ? zero : [],
            ["includeDenied"] = includeDenied,
            ["maskedCount"] = masked
        };
        if (extra is not null)
        {
            foreach (var kv in extra) payload[kv.Key] = kv.Value;
        }
        return payload;
    }

    /// <summary>scope 是否点名了本机的某个库（= 调用方明确只搜这个库）。v1.3.1 P1-9b：库主姓名同样算点名。</summary>
    private static bool IsScopeTargetingMyLibrary(LanDocRuntimeHost host, string? scope)
    {
        var s = (scope ?? "").Trim();
        if (s.Length == 0) return false;
        if (!string.IsNullOrWhiteSpace(host.Config.OwnerName) &&
            host.Config.OwnerName.Trim().Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (var (profile, _, _) in host.Coordinator.GetAllLibraryStates())
        {
            if (profile.Id.Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
            if (profile.Name.Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// P2-1：解析请求要操作哪个库。
    /// 显式给了 libId 就只能命中那一个（查无此库返回 null，调用方回 404）；
    /// 只有完全没给 libId 时才退回「主库」。此前一律走 GetPrimaryOrById 的回落逻辑，
    /// 前端拿着已删除库的 id 点「清理」会静默清理主库，是真正会删数据的误伤。
    /// </summary>
    private static LibraryIndex? ResolveTargetLibrary(LanDocRuntimeHost host, string? libId)
    {
        if (string.IsNullOrWhiteSpace(libId)) return host.Coordinator.GetPrimaryOrById();
        foreach (var (profile, index, _) in host.Coordinator.GetAllLibraryStates())
        {
            if (profile.Id.Equals(libId!.Trim(), StringComparison.OrdinalIgnoreCase)) return index;
        }
        return null;
    }

    private static void MapAdminRoutes(WebApplication app, LanDocRuntimeHost host, Func<HttpContext, bool> isAdmin)
    {
        app.MapGet("/api/v2/admin/dashboard", (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "local owner admin only" }, statusCode: 403);
            var states = host.Coordinator.GetAllLibraryStates().Select(x =>
            {
                var detailed = x.Index.DetailedCounts();
                return new
                {
                    profile = x.Profile,
                    progress = x.Progress,
                    mountNote = x.Index.MountStatusNote,
                    primaryDbPath = x.Index.PrimaryDbPath,
                    markdownRootDir = x.Index.MarkdownRootDir,
                    // v1.3.3：每个自建库的源文件夹是否还在盘上——界面据此标「目录不存在（可能已更名或移动）」并给「重新定位…」
                    sourceFolderStatuses = x.Profile.SourceFolders
                        .Select(f => new { path = f, exists = SafeDirectoryExists(f) }).ToList(),
                    missingSourceFolders = x.Profile.Mode == LibraryMode.SourceFolders
                        ? x.Profile.SourceFolders.Where(f => !SafeDirectoryExists(f)).ToList()
                        : new List<string>(),
                    failures = detailed.Failures,
                    // v1.3.2：已忽略（持久跳过直到显式恢复）的失败文档，前端展示可展开的「已忽略（N）」列表
                    ignoredFailures = detailed.IgnoredFailures,
                    ignoredFailedDocs = detailed.IgnoredFailed
                };
            }).ToList();
            // v1.3.4 #3：迁移中的库已被摘出 _indices，但界面仍要看到这张卡片（显示「正在迁移…」并禁用操作）
            foreach (var lib in host.Config.Libraries)
            {
                if (states.Any(x => x.profile.Id.Equals(lib.Id, StringComparison.OrdinalIgnoreCase))) continue;
                var migratingProgress = host.Coordinator.GetMigratingLibraryProgress(lib.Id);
                if (migratingProgress is null) continue;
                states.Add(new
                {
                    profile = lib,
                    progress = migratingProgress,
                    mountNote = "正在迁移存储位置",
                    primaryDbPath = "",
                    markdownRootDir = "",
                    sourceFolderStatuses = lib.SourceFolders
                        .Select(f => new { path = f, exists = SafeDirectoryExists(f) }).ToList(),
                    missingSourceFolders = new List<string>(),
                    failures = new List<FailureRowDto>(),
                    ignoredFailures = new List<FailureRowDto>(),
                    ignoredFailedDocs = 0
                });
            }

            var env = FileProbe.InspectEnvironment(host.Config.AcrobatToolDir);
            var isAdminRole = host.IsCurrentUserAdmin;
            // v1.3.2 #10：左上角与共享页统一口径——同一次 dashboard 里给出唯一一份库数汇总，
            // 前端不得再各自按 profile.enabled/scope 数一遍（两处已经对不上过）。
            var sharing = host.Coordinator.GetLibrarySharingSummary(host.Fence.Current.IsAllowedToShare);
            var deptSnap = host.GetDepartmentRosterSnapshot();
            // 证书私钥口令绝不随配置序列化下发（哪怕是管理员页面）：
            // 前端只需要知道「有没有配」，改密码时重新输入即可。
            var cfgPayload = (isAdminRole ? host.Config : BuildSanitizedMemberConfig(host.Config)).CopyForSettings();
            var hasCertPassword = !string.IsNullOrWhiteSpace(cfgPayload.HubCertPassword);
            cfgPayload.HubCertPassword = "";
            return Results.Json(new
            {
                version = AppConstants.Version,
                listeningPort = host.ListeningPort,
                shareUrl = host.GetShareUrl(),
                shareUsesHttps = host.ShareUsesHttps,
                mcpUrl = $"{host.GetShareUrl().TrimEnd('/')}/mcp",
                localMcpUrl = $"http://127.0.0.1:{host.LocalListeningPort}/mcp",
                config = cfgPayload,
                fence = host.Fence.Current,
                registryStatus = host.Federation.LastRegistryStatus,
                activeHubPort = host.ActiveHubPort,
                hubError = host.HubError,
                hubCertError = host.HubCertError,
                hubUsesHttps = host.HubUsesHttps,
                hubCertPasswordSet = hasCertPassword,
                rosterSyncNote = host.RosterSyncNote,
                migrationNotice = host.MigrationNotice,
                autostartEnabled = host.IsAutostartEnabled?.Invoke() ?? false,
                environment = env,
                account = BuildAccountState(host),
                departmentSync = new
                {
                    department = host.Config.Department ?? "",
                    memberCount = deptSnap.Members.Count,
                    rosterVersion = deptSnap.RosterVersion,
                    syncedAt = deptSnap.SyncedAt
                },
                update = host.Updater.CurrentStatus,
                // v1.3.2 #10：部门共享 / 仅本机自用 / 停用 / 不可用的统一口径
                sharingSummary = new
                {
                    deptSharedConfigured = sharing.DeptSharedConfigured,
                    deptSharedActive = sharing.DeptSharedActive,
                    localOnlyCount = sharing.LocalOnlyCount,
                    disabledCount = sharing.DisabledCount,
                    unavailableCount = sharing.UnavailableCount,
                    sharingPaused = sharing.SharingPaused,
                    totalConfigured = sharing.TotalConfigured
                },
                activePairingCodes = isAdminRole ? host.Auth.GetActivePairingCodes() : Array.Empty<PendingPairingCode>(),
                sharingHealth = host.Federation.CurrentSharingHealth,
                libraries = states
            });
        });

        // ---------------- 院内账号登录、登出与角色状态 ----------------

        app.MapGet("/api/v2/account/status", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var directoryNames = new List<object>();
            var hubReachable = false;
            var hubError = "";
            var candidates = GetHubUrlCandidates(host);

            if (host.Config.EnableHubServer)
            {
                hubReachable = true;
                directoryNames = host.HubStore.GetDirectoryNames();
            }
            else if (candidates.Count > 0)
            {
                using var http = CreateHubHttp(host, TimeSpan.FromSeconds(3));
                foreach (var regUrl in candidates)
                {
                    try
                    {
                        using var resp = await http.GetAsync($"{regUrl}/api/v2/auth/directory-names", ctx.RequestAborted);
                        if (resp.IsSuccessStatusCode)
                        {
                            hubReachable = true;
                            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ctx.RequestAborted));
                            if (doc.RootElement.TryGetProperty("names", out var arr) && arr.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var el in arr.EnumerateArray())
                                {
                                    var u = el.TryGetProperty("username", out var up) ? up.GetString() ?? "" : "";
                                    var d = el.TryGetProperty("department", out var dp) ? dp.GetString() ?? "" : "";
                                    if (!string.IsNullOrEmpty(u))
                                        directoryNames.Add(new { username = u, department = d });
                                }
                            }
                            hubError = "";
                            break;
                        }
                        else
                        {
                            hubError = $"登记中心暂不支持账号登录接口（HTTP {(int)resp.StatusCode}）";
                        }
                    }
                    catch (Exception ex)
                    {
                        hubError = $"暂无法连接登记中心（{ex.Message}）";
                    }
                }
            }

            return Results.Json(new
            {
                ok = true,
                account = BuildAccountState(host),
                currentIp = host.Fence.Current.ActiveIp,
                hubReachable,
                hubError,
                directoryNames
            });
        });

        app.MapPost("/api/v2/account/login", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var username = (root.TryGetProperty("username", out var un) ? un.GetString() ?? "" : "").Trim();
            var activationCode = (root.TryGetProperty("activationCode", out var ac) ? ac.GetString() ?? "" : "").Trim();
            var deviceLabel = (root.TryGetProperty("deviceLabel", out var dl) ? dl.GetString() ?? "" : "").Trim();
            if (string.IsNullOrWhiteSpace(username))
                return Results.Json(new { error = "请输入您的姓名" }, statusCode: 400);
            if (string.IsNullOrWhiteSpace(deviceLabel))
                deviceLabel = $"{username}的设备({Environment.MachineName})";

            var candidates = GetHubUrlCandidates(host);
            var primaryRegUrl = candidates.FirstOrDefault() ?? "";
            if (host.Config.EnableHubServer)
            {
                var (ok, needsCode, msg, session) = host.HubStore.AuthenticateUser(
                    "127.0.0.1", username, host.Identity.DeviceId, host.Identity.PublicKeyPem,
                    deviceLabel, activationCode, null, "POST", "/api/v2/auth/login", primaryRegUrl);
                if (!ok || session is null)
                    return Results.Json(new { error = msg, needsActivationCode = needsCode }, statusCode: 401);
                host.ApplySignedAccountSession(session);
                MergeAddressBook(host.Config, host.HubStore.GetAddressBookEntries(), replace: false);
                host.SaveConfig();
                _ = host.Federation.SendHeartbeatOnceAsync();
                return Results.Json(new { ok = true, message = msg, account = BuildAccountState(host) });
            }

            if (candidates.Count == 0)
                return Results.Json(new { error = "尚未配置院内登记中心地址，无法校验登录" }, statusCode: 400);

            Exception? lastConnectError = null;
            using var http = CreateHubHttp(host, TimeSpan.FromSeconds(5));
            foreach (var regUrl in candidates)
            {
                try
                {
                    const string loginPath = "/api/v2/auth/login";
                    var loginBody = JsonSerializer.Serialize(new
                    {
                        username,
                        deviceId = host.Identity.DeviceId,
                        publicKeyPem = host.Identity.PublicKeyPem,
                        deviceLabel,
                        activationCode
                    });
                    using var req = new HttpRequestMessage(HttpMethod.Post, $"{regUrl}{loginPath}");
                    // 复审第十轮 A-3：中心版本 ≥ 1.2.26 用 v2 签名（绑定目标主机与请求体哈希），老中心用旧格式
                    foreach (var (hk, hv) in HubRequestSigning.Sign(host.Identity, host.Federation.HubSupportsV2Signature, "POST", loginPath, username, regUrl, loginBody))
                        req.Headers.TryAddWithoutValidation(hk, hv);
                    req.Content = new StringContent(loginBody, Encoding.UTF8, "application/json");

                    using var resp = await http.SendAsync(req, ctx.RequestAborted);
                    if ((int)resp.StatusCode == 404)
                        continue; // 旧版中心不支持账号登录，继续尝试下一个协同中心

                    var body = await resp.Content.ReadAsStringAsync(ctx.RequestAborted);
                    using var respDoc = JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
                    var r = respDoc.RootElement;
                    if (!resp.IsSuccessStatusCode)
                    {
                        var err = r.TryGetProperty("error", out var ep) ? ep.GetString() ?? "登录失败" : $"登录失败（HTTP {(int)resp.StatusCode}）";
                        var needsCode = r.TryGetProperty("needsActivationCode", out var nc) && nc.GetBoolean();
                        var curIp = r.TryGetProperty("currentIp", out var cip) ? cip.GetString() ?? "" : "";
                        return Results.Json(new { error = err, needsActivationCode = needsCode, currentIp = curIp }, statusCode: (int)resp.StatusCode);
                    }

                    var pinnedKey = (host.Config.Fence.PinnedHubPublicKeyPem ?? "").Trim();
                    if (string.IsNullOrEmpty(pinnedKey))
                    {
                        var shippedKey = WorkspaceConfig.TryReadShippedHubPublicKeyPem();
                        if (!string.IsNullOrWhiteSpace(shippedKey))
                        {
                            pinnedKey = shippedKey;
                            host.Config.Fence.PinnedHubPublicKeyPem = shippedKey;
                            host.SaveConfig();
                        }
                    }
                    if (string.IsNullOrEmpty(pinnedKey))
                        return Results.Json(new { error = "客户端尚未预置可信中心公钥，请从管理员处获取预置公钥安装包或在设置中锁定中心公钥后再登录。" }, statusCode: 401);

                    var session = JsonSerializer.Deserialize<UserAccountSession>(
                        r.GetProperty("session").GetRawText(),
                        new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (session is null || !NodeIdentityStore.VerifyAccountSession(session, host.Identity.DeviceId, pinnedKey))
                        return Results.Json(new { error = "登记中心返回的身份签名或发行者公钥与本单位已锁定中心不匹配，已拒绝登录" }, statusCode: 401);

                    session.HubUrl = regUrl;
                    host.ApplySignedAccountSession(session);

                    if (session.Role is UserRole.Admin or UserRole.SuperAdmin &&
                        r.TryGetProperty("addressBook", out var abArr) && abArr.ValueKind == JsonValueKind.Array)
                    {
                        var entries = JsonSerializer.Deserialize<List<RosterEntry>>(
                            abArr.GetRawText(),
                            new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? [];
                        if (entries.Count > 0)
                        {
                            MergeAddressBook(host.Config, entries, replace: false);
                            host.SaveConfig();
                        }
                    }
                    else
                    {
                        _ = host.SyncDepartmentRosterAsync(force: true);
                    }
                    _ = host.Federation.SendHeartbeatOnceAsync();
                    _ = host.Updater.CheckNowAsync();
                    var message = r.TryGetProperty("message", out var mp) ? mp.GetString() ?? "登录成功" : "登录成功";
                    return Results.Json(new { ok = true, message, account = BuildAccountState(host) });
                }
                catch (Exception ex)
                {
                    lastConnectError = ex;
                }
            }

            return Results.Json(new { error = $"连接院内登记中心登录失败：{lastConnectError?.Message ?? "中心不可达或暂不支持账号登录"}" }, statusCode: 502);
        });

        app.MapPost("/api/v2/account/logout", (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (host.Config.EnableHubServer)
                return Results.Json(new { error = "当前电脑为院内登记中心主机，无需退出管理员登录" }, statusCode: 400);
            host.ClearAccountSession();
            _ = host.Federation.SendHeartbeatOnceAsync();
            return Results.Json(new { ok = true, account = BuildAccountState(host) });
        });

        app.MapPost("/api/v2/admin/inspect-index-db", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var dbPath = doc.RootElement.TryGetProperty("dbPath", out var p) ? p.GetString() ?? "" : "";
            // P2-9：UNC / 设备路径直接拒绝（否则一次探测就能拖住工作台并出站 SMB）
            if (IsUnsafeLocalPath(dbPath)) return UnsafePathError(dbPath);
            var (mdDir, docCount, hint, err) = LibraryIndex.InspectExistingIndexDb(dbPath);
            return Results.Json(new { ok = err is null, detectedMarkdownDir = mdDir ?? "", docCount, hint, error = err ?? "" });
        });

        app.MapPost("/api/v2/admin/native-dialog", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var kind = doc.RootElement.TryGetProperty("kind", out var k) ? k.GetString() ?? "folder" : "folder";
            var title = doc.RootElement.TryGetProperty("title", out var t) ? t.GetString() ?? "请选择" : "请选择";

            if (kind == "folder")
            {
                if (host.NativeFolderPicker is null)
                    return Results.Json(new { supported = false, path = "" });
                var picked = await host.NativeFolderPicker(title);
                return Results.Json(new { supported = true, path = picked ?? "" });
            }

            if (host.NativeFilePicker is null)
                return Results.Json(new { supported = false, path = "" });
            var filter = kind == "db"
                ? "SQLite 知识库索引 (*.db;*.sqlite)|*.db;*.sqlite|所有文件 (*.*)|*.*"
                : "CSV 名单 (*.csv;*.txt)|*.csv;*.txt|所有文件 (*.*)|*.*";
            var filePicked = await host.NativeFilePicker(title, filter);
            return Results.Json(new { supported = true, path = filePicked ?? "" });
        });

        app.MapPost("/api/v2/admin/libraries/save", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var jsonOpts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            LibraryProfile? incoming;
            bool reprobe;
            var folderRelocations = new List<(string Old, string New)>();
            try
            {
                // P2-9：先校内容类型（复审第十轮 B-7 的同类要求），避免 text/plain 简单请求直接进 JSON 解析
                if (!HasJsonBody(ctx)) return JsonRequired();
                // 复审第十轮 T10：请求可显式带 reprobe=true 强制重新探测 Markdown 目录（LibraryProfile 本身不含该字段）
                using var reqDoc = await JsonDocument.ParseAsync(ctx.Request.Body);
                reprobe = reqDoc.RootElement.ValueKind == JsonValueKind.Object &&
                          reqDoc.RootElement.TryGetProperty("reprobe", out var rpEl) && rpEl.ValueKind == JsonValueKind.True;
                // v1.3.3（模块 A）：编辑弹窗里点「重新定位…」或「删旧加新」时随保存一起提交的迁移映射
                if (reqDoc.RootElement.ValueKind == JsonValueKind.Object &&
                    reqDoc.RootElement.TryGetProperty("folderRelocations", out var frEl) && frEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in frEl.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.Object) continue;
                        var o = item.TryGetProperty("oldFolder", out var oe) ? (oe.GetString() ?? "").Trim() : "";
                        var n = item.TryGetProperty("newFolder", out var ne) ? (ne.GetString() ?? "").Trim() : "";
                        if (o.Length == 0 || n.Length == 0) continue;
                        if (!folderRelocations.Any(x => string.Equals(x.Old, o, StringComparison.OrdinalIgnoreCase)))
                            folderRelocations.Add((o, n));
                    }
                }
                incoming = reqDoc.RootElement.Deserialize<LibraryProfile>(jsonOpts);
            }
            catch (JsonException)
            {
                return Results.Json(new { error = "知识库参数格式无效" }, statusCode: 400);
            }
            if (incoming is null) return Results.Json(new { error = "参数为空" }, statusCode: 400);

            if (incoming.Scope.IsLegacyScope())
                return Results.Json(new { error = "知识库共享范围仅支持「部门共享」或「仅本机自用」。" }, statusCode: !host.IsCurrentUserAdmin ? 403 : 400);
            // 「挂载已有知识库」（只读旁路 index.db / Markdown 目录）对所有成员开放：读什么由 Windows 文件权限决定，
            // 原库只读不改；新库的默认范围是「仅本机自用」，不会被意外共享。（2026-12-01 起，此前只给管理员）

            incoming.Name = string.IsNullOrWhiteSpace(incoming.Name) ? "我的知识库" : incoming.Name.Trim();
            if (string.IsNullOrWhiteSpace(incoming.Id))
                incoming.Id = Guid.NewGuid().ToString("N")[..8];

            // v1.3.2（反馈 #3）：提前取出旧配置，保存后按「差异」精准调度，不再无脑全量扫描
            var existingLib = host.Config.Libraries.FirstOrDefault(
                l => l.Id.Equals(incoming.Id, StringComparison.OrdinalIgnoreCase));

            // v1.3.4 #3：正在迁移存储位置的库不接受并发写（复制期间改 DataDir 会搬两套、改配置会指向半成品）。
            // 保存**其他库**照常不受影响——只挡同库。
            if (existingLib is not null && host.Coordinator.IsLibraryMigrating(existingLib.Id))
                return Results.Json(new { error = "该知识库正在迁移存储位置，请等待完成后再操作" }, statusCode: 409);

            if (incoming.Mode == LibraryMode.SourceFolders)
            {
                incoming.SourceFolders = incoming.SourceFolders
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .Select(s => s.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (incoming.SourceFolders.Count == 0)
                    return Results.Json(new { error = "请至少选择一个要共享的文档文件夹" }, statusCode: 400);
                // v1.3.6（缺陷修复）：编辑**已保存**的自建库时，前端「重新定位…」提交的仍是【旧】路径
                //（盘上已改名/搬走，Directory.Exists 必然为 false），同时在 folderRelocations 里给出 Old → New 映射。
                // 旧实现按 incoming.SourceFolders 逐个 Directory.Exists，在本段就报「目录不存在：<旧路径>」，
                // 根本走不到下面第 2036 行起的重定位分支 —— 这就是「改名后点重新定位无法保存配置」的根因。
                // 现在：先按映射把待校验目标解析成**有效目录**再查存在性；新建库（existingLib is null）不做任何跳过。
                var relocationChecks = existingLib is not null && folderRelocations.Count > 0;
                var effectiveFolders = new List<string>(incoming.SourceFolders.Count);
                foreach (var f in incoming.SourceFolders)
                {
                    // 复审第十轮 B-8：\\server、//server、\\?\、\\.\ 开头一律拒绝（后两类会绕过首检进 Directory.Exists 触发出站 SMB）
                    if (f.StartsWith(@"\\") || f.StartsWith("//"))
                        return Results.Json(new { error = $"不支持网络共享路径（{f}），请选择本机硬盘目录" }, statusCode: 400);
                    var checkDir = f;
                    if (relocationChecks)
                    {
                        var normF = NormalizePathForCompare(f);
                        foreach (var (rawOld, rawNew) in folderRelocations)
                        {
                            if (!string.Equals(NormalizePathForCompare(rawOld), normF, StringComparison.OrdinalIgnoreCase)) continue;
                            // 映射目标同样不许是 UNC / 设备路径（与下面重定位分支的 IsUnsafeLocalPath 口径一致）
                            if (rawNew.StartsWith(@"\\") || rawNew.StartsWith("//"))
                                return Results.Json(new { error = $"不支持网络共享路径（{rawNew}），请选择本机硬盘目录" }, statusCode: 400);
                            checkDir = rawNew.Trim();
                            break;
                        }
                    }
                    if (!Directory.Exists(checkDir))
                        return Results.Json(new
                        {
                            error = string.Equals(checkDir, f, StringComparison.Ordinal)
                                ? $"目录不存在：{f}"
                                : $"新的文件夹不存在，请确认路径：{checkDir}"
                        }, statusCode: 400);
                    effectiveFolders.Add(checkDir);
                }
                // 同名顶层目录校验必须对「映射后的有效目录」做：否则「旧目录改名 + 新增与旧名同顶层名目录」
                // 会把已经不存在的旧名当占位而误报冲突。
                var (conflict, _) = LibraryIndexingCoordinator.CheckDuplicateTopFolders(effectiveFolders);
                if (conflict is not null)
                    return Results.Json(new { error = conflict }, statusCode: 400);

                // v1.3.3（模块 B）：自建库的存储位置由用户显式指定，且 .db 与 md\ 严格同级自包含。
                // - 新建库：必须填「存储位置」，否则 400 明确报错。绝不回落 C 盘 Documents，也不再默认 <源目录>\.landocshare-md。
                // - 编辑已有库：保留原有 DataDir / SourceMarkdownOutputDir / StorageRootDir（改显示名不静默挪目录；搬迁走迁移接口）。
                bool isExistingSourceLib = host.Config.Libraries.Any(l => l.Id.Equals(incoming.Id, StringComparison.OrdinalIgnoreCase));
                if (!isExistingSourceLib)
                {
                    var requestedStorage = (incoming.StorageRootDir ?? "").Trim();
                    if (requestedStorage.Length == 0) requestedStorage = (incoming.DataDir ?? "").Trim();
                    if (requestedStorage.Length == 0) requestedStorage = (incoming.SourceMarkdownOutputDir ?? "").Trim();   // 兼容老前端直传
                    if (requestedStorage.Length == 0)
                        return Results.Json(new
                        {
                            error = "请先指定知识库存储位置（用于存放本库的索引数据库 .db 与 Markdown 副本，建议选非系统盘目录）"
                        }, statusCode: 400);
                    if (IsUnsafeLocalPath(requestedStorage)) return UnsafePathError(requestedStorage);

                    var storageErr = SourceMarkdownDirPolicy.Validate(requestedStorage, MountedForbiddenRoots(host, incoming.Id));
                    if (storageErr is not null)
                        return Results.Json(new { error = $"知识库存储位置无效：{storageErr}" }, statusCode: 400);
                    var storageFull = Path.GetFullPath(requestedStorage);
                    if (!SourceMarkdownDirPolicy.IsWritable(storageFull))
                        return Results.Json(new { error = $"无法写入所选存储位置（{storageFull}），请换一个本机可写目录" }, statusCode: 400);

                    // 多库同选同一总目录：各自落到 <总目录>\<库名>_<库ID>，互不重叠（完全允许且自动隔离）
                    var exclusiveDir = SourceMarkdownDirPolicy.ResolveExclusiveLibraryDir(storageFull, incoming.Name, incoming.Id);
                    var collision = SourceMarkdownDirPolicy.CheckCollisionWithOtherLibraries(
                        storageFull, exclusiveDir, host.Config.Libraries, incoming.Id);
                    if (collision is not null)
                        return Results.Json(new { error = collision }, statusCode: 400);

                    incoming.StorageRootDir = Path.GetFullPath(requestedStorage);
                    incoming.DataDir = exclusiveDir;
                    incoming.SourceMarkdownOutputDir = "";   // 回归 DataDir\library.db + DataDir\md\ 严格同级自包含
                }
            }
            else
            {
                var dbPath = (incoming.MountedIndexDbPath ?? "").Trim();
                var mdDir = (incoming.MountedMarkdownDir ?? "").Trim();
                // P2-9：UNC / 设备路径一律拒绝。挂载接口对所有成员开放，
                // 不加这道校验就等于给普通成员一个「对内网主机发起 SMB 连接」的按钮。
                if (IsUnsafeLocalPath(dbPath)) return UnsafePathError(dbPath);
                if (IsUnsafeLocalPath(mdDir)) return UnsafePathError(mdDir);
                if (string.IsNullOrEmpty(dbPath) && string.IsNullOrEmpty(mdDir))
                    return Results.Json(new { error = "直接挂载模式下，请指定已有的 index.db 文件路径或 markdown 文件夹路径" }, statusCode: 400);
                if (!string.IsNullOrEmpty(dbPath))
                {
                    var (detMd, _, _, err) = LibraryIndex.InspectExistingIndexDb(dbPath);
                    if (err is not null)
                        return Results.Json(new { error = err }, statusCode: 400);
                    // 换了数据库源 / 现 Markdown 目录不存在 / 请求显式 reprobe=true 时才重新探测；
                    // 只改库名、改范围等绝不换掉用户正在用的目录。
                    var dbChanged = existingLib is null ||
                        !string.Equals(NormalizePathForCompare(existingLib.MountedIndexDbPath),
                                        NormalizePathForCompare(incoming.MountedIndexDbPath),
                                        StringComparison.OrdinalIgnoreCase);
                    var currentRoot = host.Coordinator.GetPrimaryOrById(incoming.Id)?.MarkdownRootDir ?? "";
                    bool rootUsable = !string.IsNullOrWhiteSpace(currentRoot) && Directory.Exists(currentRoot);
                    var userProvidedMd = !string.IsNullOrEmpty(mdDir);

                    if (reprobe)
                    {
                        // v1.3.2（反馈 #6）：显式「重新探测」是用户主动要求切回自动探测，探测结果优先。
                        if (!string.IsNullOrEmpty(detMd))
                        {
                            incoming.MountedMarkdownDir = detMd!;
                            incoming.MountedMarkdownDirSource = "Auto";   // 服务端探测填入
                        }
                        else if (!userProvidedMd && !string.IsNullOrEmpty(currentRoot))
                        {
                            incoming.MountedMarkdownDir = currentRoot;
                            incoming.MountedMarkdownDirSource = "Auto";
                        }
                    }
                    else if (userProvidedMd && string.Equals(incoming.MountedMarkdownDirSource, "Manual", StringComparison.OrdinalIgnoreCase))
                    {
                        // v1.3.2（反馈 #6）：用户手选的 Markdown 目录必须尊重，即使 DB 父目录也含 .md，
                        // 也绝不静默替换成探测结果。校验失败直接 400 说清原因。
                        string fullMd;
                        try { fullMd = Path.GetFullPath(mdDir); }
                        catch
                        {
                            return Results.Json(new { error = $"手选的 Markdown 目录路径无效：{mdDir}" }, statusCode: 400);
                        }
                        if (!Directory.Exists(fullMd))
                            return Results.Json(new { error = $"手选的 Markdown 目录不存在，请确认路径：{mdDir}" }, statusCode: 400);
                        incoming.MountedMarkdownDir = fullMd;
                        incoming.MountedMarkdownDirSource = "Manual";
                    }
                    else if (userProvidedMd)
                    {
                        // 目录带着 Auto 标记被回传：只有「换了库 / 现目录失效」时才重新探测覆盖
                        if ((dbChanged || !rootUsable) && !string.IsNullOrEmpty(detMd))
                        {
                            incoming.MountedMarkdownDir = detMd!;
                            incoming.MountedMarkdownDirSource = "Auto";
                        }
                        // 否则保持请求里的目录不动（来源仍是 Auto）
                    }
                    else
                    {
                        // 请求没带目录：换了库 / 现目录失效时重新探测切回 Auto；否则沿用现目录
                        if ((dbChanged || !rootUsable) && !string.IsNullOrEmpty(detMd))
                        {
                            incoming.MountedMarkdownDir = detMd!;
                            incoming.MountedMarkdownDirSource = "Auto";
                        }
                        else
                        {
                            incoming.MountedMarkdownDir = currentRoot;
                            if (string.IsNullOrWhiteSpace(incoming.MountedMarkdownDirSource))
                                incoming.MountedMarkdownDirSource = existingLib?.MountedMarkdownDirSource ?? "";
                        }
                    }
                }
                if (!string.IsNullOrEmpty(incoming.MountedMarkdownDir) && !Directory.Exists(incoming.MountedMarkdownDir))
                    return Results.Json(new { error = $"指定的 Markdown 目录不存在：{incoming.MountedMarkdownDir}" }, statusCode: 400);
            }

            // P2-9 / P2-17：新建库未显式给范围时默认「仅本机自用」，不继承全局默认（可能是部门共享）。
            var idx = host.Config.Libraries.FindIndex(l => l.Id.Equals(incoming.Id, StringComparison.OrdinalIgnoreCase));
            bool isNewLibrary = idx < 0;
            if (isNewLibrary && !Enum.IsDefined(incoming.Scope))
                incoming.Scope = ShareScope.LocalOnly;
            if (!string.IsNullOrWhiteSpace(incoming.DataDir) && IsUnsafeLocalPath(incoming.DataDir))
                return UnsafePathError(incoming.DataDir);

            if (incoming.Mode == LibraryMode.SourceFolders)
            {
                // v1.3.3（模块 B-2）：自建库的存储位置由用户显式指定、统一走强路径安全校验，不再默认 C 盘
                // Documents\LanDocShare，也不再默认 <源目录>\.landocshare-md；「非管理员强制覆写 DataDir 回 C 盘」
                // 那条老规则已删除（它会让所有普通成员的自建库都挤在系统盘，违反「.db 与 .md 同目录自包含」）。
                if (isNewLibrary)
                {
                    if (string.IsNullOrWhiteSpace(incoming.DataDir))
                        return Results.Json(new
                        {
                            error = "请先指定知识库存储位置（用于存放本库的索引数据库 .db 与 Markdown 副本，建议选非系统盘目录）"
                        }, statusCode: 400);
                    var dataErr = SourceMarkdownDirPolicy.Validate(incoming.DataDir, MountedForbiddenRoots(host, incoming.Id));
                    if (dataErr is not null)
                        return Results.Json(new { error = $"知识库存储位置无效：{dataErr}" }, statusCode: 400);
                    incoming.DataDir = Path.GetFullPath(incoming.DataDir);
                }
                else if (existingLib is not null)
                {
                    // 编辑已有库：磁盘位置一律以已保存配置为准（改显示名 / 改范围绝不静默挪动目录；搬迁走 migrate-storage）。
                    incoming.DataDir = existingLib.DataDir;
                    incoming.SourceMarkdownOutputDir = existingLib.SourceMarkdownOutputDir ?? "";
                    incoming.StorageRootDir = existingLib.StorageRootDir ?? "";
                }
            }
            else if (!host.IsCurrentUserAdmin || isNewLibrary && string.IsNullOrWhiteSpace(incoming.DataDir))
            {
                // 挂载库（MountedIndex）保持原有旁路只读逻辑：旁路索引与日志一律落在本地应用数据目录，
                // 确保对被挂载的原库目录 0 写入（复审 P1-15 / P2-17 的承诺不变）。
                incoming.DataDir = WorkspaceConfig.DefaultLibraryDir($"{incoming.Name}_{incoming.Id}");
            }

            // v1.3.3（模块 A）：已保存的自建库换了源文件夹时，先做「零重转重定位」再保存。
            // 顺序很关键：source_path 必须在 UpdateProfile 之前就指向 newFolder，
            // 否则 ReloadLibraries → WithdrawUnconfiguredSources 会把整库误撤回成一堆「缺失」。
            if (folderRelocations.Count > 0)
            {
                if (incoming.Mode != LibraryMode.SourceFolders || existingLib is null)
                    return Results.Json(new { error = "只有已保存的自建库支持「重新定位源文件夹」；新建库请直接选择正确的文件夹" }, statusCode: 400);

                var planned = new List<(string OldFull, string NewFull)>();
                foreach (var (rawOld, rawNew) in folderRelocations)
                {
                    string oldFull, newFull;
                    try
                    {
                        oldFull = Path.GetFullPath(rawOld.Trim());
                        newFull = Path.GetFullPath(rawNew.Trim());
                    }
                    catch
                    {
                        return Results.Json(new { error = $"重新定位的路径无效：{rawOld} → {rawNew}" }, statusCode: 400);
                    }
                    if (IsUnsafeLocalPath(rawOld) || IsUnsafeLocalPath(rawNew))
                        return UnsafePathError(rawNew);
                    if (!existingLib.SourceFolders.Any(f =>
                            string.Equals(NormalizePathForCompare(f), NormalizePathForCompare(oldFull), StringComparison.OrdinalIgnoreCase)))
                        return Results.Json(new { error = $"「{rawOld}」不在该知识库的源文件夹列表里，无法重新定位" }, statusCode: 400);
                    if (!Directory.Exists(newFull))
                        return Results.Json(new { error = $"新的文件夹不存在，请确认路径：{rawNew}" }, statusCode: 400);
                    if (!planned.Any(x => string.Equals(x.OldFull, oldFull, StringComparison.OrdinalIgnoreCase)))
                        planned.Add((oldFull, newFull));
                }

                // 替换后的整组源文件夹必须仍能通过「同名顶层文件夹」校验，否则相对路径会互相覆盖
                var projected = projectedFolderList(incoming.SourceFolders, existingLib.SourceFolders, planned);
                var (conflict, _) = LibraryIndexingCoordinator.CheckDuplicateTopFolders(projected);
                if (conflict is not null)
                    return Results.Json(new { error = conflict }, statusCode: 400);

                if (!host.Coordinator.WaitLibraryIdle(incoming.Id, TimeSpan.FromSeconds(90), ctx.RequestAborted))
                    return Results.Json(new { error = "该库正在扫描（或排队），请先点「停止扫描」或稍后再试重新定位" }, statusCode: 409);

                var live = host.Coordinator.GetPrimaryOrById(incoming.Id);
                if (live is null)
                    return Results.Json(new { error = "该库当前不可用（索引未加载），暂时无法重新定位；可先修好该库再试" }, statusCode: 400);

            // v1.3.4 #2：平面重定位全部一次性提交（两阶段，支持 A↔B 顶层目录名互换）
            var batch = planned
                .Select(p => (OldFolder: p.OldFull, NewFolder: p.NewFull,
                    OldTop: LibraryIndexingCoordinator.GetFolderTopName(p.OldFull),
                    NewTop: LibraryIndexingCoordinator.GetFolderTopName(p.NewFull)))
                .ToList();
            var rst = live.RelocateSourceFoldersBatch(batch);
            if (rst is null)
                return Results.Json(new { error = "重新定位失败：该库不支持就地改路径（可能在迁移中或已释放），请稍后重试" }, statusCode: 400);

            incoming.SourceFolders = projected;
            }

            if (idx >= 0)
                host.Config.Libraries[idx] = incoming;
            else
                host.Config.Libraries.Add(incoming);

            host.SaveConfig();
            host.Coordinator.ReloadLibraries();

            // v1.3.2（反馈 #3）：按变更差异精准调度。旧实现在这里无条件 TriggerImmediateScanAll()——
            // 保存任何一个库（哪怕只改了个名字）都会把所有自建库强制全量重扫、所有挂载库整库重读。
            // 现在只有「新建自建库 / 源目录或数据目录变化」才排这一个库；
            // 「新建挂载库 / 换 DB / 换 Markdown 目录」由 ReloadLibraries 重建索引时登记的 _mountNeedsFirstSync
            // 自动排一次增量同步；只改名称 / 共享范围 / 授权名单则零扫描。
            // TriggerImmediateScanAll() 只留给右上角显式的全局「立即扫描更新」。
            if (incoming.Mode == LibraryMode.SourceFolders)
            {
                bool sourceStructureChanged = isNewLibrary
                    || !string.Equals(NormalizePathForCompare(existingLib?.DataDir), NormalizePathForCompare(incoming.DataDir), StringComparison.OrdinalIgnoreCase)
                    || !SameFolderSet(existingLib?.SourceFolders, incoming.SourceFolders);
                if (sourceStructureChanged)
                    host.Coordinator.ScanLibraryWithState(incoming.Id);   // 只排这一个库，不牵连其它库
            }
            bool newlyEnabledDeptShare =
                !host.Config.Paused &&
                incoming.Enabled &&
                incoming.Scope == ShareScope.Department &&
                (existingLib is null || !existingLib.Enabled || existingLib.Scope != ShareScope.Department);

            if (host.GetSharedLibraries().Count == 0)
                host.Federation.ClearSharingHealthBlockOptimistically();

            object? sharingPreflight = null;
            if (newlyEnabledDeptShare)
                sharingPreflight = await RunSharingEnablePreflightAsync(host, ctx.RequestAborted);
            else
                // 挂载库：mountChanged 时 ReloadLibraries 已重建索引并登记 _mountNeedsFirstSync，这里无需再触发。
                _ = host.Federation.SendHeartbeatOnceAsync();

            return Results.Json(new { ok = true, library = incoming, sharingPreflight });
        });

        app.MapPost("/api/v2/admin/libraries/delete", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var id = doc.RootElement.TryGetProperty("id", out var p) ? p.GetString() ?? "" : "";
            if (host.Coordinator.IsLibraryMigrating(id)) return Results.Json(new { ok = false, error = "该知识库正在迁移存储位置，请等待完成后再操作" }, statusCode: 409);
            host.Config.Libraries.RemoveAll(l => l.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            host.SaveConfig();
            host.Coordinator.ReloadLibraries();
            if (host.GetSharedLibraries().Count == 0)
                host.Federation.ClearSharingHealthBlockOptimistically();
            _ = host.Federation.SendHeartbeatOnceAsync();
            return Results.Json(new { ok = true });
        });

        // 只更新一张卡片对应的库（用户诉求：只想更新这一个知识库）
        app.MapPost("/api/v2/admin/libraries/scan-one", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var libId = doc.RootElement.TryGetProperty("libId", out var lp) ? lp.GetString() : null;
            // v1.3.4 #3：迁移中的库索引已被摘下（ResolveTargetLibrary 会 404），所以**先**判迁移状态
            if (!string.IsNullOrWhiteSpace(libId) && host.Coordinator.IsLibraryMigrating(libId))
                return Results.Json(new { ok = false, error = "该知识库正在迁移存储位置，请等待完成后再操作" }, statusCode: 409);
            // P2-1：显式传了 libId 但查无此库 → 404。不能走 GetPrimaryOrById 的「回落主库」，
            // 否则前端点了一张已经被删掉的卡片的「立即更新」，实际扫的是另一个库。
            var target = ResolveTargetLibrary(host, libId);
            if (target is null) return Results.Json(new { ok = false, error = "没有这个知识库" }, statusCode: 404);

            // v1.3.2（反馈 #8）：返回受理状态——"running"（已开始）或 "queued"（已有其它库在转换，已加入队列）。
            // 前端据此区分提示，并在卡片上展示「排队中」。
            var (taskId, state) = host.Coordinator.ScanLibraryWithState(target.Profile.Id);
            return Results.Json(new { ok = true, taskId, state });
        });

        app.MapPost("/api/v2/admin/libraries/scan", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var action = doc.RootElement.TryGetProperty("action", out var a) ? a.GetString() ?? "start" : "start";
            if (action == "stop")
                host.Coordinator.StopCurrentScan();
            else
                host.Coordinator.TriggerImmediateScanAll();
            return Results.Json(new { ok = true });
        });

        app.MapPost("/api/v2/admin/libraries/prune", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var libId = doc.RootElement.TryGetProperty("libId", out var p) ? p.GetString() : null;
            var target = ResolveTargetLibrary(host, libId);
            if (target is null)
                return Results.Json(new { ok = false, removed = 0, error = "没有这个知识库" }, statusCode: 404);
            if (target.HasUnreachableSourceFolder(out string unreachable))
                return Results.Json(new
                {
                    ok = false, removed = 0,
                    error = $"有源目录现在访问不到（{unreachable}），可能是共享盘掉线或移动硬盘没插。表里的「缺失」可能只是这次没扫到，为避免把整批索引清掉，等它恢复后再清理。"
                }, statusCode: 409);
            int removed = target.PruneGoneDocuments();
            host.Coordinator.RefreshSnapshotForLibrary(target);
            return Results.Json(new { ok = true, removed });
        });

        app.MapPost("/api/v2/admin/libraries/failures", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var libId = root.TryGetProperty("libId", out var lp) ? lp.GetString() : null;
            var action = root.TryGetProperty("action", out var ap) ? ap.GetString() ?? "retry" : "retry";
            var relPath = root.TryGetProperty("relPath", out var rp) ? rp.GetString() : null;

            var target = ResolveTargetLibrary(host, libId);
            if (target is null) return Results.Json(new { ok = false, error = "没有这个知识库" }, statusCode: 404);

            if (action == "ignore" && !string.IsNullOrEmpty(relPath))
            {
                target.SetFailureIgnored(relPath!, true);
            }
            else if (action == "retry-relaxed" && !string.IsNullOrEmpty(relPath))
            {
                // v1.3.2 #4：单篇「提高限额并重试」——登记一次性放宽覆盖（当前上限 ×3 且至少 500 MB / 200M 字符），
                // 清除失败指纹并单库定向入队。其它库完全不受影响。
                host.Coordinator.RetryRelaxed(target.Profile.Id, relPath!);
            }
            else if (action == "unignore" && !string.IsNullOrEmpty(relPath))
            {
                // v1.3.2（反馈 #1）：保留记录但取消忽略标记（下次同版本仍会被 sameVer / attempts 规则挡住，
                // 想真正重试同一版本请用 restore-retry）。
                target.SetFailureIgnored(relPath!, false);
            }
            else if (action == "restore-retry" && !string.IsNullOrEmpty(relPath))
            {
                // v1.3.2（反馈 #1）：恢复并重试——删除该文件的失败记录与忽略标记（连同 size+mtime 指纹），
                // 只把这一个库排进定向队列。其它库完全不受影响。
                host.Coordinator.RestoreAndRetryFailure(target.Profile.Id, relPath!);
            }
            else if (action == "retry-all")
            {
                // 只排这个库：此前触发的是全局扫描，而全局扫描第一段就是挂载库、且带 force，
                // 重试一篇失败文档会把 1.4 万篇的挂载库整库重读一遍（2026-11-30 用户实测）。
                host.Coordinator.RetryFailures(target.Profile.Id, null);
            }
            else if (!string.IsNullOrEmpty(relPath))
            {
                host.Coordinator.RetryFailures(target.Profile.Id, relPath);
            }
            host.Coordinator.RefreshSnapshotForLibrary(target);
            return Results.Json(new { ok = true });
        });

        // v1.3.2 #7：自建库 Markdown 副本目录安全迁移（零重转：索引 rel_path 不变，只搬 .md 文件）
        app.MapPost("/api/v2/admin/libraries/migrate-markdown", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var libId = root.TryGetProperty("libId", out var lp) ? lp.GetString() ?? "" : "";
            var targetDir = (root.TryGetProperty("targetDir", out var tp) ? tp.GetString() ?? "" : "").Trim();
            bool cleanupOld = root.TryGetProperty("cleanupOld", out var coEl) && coEl.ValueKind == JsonValueKind.True;

            // v1.3.4 #3：先判迁移状态（迁移中索引已被摘下，ResolveTargetLibrary 会 404）
            if (host.Coordinator.IsLibraryMigrating(libId))
                return Results.Json(new { ok = false, error = "该知识库正在迁移存储位置，请等待完成后再操作" }, statusCode: 409);
            var target = ResolveTargetLibrary(host, libId);
            if (target is null) return Results.Json(new { ok = false, error = "没有这个知识库" }, statusCode: 404);
            if (target.Profile.Mode != LibraryMode.SourceFolders)
                return Results.Json(new { ok = false, error = "只有自建库（源目录转换）的 Markdown 副本支持迁移；挂载库没有本地副本" }, statusCode: 400);

            var oldRoot = target.MarkdownRootDir;
            if (string.IsNullOrWhiteSpace(oldRoot) || !Directory.Exists(oldRoot))
                return Results.Json(new { ok = false, error = "当前副本目录不存在或尚未建立，无需迁移" }, statusCode: 400);

            // 1) 目标目录合法性（普通成员也可迁移自己的副本，但必须过硬安全守卫）
            if (IsUnsafeLocalPath(targetDir)) return UnsafePathError(targetDir);
            var mdErr = SourceMarkdownDirPolicy.Validate(targetDir, MountedForbiddenRoots(host, target.Profile.Id));
            if (mdErr is not null)
                return Results.Json(new { ok = false, error = $"目标目录无效：{mdErr}" }, statusCode: 400);
            var newRoot = Path.GetFullPath(targetDir);
            var oldFull = Path.GetFullPath(oldRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var newFull = newRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (oldFull.Equals(newFull, StringComparison.OrdinalIgnoreCase))
                return Results.Json(new { ok = false, error = "新目录与当前副本目录相同" }, statusCode: 400);
            if (LibraryIndexingCoordinator.IsUnderAnyRoot(newFull, [oldFull]) || LibraryIndexingCoordinator.IsUnderAnyRoot(oldFull, [newFull]))
                return Results.Json(new { ok = false, error = "新目录与当前副本目录互相包含，无法迁移" }, statusCode: 400);
            // v1.3.4 #7：与 /migrate-storage 一致的非空目标目录拦截——旧兼容路由不能覆盖用户目录里的已有文件
            if (Directory.Exists(newFull) && Directory.EnumerateFileSystemEntries(newFull).Any())
                return Results.Json(new { ok = false, error = $"目标目录已存在且非空：{newFull}，请另选一个空目录" }, statusCode: 400);

            // 2) 停止/等待该库当前扫描（按库协调锁：等活跃位与排队位都空闲，确保无并发写入）
            if (!host.Coordinator.WaitLibraryIdle(target.Profile.Id, TimeSpan.FromSeconds(90), ctx.RequestAborted))
                return Results.Json(new { ok = false, error = "该库正在扫描（或排队），请先点「停止扫描」或稍后再试" }, statusCode: 409);

            bool createdNewRoot = !Directory.Exists(newFull);
            var originalMdDir = host.Config.Libraries.FirstOrDefault(l => l.Id.Equals(target.Profile.Id, StringComparison.OrdinalIgnoreCase))?.SourceMarkdownOutputDir ?? "";
            try
            {
                // 3) 仅复制现有 .md 副本并校验文件数与字节数一致
                var oldFiles = Directory.EnumerateFiles(oldFull, "*.md", SearchOption.AllDirectories)
                    .Select(f => (Full: f, Rel: Path.GetRelativePath(oldFull, f)))
                    .ToList();
                long totalBytes = oldFiles.Sum(f => { try { return new FileInfo(f.Full).Length; } catch { return 0L; } });
                try
                {
                    var newDrive = Path.GetPathRoot(newFull) ?? "";
                    var driveInfo = new DriveInfo(newDrive);
                    if (driveInfo.IsReady && driveInfo.AvailableFreeSpace < totalBytes + (64L << 20))
                        return Results.Json(new { ok = false, error = $"目标盘可用空间不足：需约 {Math.Max(1, totalBytes / (1024 * 1024))} MB（含余量），当前可用 {driveInfo.AvailableFreeSpace / (1024 * 1024)} MB" }, statusCode: 400);
                }
                catch { /* 拿不到盘信息时继续，后面复制失败会回滚 */ }

                SourceMarkdownDirPolicy.CreateHidden(Path.GetDirectoryName(newFull)!);
                long copiedBytes = 0;
                int copiedCount = 0;
                // v1.3.4 #1/#7：与 /migrate-storage 同款的「逐文件清单」——校验与清理都只认它
                var copiedManifest = new List<(string SrcPath, string DestPath, long Bytes)>();
                foreach (var f in oldFiles)
                {
                    ctx.RequestAborted.ThrowIfCancellationRequested();
                    var dest = Path.Combine(newFull, f.Rel);
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    File.Copy(f.Full, dest, overwrite: true);
                    copiedCount++;
                    copiedBytes += new FileInfo(dest).Length;
                    copiedManifest.Add((f.Full, dest, SafeFileLength(f.Full)));
                }
                if (copiedCount != oldFiles.Count || copiedBytes != totalBytes)
                    throw new IOException($"复制后校验不一致（源 {oldFiles.Count} 个/{totalBytes} 字节，目标 {copiedCount} 个/{copiedBytes} 字节）");

                // 4) 原子保存新 SourceMarkdownOutputDir 并热切换（索引 rel_path 不变，零重转）。
                // 注意：这里就地改属性后 ReloadLibraries 的重建条件无法识别变化（existing.Profile 与 lib 是同一引用），
                // 所以必须显式 SwitchMarkdownRootDir 热切换副本目录；ReloadLibraries 只是同步 Profile 引用与监听器。
                var libIdx = host.Config.Libraries.FindIndex(l => l.Id.Equals(target.Profile.Id, StringComparison.OrdinalIgnoreCase));
                if (libIdx < 0)
                    throw new InvalidOperationException("库配置已被移除");
                host.Config.Libraries[libIdx].SourceMarkdownOutputDir = newFull;
                host.SaveConfig();
                host.Coordinator.ReloadLibraries();
                var reloaded = host.Coordinator.GetPrimaryOrById(target.Profile.Id);
                reloaded?.SwitchMarkdownRootDir(newFull);   // 热切换（自建库专用；挂载库忽略）
                if (reloaded is null || !string.Equals(NormalizePathForCompare(reloaded.MarkdownRootDir), NormalizePathForCompare(newFull), StringComparison.OrdinalIgnoreCase))
                {
                    var unavail = host.Coordinator.UnavailableLibraries.GetValueOrDefault(target.Profile.Id, "");
                    throw new InvalidOperationException(
                        $"切换后索引未指向新目录（当前：{reloaded?.MarkdownRootDir ?? "（库不可用）"}{(string.IsNullOrEmpty(unavail) ? "" : "：" + unavail)}），将回滚配置");
                }

                // 补抄：切换前后监听快速通道可能又往旧目录写了副本——一并搬过来（纯 .md 副本，安全）
                foreach (var f in Directory.EnumerateFiles(oldFull, "*.md", SearchOption.AllDirectories))
                {
                    var rel = Path.GetRelativePath(oldFull, f);
                    var dest = Path.Combine(newFull, rel);
                    if (File.Exists(dest)) continue;
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    try { File.Copy(f, dest, overwrite: true); } catch { }
                }

                // 5) 增量校对一遍（已知文档按 size+mtime 跳过，零重转；只补漏网的新文档）
                host.Coordinator.ScanLibraryWithState(target.Profile.Id);

                string? cleanupNote = null;
                var preservedItems = new List<string>();
                if (cleanupOld)
                {
                    // v1.3.4 #1/#7：只删清单内已校验通过的源文件，再向上裁剪空目录；清单外的文件/子目录原样保留
                    var (_, undeleted, preserved) = CleanupByManifest(copiedManifest, [oldFull]);
                    preservedItems = preserved;
                    var parts = new List<string>();
                    if (preserved.Count == 0)
                        parts.Add("旧副本目录已清理");
                    else
                        parts.Add($"旧副本目录已清理（保留了 {preserved.Count} 项未迁移文件/子目录：{SummarizeItems(preserved)}）");
                    if (undeleted > 0)
                        parts.Add($"另有 {undeleted} 个已迁移源文件被占用未能删除，请稍后手工清理：{oldFull}");
                    cleanupNote = string.Join("；", parts);
                }
                else
                {
                    preservedItems = EnumerateRemainingItems([oldFull]);
                }

                return Results.Json(new
                {
                    ok = true,
                    migratedFiles = copiedCount,
                    migratedBytes = copiedBytes,
                    newDir = newFull,
                    preservedItems,
                    note = cleanupNote ?? ""
                });
            }
            catch (OperationCanceledException)
            {
                RollbackMarkdownDir(host, target.Profile.Id, originalMdDir);
                return Results.Json(new { ok = false, error = "迁移已取消，旧路径未变" }, statusCode: 400);
            }
            catch (Exception ex)
            {
                // 中途失败：恢复旧配置路径（复制/校验失败时配置本来就没改过，恢复是幂等的）并清理半成品
                RollbackMarkdownDir(host, target.Profile.Id, originalMdDir);
                try
                {
                    if (createdNewRoot && Directory.Exists(newFull)) Directory.Delete(newFull, recursive: true);
                }
                catch { }
                return Results.Json(new { ok = false, error = $"迁移失败，已保持旧路径：{ex.Message}" }, statusCode: 500);
            }
        });


        // v1.3.3（模块 A）：源文件夹更名 / 移动后的「零重转重定位」
        app.MapPost("/api/v2/admin/libraries/relocate-folder", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var libId = (root.TryGetProperty("libId", out var lp) ? lp.GetString() ?? "" : "").Trim();
            var oldFolder = (root.TryGetProperty("oldFolder", out var op) ? op.GetString() ?? "" : "").Trim();
            var newFolder = (root.TryGetProperty("newFolder", out var np) ? np.GetString() ?? "" : "").Trim();

            if (libId.Length == 0 || oldFolder.Length == 0 || newFolder.Length == 0)
                return Results.Json(new { ok = false, error = "请提供知识库、原文件夹与新文件夹" }, statusCode: 400);
            if (IsUnsafeLocalPath(oldFolder) || IsUnsafeLocalPath(newFolder))
                return UnsafePathError(newFolder);

            var libIdx = host.Config.Libraries.FindIndex(l => l.Id.Equals(libId, StringComparison.OrdinalIgnoreCase));
            if (libIdx < 0) return Results.Json(new { ok = false, error = "没有这个知识库" }, statusCode: 404);
            if (host.Coordinator.IsLibraryMigrating(libId)) return Results.Json(new { ok = false, error = "该知识库正在迁移存储位置，请等待完成后再操作" }, statusCode: 409);
            var prof = host.Config.Libraries[libIdx];
            if (prof.Mode != LibraryMode.SourceFolders)
                return Results.Json(new { ok = false, error = "只有自建库（源目录转换）支持重新定位源文件夹" }, statusCode: 400);

            string oldFull, newFull;
            try
            {
                oldFull = Path.GetFullPath(oldFolder);
                newFull = Path.GetFullPath(newFolder);
            }
            catch
            {
                return Results.Json(new { ok = false, error = "路径无效，请重新选择" }, statusCode: 400);
            }
            if (!prof.SourceFolders.Any(f => string.Equals(
                    NormalizePathForCompare(f), NormalizePathForCompare(oldFull), StringComparison.OrdinalIgnoreCase)))
                return Results.Json(new { ok = false, error = "该文件夹不在这个知识库的源文件夹列表里" }, statusCode: 400);
            if (!Directory.Exists(newFull))
                return Results.Json(new { ok = false, error = $"新的文件夹不存在，请确认路径：{newFull}" }, statusCode: 400);

            var projected = prof.SourceFolders
                .Select(f => string.Equals(NormalizePathForCompare(f), NormalizePathForCompare(oldFull), StringComparison.OrdinalIgnoreCase) ? newFull : f)
                .ToList();
            var (conflict, _) = LibraryIndexingCoordinator.CheckDuplicateTopFolders(projected);
            if (conflict is not null) return Results.Json(new { ok = false, error = conflict }, statusCode: 400);

            if (!host.Coordinator.WaitLibraryIdle(libId, TimeSpan.FromSeconds(90), ctx.RequestAborted))
                return Results.Json(new { ok = false, error = "该库正在扫描（或排队），请先点「停止扫描」或稍后再试" }, statusCode: 409);

            var live = host.Coordinator.GetPrimaryOrById(libId);
            if (live is null)
                return Results.Json(new { ok = false, error = "该库当前不可用（索引未加载），暂时无法重新定位" }, statusCode: 400);

            var oldTop = LibraryIndexingCoordinator.GetFolderTopName(oldFull);
            var newTop = LibraryIndexingCoordinator.GetFolderTopName(newFull);
            if (!string.Equals(oldTop, newTop, StringComparison.OrdinalIgnoreCase) && projected.Any(f =>
                    !string.Equals(NormalizePathForCompare(f), NormalizePathForCompare(newFull), StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(LibraryIndexingCoordinator.GetFolderTopName(Path.GetFullPath(f)), newTop, StringComparison.OrdinalIgnoreCase)))
                return Results.Json(new { ok = false, error = $"新文件夹的顶层目录名「{newTop}」与库内其它源文件夹重名，库内相对路径会冲突，请改名或选择上级目录" }, statusCode: 400);

            // v1.3.4 #2：多对多重定位一次性提交（两阶段），并回报汇总
            var rst = live.RelocateSourceFolder(oldFull, newFull, oldTop, newTop);
            if (rst is null)
                return Results.Json(new { ok = false, error = "重新定位失败：该库不支持就地改路径（可能在迁移中或已释放），请稍后重试" }, statusCode: 400);

            // 磁盘与索引都改好了，最后才动配置：source_path 已经指向 newFull，绝不会被 WithdrawUnconfiguredSources 误撤回
            host.Config.Libraries[libIdx].SourceFolders = projected;
            host.SaveConfig();
            host.Coordinator.ReloadLibraries();
            host.Coordinator.ScanLibraryWithState(libId);   // 一次轻量增量扫：未变文件全跳过，零重转
            var afterRelocate = host.Coordinator.GetPrimaryOrById(libId);
            if (afterRelocate is not null) host.Coordinator.RefreshSnapshotForLibrary(afterRelocate);
            _ = host.Federation.SendHeartbeatOnceAsync();

            return Results.Json(new
            {
                ok = true,
                updatedDocs = rst.Value.UpdatedDocs,
                updatedFailures = rst.Value.UpdatedFailures,
                movedMarkdownDir = rst.Value.MovedMdDir,
                oldFolder = oldFull,
                newFolder = newFull,
                sourceFolders = projected
            });
        });

        // v1.3.3（模块 B-3）：整库安全迁移——library.db + landoc_meta.db + logs\ + md\ 一起搬到新的独立库目录，零重转
        app.MapPost("/api/v2/admin/libraries/migrate-storage", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var libId = (root.TryGetProperty("libId", out var lp) ? lp.GetString() ?? "" : "").Trim();
            var targetDir = (root.TryGetProperty("targetDir", out var tp) ? tp.GetString() ?? "" : "").Trim();
            bool cleanupOld = root.TryGetProperty("cleanupOld", out var coEl) && coEl.ValueKind == JsonValueKind.True;

            var libIdx = host.Config.Libraries.FindIndex(l => l.Id.Equals(libId, StringComparison.OrdinalIgnoreCase));
            if (libIdx < 0) return Results.Json(new { ok = false, error = "没有这个知识库" }, statusCode: 404);
            if (host.Coordinator.IsLibraryMigrating(libId)) return Results.Json(new { ok = false, error = "该知识库正在迁移存储位置，请等待完成后再操作" }, statusCode: 409);
            var prof = host.Config.Libraries[libIdx];
            if (prof.Mode != LibraryMode.SourceFolders)
                return Results.Json(new { ok = false, error = "只有自建库（源目录转换）支持整库迁移存储位置；挂载库没有本地副本" }, statusCode: 400);
            if (string.IsNullOrWhiteSpace(targetDir))
                return Results.Json(new { ok = false, error = "请先选择新的存储位置" }, statusCode: 400);
            if (IsUnsafeLocalPath(targetDir)) return UnsafePathError(targetDir);

            var targetErr = SourceMarkdownDirPolicy.Validate(targetDir, MountedForbiddenRoots(host, libId));
            if (targetErr is not null)
                return Results.Json(new { ok = false, error = $"目标存储位置无效：{targetErr}" }, statusCode: 400);
            var targetFull = Path.GetFullPath(targetDir);
            if (!SourceMarkdownDirPolicy.IsWritable(targetFull))
                return Results.Json(new { ok = false, error = $"无法写入目标目录（{targetFull}），请换一个本机可写目录" }, statusCode: 400);

            var newExclusiveDir = SourceMarkdownDirPolicy.ResolveExclusiveLibraryDir(targetFull, prof.Name, prof.Id);
            var collision = SourceMarkdownDirPolicy.CheckCollisionWithOtherLibraries(targetFull, newExclusiveDir, host.Config.Libraries, libId);
            if (collision is not null) return Results.Json(new { ok = false, error = collision }, statusCode: 400);

            var live = host.Coordinator.GetPrimaryOrById(libId);
            var oldDataDir = prof.DataDir;
            var originalStorageRoot = prof.StorageRootDir ?? "";
            var originalSmdDir = prof.SourceMarkdownOutputDir ?? "";
            var oldMdRoot = live?.MarkdownRootDir
                ?? (string.IsNullOrWhiteSpace(prof.SourceMarkdownOutputDir) ? Path.Combine(prof.DataDir, "md") : prof.SourceMarkdownOutputDir!);
            string oldDataFull, oldMdFull;
            try
            {
                oldDataFull = Path.GetFullPath(oldDataDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                oldMdFull = Path.GetFullPath(oldMdRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }
            catch
            {
                return Results.Json(new { ok = false, error = "当前存储位置无法解析，请检查库配置" }, statusCode: 400);
            }
            var newFull = newExclusiveDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (newFull.Equals(oldDataFull, StringComparison.OrdinalIgnoreCase)
                || LibraryIndexingCoordinator.IsUnderAnyRoot(newFull, [oldDataFull, oldMdFull])
                || LibraryIndexingCoordinator.IsUnderAnyRoot(oldDataFull, [newFull]))
                return Results.Json(new { ok = false, error = "新位置与当前库目录相同或互相包含，请另选一个目录" }, statusCode: 400);
            if (Directory.Exists(newFull) && Directory.EnumerateFileSystemEntries(newFull).Any())
                return Results.Json(new { ok = false, error = $"目标目录已存在且非空：{newFull}，请另选一个空目录或上级总目录" }, statusCode: 400);

            // 迁移前的文档数（含撤回）：摘库后索引已 Dispose 就读不到了，必须提前取
            int docsBefore = live?.Stats(includeWithdrawn: true) ?? 0;

            // ---- 摘库：等空闲 → 刷盘 → 摘除 → Dispose → 清连接池（释放 Windows 文件锁）----
            if (!host.Coordinator.TryDetachLibraryForMigration(libId, TimeSpan.FromSeconds(90), ctx.RequestAborted,
                    out _, out var detachError))
                return Results.Json(new { ok = false, error = detachError }, statusCode: 409);

            bool createdNewRoot = !Directory.Exists(newFull);
            try
            {
                // ---- 复制：library.db / landoc_meta.db / logs\* → newExclusiveDir\；md\* → newExclusiveDir\md\ ----
                // v1.3.4 #1：复制阶段同时构建「唯一逐文件清单」，后续校验与清理都只认这份清单——
                // 旧目录里没被复制的东西（用户自己放进去的说明文件、别的子目录）绝不在删除范围里。
                long needBytes = 0;
                foreach (var f in EnumerateFilesSafe(oldDataFull)) needBytes += SafeFileLength(f);
                if (!string.Equals(oldMdFull, oldDataFull, StringComparison.OrdinalIgnoreCase))
                    foreach (var f in EnumerateFilesSafe(oldMdFull)) needBytes += SafeFileLength(f);
                try
                {
                    var di = new DriveInfo(Path.GetPathRoot(newFull) ?? "");
                    if (di.IsReady && di.AvailableFreeSpace < needBytes + (64L << 20))
                        throw new InvalidOperationException($"目标盘可用空间不足：需约 {Math.Max(1, needBytes / (1024 * 1024))} MB（含余量），当前可用 {di.AvailableFreeSpace / (1024 * 1024)} MB");
                }
                catch { /* 拿不到盘信息继续，后面复制失败会回滚 */ }

                Directory.CreateDirectory(newFull);
                var copiedManifest = new List<(string SrcPath, string DestPath, long Bytes)>();
                foreach (var f in Directory.EnumerateFiles(oldDataFull, "*.db", SearchOption.TopDirectoryOnly))
                {
                    ctx.RequestAborted.ThrowIfCancellationRequested();
                    var dest = Path.Combine(newFull, Path.GetFileName(f));
                    File.Copy(f, dest, overwrite: true);
                    copiedManifest.Add((f, dest, SafeFileLength(f)));
                }
                var oldLogs = Path.Combine(oldDataFull, "logs");
                if (Directory.Exists(oldLogs))
                    copiedManifest.AddRange(CopyTreeWithManifest(oldLogs, Path.Combine(newFull, "logs")));
                var newMdDir = Path.Combine(newFull, "md");
                copiedManifest.AddRange(CopyTreeWithManifest(oldMdFull, newMdDir));

                // ---- 校验：清单里每个目标文件都存在且字节数一致（逐条核验，不比对目录总数）----
                long expectBytes = 0;
                int expectCount = copiedManifest.Count;
                foreach (var m in copiedManifest)
                {
                    expectBytes += m.Bytes;
                    if (!File.Exists(m.DestPath))
                        throw new IOException($"复制后校验失败：目标文件缺失 {m.DestPath}");
                    if (SafeFileLength(m.DestPath) != m.Bytes)
                        throw new IOException($"复制后校验失败：目标文件字节数不一致 {m.DestPath}（源 {m.Bytes}，目标 {SafeFileLength(m.DestPath)}）");
                }
                int gotCount = expectCount;
                long gotBytes = expectBytes;

                // ---- 原子更新配置：StorageRootDir / DataDir / SourceMarkdownOutputDir="" ----
                prof.StorageRootDir = targetFull;
                prof.DataDir = newFull;
                prof.SourceMarkdownOutputDir = "";
                host.SaveConfig();
                host.Coordinator.ReattachAfterMigration(libId);

                var reloaded = host.Coordinator.GetPrimaryOrById(libId);
                var unavailable = host.Coordinator.UnavailableLibraries.GetValueOrDefault(libId, "");
                if (reloaded is null ||
                    !string.Equals(NormalizePathForCompare(reloaded.PrimaryDbPath), NormalizePathForCompare(Path.Combine(newFull, "library.db")), StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(NormalizePathForCompare(reloaded.MarkdownRootDir), NormalizePathForCompare(newMdDir), StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"切换后索引未指向新目录（当前：{reloaded?.PrimaryDbPath ?? "（库不可用）"}{(string.IsNullOrEmpty(unavailable) ? "" : "：" + unavailable)}），将回滚配置");
                }
                // 文档数一致性：迁移前后必须完全一样（零重转）
                int docsAfter = reloaded.Stats(includeWithdrawn: true);
                if (docsAfter != docsBefore)
                    throw new InvalidOperationException($"迁移后文档数不一致（前 {docsBefore} 篇，后 {docsAfter} 篇），将回滚配置");

                // v1.3.4 #1：清理只按复制清单删「已校验通过的源文件」，再向上裁剪真正为空的目录。
                // 旧目录里清单外的文件/子目录一律原样保留，并在 preservedItems 里回报给前端。
                string? cleanupNote = null;
                var preservedItems = new List<string>();
                var cleanupRoots = new List<string>();
                if (!string.Equals(oldMdFull, oldDataFull, StringComparison.OrdinalIgnoreCase) && !string.Equals(oldMdFull, newMdDir, StringComparison.OrdinalIgnoreCase))
                    cleanupRoots.Add(oldMdFull);
                if (!string.Equals(oldDataFull, newFull, StringComparison.OrdinalIgnoreCase))
                    cleanupRoots.Add(oldDataFull);
                if (cleanupOld)
                {
                    var (deleted, undeleted, preserved) = CleanupByManifest(copiedManifest, cleanupRoots);
                    preservedItems = preserved;
                    var parts = new List<string>();
                    if (preserved.Count == 0)
                        parts.Add("旧目录已清理");
                    else
                        parts.Add($"旧目录已清理（保留了 {preserved.Count} 项未迁移文件/子目录：{SummarizeItems(preserved)}）");
                    if (undeleted > 0)
                        parts.Add($"另有 {undeleted} 个已迁移源文件被占用未能删除，请稍后手工清理：{string.Join("、", cleanupRoots)}");
                    cleanupNote = string.Join("；", parts);
                }
                else
                {
                    // 不清理时也如实回报旧目录里还剩什么，方便用户自己确认后再删
                    preservedItems = EnumerateRemainingItems(cleanupRoots);
                }

                _ = host.Federation.SendHeartbeatOnceAsync();
                return Results.Json(new
                {
                    ok = true,
                    newDir = newFull,
                    newMarkdownDir = newMdDir,
                    storageRootDir = targetFull,
                    migratedFiles = gotCount,
                    migratedBytes = gotBytes,
                    docs = host.Coordinator.GetPrimaryOrById(libId)?.Stats() ?? 0,
                    preservedItems,
                    note = cleanupNote ?? ""
                });
            }
            catch (OperationCanceledException)
            {
                RollbackStorageMove(host, libId, oldDataDir, originalStorageRoot, originalSmdDir, createdNewRoot, newFull);
                return Results.Json(new { ok = false, error = "迁移已取消，旧路径未变" }, statusCode: 400);
            }
            catch (Exception ex)
            {
                RollbackStorageMove(host, libId, oldDataDir, originalStorageRoot, originalSmdDir, createdNewRoot, newFull);
                // 前置校验类失败（目标相交 / 空间不足 / 目录已存在）一律 400，只有真正的 I/O 意外才 500
                var invalid = ex is ArgumentException or InvalidOperationException;
                return Results.Json(new
                {
                    ok = false,
                    error = invalid ? ex.Message : $"迁移失败，已回滚并保持旧路径：{ex.Message}"
                }, statusCode: invalid ? 400 : 500);
            }
        });

        /// <summary>迁移失败/取消时把 SourceMarkdownOutputDir 恢复成旧值并重载索引（幂等）。</summary>
        static void RollbackMarkdownDir(LanDocRuntimeHost host, string libId, string originalMdDir)
        {
            try
            {
                var libIdx = host.Config.Libraries.FindIndex(l => l.Id.Equals(libId, StringComparison.OrdinalIgnoreCase));
                if (libIdx < 0) return;
                if (string.Equals(host.Config.Libraries[libIdx].SourceMarkdownOutputDir ?? "", originalMdDir, StringComparison.OrdinalIgnoreCase)) return;
                host.Config.Libraries[libIdx].SourceMarkdownOutputDir = originalMdDir;
                host.SaveConfig();
                host.Coordinator.ReloadLibraries();
            }
            catch { }
        }

        /// <summary>v1.3.3：整库迁移失败/取消时的回滚——配置原样恢复、旧库重新挂回、新的半成品目录清掉。</summary>
        static void RollbackStorageMove(LanDocRuntimeHost host, string libId, string oldDataDir,
            string oldStorageRoot, string oldSourceMarkdownOutputDir, bool createdNewRoot, string newFull)
        {
            try
            {
                var i = host.Config.Libraries.FindIndex(l => l.Id.Equals(libId, StringComparison.OrdinalIgnoreCase));
                if (i >= 0)
                {
                    host.Config.Libraries[i].DataDir = oldDataDir;
                    host.Config.Libraries[i].StorageRootDir = oldStorageRoot;
                    host.Config.Libraries[i].SourceMarkdownOutputDir = oldSourceMarkdownOutputDir;
                    host.SaveConfig();
                }
            }
            catch { }
            try { host.Coordinator.ReattachAfterMigration(libId); } catch { }
            try
            {
                if (createdNewRoot && Directory.Exists(newFull)) Directory.Delete(newFull, recursive: true);
            }
            catch { }
        }

        /// <summary>v1.3.3：递归枚举文件（跳过符号链接/联接，出错/无权限一律当成 0 个，绝不抛）。</summary>
        static IEnumerable<string> EnumerateFilesSafe(string dir)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return [];
            try
            {
                return Directory.EnumerateFiles(dir, "*", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    AttributesToSkip = FileAttributes.ReparsePoint
                });
            }
            catch { return []; }
        }

        static long SafeFileLength(string path)
        {
            try { return new FileInfo(path).Length; } catch { return 0L; }
        }

        /// <summary>
        /// v1.3.4 #1：递归复制目录树，同时返回逐文件清单 (源,目标,字节数)。
        /// 清单是后续「逐条校验」与「只删清单内源文件」的唯一依据。
        /// </summary>
        static List<(string SrcPath, string DestPath, long Bytes)> CopyTreeWithManifest(string sourceDir, string destDir)
        {
            var manifest = new List<(string SrcPath, string DestPath, long Bytes)>();
            if (string.IsNullOrWhiteSpace(sourceDir) || !Directory.Exists(sourceDir)) return manifest;
            Directory.CreateDirectory(destDir);
            foreach (var file in EnumerateFilesSafe(sourceDir))
            {
                var rel = Path.GetRelativePath(sourceDir, file);
                var dest = Path.Combine(destDir, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                File.Copy(file, dest, overwrite: true);
                manifest.Add((file, dest, SafeFileLength(file)));
            }
            return manifest;
        }

        /// <summary>
        /// v1.3.4 #1：按复制清单清理旧目录。
        /// ① 仅删除清单内且「目标仍存在、字节数一致」的源文件（以及已迁移 .db 对应的空闲 -wal/-shm 伴随文件）；
        /// ② 随后仅向上裁剪真正为空的目录（停在每个 cleanupRoot 本身，绝不递归删非空旧目录）；
        /// ③ 返回 (已删文件数, 删除失败的已迁移文件数, 清单外被保留的项)。
        /// </summary>
        static (int Deleted, int Undeleted, List<string> Preserved) CleanupByManifest(
            List<(string SrcPath, string DestPath, long Bytes)> manifest, IReadOnlyList<string> cleanupRoots)
        {
            int deleted = 0, undeleted = 0;
            foreach (var (src, dest, bytes) in manifest)
            {
                // 双保险：目标侧校验没过就绝不删源（复制不完整的极端情形）
                if (!File.Exists(dest) || SafeFileLength(dest) != bytes) { undeleted++; continue; }
                try
                {
                    File.Delete(src);
                    deleted++;
                    // 已迁移的 .db 可能留下空闲的 WAL / SHM 伴随文件：只在主库已搬走时顺手清理
                    var ext = Path.GetExtension(src);
                    if (ext.Equals(".db", StringComparison.OrdinalIgnoreCase))
                    {
                        foreach (var suffix in new[] { "-wal", "-shm" })
                        {
                            var side = src + suffix;
                            try { if (File.Exists(side) && SafeFileLength(side) == 0) File.Delete(side); } catch { /* 占用中就不动 */ }
                        }
                    }
                }
                catch { undeleted++; }
            }

            // 只向上裁剪空目录：从最深的目录往上，遇到非空就停（绝不删含清单外文件的目录）
            foreach (var root in cleanupRoots)
            {
                try
                {
                    if (!Directory.Exists(root)) continue;
                    foreach (var sub in Directory.EnumerateDirectories(root, "*", SearchOption.AllDirectories)
                                 .OrderByDescending(d => d.Length))
                    {
                        try { if (!Directory.EnumerateFileSystemEntries(sub).Any()) Directory.Delete(sub); } catch { }
                    }
                    if (!Directory.EnumerateFileSystemEntries(root).Any()) Directory.Delete(root);
                }
                catch { }
            }

            return (deleted, undeleted, EnumerateRemainingItems(cleanupRoots));
        }

        /// <summary>v1.3.4 #1：列出旧目录里还剩下的（清单外）文件与子目录，供回报与前端提示。</summary>
        static List<string> EnumerateRemainingItems(IReadOnlyList<string> roots)
        {
            var items = new List<string>();
            foreach (var root in roots)
            {
                try
                {
                    if (!Directory.Exists(root)) continue;
                    foreach (var f in EnumerateFilesSafe(root))
                        items.Add(Path.GetRelativePath(root, f));
                    // 整个子目录都没迁移（里面一个文件都不在清单里）：直接以子目录为单位回报
                    foreach (var dir in Directory.EnumerateDirectories(root, "*", SearchOption.AllDirectories))
                    {
                        try
                        {
                            if (!Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Any())
                                items.Add(Path.GetRelativePath(root, dir) + "\\");
                        }
                        catch { }
                    }
                }
                catch { }
            }
            return items.Distinct(StringComparer.OrdinalIgnoreCase).Take(20).ToList();
        }

        /// <summary>v1.3.4 #1：把保留项列表压成一句可读提示（最多列 5 项）。</summary>
        static string SummarizeItems(IReadOnlyList<string> items)
            => items.Count == 0 ? "" : string.Join("、", items.Take(5)) + (items.Count > 5 ? " 等" : "");

        app.MapPost("/api/v2/admin/open-local", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var fullPath = root.TryGetProperty("fullPath", out var fp) ? fp.GetString() ?? "" : "";
            var relPath = root.TryGetProperty("relPath", out var rp) ? rp.GetString() ?? "" : "";
            var libId = root.TryGetProperty("libId", out var id) ? id.GetString() ?? "" : "";
            var reveal = !root.TryGetProperty("reveal", out var rv) || rv.GetBoolean();
            // v1.3.2（反馈 #9）：target = "auto"（默认，先原件后副本）/ "source"（只要原件）/ "markdown"（只要副本）
            var target = (root.TryGetProperty("target", out var tg) ? tg.GetString() ?? "" : "").ToLowerInvariant();
            if (target is not ("" or "auto" or "source" or "markdown"))
                return Results.Json(new { ok = false, error = $"不支持的 target：{target}（可选 auto / source / markdown）" }, statusCode: 400);
            // dryRun=true：只做校验与候选解析，不真的拉起资源管理器/默认程序（前端预检与测试用）
            var dryRun = root.TryGetProperty("dryRun", out var drEl) && drEl.ValueKind == JsonValueKind.True;

            IResult FinishOpen(string openedPath, string tgt)
            {
                if (dryRun) return Results.Json(new { ok = true, fullPath = openedPath, target = tgt, dryRun = true });
                bool opened = LanDocRuntimeHost.RevealOrOpenLocalPath(openedPath, reveal);
                return Results.Json(new { ok = opened, fullPath = openedPath, target = tgt });
            }

            // 直传绝对路径：保持原有的全局登记根校验，安全边界绝不降级（复审第十轮 T4 / B-4；2026-12-01 审查 H8）。
            if (!string.IsNullOrWhiteSpace(fullPath))
            {
                var (allowed, err) = ValidateOpenLocalPath(host, fullPath, reveal);
                if (!allowed) return Results.Json(new { ok = false, error = err }, statusCode: 400);
                return FinishOpen(fullPath, "direct");
            }

            if (string.IsNullOrWhiteSpace(relPath))
                return Results.Json(new { ok = false, error = "缺少 relPath 或 fullPath 参数" }, statusCode: 400);

            var states = host.Coordinator.GetAllLibraryStates().ToList();
            if (libId.Length != 0)
            {
                states = states.Where(s => s.Profile.Id.Equals(libId, StringComparison.OrdinalIgnoreCase)).ToList();
                if (states.Count == 0)
                    return Results.Json(new { ok = false, error = "没有这个知识库" }, statusCode: 404);
            }

            string? lastError = null;
            foreach (var (prof, idx, _) in states)
            {
                // 兼容旧前端把「库名/相对路径」整体传进来的写法（只在未指定 libId、遍历所有库时）
                var cand = libId.Length == 0 && relPath.StartsWith(prof.Name + "/", StringComparison.OrdinalIgnoreCase)
                    ? relPath[(prof.Name.Length + 1)..]
                    : relPath;

                string? sourceCand = null;
                try { sourceCand = idx.GetOwnerSourcePath(cand); } catch { }
                string? mdCand = null;
                try { mdCand = idx.SafeResolveMarkdownFile(cand); } catch { }

                if (target == "source")
                {
                    if (!string.IsNullOrWhiteSpace(sourceCand))
                    {
                        var (ok2, err2) = ValidateOpenCandidateForLibrary(prof, idx, sourceCand, reveal);
                        if (ok2) return FinishOpen(sourceCand!, "source");
                        lastError = $"本机找不到这份文档的原件（{err2}）";
                    }
                    else
                    {
                        lastError = "本机没有这份文档的原件（原件路径未登记或为空）";
                    }
                    continue;
                }

                if (target == "markdown")
                {
                    if (!string.IsNullOrWhiteSpace(mdCand) && File.Exists(mdCand))
                    {
                        var (ok2, err2) = ValidateOpenCandidateForLibrary(prof, idx, mdCand, reveal);
                        if (ok2) return FinishOpen(mdCand!, "markdown");
                        lastError = $"Markdown 副本无法打开（{err2}）";
                    }
                    else
                    {
                        lastError = "该库仅包含索引正文，本地无实体 Markdown 副本";
                    }
                    continue;
                }

                // target = auto：原件优先；原件不在时独立校验 Markdown 副本；两者都给出准确原因
                if (!string.IsNullOrWhiteSpace(sourceCand))
                {
                    var (ok2, err2) = ValidateOpenCandidateForLibrary(prof, idx, sourceCand, reveal);
                    if (ok2) return FinishOpen(sourceCand!, "auto");
                    lastError = $"原件无法打开（{err2}）";
                }
                else
                {
                    lastError = "原件目录未登记，本机没有这份原件";
                }

                if (!string.IsNullOrWhiteSpace(mdCand) && File.Exists(mdCand))
                {
                    var (ok2, err2) = ValidateOpenCandidateForLibrary(prof, idx, mdCand, reveal);
                    if (ok2) return FinishOpen(mdCand!, "auto");
                    lastError += $"；Markdown 副本也无法打开（{err2}）";
                }
                else
                {
                    lastError += "；也没有本地 Markdown 副本（纯索引库）";
                }
            }

            return Results.Json(new { ok = false, error = lastError ?? "本机找不到可打开的文件" }, statusCode: 400);
        });

        app.MapPost("/api/v2/admin/settings", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            WorkspaceSettingsPatch? patch;
            try
            {
                patch = await ctx.Request.ReadFromJsonAsync<WorkspaceSettingsPatch>(ctx.RequestAborted);
            }
            catch (JsonException ex)
            {
                return Results.Json(new { error = "设置字段的格式无效。", field = ex.Path?.TrimStart('$', '.') }, statusCode: 400);
            }
            catch (InvalidOperationException)
            {
                return Results.Json(new { error = "请以 JSON 格式提交设置。" }, statusCode: 400);
            }

            if (patch is null) return Results.Json(new { error = "设置为空。" }, statusCode: 400);

            List<string> warnings;
            WorkspaceConfig applied;
            bool restartHub;
            bool resumedSharing;
            await host.SettingsLock.WaitAsync(ctx.RequestAborted);
            try
            {
                var previous = host.Config;
                var (cfg, field, error) = patch.Prepare(previous, host.IsCurrentUserAdmin, host.IsCurrentUserSuperAdmin);
                if (cfg is null)
                {
                    int status = field is "role" || (!host.IsCurrentUserAdmin && field == "defaultScope") ? 403 : 400;
                    return Results.Json(new { error, field }, statusCode: status);
                }

                // 复审第八轮 #5：先把新证书验证一遍，再落盘。
                // 否则无效配置会写进 workspace.json，下次重启没有旧监听可保底，中心直接起不来。
                if (patch.HubCertPath is not null || patch.HubCertPassword is not null)
                {
                    try
                    {
                        var probe = WorkspaceConfig.TryLoadHubCertificate(cfg);
                        probe?.Dispose();
                    }
                    catch (Exception ex)
                    {
                        return Results.Json(new
                        {
                            error = $"证书校验未通过，设置未保存：{ex.Message}",
                            field = "hubCertPath"
                        }, statusCode: 400);
                    }
                }

                try
                {
                    host.ApplySettings(cfg);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Results.Json(new { error = "工作区设置无法写入，请检查配置目录的权限与可用空间。" }, statusCode: 500);
                }

                warnings = new List<string>();
                if (patch.Autostart is { } autostart && host.SetAutostartEnabled is { } setAutostart)
                {
                    try
                    {
                        setAutostart(autostart);
                        if (host.IsAutostartEnabled is { } checkAutostart && checkAutostart() != autostart)
                            warnings.Add("设置已保存，开机自启状态更新失败。");
                    }
                    catch { warnings.Add("设置已保存，开机自启状态更新失败。"); }
                }

                host.Fence.RefreshNow();
                host.Coordinator.ReloadLibraries();
                // v1.3.2 #4：调高任一「大文件转换上限」后，自动清理被旧门槛拦截的超限失败记录并重排对应自建库
                host.Coordinator.RequeueFailuresUnblockedByLimits(previous);
                // P1-17：是否需要（重）启中心在本处只做判定；真正同步等待收敛移到 SettingsLock 之外（下方）。
                restartHub = cfg.EnableHubServer || patch.EnableHubServer.HasValue || patch.HubPort.HasValue ||
                             patch.HubCertPath is not null || patch.HubCertPassword is not null;
                resumedSharing = previous.Paused && !cfg.Paused;
                applied = cfg;
            }
            finally
            {
                host.SettingsLock.Release();
            }

            // v1.3.1 P1-6：中心监听的（重）启动必须在 SettingsLock 之外同步等待。
            // 此前 EnsureHubStateAsync（停旧监听、起新监听，最坏 10～20 秒）在锁内 await：
            // 同链路上任何再入设置的调用都会被自锁，还形成 SettingsLock ↔ _hubLock 锁序反转。
            // 配置已落盘、库已重载，这里锁外等中心状态收敛；客户端断开也不该把重启做一半（CancellationToken.None）。
            if (restartHub)
                await host.EnsureHubStateAsync(applied.EnableHubServer, applied.HubPort, CancellationToken.None);
            if (!string.IsNullOrWhiteSpace(host.HubError)) warnings.Add(host.HubError);
            if (applied.Paused || host.GetSharedLibraries().Count == 0)
                host.Federation.ClearSharingHealthBlockOptimistically();

            object? sharingPreflight = null;
            if (resumedSharing && host.GetSharedLibraries().Count > 0)
                sharingPreflight = await RunSharingEnablePreflightAsync(host, ctx.RequestAborted);
            else
                _ = host.Federation.SendHeartbeatOnceAsync();

            return Results.Json(new { ok = true, fence = host.Fence.Current, warnings, sharingPreflight });
        });

        // ---------------- v1.3.9 双向共享健康诊断、即时复检、防火墙修复与一键暂停逃生出口 ----------------

        app.MapGet("/api/v2/admin/sharing-health/diagnose", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var diag = await FirewallDiagnosticService.DiagnoseAsync(
                Environment.ProcessPath ?? "",
                host.ListeningPort > 0 ? host.ListeningPort : host.Config.Port,
                host.Fence.Current.ActiveIp,
                host.Config.Fence.AllowedIntranetCidrs,
                ctx.RequestAborted);
            return Results.Json(new
            {
                ok = true,
                sharingHealth = host.Federation.CurrentSharingHealth,
                diagnosis = diag
            });
        });

        app.MapPost("/api/v2/admin/sharing-health/probe-now", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var (ok, probed, health, err) = await host.Federation.ProbeSelfOnHubAsync(ctx.RequestAborted);
            if (!ok)
                return Results.Json(new { ok = false, error = err, sharingHealth = health }, statusCode: 502);
            return Results.Json(new { ok = true, probed, sharingHealth = health });
        });

        app.MapPost("/api/v2/admin/sharing-health/repair-firewall", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var repair = await FirewallDiagnosticService.TryRepairElevatedAsync(
                Environment.ProcessPath ?? "",
                host.ListeningPort > 0 ? host.ListeningPort : host.Config.Port,
                host.Config.Fence.AllowedIntranetCidrs,
                ctx.RequestAborted);
            SharingHealthSnapshot health = host.Federation.CurrentSharingHealth;
            if (repair.Ok)
            {
                var (_, _, updated, _) = await host.Federation.ProbeSelfOnHubAsync(ctx.RequestAborted);
                health = updated;
            }
            return Results.Json(new
            {
                ok = repair.Ok,
                userCancelled = repair.UserCancelled,
                message = repair.Message,
                repairCommand = repair.RepairCommand,
                sharingHealth = health
            });
        });

        app.MapPost("/api/v2/admin/sharing-health/pause-sharing", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            await host.SettingsLock.WaitAsync(ctx.RequestAborted);
            try
            {
                var copy = host.Config.CopyForSettings();
                copy.Paused = true;
                host.ApplySettings(copy);
            }
            finally
            {
                host.SettingsLock.Release();
            }
            host.Federation.ClearSharingHealthBlockOptimistically();
            await host.Federation.SendHeartbeatOnceAsync(ctx.RequestAborted);
            return Results.Json(new
            {
                ok = true,
                paused = true,
                sharingHealth = host.Federation.CurrentSharingHealth,
                message = "已暂时关闭对外共享并同步至中心，跨库检索已立即恢复。"
            });
        });

        // 方案 1（轻量预检）：开启或恢复部门共享时，限时执行「本机防火墙诊断 + 中心反向复检」，
        // 绝不阻塞保存；若发现入站受阻则随响应返回预检提示供界面立即引导一键修复。
        static async Task<object> RunSharingEnablePreflightAsync(LanDocRuntimeHost runtime, CancellationToken ct)
        {
            using var preflightCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            preflightCts.CancelAfter(TimeSpan.FromSeconds(4));

            var diagTask = FirewallDiagnosticService.DiagnoseAsync(
                Environment.ProcessPath ?? "",
                runtime.ListeningPort > 0 ? runtime.ListeningPort : runtime.Config.Port,
                runtime.Fence.Current.ActiveIp,
                runtime.Config.Fence.AllowedIntranetCidrs,
                preflightCts.Token);

            bool probeAttempted = false;
            bool probeReachable = false;
            SharingHealthSnapshot health = runtime.Federation.CurrentSharingHealth;
            if (!string.IsNullOrWhiteSpace(runtime.Config.RegistryUrl) && runtime.Fence.Current.IsAllowedToShare)
            {
                try
                {
                    var (probeOk, probed, latestHealth, _) = await runtime.Federation.ProbeSelfOnHubAsync(preflightCts.Token);
                    health = latestHealth;
                    if (probeOk && probed > 0)
                    {
                        probeAttempted = true;
                        probeReachable = latestHealth.Status == "ok";
                    }
                }
                catch { }
            }

            FirewallDiagnosisDto? diag = null;
            try { diag = await diagTask; } catch { }

            bool ok;
            string reason;
            if (probeAttempted && probeReachable)
            {
                ok = true;
                reason = "双向共享预检通过，其他同事可以正常访问您的资料库。";
            }
            else if (probeAttempted && !probeReachable)
            {
                ok = false;
                reason = !string.IsNullOrWhiteSpace(health.Message)
                    ? $"已开启部门共享，但中心反向检测未连通：{health.Message}"
                    : "已开启部门共享，但中心暂时无法反向访问本机资料库（常见原因：Windows 防火墙阻止入站连接），建议立即修复。";
            }
            else if (diag is not null && !diag.InboundReady)
            {
                ok = false;
                reason = $"已开启部门共享，但本机防火墙预检未就绪：{diag.DiagnosticNote}";
            }
            else
            {
                ok = true;
                reason = "本机入站防火墙预检未发现阻止规则。";
            }

            return new
            {
                checkedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                @checked = true,
                ok,
                reason,
                probeAttempted,
                probeReachable,
                diagnosis = diag,
                sharingHealth = health
            };
        }

        // ---------------- 已废弃：手动指定同事授权接口（统一收敛为中心花名册「部门共享」） ----------------

        static IResult RetiredPeerEndpoint(HttpContext ctx, Func<HttpContext, bool> isAdminCheck)
        {
            if (!isAdminCheck(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            return Results.Json(new { error = "已移除「仅指定同事共享」，请前往「共享与成员管理 → 部门成员与角色」由管理员统一维护中心花名册。" }, statusCode: 410);
        }

        app.MapPost("/api/v2/admin/peers/upsert", (HttpContext ctx) => RetiredPeerEndpoint(ctx, isAdmin));
        app.MapPost("/api/v2/admin/peers/authorize-from-book", (HttpContext ctx) => RetiredPeerEndpoint(ctx, isAdmin));
        app.MapPost("/api/v2/admin/peers/remove", (HttpContext ctx) => RetiredPeerEndpoint(ctx, isAdmin));
        app.MapPost("/api/v2/admin/peers/pair-code", (HttpContext ctx) => RetiredPeerEndpoint(ctx, isAdmin));
        app.MapPost("/api/v2/admin/peers/revoke-device", (HttpContext ctx) => RetiredPeerEndpoint(ctx, isAdmin));

        // 「与同事节点配对」已移除（2026-11-29）：改用部门花名册 + Wi-Fi 激活码，
        // 保留 410 让旧客户端拿到明确说明而不是 404。
        app.MapPost("/api/v2/admin/pair-remote", () =>
            Results.Json(new
            {
                error = "「与同事节点配对」已移除。请让同事通过「部门成员与角色」的 Wi-Fi 激活码完成设备绑定，或由管理员在其花名册登记固定 IP。",
                retired = true
            }, statusCode: 410));

        app.MapPost("/api/v2/admin/address-book/pull-hub", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var ok = await host.SyncDepartmentRosterAsync(force: true, ctx.RequestAborted);
            var snap = host.GetDepartmentRosterSnapshot();
            if (!ok && snap.RosterVersion == 0)
                return Results.Json(new { error = "暂无法连接院内登记中心同步部门名单" }, statusCode: 502);
            return Results.Json(new
            {
                ok = true,
                pulled = snap.Members.Count,
                total = snap.Members.Count,
                rosterVersion = snap.RosterVersion,
                department = host.Config.Department ?? "",
                note = $"已从中心同步部门全员名单（共 {snap.Members.Count} 人，版本 v{snap.RosterVersion}）"
            });
        });

        app.MapPost("/api/v2/admin/address-book/publish-hub", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin)
                return Results.Json(new { error = "仅管理员可向院内登记中心发布全院通讯录" }, statusCode: 403);
            if (host.Config.AddressBook.Count == 0)
                return Results.Json(new { error = "通讯录为空，请先导入人员名单" }, statusCode: 400);
            var regUrl = (host.Config.RegistryUrl ?? "").Trim().TrimEnd('/');
            if (string.IsNullOrEmpty(regUrl))
                return Results.Json(new { error = "尚未配置登记中心地址" }, statusCode: 400);

            try
            {
                var csv = RosterBookHelper.FormatCsv(host.Config.AddressBook);
                if (host.Config.EnableHubServer)
                {
                    var (imported, total, _) = host.HubStore.ImportUsersFromCsv(csv);
                    return Results.Json(new { ok = true, count = total, imported });
                }
                using var http = CreateHubHttp(host, TimeSpan.FromSeconds(5));
                using var req = new HttpRequestMessage(HttpMethod.Post, $"{regUrl}/roster");
                foreach (var (hk, hv) in HubRequestSigning.Sign(host.Identity, host.Federation.HubSupportsV2Signature, "POST", "/roster", host.Config.OwnerName, regUrl, csv))
                    req.Headers.TryAddWithoutValidation(hk, hv);
                req.Content = new StringContent(csv, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), "text/csv");
                using var resp = await http.SendAsync(req, ctx.RequestAborted);
                var body = await resp.Content.ReadAsStringAsync();
                if (!resp.IsSuccessStatusCode)
                    return Results.Json(new { error = $"中心拒绝发布：{body}" }, statusCode: 400);
                return Results.Json(new { ok = true, count = host.Config.AddressBook.Count });
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = $"发布失败：{ex.Message}" }, statusCode: 400);
            }
        });

        app.MapPost("/api/v2/admin/address-book/remove", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin) return Results.Json(new { error = "仅管理员可修改通讯录" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var namesToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var singleName = (doc.RootElement.TryGetProperty("name", out var nm) ? nm.GetString() ?? "" : "").Trim();
            var singleIp = (doc.RootElement.TryGetProperty("ip", out var ipP) ? ipP.GetString() ?? "" : "").Trim();
            if (!string.IsNullOrEmpty(singleName)) namesToRemove.Add(singleName);
            if (doc.RootElement.TryGetProperty("names", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in arr.EnumerateArray())
                {
                    var s = el.GetString()?.Trim() ?? "";
                    if (s.Length > 0) namesToRemove.Add(s);
                }
            }
            int removed = host.Config.AddressBook.RemoveAll(x =>
                namesToRemove.Contains(x.Name) &&
                (namesToRemove.Count > 1 || string.IsNullOrEmpty(singleIp) || x.Ip.Equals(singleIp, StringComparison.OrdinalIgnoreCase)));
            host.SaveConfig();
            return Results.Json(new { ok = true, removed, total = host.Config.AddressBook.Count });
        });

        app.MapGet("/api/v2/admin/search-health", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx) || !host.IsCurrentUserAdmin)
                return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var online = new Dictionary<string, string>();
            IReadOnlyList<object>? reachabilityNodes = null;
            if (host.Config.EnableHubServer)
            {
                foreach (var entry in host.HubStore.GetOnlineLibraryEntries(1000))
                    online[PeerAuthService.MakePublicLibKey(entry.Key)] = entry.Name;
                reachabilityNodes = host.HubStore.GetReachabilitySummary();
            }
            else
            {
                var peers = await host.Federation.GetAccessibleLibrariesAsync(false, ctx.RequestAborted);
                foreach (var peer in peers.Where(p => !p.IsSelf && p.Online))
                    online[PeerAuthService.MakePublicLibKey(peer.Key)] = peer.OwnerName;
            }
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Json(host.HubStore.Searches.Summarize(online, reachabilityNodes));
        });

        app.MapGet("/api/v2/admin/audit", (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            bool includeDenied = host.IsCurrentUserAdmin;
            // 非管理员（普通用户）只能看到「别人明确指定只搜我的库」的记录详情，
            // 泛搜记录的访问人/IP/查询词一律不展示 —— 保护搜索人的检索隐私。
            Func<AuditEventDto, bool> canShowDetail = includeDenied
                ? _ => true
                : ev => IsScopeTargetingMyLibrary(host, ev.Scope);
            var q = NetworkUtils.ParseQueryCompat(ctx.Request.QueryString.Value);
            var filter = new AuditQueryFilter(
                Range: q.GetValueOrDefault("range", "7d"),
                FromDate: q.GetValueOrDefault("from", ""),
                ToDate: q.GetValueOrDefault("to", ""),
                Visitor: q.GetValueOrDefault("visitor", ""),
                Ip: includeDenied ? q.GetValueOrDefault("ip", "") : "",
                QueryText: q.GetValueOrDefault("q", ""),
                HitFilter: q.GetValueOrDefault("hit", "all"),
                StatusFilter: includeDenied ? q.GetValueOrDefault("status", "all") : "all",
                Page: int.TryParse(q.GetValueOrDefault("page", "1"), out var pg) ? pg : 1,
                PageSize: int.TryParse(q.GetValueOrDefault("pageSize", "50"), out var ps) ? ps : 50,
                IncludeDenied: includeDenied);

            var allStates = host.Coordinator.GetAllLibraryStates();
            if (allStates.Count == 0)
            {
                return Results.Json(new
                {
                    recentEvents = Array.Empty<object>(),
                    totalCount = 0,
                    page = 1,
                    pageSize = filter.PageSize,
                    distinctVisitors = Array.Empty<string>(),
                    deniedEvents = Array.Empty<object>(),
                    zeroHitTerms = Array.Empty<object>(),
                    includeDenied
                });
            }

            // P2-8：非管理员（普通成员）带 visitor / q 条件查询时，把「只匹配点名我自己库」这层限制
            // 下推到 SQL。以前是「先泛搜、再把越权行脱敏」，但 totalCount 仍然反映了带条件的命中数 ——
            // 拿 visitor / q 当探针逐字节试（张三搜过…？张三搜过四…？），就能靠计数的变化反推出别人搜了什么。
            // v1.3.1 P1-9a：这层 SQL 过滤对普通成员改为【无条件】（不再以带 visitor/q 为前提）。
            // 此前不带条件时仍按泛搜取数、再在出口把泛搜行脱敏成「已保护隐私」占位行（totalCount 依然反映泛搜命中）；
            // 现在普通成员看到的列表与 totalCount/recordedTotal 严格只含明确指定查自己库的记录，占位行彻底消失。
            // OwnScopeTokens = 库 Id + 库名 + 库主姓名（多库聚合时 OwnerName 只归属第一座库：
            // 联合审计行固定落在 GetAuthorizedLocalLibraries 的第一座库里，否则会重复计数）。
            bool ownScopeOnly = !includeDenied;
            AuditQueryFilter ScopedFilter(string libId, string libName)
                => ownScopeOnly
                    ? filter with { RequireOwnScope = true, OwnScopeTokens = [libId, libName, host.Config.OwnerName ?? ""] }
                    : filter;

            if (allStates.Count == 1)
            {
                var res = allStates[0].Index.QueryAudit(ScopedFilter(allStates[0].Profile.Id, allStates[0].Profile.Name));
                return Results.Json(BuildAuditPayload(
                    res.Events, res.DeniedEvents, res.ZeroHitTerms, res.DistinctVisitors,
                    res.TotalCount, Math.Max(1, filter.Page), Math.Clamp(filter.PageSize, 10, 200),
                    includeDenied, canShowDetail, null));
            }

            // 多库聚合审计结果
            // 复审第六轮 #5：单库只取前 N 条，却用各库完整总数分页 → 后面的页会空白、总数也不对。
            // 复审第八轮 #3 / 第十轮 T9（第九轮 #2）：取数上限与「当前页」绑定会让 pageableTotal 永远 ≤ page*pageSize，
            // hasMore 恒为 false（第一页就禁用「下一页」）。现在每库按同一排序键取「本页区间 + 1 条」（needed = page*pageSize+1），
            // 多取的 1 条只用来判定 hasMore；LibraryIndex.QueryAudit 单次最多 200 条，这里按 200 一段分页累加取满 needed。
            int pageSize = Math.Clamp(filter.PageSize, 10, 200);
            int page = Math.Max(1, filter.Page);
            int needed = Math.Min(page * pageSize + 1, 5000);
            const int Chunk = 200;
            var perLibFilter = filter with { Page = 1, PageSize = Chunk };
            var allEvents = new List<AuditEventDto>();
            var allDenied = new List<AuditEventDto>();
            var visitorSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var zeroMap = new Dictionary<string, (int Misses, string LastTs)>(StringComparer.Ordinal);
            int totalSum = 0;

            foreach (var (profile, idx, _) in allStates)
            {
                // v1.3.1 P1-9a：每库都无条件 SQL 过滤到「点名这个库」的记录（普通成员）；
                // OwnerName 令牌只给第一座库（联合审计行固定落在第一座库，避免多库重复计数）。
                var ownTokens = new List<string> { profile.Id, profile.Name };
                if (!string.IsNullOrWhiteSpace(host.Config.OwnerName)) ownTokens.Add(host.Config.OwnerName);
                var libFilter = ownScopeOnly
                    ? perLibFilter with { RequireOwnScope = true, OwnScopeTokens = ReferenceEquals(profile, allStates[0].Profile) ? ownTokens : [profile.Id, profile.Name] }
                    : perLibFilter;
                AuditQueryResult? first = null;
                int taken = 0;
                for (int chunkPage = 1; taken < needed; chunkPage++)
                {
                    var r = idx.QueryAudit(libFilter with { Page = chunkPage });
                    first ??= r;
                    totalSum += chunkPage == 1 ? r.TotalCount : 0;
                    allEvents.AddRange(r.Events.Take(needed - taken));
                    taken += r.Events.Count;
                    if (r.Events.Count < Chunk) break;
                }
                if (first is null) continue;
                if (includeDenied) allDenied.AddRange(first.DeniedEvents);
                foreach (var v in first.DistinctVisitors) visitorSet.Add(v);
                foreach (var z in first.ZeroHitTerms)
                {
                    if (zeroMap.TryGetValue(z.Query, out var prev))
                        zeroMap[z.Query] = (prev.Misses + z.MissCount, string.CompareOrdinal(z.LastAskedAt, prev.LastTs) > 0 ? z.LastAskedAt : prev.LastTs);
                    else
                        zeroMap[z.Query] = (z.MissCount, z.LastAskedAt);
                }
            }

            // 跨库合并后按同一排序键（ts desc, id desc）取本页区间
            var mergedEvents = allEvents
                .OrderByDescending(e => e.Ts, StringComparer.Ordinal)
                .ThenByDescending(e => e.Id)
                .ToList();
            int pageableTotal = Math.Min(mergedEvents.Count, page * pageSize);
            var pagedEvents = mergedEvents
                .Skip((page - 1) * pageSize)
                .Take(pageSize)
                .ToList();
            var mergedDenied = allDenied
                .OrderByDescending(e => e.Ts, StringComparer.Ordinal)
                .ThenByDescending(e => e.Id)
                .Take(40)
                .ToList();
            var mergedZero = zeroMap
                .Select(kv => new ZeroHitTermDto(kv.Key, kv.Value.Misses, kv.Value.LastTs))
                .OrderByDescending(z => z.MissCount)
                .ThenByDescending(z => z.LastAskedAt, StringComparer.Ordinal)
                .Take(25)
                .ToList();

            return Results.Json(BuildAuditPayload(
                pagedEvents, mergedDenied, mergedZero,
                visitorSet.OrderBy(v => v, StringComparer.OrdinalIgnoreCase).ToList(),
                pageableTotal, page, pageSize, includeDenied, canShowDetail,
                new Dictionary<string, object?>
                {
                    ["recordedTotal"] = totalSum,   // 各库真实总量（可能与可分页总数不同，界面可提示「仅显示最近 N 条」）
                    ["pageableLimitReached"] = totalSum > page * pageSize && mergedEvents.Count <= page * pageSize,
                    // 明确的「还有下一页」信号：每库多取的 1 条合并后仍落在本页之后 → 还有下一页（复审第十轮 T9）
                    ["hasMore"] = mergedEvents.Count > page * pageSize
                }));
        });

        app.MapGet("/api/v2/admin/skill-package", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var regUrl = (host.Config.RegistryUrl ?? "").Trim().TrimEnd('/');
            if (host.Config.EnableHubServer && host.ActiveHubPort is { } hp)
            {
                // 跟随中心实际监听协议（复审第六轮 #6：原来写死 http://，中心上了 HTTPS 后导出的 skill 连不上）
                var hubScheme = host.HubUsesHttps ? "https" : "http";
                regUrl = $"{hubScheme}://{host.Fence.Current.ActiveIp}:{hp}";
            }

            if (!string.IsNullOrWhiteSpace(regUrl) && !host.Config.EnableHubServer)
            {
                try
                {
                    using var http = CreateHubHttp(host, TimeSpan.FromSeconds(4));
                    using var resp = await http.GetAsync($"{regUrl}/skill.zip", ctx.RequestAborted);
                    if (resp.IsSuccessStatusCode)
                    {
                        var remoteBytes = await resp.Content.ReadAsByteArrayAsync(ctx.RequestAborted);
                        if (remoteBytes.Length > 0)
                            return Results.File(remoteBytes, "application/zip", "lan-lib-search.zip");
                    }
                }
                catch { }
            }

            var fallbackReg = string.IsNullOrWhiteSpace(regUrl) ? host.GetShareUrl() : regUrl;
            var localBytes = RegistryHubServerHost.BuildClientSkillZip(fallbackReg, host.Config.Fence.PinnedHubCertSha256);
            return Results.File(localBytes, "application/zip", "lan-lib-search.zip");
        });

        app.MapGet("/api/v2/admin/update/status", (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            return Results.Json(host.Updater.CurrentStatus);
        });

        app.MapPost("/api/v2/admin/update/check", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var status = await host.Updater.CheckNowAsync(ctx.RequestAborted);
            return Results.Json(status);
        });

        app.MapPost("/api/v2/admin/update/apply", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var (ok, message) = await host.Updater.ApplyUpdateAsync(ctx.RequestAborted);
            return Results.Json(new { ok, message, status = host.Updater.CurrentStatus }, statusCode: ok ? 200 : 400);
        });

        // ---------------- 管理员专属：全院账号、角色与 Wi-Fi 设备激活码管理 ----------------

        async Task ProxyHubAdminAsync(HttpContext ctx, HttpMethod method, string hubPath, string? bodyJson = null)
        {
            if (!isAdmin(ctx))
            {
                await Results.Json(new { error = "forbidden" }, statusCode: 403).ExecuteAsync(ctx);
                return;
            }
            if (!host.IsCurrentUserAdmin)
            {
                await Results.Json(new { error = "仅管理员可管理全院账号与角色" }, statusCode: 403).ExecuteAsync(ctx);
                return;
            }

            var candidates = new List<string>();
            if (host.Config.EnableHubServer)
                candidates.Add($"{(host.HubUsesHttps ? "https" : "http")}://127.0.0.1:{host.ActiveHubPort ?? host.Config.HubPort}");
            else
                candidates.AddRange(GetHubUrlCandidates(host));

            if (candidates.Count == 0)
            {
                await Results.Json(new { error = "尚未配置院内登记中心地址" }, statusCode: 400).ExecuteAsync(ctx);
                return;
            }

            Exception? lastEx = null;
            using var http = CreateHubHttp(host, TimeSpan.FromSeconds(5));
            foreach (var regUrl in candidates)
            {
                try
                {
                    using var req = new HttpRequestMessage(method, $"{regUrl}{hubPath}");
                    // 复审第十轮 A-3：管理类 POST 用 v2 签名把请求体也签进去（中心版本 ≥ 1.2.26），老中心用旧格式
                    foreach (var (hk, hv) in HubRequestSigning.Sign(host.Identity, host.Federation.HubSupportsV2Signature, method.Method, hubPath, host.Config.OwnerName, regUrl, bodyJson))
                        req.Headers.TryAddWithoutValidation(hk, hv);
                    if (bodyJson is not null)
                        req.Content = new StringContent(bodyJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), "application/json");
                    using var resp = await http.SendAsync(req, ctx.RequestAborted);
                    if ((int)resp.StatusCode == 404 && !host.Config.EnableHubServer)
                        continue;
                    var respBody = await resp.Content.ReadAsStringAsync(ctx.RequestAborted);
                    if (resp.IsSuccessStatusCode && method == HttpMethod.Post && host.Config.EnableHubServer)
                    {
                        _ = host.SyncDepartmentRosterAsync(force: true);
                        _ = host.SyncWithPeerHubsOnceAsync();
                    }
                    await Results.Content(string.IsNullOrWhiteSpace(respBody) ? "{}" : respBody, "application/json", Encoding.UTF8, (int)resp.StatusCode).ExecuteAsync(ctx);
                    return;
                }
                catch (Exception ex)
                {
                    lastEx = ex;
                }
            }

            await Results.Json(new { error = $"连接院内登记中心失败：{lastEx?.Message ?? "中心不可达"}" }, statusCode: 502).ExecuteAsync(ctx);
        }

        app.MapGet("/api/v2/admin/hub/users", async (HttpContext ctx) =>
            await ProxyHubAdminAsync(ctx, HttpMethod.Get, "/api/v2/hub/users"));

        // P2-9：这几个代理写接口原来先读完整请求体、再在 ProxyHubAdminAsync 里鉴权 ——
        // 未授权方可以不断提交巨大 body 让进程白白缓冲（每个请求几 MB，连接一多就是内存放大）。
        // 统一改成「先鉴权、再读 body」，且读取本身也限制在 2 MB 内。
        app.MapPost("/api/v2/admin/hub/users/upsert", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) { await Results.Json(new { error = "forbidden" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!host.IsCurrentUserAdmin) { await Results.Json(new { error = "仅管理员可管理全院账号与角色" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!HasJsonBody(ctx)) { await WriteJsonRequiredAsync(ctx); return; }   // 复审第十轮 B-7
            var body = await ReadLimitedBodyAsync(ctx, HubAdminMaxBodyBytes);
            if (body is null) { await Results.Json(new { error = "请求体超过 2 MB 上限" }, statusCode: 413).ExecuteAsync(ctx); return; }
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/upsert", body);
        });

        app.MapPost("/api/v2/admin/hub/users/delete", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) { await Results.Json(new { error = "forbidden" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!host.IsCurrentUserAdmin) { await Results.Json(new { error = "仅管理员可管理全院账号与角色" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!HasJsonBody(ctx)) { await WriteJsonRequiredAsync(ctx); return; }   // 复审第十轮 B-7
            var body = await ReadLimitedBodyAsync(ctx, HubAdminMaxBodyBytes);
            if (body is null) { await Results.Json(new { error = "请求体超过 2 MB 上限" }, statusCode: 413).ExecuteAsync(ctx); return; }
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/delete", body);
        });

        const long MaxCsvBytes = 2 * 1024 * 1024;
        const int MaxCsvLines = 5000;

        static (bool Ok, string CsvText, string Error) ReadCsvTextFromFileOrBody(JsonElement root, bool requireDataExtension = false)
        {
            var csvText = root.TryGetProperty("csvText", out var ct) ? ct.GetString() ?? "" : "";
            var filePath = root.TryGetProperty("filePath", out var fp) ? fp.GetString() ?? "" : "";
            if (string.IsNullOrWhiteSpace(csvText) && !string.IsNullOrWhiteSpace(filePath))
            {
                // P2-9：UNC / 设备路径直接拒绝：读一个网络共享上的 x.csv 就足以把工作台卡在 SMB 超时上
                if (IsUnsafeLocalPath(filePath))
                    return (false, "", "不支持网络共享路径或设备路径，请把 CSV 内容直接粘贴进对话框");
                // P3-4：管理员端点永不充当「任意本地文件读取器」——只放行花名册这两种纯文本后缀。
                if (requireDataExtension)
                {
                    var ext = Path.GetExtension(filePath);
                    if (!ext.Equals(".csv", StringComparison.OrdinalIgnoreCase) &&
                        !ext.Equals(".txt", StringComparison.OrdinalIgnoreCase))
                        return (false, "", "只支持 .csv / .txt 花名册文件，请改用这两种格式");
                }
                if (!File.Exists(filePath))
                    return (false, "", "指定的 CSV 文件不存在");
                var info = new FileInfo(filePath);
                if (info.Length > MaxCsvBytes)
                    return (false, "", "CSV 文件超过 2 MB 上限，请精简后再导入");
                csvText = File.ReadAllText(filePath, Encoding.UTF8);
            }
            if (Encoding.UTF8.GetByteCount(csvText) > MaxCsvBytes)
                return (false, "", "CSV 内容超过 2 MB 上限，请精简后再导入");
            if (csvText.Count(c => c == '\n') + 1 > MaxCsvLines)
                return (false, "", $"CSV 行数超过 {MaxCsvLines} 行上限");
            return (true, csvText, "");
        }

        app.MapPost("/api/v2/admin/hub/users/preview-csv", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin) return Results.Json(new { error = "仅管理员可导入全院账号" }, statusCode: 403);
            if (!HasJsonBody(ctx)) return JsonRequired();   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            try
            {
                var (ok, csvText, err) = ReadCsvTextFromFileOrBody(doc.RootElement, requireDataExtension: true);
                if (!ok) return Results.Json(new { error = err }, statusCode: 400);
                var (entries, warnings) = RosterBookHelper.ParseCsv(csvText);
                // P3-4：回执只给结构化结果（entries / warnings），不再把上传内容原样回吐。
                // 前端预览弹窗用的一直是它自己手里那份文本，所以这里既不影响交互，
                // 也不会在浏览器 DevTools / 代理日志里再复制一遍全院花名册。
                return Results.Json(new { ok = true, count = entries.Count, entries, warnings });
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = $"读取 CSV 失败：{ex.Message}" }, statusCode: 400);
            }
        });

        app.MapPost("/api/v2/admin/hub/users/import-csv", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx))
            {
                await Results.Json(new { error = "forbidden" }, statusCode: 403).ExecuteAsync(ctx);
                return;
            }
            if (!host.IsCurrentUserAdmin)
            {
                await Results.Json(new { error = "仅管理员可批量导入全院账号" }, statusCode: 403).ExecuteAsync(ctx);
                return;
            }
            if (!HasJsonBody(ctx)) { await WriteJsonRequiredAsync(ctx); return; }   // 复审第十轮 B-7
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var (ok, csvText, err) = ReadCsvTextFromFileOrBody(doc.RootElement);
            if (!ok)
            {
                await Results.Json(new { error = err }, statusCode: 400).ExecuteAsync(ctx);
                return;
            }
            var normalizedBody = JsonSerializer.Serialize(new { csvText });
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/import-csv", normalizedBody);
        });

        app.MapPost("/api/v2/admin/hub/users/activation-code", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) { await Results.Json(new { error = "forbidden" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!host.IsCurrentUserAdmin) { await Results.Json(new { error = "仅管理员可管理全院账号与角色" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!HasJsonBody(ctx)) { await WriteJsonRequiredAsync(ctx); return; }   // 复审第十轮 B-7
            var body = await ReadLimitedBodyAsync(ctx, HubAdminMaxBodyBytes);
            if (body is null) { await Results.Json(new { error = "请求体超过 2 MB 上限" }, statusCode: 413).ExecuteAsync(ctx); return; }
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/activation-code", body);
        });

        app.MapPost("/api/v2/admin/hub/users/revoke-device", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) { await Results.Json(new { error = "forbidden" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!host.IsCurrentUserAdmin) { await Results.Json(new { error = "仅管理员可管理全院账号与角色" }, statusCode: 403).ExecuteAsync(ctx); return; }
            if (!HasJsonBody(ctx)) { await WriteJsonRequiredAsync(ctx); return; }   // 复审第十轮 B-7
            var body = await ReadLimitedBodyAsync(ctx, HubAdminMaxBodyBytes);
            if (body is null) { await Results.Json(new { error = "请求体超过 2 MB 上限" }, statusCode: 413).ExecuteAsync(ctx); return; }
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/revoke-device", body);
        });
    }

    /// <summary>
    /// 造一个「只对中心地址做证书指纹校验」的客户端。
    /// 直接给全局指纹会让同事库/备用中心的另一张证书被误杀（复审第四轮 #2）。
    /// </summary>
    private static HttpClient CreateHubHttp(LanDocRuntimeHost host, TimeSpan timeout, bool allowRedirect = false)
    {
        var hubUrls = new List<string>();
        void AddHub(string? raw)
        {
            var u = (raw ?? "").Trim().TrimEnd('/');
            if (!string.IsNullOrWhiteSpace(u)) hubUrls.Add(u);
        }
        AddHub(host.Config.RegistryUrl);
        foreach (var b in host.Config.BackupRegistryUrls ?? []) AddHub(b);
        if (host.Config.EnableHubServer && host.ActiveHubPort is { } hp)
            AddHub($"{(host.HubUsesHttps ? "https" : "http")}://127.0.0.1:{hp}");

        // P1-2：TLS 回调里只有 SslStream.TargetHostName（**不含端口**），TryGetTlsTargetUri 造出来的是
        // https://host/，GetLeftPart(UriPartial.Authority) 在非 443 端口下永远对不上中心地址
        // → pinScopePolicy 恒 false → 中心自签名证书被系统信任链判死（或反过来：企业 MITM 根证书能过）。
        // 改为按 Host 匹配：中心地址里有哪个 host，就对这些 host 排他地只认指纹。
        return NetworkUtils.CreateIntranetHttpClient(timeout, allowAutoRedirect: allowRedirect,
            pinnedCertSha256: host.Config.Fence.PinnedHubCertSha256,
            pinScopePolicy: uri => IsHubHostInPinScope(uri, hubUrls));
    }

    /// <summary>
    /// 该证书校验目标是否属于「必须精确命中中心指纹」的范围（P1-2）。
    /// 只能按 Host 比：TLS 回调里只有 SslStream.TargetHostName（**不含端口**），
    /// 按 authority（带端口）比对在非 443 端口下永远不匹配，中心自签名证书会被判死、企业 MITM 根证书反而能过。
    /// </summary>
    internal static bool IsHubHostInPinScope(Uri uri, IEnumerable<string> hubUrls)
        => hubUrls.Any(h => Uri.TryCreate(h, UriKind.Absolute, out var hu) &&
                            uri.Host.Equals(hu.Host, StringComparison.OrdinalIgnoreCase));

    private static bool HasAnyDepartmentLibrary(LanDocRuntimeHost host)
    {
        var isAdmin = host.IsCurrentUserAdmin;
        var missing = host.RequiresAccountLogin;
        foreach (var (profile, _, _) in host.Coordinator.GetAllLibraryStates())
        {
            if (profile.Enabled &&
                PeerAuthService.GetEffectiveScope(host.Config, profile, isAdmin, isAdmin, missing) == ShareScope.Department)
                return true;
        }
        return false;
    }

    private static WorkspaceConfig BuildSanitizedMemberConfig(WorkspaceConfig source)
    {
        var copy = source.CopyForSettings();
        // 证书私钥口令属于本机凭据，任何下发/序列化的副本都必须剔除（复审第四轮「证书密码」项）
        copy.HubCertPassword = "";
        copy.AllowedPeers = [];
        copy.AddressBook = [];
        copy.PairedRemotes = [];
        copy.AccountSession = null;
        copy.Libraries = source.Libraries.Select(l => new LibraryProfile
        {
            Id = l.Id,
            Name = l.Name,
            Mode = l.Mode,
            DataDir = l.DataDir,
            SourceFolders = [.. l.SourceFolders],
            MountedIndexDbPath = l.MountedIndexDbPath,
            MountedMarkdownDir = l.MountedMarkdownDir,
            Enabled = l.Enabled,
            Scope = l.Scope,
            UseCustomAccess = false,
            CustomAllowedPeers = [],
            OverrideStrictStaticIpOnly = l.OverrideStrictStaticIpOnly
        }).ToList();
        return copy;
    }

    private static List<string> GetHubUrlCandidates(LanDocRuntimeHost host)
    {
        var list = new List<string>();
        var primary = (host.Config.RegistryUrl ?? "").Trim().TrimEnd('/');
        if (!string.IsNullOrEmpty(primary)) list.Add(primary);
        foreach (var raw in host.Config.BackupRegistryUrls ?? [])
        {
            var u = (raw ?? "").Trim().TrimEnd('/');
            if (!string.IsNullOrEmpty(u) && !list.Contains(u, StringComparer.OrdinalIgnoreCase))
                list.Add(u);
        }
        return list;
    }

    private static object BuildAccountState(LanDocRuntimeHost host)
    {
        var sess = host.HasValidAccountSession ? host.Config.AccountSession : null;
        return new
        {
            requiresLogin = host.RequiresAccountLogin,
            loggedIn = host.HasValidAccountSession || host.Config.EnableHubServer || string.IsNullOrWhiteSpace(host.Config.RegistryUrl),
            username = sess?.Username ?? host.Config.OwnerName,
            department = sess?.Department ?? host.Config.Department,
            role = host.CurrentUserRole.ToString(),
            isAdmin = host.IsCurrentUserAdmin,
            isSuperAdmin = host.IsCurrentUserSuperAdmin,
            verifiedIp = sess?.VerifiedIp ?? host.Fence.Current.ActiveIp,
            authMode = sess?.AuthMode ?? (host.Config.EnableHubServer ? "LocalHubBootstrap" : "Standalone"),
            hubUrl = host.Config.RegistryUrl
        };
    }

    private static void MergeAddressBook(WorkspaceConfig cfg, List<RosterEntry> incoming, bool replace)
    {
        static bool IsGenericDept(string? d) =>
            string.IsNullOrWhiteSpace(d) || d.Trim().Equals("在线发现", StringComparison.OrdinalIgnoreCase);

        var list = new List<RosterEntry>();
        if (!replace)
        {
            // 先对现有列表做一次按 IP 去重（优先保留有真实部门名的条目）
            foreach (var cur in cfg.AddressBook)
            {
                var normIp = (cur.Ip ?? "").Trim();
                var dupIdx = list.FindIndex(x =>
                    x.Name.Equals(cur.Name, StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(normIp) && x.Ip.Equals(normIp, StringComparison.OrdinalIgnoreCase)));
                if (dupIdx < 0)
                    list.Add(cur);
                else if (IsGenericDept(list[dupIdx].Department) && !IsGenericDept(cur.Department))
                    list[dupIdx] = cur;
            }
        }

        foreach (var raw in incoming)
        {
            var item = new RosterEntry
            {
                Name = (raw.Name ?? "").Trim(),
                Ip = (raw.Ip ?? "").Trim(),
                Department = (raw.Department ?? "").Trim()
            };
            if (string.IsNullOrEmpty(item.Name)) continue;

            // 先按同 IP 匹配（避免同一台电脑因为昵称不同出现两条同 IP 记录）
            int ipIdx = string.IsNullOrEmpty(item.Ip)
                ? -1
                : list.FindIndex(x => x.Ip.Equals(item.Ip, StringComparison.OrdinalIgnoreCase));
            if (ipIdx >= 0)
            {
                // 仅当新条目有真实部门而旧条目部门为空/通用时才补充部门，绝不用“在线发现”覆盖已有部门
                if (IsGenericDept(list[ipIdx].Department) && !IsGenericDept(item.Department))
                    list[ipIdx].Department = item.Department;
                continue;
            }

            // 再按同姓名匹配（更新 IP，保护已有真实部门）
            int nameIdx = list.FindIndex(x => x.Name.Equals(item.Name, StringComparison.OrdinalIgnoreCase));
            if (nameIdx >= 0)
            {
                if (!string.IsNullOrEmpty(item.Ip)) list[nameIdx].Ip = item.Ip;
                if (!IsGenericDept(item.Department)) list[nameIdx].Department = item.Department;
            }
            else
            {
                list.Add(item);
            }
        }

        cfg.AddressBook = list.OrderBy(x => x.Department).ThenBy(x => x.Ip).ToList();
    }

    private static string ResolveWwwRoot()
    {
        var baseDir = AppContext.BaseDirectory;
        foreach (var cand in new[]
                 {
                     Path.Combine(baseDir, "wwwroot"),
                     Path.Combine(baseDir, "..", "..", "..", "..", "LanDocShare.Server", "wwwroot")
                 })
        {
            var full = Path.GetFullPath(cand);
            if (Directory.Exists(full)) return full;
        }
        return Path.Combine(baseDir, "wwwroot");
    }
}
