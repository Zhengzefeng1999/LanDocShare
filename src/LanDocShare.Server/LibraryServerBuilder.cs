using System.Net.Http;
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
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["Cache-Control"] = "no-store";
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

            if (!rateLimiter.Allow(clientIp))
            {
                host.Coordinator.GetPrimaryOrById()?.RecordAudit(clientIp, claimedName, ctx.Request.Path, 429);
                return (false, new AuthDecision(false, 429, "rate limit exceeded", claimedName, false, "Denied"), clientIp, query);
            }

            var hdrDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in ctx.Request.Headers)
                hdrDict[h.Key] = h.Value.ToString();

            var cookieToken = ctx.Request.IsHttps
                ? ctx.Request.Cookies[BrowserTokenCookieName]
                : (!host.ShareUsesHttps && host.Config.AllowIntranetHttpPairing ? ctx.Request.Cookies[HttpBrowserTokenCookieName] : null);
            var pathAndQuery = ctx.Request.Path + ctx.Request.QueryString.Value;

            AuthDecision Authorize(LibraryProfile? profile) => host.Auth.Authorize(
                clientIp, ctx.Request.Method, pathAndQuery, claimedName, null, hdrDict, cookieToken, profile);

            (AuthDecision Decision, List<(LibraryProfile Profile, LibraryIndex Index)> Libraries) EvaluateAll()
            {
                var baseDec = Authorize(null);
                AuthDecision? libraryDenial = null;
                var libs = new List<(LibraryProfile Profile, LibraryIndex Index)>();
                var isAdminOwner = host.IsCurrentUserAdmin;
                var sessionMissing = host.RequiresAccountLogin;
                foreach (var (profile, index, _) in host.Coordinator.GetAllLibraryStates())
                {
                    var libraryDecision = baseDec.IsOwner ? baseDec : Authorize(profile);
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

            // 部门共享按需即时同步兜底：若遇到未命中的 10.91 内网成员（例如新入部同事刚加入），先轻量向中心拉一次最新部门名单再复核一次
            if (!decision.Allowed &&
                decision.HttpStatus == 401 &&
                !NetworkUtils.IsLoopbackOrLocal(clientIp) &&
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
                host.Coordinator.GetPrimaryOrById()?.RecordAudit(clientIp, decision.AuditName, ctx.Request.Path, decision.HttpStatus);

            return (decision.Allowed, decision, clientIp, query);
        }

        bool IsLocalOwnerAdmin(HttpContext ctx)
        {
            var ip = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "");
            if (!NetworkUtils.IsLoopbackOrLocal(ip)) return false;
            var token = ctx.Request.Headers["X-LanDoc-Admin"].ToString();
            if (string.IsNullOrEmpty(token))
                token = ctx.Request.Query["admin_token"].ToString();
            return !string.IsNullOrEmpty(token) && token == host.Identity.LocalAdminToken;
        }

        List<(LibraryProfile Profile, LibraryIndex Index)> GetAuthorizedLocalLibraries(HttpContext ctx, string? requestedLibId = null)
        {
            if (ctx.Items[readableLibrariesKey] is not List<(LibraryProfile Profile, LibraryIndex Index)> libraries)
                return [];
            if (string.IsNullOrWhiteSpace(requestedLibId)) return libraries;
            var exact = libraries.FirstOrDefault(l => l.Profile.Id.Equals(requestedLibId, StringComparison.OrdinalIgnoreCase));
            if (exact.Index is not null) return [exact];
            return libraries.Where(l => l.Profile.Name.Equals(requestedLibId, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        DiscoveredLibraryDto GetCurrentNode(HttpContext ctx, bool isOwner)
        {
            var libraries = GetAuthorizedLocalLibraries(ctx);
            var name = libraries.FirstOrDefault().Profile?.Name ?? $"{host.Config.OwnerName}的资料库";
            return host.Federation.GetCurrentNode(isOwner, name, libraries.Sum(l => l.Index.Stats(includeWithdrawn: false)));
        }

        // =========================================================================
        // 1. 100% 向下兼容 v0.2.x 的只读检索接口（严格安全死线：仅返回命中片段与表格）
        // =========================================================================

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
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var libs = GetAuthorizedLocalLibraries(ctx, q.GetValueOrDefault("lib", ""));
            int total = libs.Sum(x => x.Index.Stats(includeWithdrawn: dec.IsOwner));
            var primary = libs.FirstOrDefault().Index;
            primary?.RecordAudit(ip, dec.AuditName, "/api/health", 200, count: total);
            return Results.Json(new
            {
                status = "online",
                service = "landoc",
                version = AppConstants.Version,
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

                var (rows, fellBack) = idx.Search(queryText, subDir, limit, includeWithdrawn: dec.IsOwner, extFilter: q.GetValueOrDefault("ext", ""), strictAnd: strictAnd);
                if (fellBack) anyFallback = true;

                foreach (var r in rows)
                {
                    var outPath = multiLibPrefix ? $"{prof.Name}/{r.Path}" : r.Path;
                    scoredRows.Add((r.Score, new
                    {
                        path = outPath,
                        raw_path = r.Path,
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

            libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/search", 200, queryText, dirFilter, combined.Count, anyFallback);
            return Results.Json(new
            {
                query = queryText,
                count = combined.Count,
                fallback = anyFallback,
                results = combined
            });
        });

        app.MapGet("/api/tree", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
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
            int limit = int.TryParse(q.GetValueOrDefault("limit", "50"), out var lim) ? Math.Clamp(lim, 1, 100) : 50;
            var libFilter = q.GetValueOrDefault("lib", "");
            var libs = GetAuthorizedLocalLibraries(ctx, libFilter);
            bool multi = libs.Count > 1 && string.IsNullOrEmpty(libFilter);

            var files = new List<object>();
            foreach (var (prof, idx) in libs)
            {
                foreach (var f in idx.GetRecent(limit, dec.IsOwner))
                {
                    files.Add(new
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
                    });
                }
            }
            var capped = files.Take(limit).ToList();
            libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/recent", 200, count: capped.Count);
            return Results.Json(new { count = capped.Count, files = capped });
        });

        app.MapGet("/api/tables", async (HttpContext ctx) =>
        {
            var (ok, dec, ip, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var reqPath = q.GetValueOrDefault("path", "").Trim();
            if (string.IsNullOrEmpty(reqPath))
                return Results.Json(new { error = "path required" }, statusCode: 400);

            var libFilter = q.GetValueOrDefault("lib", "").Trim();
            var libs = GetAuthorizedLocalLibraries(ctx, libFilter);
            var (found, hitIdx) = FindTables(libs, reqPath, dec.IsOwner, legacyPath: libFilter.Length == 0);

            if (found is null)
            {
                libs.FirstOrDefault().Index?.RecordAudit(ip, dec.AuditName, "/api/tables", 404);
                return Results.Json(new { error = "document not in this library" }, statusCode: 404);
            }

            hitIdx?.RecordAudit(ip, dec.AuditName, "/api/tables", 200, count: found.Count);
            return Results.Json(new
            {
                path = reqPath,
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
            var (ok, dec, _, _) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { jsonrpc = "2.0", error = new { code = -32001, message = dec.Reason } }, statusCode: dec.HttpStatus);
            return await McpEndpointHandler.HandleAsync(ctx, GetAuthorizedLocalLibraries(ctx), GetCurrentNode(ctx, dec.IsOwner), host.Federation, dec.IsOwner);
        });

        // =========================================================================
        // 3. V2 会话识别、办公 Wi-Fi 配对与跨库联合检索接口
        // =========================================================================
        app.MapGet("/api/v2/session", async (HttpContext ctx) =>
        {
            bool isWorkbench = IsLocalOwnerAdmin(ctx);
            var (_, dec, ip, _) = await CheckReadAccessAsync(ctx);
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
                pairingRequiresHttps = (host.ShareUsesHttps || !host.Config.AllowIntranetHttpPairing) && !ctx.Request.IsHttps,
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

        app.MapPost("/api/v2/auth/pair", async (HttpContext ctx) =>
        {
            if ((host.ShareUsesHttps || !host.Config.AllowIntranetHttpPairing) && !ctx.Request.IsHttps)
                return Results.Json(new { ok = false, message = "请通过库主人提供的 HTTPS 地址配对设备。" }, statusCode: 403);
            var ip = NetworkUtils.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1");
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var code = root.TryGetProperty("code", out var c) ? c.GetString() ?? "" : "";
            var label = root.TryGetProperty("deviceLabel", out var l) ? l.GetString() ?? "院内漫游浏览器" : "院内漫游浏览器";
            var devId = root.TryGetProperty("deviceId", out var d) ? d.GetString() ?? "" : "";
            var pubKey = root.TryGetProperty("publicKeyPem", out var pk) ? pk.GetString() : null;

            var (ok, msg, browserSecret) = host.Auth.RedeemPairingCode(ip, code, devId, label, pubKey);
            if (!ok)
                return Results.Json(new { ok = false, message = msg }, statusCode: 400);

            if (!string.IsNullOrEmpty(browserSecret))
            {
                var useSecureCookie = ctx.Request.IsHttps;
                ctx.Response.Cookies.Append(
                    useSecureCookie ? BrowserTokenCookieName : HttpBrowserTokenCookieName,
                    browserSecret,
                    new CookieOptions
                    {
                        HttpOnly = true,
                        Secure = useSecureCookie,
                        SameSite = SameSiteMode.Lax,
                        MaxAge = AppConstants.BrowserPairingLifetime,
                        Path = "/"
                    });
            }
            return Results.Json(new { ok = true, message = msg });
        });

        app.MapGet("/api/v2/federated/libraries", async (HttpContext ctx) =>
        {
            var (ok, dec, _, _) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var libs = dec.IsOwner
                ? await host.Federation.GetAccessibleLibrariesAsync(includeSelf: true, ctx.RequestAborted)
                : [GetCurrentNode(ctx, isOwner: false), .. host.Federation.GetDirectVisitorLibraries()];
            if (dec.IsOwner && !host.IsCurrentUserAdmin)
            {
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
            return Results.Json(new { count = libs.Count, libraries = libs, directoryUrl });
        });

        app.MapGet("/api/v2/federated/search", async (HttpContext ctx) =>
        {
            var (ok, dec, _, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var query = q.GetValueOrDefault("q", "").Trim();
            if (string.IsNullOrEmpty(query))
                return Results.Json(new { error = "q required" }, statusCode: 400);
            var libsParam = q.GetValueOrDefault("libs", "");
            var ownersParam = q.GetValueOrDefault("owners", "");
            var extFilter = q.GetValueOrDefault("ext", "");
            var strictParam = q.GetValueOrDefault("strict", "").Trim();
            bool strictAnd = strictParam is "1" or "true" or "yes";
            var filterTokens = new List<string>();
            if (!string.IsNullOrWhiteSpace(libsParam))
                filterTokens.AddRange(libsParam.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            if (!string.IsNullOrWhiteSpace(ownersParam))
                filterTokens.AddRange(ownersParam.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            IReadOnlyCollection<string>? filter = filterTokens.Count == 0 ? null : filterTokens;

            if (query.Length > 200) query = query[..200];
            var resp = await host.Federation.SearchAcrossLibrariesAsync(
                GetCurrentNode(ctx, dec.IsOwner), GetAuthorizedLocalLibraries(ctx), dec.IsOwner, query, filter, extFilter, 10, 30, strictAnd, ctx.RequestAborted);
            if (dec.IsOwner && !host.IsCurrentUserAdmin)
            {
                var maskedHits = resp.Results.Select(h => h.IsSelf
                    ? h
                    : h with { LibUrl = "", LibKey = PeerAuthService.MakePublicLibKey(h.LibKey) }).ToList();
                resp = resp with { Results = maskedHits };
            }
            return Results.Json(resp);
        });

        app.MapGet("/api/v2/federated/tables", async (HttpContext ctx) =>
        {
            var (ok, dec, _, q) = await CheckReadAccessAsync(ctx);
            if (!ok) return Results.Json(new { error = dec.Reason }, statusCode: dec.HttpStatus);
            var selector = q.GetValueOrDefault("libKey", "").Trim();
            if (selector.Length == 0) selector = q.GetValueOrDefault("libUrl", "").Trim();
            var libraryId = q.GetValueOrDefault("lib", "").Trim();
            var docPath = q.GetValueOrDefault("path", "").Trim();
            if (string.IsNullOrEmpty(docPath))
                return Results.Json(new { error = "path required" }, statusCode: 400);

            var current = GetCurrentNode(ctx, dec.IsOwner);
            if (IsCurrentNode(current, selector))
            {
                var (tables, _) = FindTables(GetAuthorizedLocalLibraries(ctx, libraryId), docPath, dec.IsOwner, legacyPath: libraryId.Length == 0);
                return tables is null
                    ? Results.Json(new { error = "document not in this library" }, statusCode: 404)
                    : Results.Json(new { path = docPath, count = tables.Count, tables });
            }

            if (!dec.IsOwner)
                return Results.Json(new { error = "请直接打开目标知识库，由目标库验证访问权限" }, statusCode: 403);

            var remote = await host.Federation.FetchRemoteTablesAsync(selector, docPath, libraryId, ctx.RequestAborted);
            if (remote is null)
                return Results.Json(new { error = "remote table fetch failed" }, statusCode: 404);
            return Results.Json(remote.Value);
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
            return Results.Json(new { service = "landoc", status = "online", version = AppConstants.Version });
        });

        return app;
    }

    internal static bool IsCurrentNode(DiscoveredLibraryDto node, string selector) =>
        string.IsNullOrWhiteSpace(selector) || selector.Equals("self", StringComparison.OrdinalIgnoreCase) ||
        selector.Equals(node.Key, StringComparison.OrdinalIgnoreCase) ||
        selector.TrimEnd('/').Equals(node.Url.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    internal static (List<TableBlockDto>? Tables, LibraryIndex? Index) FindTables(
        IReadOnlyList<(LibraryProfile Profile, LibraryIndex Index)> libraries,
        string documentPath, bool isOwner, bool legacyPath)
    {
        foreach (var (profile, index) in libraries)
        {
            var candidate = documentPath;
            if (legacyPath && candidate.StartsWith(profile.Name + "/", StringComparison.OrdinalIgnoreCase))
                candidate = candidate[(profile.Name.Length + 1)..];
            var tables = index.ExtractTables(candidate, includeWithdrawn: isOwner);
            if (tables is not null) return (tables, index);
        }
        return (null, null);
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
                    failures = detailed.Failures
                };
            }).ToList();

            var env = FileProbe.InspectEnvironment(host.Config.AcrobatToolDir);
            var isAdminRole = host.IsCurrentUserAdmin;
            var deptSnap = host.GetDepartmentRosterSnapshot();
            var cfgPayload = isAdminRole
                ? host.Config
                : BuildSanitizedMemberConfig(host.Config);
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
                autostartEnabled = host.IsAutostartEnabled?.Invoke() ?? false,
                environment = env,
                account = BuildAccountState(host),
                departmentSync = new
                {
                    department = string.IsNullOrWhiteSpace(host.Config.Department) ? deptSnap.Department : host.Config.Department,
                    memberCount = deptSnap.Members.Count,
                    rosterVersion = deptSnap.RosterVersion,
                    syncedAt = deptSnap.SyncedAt
                },
                update = host.Updater.CurrentStatus,
                activePairingCodes = isAdminRole ? host.Auth.GetActivePairingCodes() : Array.Empty<PendingPairingCode>(),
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
                using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(3), allowAutoRedirect: false);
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
            using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5), allowAutoRedirect: false);
            foreach (var regUrl in candidates)
            {
                try
                {
                    const string loginPath = "/api/v2/auth/login";
                    using var req = new HttpRequestMessage(HttpMethod.Post, $"{regUrl}{loginPath}");
                    foreach (var (hk, hv) in host.Identity.SignOutboundHeaders("POST", loginPath, username))
                        req.Headers.TryAddWithoutValidation(hk, hv);
                    req.Content = new StringContent(JsonSerializer.Serialize(new
                    {
                        username,
                        deviceId = host.Identity.DeviceId,
                        publicKeyPem = host.Identity.PublicKeyPem,
                        deviceLabel,
                        activationCode
                    }), Encoding.UTF8, "application/json");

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
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var dbPath = doc.RootElement.TryGetProperty("dbPath", out var p) ? p.GetString() ?? "" : "";
            var (mdDir, docCount, hint, err) = LibraryIndex.InspectExistingIndexDb(dbPath);
            return Results.Json(new { ok = err is null, detectedMarkdownDir = mdDir ?? "", docCount, hint, error = err ?? "" });
        });

        app.MapPost("/api/v2/admin/native-dialog", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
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
            var incoming = await JsonSerializer.DeserializeAsync<LibraryProfile>(ctx.Request.Body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (incoming is null) return Results.Json(new { error = "参数为空" }, statusCode: 400);

            if (!host.IsCurrentUserAdmin)
            {
                if (incoming.Scope is ShareScope.Lan or ShareScope.People)
                    return Results.Json(new { error = "普通成员的知识库仅支持「部门共享」或「仅本机自用」。" }, statusCode: 403);
                if (incoming.Mode == LibraryMode.MountedIndex)
                    return Results.Json(new { error = "挂载已有数据库索引为管理员高级功能，普通成员请直接选择文档文件夹建库。" }, statusCode: 403);
            }

            incoming.Name = string.IsNullOrWhiteSpace(incoming.Name) ? "我的知识库" : incoming.Name.Trim();
            if (string.IsNullOrWhiteSpace(incoming.Id))
                incoming.Id = Guid.NewGuid().ToString("N")[..8];

            if (incoming.Mode == LibraryMode.SourceFolders)
            {
                incoming.SourceFolders = incoming.SourceFolders
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .Select(s => s.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (incoming.SourceFolders.Count == 0)
                    return Results.Json(new { error = "请至少选择一个要共享的文档文件夹" }, statusCode: 400);
                foreach (var f in incoming.SourceFolders)
                {
                    if (f.StartsWith(@"\\"))
                        return Results.Json(new { error = $"不支持网络共享路径（{f}），请选择本机硬盘目录" }, statusCode: 400);
                    if (!Directory.Exists(f))
                        return Results.Json(new { error = $"目录不存在：{f}" }, statusCode: 400);
                }
                var (conflict, _) = LibraryIndexingCoordinator.CheckDuplicateTopFolders(incoming.SourceFolders);
                if (conflict is not null)
                    return Results.Json(new { error = conflict }, statusCode: 400);
            }
            else
            {
                var dbPath = (incoming.MountedIndexDbPath ?? "").Trim();
                var mdDir = (incoming.MountedMarkdownDir ?? "").Trim();
                if (string.IsNullOrEmpty(dbPath) && string.IsNullOrEmpty(mdDir))
                    return Results.Json(new { error = "直接挂载模式下，请指定已有的 index.db 文件路径或 markdown 文件夹路径" }, statusCode: 400);
                if (!string.IsNullOrEmpty(dbPath))
                {
                    var (detMd, _, _, err) = LibraryIndex.InspectExistingIndexDb(dbPath);
                    if (err is not null)
                        return Results.Json(new { error = err }, statusCode: 400);
                    if (string.IsNullOrEmpty(mdDir) && !string.IsNullOrEmpty(detMd))
                        incoming.MountedMarkdownDir = detMd!;
                }
                if (!string.IsNullOrEmpty(incoming.MountedMarkdownDir) && !Directory.Exists(incoming.MountedMarkdownDir))
                    return Results.Json(new { error = $"指定的 Markdown 目录不存在：{incoming.MountedMarkdownDir}" }, statusCode: 400);
            }

            if (string.IsNullOrWhiteSpace(incoming.DataDir))
                incoming.DataDir = WorkspaceConfig.DefaultLibraryDir($"{incoming.Name}_{incoming.Id}");

            var idx = host.Config.Libraries.FindIndex(l => l.Id.Equals(incoming.Id, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
                host.Config.Libraries[idx] = incoming;
            else
                host.Config.Libraries.Add(incoming);

            host.SaveConfig();
            host.Coordinator.ReloadLibraries();
            if (incoming.Mode == LibraryMode.SourceFolders)
                host.Coordinator.TriggerImmediateScanAll();
            _ = host.Federation.SendHeartbeatOnceAsync();

            return Results.Json(new { ok = true, library = incoming });
        });

        app.MapPost("/api/v2/admin/libraries/delete", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var id = doc.RootElement.TryGetProperty("id", out var p) ? p.GetString() ?? "" : "";
            host.Config.Libraries.RemoveAll(l => l.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            host.SaveConfig();
            host.Coordinator.ReloadLibraries();
            return Results.Json(new { ok = true });
        });

        app.MapPost("/api/v2/admin/libraries/scan", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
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
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var libId = doc.RootElement.TryGetProperty("libId", out var p) ? p.GetString() : null;
            var target = host.Coordinator.GetPrimaryOrById(libId);
            if (target is null) return Results.Json(new { ok = false, removed = 0 });
            int removed = target.PruneGoneDocuments();
            host.Coordinator.RefreshSnapshotForLibrary(target);
            return Results.Json(new { ok = true, removed });
        });

        app.MapPost("/api/v2/admin/libraries/failures", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var libId = root.TryGetProperty("libId", out var lp) ? lp.GetString() : null;
            var action = root.TryGetProperty("action", out var ap) ? ap.GetString() ?? "retry" : "retry";
            var relPath = root.TryGetProperty("relPath", out var rp) ? rp.GetString() : null;

            var target = host.Coordinator.GetPrimaryOrById(libId);
            if (target is null) return Results.Json(new { ok = false });

            if (action == "ignore" && !string.IsNullOrEmpty(relPath))
            {
                target.SetFailureIgnored(relPath!, true);
            }
            else if (action == "retry-all")
            {
                target.ClearFailureForRetry(null);
                host.Coordinator.TriggerImmediateScanAll();
            }
            else if (!string.IsNullOrEmpty(relPath))
            {
                target.ClearFailureForRetry(relPath);
                host.Coordinator.TriggerImmediateScanAll();
            }
            host.Coordinator.RefreshSnapshotForLibrary(target);
            return Results.Json(new { ok = true });
        });

        app.MapPost("/api/v2/admin/open-local", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var fullPath = root.TryGetProperty("fullPath", out var fp) ? fp.GetString() ?? "" : "";
            var relPath = root.TryGetProperty("relPath", out var rp) ? rp.GetString() ?? "" : "";
            var libId = root.TryGetProperty("libId", out var id) ? id.GetString() ?? "" : "";
            var reveal = !root.TryGetProperty("reveal", out var rv) || rv.GetBoolean();

            if (string.IsNullOrWhiteSpace(fullPath) && !string.IsNullOrWhiteSpace(relPath))
            {
                foreach (var (prof, idx, _) in host.Coordinator.GetAllLibraryStates())
                {
                    if (libId.Length != 0 && !prof.Id.Equals(libId, StringComparison.OrdinalIgnoreCase)) continue;
                    var cand = libId.Length == 0 && relPath.StartsWith(prof.Name + "/", StringComparison.OrdinalIgnoreCase)
                        ? relPath[(prof.Name.Length + 1)..]
                        : relPath;
                    var src = idx.GetOwnerSourcePath(cand);
                    if (!File.Exists(src))
                        src = idx.SafeResolveMarkdownFile(cand);
                    if (File.Exists(src))
                    {
                        fullPath = src!;
                        break;
                    }
                }
            }

            bool ok = LanDocRuntimeHost.RevealOrOpenLocalPath(fullPath, reveal);
            return Results.Json(new { ok, fullPath });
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

                try { host.ApplySettings(cfg); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Results.Json(new { error = "工作区设置无法写入，请检查配置目录的权限与可用空间。" }, statusCode: 500);
                }

                var warnings = new List<string>();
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
                if (patch.EnableHubServer.HasValue || patch.HubPort.HasValue)
                    await host.EnsureHubStateAsync(cfg.EnableHubServer, cfg.HubPort);
                if (!string.IsNullOrWhiteSpace(host.HubError)) warnings.Add(host.HubError);
                _ = host.Federation.SendHeartbeatOnceAsync();

                return Results.Json(new { ok = true, fence = host.Fence.Current, warnings });
            }
            finally
            {
                host.SettingsLock.Release();
            }
        });

        // ---------------- 授权名单 & 院通讯录（严格分离！） ----------------

        app.MapPost("/api/v2/admin/peers/upsert", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin) return Results.Json(new { error = "普通成员由所属部门自动协同，无需单独添加授权同事" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var r = doc.RootElement;
            var name = (r.TryGetProperty("name", out var nm) ? nm.GetString() ?? "" : "").Trim();
            var dept = (r.TryGetProperty("department", out var dp) ? dp.GetString() ?? "" : "").Trim();
            var ipsRaw = r.TryGetProperty("ipsText", out var ipEl) ? ipEl.GetString() ?? "" : "";

            if (string.IsNullOrEmpty(name))
                return Results.Json(new { error = "同事姓名不能为空" }, statusCode: 400);

            var ips = new List<string>();
            foreach (var part in ipsRaw.Replace('，', ',').Replace(';', ',').Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!System.Net.IPAddress.TryParse(part, out var parsed))
                    return Results.Json(new { error = $"IP 格式不正确：{part}" }, statusCode: 400);
                ips.Add(parsed.ToString());
            }
            if (ips.Count == 0)
                return Results.Json(new { error = "请至少填写一个固定内网 IP（姓名不能单独作为访问凭证）" }, statusCode: 400);

            var existing = host.Config.AllowedPeers.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (existing is null)
            {
                host.Config.AllowedPeers.Add(new AuthorizedPeer { Name = name, Department = dept, StaticIps = ips });
            }
            else
            {
                existing.Department = dept;
                existing.StaticIps = ips;
            }
            host.SaveConfig();
            _ = host.Federation.SendHeartbeatOnceAsync();
            return Results.Json(new { ok = true });
        });

        app.MapPost("/api/v2/admin/peers/authorize-from-book", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin) return Results.Json(new { error = "仅管理员可按人授权" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            if (!doc.RootElement.TryGetProperty("names", out var arr) || arr.ValueKind != JsonValueKind.Array)
                return Results.Json(new { error = "names required" }, statusCode: 400);

            var pickedNames = arr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
            int added = 0;
            foreach (var entry in host.Config.AddressBook.Where(b => pickedNames.Contains(b.Name)))
            {
                var existing = host.Config.AllowedPeers.FirstOrDefault(p => p.Name.Equals(entry.Name, StringComparison.OrdinalIgnoreCase));
                if (existing is null)
                {
                    host.Config.AllowedPeers.Add(new AuthorizedPeer
                    {
                        Name = entry.Name,
                        Department = entry.Department,
                        StaticIps = string.IsNullOrWhiteSpace(entry.Ip) ? [] : [entry.Ip]
                    });
                    added++;
                }
                else if (!string.IsNullOrWhiteSpace(entry.Ip) && !existing.StaticIps.Contains(entry.Ip, StringComparer.OrdinalIgnoreCase))
                {
                    existing.StaticIps.Add(entry.Ip);
                }
            }
            host.SaveConfig();
            _ = host.Federation.SendHeartbeatOnceAsync();
            return Results.Json(new { ok = true, added });
        });

        app.MapPost("/api/v2/admin/peers/remove", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin) return Results.Json(new { error = "仅管理员可调整授权名单" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var namesToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (doc.RootElement.TryGetProperty("name", out var nm) && !string.IsNullOrWhiteSpace(nm.GetString()))
                namesToRemove.Add(nm.GetString()!.Trim());
            if (doc.RootElement.TryGetProperty("names", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in arr.EnumerateArray())
                {
                    var s = el.GetString()?.Trim() ?? "";
                    if (s.Length > 0) namesToRemove.Add(s);
                }
            }
            int removed = host.Config.AllowedPeers.RemoveAll(p => namesToRemove.Contains(p.Name));
            host.SaveConfig();
            _ = host.Federation.SendHeartbeatOnceAsync();
            return Results.Json(new { ok = true, removed });
        });

        app.MapPost("/api/v2/admin/peers/pair-code", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin) return Results.Json(new { error = "仅管理员可生成个人配对码" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var name = doc.RootElement.TryGetProperty("name", out var nm) ? nm.GetString() ?? "" : "";
            if (string.IsNullOrWhiteSpace(name))
                return Results.Json(new { error = "姓名不能为空" }, statusCode: 400);
            var code = host.Auth.CreatePairingCode(name);
            return Results.Json(new { ok = true, pairing = code });
        });

        app.MapPost("/api/v2/admin/pair-remote", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin) return Results.Json(new { error = "普通成员默认使用部门共享，无需手动配对" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var root = doc.RootElement;
            var rawUrl = (root.TryGetProperty("remoteUrl", out var u) ? u.GetString() ?? "" : "").Trim();
            var code = (root.TryGetProperty("code", out var c) ? c.GetString() ?? "" : "").Trim();
            var label = (root.TryGetProperty("deviceLabel", out var l) ? l.GetString() ?? "" : "").Trim();

            if (string.IsNullOrWhiteSpace(rawUrl))
                return Results.Json(new { error = "请填写对方知识库的院内共享地址" }, statusCode: 400);
            if (string.IsNullOrWhiteSpace(code))
                return Results.Json(new { error = "请填写对方生成的 6 位配对码" }, statusCode: 400);

            if (!rawUrl.Contains("://", StringComparison.Ordinal))
                rawUrl = "http://" + rawUrl;

            if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var remote) ||
                remote.Scheme is not ("http" or "https") ||
                !System.Net.IPAddress.TryParse(remote.Host, out var address) ||
                !NetworkUtils.IpMatchesCidrs(address.ToString(), host.Config.Fence.AllowedIntranetCidrs) ||
                NetworkUtils.IpMatchesCidrs(address.ToString(), host.Config.Fence.DeniedCidrs) ||
                NetworkUtils.IsLoopbackOrLocal(address.ToString()) ||
                remote.AbsolutePath != "/" || remote.Query.Length != 0 ||
                remote.Fragment.Length != 0 || remote.UserInfo.Length != 0)
                return Results.Json(new { error = "请填写对方知识库的院内 IP 和共享端口（支持 http:// 或 https://）。" }, statusCode: 400);
            var normUrl = remote.GetLeftPart(UriPartial.Authority);

            if (string.IsNullOrWhiteSpace(label))
                label = $"{host.Config.OwnerName}的设备({Environment.MachineName})";

            try
            {
                using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(6), allowAutoRedirect: false);
                var pairPayload = JsonSerializer.Serialize(new
                {
                    code,
                    deviceId = host.Identity.DeviceId,
                    deviceLabel = label,
                    publicKeyPem = host.Identity.PublicKeyPem
                });
                using var content = new StringContent(pairPayload, Encoding.UTF8, "application/json");
                using var resp = await http.PostAsync($"{normUrl}/api/v2/auth/pair", content, ctx.RequestAborted);
                var body = await resp.Content.ReadAsStringAsync(ctx.RequestAborted);
                using var respDoc = JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
                var msg = respDoc.RootElement.TryGetProperty("message", out var mp) ? mp.GetString() ?? "" : "";
                if (!resp.IsSuccessStatusCode)
                    return Results.Json(new { error = string.IsNullOrWhiteSpace(msg) ? $"配对失败（HTTP {(int)resp.StatusCode}）" : msg }, statusCode: 400);

                // 读取对方库名并永久记入 PairedRemotes，供工作台联合检索自动签名直连
                string remoteName = normUrl;
                string ownerName = "";
                try
                {
                    var hJson = await http.GetStringAsync($"{normUrl}/api/health", ctx.RequestAborted);
                    using var hDoc = JsonDocument.Parse(hJson);
                    if (hDoc.RootElement.TryGetProperty("name", out var np) && !string.IsNullOrWhiteSpace(np.GetString()))
                    {
                        remoteName = np.GetString()!;
                        ownerName = remoteName.EndsWith("的资料库") && remoteName.Length > 4 ? remoteName[..^4] : remoteName;
                    }
                }
                catch { }

                var existing = host.Config.PairedRemotes.FirstOrDefault(x => x.Url.TrimEnd('/').Equals(normUrl, StringComparison.OrdinalIgnoreCase));
                if (existing is null)
                {
                    host.Config.PairedRemotes.Add(new PairedRemoteLibrary
                    {
                        Url = normUrl,
                        Name = remoteName,
                        OwnerName = ownerName,
                        PairedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                    });
                }
                else
                {
                    existing.Name = remoteName;
                    existing.OwnerName = ownerName;
                    existing.PairedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                }
                host.SaveConfig();

                return Results.Json(new
                {
                    ok = true,
                    message = string.IsNullOrWhiteSpace(msg) ? $"已成功绑定「{remoteName}」，现在可在「联合检索」中直接跨库查询" : msg,
                    remoteUrl = normUrl,
                    remoteName
                });
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = $"连接对方知识库失败（请确认对方软件在线且处于单位内网）：{ex.Message}" }, statusCode: 400);
            }
        });

        app.MapPost("/api/v2/admin/peers/revoke-device", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var name = doc.RootElement.TryGetProperty("name", out var nm) ? nm.GetString() ?? "" : "";
            var devId = doc.RootElement.TryGetProperty("deviceId", out var dv) ? dv.GetString() ?? "" : "";
            var peer = host.Config.AllowedPeers.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (peer is not null)
            {
                peer.BoundDevices.RemoveAll(d => d.DeviceId.Equals(devId, StringComparison.OrdinalIgnoreCase));
                host.SaveConfig();
            }
            return Results.Json(new { ok = true });
        });

        app.MapPost("/api/v2/admin/address-book/import", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin)
                return Results.Json(new { error = "普通成员通讯录由登记中心自动同步，仅管理员可手动导入 CSV。" }, statusCode: 403);
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            var csvText = doc.RootElement.TryGetProperty("csvText", out var ct) ? ct.GetString() ?? "" : "";
            var filePath = doc.RootElement.TryGetProperty("filePath", out var fp) ? fp.GetString() ?? "" : "";
            var replace = doc.RootElement.TryGetProperty("replace", out var rp) && rp.GetBoolean();

            if (string.IsNullOrWhiteSpace(csvText) && !string.IsNullOrWhiteSpace(filePath) && File.Exists(filePath))
                csvText = File.ReadAllText(filePath, Encoding.UTF8);

            try
            {
                var (incoming, warnings) = RosterBookHelper.ParseCsv(csvText);
                MergeAddressBook(host.Config, incoming, replace);
                host.SaveConfig();
                return Results.Json(new { ok = true, count = host.Config.AddressBook.Count, warnings });
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = ex.Message }, statusCode: 400);
            }
        });

        app.MapPost("/api/v2/admin/address-book/pull-hub", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            if (!host.IsCurrentUserAdmin)
            {
                var ok = await host.SyncDepartmentRosterAsync(force: true, ctx.RequestAborted);
                var snap = host.GetDepartmentRosterSnapshot();
                if (!ok && snap.RosterVersion == 0)
                    return Results.Json(new { error = "暂无法连接院内登记中心同步部门名单" }, statusCode: 502);
                var deptLabel = string.IsNullOrWhiteSpace(snap.Department) ? (host.Config.Department ?? "当前部门") : snap.Department;
                return Results.Json(new
                {
                    ok = true,
                    pulled = snap.Members.Count,
                    total = snap.Members.Count,
                    rosterVersion = snap.RosterVersion,
                    department = deptLabel,
                    note = $"已从中心同步「{deptLabel}」协同名单（共 {snap.Members.Count} 人，版本 v{snap.RosterVersion}）"
                });
            }
            var regUrl = (host.Config.RegistryUrl ?? "").Trim().TrimEnd('/');
            if (string.IsNullOrEmpty(regUrl))
                return Results.Json(new { error = "尚未配置登记中心地址" }, statusCode: 400);
            try
            {
                using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(4));
                using var resp = await http.GetAsync($"{regUrl}/roster.csv", ctx.RequestAborted);
                if (resp.IsSuccessStatusCode)
                {
                    var csv = await resp.Content.ReadAsStringAsync(ctx.RequestAborted);
                    var (incoming, warnings) = RosterBookHelper.ParseCsv(csv);
                    MergeAddressBook(host.Config, incoming, replace: false);
                    host.SaveConfig();
                    return Results.Json(new { ok = true, pulled = incoming.Count, total = host.Config.AddressBook.Count, warnings, note = $"已从中心全院名单同步 {incoming.Count} 人" });
                }

                // 若中心未公开 /roster.csv（常见：中心未加 --roster-public 返回 403，或尚未配置名单返回 404），
                // 解析中心提示并自动降级从 /libraries 同步当前在线同事姓名与 IP 到地址簿！
                var errBody = await resp.Content.ReadAsStringAsync(ctx.RequestAborted);
                string hubHint = "";
                try
                {
                    using var errDoc = JsonDocument.Parse(errBody);
                    if (errDoc.RootElement.TryGetProperty("hint", out var h)) hubHint = h.GetString() ?? "";
                    else if (errDoc.RootElement.TryGetProperty("error", out var e)) hubHint = e.GetString() ?? "";
                }
                catch { }

                var discovered = await host.Federation.GetAccessibleLibrariesAsync(includeSelf: false, ctx.RequestAborted);
                var fallbackEntries = new List<RosterEntry>();
                foreach (var lib in discovered)
                {
                    var peerName = (lib.OwnerName ?? "").Trim();
                    if (peerName.EndsWith("的资料库") && peerName.Length > 4) peerName = peerName[..^4];
                    if (string.IsNullOrWhiteSpace(peerName) || string.IsNullOrWhiteSpace(lib.Ip)) continue;
                    if (!System.Net.IPAddress.TryParse(lib.Ip, out _)) continue;
                    fallbackEntries.Add(new RosterEntry { Name = peerName, Ip = lib.Ip, Department = "在线发现" });
                }

                if (fallbackEntries.Count > 0)
                {
                    MergeAddressBook(host.Config, fallbackEntries, replace: false);
                    host.SaveConfig();
                    var reasonText = (int)resp.StatusCode == 403
                        ? "中心未公开全院花名册（需中心端加 --roster-public 启动）"
                        : $"中心花名册返回 HTTP {(int)resp.StatusCode}";
                    return Results.Json(new
                    {
                        ok = true,
                        pulled = fallbackEntries.Count,
                        total = host.Config.AddressBook.Count,
                        warnings = new[] { $"{reasonText}；已自动从中心在线列表同步 {fallbackEntries.Count} 位在线同事到备选地址簿。" }
                    });
                }

                var detail = string.IsNullOrWhiteSpace(hubHint)
                    ? $"中心返回 HTTP {(int)resp.StatusCode}（{((int)resp.StatusCode == 403 ? "中心未开启 --roster-public 公开花名册" : "尚未上传花名册")}）"
                    : hubHint;
                return Results.Json(new { error = $"拉取中心通讯录失败：{detail}" }, statusCode: 400);
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = $"连接登记中心失败：{ex.Message}" }, statusCode: 400);
            }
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
                using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5), allowAutoRedirect: false);
                using var req = new HttpRequestMessage(HttpMethod.Post, $"{regUrl}/roster");
                foreach (var (hk, hv) in host.Identity.SignOutboundHeaders("POST", "/roster", host.Config.OwnerName))
                    req.Headers.TryAddWithoutValidation(hk, hv);
                req.Content = new StringContent(csv, Encoding.UTF8, "text/csv");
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

        app.MapGet("/api/v2/admin/audit", (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            bool includeDenied = host.IsCurrentUserAdmin;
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

            if (allStates.Count == 1)
            {
                var res = allStates[0].Index.QueryAudit(filter);
                return Results.Json(new
                {
                    recentEvents = res.Events,
                    totalCount = res.TotalCount,
                    page = Math.Max(1, filter.Page),
                    pageSize = Math.Clamp(filter.PageSize, 10, 200),
                    distinctVisitors = res.DistinctVisitors,
                    deniedEvents = res.DeniedEvents,
                    zeroHitTerms = res.ZeroHitTerms,
                    includeDenied
                });
            }

            // 多库聚合审计结果
            int fetchSize = Math.Clamp(filter.Page * filter.PageSize, 50, 200);
            var perLibFilter = filter with { Page = 1, PageSize = fetchSize };
            var allEvents = new List<AuditEventDto>();
            var allDenied = new List<AuditEventDto>();
            var visitorSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var zeroMap = new Dictionary<string, (int Misses, string LastTs)>(StringComparer.Ordinal);
            int totalSum = 0;

            foreach (var (_, idx, _) in allStates)
            {
                var r = idx.QueryAudit(perLibFilter);
                totalSum += r.TotalCount;
                allEvents.AddRange(r.Events);
                if (includeDenied) allDenied.AddRange(r.DeniedEvents);
                foreach (var v in r.DistinctVisitors) visitorSet.Add(v);
                foreach (var z in r.ZeroHitTerms)
                {
                    if (zeroMap.TryGetValue(z.Query, out var prev))
                        zeroMap[z.Query] = (prev.Misses + z.MissCount, string.CompareOrdinal(z.LastAskedAt, prev.LastTs) > 0 ? z.LastAskedAt : prev.LastTs);
                    else
                        zeroMap[z.Query] = (z.MissCount, z.LastAskedAt);
                }
            }

            int pageSize = Math.Clamp(filter.PageSize, 10, 200);
            int page = Math.Max(1, filter.Page);
            var pagedEvents = allEvents
                .OrderByDescending(e => e.Ts, StringComparer.Ordinal)
                .ThenByDescending(e => e.Id)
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

            return Results.Json(new
            {
                recentEvents = pagedEvents,
                totalCount = totalSum,
                page,
                pageSize,
                distinctVisitors = visitorSet.OrderBy(v => v, StringComparer.OrdinalIgnoreCase).ToList(),
                deniedEvents = mergedDenied,
                zeroHitTerms = mergedZero,
                includeDenied
            });
        });

        app.MapGet("/api/v2/admin/skill-package", async (HttpContext ctx) =>
        {
            if (!isAdmin(ctx)) return Results.Json(new { error = "forbidden" }, statusCode: 403);
            var regUrl = (host.Config.RegistryUrl ?? "").Trim().TrimEnd('/');
            if (host.Config.EnableHubServer && host.ActiveHubPort is { } hp)
                regUrl = $"http://{host.Fence.Current.ActiveIp}:{hp}";

            if (!string.IsNullOrWhiteSpace(regUrl) && !host.Config.EnableHubServer)
            {
                try
                {
                    using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(4), allowAutoRedirect: false);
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
            var localBytes = RegistryHubServerHost.BuildClientSkillZip(fallbackReg);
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
                candidates.Add($"http://127.0.0.1:{host.ActiveHubPort ?? host.Config.HubPort}");
            else
                candidates.AddRange(GetHubUrlCandidates(host));

            if (candidates.Count == 0)
            {
                await Results.Json(new { error = "尚未配置院内登记中心地址" }, statusCode: 400).ExecuteAsync(ctx);
                return;
            }

            Exception? lastEx = null;
            using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5), allowAutoRedirect: false);
            foreach (var regUrl in candidates)
            {
                try
                {
                    using var req = new HttpRequestMessage(method, $"{regUrl}{hubPath}");
                    foreach (var (hk, hv) in host.Identity.SignOutboundHeaders(method.Method, hubPath, host.Config.OwnerName))
                        req.Headers.TryAddWithoutValidation(hk, hv);
                    if (bodyJson is not null)
                        req.Content = new StringContent(bodyJson, Encoding.UTF8, "application/json");
                    using var resp = await http.SendAsync(req, ctx.RequestAborted);
                    if ((int)resp.StatusCode == 404 && !host.Config.EnableHubServer)
                        continue;
                    var respBody = await resp.Content.ReadAsStringAsync(ctx.RequestAborted);
                    if (resp.IsSuccessStatusCode && method == HttpMethod.Post && host.Config.EnableHubServer)
                        _ = host.SyncWithPeerHubsOnceAsync();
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

        app.MapPost("/api/v2/admin/hub/users/upsert", async (HttpContext ctx) =>
        {
            using var sr = new StreamReader(ctx.Request.Body, Encoding.UTF8);
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/upsert", await sr.ReadToEndAsync());
        });

        app.MapPost("/api/v2/admin/hub/users/delete", async (HttpContext ctx) =>
        {
            using var sr = new StreamReader(ctx.Request.Body, Encoding.UTF8);
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/delete", await sr.ReadToEndAsync());
        });

        const long MaxCsvBytes = 2 * 1024 * 1024;
        const int MaxCsvLines = 5000;

        static (bool Ok, string CsvText, string Error) ReadCsvTextFromFileOrBody(JsonElement root)
        {
            var csvText = root.TryGetProperty("csvText", out var ct) ? ct.GetString() ?? "" : "";
            var filePath = root.TryGetProperty("filePath", out var fp) ? fp.GetString() ?? "" : "";
            if (string.IsNullOrWhiteSpace(csvText) && !string.IsNullOrWhiteSpace(filePath))
            {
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
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            try
            {
                var (ok, csvText, err) = ReadCsvTextFromFileOrBody(doc.RootElement);
                if (!ok) return Results.Json(new { error = err }, statusCode: 400);
                var (entries, warnings) = RosterBookHelper.ParseCsv(csvText);
                return Results.Json(new { ok = true, csvText, count = entries.Count, entries, warnings });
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
            using var sr = new StreamReader(ctx.Request.Body, Encoding.UTF8);
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/activation-code", await sr.ReadToEndAsync());
        });

        app.MapPost("/api/v2/admin/hub/users/revoke-device", async (HttpContext ctx) =>
        {
            using var sr = new StreamReader(ctx.Request.Body, Encoding.UTF8);
            await ProxyHubAdminAsync(ctx, HttpMethod.Post, "/api/v2/hub/users/revoke-device", await sr.ReadToEndAsync());
        });
    }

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
