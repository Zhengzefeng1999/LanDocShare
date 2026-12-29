using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using Microsoft.AspNetCore.Http;

namespace LanDocShare.Server;

/// <summary>
/// 标准 Model Context Protocol (MCP) Streamable HTTP JSON-RPC 2.0 端点 (/mcp)：
/// 允许院内被授权同事的 AI 助手直连检索全院或单机知识库（严格遵守“只给片段和内嵌表格、绝不给全文”的安全铁律）
/// </summary>
public static class McpEndpointHandler
{
    /// <summary>
    /// 一次工具调用对应的审计条目（复审第十轮 T2 / B-2：MCP 检索与网页检索同样要落审计）。
    /// Api 形如 "/mcp search_lan_knowledge"；Query 为检索词（非检索工具为空）；Count 为命中数；
    /// Scope 仅在调用方点名了库/同事时记录（规则与 /api/search 的 lib 参数一致）。
    /// </summary>
    public readonly record struct AuditEntry(string Api, string Query, int Count, bool Fallback, string Scope);

    public static async Task<IResult> HandleAsync(
        HttpContext ctx,
        IReadOnlyList<(LibraryProfile Profile, LibraryIndex Index)> readableLibraries,
        DiscoveredLibraryDto currentNode,
        DiscoveryAndFederationService federation,
        bool isOwner,
        List<AuditEntry>? audit = null,
        bool isAdmin = false)
    {
        JsonDocument doc;
        try
        {
            doc = await JsonDocument.ParseAsync(ctx.Request.Body);
        }
        catch
        {
            return Results.Json(new { jsonrpc = "2.0", error = new { code = -32700, message = "Parse error" } }, statusCode: 400);
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return Results.Json(new { jsonrpc = "2.0", error = new { code = -32600, message = "Invalid Request" } }, statusCode: 400);
            object? id = null;
            if (root.TryGetProperty("id", out var idEl))
            {
                id = idEl.ValueKind switch
                {
                    JsonValueKind.Number => idEl.TryGetInt64(out var l) ? l : idEl.GetDouble(),
                    JsonValueKind.String => idEl.GetString(),
                    _ => null
                };
            }

            var method = root.TryGetProperty("method", out var mEl) ? mEl.GetString() ?? "" : "";
            if (method == "notifications/initialized")
                return Results.StatusCode(202);

            if (method == "initialize")
            {
                return Results.Json(new
                {
                    jsonrpc = "2.0",
                    id,
                    result = new
                    {
                        protocolVersion = "2024-11-05",
                        capabilities = new { tools = new { } },
                        serverInfo = new { name = "LanDocShare-MCP", version = AppConstants.Version }
                    }
                });
            }

            if (method == "tools/list")
            {
                return Results.Json(new
                {
                    jsonrpc = "2.0",
                    id,
                    result = new
                    {
                        tools = new object[]
                        {
                            new
                            {
                                name = "search_lan_knowledge",
                                description = "检索院内已授权共享的个人知识库，返回命中文档路径、多处上下文片段与内嵌表格数量（不返回原文全文）。",
                                inputSchema = new
                                {
                                    type = "object",
                                    properties = new
                                    {
                                        query = new { type = "string", description = "检索关键词（建议 2~4 个核心词，空格分隔）" },
                                        owner = new { type = "string", description = "可选：仅检索指定同事姓名或知识库名" },
                                        scope = new { type = "string", description = "federated（本机调用支持联合检索）或 local（当前节点）" }
                                    },
                                    required = new[] { "query" }
                                }
                            },
                            new
                            {
                                name = "get_document_tables",
                                // P2-14：doc_ref 是首选定位方式（同事库只回纯文件名 + 句柄时，path= 无法唯一确定文档）；
                                // path 与 doc_ref 至少提供一个，不再强制 path。
                                description = "提取某篇已命中文档内部嵌着的 Markdown 成果汇总表格。path（搜索结果返回的相对路径）与 doc_ref（搜索结果返回的不透明句柄）至少提供一个；同事库的搜索结果请优先用 doc_ref。",
                                inputSchema = new
                                {
                                    type = "object",
                                    properties = new
                                    {
                                        path = new { type = "string", description = "搜索结果返回的文档相对路径（rel_path）；与 doc_ref 至少提供一个" },
                                        doc_ref = new { type = "string", description = "搜索结果返回的不透明文档句柄；同事库（只回纯文件名）必须用它精确定位" },
                                        lib_id = new { type = "string", description = "可选：搜索结果的文档所属库 ID" },
                                        lib_key = new { type = "string", description = "可选：本机联合检索结果的目标节点标识" },
                                        lib_url = new { type = "string", description = "可选：兼容旧版的已发现节点地址" }
                                    },
                                    required = Array.Empty<string>()
                                }
                            },
                            new
                            {
                                name = "list_accessible_libraries",
                                description = "列出当前节点及同事库入口。访客通过目标库验证权限后查询。",
                                inputSchema = new { type = "object", properties = new { } }
                            }
                        }
                    }
                });
            }

            if (method == "tools/call")
            {
                var p = root.TryGetProperty("params", out var pEl) ? pEl : default;
                var toolName = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? "" : "";
                var args = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("arguments", out var aEl) ? aEl : default;

                var textOut = await ExecuteToolAsync(toolName, args, readableLibraries, currentNode, federation, isOwner, ctx.RequestAborted, audit, isAdmin);
                return Results.Json(new
                {
                    jsonrpc = "2.0",
                    id,
                    result = new
                    {
                        content = new[] { new { type = "text", text = textOut } }
                    }
                });
            }

            return Results.Json(new
            {
                jsonrpc = "2.0",
                id,
                error = new { code = -32601, message = $"Method not found: {method}" }
            });
        }
    }

    private static async Task<string> ExecuteToolAsync(
        string toolName,
        JsonElement args,
        IReadOnlyList<(LibraryProfile Profile, LibraryIndex Index)> readableLibraries,
        DiscoveredLibraryDto currentNode,
        DiscoveryAndFederationService federation,
        bool isOwner,
        CancellationToken ct,
        List<AuditEntry>? audit = null,
        bool isAdmin = false)
    {
        void Record(string api, string query, int count, bool fallback = false, string scope = "")
            => audit?.Add(new AuditEntry(string.IsNullOrWhiteSpace(api) ? "/mcp" : "/mcp " + api, query, count, fallback, scope));

        // 第二批 P1-8：普通成员（非本人、非管理员）看同事库时：
        //   URL 一律隐藏、LibKey 脱敏、命中只显示纯文件名（+ 不透明 doc_ref）。
        bool fullPaths = isOwner || isAdmin;

        // 工具参数的类型校验：非字符串一律走规范 JSON-RPC 错误，不能抛未处理异常变成 HTTP 500。
        static bool TryStringArg(JsonElement args, string name, out string value, out string error)
        {
            value = "";
            error = "";
            if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null ||
                el.ValueKind == JsonValueKind.Undefined)
                return true;                                   // 未提供 → 交给后续必填校验
            if (el.ValueKind != JsonValueKind.String)
            {
                error = $"参数 {name} 必须是字符串（实际为 {el.ValueKind}）";
                return false;
            }
            value = el.GetString() ?? "";
            return true;
        }

        if (toolName == "list_accessible_libraries")
        {
            var libs = isOwner
                ? await federation.GetAccessibleLibrariesAsync(includeSelf: true, ct)
                : [currentNode, .. federation.GetDirectVisitorLibraries()];
            Record(toolName, "", libs.Count);
            if (libs.Count == 0) return "当前没有发现任何在线且已授权的知识库。";
            var sb = new StringBuilder();
            sb.AppendLine($"共发现 {libs.Count} 个可访问知识库（在线 {libs.Count(x => x.Online)} 个）：");
            foreach (var l in libs)
            {
                if (l.DirectOnly)
                    sb.AppendLine(fullPaths
                        ? $"- {l.LibName} · {l.Url}（由目标库验证访问权限）"
                        : $"- {l.LibName}（请直接连接目标知识库，由目标库验证访问权限）");
                else if (fullPaths)
                    sb.AppendLine($"- [{(l.Online ? "在线" : "离线")}] {l.OwnerName} · {l.LibName}（{l.DocCount} 篇） URL={l.Url}");
                else
                    sb.AppendLine($"- [{(l.Online ? "在线" : "离线")}] {l.OwnerName} · {l.LibName}（{l.DocCount} 篇）lib_key={PeerAuthService.MakePublicLibKey(l.Key)}");
            }
            if (!fullPaths) sb.AppendLine("\n（普通成员视角：不展示任何同事库地址；查表请用搜索结果里的 doc_ref）");
            return sb.ToString();
        }

        if (toolName == "search_lan_knowledge")
        {
            if (!TryStringArg(args, "query", out var rawQuery, out var queryTypeError)) return queryTypeError;
            if (!TryStringArg(args, "owner", out var rawOwner, out var ownerTypeError)) return ownerTypeError;
            if (!TryStringArg(args, "scope", out var rawScope, out var scopeTypeError)) return scopeTypeError;
            var q = rawQuery.Trim();
            if (string.IsNullOrEmpty(q)) return "请提供非空关键词 query。";
            if (q.Length > 200) q = q[..200];
            var owner = rawOwner.Trim();
            if (owner.Length == 0) owner = null;
            var scope = rawScope.Trim();

            if (string.IsNullOrEmpty(scope)) scope = "federated";
            if (string.Equals(scope, "local", StringComparison.OrdinalIgnoreCase))
            {
                var sbLocal = new StringBuilder();
                int count = 0;
                bool anyFallback = false;
                foreach (var (prof, idx) in readableLibraries)
                {
                    // scope=local 时若点名了 owner，就按库名/库主人过滤（以前完全忽略，还把 owner 误记进审计 Scope）
                    if (!string.IsNullOrWhiteSpace(owner) &&
                        !prof.Name.Equals(owner, StringComparison.OrdinalIgnoreCase) &&
                        !prof.Id.Equals(owner, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var (hits, fellBack) = idx.Search(q, "", 10, includeWithdrawn: isOwner);
                    if (fellBack) anyFallback = true;
                    foreach (var h in hits)
                    {
                        count++;
                        sbLocal.AppendLine($"{count}. [{prof.Name}] {h.Title} ({h.Ext}) | 表格:{h.TableCount} 张");
                        sbLocal.AppendLine($"   lib_id: {prof.Id} | doc_ref: {idx.MakeDocRef(h.Path)}" +
                                          (fullPaths ? $" | path: {h.Path}" : $" | file: {PeerAuthService.PureFileName(h.Path)}"));
                        sbLocal.AppendLine($"   片段: {h.Snippet}");
                    }
                }
                // 本机范围检索不涉及任何同事库身份，审计 Scope 不再写 owner（那是误记）
                Record(toolName, q, count, anyFallback, "");
                return count == 0 ? $"当前节点未命中「{q}」。" : sbLocal.ToString();
            }

            if (isOwner && federation.CurrentSharingHealth.CrossLibraryPaused && !string.IsNullOrWhiteSpace(owner))
            {
                bool isSelfTarget = owner.Equals(currentNode.OwnerName, StringComparison.OrdinalIgnoreCase) ||
                                    owner.Equals("self", StringComparison.OrdinalIgnoreCase) ||
                                    readableLibraries.Any(l => l.Profile.Name.Equals(owner, StringComparison.OrdinalIgnoreCase) ||
                                                               l.Profile.Id.Equals(owner, StringComparison.OrdinalIgnoreCase));
                if (!isSelfTarget)
                    return $"【共享单向通信异常】{federation.CurrentSharingHealth.Message}";
            }

            IReadOnlyCollection<string>? filter = string.IsNullOrWhiteSpace(owner) ? null : [owner!];
            var fed = await federation.SearchAcrossLibrariesAsync(currentNode, readableLibraries, isOwner, q, filter, null, 8, 20, strictAnd: false, ct: ct,
                pathIsolation: !fullPaths);
            Record(toolName, q, fed.Results.Count, false, owner ?? "");
            var pausedNotice = fed.CrossLibraryPaused
                ? $"【提示：本设备存在共享单向通信异常，已暂停跨库检索，以下仅含本机结果】{fed.SharingHealth?.Message}\n\n"
                : "";
            if (fed.Results.Count == 0)
                return $"{pausedNotice}已检索 {fed.LibrariesAnswered}/{fed.LibrariesQueried} 个在线知识库，未找到包含「{q}」的文档。";

            var sb = new StringBuilder();
            if (pausedNotice.Length > 0) sb.Append(pausedNotice);
            sb.AppendLine($"「{q}」在 {fed.LibrariesAnswered}/{fed.LibrariesQueried} 个在线库中共命中 {fed.Results.Count} 条（耗时 {fed.ElapsedMs} ms）：\n");
            int idxNo = 1;
            foreach (var r in fed.Results)
            {
                sb.AppendLine($"{idxNo++}. 【{r.LibOwner} · {r.LibName}】 {r.Title} ({r.Ext}) | 表格:{Math.Max(0, r.TableCount)} 张");
                if (fullPaths)
                    sb.AppendLine($"   lib_key: {r.LibKey} | lib_id: {r.LibId} | lib_url: {r.LibUrl} | path: {r.RawPath ?? r.Path} | doc_ref: {r.DocRef}");
                else
                    // 普通成员：不给任何同事库地址/内网 IP/目录，只给库主人 + 纯文件名 + 句柄
                    sb.AppendLine($"   lib_key: {PeerAuthService.MakePublicLibKey(r.LibKey)} | doc_ref: {r.DocRef} | file: {PeerAuthService.PureFileName(r.RawPath ?? r.Path)}");
                sb.AppendLine($"   片段: {r.Snippet}");
            }
            sb.AppendLine("\n（注：仅提供命中片段与表格，不含全文与下载）");
            return sb.ToString();
        }

        if (toolName == "get_document_tables")
        {
            if (!TryStringArg(args, "path", out var rawPath, out var pathTypeError)) return pathTypeError;
            if (!TryStringArg(args, "lib_url", out var libUrl, out var urlTypeError)) return urlTypeError;
            if (!TryStringArg(args, "lib_key", out var libKey, out var keyTypeError)) return keyTypeError;
            if (!TryStringArg(args, "lib_id", out var libId, out var idTypeError)) return idTypeError;
            if (!TryStringArg(args, "doc_ref", out var docRef, out var refTypeError)) return refTypeError;
            var path = rawPath.Trim();
            var selector = string.IsNullOrEmpty(libKey.Trim()) ? libUrl.Trim() : libKey.Trim();
            if (string.IsNullOrEmpty(path) && string.IsNullOrWhiteSpace(docRef))
                return "请提供文档相对路径 path 或 doc_ref。";

            if (!LibraryServerBuilder.IsCurrentNode(currentNode, selector))
            {
                if (!isOwner) return "请直接连接目标知识库，由目标库验证访问权限。";
                if (federation.CurrentSharingHealth.CrossLibraryPaused)
                    return $"【共享单向通信异常】{federation.CurrentSharingHealth.Message}";
                var remote = await federation.FetchRemoteTablesAsync(selector, path, libId, ct, docRef);
                Record(toolName, "", remote is null ? 0 : 1, false, libId);
                return remote is null ? "未能从目标知识库获取表格（路径不存在或无权限）。" : remote.Value.GetRawText();
            }

            var candidates = string.IsNullOrEmpty(libId) ? readableLibraries :
                readableLibraries.Where(l => l.Profile.Id.Equals(libId, StringComparison.OrdinalIgnoreCase)).ToList();
            List<TableBlockDto>? tables;
            if (!string.IsNullOrWhiteSpace(docRef))
            {
                var (resolved, byIndex, _) = LibraryServerBuilder.ResolveDocRefToPath(candidates, docRef);
                tables = resolved is null ? null : byIndex!.ExtractTables(resolved, includeWithdrawn: isOwner);
            }
            else
            {
                (tables, _, _) = LibraryServerBuilder.FindTables(candidates, path, isOwner, isAdmin, legacyPath: libId.Length == 0);
            }
            Record(toolName, "", tables?.Count ?? 0, false, libId);
            if (tables is null) return $"未在可访问知识库中找到文档：{(string.IsNullOrWhiteSpace(docRef) ? path : docRef)}";
            if (tables.Count == 0) return $"文档 {(string.IsNullOrWhiteSpace(docRef) ? path : docRef)} 中没有识别到表格。";
            return string.Join("\n\n", tables.Select(t => $"### 表 {t.Index}{(string.IsNullOrEmpty(t.Context) ? "" : "：" + t.Context)}\n{t.Markdown}"));
        }

        Record(toolName, "", 0);
        return $"未知工具：{toolName}";
    }
}
