using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using LanDocShare.Core.Models;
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
        List<AuditEntry>? audit = null)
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
                                description = "提取某篇已命中文档内部嵌着的 Markdown 成果汇总表格。",
                                inputSchema = new
                                {
                                    type = "object",
                                    properties = new
                                    {
                                        path = new { type = "string", description = "搜索结果返回的文档相对路径（rel_path）" },
                                        lib_id = new { type = "string", description = "可选：搜索结果的文档所属库 ID" },
                                        lib_key = new { type = "string", description = "可选：本机联合检索结果的目标节点标识" },
                                        lib_url = new { type = "string", description = "可选：兼容旧版的已发现节点地址" }
                                    },
                                    required = new[] { "path" }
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

                var textOut = await ExecuteToolAsync(toolName, args, readableLibraries, currentNode, federation, isOwner, ctx.RequestAborted, audit);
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
        List<AuditEntry>? audit = null)
    {
        void Record(string api, string query, int count, bool fallback = false, string scope = "")
            => audit?.Add(new AuditEntry(string.IsNullOrWhiteSpace(api) ? "/mcp" : "/mcp " + api, query, count, fallback, scope));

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
                    sb.AppendLine($"- {l.LibName} · {l.Url}（由目标库验证访问权限）");
                else
                    sb.AppendLine($"- [{(l.Online ? "在线" : "离线")}] {l.OwnerName} · {l.LibName}（{l.DocCount} 篇） URL={l.Url}");
            }
            return sb.ToString();
        }

        if (toolName == "search_lan_knowledge")
        {
            var q = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("query", out var qEl) ? qEl.GetString()?.Trim() ?? "" : "";
            if (string.IsNullOrEmpty(q)) return "请提供非空关键词 query。";
            if (q.Length > 200) q = q[..200];
            var owner = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("owner", out var oEl) ? oEl.GetString()?.Trim() : null;
            var scope = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("scope", out var sEl) ? sEl.GetString()?.Trim() : "federated";

            if (string.IsNullOrEmpty(scope)) scope = "federated";
            if (string.Equals(scope, "local", StringComparison.OrdinalIgnoreCase))
            {
                var sbLocal = new StringBuilder();
                int count = 0;
                bool anyFallback = false;
                foreach (var (prof, idx) in readableLibraries)
                {
                    var (hits, fellBack) = idx.Search(q, "", 10, includeWithdrawn: isOwner);
                    if (fellBack) anyFallback = true;
                    foreach (var h in hits)
                    {
                        count++;
                        sbLocal.AppendLine($"{count}. [{prof.Name}] {h.Title} ({h.Ext}) | 表格:{h.TableCount} 张");
                        sbLocal.AppendLine($"   lib_id: {prof.Id} | path: {h.Path}");
                        sbLocal.AppendLine($"   片段: {h.Snippet}");
                    }
                }
                Record(toolName, q, count, anyFallback, owner ?? "");
                return count == 0 ? $"当前节点未命中「{q}」。" : sbLocal.ToString();
            }

            IReadOnlyCollection<string>? filter = string.IsNullOrWhiteSpace(owner) ? null : [owner!];
            var fed = await federation.SearchAcrossLibrariesAsync(currentNode, readableLibraries, isOwner, q, filter, null, 8, 20, strictAnd: false, ct: ct);
            Record(toolName, q, fed.Results.Count, false, owner ?? "");
            if (fed.Results.Count == 0)
                return $"已检索 {fed.LibrariesAnswered}/{fed.LibrariesQueried} 个在线知识库，未找到包含「{q}」的文档。";

            var sb = new StringBuilder();
            sb.AppendLine($"「{q}」在 {fed.LibrariesAnswered}/{fed.LibrariesQueried} 个在线库中共命中 {fed.Results.Count} 条（耗时 {fed.ElapsedMs} ms）：\n");
            int idxNo = 1;
            foreach (var r in fed.Results)
            {
                sb.AppendLine($"{idxNo++}. 【{r.LibOwner} · {r.LibName}】 {r.Title} ({r.Ext}) | 表格:{Math.Max(0, r.TableCount)} 张");
                sb.AppendLine($"   lib_key: {r.LibKey} | lib_id: {r.LibId} | lib_url: {r.LibUrl} | path: {r.RawPath ?? r.Path}");
                sb.AppendLine($"   片段: {r.Snippet}");
            }
            sb.AppendLine("\n（注：仅提供命中片段与表格，不含全文与下载）");
            return sb.ToString();
        }

        if (toolName == "get_document_tables")
        {
            var path = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("path", out var pEl) ? pEl.GetString()?.Trim() ?? "" : "";
            var libUrl = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("lib_url", out var uEl) ? uEl.GetString()?.Trim() ?? "" : "";
            var libKey = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("lib_key", out var kEl) ? kEl.GetString()?.Trim() ?? "" : "";
            var libId = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("lib_id", out var iEl) ? iEl.GetString()?.Trim() ?? "" : "";
            var selector = string.IsNullOrEmpty(libKey) ? libUrl : libKey;
            if (string.IsNullOrEmpty(path)) return "请提供文档相对路径 path。";

            if (!LibraryServerBuilder.IsCurrentNode(currentNode, selector))
            {
                if (!isOwner) return "请直接连接目标知识库，由目标库验证访问权限。";
                var remote = await federation.FetchRemoteTablesAsync(selector, path, libId, ct);
                Record(toolName, "", remote is null ? 0 : 1, false, libId);
                return remote is null ? "未能从目标知识库获取表格（路径不存在或无权限）。" : remote.Value.GetRawText();
            }

            var candidates = string.IsNullOrEmpty(libId) ? readableLibraries :
                readableLibraries.Where(l => l.Profile.Id.Equals(libId, StringComparison.OrdinalIgnoreCase)).ToList();
            var (tables, _) = LibraryServerBuilder.FindTables(candidates, path, isOwner, legacyPath: libId.Length == 0);
            Record(toolName, "", tables?.Count ?? 0, false, libId);
            if (tables is null) return $"未在可访问知识库中找到文档：{path}";
            if (tables.Count == 0) return $"文档 {path} 中没有识别到表格。";
            return string.Join("\n\n", tables.Select(t => $"### 表 {t.Index}{(string.IsNullOrEmpty(t.Context) ? "" : "：" + t.Context)}\n{t.Markdown}"));
        }

        Record(toolName, "", 0);
        return $"未知工具：{toolName}";
    }
}
