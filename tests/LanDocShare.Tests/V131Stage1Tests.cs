// v1.3.1 第一阶段核心修复测试（P1-1~P1-6, P1-9, P2-1/3/4）。
//
// 覆盖：
//   · P1-1：中心代理委托签名 —— 目标库（已钉中心公钥）严格按普通成员对待（fullPaths=false、隐藏目录），
//     审计记录真实查询人（Skill 用户姓名），而不是中心自己的身份；中心 skill/tables 拒绝含 / 的 path=；
//   · P1-2：未验身 /libraries?name= 拿不到任何库（含 ip/port/url）；普通成员登录 addressBook 为空、管理员非空；
//     登录 IP 不一致文案不再回显登记的固定 IP；
//   · P1-3 + P2-1：每库独立密钥 HMAC doc_ref —— 同节点双库同路径不串库、不同库句柄天然不同；
//     /api/search 回 lib_id；lib= 库主姓名可命中本机全部共享库（P1-9b）；
//   · P1-6：/api/v2/admin/settings 在 SettingsLock 之外启动/停止中心，1 秒内完成（不再自锁 10~20 秒）；
//   · P1-9a：普通用户审计视图无「已保护隐私」占位行，totalCount 严格只统计点名自己库的记录（SQL 级过滤）；
//   · P2-3：普通成员含 / 的 path= 直接 403；纯文件名唯一命中兜底返回「真实命中路径」算出的正确 doc_ref；
//   · P2-4：中心查老库（搜索结果不含 doc_ref）取表 —— 合成句柄短期映射自动转 ?path= 代取成功。
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V131Stage1Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_v131_{Guid.NewGuid():N}");

    public V131Stage1Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ================================================================ 夹具

    private static WorkspaceConfig HubCfg() => new()
    {
        OwnerName = "超管甲",
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"], DeniedCidrs = [] }
    };

    private static Dictionary<string, string> AdminHeaders(NodeIdentityStore identity) =>
        new() { ["X-LanDoc-Admin"] = identity.LocalAdminToken };

    /// <summary>中心（花名册登记中心）夹具：带 X-Test-Client-Ip 伪造来源中间件。</summary>
    private sealed class HubHarnessV131 : IAsyncDisposable
    {
        public RegistryHubStore Store { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public HttpClient Http { get; private set; } = null!;
        public NodeIdentityStore HubIdentity { get; private set; } = null!;

        public static async Task<HubHarnessV131> StartAsync(string root, WorkspaceConfig? cfg = null)
        {
            var h = new HubHarnessV131();
            h.HubIdentity = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
            h.Store = new RegistryHubStore(Path.Combine(root, "hub"), h.HubIdentity, () => cfg ?? HubCfg()) { SelfOwnerName = "超管甲" };
            h.Store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", h.HubIdentity);
            h.App = RegistryHubServerHost.BuildHubApp(h.Store, () => cfg ?? HubCfg(), 0);
            h.App.Use((ctx, next) =>
            {
                var spoof = ctx.Request.Headers["X-Test-Client-Ip"].ToString();
                if (!string.IsNullOrWhiteSpace(spoof) && IPAddress.TryParse(spoof, out var ip))
                    ctx.Connection.RemoteIpAddress = ip;
                return next();
            });
            await h.App.StartAsync();
            var port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            h.Http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}")
            };
            return h;
        }

        /// <summary>签发 Skill 用户（激活码绑定），返回只读令牌。</summary>
        public async Task<string> BindSkillUserAsync(string username, string staticIp)
        {
            Assert.True(Store.UpsertUser(username, "示例所", UserRole.Member, [staticIp], actorRole: UserRole.SuperAdmin).Ok);
            var (_, _, code) = Store.CreateActivationCode(username, UserRole.SuperAdmin);
            Assert.NotNull(code);
            var bindResp = await Http.PostAsJsonAsync("/api/v2/hub/skill/bind",
                new { username, activationCode = code!.Code, deviceName = "测试终端" });
            Assert.Equal(HttpStatusCode.OK, bindResp.StatusCode);
            using var doc = JsonDocument.Parse(await bindResp.Content.ReadAsStringAsync());
            return doc.RootElement.GetProperty("skillToken").GetString()!;
        }

        /// <summary>把一台「同事库」登记进中心（回环 + 工作台令牌 → 已验证条目）。</summary>
        public void RegisterLibrary(int port, string ownerName, string libName, string scope = "Department", string? allowCidrs = null)
        {
            var cidrs = allowCidrs is null ? "" : $",\"allow_cidrs\":[\"{allowCidrs}\"]";
            var payload = JsonDocument.Parse(
                $$"""{"name":"{{ownerName}}","port":{{port}},"lib_name":"{{libName}}","scope":"{{scope}}"{{cidrs}}}""").RootElement;
            Store.Register("127.0.0.1", payload, AdminHeaders(HubIdentity), "POST", "/register");
        }

        public async ValueTask DisposeAsync()
        {
            try { Http.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
        }
    }

    /// <summary>双库（同名文件在不同库）的库端夹具，可选钉住中心公钥。</summary>
    private sealed class LibHarnessV131 : IAsyncDisposable
    {
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }
        public HttpClient Owner { get; private set; } = null!;    // X-LanDoc-Admin
        public HttpClient Member { get; private set; } = null!;   // 伪装成同事 IP 的普通成员

        public const string MemberName = "同事乙";
        public const string MemberIp = "10.91.250.61";
        public const string OwnerName = "库主甲";

        public static async Task<LibHarnessV131> StartAsync(string root, string? pinnedHubPublicKeyPem = null)
        {
            var h = new LibHarnessV131();
            // 库1：资料/规程.md + 独家文件.md；库2：资料/规程.md（同名同相对路径 —— P1-3 串库场景）
            var src1 = Directory.CreateDirectory(Path.Combine(root, "src1", "资料")).FullName;
            var src2 = Directory.CreateDirectory(Path.Combine(root, "src2", "资料")).FullName;
            File.WriteAllText(Path.Combine(src1, "规程.md"),
                "# 调度规程\n\n水安全与削峰错峰。\n\n| 站点 | 警戒水位 |\n|---|---|\n| 星子站 | 19.00 |\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(src1, "独家文件.md"),
                "# 独家文件\n\n独家词组只有这里出现。\n\n| 项目 | 数值 |\n|---|---|\n| 库容 | 1.2 |\n", Encoding.UTF8);
            File.WriteAllText(Path.Combine(src2, "规程.md"),
                "# 保证水位规程\n\n水安全（另一座库同名文档）。\n\n| 站点 | 保证水位 |\n|---|---|\n| 星子站 | 20.50 |\n", Encoding.UTF8);

            var cfg = new WorkspaceConfig
            {
                OwnerName = OwnerName,
                Department = "示例所",
                EnableLanDiscovery = false,
                RegistryUrl = "",
                Fence = new IntranetFenceConfig
                {
                    EnforceIntranetOnly = false,
                    AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.0/8"],   // 含回环：中心代理（同机测试）可达
                    DeniedCidrs = []
                }
            };
            if (!string.IsNullOrWhiteSpace(pinnedHubPublicKeyPem))
                cfg.Fence.PinnedHubPublicKeyPem = pinnedHubPublicKeyPem;   // P1-1：本库受信的中心公钥
            cfg.Libraries =
            [
                new LibraryProfile
                {
                    Id = "lib1", Name = "部门资料库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(root, "data1"), SourceFolders = [Path.Combine(root, "src1")],
                    Scope = ShareScope.Department
                },
                new LibraryProfile
                {
                    Id = "lib2", Name = "规范库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(root, "data2"), SourceFolders = [Path.Combine(root, "src2")],
                    Scope = ShareScope.Department
                }
            ];
            var cfgPath = Path.Combine(root, "workspace.json");
            cfg.Save(cfgPath);
            var appData = Path.Combine(root, "appdata");
            Directory.CreateDirectory(appData);
            h.Host = new LanDocRuntimeHost(cfg, cfgPath, appData);

            h.App = LibraryServerBuilder.BuildLibraryWebApp(h.Host, 0);
            h.App.Use((ctx, next) =>
            {
                var spoof = ctx.Request.Headers["X-Test-Client-Ip"].ToString();
                if (!string.IsNullOrWhiteSpace(spoof) && IPAddress.TryParse(spoof, out var ip))
                    ctx.Connection.RemoteIpAddress = ip;
                return next();
            });
            await h.App.StartAsync();
            h.Port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
            // v2 签名/中心委托的目标核对：测试里运行时自起监听未跑（ListeningPort=0），指向真实绑定端口
            h.Host.SelfHostPortOverrideForTest = () => $"127.0.0.1:{h.Port}";

            h.Owner = h.NewClient(admin: true);
            h.Member = h.NewClient(admin: false, clientIp: MemberIp);

            h.Host.ApplyDepartmentRosterForTest(new DepartmentRosterSnapshot
            {
                Department = "ALL",
                RosterVersion = 1,
                SyncedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                HubDeviceId = "v131",
                Members = [new DepartmentMemberAuth { Username = MemberName, Department = "示例所", Role = UserRole.Member, StaticIps = [MemberIp] }]
            });

            h.Host.Coordinator.TriggerImmediateScanAll();
            h.Host.Coordinator.Start();
            for (int i = 0; i < 100; i++)
            {
                if (h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 3) break;
                await Task.Delay(120);
            }
            Assert.True(h.Host.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 3, "索引未在限时内完成");
            return h;
        }

        public HttpClient NewClient(bool admin, string? clientIp = null)
        {
            var c = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{Port}")
            };
            if (admin) c.DefaultRequestHeaders.Add("X-LanDoc-Admin", Host.Identity.LocalAdminToken);
            if (!string.IsNullOrWhiteSpace(clientIp)) c.DefaultRequestHeaders.Add("X-Test-Client-Ip", clientIp);
            return c;
        }

        public async ValueTask DisposeAsync()
        {
            try { Owner.Dispose(); Member.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
        }
    }

    // ================================================================ P1-3 + P2-1：每库独立密钥 doc_ref / lib_id

    [Fact]
    public void P131_DocRef_Differs_Across_Libraries_For_Same_RelPath_And_Stays_Stable()
    {
        var dirA = Path.Combine(_root, "sec_a");
        var dirB = Path.Combine(_root, "sec_b");
        using var a = new LibraryIndex(new LibraryProfile { Id = "a", Name = "A库", DataDir = dirA });
        using var b = new LibraryIndex(new LibraryProfile { Id = "b", Name = "B库", DataDir = dirB });

        var refA1 = a.MakeDocRef("资料/规程.md");
        var refB1 = b.MakeDocRef("资料/规程.md");

        // 核心契约：同一节点上两座库的同路径文档，句柄必须不同（P1-3 前是全局同构 SHA → 串库）
        Assert.NotEqual(refA1, refB1);
        Assert.Matches("^[0-9a-f]{16}$", refA1);
        Assert.Matches("^[0-9a-f]{16}$", refB1);

        // 各自库内反查命中自己；跨库反查必然 miss（反查走 documents 表，先真实入库）
        Assert.True(a.UpsertDocument("资料/规程.md", "调度规程", "md", "", 100, 1, "水安全 削峰"));
        Assert.True(b.UpsertDocument("资料/规程.md", "保证规程", "md", "", 100, 1, "水安全 保证"));
        Assert.Equal("资料/规程.md", a.ResolveDocRef(refA1));
        Assert.Null(b.ResolveDocRef(refA1));

        // 密钥持久化：同库重启（新实例）后句柄稳定
        using var a2 = new LibraryIndex(new LibraryProfile { Id = "a", Name = "A库", DataDir = dirA });
        Assert.Equal(refA1, a2.MakeDocRef("资料/规程.md"));
        // 密钥确实落盘在每库自己的 landoc_meta.db
        Assert.Matches("^[0-9a-f]{64}$", a.GetMeta("doc_ref_secret", ""));
        Assert.NotEqual(a.GetMeta("doc_ref_secret", ""), b.GetMeta("doc_ref_secret", ""));
    }

    [Fact]
    public async Task P131_Plain_Member_Same_Path_In_Two_Libraries_Gets_Distinct_DocRefs_And_No_Cross_Library_Tables()
    {
        await using var h = await LibHarnessV131.StartAsync(Path.Combine(_root, "two_libs"));

        var body = await h.Member.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全"));
        using var doc = JsonDocument.Parse(body);
        var rows = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.True(rows.Count >= 2, "双库应各命中同名文档");
        Assert.Equal("filename", doc.RootElement.GetProperty("path_mode").GetString());

        // P2-1：每条命中都带 lib_id；P1-3：不同库的同名文档 doc_ref 不同
        var byLib = new Dictionary<string, string>();
        foreach (var row in rows)
        {
            var libId = row.GetProperty("lib_id").GetString()!;
            var docRef = row.GetProperty("doc_ref").GetString()!;
            Assert.DoesNotContain("/", row.GetProperty("path").GetString()!);
            byLib[libId] = docRef;
        }
        Assert.True(byLib.ContainsKey("lib1") && byLib.ContainsKey("lib2"), $"应同时命中两座库：{string.Join(",", byLib.Keys)}");
        Assert.NotEqual(byLib["lib1"], byLib["lib2"]);

        // lib2 的句柄取表 → 拿到 lib2 独有的「保证水位」表格，绝不串到 lib1
        var body2 = await h.Member.GetStringAsync("/api/tables?doc_ref=" + byLib["lib2"]);
        using var doc2 = JsonDocument.Parse(body2);
        Assert.Equal(byLib["lib2"], doc2.RootElement.GetProperty("doc_ref").GetString());
        var markdown = string.Join("\n", doc2.RootElement.GetProperty("tables").EnumerateArray()
            .Select(t => t.GetProperty("markdown").GetString() ?? ""));
        Assert.Contains("保证水位", markdown);
        Assert.DoesNotContain("警戒水位", markdown);

        // lib2 的句柄带 ?lib=lib1 指错库 → 404（绝不静默拿别的库）
        var wrong = await h.Member.GetAsync("/api/tables?doc_ref=" + byLib["lib2"] + "&lib=lib1");
        Assert.Equal(HttpStatusCode.NotFound, wrong.StatusCode);
    }

    // ================================================================ P2-3：路径探测封堵 + 兜底 doc_ref 正确

    [Fact]
    public async Task P131_Member_Tables_Path_With_Separator_Is_Rejected_And_PureFileName_Fallback_Returns_Correct_DocRef()
    {
        await using var h = await LibHarnessV131.StartAsync(Path.Combine(_root, "probe_guard"));

        // 普通成员：含路径分隔符的 path= 直接 403（此前是 200/404 差异 → 目录名枚举预言机）
        var denied1 = await h.Member.GetAsync("/api/tables?path=" + Uri.EscapeDataString("资料/规程.md"));
        Assert.Equal(HttpStatusCode.Forbidden, denied1.StatusCode);
        var denied2 = await h.Member.GetAsync("/api/tables?path=" + Uri.EscapeDataString("资料\\规程.md"));
        Assert.Equal(HttpStatusCode.Forbidden, denied2.StatusCode);

        // 唯一纯文件名兜底：返回的 doc_ref 必须按「实际命中的库内路径」计算，且能反查回同一篇
        var ok = await h.Member.GetStringAsync("/api/tables?path=" + Uri.EscapeDataString("独家文件.md"));
        using var okDoc = JsonDocument.Parse(ok);
        var docRef = okDoc.RootElement.GetProperty("doc_ref").GetString()!;
        Assert.Matches("^[0-9a-f]{16}$", docRef);
        Assert.DoesNotContain("/", okDoc.RootElement.GetProperty("path").GetString()!);
        var resolveResp = await h.Member.GetAsync("/api/tables?doc_ref=" + docRef);
        Assert.True(resolveResp.IsSuccessStatusCode,
            $"doc_ref 反查失败 status={(int)resolveResp.StatusCode} body={await resolveResp.Content.ReadAsStringAsync()}");
        var resolve = await resolveResp.Content.ReadAsStringAsync();
        using var resolveDoc = JsonDocument.Parse(resolve);
        var markdown = string.Join("\n", resolveDoc.RootElement.GetProperty("tables").EnumerateArray()
            .Select(t => t.GetProperty("markdown").GetString() ?? ""));
        Assert.Contains("库容", markdown);

        // 本人不受影响：带目录的 path= 仍然可用（fullPaths）——
        // 路径从检索结果里动态取（owner 视角回完整相对路径），不硬编码目录结构
        var ownerSearch = await h.Owner.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全") + "&lib=lib1");
        using var ownerSearchDoc = JsonDocument.Parse(ownerSearch);
        var fullPath = ownerSearchDoc.RootElement.GetProperty("results").EnumerateArray()
            .Select(r => r.GetProperty("path").GetString() ?? "")
            .FirstOrDefault(p => p.Contains('/'));
        Assert.False(string.IsNullOrWhiteSpace(fullPath), "owner 检索应回完整相对路径");
        var ownerResp = await h.Owner.GetAsync("/api/tables?path=" + Uri.EscapeDataString(fullPath!));
        Assert.True(ownerResp.IsSuccessStatusCode,
            $"owner tables path={fullPath} status={(int)ownerResp.StatusCode} body={await ownerResp.Content.ReadAsStringAsync()}");
    }

    // ================================================================ P1-9b：点名库主姓名命中本机全部共享库 + P1-9a 审计

    [Fact]
    public async Task P131_Named_Owner_Search_Hits_All_Libraries_And_Audit_View_Has_No_Placeholder_Rows()
    {
        await using var h = await LibHarnessV131.StartAsync(Path.Combine(_root, "audit_view"));

        // 泛搜（无 lib）：普通成员可以做，但这条记录不属于「点名我的库」
        var broad = await h.Member.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全"));
        using (var broadDoc = JsonDocument.Parse(broad))
            Assert.True(broadDoc.RootElement.GetProperty("count").GetInt32() >= 1);

        // P1-9b：点名「库主姓名」（不是库名）→ 命中本机全部已授权共享库（此前库名≠库主名时静默返回空）
        var named = await h.Member.GetStringAsync("/api/search?q=" + Uri.EscapeDataString("水安全") + "&lib=" + Uri.EscapeDataString(LibHarnessV131.OwnerName));
        using var namedDoc = JsonDocument.Parse(named);
        var namedRows = namedDoc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.True(namedRows.Count >= 2, "点名库主姓名应同时搜到两座库");
        var namedLibIds = namedRows.Select(r => r.GetProperty("lib_id").GetString()).Distinct().ToList();
        Assert.Contains("lib1", namedLibIds);
        Assert.Contains("lib2", namedLibIds);

        // P1-9a：普通用户（库主非管理员角色）的审计视图 —— SQL 级只统计点名自己库的记录，无占位行
        h.Host.CurrentUserAdminOverrideForTest = false;
        try
        {
            var auditBody = await h.Owner.GetStringAsync("/api/v2/admin/audit?range=7d");
            using var audit = JsonDocument.Parse(auditBody);
            Assert.False(audit.RootElement.GetProperty("includeDenied").GetBoolean());
            var events = audit.RootElement.GetProperty("recentEvents").EnumerateArray().ToList();
            Assert.All(events, ev => Assert.NotEqual("已保护隐私", ev.GetProperty("name").GetString()));
            Assert.All(events, ev => Assert.Equal(LibHarnessV131.OwnerName, ev.GetProperty("scope").GetString()));
            Assert.All(events, ev => Assert.Equal(LibHarnessV131.MemberName, ev.GetProperty("name").GetString()));
            Assert.Equal(1, audit.RootElement.GetProperty("totalCount").GetInt32());   // 只有点名那次
            Assert.Equal(0, audit.RootElement.GetProperty("maskedCount").GetInt32());
            var extra = audit.RootElement.GetProperty("recordedTotal").GetInt32();
            Assert.Equal(1, extra);
        }
        finally
        {
            h.Host.CurrentUserAdminOverrideForTest = null;
        }
    }

    // ================================================================ P1-1：中心代理委托

    [Fact]
    public void P131_PeerAuth_Delegation_Unit_TrusTed_Hub_Key_Only_And_Member_View()
    {
        var root = Path.Combine(_root, "deleg_unit", "node");
        Directory.CreateDirectory(root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "deleg_unit", "hub"));
        var nodeId = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "id"));
        var cfg = HubCfg();
        cfg.Fence.AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.0/8"];   // 回环可过 CIDR 闸（中心代理同机实测）
        cfg.Fence.PinnedHubPublicKeyPem = hubId.PublicKeyPem;   // 本库钉住中心公钥
        using var fence = new IntranetFenceService(() => cfg);
        var auth = new PeerAuthService(() => cfg, fence, nodeId,
            getSelfHostPort: () => $"127.0.0.1:8766");

        var pathAndQuery = "/api/search?q=%E6%B0%B4&limit=8&lib=%E5%BA%93%E4%B8%BB";
        var signed = hubId.SignOutboundHeaders("GET", pathAndQuery, "超管甲", "127.0.0.1:8766", null);
        var onBehalf = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(new { user = "张三", role = "Member" })));
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in signed) headers[k] = v;
        foreach (var (k, v) in hubId.SignDelegationHeaders(
            signed["X-LanDoc-Device"], signed["X-LanDoc-Ts"], signed["X-LanDoc-Nonce"],
            signed["X-LanDoc-Target"], onBehalf)) headers[k] = v;

        // 逐项验证：主签名与委托签名各自验过（定位用）
        Assert.True(NodeIdentityStore.VerifyRequestSignature(hubId.PublicKeyPem, "GET", pathAndQuery,
            signed["X-LanDoc-Device"], signed["X-LanDoc-Ts"], signed["X-LanDoc-Sig"],
            nonce: signed["X-LanDoc-Nonce"], targetHost: signed["X-LanDoc-Target"]), "主请求签名应验过");
        Assert.True(NodeIdentityStore.VerifyDelegationSignature(hubId.PublicKeyPem,
            signed["X-LanDoc-Device"], signed["X-LanDoc-Ts"], signed["X-LanDoc-Nonce"],
            signed["X-LanDoc-Target"], onBehalf, headers["X-LanDoc-On-Behalf-Sig"]), "委托签名应验过");
        Assert.True(NetworkUtils.IpMatchesCidrs("127.0.0.1", cfg.Fence.AllowedIntranetCidrs), "回环应过 CIDR");

        // 合法中心委托 → 按委托人（普通成员）放行
        var dec = auth.Authorize("127.0.0.1", "GET", pathAndQuery, "", null, headers, null);
        Assert.True(dec.Allowed, $"委托请求被拒：{dec.Reason}");
        Assert.Equal("张三", dec.AuditName);
        Assert.Equal("HubDelegated", dec.AuthMethod);
        Assert.False(dec.IsOwner);
        Assert.False(dec.IsAdmin);
        Assert.False(dec.CanBrowsePaths);

        // 委托 JSON 被篡改（用户改成别人）→ 委托验签不过，回落原分支 → 回环无令牌被拒，绝不按伪造的委托人放行
        var tampered = new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase);
        tampered["X-LanDoc-On-Behalf-Of"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(new { user = "李四", role = "SuperAdmin" })));
        var dec2 = auth.Authorize("127.0.0.1", "GET", "/api/search?q=other", "", null, tampered, null);
        Assert.False(dec2.Allowed);
    }

    [Fact]
    public async Task P131_Hub_Delegation_Target_Treats_Skill_User_As_Plain_Member_And_Audits_Real_Requester()
    {
        var hubDir = Path.Combine(_root, "deleg_hub");
        await using var hub = await HubHarnessV131.StartAsync(hubDir);
        await using var lib = await LibHarnessV131.StartAsync(Path.Combine(_root, "deleg_lib"), pinnedHubPublicKeyPem: hub.HubIdentity.PublicKeyPem);

        hub.RegisterLibrary(lib.Port, LibHarnessV131.OwnerName, "部门资料库");
        var token = await hub.BindSkillUserAsync("同事寅", "10.91.250.77");

        // 诊断+单元验证：直接对目标库发一个手工构造的委托请求，确认库端委托验证路径本身工作
        var directQuery = $"/api/search?q={Uri.EscapeDataString("水安全")}&limit=8&lib={Uri.EscapeDataString(LibHarnessV131.OwnerName)}";
        using var directHttp = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{lib.Port}") };
        using var directReq = new HttpRequestMessage(HttpMethod.Get, directQuery);
        var directTarget = $"127.0.0.1:{lib.Port}";
        var directSigned = hub.HubIdentity.SignOutboundHeaders("GET", directQuery, "超管甲", directTarget, null);
        foreach (var (hk, hv) in directSigned) directReq.Headers.TryAddWithoutValidation(hk, hv);
        var directOnBehalf = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(new { user = "同事寅", role = "Member" })));
        foreach (var (hk, hv) in hub.HubIdentity.SignDelegationHeaders(
            directSigned["X-LanDoc-Device"], directSigned["X-LanDoc-Ts"], directSigned["X-LanDoc-Nonce"],
            directSigned["X-LanDoc-Target"], directOnBehalf))
            directReq.Headers.TryAddWithoutValidation(hk, hv);
        var direct = await directHttp.SendAsync(directReq);
        var directBody = await direct.Content.ReadAsStringAsync();
        Assert.True(direct.IsSuccessStatusCode,
            $"直连委托请求失败 status={(int)direct.StatusCode} body={directBody[..Math.Min(400, directBody.Length)]}");

        // 纯 Skill 点名 --lib 库主姓名 → 中心带委托头代查
        var req = new HttpRequestMessage(HttpMethod.Get,
            "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("水安全") + "&lib=" + Uri.EscapeDataString(LibHarnessV131.OwnerName));
        req.Headers.Add("X-LanDoc-Skill-Token", token);
        var resp = await hub.Http.SendAsync(req);
        var respBody = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.IsSuccessStatusCode, $"skill/search status={(int)resp.StatusCode} body={respBody[..Math.Min(400, respBody.Length)]}");
        using var doc = JsonDocument.Parse(respBody);
        var results = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.True(results.Count > 0,
            $"results 为空：answered={doc.RootElement.GetProperty("librariesAnswered").GetInt32()} " +
            $"queried={doc.RootElement.GetProperty("librariesQueried").GetInt32()} " +
            $"unreachable=[{string.Join(",", doc.RootElement.GetProperty("unreachable").EnumerateArray().Select(u => u.GetString()))}]");
        foreach (var row in results)
        {
            // 同事库严格按普通成员：只给纯文件名，绝无目录路径
            Assert.DoesNotContain("/", row.GetProperty("file").GetString()!);
            Assert.Matches("^[0-9a-f]{16}$", row.GetProperty("doc_ref").GetString());
            // P2-1：中心透传目标库标记的 lib_id
            Assert.False(string.IsNullOrWhiteSpace(row.GetProperty("lib_id").GetString()));
        }

        // 目标库审计：记录的是真实查询人（Skill 用户），不是中心身份「超管甲/本机」
        var index = lib.Host.Coordinator.GetPrimaryOrById();
        Assert.NotNull(index);
        var audit = index!.QueryAudit(new AuditQueryFilter(Range: "7d", IncludeDenied: true));
        var searchEvents = audit.Events.Where(e => e.Api == "/api/search").ToList();
        Assert.NotEmpty(searchEvents);
        Assert.All(searchEvents, e => Assert.Equal("同事寅", e.Name));
        Assert.All(searchEvents, e => Assert.Equal(LibHarnessV131.OwnerName, e.Scope));
    }

    [Fact]
    public async Task P131_Hub_Skill_Tables_Rejects_Path_With_Separators()
    {
        var hubDir = Path.Combine(_root, "separ_hub");
        await using var hub = await HubHarnessV131.StartAsync(hubDir);
        await using var lib = await LibHarnessV131.StartAsync(Path.Combine(_root, "separ_lib"), pinnedHubPublicKeyPem: hub.HubIdentity.PublicKeyPem);
        hub.RegisterLibrary(lib.Port, LibHarnessV131.OwnerName, "部门资料库");
        var token = await hub.BindSkillUserAsync("同事卯", "10.91.250.78");

        var req = new HttpRequestMessage(HttpMethod.Get,
            "/api/v2/hub/skill/tables?path=" + Uri.EscapeDataString("资料/规程.md") + "&lib=" + Uri.EscapeDataString(LibHarnessV131.OwnerName));
        req.Headers.Add("X-LanDoc-Skill-Token", token);
        var resp = await hub.Http.SendAsync(req);
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.Contains("doc_ref", body);
    }

    // ================================================================ P2-4：中心查老库取表（合成句柄映射）

    [Fact]
    public async Task P131_Hub_Proxies_Old_Library_Tables_Via_Synthetic_DocRef_Mapping()
    {
        var hubDir = Path.Combine(_root, "oldlib_hub");
        await using var hub = await HubHarnessV131.StartAsync(hubDir);

        // 老库（v1.2.36 形态）：搜索结果不带 doc_ref；/api/tables 不认识 doc_ref（404），只认 path=
        string? capturedOnBehalf = null;
        var tablesQueries = new List<string>();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var fake = builder.Build();
        fake.MapGet("/api/search", (HttpContext ctx) =>
        {
            capturedOnBehalf = ctx.Request.Headers["X-LanDoc-On-Behalf-Of"].ToString();
            return Results.Json(new
            {
                results = new object[]
                {
                    new { path = "资料/规程.md", raw_path = "资料/规程.md", title = "老规程", ext = "md", snippet = "水安全 削峰", score = 1.0, table_count = 1 }
                }
            });
        });
        fake.MapGet("/api/tables", (HttpContext ctx) =>
        {
            var docRef = ctx.Request.Query["doc_ref"].ToString();
            var path = ctx.Request.Query["path"].ToString();
            tablesQueries.Add(ctx.Request.QueryString.Value ?? "");
            if (docRef.Length > 0)
                return Results.Json(new { error = "unknown doc_ref" }, statusCode: 404);   // 老库不认识 doc_ref
            if (path != "资料/规程.md")
                return Results.Json(new { error = "not found" }, statusCode: 404);
            return Results.Json(new
            {
                path = "资料/规程.md",
                count = 1,
                tables = new object[] { new { index = 1, kind = "table", context = "特征水位", markdown = "| 站点 | 水位 |", truncated = false } }
            });
        });
        await fake.StartAsync();
        var fakePort = new Uri(fake.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
        try
        {
            hub.RegisterLibrary(fakePort, "老库甲", "老库甲的资料库");
            var token = await hub.BindSkillUserAsync("同事亥", "10.91.250.79");

            // 1) 搜索：老库不回 doc_ref → 中心自造句柄（并记映射）
            var req = new HttpRequestMessage(HttpMethod.Get,
                "/api/v2/hub/skill/search?q=" + Uri.EscapeDataString("水安全") + "&lib=" + Uri.EscapeDataString("老库甲"));
            req.Headers.Add("X-LanDoc-Skill-Token", token);
            var searchResp = await hub.Http.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, searchResp.StatusCode);
            using var searchDoc = JsonDocument.Parse(await searchResp.Content.ReadAsStringAsync());
            var row = Assert.Single(searchDoc.RootElement.GetProperty("results").EnumerateArray());
            var syntheticRef = row.GetProperty("doc_ref").GetString()!;
            Assert.Matches("^[0-9a-f]{16}$", syntheticRef);

            // P1-1：中心发给老库的请求同样带委托头（老库忽略，但头必须在）
            Assert.False(string.IsNullOrWhiteSpace(capturedOnBehalf));
            var onBehalfJson = Encoding.UTF8.GetString(Convert.FromBase64String(capturedOnBehalf!));
            using var onBehalfDoc = JsonDocument.Parse(onBehalfJson);
            Assert.Equal("同事亥", onBehalfDoc.RootElement.GetProperty("user").GetString());
            Assert.Equal("Member", onBehalfDoc.RootElement.GetProperty("role").GetString());

            // 2) 取表：老库对 doc_ref 404 → 中心按短期映射自动转 ?path= 代取 → 成功
            var req2 = new HttpRequestMessage(HttpMethod.Get,
                "/api/v2/hub/skill/tables?doc_ref=" + syntheticRef + "&lib=" + Uri.EscapeDataString("老库甲"));
            req2.Headers.Add("X-LanDoc-Skill-Token", token);
            var tablesResp = await hub.Http.SendAsync(req2);
            Assert.Equal(HttpStatusCode.OK, tablesResp.StatusCode);
            using var tablesDoc = JsonDocument.Parse(await tablesResp.Content.ReadAsStringAsync());
            Assert.True(tablesDoc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal(1, tablesDoc.RootElement.GetProperty("count").GetInt32());
            Assert.Equal("规程.md", tablesDoc.RootElement.GetProperty("file").GetString());
            // 老库收到的是 path= 形态（第一次 doc_ref 尝试 404 后的兜底）
            Assert.Contains(tablesQueries, tq => tq.Contains("path=" + Uri.EscapeDataString("资料/规程.md")));
        }
        finally
        {
            try { await fake.StopAsync(); await fake.DisposeAsync(); } catch { }
        }
    }

    // ================================================================ P1-2：验身收紧 / addressBook / 错误文案

    [Fact]
    public void P131_Unproved_Name_Query_Gets_No_Library_At_All_Proved_StaticIp_Does()
    {
        var storeDir = Path.Combine(_root, "vis_store");
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(storeDir, "hub_id"));
        var store = new RegistryHubStore(storeDir, hubId, HubCfg) { SelfOwnerName = "超管甲" };
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);
        Assert.True(store.UpsertUser("同事丙", "示例所", UserRole.Member, ["10.91.250.55"], actorRole: UserRole.SuperAdmin).Ok);
        store.Register("10.91.250.55", JsonDocument.Parse(
            """{"name":"同事丙","lib_name":"同事丙的资料库","port":8766,"doc_count":5,"scope":"Department","allow_cidrs":["10.91.0.0/16"]}"""
        ).RootElement);
        string[] cidrs = ["10.91.0.0/16"];

        // 未验身 ？name= → 一无所见（v1.3.1 前靠自报姓名就能拿同事 ip/port/url）
        var unproved = store.GetVisibleLibraries("10.91.253.99", "同事丙", null, "GET", "/libraries", cidrs);
        Assert.Empty(unproved);

        // 登记固定 IP（已验身）→ 可见，且下发完整 ip/port/url
        var proved = store.GetVisibleLibraries("10.91.250.55", "", null, "GET", "/libraries", cidrs);
        var entry = Assert.Single(proved);
        Assert.Equal("10.91.250.55", (string)entry["ip"]);
        Assert.Equal(8766, (int)entry["port"]);
        Assert.False(string.IsNullOrWhiteSpace((string)entry["url"]));

        // 登记固定 IP + 冒他人名 → 仍可见（身份由 IP 证明，姓名只影响展示），但不越权到别的库
        var provedNamed = store.GetVisibleLibraries("10.91.250.55", "同事丙", null, "GET", "/libraries", cidrs);
        Assert.Single(provedNamed);
    }

    [Fact]
    public async Task P131_Member_Login_AddressBook_Empty_Admin_Login_NonEmpty_And_IpMismatch_Message_Hides_Registered_Ip()
    {
        await using var hub = await HubHarnessV131.StartAsync(Path.Combine(_root, "login_hub"));
        Assert.True(hub.Store.UpsertUser("同事辰", "示例所", UserRole.Member, ["10.91.250.120"], actorRole: UserRole.SuperAdmin).Ok);

        // 普通成员（固定 IP 登录）→ addressBook 一律空数组
        var memberReq = new HttpRequestMessage(HttpMethod.Post, "/api/v2/auth/login")
        {
            Content = JsonContent.Create(new { username = "同事辰" })
        };
        memberReq.Headers.Add("X-Test-Client-Ip", "10.91.250.120");
        var memberResp = await hub.Http.SendAsync(memberReq);
        Assert.Equal(HttpStatusCode.OK, memberResp.StatusCode);
        using var memberDoc = JsonDocument.Parse(await memberResp.Content.ReadAsStringAsync());
        Assert.Equal("Member", memberDoc.RootElement.GetProperty("session").GetProperty("role").GetString());
        Assert.Equal(0, memberDoc.RootElement.GetProperty("addressBook").GetArrayLength());

        // 管理员（回环 + 本机工作台令牌）→ addressBook 正常下发
        var adminReq = new HttpRequestMessage(HttpMethod.Post, "/api/v2/auth/login")
        {
            Content = JsonContent.Create(new { username = "超管甲" })
        };
        foreach (var (hk, hv) in AdminHeaders(hub.HubIdentity)) adminReq.Headers.Add(hk, hv);
        var adminResp = await hub.Http.SendAsync(adminReq);
        Assert.Equal(HttpStatusCode.OK, adminResp.StatusCode);
        using var adminDoc = JsonDocument.Parse(await adminResp.Content.ReadAsStringAsync());
        Assert.True(adminDoc.RootElement.GetProperty("addressBook").GetArrayLength() > 0);

        // IP 不一致文案：不再回显登记的固定 IP
        var mismatch = hub.Store.AuthenticateUser("10.91.250.66", "同事辰", "", "", "", "",
            null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.False(mismatch.Ok);
        Assert.True(mismatch.NeedsActivationCode);
        Assert.DoesNotContain("10.91.250.120", mismatch.Message);
        Assert.Contains("固定办公 IP", mismatch.Message);
    }

    // ================================================================ P1-6：settings 锁外启动中心

    [Fact]
    public async Task P131_Settings_Endpoint_Does_Not_Self_Lock_And_Completes_Within_One_Second()
    {
        await using var h = await LibHarnessV131.StartAsync(Path.Combine(_root, "settings_lock"));

        // enableHubServer=false 触发「重启中心」分支（EnsureHubStateAsync(false) 同步等待收敛）；
        // 修复前它在 SettingsLock 内 await（最坏 10~20 秒），修复后锁外等待、接口 1 秒内返回。
        var sw = Stopwatch.StartNew();
        var resp = await h.Owner.PostAsJsonAsync("/api/v2/admin/settings", new { enableHubServer = false });
        sw.Stop();
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"settings 耗时 {sw.Elapsed.TotalMilliseconds} ms（应 <1s）");

        // 锁没有自锁：紧接着再来一次设置保存也立即完成
        var sw2 = Stopwatch.StartNew();
        var resp2 = await h.Owner.PostAsJsonAsync("/api/v2/admin/settings", new { department = "示例所" });
        sw2.Stop();
        Assert.Equal(HttpStatusCode.OK, resp2.StatusCode);
        Assert.True(sw2.Elapsed < TimeSpan.FromSeconds(1), $"第二次 settings 耗时 {sw2.Elapsed.TotalMilliseconds} ms");
    }
}
