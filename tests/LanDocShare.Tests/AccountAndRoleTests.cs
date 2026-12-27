using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

public sealed class AccountAndRoleTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_rbac_{Guid.NewGuid():N}");

    [Fact]
    public void Hub_Authenticates_StaticIp_And_Wifi_Activation_And_Protects_Last_Admin()
    {
        var hubIdentity = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub_state"), hubIdentity);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubIdentity);

        var (uOk, uErr, _) = store.UpsertUser("王五", "战略所", UserRole.Member, ["10.91.249.170"]);
        Assert.True(uOk, uErr);

        // 1) 固定 IP 一致 → 免密登录成功并签发有效 ECDSA 签名会话
        var memberId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "member_id"));
        var loginOk = store.AuthenticateUser(
            "10.91.249.170", "王五", memberId.DeviceId, memberId.PublicKeyPem, "王五台式机", "",
            null, "POST", "/api/v2/auth/login", "http://10.91.249.206:8767");
        Assert.True(loginOk.Ok);
        Assert.NotNull(loginOk.Session);
        Assert.Equal(UserRole.Member, loginOk.Session!.Role);
        Assert.Equal("StaticIp", loginOk.Session.AuthMode);
        Assert.True(NodeIdentityStore.VerifyAccountSession(loginOk.Session, memberId.DeviceId, hubIdentity.PublicKeyPem));
        // 无预置固定公钥时绝不允许靠响应自举通过验签
        Assert.False(NodeIdentityStore.VerifyAccountSession(loginOk.Session, memberId.DeviceId, null));

        // 2) 本地篡改角色 Member -> Admin 会立即触发 ECDSA 验签失败
        loginOk.Session.Role = UserRole.Admin;
        Assert.False(NodeIdentityStore.VerifyAccountSession(loginOk.Session, memberId.DeviceId, hubIdentity.PublicKeyPem));

        // 3) 不同 IP 冒名或 Wi-Fi 动态 IP 首次登录 → 拒绝并提示需要 6 位激活码
        var laptopId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "laptop_id"));
        var wrongIp = store.AuthenticateUser(
            "10.91.249.88", "王五", laptopId.DeviceId, laptopId.PublicKeyPem, "王五笔记本", "",
            null, "POST", "/api/v2/auth/login", "http://10.91.249.206:8767");
        Assert.False(wrongIp.Ok);
        Assert.True(wrongIp.NeedsActivationCode);

        // 4) 管理员签发 6 位激活码后，Wi-Fi 笔记本激活成功并绑定设备公钥；随后换 IP 靠签名自动免密登录
        var (cOk, _, actCode) = store.CreateActivationCode("王五");
        Assert.True(cOk);
        Assert.NotNull(actCode);
        var actRes = store.AuthenticateUser(
            "10.91.249.88", "王五", laptopId.DeviceId, laptopId.PublicKeyPem, "王五笔记本", actCode!.Code,
            null, "POST", "/api/v2/auth/login", "http://10.91.249.206:8767");
        Assert.True(actRes.Ok);
        Assert.Equal("DeviceActivation", actRes.Session!.AuthMode);

        var roamHeaders = laptopId.SignOutboundHeaders("POST", "/api/v2/auth/login", "王五");
        var roamRes = store.AuthenticateUser(
            "10.91.249.201", "王五", laptopId.DeviceId, laptopId.PublicKeyPem, "王五笔记本", "",
            roamHeaders, "POST", "/api/v2/auth/login", "http://10.91.249.206:8767");
        Assert.True(roamRes.Ok);
        Assert.Equal("DeviceKey", roamRes.Session!.AuthMode);

        // 5) 保护最后一位管理员不可被删除或降级为普通用户
        Assert.False(store.DeleteUsers(["张三"]).Ok);
        // 第四批 P2-5：默认 actorRole = SuperAdmin，而只有超管能改超管 —— 显式传 Admin 才是在测
        // 「普通管理员不能把唯一的管理员降级」这条规则本身。
        Assert.False(store.UpsertUser("张三", "规划院", UserRole.Member, ["10.91.249.206"], actorRole: UserRole.Admin).Ok);
    }

    [Fact]
    public void SuperAdmin_And_Admin_Hierarchy_And_PeerHub_Bridge_Work_Correctly()
    {
        var hubAId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_a_id"));
        var hubA = new RegistryHubStore(Path.Combine(_root, "hub_a"), hubAId);
        hubA.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubAId);

        // 1) 两级角色（管理员 / 普通用户）：管理员拥有完整账号与角色管理权限
        Assert.True(hubA.UpsertUser("李四", "综合所", UserRole.Admin, ["10.91.249.197"], actorRole: UserRole.Admin).Ok);
        Assert.True(hubA.UpsertUser("科室管理", "水资源所", UserRole.Admin, ["10.91.249.180"], actorRole: UserRole.Admin).Ok);
        Assert.True(hubA.UpsertUser("普通同事A", "水资源所", UserRole.Member, ["10.91.249.170"], actorRole: UserRole.Admin).Ok);

        // 2) 普通用户禁止增删改账号或签发激活码；管理员可正常管理所有账号与激活码
        Assert.False(hubA.UpsertUser("普通同事B", "水资源所", UserRole.Admin, ["10.91.249.171"], actorRole: UserRole.Member).Ok);
        Assert.False(hubA.DeleteUsers(["李四"], actorRole: UserRole.Member).Ok);
        Assert.False(hubA.CreateActivationCode("普通同事A", actorRole: UserRole.Member).Ok);
        Assert.True(hubA.CreateActivationCode("李四", actorRole: UserRole.Admin).Ok);
        Assert.True(hubA.CreateActivationCode("普通同事A", actorRole: UserRole.Admin).Ok);

        // 3) 管理员可将另一位管理员降级为普通用户（只要至少保留一名启用管理员）
        Assert.True(hubA.UpsertUser("科室管理", "水资源所", UserRole.Member, ["10.91.249.180"], actorRole: UserRole.Admin).Ok);

        // 4) 桥接协同中心/旧中心库条目（如 10.91.249.197:8768），同时绝不覆盖已直接向本中心注册的新鲜条目
        hubA.Register("10.91.249.206", JsonDocument.Parse("""{"name":"张三","lib_name":"张三的资料库","port":8766,"doc_count":14116,"allow_cidrs":["10.91.0.0/16"]}""").RootElement);
        hubA.MergePeerHubLibraries([
            new RegisteredLibraryEntry { Key = "10.91.249.197:8768", Name = "李四的资料库", Ip = "10.91.249.197", Port = 8768, LibName = "李四的资料库", DocCount = 1093, Version = "0.2.31" },
            new RegisteredLibraryEntry { Key = "10.91.249.206:8766", Name = "旧数据不应覆盖", Ip = "10.91.249.206", Port = 8766, LibName = "旧名字", DocCount = 1 }
        ], selfActiveIp: "10.91.249.206", selfPort: 8766);

        // 桥接条目 allow_cidrs 为空时，只对「中心允许内网网段内的来源」或花名册成员可见（复审 A-2）；调用方传网段，与生产 /libraries 路由一致
        var visible = hubA.GetVisibleLibraries("10.91.249.154", allowedViewerCidrs: ["10.91.0.0/16"]);
        Assert.Contains(visible, x => (string)x["key"] == "10.91.249.197:8768" && (int)x["doc_count"] == 1093);
        Assert.Contains(visible, x => (string)x["key"] == "10.91.249.206:8766" && (int)x["doc_count"] == 14116);

        // 5) 双中心账号互相同步（hubB 合并 hubA 的超管/成员配置）
        var hubBId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_b_id"));
        var hubB = new RegistryHubStore(Path.Combine(_root, "hub_b"), hubBId);
        Assert.True(hubB.MergePeerUsers(hubA.ListUsers()) >= 3);
        var bChen = hubB.ListUsers().First(u => u.Username == "李四");
        Assert.Equal(UserRole.Admin, bChen.Role);
    }

    [Fact]
    public async Task Audit_Endpoint_Masks_Searcher_Identity_For_Members_But_Not_Admins()
    {
        Directory.CreateDirectory(_root);

        // 造一个「我是普通用户」的本机实例（与 Member_Role_... 同一套登录方式）
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "audit_hub_id"));
        var clientDir = Path.Combine(_root, "audit_client");
        var clientId = NodeIdentityStore.LoadOrCreate(clientDir);
        var issuedAtOffset = DateTimeOffset.UtcNow;
        var issuedAt = issuedAtOffset.ToString("O");
        var expiresAt = issuedAtOffset.AddDays(7).ToString("O");
        var sig = hubId.SignAccountSession("普通同事", UserRole.Member, clientId.DeviceId, issuedAt, expiresAt);

        var dataDir = Path.Combine(_root, "audit_lib_data");
        var cfg = new WorkspaceConfig
        {
            OwnerName = "普通同事",
            RegistryUrl = "http://127.0.0.1:9",
            DefaultScope = ShareScope.Department,
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig { PinnedHubPublicKeyPem = hubId.PublicKeyPem },
            Libraries =
            [
                new LibraryProfile { Id = "mylib", Name = "我的库", Mode = LibraryMode.SourceFolders, DataDir = dataDir, Scope = ShareScope.Department }
            ],
            AccountSession = new UserAccountSession
            {
                Username = "普通同事",
                Department = "水文所",
                Role = UserRole.Member,
                VerifiedIp = "10.91.249.170",
                AuthMode = "StaticIp",
                HubUrl = "http://127.0.0.1:9",
                HubPublicKeyPem = hubId.PublicKeyPem,
                IssuedAt = issuedAt,
                ExpiresAt = expiresAt,
                Signature = sig
            }
        };
        var cfgPath = Path.Combine(clientDir, "workspace.json");
        cfg.Save(cfgPath);

        await using var host = new LanDocRuntimeHost(cfg, cfgPath, clientDir);
        await host.StartAsync(overridePort: 0);
        Assert.False(host.IsCurrentUserAdmin);

        // 直接往审计库写两条：一条泛搜（scope 空）、一条别人点名只搜我的库
        var idx = host.Coordinator.GetAllLibraryStates().First().Index;
        idx.RecordAudit("10.91.249.50", "张三", "/api/search", 200, "四方井特征水位", "", 3, false);
        idx.RecordAudit("10.91.249.51", "李四", "/api/search", 200, "潦河防洪", "", 2, false, "我的库");

        using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{host.ListeningPort}")
        };
        // 普通用户：带本地 admin token 只能过「本机」校验，但 host 不是管理员 → 走脱敏分支
        http.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);

        using var resp = await http.GetAsync("/api/v2/admin/audit?range=7d&page=1&pageSize=50");
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var root = doc.RootElement;

        Assert.False(root.GetProperty("includeDenied").GetBoolean());
        Assert.Equal(0, root.GetProperty("distinctVisitors").GetArrayLength()); // 谁找过我 → 不下发
        Assert.Equal(0, root.GetProperty("deniedEvents").GetArrayLength());
        Assert.Equal(0, root.GetProperty("zeroHitTerms").GetArrayLength());

        var rows = root.GetProperty("recentEvents").EnumerateArray().ToList();

        // v1.3.1 P1-9a：普通用户审计无条件 SQL 级过滤到「点名我的库」——
        // 泛搜行（scope 空）直接不可见，不再有「已保护隐私」占位行；
        // 列表与 totalCount 严格只统计别人点名只搜我的库的记录
        Assert.DoesNotContain(rows, r => r.GetProperty("name").GetString() == "已保护隐私");
        Assert.All(rows, r => Assert.NotEqual("", r.GetProperty("scope").GetString()));
        Assert.Equal(1, root.GetProperty("totalCount").GetInt32());
        Assert.Equal(0, root.GetProperty("maskedCount").GetInt32());

        // 别人点名只搜我的库 → 保留访问人与查询词
        Assert.Contains(rows, r =>
            r.GetProperty("name").GetString() == "李四" &&
            r.GetProperty("query").GetString() == "潦河防洪");

        // 来源 IP 仍不下发给非管理员（沿用既有策略：连「谁」都只说姓名，不给定位信息）
        foreach (var r in rows) Assert.Equal("", r.GetProperty("ip").GetString());
    }

    [Fact]
    public async Task Member_Role_Cannot_Enable_Lan_Scope_Or_Call_Admin_Endpoints()
    {
        Directory.CreateDirectory(_root);
        var docsDir = Directory.CreateDirectory(Path.Combine(_root, "docs")).FullName;
        File.WriteAllText(Path.Combine(docsDir, "note.txt"), "hydrology member note");

        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id2"));
        var clientDir = Path.Combine(_root, "client_appdata");
        var clientId = NodeIdentityStore.LoadOrCreate(clientDir);
        var issuedAtOffset = DateTimeOffset.UtcNow;
        var issuedAt = issuedAtOffset.ToString("O");
        var expiresAt = issuedAtOffset.AddDays(7).ToString("O");
        var sig = hubId.SignAccountSession("普通同事", UserRole.Member, clientId.DeviceId, issuedAt, expiresAt);

        var cfg = new WorkspaceConfig
        {
            OwnerName = "普通同事",
            // 单测不得指向生产登记中心（8767 已废弃但仍在主中心发版根目录附近），
            // StartAsync 会立即心跳 POST /register，把测试夹具写进真实中心。
            RegistryUrl = "http://127.0.0.1:9",
            DefaultScope = ShareScopeCompat.LegacyLan, // 故意预设为旧「内网全员」，验证启动时自动收紧
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig { PinnedHubPublicKeyPem = hubId.PublicKeyPem },
            AccountSession = new UserAccountSession
            {
                Username = "普通同事",
                Department = "水文所",
                Role = UserRole.Member,
                VerifiedIp = "10.91.249.170",
                AuthMode = "StaticIp",
                HubUrl = "http://127.0.0.1:9",
                HubPublicKeyPem = hubId.PublicKeyPem,
                IssuedAt = issuedAt,
                ExpiresAt = expiresAt,
                Signature = sig
            }
        };
        var cfgPath = Path.Combine(clientDir, "workspace.json");
        cfg.Save(cfgPath);

        await using var host = new LanDocRuntimeHost(cfg, cfgPath, clientDir);
        await host.StartAsync(overridePort: 0);

        Assert.False(host.IsCurrentUserAdmin);
        Assert.False(host.RequiresAccountLogin);
        Assert.Equal(ShareScope.LocalOnly, host.Config.DefaultScope);

        using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{host.ListeningPort}")
        };
        http.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);

        // 普通成员禁止把工作区范围改成 Lan 或 People
        using var lanResp = await http.PostAsJsonAsync("/api/v2/admin/settings", new { defaultScope = "Lan" });
        Assert.Equal(HttpStatusCode.Forbidden, lanResp.StatusCode);
        using var peopleResp = await http.PostAsJsonAsync("/api/v2/admin/settings", new { defaultScope = "People" });
        Assert.Equal(HttpStatusCode.Forbidden, peopleResp.StatusCode);

        // 普通成员禁止修改围栏/中心设置
        using var fenceResp = await http.PostAsJsonAsync("/api/v2/admin/settings", new { registryUrl = "http://10.91.249.99:8767" });
        Assert.Equal(HttpStatusCode.Forbidden, fenceResp.StatusCode);

        // 普通成员允许把工作区范围改成 LocalOnly 或 Department
        using var localResp = await http.PostAsJsonAsync("/api/v2/admin/settings", new { defaultScope = "LocalOnly" });
        localResp.EnsureSuccessStatusCode();
        using var deptResp = await http.PostAsJsonAsync("/api/v2/admin/settings", new { defaultScope = "Department" });
        deptResp.EnsureSuccessStatusCode();

        // 普通成员建库禁止选择 Lan、People 或 MountedIndex
        using var lanLibResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            name = "我的资料",
            mode = "SourceFolders",
            sourceFolders = new[] { docsDir },
            scope = "Lan"
        });
        Assert.Equal(HttpStatusCode.Forbidden, lanLibResp.StatusCode);

        using var peopleLibResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            name = "我的资料",
            mode = "SourceFolders",
            sourceFolders = new[] { docsDir },
            scope = "People"
        });
        Assert.Equal(HttpStatusCode.Forbidden, peopleLibResp.StatusCode);

        // 2026-12-01 起：挂载已有知识库（只读旁路 index.db / Markdown 目录）对所有成员开放——
        // 读什么由 Windows 文件权限决定、原库只读不改；Lan / People 两种范围仍然禁止（上面两条）。
        using var mountLibResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            name = "旧库",
            mode = "MountedIndex",
            mountedMarkdownDir = docsDir,
            scope = "LocalOnly"
        });
        Assert.Equal(HttpStatusCode.OK, mountLibResp.StatusCode);

        // 普通成员建库选择 Department 正常通过（v1.3.3：必须显式给存储位置，且落到 <总目录>\<库名>_<库ID>，
        // 不再被强制覆写到 C 盘 Documents\LanDocShare）
        var memberKb = Path.Combine(_root, "member-kb");
        using var okLibResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            name = "我的资料",
            mode = "SourceFolders",
            storageRootDir = memberKb,
            sourceFolders = new[] { docsDir },
            scope = "Department"
        });
        okLibResp.EnsureSuccessStatusCode();
        var okSaved = host.Config.Libraries.First(l => l.Name == "我的资料");
        Assert.StartsWith(Path.GetFullPath(memberKb), Path.GetFullPath(okSaved.DataDir));
        Assert.EndsWith("_" + okSaved.Id, okSaved.DataDir);
        Assert.True(Directory.Exists(Path.Combine(okSaved.DataDir, "md")), "library.db 与 md 子目录必须同级自包含");

        // 不给存储位置 → 400 明确报错（绝不回退 C 盘 Documents，也不建 .landocshare-md）
        using var noStorageResp = await http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            name = "没给位置",
            mode = "SourceFolders",
            sourceFolders = new[] { docsDir },
            scope = "LocalOnly"
        });
        Assert.Equal(HttpStatusCode.BadRequest, noStorageResp.StatusCode);
        Assert.Contains("存储位置", await noStorageResp.Content.ReadAsStringAsync());
        Assert.DoesNotContain(host.Config.Libraries, l => l.Name == "没给位置");

        // 普通成员禁止访问全院账号管理；但允许查看自己的访问与缺口审计（不含被拒记录）
        using var usersResp = await http.GetAsync("/api/v2/admin/hub/users");
        Assert.Equal(HttpStatusCode.Forbidden, usersResp.StatusCode);
        using var auditResp = await http.GetAsync("/api/v2/admin/audit");
        auditResp.EnsureSuccessStatusCode();
        using var auditDoc = JsonDocument.Parse(await auditResp.Content.ReadAsStringAsync());
        Assert.False(auditDoc.RootElement.GetProperty("includeDenied").GetBoolean());
        Assert.Equal(0, auditDoc.RootElement.GetProperty("deniedEvents").GetArrayLength());
    }

    [Fact]
    public async Task Batch_Csv_And_Sync_Cannot_Escalate_And_ActivationCodes_Are_Redacted_And_Sessions_Pin_Issuer()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "sec_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "sec_hub"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);

        // 创建普通管理员与普通成员
        Assert.True(store.UpsertUser("科室管理", "水文所", UserRole.Admin, ["10.91.249.180"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(store.UpsertUser("王五", "战略所", UserRole.Member, ["10.91.249.170"], actorRole: UserRole.SuperAdmin).Ok);

        // 1) 两级角色：普通用户无权批量导入全院账号；管理员可维护全员账号（含历史超管账号）
        var csv = "姓名,IP,部门\n张三,10.91.253.99,规划院\n新同事,10.91.249.200,水文所";
        var (importedByMember, _, memberWarnings) = store.ImportUsersFromCsv(csv, actorRole: UserRole.Member);
        Assert.Equal(0, importedByMember);
        Assert.Contains(memberWarnings, w => w.Contains("无权"));
        Assert.DoesNotContain(store.ListUsers(), u => u.Username == "新同事");

        var (importedByAdmin, _, _) = store.ImportUsersFromCsv(csv, actorRole: UserRole.Admin);
        Assert.True(importedByAdmin >= 2);
        var super = store.ListUsers().First(u => u.Username == "张三");
        Assert.Contains("10.91.253.99", super.StaticIps);
        Assert.Contains(store.ListUsers(), u => u.Username == "新同事" && u.Role == UserRole.Member);

        // 2) 设备撤销墓碑 + 账号删除墓碑在 MergePeerUsers 时不会被旧副本复活
        // 第十轮 A-7：设备标识必须由设备公钥推导（与 NodeIdentityStore.LoadOrCreate 同一规则），不再用随手编的 id
        var wuDev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "wu_dev"));
        var devId = wuDev.DeviceId;
        var devKey = wuDev.PublicKeyPem;
        var (_, _, wuCode) = store.CreateActivationCode("王五", UserRole.SuperAdmin);
        var wuAct = store.AuthenticateUser("10.91.249.88", "王五", devId, devKey, "王五笔记本", wuCode!.Code, null, "POST", "/api/v2/auth/login", "http://10.91.249.206:8769");
        Assert.True(wuAct.Ok);
        var staleReplica = store.ListUsersIncludingTombstones()
            .Select(u => JsonSerializer.Deserialize<HubUserAccount>(JsonSerializer.Serialize(u))!)
            .ToList();

        Assert.True(store.RevokeUserDevice("王五", devId, UserRole.Admin).Ok);
        store.MergePeerUsers(staleReplica); // 传入撤销前的旧副本
        var wuAfter = store.ListUsers().First(u => u.Username == "王五");
        Assert.Empty(wuAfter.BoundDevices); // 已撤销设备绝不复活！

        Assert.True(store.DeleteUsers(["新同事"], UserRole.Admin).Ok);
        var tombstones = store.ListUsersIncludingTombstones();
        var storeReplica = new RegistryHubStore(Path.Combine(_root, "sec_hub2"), hubId);
        storeReplica.MergePeerUsers(staleReplica);
        storeReplica.MergePeerUsers(tombstones);
        Assert.DoesNotContain(storeReplica.ListUsers(), u => u.Username == "新同事");

        // 3) 激活码摘要不含明文，且按角色过滤
        var (_, _, superCode) = store.CreateActivationCode("张三", UserRole.SuperAdmin);
        Assert.NotNull(superCode);
        var (_, _, memberCode) = store.CreateActivationCode("王五", UserRole.Admin);
        Assert.NotNull(memberCode);
        var adminSummariesJson = JsonSerializer.Serialize(
            store.GetActiveActivationSummaries(UserRole.Admin),
            new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        Assert.DoesNotContain(superCode!.Code, adminSummariesJson);
        Assert.DoesNotContain(memberCode!.Code, adminSummariesJson);
        Assert.DoesNotContain("\"code\"", adminSummariesJson, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("张三", adminSummariesJson);
        Assert.Contains("王五", adminSummariesJson);

        // 4) 会话校验：必须使用已锁定的发行者公钥（不接受伪造密钥），且拒绝过期会话
        var attackerHubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "attacker_hub_id"));
        var now = DateTimeOffset.UtcNow;
        var forgedSig = attackerHubId.SignAccountSession("王五", UserRole.SuperAdmin, devId, now.ToString("O"), now.AddDays(7).ToString("O"));
        var forgedSession = new UserAccountSession
        {
            Username = "王五",
            Role = UserRole.SuperAdmin,
            HubPublicKeyPem = attackerHubId.PublicKeyPem, // 响应里自带伪造公钥
            IssuedAt = now.ToString("O"),
            ExpiresAt = now.AddDays(7).ToString("O"),
            Signature = forgedSig
        };
        Assert.False(NodeIdentityStore.VerifyAccountSession(forgedSession, devId, hubId.PublicKeyPem));

        var expiredSession = wuAct.Session!;
        expiredSession.ExpiresAt = now.AddMinutes(-5).ToString("O");
        Assert.False(NodeIdentityStore.VerifyAccountSession(expiredSession, devId, hubId.PublicKeyPem));

        // 5) Hub HTTP 接口：普通用户禁止调用 /api/v2/hub/sync-users；管理员查询 /api/v2/hub/users 仍不含激活码明文
        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
        };
        var adminDev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "admin_dev"));
        var (_, _, adminCode) = store.CreateActivationCode("科室管理", UserRole.Admin);
        var adminLogin = store.AuthenticateUser("10.91.249.180", "科室管理", adminDev.DeviceId, adminDev.PublicKeyPem, "科室电脑", adminCode!.Code, null, "POST", "/api/v2/auth/login", "http://127.0.0.1");
        Assert.True(adminLogin.Ok);

        var memberDev = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "member_dev"));
        var (_, _, memCode) = store.CreateActivationCode("王五", UserRole.Admin);
        var memLogin = store.AuthenticateUser("10.91.249.170", "王五", memberDev.DeviceId, memberDev.PublicKeyPem, "普通电脑", memCode!.Code, null, "POST", "/api/v2/auth/login", "http://127.0.0.1");
        Assert.True(memLogin.Ok);

        var hubPort = NetworkUtils.PickAvailablePort(18779);
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => cfg, hubPort);
        await hubApp.StartAsync();
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{hubPort}")
        };
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/sync-users");
        foreach (var (hk, hv) in memberDev.SignOutboundHeaders("POST", "/api/v2/hub/sync-users", "王五"))
            req.Headers.TryAddWithoutValidation(hk, hv);
        req.Content = JsonContent.Create(new { users = Array.Empty<HubUserAccount>() });
        using var syncResp = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.Forbidden, syncResp.StatusCode);

        // 验证 /api/v2/hub/users 返回脱敏摘要、无明文激活码
        var usersReq = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/users");
        foreach (var (hk, hv) in adminDev.SignOutboundHeaders("GET", "/api/v2/hub/users", "科室管理"))
            usersReq.Headers.TryAddWithoutValidation(hk, hv);
        using var listResp = await http.SendAsync(usersReq);
        listResp.EnsureSuccessStatusCode();
        var listBody = await listResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain(memberCode.Code, listBody);
        Assert.DoesNotContain(superCode.Code, listBody);
    }

    [Fact]
    public async Task SecondRoundReview_Security_Hardening_Checks()
    {
        Directory.CreateDirectory(_root);
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "r2_hub_id"));
        var peerHubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "r2_peer_hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "r2_hub"), hubId);
        store.EnsureBootstrapAdmin("张三", "规划院", "10.91.249.206", hubId);
        // P1-3：中心花名册接口的本机路径要求「严格回环 + 本机管理员令牌」。
        // 本用例的运行时宿主在中心同一台机器的回环上（不带中心管理令牌），按远端成员路径鉴权，
        // 因此把回环登记成库主的固定 IP，等价于生产里「中心机自己也是花名册成员」。
        Assert.True(store.UpsertUser("张三", "规划院", UserRole.SuperAdmin, ["10.91.249.206", "127.0.0.1"], actorRole: UserRole.SuperAdmin).Ok);

        var cfg = new WorkspaceConfig
        {
            OwnerName = "张三",
            EnableLanDiscovery = false,
            TrustedPeerHubPublicKeys = [peerHubId.PublicKeyPem],
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                PinnedHubPublicKeyPem = hubId.PublicKeyPem
            }
        };

        var hubPort = NetworkUtils.PickAvailablePort(18879);
        await using var hubApp = RegistryHubServerHost.BuildHubApp(store, () => cfg, hubPort);
        await hubApp.StartAsync();
        using var hubHttp = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{hubPort}")
        };

        // 1) 同步接口拒绝未签名、正文被篡改、或重放 nonce 的请求；合法受信任节点签名请求通过并返回签名响应
        using var unsignedResp = await hubHttp.PostAsJsonAsync("/api/v2/hub/sync-users", new { users = Array.Empty<HubUserAccount>() });
        Assert.Equal(HttpStatusCode.Forbidden, unsignedResp.StatusCode);

        var bodyJson = JsonSerializer.Serialize(new { users = Array.Empty<HubUserAccount>() });
        var nonce = Guid.NewGuid().ToString("N");
        var headers = peerHubId.SignSyncPayload("POST", "/api/v2/hub/sync-users", bodyJson, nonce);

        // 篡改请求体但复用旧签名 -> 403
        using var tamperedReq = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/sync-users");
        foreach (var (hk, hv) in headers) tamperedReq.Headers.TryAddWithoutValidation(hk, hv);
        tamperedReq.Content = new StringContent("{\"users\":[{\"username\":\"hacker\",\"role\":\"SuperAdmin\"}]}", System.Text.Encoding.UTF8, "application/json");
        using var tamperedResp = await hubHttp.SendAsync(tamperedReq);
        Assert.Equal(HttpStatusCode.Forbidden, tamperedResp.StatusCode);

        // 合法签名请求 -> 200 且响应自带完整可验签 usersJson
        using var validReq = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/sync-users");
        foreach (var (hk, hv) in headers) validReq.Headers.TryAddWithoutValidation(hk, hv);
        validReq.Content = new StringContent(bodyJson, System.Text.Encoding.UTF8, "application/json");
        using var validResp = await hubHttp.SendAsync(validReq);
        validResp.EnsureSuccessStatusCode();
        using var respDoc = JsonDocument.Parse(await validResp.Content.ReadAsStringAsync());
        var rr = respDoc.RootElement;
        Assert.True(NodeIdentityStore.VerifySyncPayload(
            hubId.PublicKeyPem,
            "RESP",
            "/api/v2/hub/sync-users",
            rr.GetProperty("usersJson").GetString()!,
            rr.GetProperty("hubDeviceId").GetString()!,
            rr.GetProperty("ts").GetString()!,
            rr.GetProperty("nonce").GetString()!,
            rr.GetProperty("bodySha256").GetString()!,
            rr.GetProperty("signature").GetString()!));

        // 同一 nonce 重放攻击 -> 403
        using var replayReq = new HttpRequestMessage(HttpMethod.Post, "/api/v2/hub/sync-users");
        foreach (var (hk, hv) in headers) replayReq.Headers.TryAddWithoutValidation(hk, hv);
        replayReq.Content = new StringContent(bodyJson, System.Text.Encoding.UTF8, "application/json");
        using var replayResp = await hubHttp.SendAsync(replayReq);
        Assert.Equal(HttpStatusCode.Forbidden, replayResp.StatusCode);

        // 2) 退出登录 / 会话过期后，运行时鉴权立即收紧为 LocalOnly（即使配置尚未重启也不会继续共享）
        Assert.True(store.UpsertUser("同事甲", "水资源所", UserRole.Member, ["10.91.254.99"], actorRole: UserRole.Admin).Ok);
        var clientDir = Path.Combine(_root, "r2_client");
        var clientId = NodeIdentityStore.LoadOrCreate(clientDir);
        var now = DateTimeOffset.UtcNow;
        var adminSig = hubId.SignAccountSession("张三", UserRole.Admin, clientId.DeviceId, now.ToString("O"), now.AddDays(7).ToString("O"));
        var hostCfg = new WorkspaceConfig
        {
            OwnerName = "张三",
            RegistryUrl = $"http://127.0.0.1:{hubPort}",
            DefaultScope = ShareScope.Department,
            EnableLanDiscovery = false,
            AllowedPeers = [],
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"],
                PinnedHubPublicKeyPem = hubId.PublicKeyPem
            },
            AccountSession = new UserAccountSession
            {
                Username = "张三",
                Role = UserRole.Admin,
                HubUrl = $"http://127.0.0.1:{hubPort}",
                HubPublicKeyPem = hubId.PublicKeyPem,
                IssuedAt = now.ToString("O"),
                ExpiresAt = now.AddDays(7).ToString("O"),
                Signature = adminSig
            }
        };
        var hostCfgPath = Path.Combine(clientDir, "workspace.json");
        hostCfg.Save(hostCfgPath);
        // 模拟测试网段，保持管理员会话和真实的本地测试中心签名验证。
        await using var clientHost = new LanDocRuntimeHost(hostCfg, hostCfgPath, clientDir, null,
            () => [new AdapterAddressInfo("TestEthernet", "10.91.249.206", "255.255.0.0",
                System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, false, false)]);
        await clientHost.StartAsync(overridePort: 0);
        Assert.True(await clientHost.SyncDepartmentRosterAsync(force: true));

        var initial = clientHost.Auth.Authorize("10.91.254.99", "GET", "/api/info", "同事甲", null, null, null);
        Assert.True(initial.Allowed, initial.Reason);
        // 模拟会话过期：部门同事立即失去访问权限
        clientHost.Config.AccountSession!.ExpiresAt = now.AddMinutes(-1).ToString("O");
        Assert.False(clientHost.HasValidAccountSession);
        Assert.False(clientHost.Auth.Authorize("10.91.254.99", "GET", "/api/info", "同事甲", null, null, null).Allowed);

        // 恢复会话后正式退出：ClearAccountSession 立即清空会话并收紧共享范围为 LocalOnly
        clientHost.Config.AccountSession.ExpiresAt = now.AddDays(7).ToString("O");
        clientHost.Config.DefaultScope = ShareScope.Department;
        clientHost.ClearAccountSession();
        Assert.Equal(ShareScope.LocalOnly, clientHost.Config.DefaultScope);
        Assert.False(clientHost.Auth.Authorize("10.91.254.99", "GET", "/api/info", "同事甲", null, null, null).Allowed);

        // 3) 未登录状态下调用 /api/v2/admin/hub/users/import-csv（带不存在的敏感路径测试）必须先 403 鉴权拒绝
        using var nodeHttp = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{clientHost.ListeningPort}")
        };
        nodeHttp.DefaultRequestHeaders.Add("X-LanDoc-Admin", clientHost.Identity.LocalAdminToken);
        using var unauthCsvResp = await nodeHttp.PostAsJsonAsync("/api/v2/admin/hub/users/import-csv", new
        {
            filePath = Path.Combine(_root, "secret.csv")
        });
        Assert.Equal(HttpStatusCode.Forbidden, unauthCsvResp.StatusCode);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            try { Directory.Delete(_root, recursive: true); } catch { }
        }
    }
}
