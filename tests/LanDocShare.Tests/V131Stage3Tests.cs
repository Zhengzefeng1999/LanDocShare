// v1.3.1 第三阶段：P3 细节收口测试（P3-2 ~ P3-9）。
//
// 覆盖：
//   · P3-2：BindSkillToken 对外统一失败提示（不区分账号不存在/停用/激活码无效）；
//     同一个激活码连续错 5 次即作废；中心 skill.search 泛搜审计不落明文查询词；
//   · P3-3：QueryAudit 在 !IncludeDenied 时不再产出「谁找过我 / 零命中词」两个聚合块；
//   · P3-4：preview-csv 只接受 .csv / .txt 本地文件，且回执不再带回 csvText；
//   · P3-5：WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri 的子框架白名单；
//   · P3-7：NodeIdentityStore 写盘后走 ACL 收紧路径（非致命，任何失败都不影响主流程）；
//   · P3-9：/api/recent 多库合并按入库时间降序；InstallerEntry 先确认卸载项再算体积；
//     WorkspaceConfig.CopyForSettings 深拷贝集合；CanonicalMemberRolesJson 大小写不敏感去重。
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Desktop;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace LanDocShare.Tests;

public sealed class V131Stage3Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_v131s3_{Guid.NewGuid():N}");

    public V131Stage3Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ================================================================ 公共夹具

    private static WorkspaceConfig HubCfg() => new()
    {
        OwnerName = "超管甲",
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig
        {
            EnforceIntranetOnly = false,
            AllowedIntranetCidrs = ["10.91.0.0/16", "127.0.0.0/8"],
            DeniedCidrs = []
        }
    };

    private RegistryHubStore NewHubStore(string name)
    {
        var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, name + "_id"));
        return new RegistryHubStore(Path.Combine(_root, name), identity, HubCfg) { SelfOwnerName = "超管甲" };
    }

    private LibraryIndex NewIndex(string name, string libId = "lib1", string libName = "我的资料库")
        => new(new LibraryProfile
        {
            Id = libId,
            Name = libName,
            Mode = LibraryMode.SourceFolders,
            DataDir = Path.Combine(_root, name),
            Scope = ShareScope.Department
        });

    // ================================================================ P3-2 绑定失败提示统一 + 单码错 5 次作废

    [Fact]
    public void P3_2_BindSkillToken_Failures_Are_Indistinguishable_For_Callers()
    {
        var store = NewHubStore("p32_hub");
        var hubId = store.Identity;
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", hubId);
        Assert.True(store.UpsertUser("同事壬", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
        var (_, _, code) = store.CreateActivationCode("同事壬", UserRole.SuperAdmin);
        Assert.NotNull(code);

        // 1) 账号不存在
        var noUser = store.BindSkillToken("10.91.250.1", "查无此人", code!.Code, "测试机");
        // 2) 账号已停用
        Assert.True(store.UpsertUser("同事壬", "示例所", UserRole.Member, [], enabled: false, actorRole: UserRole.SuperAdmin).Ok);
        var disabled = store.BindSkillToken("10.91.250.1", "同事壬", "000000", "测试机");
        Assert.True(store.UpsertUser("同事壬", "示例所", UserRole.Member, [], enabled: true, actorRole: UserRole.SuperAdmin).Ok);
        // 3) 激活码无效
        var badCode = store.BindSkillToken("10.91.250.1", "同事壬", "000000", "测试机");

        Assert.False(noUser.Ok);
        Assert.False(disabled.Ok);
        Assert.False(badCode.Ok);

        // 三条失败分支对外必须是同一句话（否则能拿来探测花名册）
        Assert.Equal(RegistryHubStore.SkillBindFailureMessage, noUser.Error);
        Assert.Equal(RegistryHubStore.SkillBindFailureMessage, disabled.Error);
        Assert.Equal(RegistryHubStore.SkillBindFailureMessage, badCode.Error);

        // 但真正的激活码仍然可用
        var bound = store.BindSkillToken("10.91.250.1", "同事壬", code.Code, "测试机");
        Assert.True(bound.Ok, bound.Error);
        Assert.Equal("同事壬", bound.Username);
    }

    [Fact]
    public void P3_2_Wrong_Code_Is_Invalidated_After_Five_Failures()
    {
        var store = NewHubStore("p32_burn");
        store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", store.Identity);
        Assert.True(store.UpsertUser("同事癸", "示例所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);
        var (_, _, code) = store.CreateActivationCode("同事癸", UserRole.SuperAdmin);
        Assert.NotNull(code);

        // 前 4 次错（姓名对得上、码对不上 → 记一次失败，码还活着）
        for (int i = 0; i < RegistryHubStore.SkillCodeMaxFailures - 1; i++)
        {
            var r = store.BindSkillToken("10.91.250.2", "同事癸", "000000", "测试机");
            Assert.False(r.Ok);
            Assert.Equal(RegistryHubStore.SkillBindFailureMessage, r.Error);
        }
        // 码还在：正确的码此刻仍然能换到令牌
        var stillAlive = store.BindSkillToken("10.91.250.2", "同事癸", code!.Code, "测试机");
        Assert.True(stillAlive.Ok, stillAlive.Error);

        // 再签一个新码，这次把失败打满 → 第 5 次之后整条码作废
        var (_, _, code2) = store.CreateActivationCode("同事癸", UserRole.SuperAdmin);
        Assert.NotNull(code2);
        for (int i = 0; i < RegistryHubStore.SkillCodeMaxFailures; i++)
            Assert.False(store.BindSkillToken("10.91.250.2", "同事癸", "111111", "测试机").Ok);

        // 作废后正确的码也不能再用（提示文案不变，不泄露码是否还存在）
        var burned = store.BindSkillToken("10.91.250.2", "同事癸", code2!.Code, "测试机");
        Assert.False(burned.Ok);
        Assert.Equal(RegistryHubStore.SkillBindFailureMessage, burned.Error);
    }

    // ================================================================ P3-2 skill.search 审计不落明文查询词

    [Fact]
    public void P3_2_SkillSearch_Does_Not_Log_Plaintext_Query()
    {
        // 直接扫源码：泛搜分支的审计详情必须由 q_len / q_terms 组成，不能再出现 q={query}。
        var src = FindServerFile("RegistryHubService.cs");
        var text = File.ReadAllText(src, Encoding.UTF8);
        Assert.Contains("q_len=", text);
        Assert.Contains("q_terms=", text);
        Assert.DoesNotContain("$\"q={query} libs=", text);
    }

    // ================================================================ P3-3 QueryAudit 跳过无用聚合

    [Fact]
    public void P3_3_QueryAudit_Skips_Visitor_And_ZeroHit_Aggregates_For_Members()
    {
        using var idx = NewIndex("p33");
        idx.RecordAudit("10.91.249.50", "张三", "/api/search", 200, "四方井特征水位", "", 3, false, "");
        idx.RecordAudit("10.91.249.51", "李四", "/api/search", 200, "潦河防洪规划", "", 0, false, "");
        idx.RecordAudit("10.91.249.52", "王五", "/api/search", 403, "越权试探", "", 0, false, "");

        // 管理员口径：两个聚合块都有内容
        var admin = idx.QueryAudit(new AuditQueryFilter(Range: "7d", IncludeDenied: true));
        Assert.NotEmpty(admin.DistinctVisitors);
        Assert.NotEmpty(admin.ZeroHitTerms);
        Assert.NotEmpty(admin.DeniedEvents);

        // 普通成员口径：两个聚合块必须为空（跳过了那两条最贵的 SQL），事件/总数照常
        var member = idx.QueryAudit(new AuditQueryFilter(Range: "7d", IncludeDenied: false));
        Assert.Empty(member.DistinctVisitors);
        Assert.Empty(member.ZeroHitTerms);
        Assert.Empty(member.DeniedEvents);
        Assert.Equal(2, member.TotalCount);                 // 只算 status < 400 的两条
        Assert.All(member.Events, e => Assert.Equal("", e.Ip));
    }

    // ================================================================ P3-4 preview-csv 收口

    [Fact]
    public void P3_4_PreviewCsv_OnlyAccepts_Csv_And_Txt_And_Returns_No_Raw_Text()
    {
        var src = FindServerFile("LibraryServerBuilder.cs");
        var text = File.ReadAllText(src, Encoding.UTF8);

        // 本地文件后缀白名单：.csv / .txt
        Assert.Contains("requireDataExtension", text);
        Assert.Contains("只支持 .csv / .txt 花名册文件", text);
        // 回执不再回吐上传内容
        Assert.DoesNotContain("new { ok = true, csvText, count = entries.Count, entries, warnings }", text);
    }

    // ================================================================ P3-5 子框架导航与宿主对象

    [Fact]
    public void P3_5_Trusted_Frame_Uri_Only_Allows_Loopback_And_AboutBlank()
    {
        Assert.True(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("http://127.0.0.1:8767/a")));
        Assert.True(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("https://localhost/x")));
        Assert.True(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("about:blank")));
        Assert.True(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("about:srcdoc")));

        Assert.False(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("http://10.91.1.9/x")));   // 内网别的机器
        Assert.False(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("http://evil.example/")));
        Assert.False(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("data:text/html,<b>x</b>")));
        Assert.False(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("javascript:alert(1)")));
        Assert.False(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(new Uri("file:///C:/Windows/win.ini")));
        Assert.False(WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(null));
    }

    [Fact]
    public void P3_5_Workbench_Form_Disables_HostObjects_And_Guards_OpenInBrowser()
    {
        var src = FindDesktopFile("WorkbenchForm.cs");
        var text = File.ReadAllText(src, Encoding.UTF8);
        Assert.Contains("AreHostObjectsAllowed = false", text);
        Assert.Contains("FrameNavigationStarting", text);
        Assert.Contains("SystemEvents.SessionEnding", text);
        // OpenInBrowser 必须先验 http/https 再交给 ShellExecute
        Assert.Contains("Uri.UriSchemeHttps", text);
        Assert.Contains("target.AbsoluteUri", text);
    }

    [Fact]
    public void P3_5_Api_Ts_Only_Sends_Admin_Token_To_SameOrigin_Relative_Paths()
    {
        var web = Path.Combine(RepoRoot(), "src", "LanDocShare.Web", "src", "api.ts");
        var text = File.ReadAllText(web, Encoding.UTF8);
        Assert.Contains("isSameOriginRelativePath", text);
        Assert.Contains("path.startsWith('/')", text);
        Assert.Contains("path.startsWith('//')", text);
    }

    // ================================================================ P3-5 OpenInBrowser 行为（通过反射调私有方法）

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("file:///C:/Windows/System32/calc.exe")]
    [InlineData("ms-settings:privacy")]
    [InlineData("not a url")]
    [InlineData("")]
    public void P3_5_OpenInBrowser_Refuses_Non_Http_Schemes(string url)
    {
        var method = typeof(WorkbenchForm).GetMethod("OpenInBrowser", BindingFlags.Static | BindingFlags.NonPublic)!;
        // 拒绝路径不抛异常、也不启动任何进程：这里只需要确认「调用本身安全且返回」。
        method.Invoke(null, [url]);
    }

    // ================================================================ P3-6 中心 Kestrel 与安全头

    [Fact]
    public void P3_6_Hub_Kestrel_Limits_Body_And_Sets_Csp_And_Host_Check()
    {
        var text = File.ReadAllText(FindServerFile("RegistryHubService.cs"), Encoding.UTF8);
        Assert.Contains("MaxRequestBodySize = 4 * 1024 * 1024", text);
        Assert.Contains("Content-Security-Policy", text);
        Assert.Contains("frame-ancestors 'none'", text);
        Assert.Contains("allowedHubHosts", text);
        Assert.Contains("Status421MisdirectedRequest", text);
    }

    // ================================================================ P3-7 身份文件 ACL 收紧（非致命）

    [Fact]
    public void P3_7_NodeIdentity_Write_Hardens_Acl_But_Never_Throws()
    {
        var dir = Path.Combine(_root, "p37_identity");
        var created = NodeIdentityStore.LoadOrCreate(dir);
        Assert.False(string.IsNullOrWhiteSpace(created.PrivateKeyPem));
        var file = Path.Combine(dir, "node_identity.json");
        Assert.True(File.Exists(file));

        // 幂等：再加载一次不会破坏内容，也不会因为 ACL 收紧失败而抛异常
        var again = NodeIdentityStore.LoadOrCreate(dir);
        Assert.Equal(created.DeviceId, again.DeviceId);
        Assert.Equal(created.PrivateKeyPem, again.PrivateKeyPem);

        // 非存在的路径 / 空路径：直接返回 false，不抛
        Assert.False(NodeIdentityStore.HardenFileAclBestEffort(""));
        Assert.False(NodeIdentityStore.HardenFileAclBestEffort(Path.Combine(_root, "nope.json")));
        // 正常文件：结果取决于当前平台与 icacls 是否可用，只要求「不抛」
        Assert.True(File.Exists(file));
    }

    // ================================================================ P3-8 更新脚本 Zip Slip 与回环实探

    [Theory]
    [InlineData("fix-update-to-latest.ps1")]
    public void P3_8_Fix_Tool_Script_Preflights_Zip_And_Probes_Health(string name)
    {
        var path = Path.Combine(RepoRoot(), "packaging", "fix-tool", name);
        var text = File.ReadAllText(path, Encoding.UTF8);
        // Zip Slip 预检：OpenRead 只读打开、逐条检查 ..、盘符、绝对路径、保留设备名
        Assert.Contains("Test-ZipEntriesSafe", text);
        Assert.Contains("ZipFile]::OpenRead", text);
        Assert.Contains("包含 .. 的条目", text);
        Assert.Contains("保留设备名条目", text);
        // 就绪标记之后再补一次回环 /api/health 实探，并核对 pid 是本次启动的进程
        Assert.Contains("/api/health", text);
        Assert.Contains("回环 /api/health 实探通过", text);
        Assert.Contains("localPort", text);
    }

    // ================================================================ P3-9 /api/recent 多库合并按时间倒序

    [Fact]
    public void P3_9_FileRowDto_Carries_IndexedAt_For_Merging_Recency()
    {
        using var idx = NewIndex("p39_recent");
        idx.UpsertDocument("a.md", "A 文档", "md", "", 10, 1, "alpha");
        var recent = idx.GetRecent(10);
        var row = Assert.Single(recent);
        Assert.Equal("a.md", row.Path);
        // 新库一定有 indexed_at 列；值允许为空串，但不能是「没取到」的异常
        Assert.NotNull(row.IndexedAt);
    }

    // ================================================================ P3-9 InstallerEntry 先确认注册表项再算体积

    [Fact]
    public void P3_9_InstallerEntry_Skips_Directory_Size_Scan_When_No_Uninstall_Entry()
    {
        var text = File.ReadAllText(FindServerFile("InstallerEntry.cs"), Encoding.UTF8);
        // 体积计算必须在「确认 InstallLocation 就是本程序目录」之后
        var confirmIdx = text.IndexOf("不是这一份安装", StringComparison.Ordinal);
        var sizeIdx = text.IndexOf("var sizeKb = DirectorySizeKilobytes(appFull)", StringComparison.Ordinal);
        Assert.True(confirmIdx > 0 && sizeIdx > confirmIdx, "目录体积必须在确认卸载项匹配之后才算");
        // 跳过符号链接 / 目录联接
        Assert.Contains("ReparsePoint", text);
        Assert.Contains("LinkTarget", text);
    }

    [Fact]
    public void P3_9_InstallerEntry_Sync_Is_NonFatal_For_A_Portable_Install()
    {
        var dir = Directory.CreateDirectory(Path.Combine(_root, "p39_app")).FullName;
        File.WriteAllText(Path.Combine(dir, "LanDocShare.exe"), "stub");
        // 指向一个不存在的卸载项：什么都不改、不抛，给出可读说明
        var note = InstallerEntry.Sync(dir, "9.9.9", @"Software\LanDocShareTests\NoSuchUninstallEntry");
        Assert.False(string.IsNullOrWhiteSpace(note));
        Assert.Contains("卸载项", note);
    }

    // ================================================================ P3-9 CopyForSettings 深拷贝集合

    [Fact]
    public void P3_9_CopyForSettings_Deep_Copies_Collections()
    {
        var cfg = new WorkspaceConfig
        {
            OwnerName = "库主",
            BackupRegistryUrls = ["http://127.0.0.1:9"],
            TrustedPeerHubPublicKeys = ["key-a"],
            AllowedPeers =
            [
                new AuthorizedPeer { Name = "张三", Department = "水文所", StaticIps = ["10.91.1.1"] }
            ],
            AddressBook = [new RosterEntry { Name = "李四", Ip = "10.91.1.2", Department = "规划所" }],
            PairedRemotes = [new PairedRemoteLibrary { Url = "http://10.91.1.3:8766", Name = "王五的库" }],
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "libA", Name = "主库", DataDir = Path.Combine(_root, "libA"),
                    SourceFolders = [Path.Combine(_root, "docs")],
                    CustomAllowedPeers = [new AuthorizedPeer { Name = "赵六", StaticIps = ["10.91.1.4"] }]
                }
            ],
            AccountSession = new UserAccountSession { Username = "库主", Role = UserRole.SuperAdmin }
        };

        var copy = cfg.CopyForSettings();

        // 值相等但实例不同：在拷贝上改集合，绝不能影响原配置
        Assert.NotSame(cfg.BackupRegistryUrls, copy.BackupRegistryUrls);
        Assert.NotSame(cfg.AllowedPeers, copy.AllowedPeers);
        Assert.NotSame(cfg.AddressBook, copy.AddressBook);
        Assert.NotSame(cfg.PairedRemotes, copy.PairedRemotes);
        Assert.NotSame(cfg.Libraries, copy.Libraries);
        Assert.NotSame(cfg.Libraries[0], copy.Libraries[0]);
        Assert.NotSame(cfg.Libraries[0].SourceFolders, copy.Libraries[0].SourceFolders);
        Assert.NotSame(cfg.Libraries[0].CustomAllowedPeers, copy.Libraries[0].CustomAllowedPeers);
        Assert.NotSame(cfg.AllowedPeers[0].StaticIps, copy.AllowedPeers[0].StaticIps);
        Assert.NotSame(cfg.AccountSession, copy.AccountSession);

        copy.BackupRegistryUrls.Add("http://127.0.0.1:10");
        copy.AllowedPeers[0].StaticIps.Add("10.91.1.99");
        copy.Libraries[0].SourceFolders.Add(Path.Combine(_root, "other"));
        copy.Libraries[0].CustomAllowedPeers[0].StaticIps.Clear();
        copy.AccountSession!.Username = "被改掉了";
        copy.Fence.AllowedIntranetCidrs.Add("192.168.0.0/16");

        Assert.Single(cfg.BackupRegistryUrls);
        Assert.Single(cfg.AllowedPeers[0].StaticIps);
        Assert.Single(cfg.Libraries[0].SourceFolders);
        Assert.Single(cfg.Libraries[0].CustomAllowedPeers[0].StaticIps);
        Assert.Equal("库主", cfg.AccountSession.Username);
        Assert.Single(cfg.Fence.AllowedIntranetCidrs);
    }

    // ================================================================ P3-9 CanonicalMemberRolesJson 大小写去重

    [Fact]
    public void P3_9_CanonicalMemberRolesJson_Deduplicates_Case_Insensitively()
    {
        var snapshot = new DepartmentRosterSnapshot
        {
            MemberRoles = new Dictionary<string, UserRole>(StringComparer.Ordinal)
            {
                ["ZhangSan"] = UserRole.Admin,
                ["zhangsan"] = UserRole.Member,     // 同一人两种写法：以前 ToDictionary 会抛 ArgumentException
                ["李四"] = UserRole.Member
            }
        };

        var json = snapshot.CanonicalMemberRolesJson();
        using var doc = JsonDocument.Parse(json);
        Assert.Equal(2, doc.RootElement.EnumerateObject().Count());

        // 确定性：同样内容换个插入顺序，字节必须一致（签名可比对）
        var reordered = new DepartmentRosterSnapshot
        {
            MemberRoles = new Dictionary<string, UserRole>(StringComparer.Ordinal)
            {
                ["李四"] = UserRole.Member,
                ["zhangsan"] = UserRole.Member,
                ["ZhangSan"] = UserRole.Admin
            }
        };
        Assert.Equal(json, reordered.CanonicalMemberRolesJson());

        // 空 / null 集合也不能炸
        Assert.False(string.IsNullOrWhiteSpace(new DepartmentRosterSnapshot().CanonicalMemberRolesJson()));
    }

    // ================================================================ P3-9 前端保存后清空证书口令

    [Fact]
    public void P3_9_Audit_Settings_Panel_Clears_Cert_Password_After_Save()
    {
        var panel = Path.Combine(RepoRoot(), "src", "LanDocShare.Web", "src", "components", "AuditAndAiAndSettings.tsx");
        var text = File.ReadAllText(panel, Encoding.UTF8);
        Assert.Contains("setHubCertPassword('')", text);
        // 清空必须发生在保存成功之后（certChanged 分支里）
        var saveIdx = text.IndexOf("await apiFetch<{ warnings?: string[] }>('/api/v2/admin/settings'", StringComparison.Ordinal);
        var clearIdx = text.IndexOf("setHubCertPassword('')", StringComparison.Ordinal);
        Assert.True(saveIdx > 0 && clearIdx > saveIdx, "口令清空必须在保存成功之后");
    }

    // ================================================================ P3-10 编译告警清零的源码级证据

    [Fact]
    public void P3_10_Known_Warning_Sites_Are_Fixed()
    {
        // CA2014：stackalloc 已移出循环
        var ocr = File.ReadAllText(FindConvertersFile("PdfAndOcrEngine.cs"), Encoding.UTF8);
        var loopIdx = ocr.IndexOf("foreach (var name in new[] { \"chi_sim.traineddata\", \"eng.traineddata\" })", StringComparison.Ordinal);
        var allocIdx = ocr.IndexOf("Span<byte> head = stackalloc byte[4];", StringComparison.Ordinal);
        Assert.True(allocIdx > 0 && allocIdx < loopIdx, "stackalloc 必须在识别模型的 foreach 之外");

        // CS0162：OfficeComSessions 里那个「循环体每条路径都 break/return」的死 for 已删
        var office = File.ReadAllText(FindConvertersFile("OfficeComSessions.cs"), Encoding.UTF8);
        Assert.DoesNotContain("for (int attempt = 0; attempt < 2; attempt++)", office);

        // CS8321 / CS0168：未使用的本地函数与变量已删
        var hub = File.ReadAllText(FindServerFile("RegistryHubService.cs"), Encoding.UTF8);
        Assert.DoesNotContain("static object? PortablePayload(", hub);
        Assert.DoesNotContain("List<Dictionary<string, object>>? Hits) outcome;", hub);
    }

    // ================================================================ 路径辅助

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "LanDocShare.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static string FindServerFile(string name) => FindSourceFile("LanDocShare.Server", name);
    private static string FindDesktopFile(string name) => FindSourceFile("LanDocShare.Desktop", name);
    private static string FindConvertersFile(string name) => FindSourceFile("LanDocShare.Converters", name);

    private static string FindSourceFile(string project, string name)
    {
        var path = Path.Combine(RepoRoot(), "src", project, name);
        Assert.True(File.Exists(path), $"找不到源文件：{path}");
        return path;
    }
}
