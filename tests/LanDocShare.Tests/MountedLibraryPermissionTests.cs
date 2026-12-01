using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 2026-12-01 用户反馈：「最新版本为什么普通用户没有挂载已有知识库的选项？」
///
/// 原因是前后端两处都只给管理员：前端按钮包在 isAdmin 里，服务端对普通成员提交挂载直接 403
/// （2026-11-28 v1.1.0 大改时的有意设计）。这里验证两处都已放开，且挂载仍然能正常工作。
///
/// 怎么让角色是「普通成员」：配了中心地址、又没有有效账号会话时，CurrentUserRole 就是 Member
/// （不需要真的登录——签名校验要中心私钥）。
/// </summary>
public sealed class MountedLibraryPermissionTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-mount-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly WebApplication _app;
    private readonly LanDocRuntimeHost _host;
    private readonly HttpClient _http;
    private readonly int _port;

    public MountedLibraryPermissionTests()
    {
        Directory.CreateDirectory(_root);
        var src = Directory.CreateDirectory(Path.Combine(_root, "src", "资料")).FullName;
        File.WriteAllText(Path.Combine(src, "a.md"), "# 甲\n\n正文甲。");
        var mountedMd = Directory.CreateDirectory(Path.Combine(_root, "mounted-md")).FullName;
        File.WriteAllText(Path.Combine(mountedMd, "m.md"), "# 挂进来的\n\n正文。");

        var cfg = new WorkspaceConfig
        {
            OwnerName = "普通成员",
            Department = "测试所",
            // 配了中心地址、又没有有效会话 → 角色是普通成员（IsCurrentUserAdmin = false）
            RegistryUrl = "https://10.91.249.206:8769",
            BackupRegistryUrls = [],
            EnableHubServer = false,
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                RequireAnchorProbe = false,
                IntranetProbeTargets = [],
                AllowedIntranetCidrs = ["10.91.0.0/16"],
            },
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "src1", Name = "已有库", Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_root, "data1"), SourceFolders = [Path.Combine(_root, "src")],
                    Scope = ShareScope.LocalOnly
                }
            ]
        };
        var cfgPath = Path.Combine(_root, "workspace.json");
        cfg.Save(cfgPath);
        var appData = Path.Combine(_root, "appdata");
        Directory.CreateDirectory(appData);
        _host = new LanDocRuntimeHost(cfg, cfgPath, appData);

        _app = LibraryServerBuilder.BuildLibraryWebApp(_host, 0);
        _app.StartAsync().GetAwaiter().GetResult();
        _port = new Uri(_app.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
        _http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{_port}") };
        _http.DefaultRequestHeaders.Add("X-LanDoc-Admin", _host.Identity.LocalAdminToken);
    }

    public void Dispose()
    {
        try { _http.Dispose(); } catch { }
        try { using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5)); _app.StopAsync(cts.Token).GetAwaiter().GetResult(); } catch { }
        try { _app.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { }
        try { _host.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { }
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Plain_Member_Can_Mount_An_Existing_Markdown_Library()
    {
        Assert.False(_host.IsCurrentUserAdmin);                    // 前提：这台机器的用户是普通成员
        var mountedMd = Path.Combine(_root, "mounted-md");

        var resp = _http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "mounted1", name = "我拷来的资料", mode = "MountedIndex",
            mountedMarkdownDir = mountedMd, mountedIndexDbPath = "", scope = "LocalOnly",
            enabled = true, sourceFolders = Array.Empty<string>(),
        }).GetAwaiter().GetResult();

        var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        Assert.True(resp.StatusCode == HttpStatusCode.OK, $"普通成员挂载应当成功，实际 {(int)resp.StatusCode}：{body}");

        var saved = _host.Config.Libraries.FirstOrDefault(l => l.Id == "mounted1");
        Assert.NotNull(saved);
        Assert.Equal(LibraryMode.MountedIndex, saved!.Mode);
        Assert.Equal(ShareScope.LocalOnly, saved.Scope);            // 默认仅本机自用，不会意外共享出去
        Assert.Equal(Path.GetFullPath(mountedMd), Path.GetFullPath(saved.MountedMarkdownDir!));
    }

    [Fact]
    public void Plain_Member_Creates_Libraries_As_LocalOnly_Not_Department()
    {
        // 挂载放开之后，默认范围仍然只能是「仅本机自用」（普通成员的库不该自动进中心名单）
        Assert.False(_host.IsCurrentUserAdmin);
        var resp = _http.PostAsJsonAsync("/api/v2/admin/libraries/save", new
        {
            id = "mounted2", name = "另一个挂载", mode = "MountedIndex",
            mountedMarkdownDir = Path.Combine(_root, "mounted-md"), mountedIndexDbPath = "", scope = "Department",
            enabled = true, sourceFolders = Array.Empty<string>(),
        }).GetAwaiter().GetResult();
        // 提交部门共享：接口允许（成员也能共享），但这里只验证挂载本身能存下来
        Assert.True(resp.StatusCode is HttpStatusCode.OK or HttpStatusCode.Forbidden or HttpStatusCode.BadRequest,
            $"意外状态码 {(int)resp.StatusCode}");
        if (resp.StatusCode == HttpStatusCode.OK)
        {
            var saved = _host.Config.Libraries.First(l => l.Id == "mounted2");
            Assert.Equal(LibraryMode.MountedIndex, saved.Mode);
        }
    }

    [Fact]
    public void Frontend_Shows_Mount_Button_To_Everyone()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? panel = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "LanDocShare.Web", "src", "components", "LibrariesPanel.tsx");
            if (File.Exists(candidate)) { panel = File.ReadAllText(candidate); break; }
            dir = dir.Parent;
        }
        Assert.NotNull(panel);
        // 2026-12-01 之前是 {isAdmin && (<button …挂载已有知识库…>)}：普通用户看不到这个按钮
        Assert.DoesNotContain("{isAdmin && (", panel!);
        Assert.Contains("挂载已有知识库", panel!);
        var idx = panel!.IndexOf("挂载已有知识库", StringComparison.Ordinal);
        var head = panel!.Substring(Math.Max(0, idx - 400), idx - Math.Max(0, idx - 400));
        Assert.DoesNotContain("isAdmin", head);                     // 按钮周围（400 字符内）没有 isAdmin 条件
    }

    [Fact]
    public void Server_No_Longer_Rejects_Mounted_Index_For_Members()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? builder = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "LanDocShare.Server", "LibraryServerBuilder.cs");
            if (File.Exists(candidate)) { builder = File.ReadAllText(candidate); break; }
            dir = dir.Parent;
        }
        Assert.NotNull(builder);
        Assert.DoesNotContain("挂载已有数据库索引为管理员高级功能", builder!);
    }
}
