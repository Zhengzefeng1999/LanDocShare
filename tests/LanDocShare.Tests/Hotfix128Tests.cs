using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// v1.2.28 热修复回归（2026-11-30 发版后现网暴露）：
/// 1. v1.2.26 把工作台 WebView2 的脚本对话框关了，「立即更新并重启」等 6 个靠 confirm()/prompt() 把关的按钮静默失效；
/// 2. 便携版（self-contained）安装被形态校验拒绝、而中心又只提供依赖运行时的标准包 → 永远不能一键更新。
///    v1.2.28 起中心同时下发便携版子清单（/api/update 的 portable 字段 + /download-portable），客户端按自身形态选择。
/// </summary>
public sealed class Hotfix128Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_hf128_{Guid.NewGuid():N}");

    public Hotfix128Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static string MakeZip(string path, string marker)
    {
        if (File.Exists(path)) File.Delete(path);
        using var za = ZipFile.Open(path, ZipArchiveMode.Create);
        using var s = za.CreateEntry("LanDocShare.exe").Open();
        var b = Encoding.UTF8.GetBytes(marker);
        s.Write(b, 0, b.Length);
        return path;
    }

    private static (string Sha, long Size) Fingerprint(string path)
    {
        using var fs = File.OpenRead(path);
        return (Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant(), new FileInfo(path).Length);
    }

    private sealed record Pkg(string ZipPath, string Sha, long Size, string ManifestPath);

    /// <summary>写一份清单并用发版密钥签名（标准包不带 flavor，便携版带 flavor = self-contained——与打包脚本一致）。</summary>
    private Pkg WritePackage(string dirName, string marker, string version, string? flavor, NodeIdentityStore releaseKey)
    {
        var zip = MakeZip(Path.Combine(_root, dirName, "LanDocShare" + (flavor is null ? "" : "-portable") + ".zip"), marker);
        var (sha, size) = Fingerprint(zip);
        var manifest = new Dictionary<string, object>
        {
            ["version"] = version, ["sha256"] = sha, ["size"] = size,
            ["released_at"] = "2026-11-30 10:00:00", ["notes"] = new[] { "测试" }, ["platform"] = "windows-x64"
        };
        if (flavor is not null) manifest["flavor"] = flavor;
        manifest["release_signature"] = releaseKey.SignReleaseManifest(version, sha, size, flavor ?? "");
        manifest["release_key_fingerprint"] = NodeIdentityStore.PublicKeyFingerprint(releaseKey.PublicKeyPem);
        var manifestPath = Path.Combine(_root, dirName, flavor is null ? "latest.json" : "latest-portable.json");
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest));
        return new Pkg(zip, sha, size, manifestPath);
    }

    private static async Task<(WebApplication App, HttpClient Http, NodeIdentityStore HubId)> StartHubAsync(string dir, string stdZip)
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(dir, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(dir, "hub"), hubId);
        store.EnsureBootstrapAdmin("管理员甲", "规划院", "10.91.249.9", hubId);
        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            HubPackageZipPath = stdZip,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
        };
        var port = NetworkUtils.PickAvailablePort(19479);
        var app = RegistryHubServerHost.BuildHubApp(store, () => cfg, port);
        await app.StartAsync();
        var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
        return (app, http, hubId);
    }

    private static async Task<string> ShaOf(HttpClient http, string url)
        => Convert.ToHexString(SHA256.HashData(await http.GetByteArrayAsync(url))).ToLowerInvariant();

    [Fact]
    public void Client_Picks_The_Manifest_Matching_Its_Install_Form()
    {
        var std = new ReleaseManifestDto { Available = true, Version = "9.9.9", DownloadUrl = "/download" };
        var portable = new ReleaseManifestDto { Available = true, Version = "9.9.9", DownloadUrl = "/download-portable" };
        var both = new UpdateService.FetchedManifest(std, "", portable, "self-contained");

        // v1.2.30 起中心只发一份清单（portable 为 null）：本机是哪种形态都直接用标准清单。
        var single = new UpdateService.FetchedManifest(std, "", null, "");
        Assert.Same(std, single.Select(selfContained: true).Manifest);
        Assert.Same(std, single.Select(selfContained: false).Manifest);
        // 空 flavor（新规则）：一律放行，不再因为「本机是便携版」被拒。
        // 这正是 1.2.28 便携版升不上去的第二道坎。
        Assert.True(UpdateService.CheckFlavorCompat("", selfContained: true).Ok);
        Assert.True(UpdateService.CheckFlavorCompat("", selfContained: false).Ok);
        Assert.True(UpdateService.CheckFlavorCompat("self-contained", selfContained: true).Ok);
        Assert.False(UpdateService.CheckFlavorCompat("self-contained", selfContained: false).Ok);
    }

    [Fact]
    public void Workbench_Must_Not_Disable_Script_Dialogs()
    {
        // 工作台里「立即更新」「退出账号」「删除知识库」「从花名册删除」靠 confirm()，「加入授权名单」靠 prompt()；
        // WebView2 的 AreDefaultScriptDialogsEnabled=false 会让它们静默返回 false/null（v1.2.26 现网事故）。
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? source = null;
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "LanDocShare.Desktop", "WorkbenchForm.cs");
            if (File.Exists(candidate)) { source = candidate; break; }
            dir = dir.Parent;
        }
        Assert.True(source is not null, "未找到 WorkbenchForm.cs（测试需从仓库内运行）");
        var text = File.ReadAllText(source!);
        Assert.DoesNotContain("AreDefaultScriptDialogsEnabled = false", text);
        Assert.Contains("AreDefaultScriptDialogsEnabled = true", text);
    }
}
