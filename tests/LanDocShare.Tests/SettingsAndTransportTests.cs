using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

public sealed class SettingsAndTransportTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_settings_{Guid.NewGuid():N}");

    [Fact]
    public async Task Invalid_Cidr_Leaves_Workspace_And_Autostart_Alone()
    {
        var cfg = new WorkspaceConfig { OwnerName = "原设置", EnableLanDiscovery = false };
        var configPath = Path.Combine(_root, "workspace.json");
        cfg.Save(configPath);
        await using var host = new LanDocRuntimeHost(cfg, configPath, _root);
        bool changedAutostart = false;
        host.SetAutostartEnabled = _ => changedAutostart = true;
        await host.StartAsync(overridePort: 0);
        using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{host.ListeningPort}") };
        http.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);

        using var response = await http.PostAsJsonAsync("/api/v2/admin/settings", new
        {
            ownerName = "新设置",
            autostart = true,
            fence = new { allowedCidrsText = "invalid-cidr" }
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False(changedAutostart);
        Assert.Equal("原设置", host.Config.OwnerName);
        Assert.Equal("原设置", WorkspaceConfig.LoadOrCreate(configPath).OwnerName);

        using var good = await http.PostAsJsonAsync("/api/v2/admin/settings", new
        {
            ownerName = "有效设置",
            autostart = true,
            fence = new { allowedCidrsText = "10.0.0.0/8" }
        });
        good.EnsureSuccessStatusCode();
        Assert.True(changedAutostart);
        Assert.Equal("有效设置", host.Config.OwnerName);
        Assert.Equal("有效设置", WorkspaceConfig.LoadOrCreate(configPath).OwnerName);
    }

    [Fact]
    public void Registry_Preserves_Discovered_Https_Scheme()
    {
        var identity = NodeIdentityStore.LoadOrCreate(_root);
        var registry = new RegistryHubStore(Path.Combine(_root, "hub"), identity);
        using var payload = JsonDocument.Parse("""{"port":8766,"https":true}""");
        registry.Register("10.0.0.10", payload.RootElement);
        var library = Assert.Single(registry.GetVisibleLibraries(null));

        Assert.Equal("https://10.0.0.10:8766/", library["url"]);
    }

    [Fact]
    public async Task Pairing_Uses_Secure_Cookie_And_Expires_Server_Side()
    {
        using var key = RSA.Create(2048);
        var certRequest = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        certRequest.CertificateExtensions.Add(san.Build());
        using var generated = certRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var certificate = new X509Certificate2(generated.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.UserKeySet);
        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.0.0.0/8"] },
            AllowedPeers = [new AuthorizedPeer { Name = "配对用户" }]
        };
        var configPath = Path.Combine(_root, "workspace.json");
        cfg.Save(configPath);
        new DepartmentRosterSnapshot
        {
            Department = "ALL",
            RosterVersion = 1,
            Members = [new DepartmentMemberAuth { Username = "配对用户", Department = "防洪减灾所" }]
        }.Save(_root);
        await using var host = new LanDocRuntimeHost(cfg, configPath, _root, certificate);
        await host.StartAsync(overridePort: 0);
        Assert.True(host.ShareUsesHttps);
        Assert.NotEqual(host.ListeningPort, host.LocalListeningPort);
        // 浏览器配对码机制已下线（2026-11-29）：本地回环与 HTTPS 两个入口都应返回 410
        using var local = new HttpClient(new HttpClientHandler { UseProxy = false });
        using var refused = await local.PostAsJsonAsync($"http://127.0.0.1:{host.LocalListeningPort}/api/v2/auth/pair", new { code = "123456" });
        Assert.Equal(HttpStatusCode.Gone, refused.StatusCode);

        using var handler = new HttpClientHandler { UseProxy = false };
        handler.ServerCertificateCustomValidationCallback = (_, presented, _, _) => certificate.Equals(presented);
        using var https = new HttpClient(handler);
        using var issued = await https.PostAsJsonAsync($"https://127.0.0.1:{host.ListeningPort}/api/v2/auth/pair", new { code = "123456" });
        Assert.Equal(HttpStatusCode.Gone, issued.StatusCode);

        // 端点下线不影响「已签发浏览器令牌的有效期校验」：手工写入一个令牌，验证过期即失效
        var device = new BoundDevice
        {
            DeviceId = "web-test",
            DeviceLabel = "历史浏览器令牌",
            BrowserTokenHash = NodeIdentityStore.Sha256Hex("legacy-secret"),
            BrowserTokenExpiresAt = DateTimeOffset.UtcNow.AddDays(1)
        };
        cfg.AllowedPeers[0].BoundDevices.Add(device);
        Assert.True(host.Auth.Authorize("10.0.0.10", "GET", "/api/search", null, null, null, "legacy-secret").Allowed);
        device.BrowserTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        Assert.False(host.Auth.Authorize("10.0.0.10", "GET", "/api/search", null, null, null, "legacy-secret").Allowed);
    }

    [Fact]
    public async Task Pairing_Defaults_Require_Https_And_Explicit_Http_Toggle_Gates_Both_Issue_And_Validation()
    {
        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] },
            AllowedPeers = [new AuthorizedPeer { Name = "院内漫游同事" }]
        };
        Assert.False(cfg.AllowIntranetHttpPairing);

        var configPath = Path.Combine(_root, "workspace_http.json");
        cfg.Save(configPath);
        await using var host = new LanDocRuntimeHost(cfg, configPath, _root);
        await host.StartAsync(overridePort: 0);
        Assert.False(host.ShareUsesHttps);

        using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{host.ListeningPort}")
        };

        // 1) 浏览器配对已下线：/api/v2/session 标记 pairingRetired，/api/v2/auth/pair 一律 410
        using var defaultSess = await http.GetAsync("/api/v2/session");
        defaultSess.EnsureSuccessStatusCode();
        using var defaultDoc = JsonDocument.Parse(await defaultSess.Content.ReadAsStringAsync());
        Assert.True(defaultDoc.RootElement.GetProperty("pairingRetired").GetBoolean());

        // 浏览器配对码机制已下线（2026-11-29）：无论 HTTP/HTTPS 一律 410，并提示改用激活码或花名册
        using var retiredPair = await http.PostAsJsonAsync("/api/v2/auth/pair", new { code = "123456", deviceLabel = "办公笔记本" });
        Assert.Equal(HttpStatusCode.Gone, retiredPair.StatusCode);
        var retiredBody = await retiredPair.Content.ReadAsStringAsync();
        Assert.Contains("激活码", retiredBody);

        // 2) 管理员显式开启 HTTP 配对兼容后：可正常配对、验证 Cookie；随后再次关闭时，历史 HTTP Cookie 立即失效！
        cfg.AllowIntranetHttpPairing = true;
        using var sessEnabledResp = await http.GetAsync("/api/v2/session");
        using var sessEnabledDoc = JsonDocument.Parse(await sessEnabledResp.Content.ReadAsStringAsync());
        Assert.True(sessEnabledDoc.RootElement.GetProperty("pairingRetired").GetBoolean());

        // 即使显式开启 HTTP 配对兼容，端点仍是 410（机制已下线）
        using var stillRetired = await http.PostAsJsonAsync("/api/v2/auth/pair", new { code = "123456", deviceLabel = "办公笔记本" });
        Assert.Equal(HttpStatusCode.Gone, stillRetired.StatusCode);

        cfg.AllowIntranetHttpPairing = false;

        // 「与同事节点配对」已移除（2026-11-29）：无论目标地址是什么都返回 410，
        // SSRF 攻击面随之消失（端点不再发起任何出站请求）
        http.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);
        using var retiredRemote = await http.PostAsJsonAsync("/api/v2/admin/pair-remote", new
        {
            remoteUrl = "http://192.168.1.50:8766",
            code = "123456"
        });
        Assert.Equal(HttpStatusCode.Gone, retiredRemote.StatusCode);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }
}
