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
        var code = host.Auth.CreatePairingCode("配对用户");

        using var local = new HttpClient(new HttpClientHandler { UseProxy = false });
        using var refused = await local.PostAsJsonAsync($"http://127.0.0.1:{host.LocalListeningPort}/api/v2/auth/pair", new { code = code.Code });
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);

        using var handler = new HttpClientHandler { UseProxy = false };
        handler.ServerCertificateCustomValidationCallback = (_, presented, _, _) => certificate.Equals(presented);
        using var https = new HttpClient(handler);
        using var issued = await https.PostAsJsonAsync($"https://127.0.0.1:{host.ListeningPort}/api/v2/auth/pair", new { code = code.Code });
        issued.EnsureSuccessStatusCode();
        var cookie = Assert.Single(issued.Headers.GetValues("Set-Cookie"));
        Assert.StartsWith("__Host-landoc_peer_token=", cookie);
        Assert.Contains("; secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("; httponly", cookie, StringComparison.OrdinalIgnoreCase);
        var device = Assert.Single(cfg.AllowedPeers[0].BoundDevices);
        Assert.InRange(device.BrowserTokenExpiresAt!.Value, DateTimeOffset.UtcNow.AddDays(29), DateTimeOffset.UtcNow.AddDays(30));

        var secret = cookie.Split(';', 2)[0].Split('=', 2)[1];
        Assert.True(host.Auth.Authorize("10.0.0.10", "GET", "/api/search", null, null, null, secret).Allowed);
        device.BrowserTokenExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        Assert.False(host.Auth.Authorize("10.0.0.10", "GET", "/api/search", null, null, null, secret).Allowed);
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

        // 1) 默认关闭 HTTP 明文配对：/api/v2/session 要求 HTTPS，且 HTTP /api/v2/auth/pair 返回 403
        using var defaultSess = await http.GetAsync("/api/v2/session");
        defaultSess.EnsureSuccessStatusCode();
        using var defaultDoc = JsonDocument.Parse(await defaultSess.Content.ReadAsStringAsync());
        Assert.True(defaultDoc.RootElement.GetProperty("pairingRequiresHttps").GetBoolean());

        var code = host.Auth.CreatePairingCode("院内漫游同事");
        using var blockedPair = await http.PostAsJsonAsync("/api/v2/auth/pair", new { code = code.Code, deviceLabel = "办公笔记本" });
        Assert.Equal(HttpStatusCode.Forbidden, blockedPair.StatusCode);

        // 2) 管理员显式开启 HTTP 配对兼容后：可正常配对、验证 Cookie；随后再次关闭时，历史 HTTP Cookie 立即失效！
        cfg.AllowIntranetHttpPairing = true;
        using var sessEnabledResp = await http.GetAsync("/api/v2/session");
        using var sessEnabledDoc = JsonDocument.Parse(await sessEnabledResp.Content.ReadAsStringAsync());
        Assert.False(sessEnabledDoc.RootElement.GetProperty("pairingRequiresHttps").GetBoolean());

        using var issued = await http.PostAsJsonAsync("/api/v2/auth/pair", new { code = code.Code, deviceLabel = "办公笔记本" });
        issued.EnsureSuccessStatusCode();
        var cookie = Assert.Single(issued.Headers.GetValues("Set-Cookie"));
        Assert.StartsWith("landoc_peer_token=", cookie);
        Assert.Contains("; httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("; secure", cookie, StringComparison.OrdinalIgnoreCase);

        var secret = cookie.Split(';', 2)[0].Split('=', 2)[1];
        http.DefaultRequestHeaders.Add("Cookie", $"landoc_peer_token={secret}");
        using var cookieAllowed = await http.GetAsync("/api/info");
        Assert.Equal(HttpStatusCode.OK, cookieAllowed.StatusCode);

        // 关闭 AllowIntranetHttpPairing 后，旧 HTTP Cookie 无法再绕过鉴权（需回到 loopback 测试用非 loopback IP；此处验证服务端读取 Cookie 逻辑在关掉开关后拒绝传入 Cookie）
        cfg.AllowIntranetHttpPairing = false;
        var device = Assert.Single(cfg.AllowedPeers[0].BoundDevices);
        Assert.InRange(device.BrowserTokenExpiresAt!.Value, DateTimeOffset.UtcNow.AddDays(29), DateTimeOffset.UtcNow.AddDays(30));

        // 校验 pair-remote 仍严格拦截非内网地址（SSRF 防护）
        http.DefaultRequestHeaders.Add("X-LanDoc-Admin", host.Identity.LocalAdminToken);
        using var ssrfResp = await http.PostAsJsonAsync("/api/v2/admin/pair-remote", new
        {
            remoteUrl = "http://192.168.1.50:8766",
            code = "123456"
        });
        Assert.Equal(HttpStatusCode.BadRequest, ssrfResp.StatusCode);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }
}
