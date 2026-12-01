using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Discovery;
using Microsoft.AspNetCore.Builder;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// v1.2.27 热修复回归（2026-11-30 发版后现网暴露）。
/// 1. 1.2.26 的客户端给登录 / 刷新 / 心跳的 v2 请求签名带上了请求体哈希，但中心这三个接口验签时没把请求体哈希传进去
///    → 设备签名验不过：固定 IP 的机器静默退回按 IP 认证（现网审计日志里 DeviceKey 变成了 StaticIp），
///    Wi-Fi 上没登记 IP 的笔记本会登录 / 刷新失败。
/// 2. 联合检索的首次超时预算 1.2 s、超时后反而减半到 0.6 s：一个稳定要 0.9 s 的同事库一次超时后连续 10 分钟「未响应」；
///    且 1.2.26 把所有失败原因都显示成「未响应」，无从排查。
/// </summary>
public sealed class Hotfix127Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_hf127_{Guid.NewGuid():N}");

    public Hotfix127Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static WorkspaceConfig HubCfg() => new()
    {
        EnableLanDiscovery = false,
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"] }
    };

    /// <summary>建一个中心：账号「王五」没有登记任何固定 IP，只用激活码绑定了笔记本设备（办公 Wi-Fi 场景）。</summary>
    private sealed class HubHarness(WebApplication app, HttpClient http, RegistryHubStore store, NodeIdentityStore device, string hubUrl, string userName)
        : IAsyncDisposable
    {
        public WebApplication App { get; } = app;
        public HttpClient Http { get; } = http;
        public RegistryHubStore Store { get; } = store;
        public NodeIdentityStore Device { get; } = device;
        public string HubUrl { get; } = hubUrl;
        public string UserName { get; } = userName;

        public async ValueTask DisposeAsync()
        {
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            Http.Dispose();
        }
    }

    private async Task<HubHarness> StartHubAsync()
    {
        var hubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "hub_id"));
        var store = new RegistryHubStore(Path.Combine(_root, "hub"), hubId);
        store.EnsureBootstrapAdmin("管理员甲", "规划院", "10.91.249.9", hubId);
        const string user = "王五";
        Assert.True(store.UpsertUser(user, "战略所", UserRole.Member, [], actorRole: UserRole.SuperAdmin).Ok);   // 没有固定 IP
        var laptop = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "laptop"));
        var (_, _, code) = store.CreateActivationCode(user, UserRole.SuperAdmin);
        var act = store.AuthenticateUser("10.91.249.88", user, laptop.DeviceId, laptop.PublicKeyPem, "王五笔记本", code!.Code, null, "POST", "/api/v2/auth/login", "https://hub.example");
        Assert.True(act.Ok);
        Assert.Equal("DeviceActivation", act.Session!.AuthMode);

        var port = NetworkUtils.PickAvailablePort(19379);
        var app = RegistryHubServerHost.BuildHubApp(store, () => HubCfg(), port);
        await app.StartAsync();
        var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
        return new HubHarness(app, http, store, laptop, $"http://127.0.0.1:{port}", user);
    }

    private static HttpRequestMessage Signed(NodeIdentityStore dev, bool v2, HttpMethod method, string hubUrl, string pathAndQuery, string owner, string body)
    {
        var req = new HttpRequestMessage(method, hubUrl + pathAndQuery);
        foreach (var (k, v) in HubRequestSigning.Sign(dev, v2, method.Method, pathAndQuery, owner, hubUrl, body))
            req.Headers.TryAddWithoutValidation(k, v);
        return req;
    }

    [Fact]
    public async Task Hub_Login_With_V2_Body_Hash_Signature_Authenticates_By_Device_Key()
    {
        await using var h = await StartHubAsync();
        var body = JsonSerializer.Serialize(new { username = h.UserName, deviceId = h.Device.DeviceId, publicKeyPem = h.Device.PublicKeyPem, deviceLabel = "王五笔记本", activationCode = "" });
        const string path = "/api/v2/auth/login";

        // 对照：旧格式签名（1.2.25 客户端）照旧能登录
        var legacyReq = Signed(h.Device, false, HttpMethod.Post, h.HubUrl, path, h.UserName, body);
        legacyReq.Content = new StringContent(body, Encoding.UTF8, "application/json");
        using var legacy = await h.Http.SendAsync(legacyReq);
        Assert.Equal(HttpStatusCode.OK, legacy.StatusCode);
        using var legacyDoc = JsonDocument.Parse(await legacy.Content.ReadAsStringAsync());
        Assert.Equal("DeviceKey", legacyDoc.RootElement.GetProperty("session").GetProperty("authMode").GetString());

        // 1.2.26 客户端：v2 签名（nonce + 目标主机 + 请求体哈希）。来源 IP（回环）没有登记为固定 IP，只能靠设备签名
        var v2 = Signed(h.Device, true, HttpMethod.Post, h.HubUrl, path, h.UserName, body);
        v2.Content = new StringContent(body, new UTF8Encoding(false), "application/json");
        using var resp = await h.Http.SendAsync(v2);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);        // 修复前：验不过 → 401「需要激活码」
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        Assert.Equal("DeviceKey", doc.RootElement.GetProperty("session").GetProperty("authMode").GetString());

        // 正文前带 BOM（某些客户端/代理会加）也要能验：哈希按去掉 BOM 之后的字节算
        var bom = Signed(h.Device, true, HttpMethod.Post, h.HubUrl, path, h.UserName, body);
        bom.Content = new StringContent(body, new UTF8Encoding(true), "application/json");
        using var bomResp = await h.Http.SendAsync(bom);
        Assert.Equal(HttpStatusCode.OK, bomResp.StatusCode);
    }

    [Fact]
    public async Task Hub_Refresh_With_V2_Body_Hash_Signature_Keeps_Device_Key_Mode()
    {
        await using var h = await StartHubAsync();
        const string path = "/api/v2/auth/refresh";
        var body = JsonSerializer.Serialize(new { username = h.UserName, deviceId = h.Device.DeviceId });

        var v2 = Signed(h.Device, true, HttpMethod.Post, h.HubUrl, path, h.UserName, body);
        v2.Content = new StringContent(body, Encoding.UTF8, "application/json");
        using var resp = await h.Http.SendAsync(v2);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);        // 修复前：没登记 IP 的设备刷新失败 → 403
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        Assert.Equal("DeviceKey", doc.RootElement.GetProperty("session").GetProperty("authMode").GetString());
        Assert.Contains(h.Store.ReadAuditLines(), l => l.Contains("session.refresh") && l.Contains("mode=DeviceKey"));
    }

    [Fact]
    public async Task Hub_Register_With_V2_Signature_From_Unregistered_Ip_Is_Verified()
    {
        await using var h = await StartHubAsync();
        const string path = "/register";
        var body = JsonSerializer.Serialize(new { name = h.UserName, port = 8766, lib_name = "王五的资料库", doc_count = 3, version = "1.2.27" });

        // 【第五批·灰度兼容】/register 不再一刀切拒绝 v1 旧格式：v1.2.30~v1.2.36 的老客户端首次启动拿到中心版本前
        // 只会对 /register 发 v1 签名，兼容放行（仍受禁空白 Base64、low-S 重放保护）。
        // 新客户端依旧发 v2（nonce + 目标主机 + 请求体哈希），安全性不降。两行都应 200 且 verified=true。
        var legacy = Signed(h.Device, false, HttpMethod.Post, h.HubUrl, path, h.UserName, body);
        legacy.Content = new StringContent(body, Encoding.UTF8, "application/json");
        using var legacyResp = await h.Http.SendAsync(legacy);
        var legacyBody = await legacyResp.Content.ReadAsStringAsync();
        Assert.True(legacyResp.StatusCode == HttpStatusCode.OK, $"{(int)legacyResp.StatusCode} {legacyBody}");
        using (var legacyDoc = JsonDocument.Parse(legacyBody))
            Assert.True(legacyDoc.RootElement.GetProperty("verified").GetBoolean());

        var v2 = Signed(h.Device, true, HttpMethod.Post, h.HubUrl, path, h.UserName, body);
        v2.Content = new StringContent(body, Encoding.UTF8, "application/json");
        using var resp = await h.Http.SendAsync(v2);
        var respBody = await resp.Content.ReadAsStringAsync();
        Assert.True(resp.StatusCode == HttpStatusCode.OK, $"{(int)resp.StatusCode} {respBody}");
        using var doc = JsonDocument.Parse(respBody);
        Assert.True(doc.RootElement.GetProperty("verified").GetBoolean());   // 修复前：验不过 → false（界面标「未验证」）
        Assert.Equal(AppConstants.Version, doc.RootElement.GetProperty("hub_version").GetString());
    }

    // ------------------------------------------------------------------ 联合检索预算

    [Fact]
    public void LatencyBook_Gives_Slow_Libraries_More_Time_After_Timeout_And_Shrinks_Only_For_Unreachable_Ones()
    {
        var book = new LatencyBook();
        const string slow = "http://10.91.249.197:8768/";
        const string dead = "http://10.91.255.9:8766/";

        // 没打过交道：首次预算要容得下「稳定 0.9 秒」的库（以前 1.2 s，卡在边缘）
        Assert.True(book.GetTimeoutFor(slow) >= TimeSpan.FromMilliseconds(1900));

        // 超时一次：对方活着只是慢 → 下次给更多时间（1.2.26 及以前反而减半到 0.6 s，之后 10 分钟永远来不及应答）
        book.Record(slow, 2000, ok: false);
        var afterTimeout = book.GetTimeoutFor(slow);
        Assert.True(afterTimeout > TimeSpan.FromMilliseconds(2000), $"after timeout {afterTimeout.TotalMilliseconds}");
        book.Record(slow, 2500, ok: false);
        book.Record(slow, 2500, ok: false);
        Assert.Equal(TimeSpan.FromMilliseconds(LatencyBook.MaxMs), book.GetTimeoutFor(slow));

        // 之后成功一次：回到「实测 × 3」
        book.Record(slow, 900, ok: true);
        var afterSuccess = book.GetTimeoutFor(slow);
        Assert.InRange(afterSuccess.TotalMilliseconds, 1000, LatencyBook.MaxMs);

        // 连不上（进程没起 / 端口不通）：缩小预算快速跳过，但不低于下限
        book.Record(dead, 5, ok: false, connectFailed: true);
        book.Record(dead, 5, ok: false, connectFailed: true);
        book.Record(dead, 5, ok: false, connectFailed: true);
        var deadBudget = book.GetTimeoutFor(dead);
        Assert.Equal(TimeSpan.FromMilliseconds(LatencyBook.MinMs), deadBudget);
        Assert.True(DiscoveryAndFederationService.OverallSearchBudget >= TimeSpan.FromMilliseconds(LatencyBook.MaxMs), "总预算必须不小于单库上限");
    }

    [Fact]
    public void Federated_Failure_Labels_Tell_Timeout_Apart_From_Rejection_Without_Leaking_Codes()
    {
        var timeout = DiscoveryAndFederationService.DescribeRemoteFailure(null, new OperationCanceledException());
        var unreachable = DiscoveryAndFederationService.DescribeRemoteFailure(null, new HttpRequestException("refused"));
        var denied = DiscoveryAndFederationService.DescribeRemoteFailure(HttpStatusCode.Forbidden, null);
        var unauthorized = DiscoveryAndFederationService.DescribeRemoteFailure(HttpStatusCode.Unauthorized, null);
        var serverError = DiscoveryAndFederationService.DescribeRemoteFailure(HttpStatusCode.InternalServerError, null);
        Assert.Contains("超时", timeout);
        Assert.Contains("连接不上", unreachable);
        Assert.Contains("拒绝访问", denied);
        Assert.Contains("拒绝访问", unauthorized);
        Assert.Equal("对方报错", serverError);
        // 不对外回显具体状态码
        foreach (var label in new[] { timeout, unreachable, denied, unauthorized, serverError })
            Assert.DoesNotContain("403", label);
    }
}
