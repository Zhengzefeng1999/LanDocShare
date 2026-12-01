using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using LanDocShare.Core.Network;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 自签名中心证书的指纹固定（pinning）：
/// 院内部署没有公共 CA，客户端不能直接关掉校验（那等于不校验），
/// 而是要求证书 SHA-256 指纹与预置值完全一致。
/// </summary>
public sealed class CertPinningTests
{
    private static X509Certificate2 CreateSelfSigned(string cn)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return new X509Certificate2(cert.Export(X509ContentType.Pfx), (string?)null,
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
    }

    private const string CrLf = "\r\n";

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Empty_Thumbprint_Keeps_Default_Validation(string? pinned)
    {
        using var http = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(2), pinnedCertSha256: pinned);
        Assert.NotNull(http);
        Assert.Equal("", NetworkUtils.NormalizeThumbprint(pinned));
    }

    [Fact]
    public void Normalize_Thumbprint_Strips_Common_Separators()
    {
        Assert.Equal("abcd1234", NetworkUtils.NormalizeThumbprint("AB:CD:12:34"));
        Assert.Equal("abcd1234", NetworkUtils.NormalizeThumbprint("ab cd 12 34"));
        Assert.Equal("abcd1234", NetworkUtils.NormalizeThumbprint("AB-CD-12-34"));
        Assert.Equal("abcd1234", NetworkUtils.NormalizeThumbprint("  ABCD1234  "));
    }

    [Fact]
    public async Task Pinned_Thumbprint_Accepts_Matching_Cert_And_Rejects_Other()
    {
        using var cert = CreateSelfSigned("landoc-hub-test");
        var expected = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256)).ToLowerInvariant();

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serving = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(); } catch { return; }
                _ = Task.Run(async () =>
                {
                    using var c = client;
                    using var ssl = new System.Net.Security.SslStream(c.GetStream(), false);
                    try { await ssl.AuthenticateAsServerAsync(cert); } catch { return; }
                    var buf = new byte[4096];
                    try { await ssl.ReadAsync(buf); } catch { return; }
                    var body = System.Text.Encoding.UTF8.GetBytes("{\"status\":\"online\"}");
                    var sb = new System.Text.StringBuilder();
                    sb.Append("HTTP/1.1 200 OK").Append(CrLf);
                    sb.Append("Content-Type: application/json").Append(CrLf);
                    sb.Append("Content-Length: ").Append(body.Length).Append(CrLf);
                    sb.Append("Connection: close").Append(CrLf).Append(CrLf);
                    try
                    {
                        await ssl.WriteAsync(System.Text.Encoding.ASCII.GetBytes(sb.ToString()));
                        await ssl.WriteAsync(body);
                        await ssl.FlushAsync();
                    }
                    catch { }
                });
            }
        });

        // 指纹一致 → 握手成功并能取到响应
        using (var okHttp = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5), pinnedCertSha256: expected))
        {
            var resp = await okHttp.GetAsync($"https://127.0.0.1:{port}/api/health");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        // 指纹不一致 → 必须拒绝
        using (var badHttp = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5),
                   pinnedCertSha256: new string('f', 64)))
        {
            await Assert.ThrowsAsync<HttpRequestException>(async () =>
                await badHttp.GetAsync($"https://127.0.0.1:{port}/api/health"));
        }

        listener.Stop();
        await Task.WhenAny(serving, Task.Delay(500));
    }

    /// <summary>
    /// P1-2：中心地址通常带端口（https://10.91.249.9:8769），而 TLS 回调里只有 SslStream.TargetHostName（**不含端口**）。
    /// 修复前 pinScopePolicy 拿 "https://host/" 去和带端口的 authority 比，永远不相等 → policy 恒 false
    /// → 中心自签名证书只能靠系统信任链判断（自签必失败），或企业 MITM 根证书签的「中心证书」能过。
    /// 这里验证：非 443 端口 + 正确指纹必须连通；错误指纹必须拒；按 Host 匹配的 policy 在非 443 端口也命中。
    /// </summary>
    [Fact]
    public async Task Pin_Scope_By_Host_Is_Hit_On_A_Non_443_Port()
    {
        using var cert = CreateSelfSigned("landoc-hub-non443");
        var expected = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256)).ToLowerInvariant();

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Assert.NotEqual(443, port);   // 复现条件：非 443 端口

        var serving = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(); } catch { return; }
                _ = Task.Run(async () =>
                {
                    using var c = client;
                    using var ssl = new System.Net.Security.SslStream(c.GetStream(), false);
                    try { await ssl.AuthenticateAsServerAsync(cert); } catch { return; }
                    var buf = new byte[4096];
                    try { await ssl.ReadAsync(buf); } catch { return; }
                    var body = System.Text.Encoding.UTF8.GetBytes("{\"status\":\"online\"}");
                    var sb = new System.Text.StringBuilder();
                    sb.Append("HTTP/1.1 200 OK").Append(CrLf);
                    sb.Append("Content-Length: ").Append(body.Length).Append(CrLf);
                    sb.Append("Connection: close").Append(CrLf).Append(CrLf);
                    try
                    {
                        await ssl.WriteAsync(System.Text.Encoding.ASCII.GetBytes(sb.ToString()));
                        await ssl.WriteAsync(body);
                        await ssl.FlushAsync();
                    }
                    catch { }
                });
            }
        });

        var hubUrl = $"https://127.0.0.1:{port}";

        // 中心 HttpClient 现在的用法：pinScopePolicy 按 Host 命中 → 非 443 端口同样排他地只认指纹
        Func<Uri, bool> policy = uri => Server.LibraryServerBuilder.IsHubHostInPinScope(uri, [hubUrl]);
        Assert.True(policy(new Uri("https://127.0.0.1/")));            // TLS 回调实际给出的是这种形态（无端口）
        Assert.False(policy(new Uri("https://10.91.249.197/")));         // 同事库不是中心主机 → 不排他

        using (var ok = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5),
                   pinnedCertSha256: expected, pinScopePolicy: policy))
        {
            var resp = await ok.GetAsync($"{hubUrl}/api/health");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        using (var bad = NetworkUtils.CreateIntranetHttpClient(TimeSpan.FromSeconds(5),
                   pinnedCertSha256: new string('f', 64), pinScopePolicy: policy))
        {
            await Assert.ThrowsAsync<HttpRequestException>(async () => await bad.GetAsync($"{hubUrl}/api/health"));
        }

        // 旧实现按 authority（含端口）比对：TLS 侧只有 https://host/，永远不相等 → 从不下发排他判定
        Func<Uri, bool> oldPolicy = uri =>
            uri.GetLeftPart(UriPartial.Authority).Equals(hubUrl, StringComparison.OrdinalIgnoreCase);
        Assert.False(oldPolicy(new Uri("https://127.0.0.1/")));        // 这就是修复前的恒不命中

        listener.Stop();
        await Task.WhenAny(serving, Task.Delay(500));
    }
}
