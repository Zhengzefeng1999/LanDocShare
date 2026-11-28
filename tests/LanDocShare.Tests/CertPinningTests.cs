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
}
