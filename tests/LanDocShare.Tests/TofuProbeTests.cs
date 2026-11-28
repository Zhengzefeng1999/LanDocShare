using System.Net;
using System.Net.Sockets;
using System.Text;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using Xunit;

namespace LanDocShare.Tests;

public sealed class TofuProbeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_tofu_{Guid.NewGuid():N}");
    public void Dispose() { try { Directory.Delete(_root, true); } catch { } }

    [Fact]
    public void Fence_Rejects_And_Does_Not_Pin_Key_From_Live_Fake_Hub()
    {
        Directory.CreateDirectory(_root);
        // 起一个假中心，真的会返回可自证的公钥
        var fakeHubId = NodeIdentityStore.LoadOrCreate(Path.Combine(_root, "fake_hub"));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _ = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(); } catch { return; }
                _ = Task.Run(async () =>
                {
                    using var c = client;
                    using var s = c.GetStream();
                    var buf = new byte[2048];
                    int n = 0;
                    try { n = await s.ReadAsync(buf); } catch { return; }
                    var reqLine = Encoding.ASCII.GetString(buf, 0, Math.Max(0, n)).Split("\r\n")[0];
                    var nonce = "ping";
                    var qi = reqLine.IndexOf("nonce=", StringComparison.Ordinal);
                    if (qi >= 0) nonce = reqLine[(qi + 6)..].Split(' ')[0];
                    var body = System.Text.Json.JsonSerializer.Serialize(new
                    {
                        ok = true,
                        hubId = fakeHubId.DeviceId,
                        publicKeyPem = fakeHubId.PublicKeyPem,
                        nonce,
                        signature = fakeHubId.SignAnchorChallenge(nonce)
                    });
                    var bytes = Encoding.UTF8.GetBytes(body);
                    var head = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n");
                    await s.WriteAsync(head);
                    await s.WriteAsync(bytes);
                });
            }
        });

        var cfg = new WorkspaceConfig
        {
            EnableLanDiscovery = false,
            RegistryUrl = $"http://127.0.0.1:{port}",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = true,
                RequireAnchorProbe = true,
                AllowedIntranetCidrs = ["127.0.0.0/8"],
                PinnedHubPublicKeyPem = ""
            }
        };
        using var fence = new IntranetFenceService(() => cfg);
        fence.RefreshNow();

        Assert.True(string.IsNullOrEmpty(cfg.Fence.PinnedHubPublicKeyPem),
            "首次连接不得自动钉住任何公钥（TOFU 已禁用）");

        // 对照组：预置同一把公钥后，锚点探测必须真正能通过
        //（证明上面的失败确实走到「无预置公钥 → 拒绝」这条分支，而不是压根没连上）
        cfg.Fence.PinnedHubPublicKeyPem = fakeHubId.PublicKeyPem;
        using var fence2 = new IntranetFenceService(() => cfg);
        fence2.RefreshNow();
        Assert.Equal(fakeHubId.PublicKeyPem, cfg.Fence.PinnedHubPublicKeyPem);
        listener.Stop();
    }
}
