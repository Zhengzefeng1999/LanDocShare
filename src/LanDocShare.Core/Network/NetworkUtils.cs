using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace LanDocShare.Core.Network;

public readonly record struct AdapterAddressInfo(
    string AdapterName,
    string Ip,
    string SubnetMask,
    NetworkInterfaceType InterfaceType,
    bool IsWireless,
    bool IsVirtual);

public static class NetworkUtils
{
    /// <summary>
    /// 常见虚拟 / VPN / 隧道网卡的名字特征（P2-4）。
    /// 判错方向的代价不对称：把真物理网卡当虚拟网卡最多是「查不到内网」；
    /// 把虚拟 / VPN 网卡当物理网卡则会让围栏认定「已接单位内网」，从家里经 Tailscale 也能对外共享。
    /// 所以宁可多列，漏一个就补一个。
    /// </summary>
    private static readonly string[] VirtualHints =
    [
        "vethernet", "vmware", "virtualbox", "hyper-v", "wsl", "docker",
        "loopback", "tap-", "tun", "tailscale", "zerotier", "clash", "mihomo", "sing-box", "vpn",
        // 2026-12-01 P2-4：企业侧常见的 VPN / 隧道 / 虚拟网卡（补全前它们被当物理网卡，国外网段也能过围栏）
        "wireguard", "wintun", "cisco", "anyconnect", "fortinet", "forticlient",
        "sangfor", "easyconnect", "easytier", "bluetooth", "rndis", "npcap", "hamachi", "openvpn"
    ];

    static NetworkUtils()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public static IReadOnlyList<AdapterAddressInfo> GetActiveIPv4Adapters()
    {
        var list = new List<AdapterAddressInfo>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                var desc = $"{nic.Name} {nic.Description}".ToLowerInvariant();
                var isVirtual = VirtualHints.Any(h => desc.Contains(h));
                var isWireless = nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
                                 || desc.Contains("wi-fi") || desc.Contains("wireless") || desc.Contains("wlan");

                var props = nic.GetIPProperties();
                foreach (var uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    if (IPAddress.IsLoopback(uni.Address)) continue;
                    var bytes = uni.Address.GetAddressBytes();
                    if (bytes[0] == 169 && bytes[1] == 254) continue; // APIPA link-local
                    list.Add(new AdapterAddressInfo(
                        nic.Name,
                        uni.Address.ToString(),
                        uni.IPv4Mask?.ToString() ?? "255.255.255.0",
                        nic.NetworkInterfaceType,
                        isWireless,
                        isVirtual));
                }
            }
        }
        catch
        {
            // Fallback
        }
        return list;
    }

    private static readonly object _LocalIpLock = new();
    private static HashSet<string>? _localIpCache;
    private static long _localIpCacheTicks;
    private static readonly long LocalIpCacheTtlTicks = TimeSpan.FromSeconds(5).Ticks;

    /// <summary>
    /// 本机全部 IP（回环 + 各网卡 IPv4 + 主机名解析结果）。结果缓存 5 秒：
    /// 原来每个请求都 NetworkInterface.GetAllNetworkInterfaces() + Dns.GetHostAddresses(GetHostName())，
    /// 慢 DNS 环境下一次解析就能拖住监听循环（复审 B-6 / E-2）。
    /// 返回的是副本，调用方可随意持有/修改。
    /// </summary>
    public static HashSet<string> GetLocalIps()
    {
        var now = DateTimeOffset.UtcNow.UtcTicks;
        HashSet<string>? cached;
        lock (_LocalIpLock)
        {
            cached = _localIpCache;
            if (cached is not null && now - Interlocked.Read(ref _localIpCacheTicks) < LocalIpCacheTtlTicks)
                return new HashSet<string>(cached, StringComparer.OrdinalIgnoreCase);
        }

        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "127.0.0.1", "::1" };
        foreach (var nic in GetActiveIPv4Adapters())
            set.Add(nic.Ip);
        try
        {
            foreach (var addr in Dns.GetHostAddresses(Dns.GetHostName()))
                set.Add(addr.ToString());
        }
        catch { }

        lock (_LocalIpLock)
        {
            _localIpCache = set;
            Interlocked.Exchange(ref _localIpCacheTicks, DateTimeOffset.UtcNow.UtcTicks);
        }
        return new HashSet<string>(set, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>网卡变化/配置变更后主动让缓存失效。</summary>
    public static void InvalidateLocalIpCache()
    {
        lock (_LocalIpLock)
        {
            _localIpCache = null;
            Interlocked.Exchange(ref _localIpCacheTicks, 0);
        }
    }

    public static string GetPreferredLanIp(IEnumerable<string>? preferredCidrs = null)
    {
        var adapters = GetActiveIPv4Adapters().Where(a => !a.IsVirtual).ToList();
        if (preferredCidrs is not null)
        {
            var match = adapters.FirstOrDefault(a => IpMatchesCidrs(a.Ip, preferredCidrs));
            if (!string.IsNullOrEmpty(match.Ip)) return match.Ip;
        }
        // 优先有线网卡，其次无线网卡
        var wired = adapters.FirstOrDefault(a => !a.IsWireless);
        if (!string.IsNullOrEmpty(wired.Ip)) return wired.Ip;
        var wifi = adapters.FirstOrDefault();
        if (!string.IsNullOrEmpty(wifi.Ip)) return wifi.Ip;
        return "127.0.0.1";
    }

    /// <summary>
    /// 严格回环判定（仅 127.0.0.0/8 与 ::1），【只给鉴权用】。
    /// 区别于 IsLoopbackOrLocal：后者把「本机任一网卡 IP / 主机名解析结果」也算本机，
    /// 适合判断「这是不是我自己发的广播」，不能用来判定「请求者是库主」。
    /// </summary>
    public static bool IsLoopback(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        var normalized = NormalizeIp(ip);
        if (normalized == "::1") return true;
        if (!IPAddress.TryParse(normalized, out var address)) return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6) return IPAddress.IsLoopback(address);
        var bytes = address.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] == 127;
    }

    public static bool IsLoopbackOrLocal(string? ip, IReadOnlySet<string>? localIps = null)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        var normalized = NormalizeIp(ip);
        if (normalized is "127.0.0.1" or "::1") return true;
        var locals = localIps ?? GetLocalIps();
        return locals.Contains(normalized);
    }

    public static string NormalizeIp(string raw)
    {
        var trimmed = (raw ?? "").Trim();
        if (IPAddress.TryParse(trimmed, out var addr))
        {
            if (addr.IsIPv4MappedToIPv6)
                return addr.MapToIPv4().ToString();
            return addr.ToString();
        }
        return trimmed;
    }

    public static bool TryParseCidr(string raw, out IPAddress network, out int prefixLength)
    {
        network = IPAddress.None;
        prefixLength = 0;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var text = raw.Trim();
        var slash = text.IndexOf('/');
        if (slash < 0)
        {
            if (!IPAddress.TryParse(text, out var single)) return false;
            if (single.IsIPv4MappedToIPv6) single = single.MapToIPv4();
            network = single;
            prefixLength = single.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            return true;
        }

        var ipPart = text[..slash].Trim();
        var lenPart = text[(slash + 1)..].Trim();
        if (!IPAddress.TryParse(ipPart, out var baseIp) || !int.TryParse(lenPart, out var len))
            return false;
        if (baseIp.IsIPv4MappedToIPv6) baseIp = baseIp.MapToIPv4();
        var maxBits = baseIp.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (len < 0 || len > maxBits) return false;
        network = MaskAddress(baseIp, len);
        prefixLength = len;
        return true;
    }

    public static bool IpMatchesCidrs(string? ipText, IEnumerable<string>? cidrs)
    {
        if (string.IsNullOrWhiteSpace(ipText) || cidrs is null) return false;
        if (!IPAddress.TryParse(NormalizeIp(ipText), out var addr)) return false;
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();

        foreach (var cidr in cidrs)
        {
            if (!TryParseCidr(cidr, out var net, out var prefix)) continue;
            if (net.AddressFamily != addr.AddressFamily) continue;
            if (MaskAddress(addr, prefix).Equals(net)) return true;
        }
        return false;
    }

    public static (List<string> Cidrs, string? Error) ParseCidrInput(string? raw)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(raw)) return (list, null);
        var normalized = raw.Replace('，', ',').Replace(';', ',').Replace('；', ',').Replace(' ', ',');
        foreach (var part in normalized.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!TryParseCidr(part, out var net, out var len))
                return ([], $"“{part}” 不是合法的 IP 或网段（示例：10.0.0.0/16 或 10.0.0.23）");
            list.Add($"{net}/{len}");
        }
        return (list, null);
    }

    /// <summary>判断是否为典型家用路由或手机个人热点网段（如 192.168.x.x、172.20.10.x）</summary>
    public static bool IsTypicalHomeOrHotspotIp(string ip)
    {
        return IpMatchesCidrs(ip, ["192.168.0.0/16", "172.20.10.0/28"]);
    }

    private static IPAddress MaskAddress(IPAddress address, int prefixLength)
    {
        var bytes = address.GetAddressBytes();
        if (bytes.Length == 4)
        {
            uint val = BinaryPrimitives.ReadUInt32BigEndian(bytes);
            uint mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
            Span<byte> outBytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(outBytes, val & mask);
            return new IPAddress(outBytes);
        }
        int fullBytes = prefixLength / 8;
        int remBits = prefixLength % 8;
        for (int i = fullBytes; i < bytes.Length; i++)
        {
            if (i == fullBytes && remBits > 0)
                bytes[i] &= (byte)(0xFF << (8 - remBits));
            else
                bytes[i] = 0;
        }
        return new IPAddress(bytes);
    }

    /// <summary>UTF-8 优先、失败退回 GBK 解码 URL 参数（兼容 Windows Git Bash curl 中文）</summary>
    public static Dictionary<string, string> ParseQueryCompat(string? rawQuery)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(rawQuery)) return dict;
        var q = rawQuery.TrimStart('?');
        foreach (var pair in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            var rawKey = eq >= 0 ? pair[..eq] : pair;
            var rawVal = eq >= 0 ? pair[(eq + 1)..] : "";
            var key = DecodeUrlBytesCompat(rawKey);
            if (!dict.ContainsKey(key))
                dict[key] = DecodeUrlBytesCompat(rawVal);
        }
        return dict;
    }

    public static string DecodeUrlBytesCompat(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return "";
        var plusReplaced = raw.Replace('+', ' ');
        var bytes = PercentDecodeToBytes(plusReplaced);
        var utf8Strict = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        try
        {
            return utf8Strict.GetString(bytes);
        }
        catch
        {
            try
            {
                return Encoding.GetEncoding("GBK").GetString(bytes);
            }
            catch
            {
                return Encoding.UTF8.GetString(bytes);
            }
        }
    }

    private static byte[] PercentDecodeToBytes(string input)
    {
        using var ms = new MemoryStream(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] == '%' && i + 2 < input.Length
                && TryHex(input[i + 1], out int hi)
                && TryHex(input[i + 2], out int lo))
            {
                ms.WriteByte((byte)((hi << 4) | lo));
                i += 2;
            }
            else if (input[i] <= 0x7F)
            {
                ms.WriteByte((byte)input[i]);
            }
            else
            {
                var utf8 = Encoding.UTF8.GetBytes(new[] { input[i] });
                ms.Write(utf8, 0, utf8.Length);
            }
        }
        return ms.ToArray();
    }

    private static bool TryHex(char c, out int val)
    {
        if (c is >= '0' and <= '9') { val = c - '0'; return true; }
        if (c is >= 'a' and <= 'f') { val = c - 'a' + 10; return true; }
        if (c is >= 'A' and <= 'F') { val = c - 'A' + 10; return true; }
        val = 0;
        return false;
    }

    public static int PickAvailablePort(int preferred, params int[] skipPorts)
    {
        var skip = new HashSet<int>(skipPorts);
        for (int port = preferred; port < preferred + 100; port++)
        {
            if (skip.Contains(port)) continue;
            try
            {
                using var listener = new TcpListener(IPAddress.Any, port);
                listener.Start();
                listener.Stop();
                return port;
            }
            catch (SocketException)
            {
                continue;
            }
        }
        return preferred;
    }

    /// <summary>创建直连内网的 HttpClient，显式禁用系统 HTTP 代理（防止 Clash/VPN 代理将 10.x 内网流量劫持报 502）</summary>
    /// <param name="pinnedCertSha256">
    /// 可选：中心证书的 SHA-256 指纹。院内部署使用自签名证书，公共 CA 无法校验，
    /// 因此改为「证书指纹必须完全一致」的固定信任（pinning），比忽略校验安全得多。
    /// 传空表示沿用系统默认的证书链校验。
    /// </param>
    /// <param name="pinScopePolicy">
    /// 可选：决定「哪些请求必须精确命中指纹」。
    /// 第四轮复审 #2 的坑：同一个 HttpClient 既连登记中心、又连同事的库和备用中心。
    /// 若全局套中心指纹，同事库换成另一张（哪怕已被 Windows 信任）证书就会被误杀，
    /// 跨库联合检索直接失效。所以默认只做「指纹或系统信任」，不排他。
    /// 传入 policy 后，policy 返回 true 的地址（中心）【只认指纹】：系统信任链再好、指纹不对也拒（复审 A-5：
    /// 企业 TLS 解密网关 / 误装根证书签出的「中心证书」不能再 MITM 中心）；其它主机保持原逻辑。
    /// 注意：TLS 回调里只能拿到目标主机名（SslStream.TargetHostName），拿不到端口，
    /// 所以传给 policy 的是 https://{host}/（端口 443），请按 Host 匹配。
    /// </param>
    public static HttpClient CreateIntranetHttpClient(
        TimeSpan timeout,
        int maxConnectionsPerServer = 16,
        bool allowAutoRedirect = true,
        string? pinnedCertSha256 = null,
        Func<Uri, bool>? pinScopePolicy = null)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            Proxy = null,
            MaxConnectionsPerServer = maxConnectionsPerServer,
            AllowAutoRedirect = allowAutoRedirect,
            UseCookies = false
        };

        var expected = NormalizeThumbprint(pinnedCertSha256);
        if (!string.IsNullOrEmpty(expected))
            handler.SslOptions.RemoteCertificateValidationCallback = CreatePinnedCertificateCallback(expected, pinScopePolicy);

        return new HttpClient(handler) { Timeout = timeout };
    }

    /// <summary>构造「指纹固定」校验回调。独立出来便于测试直接调用委托（不必真的做 TLS 握手）。</summary>
    public static System.Net.Security.RemoteCertificateValidationCallback CreatePinnedCertificateCallback(
        string? pinnedCertSha256,
        Func<Uri, bool>? pinScopePolicy)
    {
        var expected = NormalizeThumbprint(pinnedCertSha256);
        return (sender, cert, chain, errors) =>
        {
            if (cert is null) return false;
            // 指纹一致：放行（自签名中心）
            var thumb = NormalizeThumbprint(Convert.ToHexString(
                cert.GetCertHash(System.Security.Cryptography.HashAlgorithmName.SHA256)));
            if (thumb == expected) return true;

            // policy 判定为中心地址：只认指纹，系统信任链不算数。
            // P2-9：policy 生效范围内拿不到目标 Uri（SslStream 未暴露主机名的异常场景）时 fail-closed 拒绝——
            // 旧逻辑这里会静默落到下面的「系统信任链」分支，等于固定策略在它应该最严的地方反而最松。
            if (pinScopePolicy is not null)
            {
                var uri = TryGetTlsTargetUri(sender);
                if (uri is null) return false;
                if (pinScopePolicy.Invoke(uri)) return false;
            }

            // 其它主机（同事库/备用中心用别的证书）：指纹不一致但系统信任链本身没问题 → 交给系统判断，
            // 避免「一个中心指纹杀掉全部跨库访问」。
            return errors == System.Net.Security.SslPolicyErrors.None;
        };
    }

    private static Uri? TryGetTlsTargetUri(object? sender)
    {
        try
        {
            if (sender is Uri u) return u; // 测试直接传 Uri
            if (sender is System.Net.Security.SslStream s && !string.IsNullOrWhiteSpace(s.TargetHostName))
            {
                var host = s.TargetHostName;
                if (IPAddress.TryParse(host.Trim('[', ']'), out var addr) && addr.AddressFamily == AddressFamily.InterNetworkV6)
                    host = $"[{addr}]";
                return new Uri($"https://{host}/");
            }
        }
        catch { }
        return null;
    }

    /// <summary>把证书指纹规整成「小写、无分隔符」，便于比对。</summary>
    public static string NormalizeThumbprint(string? value)
        => (value ?? "").Replace(":", "").Replace(" ", "").Replace("-", "").Trim().ToLowerInvariant();
}
