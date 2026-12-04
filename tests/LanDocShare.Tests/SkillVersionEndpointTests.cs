// AI Skill 版本查询端点 GET /api/v2/hub/skill/version：**不要求身份**（还没 bind 的人也要能查）、只过内网围栏，
// 给 skill 端每次运行静默核对「中心下发的最新 skill 是什么版本」用。
//
// 覆盖：
//   · 不带任何身份（无令牌、回环 IP）→ 200，ok / service / appVersion / skillVersion / skillDigest / skillDownloadPath
//     契约字段齐全、且不多出别的字段；带一个无效令牌也照样 200（这个端点不走 ResolveSkillIdentity）；
//   · skillVersion / skillDigest 与 BuildClientSkillZip（即 /skill.zip）里 lan-lib-search/scripts/query.py 条目同源——
//     在测试里**独立实现一遍**归一化 + SHA-256 来比对（不调用被测代码的归一化函数）；
//     不拿磁盘上的 skill/lan-lib-search/scripts/query.py 做断言（它可能正被同时修改，且不一定是端点读的那一份）；
//   · 已知向量：BOM + CRLF + 孤立 \r + 中文 / 箭头 → 73ca00d0…4990；同一内容改成纯 LF，摘要相同；
//     版本号用多行正则 ^SKILL_VERSION\s*=\s*"([^"]+)" 解析，取不到为空串。
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Xunit;

namespace LanDocShare.Tests;

public sealed class SkillVersionEndpointTests : IDisposable
{
    /// <summary>契约里给定的已知向量摘要（Python 端按同一归一化规则算出来也是这个值）。</summary>
    private const string KnownVectorDigest = "73ca00d026cf718bdaab923a578b38397d507e3d3993c498675c0bd26e414990";
    private static readonly string[] ContractFields =
        ["ok", "service", "appVersion", "skillVersion", "skillDigest", "skillDownloadPath"];

    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_skillver_{Guid.NewGuid():N}");

    public SkillVersionEndpointTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    private static WorkspaceConfig Cfg() => new()
    {
        OwnerName = "超管甲",
        Department = "示例所",
        EnableLanDiscovery = false,
        RegistryUrl = "",
        Fence = new IntranetFenceConfig { EnforceIntranetOnly = false, AllowedIntranetCidrs = ["10.91.0.0/16"], DeniedCidrs = [] }
    };

    /// <summary>与 Batch2HubSkillTests 相同的写法：BuildHubApp 起在 127.0.0.1 随机端口，HttpClient 不走代理、不跟随重定向。</summary>
    private sealed class HubHarness : IAsyncDisposable
    {
        public WebApplication App { get; private set; } = null!;
        public HttpClient Http { get; private set; } = null!;

        public static async Task<HubHarness> StartAsync(string root)
        {
            Directory.CreateDirectory(root);
            var h = new HubHarness();
            var identity = NodeIdentityStore.LoadOrCreate(Path.Combine(root, "hub_id"));
            var store = new RegistryHubStore(Path.Combine(root, "hub"), identity, () => Cfg()) { SelfOwnerName = "超管甲" };
            store.EnsureBootstrapAdmin("超管甲", "示例所", "10.91.250.9", identity);
            h.App = RegistryHubServerHost.BuildHubApp(store, () => Cfg(), 0);
            await h.App.StartAsync();
            var port = new Uri(h.App.Urls.First()).Port;
            h.Http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}")
            };
            return h;
        }

        public async ValueTask DisposeAsync()
        {
            try { Http.Dispose(); } catch { }
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
        }
    }

    // ---------------------------------------------------------------- 测试侧独立的归一化 / 摘要实现
    // 故意换一套写法（StreamReader 解码 + 吃 BOM、手写循环换行归一化、BitConverter 出 hex），不调用被测代码里的任何函数。

    private static string NormalizeIndependently(byte[] bytes)
    {
        string text;
        using (var ms = new MemoryStream(bytes))
        using (var reader = new StreamReader(ms, new UTF8Encoding(false, false), detectEncodingFromByteOrderMarks: true))
            text = reader.ReadToEnd();                                   // ReadToEnd 原样保留 \r\n
        var sb = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '\r')
            {
                if (i + 1 < text.Length && text[i + 1] == '\n') i++;    // \r\n → \n
                sb.Append('\n');                                          // 孤立 \r → \n
                continue;
            }
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static string Sha256LowerIndependently(string text) =>
        BitConverter.ToString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).Replace("-", "").ToLowerInvariant();

    private static (string Version, string Digest) FingerprintIndependently(byte[] bytes)
    {
        var text = NormalizeIndependently(bytes);
        var m = Regex.Match(text, "^SKILL_VERSION\\s*=\\s*\"([^\"]+)\"", RegexOptions.Multiline);
        return (m.Success ? m.Groups[1].Value : "", Sha256LowerIndependently(text));
    }

    private static byte[] KnownVector(bool crlf, bool withBom = true) =>
        (withBom ? new byte[] { 0xEF, 0xBB, 0xBF } : Array.Empty<byte>())
        .Concat(Encoding.UTF8.GetBytes(crlf
            ? "SKILL_VERSION = \"3.3\"\r\n# 中文\rprint(\"→\")\r\n\r\nx = 1\r"
            : "SKILL_VERSION = \"3.3\"\n# 中文\nprint(\"→\")\n\nx = 1\n"))
        .ToArray();

    // ---------------------------------------------------------------- 端点契约

    [Fact]
    public async Task Version_Endpoint_Without_Identity_Returns_200_And_Contract_Fields()
    {
        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "anon"));

        // 不带任何身份：无 X-LanDoc-Skill-Token、来源是回环 IP（没有登记成任何账号）
        var resp = await hub.Http.GetAsync("/api/v2/hub/skill/version");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var root = doc.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.Equal(ContractFields.OrderBy(n => n, StringComparer.Ordinal),
            root.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal));
        Assert.True(root.GetProperty("ok").GetBoolean());
        Assert.Equal("landoc-registry", root.GetProperty("service").GetString());
        Assert.Equal("/skill.zip", root.GetProperty("skillDownloadPath").GetString());
        var appVersion = root.GetProperty("appVersion").GetString();
        Assert.False(string.IsNullOrEmpty(appVersion));
        Assert.Equal(AppConstants.Version, appVersion);
        foreach (var name in new[] { "skillVersion", "skillDigest" })
            Assert.Equal(JsonValueKind.String, root.GetProperty(name).ValueKind);

        // 这个端点不解析身份：带一个无效令牌也照样 200（不会像 whoami 那样 401）
        var withBadToken = new HttpRequestMessage(HttpMethod.Get, "/api/v2/hub/skill/version");
        withBadToken.Headers.Add("X-LanDoc-Skill-Token", new string('0', 64));
        var badResp = await hub.Http.SendAsync(withBadToken);
        Assert.Equal(HttpStatusCode.OK, badResp.StatusCode);
        Assert.Contains("\"ok\":true", await badResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Version_Endpoint_Matches_Query_Py_Inside_Client_Skill_Zip()
    {
        // /skill.zip 下发的那一份（BuildClientSkillZip 与端点共用同一套读取逻辑）
        var zipBytes = RegistryHubServerHost.BuildClientSkillZip("https://10.0.0.10:8769", null);
        using var archive = new ZipArchive(new MemoryStream(zipBytes));
        var entry = archive.GetEntry("lan-lib-search/scripts/query.py");
        Assert.NotNull(entry);
        using var es = entry.Open();
        using var buf = new MemoryStream();
        es.CopyTo(buf);
        var queryPy = buf.ToArray();
        Assert.NotEmpty(queryPy);

        // 测试侧独立算出期望值
        var (expectedVersion, expectedDigest) = FingerprintIndependently(queryPy);
        Assert.False(string.IsNullOrEmpty(expectedVersion));            // 模板里必须有 SKILL_VERSION = "x.y"
        Assert.Matches("^[0-9a-f]{64}$", expectedDigest);

        await using var hub = await HubHarness.StartAsync(Path.Combine(_root, "zip_same_source"));
        var resp = await hub.Http.GetAsync("/api/v2/hub/skill/version");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        Assert.Equal(expectedVersion, doc.RootElement.GetProperty("skillVersion").GetString());
        Assert.Equal(expectedDigest, doc.RootElement.GetProperty("skillDigest").GetString());
    }

    // ---------------------------------------------------------------- 下发包里不该有的东西

    [Fact]
    public void Skill_Zip_Never_Ships_Tests_Pycache_Or_Pytest_Cache()
    {
        using var archive = new ZipArchive(new MemoryStream(RegistryHubServerHost.BuildClientSkillZip("https://10.0.0.10:8769", null)));
        var names = archive.Entries.Select(e => e.FullName).ToList();
        Assert.Contains("lan-lib-search/scripts/query.py", names);
        Assert.Contains("lan-lib-search/SKILL.md", names);
        Assert.Contains("lan-lib-search/scripts/config.json", names);
        Assert.DoesNotContain(names, n => n.Split('/').Any(seg =>
            seg.Equals("tests", StringComparison.OrdinalIgnoreCase) ||
            seg.Equals("__pycache__", StringComparison.OrdinalIgnoreCase) ||
            seg.Equals(".pytest_cache", StringComparison.OrdinalIgnoreCase)));
    }

    [Theory]
    [InlineData("scripts/query.py", true)]
    [InlineData("SKILL.md", true)]
    [InlineData("tests/test_query.py", false)]                 // Python 单测
    [InlineData("tests/sub/x.py", false)]
    [InlineData("scripts/__pycache__/query.cpython-312.pyc", false)]
    [InlineData("__pycache__/x.pyc", false)]
    [InlineData(".pytest_cache/README.md", false)]             // 在 skill 目录里跑 pytest 留下的缓存
    [InlineData(".pytest_cache/v/cache/nodeids", false)]
    [InlineData("scripts/.pytest_cache/x", false)]
    [InlineData("mytests/x.py", true)]                         // 只认顶层目录名 tests，不做子串误伤
    [InlineData("", false)]
    [InlineData("/abs/x.py", false)]
    public void Shipped_Path_Filter_Matches_Both_Embedded_And_Disk_Fallback(string rel, bool expected) =>
        Assert.Equal(expected, RegistryHubServerHost.IsShippedSkillTemplatePath(rel));

    // ---------------------------------------------------------------- 归一化 + 摘要：已知向量

    [Fact]
    public void Known_Vector_Crlf_And_Lf_Variants_Produce_The_Same_Digest()
    {
        var crlf = KnownVector(crlf: true);
        var lf = KnownVector(crlf: false);
        // 向量字节数：BOM 3 + 文本 54 = 57，防止测试数据抄错
        Assert.Equal(57, crlf.Length);

        // 测试侧独立实现先对上契约给的值（向量本身没抄错）
        Assert.Equal(KnownVectorDigest, Sha256LowerIndependently(NormalizeIndependently(crlf)));
        Assert.Equal(KnownVectorDigest, Sha256LowerIndependently(NormalizeIndependently(lf)));

        // 被测实现
        Assert.Equal(KnownVectorDigest, RegistryHubServerHost.SkillDigestOf(crlf));
        Assert.Equal(KnownVectorDigest, RegistryHubServerHost.SkillDigestOf(lf));
        Assert.Equal(KnownVectorDigest, RegistryHubServerHost.SkillDigestOf(KnownVector(crlf: true, withBom: false)));
        Assert.Equal(("3.3", KnownVectorDigest), RegistryHubServerHost.SkillFingerprintOf(crlf));
        Assert.Equal(("3.3", KnownVectorDigest), RegistryHubServerHost.SkillFingerprintOf(lf));
    }

    [Fact]
    public void Normalize_Strips_One_Leading_Bom_And_Unifies_Newlines()
    {
        Assert.Equal("SKILL_VERSION = \"3.3\"\n# 中文\nprint(\"→\")\n\nx = 1\n",
            RegistryHubServerHost.NormalizeSkillTextForDigest(KnownVector(crlf: true)));
        // 只去开头一个 BOM；中间的 U+FEFF 原样保留
        Assert.Equal("a\ufeffb", RegistryHubServerHost.NormalizeSkillTextForDigest(Encoding.UTF8.GetBytes("\ufeffa\ufeffb")));
        // 非法 UTF-8 字节按 U+FFFD 替换，不抛异常
        Assert.Equal("\ufffda", RegistryHubServerHost.NormalizeSkillTextForDigest([0xFF, (byte)'a']));
        Assert.Empty(RegistryHubServerHost.NormalizeSkillTextForDigest([]));
    }

    [Theory]
    [InlineData("SKILL_VERSION = \"3.2\"\n", "3.2")]                      // 常规
    [InlineData("# 注释\n\nSKILL_VERSION   =   \"3.10\"\nx = 1\n", "3.10")] // 允许等号两侧空白
    [InlineData("# SKILL_VERSION = \"0.0\"\nSKILL_VERSION = \"3.9\"\n", "3.9")] // 多行：行首才算，注释里的不算
    [InlineData("  SKILL_VERSION = \"3.9\"\n", "")]                        // 行首有空格 → 不匹配
    [InlineData("skill_version = \"3.9\"\n", "")]                          // 大小写敏感
    [InlineData("print(\"SKILL_VERSION\")\n", "")]                         // 根本没有赋值
    public void Version_Regex_Is_Multiline_And_Anchored(string text, string expectedVersion)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        Assert.Equal(expectedVersion, RegistryHubServerHost.SkillFingerprintOf(bytes).Version);
        Assert.Equal(expectedVersion, FingerprintIndependently(bytes).Version);
    }
}
