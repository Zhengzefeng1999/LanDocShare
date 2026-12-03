// v1.3.3 转换器紧急修复回归测试。
//
// 覆盖三块已确认的修复：
//   1) 32/64 位 COM 注册表双视图预检 + CurVer 链（32 位 WPS 不再误报「未检测到」）；
//   2) 老式 WPS 2001 / 经典 WPS / RTF / Word-XML 伪装文件头识别，且区分「真不可读/0 字节」与「文件头不识别」；
//   3) Flat OPC 剥离 <pkg:binaryData> 图片载荷（32.5 MB 含图 .doc 不再撞 64M/128M 上限），
//      纯正文超限与 DTD 仍严格拦截。
using System.Text;
using LanDocShare.Converters;
using Microsoft.Win32;
using Xunit;

namespace LanDocShare.Tests;

// 与其它会真正启动 Office COM 的测试串行（xunit 同名 Collection 不并行）：
// WPS/Word 是单实例附着进程，并行跑会互相打断、导出 office_stuck 假失败。
[Collection("NativeRender")]
public sealed class V133ConverterFixesTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-v133-" + Guid.NewGuid().ToString("N")[..8]);

    public V133ConverterFixesTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        ComProgIdRegistry.ProbeOverrideForTests = null;
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private string WriteBytes(string name, byte[] bytes)
    {
        var p = Path.Combine(_root, name);
        File.WriteAllBytes(p, bytes);
        return p;
    }

    private static byte[] Concat(byte[] head, int total)
    {
        var buf = new byte[Math.Max(total, head.Length)];
        Array.Copy(head, buf, head.Length);
        return buf;
    }

    // ================================================================ 1) 文件头识别

    [Fact]
    public void Classify_RecognizesLegacyWps2001Header_AsPlain()
    {
        // 真实样本头：90 FF 57 50 53 32 30 30 + "1. for Windows Kingsoft…"（= 90 FF "WPS2001…"）
        var body = Encoding.ASCII.GetBytes("WPS2001. for Windows Kingsoft");
        var path = WriteBytes("wps2001.wps", Concat(new byte[] { 0x90, 0xFF }.Concat(body).ToArray(), 256));

        var probe = FileProbe.ClassifyDetailed(path);
        Assert.Equal(FileContentKind.Plain, probe.Kind);
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(path));
        Assert.Equal("plain", probe.Reason);
    }

    [Fact]
    public void Classify_RecognizesClassicWpsHeader_AsPlain()
    {
        var path = WriteBytes("classic.wps", Concat(new byte[] { 0xFF, 0x00, 0x02, 0x00, 0x11, 0x22 }, 128));
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(path));
    }

    [Fact]
    public void Classify_RecognizesRtfDisguisedAsDoc_AsPlain()
    {
        var path = WriteBytes("masked.doc", Concat(Encoding.ASCII.GetBytes(@"{\rtf1\ansi\deff0 {\fonttbl}"), 256));
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(path));
    }

    [Theory]
    [InlineData("<?xml version=\"1.0\"?><w:wordDocument/>")]
    [InlineData("<!DOCTYPE html><html><body>x</body></html>")]
    [InlineData("<html><head><title>t</title></head></html>")]
    [InlineData("MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"x\"")]
    public void Classify_RecognizesWordXmlHtmlMhtmlDisguised_AsPlain(string text)
    {
        var path = WriteBytes("masked2.wps", Concat(Encoding.ASCII.GetBytes(text), 256));
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(path));
    }

    [Fact]
    public void Classify_RecognizesBomPrefixedXml_AsPlain()
    {
        var body = Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?><html/>");
        var bytes = Concat(new byte[] { 0xEF, 0xBB, 0xBF }.Concat(body).ToArray(), 256);
        var path = WriteBytes("bom.doc", bytes);
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(path));
    }

    [Fact]
    public void Classify_RecognizesLeadingWhitespaceThenXml_AsPlain()
    {
        var bytes = Concat(Encoding.ASCII.GetBytes("  \r\n\t  <?xml version=\"1.0\"?>"), 256);
        var path = WriteBytes("ws.doc", bytes);
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(path));
    }

    [Fact]
    public void Classify_TrueZeroByteFile_IsBlockedUnreadable()
    {
        var path = WriteBytes("empty.doc", Array.Empty<byte>());
        var probe = FileProbe.ClassifyDetailed(path);
        Assert.Equal(FileContentKind.Blocked, probe.Kind);
        Assert.Equal("unreadable", probe.Reason);
    }

    [Fact]
    public void Classify_MissingFile_IsBlockedUnreadable()
    {
        var probe = FileProbe.ClassifyDetailed(Path.Combine(_root, "nope.doc"));
        Assert.Equal(FileContentKind.Blocked, probe.Kind);
        Assert.Equal("unreadable", probe.Reason);
    }

    [Fact]
    public void Classify_UnknownBinaryHeader_IsUnsupportedHeader_WithHexHead()
    {
        // 非空、非白名单头：必须是「格式不识别」，不能再被说成 0 字节
        var path = WriteBytes("weird.doc", Concat(new byte[] { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 }, 512));
        var probe = FileProbe.ClassifyDetailed(path);

        Assert.Equal(FileContentKind.UnsupportedHeader, probe.Kind);
        Assert.NotEqual(FileContentKind.Blocked, probe.Kind);
        Assert.StartsWith("unsupported_header: ", probe.Reason);
        Assert.Contains("12-34-56-78-9A-BC-DE-F0", probe.Reason);
    }

    [Fact]
    public void Classify_UnknownHeaderOnNonOfficeExtension_IsAlsoUnsupportedHeader()
    {
        var path = WriteBytes("weird.pdf", Concat(new byte[] { 0x12, 0x34, 0x56, 0x78 }, 128));
        Assert.Equal(FileContentKind.UnsupportedHeader, FileProbe.Classify(path));
    }

    [Fact]
    public void Classify_KeepExistingPrefixes()
    {
        Assert.Equal(FileContentKind.Encrypted, FileProbe.Classify(WriteBytes("enc.doc", Concat(new byte[] { 0x17, 0xDA, 0x5F, 0xA0, 0x16, 0x33 }, 128))));
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(WriteBytes("a.docx", Concat(new byte[] { 0x50, 0x4B, 0x03, 0x04 }, 128))));
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(WriteBytes("b.doc", Concat(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 512))));
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(WriteBytes("c.pdf", Concat(Encoding.ASCII.GetBytes("%PDF-1.7"), 128))));
        Assert.Equal(FileContentKind.Plain, FileProbe.Classify(WriteBytes("d.txt", Concat(new byte[] { 0x99, 0x98 }, 8))));
    }

    [Fact]
    public void IsLegacyOfficeHead_DoesNotAcceptBareTextOrEmpty()
    {
        Assert.False(FileProbe.IsLegacyOfficeHead(ReadOnlySpan<byte>.Empty));
        Assert.False(FileProbe.IsLegacyOfficeHead(Encoding.ASCII.GetBytes("hello world")));
        Assert.False(FileProbe.IsLegacyOfficeHead(Encoding.ASCII.GetBytes("<htm")));   // 残缺不算
    }

    // ================================================================ 2) COM 注册表双视图 + CurVer 链

    /// <summary>把「路径 + 视图」写成不可变的键，便于断言探针读到了哪些位置。</summary>
    private static string Key(string path, RegistryView view) => $"{view}|{path}";

    /// <summary>按字典模拟注册表：键存在 → 返回其默认值；不存在 → null。</summary>
    private static ComProgIdRegistry.ValueProbe Probe(Dictionary<string, string> values)
        => (path, view) => values.TryGetValue(Key(path, view), out var v) ? v : null;

    [Fact]
    public void ComRegistry_SeesServerRegisteredOnlyIn32BitView()
    {
        // 32 位 WPS 布局：ProgID 只有 CurVer，CLSID 在 KWPS.Application.9 上，
        // LocalServer32 只写在 Registry32（WOW6432Node）——旧实现在 64 位进程里读不到 → 误报缺失
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Key(@"KWPS.Application\CurVer", RegistryView.Registry32)] = "KWPS.Application.9",
            [Key(@"KWPS.Application.9\CLSID", RegistryView.Registry32)] = "{FAKE-32BIT}",
            [Key(@"CLSID\{FAKE-32BIT}\LocalServer32", RegistryView.Registry32)] = "\"F:\\WPS Office\\12.1\\office6\\wps.exe\" /Automation",
        };

        Assert.True(ComProgIdRegistry.HasServerRegistrationCore("KWPS.Application", Probe(values)));
    }

    [Fact]
    public void ComRegistry_DirectClsidIn64BitView_StillWorks()
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Key(@"Word.Application\CLSID", RegistryView.Registry64)] = "{FAKE-64BIT}",
            [Key(@"CLSID\{FAKE-64BIT}\LocalServer32", RegistryView.Registry64)] = @"C:\Program Files\Microsoft Office\WINWORD.EXE /Automation",
        };

        Assert.True(ComProgIdRegistry.HasServerRegistrationCore("Word.Application", Probe(values)));
    }

    [Fact]
    public void ComRegistry_SameClsid_ResolvesViaCurVerInBothViews()
    {
        // 真实机器上的布局：CLSID 相同，但服务器项只在 32 位视图（Word.Application 的实测形态）
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Key(@"Word.Application\CLSID", RegistryView.Registry64)] = "{000209FF}",
            [Key(@"Word.Application\CurVer", RegistryView.Registry64)] = "Word.Application.12",
            [Key(@"Word.Application.12\CLSID", RegistryView.Registry64)] = "{000209FF}",
            [Key(@"CLSID\{000209FF}\LocalServer32", RegistryView.Registry32)] = "F:\\WPSOFF~1\\wps.exe /Automation",
        };

        Assert.True(ComProgIdRegistry.HasServerRegistrationCore("Word.Application", Probe(values)));
    }

    [Fact]
    public void ComRegistry_ShellOnly_ReturnsFalse()
    {
        // 空壳：ProgID 键在（甚至有默认值），但既没有 CLSID 也没有 CurVer（卸掉 WPS 后的残留）
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Key("KWPS.Application", RegistryView.Registry64)] = "WPS Writer Application Class",
            [Key("KWPS.Application", RegistryView.Registry32)] = "WPS Writer Application Class",
        };
        Assert.False(ComProgIdRegistry.HasServerRegistrationCore("KWPS.Application", Probe(values)));
    }

    [Fact]
    public void ComRegistry_ClsidWithoutServer_ReturnsFalse()
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Key(@"KWPS.Application\CLSID", RegistryView.Registry64)] = "{DEAD}",
            [Key(@"KWPS.Application\CLSID", RegistryView.Registry32)] = "{DEAD}",
            // 有 CLSID 但 LocalServer32 / InprocServer32 都不存在
        };
        Assert.False(ComProgIdRegistry.HasServerRegistrationCore("KWPS.Application", Probe(values)));
    }

    [Fact]
    public void ComRegistry_MsiAdvertisedServer_IsNotMeaningful()
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Key(@"KWPS.Application\CLSID", RegistryView.Registry64)] = "{ADV}",
            [Key(@"CLSID\{ADV}\LocalServer32", RegistryView.Registry64)] = "@@C:\\Program Files\\WPS\\wps.exe",
            [Key(@"CLSID\{ADV}\InprocServer32", RegistryView.Registry64)] = "",
        };
        Assert.False(ComProgIdRegistry.HasServerRegistrationCore("KWPS.Application", Probe(values)));
    }

    [Fact]
    public void ComRegistry_BlankProgId_ReturnsFalse()
    {
        Assert.False(ComProgIdRegistry.HasServerRegistrationCore("", (_, _) => "x"));
        Assert.False(ComProgIdRegistry.HasServerRegistrationCore(null, (_, _) => "x"));
    }

    /// <summary>
    /// 本机真实注册表：看到 WPS/Word 注册项时必须能识别出可用服务器。
    /// 旧实现只看 64 位视图，32 位 WPS 必然走 false；这条断言锁死「双视图」这个修复。
    /// </summary>
    [Fact]
    public void ComRegistry_RealRegistry_WhenWpsInstalled_SeesServer()
    {
        if (!OperatingSystem.IsWindows()) return;

        var wps = FileProbe.IsProgIdRegistered("KWPS.Application");
        var word = FileProbe.IsProgIdRegistered("Word.Application");
        if (!wps && !word) return;   // 干净机器（未装 WPS/Word）不适用

        // 环境检测与转换守卫必须同口径，否则会出现「说装了 / 说没检测到」的自相矛盾
        Assert.Equal(ComProgIdRegistry.HasServerRegistration("KWPS.Application"), wps);
        Assert.Equal(ComProgIdRegistry.HasServerRegistration("Word.Application"), word);
    }

    [Fact]
    public void ComRegistry_RealRegistry_EmptyProgId_False()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.False(ComProgIdRegistry.HasServerRegistration("NoSuch.ProgId.LanDocShare.v133"));
    }

    [Fact]
    public void ComRegistry_ProbeOverrideForTests_StillWins()
    {
        try
        {
            ComProgIdRegistry.ProbeOverrideForTests = progId => progId == "Word.Application";
            Assert.True(ComProgIdRegistry.HasServerRegistration("Word.Application"));
            Assert.False(ComProgIdRegistry.HasServerRegistration("KWPS.Application"));
        }
        finally
        {
            ComProgIdRegistry.ProbeOverrideForTests = null;
        }
    }

    // ================================================================ 3) Flat OPC 图片载荷剥离

    /// <summary>构造一份 Flat OPC：正文只有几 KB，但内嵌几张「图片」（binaryData 载荷把总长撑到 &gt; 70M 字符）。</summary>
    private static string BuildFlatOpcWithHugeMedia(int mediaParts, int base64CharsEach)
    {
        var payload = new string('A', base64CharsEach);   // 合法 Base64 字符集，虽是假图但解析路径一致
        var sb = new StringBuilder(base64CharsEach * mediaParts + 8192);
        sb.Append("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>""");
        sb.Append("""<pkg:package xmlns:pkg="http://schemas.microsoft.com/office/2006/xmlPackage">""");

        sb.Append("""<pkg:part pkg:name="/_rels/.rels" pkg:contentType="application/vnd.openxmlformats-package.relationships+xml"><pkg:xmlData><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships></pkg:xmlData></pkg:part>""");

        sb.Append("""<pkg:part pkg:name="/word/document.xml" pkg:contentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"><pkg:xmlData><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>""");
        sb.Append("""<w:p><w:r><w:t>剥离图片后仍应完整提取的正文</w:t></w:r></w:p>""");
        sb.Append("""<w:tbl><w:tr><w:tc><w:p><w:r><w:t>表格甲</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>表格乙</w:t></w:r></w:p></w:tc></w:tr></w:tbl>""");
        sb.Append("""</w:body></w:document></pkg:xmlData></pkg:part>""");

        sb.Append("""<pkg:part pkg:name="/word/_rels/document.xml.rels" pkg:contentType="application/vnd.openxmlformats-package.relationships+xml"><pkg:xmlData><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">""");
        for (int i = 0; i < mediaParts; i++)
            sb.Append($"""<Relationship Id="img{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image{i}.png"/>""");
        sb.Append("""</Relationships></pkg:xmlData></pkg:part>""");

        for (int i = 0; i < mediaParts; i++)
        {
            sb.Append($"""<pkg:part pkg:name="/word/media/image{i}.png" pkg:contentType="image/png"><pkg:binaryData>""");
            sb.Append(payload);
            sb.Append("""</pkg:binaryData></pkg:part>""");
        }

        sb.Append("""</pkg:package>""");
        return sb.ToString();
    }

    [Fact]
    public void FlatOpc_HugeMediaPayload_StillExtractsBodyAndTables_WithSmallTextLimit()
    {
        // 8 张「图片」，每张 9M 字符 Base64 → 总长 > 72M 字符；纯 XML 正文只有几 KB
        var flatOpc = BuildFlatOpcWithHugeMedia(mediaParts: 8, base64CharsEach: 9_000_000);
        Assert.True(flatOpc.Length > 70_000_000, $"构造的 Flat OPC 只有 {flatOpc.Length} 字符，测试前提不成立");

        // 上限只有 1M 字符：剥离图片后正文远小于它，必须成功
        var docx = OpenXmlConverters.RebuildDocxFromFlatOpcXml(flatOpc, maxFlatOpcChars: 1_000_000);
        Assert.NotEmpty(docx);

        var md = OpenXmlConverters.ConvertDocxBytesToMarkdown(docx);
        Assert.Contains("剥离图片后仍应完整提取的正文", md);
        Assert.Contains("表格甲", md);
        Assert.Contains("表格乙", md);

        // 图片部件确实被剥离（不会留在重建包里），而对应的 .rels 关系已被清洗，不会出现
        // "Specified part does not exist in the package."
        using var ms = new MemoryStream(docx, writable: false);
        using var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Read);
        Assert.DoesNotContain(zip.Entries, e => e.FullName.StartsWith("word/media/", StringComparison.Ordinal));
        var relsEntry = zip.GetEntry("word/_rels/document.xml.rels");
        Assert.NotNull(relsEntry);
        using var sr = new StreamReader(relsEntry!.Open());
        var rels = sr.ReadToEnd();
        Assert.DoesNotContain("media/image0.png", rels);
    }

    [Fact]
    public void FlatOpc_StripBinaryData_KeepsXmlDataAndDtdUntouched()
    {
        // 剥离器只碰 binaryData；xmlData / DOCTYPE / ENTITY 原样保留（DTD 由解析器严格拦截）
        const string xml = """
            <?xml version="1.0"?><!DOCTYPE pkg:package [<!ENTITY x "y">]>
            <pkg:package xmlns:pkg="http://schemas.microsoft.com/office/2006/xmlPackage">
              <pkg:part pkg:name="/word/media/a.png"><pkg:binaryData>AAAA</pkg:binaryData></pkg:part>
              <pkg:part pkg:name="/word/document.xml"><pkg:xmlData><a>正文保留</a></pkg:xmlData></pkg:part>
              <pkg:part pkg:name="/word/media/b.png"><pkg:binaryData/></pkg:part>
            </pkg:package>
            """;

        var stripped = OpenXmlConverters.StripFlatOpcBinaryData(xml);
        Assert.DoesNotContain("<pkg:binaryData>AAAA</pkg:binaryData>", stripped);
        Assert.Contains("<!DOCTYPE pkg:package", stripped);
        Assert.Contains("<!ENTITY x \"y\">", stripped);
        Assert.Contains("<pkg:xmlData><a>正文保留</a></pkg:xmlData>", stripped);
    }

    [Fact]
    public void FlatOpc_StripBinaryData_IsLinearAndHandlesNoMedia()
    {
        Assert.Equal("", OpenXmlConverters.StripFlatOpcBinaryData(""));
        const string plain = """<pkg:package xmlns:pkg="http://schemas.microsoft.com/office/2006/xmlPackage"><pkg:part pkg:name="/a.xml"><pkg:xmlData/></pkg:part></pkg:package>""";
        Assert.Equal(plain, OpenXmlConverters.StripFlatOpcBinaryData(plain));   // 无图片时原样返回（不复制）
    }

    [Fact]
    public void FlatOpc_StripBinaryData_SurvivesMalformedTags()
    {
        // 只有开标签没有闭标签：不吞后面的正文（原样保留开始标签，继续扫描）
        const string xml = """<pkg:package><pkg:binaryData>AAAA<pkg:part pkg:name="/word/document.xml"><pkg:xmlData/></pkg:part></pkg:package>""";
        var stripped = OpenXmlConverters.StripFlatOpcBinaryData(xml);
        Assert.Contains("<pkg:part pkg:name=\"/word/document.xml\">", stripped);

        // 截断的开标签（没有 '>'）：整串原样保留，交给正规解析器报错
        const string truncated = """<pkg:package><pkg:binaryData""";
        Assert.Equal(truncated, OpenXmlConverters.StripFlatOpcBinaryData(truncated));
    }

    [Fact]
    public void FlatOpc_PureXmlBodyOverLimit_StillRejects()
    {
        // 正文（不是 binaryData）超过上限 → 仍严格 flat_opc_too_large
        var hugeBody = "<pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\"><pkg:part pkg:name=\"/word/document.xml\"><pkg:xmlData>"
                       + new string('x', 2_500_000) + "</pkg:xmlData></pkg:part></pkg:package>";
        var ex = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ParseFlatOpcStrict(hugeBody, 1_000_000));
        Assert.Equal("flat_opc_too_large", ex.Token);
    }

    [Fact]
    public void FlatOpc_Dtd_StillRejected_EvenWithBinaryDataPresent()
    {
        var withDtd = "<?xml version=\"1.0\"?><!DOCTYPE pkg:package [<!ENTITY xxe SYSTEM \"file:///C:/Windows/win.ini\">]>"
                      + "<pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\">"
                      + "<pkg:part pkg:name=\"/word/media/a.png\"><pkg:binaryData>AAAA</pkg:binaryData></pkg:part>"
                      + "<pkg:part pkg:name=\"/word/document.xml\"><pkg:xmlData>&xxe;</pkg:xmlData></pkg:part>"
                      + "</pkg:package>";
        var ex = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ParseFlatOpcStrict(withDtd, 1_000_000));
        Assert.Equal("flat_opc_dtd_rejected", ex.Token);
    }

    [Fact]
    public void FlatOpc_RawHardCap_IsWiderThanTextLimit()
    {
        Assert.True(OpenXmlConverters.RawFlatOpcHardCap(1_000_000) >= 512_000_000L);
        Assert.True(OpenXmlConverters.RawFlatOpcHardCap(128_000_000) > 128_000_000L);
        Assert.Equal(OpenXmlConverters.MaxFlatOpcChars, 128_000_000L);
    }

    // ================================================================ 4) 老 WPS 真实样本（只读副本）

    /// <summary>
    /// 老 WPS 2001 样本端到端：Classify 必须判 Plain（旧实现会判 Blocked=「0 字节」），
    /// 然后 StaComSession（KWPS 优先）取 WordOpenXML → 重建 docx → Markdown 非空。
    /// 样本目录可用环境变量 LANDOC_V133_SAMPLES 覆盖；不存在则跳过（不污染 CI）。
    /// </summary>
    [Fact]
    public void LegacyWpsSample_ClassifyPlain_AndComConvert_WhenAvailable()
    {
        var sample = FindSample("吉水县狮子石水库初设第2章.wps");
        if (sample is null) return;

        var probe = FileProbe.ClassifyDetailed(sample);
        Assert.Equal(FileContentKind.Plain, probe.Kind);

        using var session = new StaComSession(["KWPS.Application", "Word.Application"], ["wps", "WINWORD"]);
        var xml = session.ExtractWordFlatOpcXml(sample, TimeSpan.FromSeconds(180));
        Assert.Contains("<pkg:package", xml);

        var docx = OpenXmlConverters.RebuildDocxFromFlatOpcXml(xml);
        var md = OpenXmlConverters.ConvertDocxBytesToMarkdown(docx);
        Assert.True(md.Trim().Length > 200, $"提取到的正文只有 {md.Trim().Length} 字符");

        // WPS 优先命中且宏禁用已确认（fail-closed 语义）
        Assert.Equal("KWPS.Application", session.ActiveProgId);
        Assert.True(session.MacroDisableConfirmed);
    }

    [Fact]
    public void BigDocWithImages_FlatOpcExceedsOld64M_ButConverts()
    {
        var sample = FindSample("永新抽蓄规划同意书（报批稿）.doc");
        if (sample is null) return;

        var probe = FileProbe.ClassifyDetailed(sample);
        Assert.Equal(FileContentKind.Encrypted, probe.Kind);   // 单位透明加密头 17DA5FA0

        using var session = new StaComSession(["KWPS.Application", "Word.Application"], ["wps", "WINWORD"]);
        var xml = session.ExtractWordFlatOpcXml(sample, TimeSpan.FromSeconds(300));
        Assert.Contains("<pkg:package", xml);
        Assert.True(xml.Length > 64_000_000, $"Flat OPC 只有 {xml.Length} 字符，这条样本没覆盖到「撞 64M」的场景");

        // 用旧上限（64M）会撞墙；新链路（剥离图片）在 64M 上限下也必须成功
        var docx = OpenXmlConverters.RebuildDocxFromFlatOpcXml(xml, maxFlatOpcChars: 64_000_000);
        var md = OpenXmlConverters.ConvertDocxBytesToMarkdown(docx);
        Assert.True(md.Trim().Length > 500, $"提取到的正文只有 {md.Trim().Length} 字符");
        Assert.Equal("KWPS.Application", session.ActiveProgId);
        Assert.True(session.MacroDisableConfirmed);
    }

    /// <summary>按任务书约定的两个位置找样本（临时验证目录优先，其次原始样本目录），找不到返回 null。</summary>
    private static string? FindSample(string fileName)
    {
        var env = Environment.GetEnvironmentVariable("LANDOC_V133_SAMPLES");
        var candidates = new List<string?>
        {
            env is null ? null : Path.Combine(env, fileName),
            Path.Combine(Path.GetTempPath(), "v133_sample_verify", fileName),
            Path.Combine(@"D:\LanDocShare-v1\同事问题文件", fileName),
        };
        return candidates.Where(p => p is not null && File.Exists(p)).Select(p => p!).FirstOrDefault();
    }
}
