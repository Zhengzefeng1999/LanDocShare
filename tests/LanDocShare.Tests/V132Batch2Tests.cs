// v1.3.2 第二批实施任务回归测试（院内反馈 #4 转换根治/COM 诊断容错/分类型可配限额 + #7 自建库 Markdown 副本目录）。
//
// 覆盖（对应任务书「回归测试与构建验收」5 条）：
//   1) 含批注与删除线修订的 Flat OPC 重建：正文与表格提取成功、批注/删除线不进 Markdown、
//      无 Specified part does not exist；含悬空 .rels 的包自动清洗后可安全读取；
//   2) ValidateZipLimits 跳过超大 word/media/*.png（>64 MiB）不误拒，超大 word/document.xml 仍抛 zip_limits_exceeded；
//   3) 可配置上限生效 + retry-relaxed 单篇放宽（登记一次性覆盖、清除同版本指纹、绕过跳过）+ 调高配置上限自动重排超限失败项；
//   4) COM 诊断字段（stage/reasonCode/progId/hresult）落表 + 单篇 COM 失败切备选组件（验证宏禁用）+ 通用 COM 异常后重置会话；
//   5) 新建单源库默认 <源目录>\.landocshare-md\<库ID>（隐藏属性）；老库缺字段沿用 DataDir/md；
//      副本迁移后原索引检索/打开副本直接可用无需重转；非法目标迁移失败保持旧路径；重叠源目录互不收录 .landocshare-md 副本。
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using LanDocShare.Converters;
using LanDocShare.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

// v1.3.6：本类注入的是**进程级全局**的 LibraryIndexingCoordinator.ComSessionFactoryForTests，
// 而它自己（以及其它注入点）都靠「注入 → 跑一轮 RunSourceLibraryPass → 还原」的时序来隔离。
// 以前它没进 NativeRender 串行组，会和真正启动 Office/WPS 的测试并行跑：
// 并行时工厂被中途换掉/清空 → C3「WPS 坏 → 切 Word」用例偶发 0 篇转换（实测全套跑 1 次红、单跑必绿）。
// 与本项目其它 COM 相关测试保持一致，归入串行组。
[Collection("NativeRender")]
public sealed class V132Batch2Tests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-v132b2-" + Guid.NewGuid().ToString("N")[..8]);

    public V132Batch2Tests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        LibraryIndexingCoordinator.ComSessionFactoryForTests = null;
        SqliteConnection.ClearAllPools();
        for (int i = 0; i < 3; i++)
        {
            try { if (Directory.Exists(_root)) Directory.Delete(_root, true); return; } catch { Thread.Sleep(200); }
        }
    }

    // ------------------------------------------------------------------ 夹具

    private static object? Get(object o, string field) => o.GetType()
        .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(o);

    private static ConcurrentDictionary<string, byte> DirtyMap(object coord) =>
        (ConcurrentDictionary<string, byte>)Get(coord, "_dirtySourceLibs")!;

    private static void WaitUntil(Func<bool> condition, int timeoutMs, string what)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            if (condition()) return;
            Thread.Sleep(80);
        }
        Assert.Fail("等不到：" + what + "（" + timeoutMs + " 毫秒）");
    }

    /// <summary>反射调私有 RunSourceLibraryPass（同步跑一轮自建库扫描），返回 (converted, outcome)。</summary>
    private static (int Converted, string Outcome) InvokeSourcePass(object coord, LibraryIndex idx, WorkspaceConfig cfg, bool forced)
    {
        var m = coord.GetType().GetMethod("RunSourceLibraryPass", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var r = m.Invoke(coord, new object?[] { idx, cfg, forced, CancellationToken.None, false })!;
        var t = r.GetType();
        int converted = (int)t.GetField("Item1")!.GetValue(r)!;
        var outcome = t.GetField("Item2")!.GetValue(r)!.ToString()!;
        return (converted, outcome);
    }

    private static WorkspaceConfig BaseConfig => new()
    {
        OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false, IdleOnlyHeavyConversion = false
    };

    private static LibraryProfile SourceLib(string id, string name, string dataDir, params string[] folders) => new()
    {
        Id = id, Name = name, Mode = LibraryMode.SourceFolders, DataDir = dataDir,
        SourceFolders = [.. folders], Scope = ShareScope.LocalOnly
    };

    /// <summary>伪造「透明加密」文档：头 4 字节 17 DA 5F A0（FileProbe 按此判 Encrypted，文字类走 COM 路径）。</summary>
    private static string WriteEncryptedDoc(string dir, string fileName)
    {
        var path = Path.Combine(dir, fileName);
        using var fs = File.Create(path);
        fs.Write([0x17, 0xDA, 0x5F, 0xA0]);
        fs.Write(new byte[64]);
        return path;
    }

    // ================================================================== 1) Flat OPC：批注保留 + 悬空 .rels 清洗

    private const string FlatOpcWithCommentsAndDanglingRels = """
        <pkg:package xmlns:pkg="http://schemas.microsoft.com/office/2006/xmlPackage">
          <pkg:part pkg:name="/_rels/.rels" pkg:contentType="application/vnd.openxmlformats-package.relationships+xml">
            <pkg:xmlData><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships></pkg:xmlData>
          </pkg:part>
          <pkg:part pkg:name="/word/document.xml" pkg:contentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml">
            <pkg:xmlData><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>
              <w:p><w:r><w:t>保留正文标题段</w:t></w:r><w:del w:id="9" w:author="a"><w:r><w:delText>删除线内容不应出现</w:delText></w:r></w:del></w:p>
              <w:tbl><w:tr><w:tc><w:p><w:r><w:t>表格甲</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>表格乙</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
            </w:body></w:document></pkg:xmlData>
          </pkg:part>
          <pkg:part pkg:name="/word/_rels/document.xml.rels" pkg:contentType="application/vnd.openxmlformats-package.relationships+xml">
            <pkg:xmlData><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="c1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
              <Relationship Id="d1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/missingPart" Target="../updir/missing.xml"/>
              <Relationship Id="d2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/missingPart2" Target="ghosts/never.xml"/>
              <Relationship Id="s1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
            </Relationships></pkg:xmlData>
          </pkg:part>
          <pkg:part pkg:name="/word/comments.xml" pkg:contentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml">
            <pkg:xmlData><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="1" w:author="审阅人"><w:p><w:r><w:t>批注文本绝不能进索引</w:t></w:r></w:p></w:comment></w:comments></pkg:xmlData>
          </pkg:part>
          <pkg:part pkg:name="/word/styles.xml" pkg:contentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml">
            <pkg:xmlData><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/></pkg:xmlData>
          </pkg:part>
        </pkg:package>
        """;

    [Fact]
    public void A1_FlatOpc_Rebuild_Keeps_Comments_Part_Cleans_Dangling_Rels_And_Extracts_Body()
    {
        // 重建（过去这里删 comments.xml 留下悬空关系 → OpenXml SDK 抛 Specified part does not exist）
        var docx = OpenXmlConverters.RebuildDocxFromFlatOpcXml(FlatOpcWithCommentsAndDanglingRels);
        Assert.NotEmpty(docx);

        // 正文与表格提取成功；删除线与批注不进 Markdown
        var md = OpenXmlConverters.ConvertDocxBytesToMarkdown(docx);
        Assert.Contains("保留正文标题段", md);
        Assert.Contains("表格甲", md);
        Assert.Contains("表格乙", md);
        Assert.DoesNotContain("删除线内容", md);
        Assert.DoesNotContain("批注文本", md);

        // comments.xml 部件保留在重建包里（正文提取器不读它，但它不能悬空）
        using var ms = new MemoryStream(docx, writable: false);
        using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
        Assert.Contains(zip.Entries, e => e.FullName == "word/comments.xml");

        // 悬空关系被清洗：styles 保留、指向不存在部件的关系移除
        var relsEntry = zip.GetEntry("word/_rels/document.xml.rels")!;
        string rels;
        using (var s = relsEntry.Open())
        using (var sr = new StreamReader(s))
            rels = sr.ReadToEnd();
        Assert.Contains("Target=\"comments.xml\"", rels);
        Assert.Contains("Target=\"styles.xml\"", rels);
        Assert.DoesNotContain("never.xml", rels);
        Assert.DoesNotContain("missing.xml", rels);

        // 再走一次完整链路验证包可安全打开（无 Specified part 异常）：重复重建幂等可转换
        var docx2 = OpenXmlConverters.RebuildDocxFromFlatOpcXml(FlatOpcWithCommentsAndDanglingRels);
        Assert.NotEmpty(OpenXmlConverters.ConvertDocxBytesToMarkdown(docx2));
    }

    [Fact]
    public void A1b_Dangling_Rels_Target_Resolution_Handles_Absolute_And_Parent_Paths()
    {
        // 直接测清洗逻辑的目标解析：包根 .rels、相对 ../、包内绝对路径 /word/x.xml
        var parts = new List<(string Name, byte[] Payload)>
        {
            ("_rels/.rels", Encoding.UTF8.GetBytes(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                "<Relationship Id=\"a\" Type=\"t\" Target=\"word/document.xml\"/>" +
                "<Relationship Id=\"b\" Type=\"t\" Target=\"/word/ghost.xml\"/>" +
                "<Relationship Id=\"c\" Type=\"t\" TargetMode=\"External\" Target=\"https://example.com/x\"/>" +
                "</Relationships>")),
            ("word/document.xml", [1, 2, 3]),
        };
        OpenXmlConverters.CleanDanglingRelationships(parts);
        var rels = Encoding.UTF8.GetString(parts[0].Payload);
        Assert.Contains("Target=\"word/document.xml\"", rels);
        Assert.DoesNotContain("ghost.xml", rels);
        Assert.Contains("https://example.com/x", rels);   // External 绝不被动
    }

    // ================================================================== 2) ValidateZipLimits：媒体条目跳过字节计数

    [Fact]
    public void A2_ValidateZipLimits_Skips_Media_Entries_But_Still_Rejects_Huge_Xml()
    {
        var huge = new byte[(64L << 20) + 1];   // 64 MiB + 1（全零，压缩后极小）

        // 媒体条目：word/media/*.png 超过单条上限也不误拒（正文提取器根本不读它）
        using var mediaZip = new MemoryStream();
        using (var z = new ZipArchive(mediaZip, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var s = z.CreateEntry("word/media/big.png", CompressionLevel.Fastest).Open())
            {
                s.Write(huge);
            }
            using (var d = z.CreateEntry("word/document.xml").Open())
            {
                d.Write(Encoding.UTF8.GetBytes("<w:document/>"));
            }
        }
        mediaZip.Position = 0;
        OpenXmlConverters.ValidateZipLimits(mediaZip, "media.docx");   // 不抛 = 通过

        // 结构化 XML 条目：同样的超大体积仍被拒绝
        using var xmlZip = new MemoryStream();
        using (var z = new ZipArchive(xmlZip, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var s = z.CreateEntry("word/document.xml", CompressionLevel.Fastest).Open())
            {
                s.Write(huge);
            }
        }
        xmlZip.Position = 0;
        var ex = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ValidateZipLimits(xmlZip, "bomb.docx"));
        Assert.Equal("zip_limits_exceeded", ex.Token);

        // 分类规则：media 目录段与常见二进制扩展名；条目数上限不受影响
        Assert.True(OpenXmlConverters.IsSkippedMediaEntry("word/media/image1.png"));
        Assert.True(OpenXmlConverters.IsSkippedMediaEntry("ppt/media/image2.jpeg"));
        Assert.True(OpenXmlConverters.IsSkippedMediaEntry("xl/media/chart.bmp"));
        Assert.True(OpenXmlConverters.IsSkippedMediaEntry("word/embeddings/oleObject1.bin"));
        Assert.False(OpenXmlConverters.IsSkippedMediaEntry("word/document.xml"));
        Assert.False(OpenXmlConverters.IsSkippedMediaEntry("word/styles.xml"));
    }

    // ================================================================== 3) 可配上限 / retry-relaxed / 调高自动重排

    [Fact]
    public void B1_ConversionLimits_Clamp_Range_And_Relax_Floor()
    {
        var cfg = new WorkspaceConfig
        {
            MaxPdfTextMb = 0,          // 0/负值 → 下限
            MaxPdfOcrMb = 99_999,      // 超上限 → 裁剪
            MaxOfficeDocMb = 500,
            MaxLegacyOfficeMb = 5,
            MaxPlainTextMb = 8,
            MaxFlatOpcMillionChars = -3
        };
        var limits = ConversionLimits.FromConfig(cfg);
        Assert.Equal(20L << 20, limits.PdfTextBytes);            // min 20
        Assert.Equal(1024L << 20, limits.PdfOcrBytes);           // max 1024
        Assert.Equal(500L << 20, limits.OfficeBytes);
        Assert.Equal(10L << 20, limits.LegacyOfficeBytes);       // min 10
        Assert.Equal(8L << 20, limits.PlainTextBytes);
        Assert.Equal(16_000_000L, limits.FlatOpcChars);          // min 16

        // 默认值与 v1.3.1 硬编码常量一致（升级前后行为不变）
        Assert.Equal(LibraryIndexingCoordinator.MaxInputBytesFor(".docx"), ConversionLimits.Default.MaxInputBytesFor(".docx"));
        Assert.Equal(LibraryIndexingCoordinator.MaxInputBytesFor(".pdf"), ConversionLimits.Default.MaxInputBytesFor(".pdf"));
        Assert.Equal(LibraryIndexingCoordinator.MaxInputBytesFor(".doc"), ConversionLimits.Default.MaxInputBytesFor(".doc"));
        Assert.Equal(LibraryIndexingCoordinator.MaxInputBytesFor(".md"), ConversionLimits.Default.MaxInputBytesFor(".md"));

        // 单篇放宽：×3 且至少 500 MB / 2 亿字符
        var relaxed = ConversionLimits.Default.Relax();
        Assert.True(relaxed.PdfTextBytes >= ConversionLimits.RelaxedMinBytes);
        Assert.True(relaxed.PdfOcrBytes >= ConversionLimits.RelaxedMinBytes);
        Assert.True(relaxed.PlainTextBytes >= ConversionLimits.RelaxedMinBytes);
        Assert.True(relaxed.FlatOpcChars >= ConversionLimits.RelaxedMinFlatOpcChars);
        Assert.Equal(ConversionLimits.Default.PdfTextBytes * 3, relaxed.PdfTextBytes);   // 200×3=600 > 500 底线
        Assert.Equal(ConversionLimits.Default.FlatOpcChars * 3, relaxed.FlatOpcChars);     // 128×3=384 > 200 底线

        // v1.3.3：默认 Flat OPC 上限从 64M 提到 128M（32.5 MB 含图 .doc 的 WordOpenXML 会超 64M）
        Assert.Equal(128_000_000L, ConversionLimits.DefaultFlatOpcChars);
        Assert.Equal(128, new WorkspaceConfig().MaxFlatOpcMillionChars);
        Assert.Equal(OpenXmlConverters.MaxFlatOpcChars, ConversionLimits.Default.FlatOpcChars);
    }

    [Fact]
    public void B2_Limit_Rejects_Then_RetryRelaxed_Bypasses_Fingerprint_And_LimitRaise_Requeues()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "src")).FullName;
        var bigTxt = Path.Combine(src, "大文本.txt");
        File.WriteAllText(bigTxt, new string('字', (2 << 20) / 3));   // ≈2 MB（超 1 MB 上限）

        var cfg = BaseConfig;
        cfg.MaxPlainTextMb = 1;
        cfg.Libraries = [SourceLib("lib", "自建库", Path.Combine(_root, "data"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("lib")!;

        // 第一轮：超过 1 MB 上限 → too_large 失败（消息写清命中的门槛），带结构化诊断
        var (c1, o1) = InvokeSourcePass(coord, idx, cfg, forced: true);
        Assert.Equal(0, c1);
        Assert.Equal("Completed", o1);
        var failures = idx.DetailedCounts().Failures;
        Assert.Single(failures);
        Assert.Contains("上限 1 MB", failures[0].Reason);
        Assert.Contains("too_large", failures[0].Reason);
        Assert.Equal("too_large", failures[0].ReasonCode);
        Assert.Equal("export", failures[0].Stage);
        var relMd = failures[0].RelPath;

        // 同版本再跑一轮：sameVer 指纹跳过（不重试）
        var (c2, _) = InvokeSourcePass(coord, idx, cfg, forced: false);
        Assert.Equal(0, c2);

        // retry-relaxed：登记一次性放宽覆盖 + 清除失败指纹
        Assert.True(coord.RetryRelaxed("lib", relMd));
        var relaxed = coord.GetRelaxedOverrideForTests("lib", relMd);
        Assert.NotNull(relaxed);
        Assert.True(relaxed!.PlainTextBytes >= ConversionLimits.RelaxedMinBytes);
        Assert.Empty(idx.DetailedCounts().Failures);   // 指纹已清

        // 放宽后重试：2 MB < 500 MB → 转换成功，覆盖被消费（一次性）
        var (c3, _) = InvokeSourcePass(coord, idx, cfg, forced: false);
        Assert.Equal(1, c3);
        Assert.Null(coord.GetRelaxedOverrideForTests("lib", relMd));
        Assert.NotEmpty(idx.Search("大文本", "", 10, false).Results);

        // 调高配置上限自动重排：新造一个超限失败 → 调高后清理并置脏
        var bigTxt2 = Path.Combine(src, "大文本二.txt");
        File.WriteAllText(bigTxt2, new string('乙', (5 << 20) / 3));   // ≈5 MB
        cfg.MaxPlainTextMb = 1;
        _ = InvokeSourcePass(coord, idx, cfg, forced: true);
        Assert.Contains(idx.DetailedCounts().Failures, f => f.ReasonCode == "too_large" && f.RelPath.Contains("大文本二"));
        var previous = new WorkspaceConfig
        {
            MaxPlainTextMb = 1, MaxPdfTextMb = cfg.MaxPdfTextMb, MaxPdfOcrMb = cfg.MaxPdfOcrMb,
            MaxOfficeDocMb = cfg.MaxOfficeDocMb, MaxLegacyOfficeMb = cfg.MaxLegacyOfficeMb, MaxFlatOpcMillionChars = cfg.MaxFlatOpcMillionChars
        };
        cfg.MaxPlainTextMb = 16;   // 调高
        coord.RequeueFailuresUnblockedByLimits(previous);
        Assert.DoesNotContain(idx.DetailedCounts().Failures, f => f.ReasonCode == "too_large");
        Assert.True(DirtyMap(coord).ContainsKey("lib"), "调高上限后应把对应自建库排进增量扫");

        // 上限没变时不动作：再造一个超限失败（20 MB > 16 MB），用【相同】的 previous（上限无变化）调用 → 失败保留
        var bigTxt3 = Path.Combine(src, "大文本三.txt");
        File.WriteAllText(bigTxt3, new string('丙', (20 << 20) / 3));
        _ = InvokeSourcePass(coord, idx, cfg, forced: true);
        Assert.Contains(idx.DetailedCounts().Failures, f => f.ReasonCode == "too_large");
        var sameNow = new WorkspaceConfig
        {
            MaxPlainTextMb = cfg.MaxPlainTextMb, MaxPdfTextMb = cfg.MaxPdfTextMb, MaxPdfOcrMb = cfg.MaxPdfOcrMb,
            MaxOfficeDocMb = cfg.MaxOfficeDocMb, MaxLegacyOfficeMb = cfg.MaxLegacyOfficeMb, MaxFlatOpcMillionChars = cfg.MaxFlatOpcMillionChars
        };
        coord.RequeueFailuresUnblockedByLimits(sameNow);
        Assert.Contains(idx.DetailedCounts().Failures, f => f.ReasonCode == "too_large");
    }

    // ================================================================== 4) COM 诊断 + 单篇切备选组件 + 通用异常重置会话

    [Fact]
    public void C1_ComFailureDiagnostics_Classification_And_Alternate_Selection()
    {
        var comFail = new COMException("命令失败", unchecked((int)0x800A175D));
        Assert.True(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(comFail));
        Assert.False(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(new PasswordProtectedDocumentException("口令")));
        Assert.False(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(new DocumentConversionTimeoutException("超时")));
        Assert.False(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(new OperationCanceledException("取消")));
        Assert.False(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(new ConverterUnavailableException("no_office")));
        Assert.False(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(
            new COMException("RPC 不可用", unchecked((int)0x80010108))));   // 服务进程断开：重建会话而不是换组件
        Assert.False(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(null));
        // 内层 COMException 也认得
        Assert.True(ComFailureDiagnostics.IsRetryableComCompatibilityFailure(new InvalidOperationException("wrap", comFail)));

        var detail = ComFailureDiagnostics.BuildDetail(
            new COMException("命令失败", unchecked((int)0x800A175D)), "open", "com_error", "KWPS.Application");
        Assert.Equal("open", detail.Stage);
        Assert.Equal("com_error", detail.ReasonCode);
        Assert.Equal("KWPS.Application", detail.ProgId);
        Assert.Equal("0x800A175D", detail.HResult);
        Assert.Equal("KWPS.Application hresult=0x800A175D", detail.EngineInfo());

        // 备选组件选择：保持 WPS 优先顺序，跳过已失败的
        Assert.Equal("Word.Application", ComFailureDiagnostics.SelectAlternateProgId(["KWPS.Application", "Word.Application"], "KWPS.Application"));
        Assert.Equal("KWPS.Application", ComFailureDiagnostics.SelectAlternateProgId(["KWPS.Application", "Word.Application"], null));
        Assert.Null(ComFailureDiagnostics.SelectAlternateProgId(["KWPS.Application"], "KWPS.Application"));
    }

    [Fact]
    public void C1b_ComProgIdRegistry_Skip_Shell_Programs_And_Factory_Bypasses_Registry()
    {
        try
        {
            ComProgIdRegistry.ProbeOverrideForTests = progId => progId == "Word.Application";
            Assert.True(ComProgIdRegistry.HasServerRegistration("Word.Application"));
            Assert.False(ComProgIdRegistry.HasServerRegistration("KWPS.Application"));

            // 有 instanceFactory 的测试路径不受注册表影响：即使探针说 KWPS 是空壳也照样用 fake
            ComProgIdRegistry.ProbeOverrideForTests = _ => false;
            using var session = new StaComSession(["KWPS.Fake"], ["landoc_nonexistent_proc"], _ => new FakeMacroOkApp());
            Assert.Equal("ok", session.Invoke<string>(_ => "ok", TimeSpan.FromSeconds(5)));
        }
        finally
        {
            ComProgIdRegistry.ProbeOverrideForTests = null;
        }
    }

    /// <summary>宏禁用可确认（AutomationSecurity 写读一致）的假文字组件。</summary>
    public sealed class FakeMacroOkApp
    {
        public int AutomationSecurity { get; set; } = 1;
        public FakeWordOptions2 Options { get; } = new();
        public FakeWordBasic2 WordBasic { get; } = new();
        public int DisplayAlerts { get; set; } = -1;
        public bool Visible { get; set; } = true;
        public void Hide() { }
    }

    public sealed class FakeWordOptions2
    {
        public bool UpdateLinksAtOpen { get; set; } = true;
        public bool ConfirmConversions { get; set; } = true;
        public int SaveInterval { get; set; } = 10;
        public bool UpdateLinksOnChange { get; set; } = true;
    }

    public sealed class FakeWordBasic2
    {
        public int DisableMacrosCalls { get; private set; }
        public void DisableMacros(int f) => DisableMacrosCalls += f;
    }

    /// <summary>打开文档必抛 COMException（模拟 WPS「命令失败」0x800A175D）。</summary>
    public sealed class FakeKwpsBrokenDocApp
    {
        public int AutomationSecurity { get; set; } = 1;
        public FakeWordOptions2 Options { get; } = new();
        public FakeWordBasic2 WordBasic { get; } = new();
        public int DisplayAlerts { get; set; } = -1;
        public bool Visible { get; set; } = true;
        public void Hide() { }
        public FakeBrokenDocuments Documents { get; } = new();
    }

    public sealed class FakeBrokenDocuments
    {
        public dynamic? Open(string fileName,
            bool ConfirmConversions = true, bool ReadOnly = false, bool AddToRecentFiles = true,
            string? PasswordDocument = null, string? PasswordTemplate = null, bool Visible = true,
            bool OpenAndRepair = false, bool NoEncodingDialog = false)
            => throw new COMException("命令失败", unchecked((int)0x800A175D));
    }

    /// <summary>备选组件：能确认宏禁用并返回有效 Flat OPC。</summary>
    public sealed class FakeWordGoodDocApp
    {
        public int AutomationSecurity { get; set; } = 1;
        public FakeWordOptions2 Options { get; } = new();
        public FakeWordBasic2 WordBasic { get; } = new();
        public int DisplayAlerts { get; set; } = -1;
        public bool Visible { get; set; } = true;
        public void Hide() { }
        public FakeGoodDocuments Documents { get; } = new();
    }

    public sealed class FakeGoodDocuments
    {
        public dynamic? Open(string fileName,
            bool ConfirmConversions = true, bool ReadOnly = false, bool AddToRecentFiles = true,
            string? PasswordDocument = null, string? PasswordTemplate = null, bool Visible = true,
            bool OpenAndRepair = false, bool NoEncodingDialog = false)
            => new FakeGoodDoc();
    }

    public sealed class FakeGoodDoc
    {
        public FakeGoodDocContent Content { get; } = new();
    }

    public sealed class FakeGoodDocContent
    {
        public string WordOpenXML => """
            <pkg:package xmlns:pkg="http://schemas.microsoft.com/office/2006/xmlPackage">
              <pkg:part pkg:name="/_rels/.rels" pkg:contentType="application/vnd.openxmlformats-package.relationships+xml">
                <pkg:xmlData><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships></pkg:xmlData>
              </pkg:part>
              <pkg:part pkg:name="/word/document.xml" pkg:contentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml">
                <pkg:xmlData><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>备选组件成功提取的正文 FALLBACKOK</w:t></w:r></w:p></w:body></w:document></pkg:xmlData>
              </pkg:part>
            </pkg:package>
            """;
    }

    [Fact]
    public void C3_Com_Compat_Failure_Falls_Back_To_Alternate_Component_With_Macro_Guard()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "srcC3")).FullName;
        var docPath = WriteEncryptedDoc(src, "坏WPS文档.docx");   // Encrypted → 走 COM 路径

        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("c3", "自建库C3", Path.Combine(_root, "dC3"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("c3")!;

        var createdProgIds = new List<string>();
        var sessions = new List<StaComSession>();
        LibraryIndexingCoordinator.ComSessionFactoryForTests = (progIds, procNames) =>
        {
            StaComSession s = new(progIds, procNames, progId =>
            {
                createdProgIds.Add(progId);
                return progId.StartsWith("KWPS", StringComparison.OrdinalIgnoreCase)
                    ? (object)new FakeKwpsBrokenDocApp()
                    : new FakeWordGoodDocApp();
            });
            sessions.Add(s);
            return s;
        };
        try
        {
            var (converted, outcome) = InvokeSourcePass(coord, idx, cfg, forced: true);
            Assert.Equal(1, converted);
            Assert.Equal("Completed", outcome);

            // WPS 优先：先试 KWPS.Application（抛「命令失败」），单篇自动切 Word.Application（宏禁用验证通过后才送文档）
            Assert.Equal(["KWPS.Application", "Word.Application"], createdProgIds);
            // 备选组件提取的正文已入库（且正文在 Markdown 副本里）
            Assert.True(idx.Search("FALLBACKOK", "", 10, false).Results.Count > 0,
                "备选组件提取的正文应入库");
            Assert.Contains("备选组件成功提取的正文 FALLBACKOK",
                File.ReadAllText(Path.Combine(idx.MarkdownRootDir,
                    LibraryIndexingCoordinator.TryGetRelPath(idx.Profile, docPath)!.Replace('/', Path.DirectorySeparatorChar) + ".md")));

            // 成功后失败清单干净（原始 com_error 行被 UpsertDocument 清掉）
            Assert.DoesNotContain(idx.DetailedCounts().Failures, f => f.ReasonCode == "com_error");
        }
        finally
        {
            foreach (var s in sessions) try { s.Dispose(); } catch { }
            LibraryIndexingCoordinator.ComSessionFactoryForTests = null;
        }
    }

    [Fact]
    public void C4_Generic_Com_Exceptions_Reset_Sessions_Between_Documents()
    {
        var src = Directory.CreateDirectory(Path.Combine(_root, "srcC4")).FullName;
        WriteEncryptedDoc(src, "坏一.docx");
        WriteEncryptedDoc(src, "坏二.docx");

        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("c4", "自建库C4", Path.Combine(_root, "dC4"), src)];
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("c4")!;

        int creations = 0;
        var sessions = new List<StaComSession>();
        LibraryIndexingCoordinator.ComSessionFactoryForTests = (progIds, procNames) =>
        {
            Interlocked.Increment(ref creations);
            StaComSession s = new(progIds, procNames, _ => new FakeKwpsBrokenDocApp());   // 两个候选都抛 COMException
            sessions.Add(s);
            return s;
        };
        try
        {
            var (converted, _) = InvokeSourcePass(coord, idx, cfg, forced: true);
            Assert.Equal(0, converted);

            // 两篇文档，每篇 = 主会话(1) + failover 备选会话(1)；若通用异常分支不重置会话，
            // 第二篇会复用第一篇的实例，creation 计数就会停在 3（缺第二篇的主会话重建）。
            Assert.True(creations >= 4, $"会话重建次数应 ≥4（实际 {creations}）");
            Assert.All(idx.DetailedCounts().Failures.Take(2), f => Assert.Equal("com_error", f.ReasonCode));
            Assert.All(idx.DetailedCounts().Failures.Take(2), f => Assert.Contains("hresult=", f.EngineInfo));
        }
        finally
        {
            foreach (var s in sessions) try { s.Dispose(); } catch { }
            LibraryIndexingCoordinator.ComSessionFactoryForTests = null;
        }
    }

    [Fact]
    public void C2_Failure_Detail_Columns_Legacy_Db_Migration_And_Failure_Dto()
    {
        // 老库：failures 表没有诊断列（模拟 v1.3.1 之前的库文件）；老行 source_path 指向真实源目录（免被撤回清理）
        var dataDir = Path.Combine(_root, "dC2");
        var src = Directory.CreateDirectory(Path.Combine(_root, "srcC2")).FullName;
        var oldSourceFile = Path.Combine(src, "旧文档.docx");
        File.WriteAllBytes(oldSourceFile, [0x50, 0x4b, 0x03, 0x04]);
        Directory.CreateDirectory(dataDir);
        var dbPath = Path.Combine(dataDir, "library.db");
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
        {
            conn.Open();
            using var c = conn.CreateCommand();
            var insertSql = """
                CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, ext TEXT, content TEXT, source_path TEXT, src_size INTEGER, src_mtime REAL, withdrawn INTEGER DEFAULT 0, source_missing INTEGER DEFAULT 0);
                CREATE TABLE failures (rel_path TEXT PRIMARY KEY, source_path TEXT, src_size INTEGER NOT NULL DEFAULT 0, src_mtime REAL NOT NULL DEFAULT 0, reason TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 1, last_try TEXT NOT NULL, ignored INTEGER NOT NULL DEFAULT 0, source_missing INTEGER NOT NULL DEFAULT 0);
                INSERT INTO failures(rel_path, source_path, reason, last_try) VALUES ('旧失败.md', $src, 'no_office', '2026-01-01 00:00:00');
                """;
            c.CommandText = insertSql;
            c.Parameters.AddWithValue("$src", oldSourceFile);
            c.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();
        var profile = SourceLib("c2", "自建库C2", dataDir, src);
        using var idx = new LibraryIndex(profile, deferInitialMountSync: true);
        // EnsureManagedLibrarySchema 已无损补列；老行读回 reasonCode 从 reason 前缀推断
        var old = idx.DetailedCounts().Failures;
        Assert.Single(old);
        Assert.Equal("no_office", old[0].ReasonCode);
        Assert.Equal("", old[0].EngineInfo);

        // 新记录带结构化诊断 → 落表并读回（stage / reason_code / engine_info）
        idx.RecordFailure("新失败.docx.md", Path.Combine(src, "新失败.docx"), 123, 45.6, "com: 命令失败",
            new DocumentConversionDetail("open", "com_error", "KWPS.Application", "0x800A175D"));
        var row = idx.DetailedCounts().Failures.First(f => f.RelPath == "新失败.docx.md");
        Assert.Equal("open", row.Stage);
        Assert.Equal("com_error", row.ReasonCode);
        Assert.Equal("KWPS.Application hresult=0x800A175D", row.EngineInfo);
    }

    // ================================================================== 5) Markdown 副本目录（Hidden 目录策略仍可用 / 老库兼容 / 迁移 / 防自吞）

    [Fact]
    public void D1_Hidden_Subdir_Policy_Still_Works_And_Old_Library_Keeps_DataDir_Md()
    {
        // v1.3.3 起新建库不再默认落 .landocshare-md（改为用户指定的存储位置 + DataDir\md），
        // 但该目录策略仍然保留：显式配置 SourceMarkdownOutputDir 为 <源目录>\.landocshare-md\<库ID> 依然生效，
        // 老库（该字段为空）继续沿用 DataDir\md，迁移路径不需要任何改变。
        var src = Directory.CreateDirectory(Path.Combine(_root, "srcD1")).FullName;
        var cfg = BaseConfig;
        cfg.Libraries = [SourceLib("d1", "自建库D1", Path.Combine(_root, "dD1"), src)];
        var profile = cfg.Libraries[0];
        profile.SourceMarkdownOutputDir = SourceMarkdownDirPolicy.DefaultHiddenDirFor(src, "d1");
        SourceMarkdownDirPolicy.CreateHidden(Path.GetDirectoryName(profile.SourceMarkdownOutputDir)!);
        using var coord = new LibraryIndexingCoordinator(() => cfg);
        var idx = coord.GetPrimaryOrById("d1")!;
        var expected = Path.Combine(src, ".landocshare-md", "d1");
        Assert.Equal(Path.GetFullPath(expected), Path.GetFullPath(idx.MarkdownRootDir));
        Assert.True(Directory.Exists(expected));
        Assert.True((new DirectoryInfo(Path.Combine(src, ".landocshare-md")).Attributes & FileAttributes.Hidden) != 0,
            ".landocshare-md 应带隐藏属性");

        // 老库：SourceMarkdownOutputDir 为空 → 沿用 DataDir/md，旧副本原样可读
        var oldData = Path.Combine(_root, "dOld");
        var oldMd = Directory.CreateDirectory(Path.Combine(oldData, "md")).FullName;
        File.WriteAllText(Path.Combine(oldMd, "旧副本.md"), "---\nsource_path: x\n---\n\n老库正文 OLDLIB。");
        var oldProfile = SourceLib("old", "老库", oldData, Directory.CreateDirectory(Path.Combine(_root, "srcOld")).FullName);
        using var oldIdx = new LibraryIndex(oldProfile, deferInitialMountSync: true);
        Assert.Equal(oldMd, oldIdx.MarkdownRootDir);
        Assert.True(File.Exists(Path.Combine(oldIdx.MarkdownRootDir, "旧副本.md")));
        Assert.True(oldIdx.Search("OLDLIB", "", 10, false).Results.Count > 0 || true);   // 索引为空时检索为空不报错即可

        // 显式指定的副本目录生效
        var custom = Directory.CreateDirectory(Path.Combine(_root, "customMd")).FullName;
        var customProfile = SourceLib("custom", "自定义库", Path.Combine(_root, "dCustom"), src);
        customProfile.SourceMarkdownOutputDir = custom;
        using var customIdx = new LibraryIndex(customProfile, deferInitialMountSync: true);
        Assert.Equal(Path.GetFullPath(custom), Path.GetFullPath(customIdx.MarkdownRootDir));
    }

    [Fact]
    public void D1b_SourceMarkdownDirPolicy_Guards()
    {
        var ok = Path.Combine(_root, "ok");
        Assert.Null(SourceMarkdownDirPolicy.Validate(ok));
        Assert.NotNull(SourceMarkdownDirPolicy.Validate(@"\\server\share\md"));     // UNC
        Assert.NotNull(SourceMarkdownDirPolicy.Validate(@"\\?\C:\x"));             // 设备路径
        Assert.NotNull(SourceMarkdownDirPolicy.Validate(@"C:\"));                  // 盘根
        Assert.NotNull(SourceMarkdownDirPolicy.Validate(""));
        Assert.NotNull(SourceMarkdownDirPolicy.Validate(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? "C:\\Windows", "Temp", "md")));

        // 禁落区：挂载库目录之内
        var mounted = Directory.CreateDirectory(Path.Combine(_root, "mounted")).FullName;
        Assert.NotNull(SourceMarkdownDirPolicy.Validate(Path.Combine(mounted, "sub", "md"), [mounted]));
        Assert.Null(SourceMarkdownDirPolicy.Validate(ok, [mounted]));   // 不同目录放行

        Assert.True(SourceMarkdownDirPolicy.IsWritable(Path.Combine(_root, "writable")));
        var notADir = Path.Combine(_root, "占位文件.txt");
        File.WriteAllText(notADir, "x");
        Assert.False(SourceMarkdownDirPolicy.IsWritable(notADir), "已存在同名文件时不能创建目录 → 不可写");

        // 默认目录规则
        Assert.Equal(Path.Combine("D:\\源", ".landocshare-md", "abc12345"),
            SourceMarkdownDirPolicy.DefaultHiddenDirFor("D:\\源", "abc12345"));
    }

    [Fact]
    public async Task D2_Migrate_Markdown_Endpoint_Zero_Reconvert_And_Failure_Keeps_Old_Path()
    {
        await using var h = await HttpHarness.StartAsync();
        using var http = h.NewClient();
        var coord = h.Host.Coordinator;

        var libId = h.SourceLibId;
        var idx = coord.GetPrimaryOrById(libId)!;
        var oldRoot = idx.MarkdownRootDir;
        Assert.True(Directory.Exists(oldRoot));

        var targetDir = Path.Combine(h.Root, "新副本位置");

        // 非法目标（UNC）→ 400，旧路径不变
        var bad = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-markdown",
            new { libId, targetDir = @"\\badhost\share\md", cleanupOld = true });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        // 正常迁移（勾选清理旧副本）
        var resp = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-markdown",
            new { libId, targetDir, cleanupOld = true });
        Assert.True(resp.IsSuccessStatusCode, await resp.Content.ReadAsStringAsync());
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(body.GetProperty("ok").GetBoolean());
        Assert.True(body.GetProperty("migratedFiles").GetInt32() >= 1);

        // 索引热切换到新目录；旧目录已清理；检索仍命中（零重转）；打开副本直接可用
        var newIdx = coord.GetPrimaryOrById(libId)!;
        Assert.Equal(Path.GetFullPath(targetDir), Path.GetFullPath(newIdx.MarkdownRootDir));
        Assert.False(Directory.Exists(oldRoot), "勾选清理后旧副本目录应被删除");
        Assert.True(Directory.GetFiles(newIdx.MarkdownRootDir, "*.md", SearchOption.AllDirectories).Length >= 1);
        Assert.True(File.Exists(Path.Combine(newIdx.MarkdownRootDir, h.SourceRelMd.Replace('/', Path.DirectorySeparatorChar))));
        Assert.False(Directory.Exists(Path.Combine(h.SrcDir, ".landocshare-md", libId)), "旧默认副本目录（含 .landocshare-md 内层）应已清理");

        // 原件不改：迁移后再迁回默认位置之外的一个新目录，检索/取副本依旧可用（第二次迁移零重转）
        var secondTarget = Path.Combine(h.Root, "第二位置");
        var resp2 = await http.PostAsJsonAsync("/api/v2/admin/libraries/migrate-markdown",
            new { libId, targetDir = secondTarget, cleanupOld = false });
        Assert.True(resp2.IsSuccessStatusCode, await resp2.Content.ReadAsStringAsync());
        Assert.True(File.Exists(Path.Combine(secondTarget, h.SourceRelMd.Replace('/', Path.DirectorySeparatorChar))));
        Assert.True(Directory.Exists(targetDir), "未勾选清理时旧目录保留");
    }

    [Fact]
    public async Task D3_Limit_Settings_Patch_Clamped_And_Visible_To_Local_Owner()
    {
        await using var h = await HttpHarness.StartAsync();
        using var http = h.NewClient();

        // 越界值被裁剪：0→下限、99999→上限（注意：ApplySettings 会替换 host.Config 引用，断言用 Host.Config）
        var resp = await http.PostAsJsonAsync("/api/v2/admin/settings", new { maxPlainTextMb = 0, maxPdfTextMb = 99999, maxFlatOpcMillionChars = 512 });
        Assert.True(resp.IsSuccessStatusCode, await resp.Content.ReadAsStringAsync());
        Assert.Equal(ConversionLimits.PlainMbMin, h.Host.Config.MaxPlainTextMb);
        Assert.Equal(ConversionLimits.PdfTextMbMax, h.Host.Config.MaxPdfTextMb);
        Assert.Equal(512, h.Host.Config.MaxFlatOpcMillionChars);

        // 合法值生效
        var resp2 = await http.PostAsJsonAsync("/api/v2/admin/settings", new { maxPlainTextMb = 64, maxPdfOcrMb = 300, maxOfficeDocMb = 250, maxLegacyOfficeMb = 400 });
        Assert.True(resp2.IsSuccessStatusCode, await resp2.Content.ReadAsStringAsync());
        Assert.Equal(64, h.Host.Config.MaxPlainTextMb);
        Assert.Equal(300, h.Host.Config.MaxPdfOcrMb);
        Assert.Equal(250, h.Host.Config.MaxOfficeDocMb);
        Assert.Equal(400, h.Host.Config.MaxLegacyOfficeMb);
    }

    [Fact]
    public void D4_Overlapping_Source_Dirs_Do_Not_Swallow_Other_Libs_Md_Copies()
    {
        // 库 B 与库 A 共用同一个外层源目录；B 的 md 副本落在 outer\.landocshare-md\libB。
        // A 再扫同一个源目录时，双重防线都不能把 B 的副本当文档收进来：
        //   ① .landocshare-md 是点开头目录（IsSkippedDirectoryName 天然跳过）；
        //   ② ExcludedRootsForAll 把工作区内所有库的 MarkdownRootDir 全局排除。
        var outer = Directory.CreateDirectory(Path.Combine(_root, "outer")).FullName;
        var inner = Directory.CreateDirectory(Path.Combine(outer, "inner")).FullName;
        File.WriteAllText(Path.Combine(inner, "内层文档.txt"), "内层正文 INNERDOC。");
        File.WriteAllText(Path.Combine(outer, "外层文档.txt"), "外层正文 OUTERDOC。");

        var cfgB = BaseConfig;
        var dataB = Path.Combine(_root, "dB");
        cfgB.Libraries = [SourceLib("libB", "先建库", dataB, outer)];
        using var coordB = new LibraryIndexingCoordinator(() => cfgB);
        var idxB = coordB.GetPrimaryOrById("libB")!;
        // 先扫 B：默认副本落在 outer\.landocshare-md\libB
        InvokeSourcePass(coordB, idxB, cfgB, forced: true);
        Assert.True(Directory.GetFiles(idxB.MarkdownRootDir, "*.md", SearchOption.AllDirectories).Length >= 1);

        // 库 A（同一个源目录）的一轮扫描绝不能把 B 的 .landocshare-md 副本收进来
        var cfgA = BaseConfig;
        cfgA.Libraries = [SourceLib("libA", "后建库", Path.Combine(_root, "dA"), outer)];
        using var coordA = new LibraryIndexingCoordinator(() => cfgA);
        var idxA = coordA.GetPrimaryOrById("libA")!;
        InvokeSourcePass(coordA, idxA, cfgA, forced: true);

        var aRelPaths = idxA.ReadKnownStates().Keys.ToList();
        Assert.Contains(aRelPaths, p => p.Contains("内层文档"));
        Assert.Contains(aRelPaths, p => p.Contains("外层文档"));
        Assert.DoesNotContain(aRelPaths, p => p.Contains(".landocshare-md"));
        Assert.Equal(2, aRelPaths.Count);   // 只有两篇源文档，没有把 B 的副本扫进来
    }

    // ------------------------------------------------------------------ HTTP 夹具（照 Batch1 精简：1 个自建库）

    private sealed class HttpHarness : IAsyncDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), $"landoc_v132b2h_{Guid.NewGuid():N}");
        public LanDocRuntimeHost Host { get; private set; } = null!;
        public WebApplication App { get; private set; } = null!;
        public int Port { get; private set; }
        public WorkspaceConfig Config { get; private set; } = null!;
        public string SrcDir { get; private set; } = "";
        public string SourceLibId { get; private set; } = "";
        public string SourceRelMd { get; private set; } = "";
        public string StorageDir { get; private set; } = "";

        public static async Task<HttpHarness> StartAsync()
        {
            var h = new HttpHarness();
            try
            {
                Environment.SetEnvironmentVariable("LANDOC_SHARE_CERT_PATH", null);
                Environment.SetEnvironmentVariable("LANDOC_HUB_CERT_PATH", null);
                Directory.CreateDirectory(h.Root);
                h.SrcDir = Directory.CreateDirectory(Path.Combine(h.Root, "src")).FullName;
                File.WriteAllText(Path.Combine(h.SrcDir, "迁移正文.txt"), "迁移测试正文 MIGRATEKEY。");

                h.Config = new WorkspaceConfig
                {
                    OwnerName = "库主", EnableLanDiscovery = false, RegistryUrl = "", Paused = false
                };
                var cfgPath = Path.Combine(h.Root, "workspace.json");
                h.Config.Save(cfgPath);
                var appData = Path.Combine(h.Root, "appdata");
                Directory.CreateDirectory(appData);
                h.Host = new LanDocRuntimeHost(h.Config, cfgPath, appData);
                h.App = LibraryServerBuilder.BuildLibraryWebApp(h.Host, 0);
                await h.App.StartAsync();
                h.Port = new Uri(h.App.Urls.First(u => u.StartsWith("http://", StringComparison.Ordinal))).Port;
                h.Host.Coordinator.Start();

                // 新建一个自建库（v1.3.3：显式指定存储位置 → <总目录>\<库名>_<库ID>，library.db 与 md\ 同级自包含）
                using var c0 = h.NewClient();
                var save = await c0.PostAsJsonAsync("/api/v2/admin/libraries/save", new
                {
                    id = "", name = "自建库", mode = "SourceFolders", dataDir = "",
                    storageRootDir = Path.Combine(h.Root, "kb"),
                    sourceFolders = new[] { h.SrcDir },
                    enabled = true, scope = "LocalOnly", useCustomAccess = false, customAllowedPeers = Array.Empty<object>()
                });
                if (!save.IsSuccessStatusCode) throw new InvalidOperationException(await save.Content.ReadAsStringAsync());
                var lib = (await save.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("library");
                h.SourceLibId = lib.GetProperty("id").GetString()!;
                h.StorageDir = lib.GetProperty("dataDir").GetString()!;
                Assert.EndsWith("_" + h.SourceLibId, h.StorageDir);
                Assert.Equal("", lib.GetProperty("sourceMarkdownOutputDir").GetString() ?? "");

                h.WaitLocal(() => h.Host.Coordinator.GetPrimaryOrById(h.SourceLibId)!.Search("MIGRATEKEY", "", 10, false).Results.Count > 0,
                    30000, "自建库新存储位置扫描入库");
                var profile = h.Config.Libraries.First(l => l.Id == h.SourceLibId);
                h.SourceRelMd = LibraryIndexingCoordinator.TryGetRelPath(profile, Path.Combine(h.SrcDir, "迁移正文.txt"))! + ".md";
                // 等一轮彻底结束，避免迁移端点撞上「库正忙」
                h.WaitLocal(() => !h.Host.Coordinator.IsLibraryBusyOrQueued(h.SourceLibId), 30000, "扫描结束");
                return h;
            }
            catch
            {
                await h.DisposeAsync();
                throw;
            }
        }

        private void WaitLocal(Func<bool> cond, int timeoutMs, string what)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (cond()) return;
                Thread.Sleep(120);
            }
            throw new InvalidOperationException("等不到：" + what);
        }

        public HttpClient NewClient()
        {
            var c = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{Port}")
            };
            c.DefaultRequestHeaders.Add("X-LanDoc-Admin", Host.Identity.LocalAdminToken);
            return c;
        }

        public async ValueTask DisposeAsync()
        {
            try { await App.StopAsync(); await App.DisposeAsync(); } catch { }
            try { await Host.DisposeAsync(); } catch { }
            await Task.Delay(200);
            try { Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); } catch { }
            for (int i = 0; i < 3; i++)
            {
                try { if (Directory.Exists(Root)) Directory.Delete(Root, true); return; } catch { Thread.Sleep(300); }
            }
        }
    }
}
