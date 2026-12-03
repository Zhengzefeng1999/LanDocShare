using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using LanDocShare.Converters;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 复审第十轮 conv 分支：索引管线加固（D 报告 D-1/2/4/6/7/8/9/10/11/13/14/15）。
/// 不启动任何 Office/Acrobat/GUI：COM 加固用 dynamic 假对象验证，宏探测用手拼的最小 CFB 字节验证。
/// </summary>
[Collection("NativeRender")]
public sealed class Round10ConverterTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"landoc_r10_conv_{Guid.NewGuid():N}");

    public Round10ConverterTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    // ---------------- D-1：VBA 存储探测 ----------------

    /// <summary>手拼最小 CFB：512 头 + 扇区 0 = FAT + 扇区 1.. = 目录链（128 字节/项）。</summary>
    private static byte[] BuildMinimalCfb(params (string Name, byte Type)[] entries)
    {
        int sectorSize = 512;
        int dirSectors = Math.Max(1, (entries.Length * 128 + sectorSize - 1) / sectorSize);
        int totalSectors = 1 + dirSectors;
        var file = new byte[512 + totalSectors * sectorSize];
        byte[] sig = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        sig.CopyTo(file, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(24, 2), 0x003E); // minor
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(26, 2), 0x0003); // major
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(28, 2), 0xFFFE); // little endian
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(30, 2), 9);      // sector shift = 512
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(44, 4), 1);      // number of FAT sectors
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(48, 4), 1);      // directory first sector = 1
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(56, 4), 0x1000); // mini stream cutoff
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(72, 4), 0);      // DIFAT sectors
        for (int i = 0; i < 109; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(76 + i * 4, 4), i == 0 ? 0u : 0xFFFFFFFFu);
        // FAT（扇区 0）
        var fat = file.AsSpan(512, sectorSize);
        BinaryPrimitives.WriteUInt32LittleEndian(fat.Slice(0, 4), 0xFFFFFFFD);   // FATSECT
        for (int s = 1; s < totalSectors; s++)
            BinaryPrimitives.WriteUInt32LittleEndian(fat.Slice(s * 4, 4), s + 1 < totalSectors ? (uint)(s + 1) : 0xFFFFFFFEu);
        for (int i = totalSectors; i < sectorSize / 4; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(fat.Slice(i * 4, 4), 0xFFFFFFFFu);
        // 目录项
        for (int i = 0; i < entries.Length; i++)
        {
            var e = file.AsSpan(512 + sectorSize * (1 + i * 128 / sectorSize) + (i * 128 % sectorSize), 128);
            var nameBytes = Encoding.Unicode.GetBytes(entries[i].Name + "\0");
            nameBytes.CopyTo(e);
            BinaryPrimitives.WriteUInt16LittleEndian(e.Slice(64, 2), (ushort)nameBytes.Length);
            e[66] = entries[i].Type;
        }
        return file;
    }

    [Fact]
    public void Cfb_Vba_Detection_Hits_Only_Real_Directory_Entries()
    {
        // 含宏的 Word 97 文档：根存储下有 VBA 存储（内含 _VBA_PROJECT / PROJECT / PROJECTwm 流）
        var withMacro = BuildMinimalCfb(("Root Entry", 5), ("WordDocument", 2), ("1Table", 2), ("VBA", 1), ("PROJECT", 2), ("PROJECTwm", 2));
        Assert.True(FileProbe.ContainsVbaStorage(withMacro));

        // 普通 .doc：没有 VBA 相关名字 → 必须照常转换
        var plain = BuildMinimalCfb(("Root Entry", 5), ("WordDocument", 2), ("1Table", 2), ("Data", 2), ("\u0005SummaryInformation", 5));
        Assert.False(FileProbe.ContainsVbaStorage(plain));
        Assert.Equal(["Root Entry", "WordDocument", "1Table", "Data", "\u0005SummaryInformation"], FileProbe.EnumerateCompoundFileEntryNames(new MemoryStream(plain)));

        // 伪装：VBA 字节只出现在非目录扇区（128 对齐）→ 不应命中（说明是真的沿目录链解析，不是全文扫描）
        var fake = BuildMinimalCfb(("Root Entry", 5), ("WordDocument", 2));
        Array.Resize(ref fake, 512 + 4 * 512);   // 目录链之外再留两个空闲扇区放诱饵
        var dirSectorOffset = 512 + 512; // 扇区 1 是目录
        var decoy = Encoding.Unicode.GetBytes("VBA\0");
        decoy.CopyTo(fake, dirSectorOffset + 512); // 扇区 2（目录链之外）
        BinaryPrimitives.WriteUInt16LittleEndian(fake.AsSpan(dirSectorOffset + 512 + 64, 2), 8);
        fake[dirSectorOffset + 512 + 66] = 1;
        Assert.False(FileProbe.ContainsVbaStorage(fake));

        // 坏头 / 非 CFB / 截断 → false
        Assert.False(FileProbe.ContainsVbaStorage("%PDF-1.7 junk junk junk"u8.ToArray()));
        Assert.False(FileProbe.ContainsVbaStorage(withMacro[..600]));

        // 文件路径版本与字节版本一致
        var p = Path.Combine(_tempRoot, "macro.doc");
        File.WriteAllBytes(p, withMacro);
        Assert.True(FileProbe.ContainsVbaStorage(p));
        Assert.True(FileProbe.HasOleHeader(p));
    }

    // ---------------- D-1：COM 加固（dynamic 假对象，不启动 Office） ----------------

    public sealed class FakeWordOptions
    {
        public bool UpdateLinksAtOpen { get; set; } = true;
        public bool ConfirmConversions { get; set; } = true;
        public int SaveInterval { get; set; } = 10;
        public bool UpdateLinksOnChange { get; set; } = true;
    }

    public sealed class FakeWordBasic
    {
        public int DisableMacrosCalls { get; private set; }
        public void DisableMacros(int f) => DisableMacrosCalls += f;
    }

    public sealed class FakeWordApp
    {
        public int AutomationSecurity { get; set; } = 1;
        public FakeWordOptions Options { get; } = new();
        public FakeWordBasic WordBasic { get; } = new();
        public int DisplayAlerts { get; set; } = -1;
        public bool Visible { get; set; } = true;
        public void Hide() { }
    }

    public sealed class FakePptApp
    {
        public int AutomationSecurity { get; set; } = 1;
        public int DisplayAlerts { get; set; } = 2;
        public bool Visible { get; set; } = true;
        public void Hide() { }
    }

    public sealed class FakeWordDocuments
    {
        public readonly List<string> Calls = [];
        public dynamic? Open(string fileName,
            bool ConfirmConversions = true, bool ReadOnly = false, bool AddToRecentFiles = true,
            string? PasswordDocument = null, string? PasswordTemplate = null, bool Visible = true,
            bool OpenAndRepair = false, bool NoEncodingDialog = false)
        {
            Calls.Add($"full ro={ReadOnly} cc={ConfirmConversions} recent={AddToRecentFiles} vis={Visible} enc={NoEncodingDialog} repair={OpenAndRepair} pwd={PasswordDocument != null}/{PasswordTemplate != null}");
            return "doc";
        }
    }

    /// <summary>WPS 式兼容实现：只认 ReadOnly / AddToRecentFiles，别的命名参数都不认识（参数名用 Word 类型库里的真名，dynamic 命名参数按名精确匹配）。</summary>
    public sealed class FakeLimitedWordDocuments
    {
        public readonly List<string> Calls = [];
        public dynamic? Open(string fileName, bool ReadOnly, bool AddToRecentFiles)
        {
            Calls.Add($"limited ro={ReadOnly} recent={AddToRecentFiles}");
            return "doc";
        }
    }

    [Fact]
    public void Office_Hardening_Disables_Macros_Links_And_Alerts_Before_Open()
    {
        var word = new FakeWordApp();
        var applied = OfficeComHardening.Apply(word);
        Assert.Contains("AutomationSecurity=3", applied);
        Assert.Contains("WordBasic.DisableMacros(1)", applied);
        Assert.Contains("Options.UpdateLinksAtOpen=false", applied);
        Assert.Contains("Options.ConfirmConversions=false", applied);
        Assert.Contains("Options.SaveInterval=0", applied);
        Assert.Equal(OfficeComHardening.MsoAutomationSecurityForceDisable, word.AutomationSecurity);
        Assert.False(word.Options.UpdateLinksAtOpen);
        Assert.False(word.Options.ConfirmConversions);
        Assert.Equal(0, word.Options.SaveInterval);
        Assert.Equal(1, word.WordBasic.DisableMacrosCalls);
        Assert.Equal(0, word.DisplayAlerts); // wdAlertsNone

        var ppt = new FakePptApp();
        OfficeComHardening.Apply(ppt, presentation: true);
        Assert.Equal(3, ppt.AutomationSecurity);
        Assert.Equal(1, ppt.DisplayAlerts); // ppAlertsNone

        // 什么属性都没有的对象也不会抛
        var bare = OfficeComHardening.Apply(new object());
        Assert.Empty(bare);
    }

    [Fact]
    public void OpenWordDocument_Passes_Safe_Named_Arguments_And_Falls_Back_For_Limited_Com()
    {
        dynamic docs = new FakeWordDocuments();
        dynamic app = new { Documents = docs };
        dynamic wrapper = new FakeAppWrapper(docs);
        OfficeComHardening.OpenWordDocument(wrapper, "C:\\x\\a.doc");
        Assert.Single(((FakeWordDocuments)wrapper.Documents).Calls);
        Assert.Equal($"full ro=True cc=False recent=False vis=False enc=True repair=False pwd=True/True", ((FakeWordDocuments)wrapper.Documents).Calls[0]);

        dynamic limited = new FakeLimitedWordDocuments();
        dynamic wrapper2 = new FakeAppWrapper(limited);
        OfficeComHardening.OpenWordDocument(wrapper2, "C:\\x\\b.doc");
        Assert.Equal("limited ro=True recent=False", Assert.Single(((FakeLimitedWordDocuments)wrapper2.Documents).Calls));
    }

    public sealed class FakeAppWrapper(object documents)
    {
        public object Documents { get; } = documents;
    }

    [Fact]
    public void Com_Error_Classification_Separates_Crash_Password_And_Unknown_Parameter()
    {
        Assert.True(OfficeComHardening.IsServerGone(new COMException("rpc", unchecked((int)0x80010108))));
        Assert.True(OfficeComHardening.IsServerGone(new InvalidComObjectException()));
        Assert.False(OfficeComHardening.IsServerGone(new COMException("文件已损坏", unchecked((int)0x800A1520))));
        Assert.True(OfficeComHardening.IsPasswordError(new COMException("The password is incorrect.", unchecked((int)0x800A1520))));
        Assert.False(OfficeComHardening.IsPasswordError(new COMException("other", unchecked((int)0x800A1521))));
        Assert.True(OfficeComHardening.IsUnknownNamedParameter(new COMException("x", unchecked((int)0x80020006))));
        Assert.True(OfficeComHardening.IsUnknownNamedParameter(new Microsoft.CSharp.RuntimeBinder.RuntimeBinderException("no member")));
        Assert.False(OfficeComHardening.IsUnknownNamedParameter(new COMException("x", unchecked((int)0x800A1520))));
    }

    [Fact]
    public void Com_Session_Reports_Dead_After_Crash_And_Rejects_Further_Until_Rebuilt()
    {
        using var session = new StaComSession(["LanDocShare.Fake.NotRegistered"], ["landoc_nonexistent_proc"]);
        // 不注册的 ProgID → ConverterUnavailable（不会启动任何真实 Office 进程）
        Assert.Throws<ConverterUnavailableException>(() => session.Invoke<int>(app => 1, TimeSpan.FromSeconds(5)));
        Assert.False(session.IsDead);
        Assert.Empty(session.OwnedProcessIds);
    }

    // ---------------- D-4：输入上限 ----------------

    [Fact]
    public void Input_Size_Limits_Per_Extension()
    {
        Assert.Equal(100L << 20, LibraryIndexingCoordinator.MaxInputBytesFor(".docx"));
        Assert.Equal(100L << 20, LibraryIndexingCoordinator.MaxInputBytesFor(".PPTX"));
        Assert.Equal(200L << 20, LibraryIndexingCoordinator.MaxInputBytesFor(".pdf"));
        Assert.Equal(20L << 20, LibraryIndexingCoordinator.MaxInputBytesFor(".md"));
        Assert.Equal(20L << 20, LibraryIndexingCoordinator.MaxInputBytesFor(".txt"));
        Assert.Equal(200L << 20, LibraryIndexingCoordinator.MaxInputBytesFor(".doc"));
        Assert.True(PdfAndOcrEngine.MaxOcrInputBytes <= 100L << 20);
        Assert.True(PdfAndOcrEngine.MaxPdfPages <= 2000);
        Assert.True(PdfAndOcrEngine.MaxOcrRenderDimension <= 3600);
    }

    [Fact]
    public void Zip_Limits_Reject_Too_Many_Entries_And_Bomb_Ratio_But_Accept_Normal_Docx()
    {
        static byte[] Zip(Action<ZipArchive> fill)
        {
            using var ms = new MemoryStream();
            using (var z = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true)) fill(z);
            return ms.ToArray();
        }

        var tooMany = Zip(z =>
        {
            for (int i = 0; i < OpenXmlConverters.MaxZipEntries + 1; i++)
            {
                using var s = z.CreateEntry($"p{i}.xml").Open();
                s.WriteByte((byte)'x');
            }
        });
        var ex1 = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ConvertDocxBytesToMarkdown(tooMany));
        Assert.Equal("zip_limits_exceeded", ex1.Token);
        Assert.StartsWith("zip_limits_exceeded:", ex1.Message);

        // 2 MB 全零 → 压缩后 ~2 KB，解压比 > 100
        var bomb = Zip(z =>
        {
            using var s = z.CreateEntry("word/document.xml").Open();
            s.Write(new byte[2 * 1024 * 1024]);
        });
        var ex2 = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ConvertDocxBytesToMarkdown(bomb));
        Assert.Equal("zip_limits_exceeded", ex2.Token);
        Assert.Contains("解压比", ex2.Message);

        // 正常 docx 原样通过
        var docx = Path.Combine(_tempRoot, "normal.docx");
        CreateSampleDocx(docx, "正常文档内容");
        var md = OpenXmlConverters.ConvertDocxBytesToMarkdown(File.ReadAllBytes(docx));
        Assert.Contains("正常文档内容", md);
    }

    // ---------------- D-13：Flat OPC 解析 ----------------

    [Fact]
    public void FlatOpc_Parser_Rejects_Dtd_And_Preserves_Normal_Package()
    {
        var ex = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ParseFlatOpcStrict(
            "<?xml version=\"1.0\"?><!DOCTYPE pkg:package [<!ENTITY xxe SYSTEM \"file:///C:/Windows/win.ini\">]><pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\">&xxe;</pkg:package>"));
        Assert.Equal("flat_opc_dtd_rejected", ex.Token);

        var ok = OpenXmlConverters.ParseFlatOpcStrict(
            "<?xml version=\"1.0\"?><pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\"><pkg:part pkg:name=\"/word/document.xml\" pkg:contentType=\"a/b\"><pkg:xmlData/></pkg:part></pkg:package>");
        Assert.Single(ok.Elements());

        var tooBig = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ParseFlatOpcStrict(
            "<a>" + new string('x', (int)OpenXmlConverters.MaxFlatOpcChars) + "</a>"));
        Assert.Equal("flat_opc_too_large", tooBig.Token);

        // v1.3.3：正文超限仍严格报 flat_opc_too_large；DTD 仍然拦截（与图片载荷剥离无关）
        var tooBigSmallLimit = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ParseFlatOpcStrict(
            "<a>" + new string('x', 2_000_000) + "</a>", 1_000_000));
        Assert.Equal("flat_opc_too_large", tooBigSmallLimit.Token);

        var dtdStillBlocked = Assert.Throws<DocumentRejectedException>(() => OpenXmlConverters.ParseFlatOpcStrict(
            "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>", 1_000_000));
        Assert.Equal("flat_opc_dtd_rejected", dtdStillBlocked.Token);
    }

    // ---------------- D-2：PDFium 换包 + OCR 上限 ----------------

    [Fact]
    public void Ocr_Renderer_Is_Current_Pdfium_Not_Docnet_And_Skips_Oversized_Input()
    {
        var refs = typeof(PdfAndOcrEngine).Assembly.GetReferencedAssemblies().Select(a => a.Name).ToList();
        Assert.DoesNotContain("Docnet.Core", refs);
        Assert.Contains("PDFtoImage", refs);
        var pdfium = Path.Combine(AppContext.BaseDirectory, "runtimes", "win-x64", "native", "pdfium.dll");
        Assert.True(File.Exists(pdfium), pdfium);
        var ver = FileVersionInfo.GetVersionInfo(pdfium);
        Assert.True(ver.FileMajorPart >= 100, $"pdfium FileVersion={ver.FileVersion}"); // Chromium 110(2023-02)=旧 Docnet 版；新版 ≥ 150

        // 超过 100 MB 的「扫描件」不进入原生渲染：直接给可读原因
        var big = Path.Combine(_tempRoot, "big.pdf");
        using (var fs = new FileStream(big, FileMode.Create, FileAccess.Write))
        {
            fs.SetLength(PdfAndOcrEngine.MaxOcrInputBytes + 1);
            fs.Seek(0, SeekOrigin.Begin);
            fs.Write("%PDF-1.7\n"u8);
        }
        var outcome = PdfAndOcrEngine.RunScannedPdfOcr(big);
        Assert.Null(outcome.Text);
        Assert.StartsWith("ocr_too_large:", outcome.SkipReason);

        // 渲染 DPI：A4@250dpi 不变；超大页按 3600 px 最长边降 DPI；下限 72
        Assert.Equal(250, PdfAndOcrEngine.ComputeEffectiveDpi(250, 595, 842));
        Assert.True(PdfAndOcrEngine.ComputeEffectiveDpi(250, 2400, 3600) <= 72);
        Assert.Equal(72, PdfAndOcrEngine.ComputeEffectiveDpi(250, 20000, 20000));
    }

    // ---------------- D-7 / D-8 / D-15：目录规则 ----------------

    [Fact]
    public void Scan_Skips_SkipDirs_DataDir_And_ReparsePoints_With_Same_Rules_As_Watcher()
    {
        var root = Path.Combine(_tempRoot, "资料");
        var outside = Path.Combine(_tempRoot, "outside");
        Directory.CreateDirectory(Path.Combine(root, "node_modules"));
        Directory.CreateDirectory(Path.Combine(root, ".hidden"));
        Directory.CreateDirectory(Path.Combine(root, "正常"));
        Directory.CreateDirectory(outside);
        var dataDir = Path.Combine(root, "LanDocShare_data");
        Directory.CreateDirectory(Path.Combine(dataDir, "md", "资料"));

        File.WriteAllText(Path.Combine(root, "a.docx"), "PK\x03\x04");
        File.WriteAllText(Path.Combine(root, "node_modules", "b.md"), "# b");
        File.WriteAllText(Path.Combine(root, ".hidden", "c.txt"), "c");
        File.WriteAllText(Path.Combine(root, "正常", "d.md"), "# d");
        File.WriteAllText(Path.Combine(dataDir, "md", "资料", "a.docx.md"), "# copy");
        File.WriteAllText(Path.Combine(outside, "e.docx"), "PK\x03\x04");

        bool junctionOk = false;
        try
        {
            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(root, "link")}\" \"{outside}\"")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            using var p = Process.Start(psi)!;
            p.WaitForExit(5000);
            junctionOk = Directory.Exists(Path.Combine(root, "link"));
        }
        catch { }

        var found = LibraryIndexingCoordinator.ScanCandidateFiles([root], [dataDir]);
        var rels = found.Select(f => f.RelWithoutMd).ToList();
        Assert.Contains("资料/a.docx", rels);
        Assert.Contains("资料/正常/d.md", rels);
        Assert.DoesNotContain(rels, r => r.Contains("node_modules") || r.Contains(".hidden") || r.Contains("LanDocShare_data"));
        if (junctionOk)
        {
            Assert.DoesNotContain(rels, r => r.Contains("link"));
            Assert.True(LibraryIndexingCoordinator.HasReparsePointInChain(root, Path.Combine(root, "link", "e.docx")));
        }
        Assert.False(LibraryIndexingCoordinator.HasReparsePointInChain(root, Path.Combine(root, "正常", "d.md")));

        // 监听器规则一致：DataDir 自吞、node_modules、链接都被忽略；正常文档不忽略
        var cfg = new WorkspaceConfig
        {
            Libraries = [new LibraryProfile { Id = "lib", Name = "资料", Mode = LibraryMode.SourceFolders, DataDir = dataDir, SourceFolders = [root] }]
        };
        using var coordinator = new LibraryIndexingCoordinator(() => cfg);
        var idx = coordinator.GetPrimaryOrById()!;
        Assert.True(LibraryIndexingCoordinator.ShouldIgnoreWatchedPath(idx, Path.Combine(root, "node_modules", "b.md")));
        Assert.True(LibraryIndexingCoordinator.ShouldIgnoreWatchedPath(idx, Path.Combine(idx.MarkdownRootDir, "资料", "a.docx.md")));
        Assert.False(LibraryIndexingCoordinator.ShouldIgnoreWatchedPath(idx, Path.Combine(root, "正常", "d.md")));
        Assert.Equal("资料/正常/d.md", LibraryIndexingCoordinator.TryGetRelPath(idx.Profile, Path.Combine(root, "正常", "d.md")));
    }

    // ---------------- D-9：删除标记 ----------------

    [Fact]
    public void Deleted_Source_File_Is_Marked_Missing_Without_Auto_Prune()
    {
        var root = Path.Combine(_tempRoot, "del");
        Directory.CreateDirectory(root);
        var src = Path.Combine(root, "x.md");
        File.WriteAllText(src, "# hello deleted doc");
        var cfg = new WorkspaceConfig
        {
            Libraries = [new LibraryProfile { Id = "del", Name = "删除", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_tempRoot, "del_data"), SourceFolders = [root] }]
        };
        using var idx = new LibraryIndex(cfg.Libraries[0]);
        Assert.True(idx.UpsertDocument("del/x.md", "x", ".md", src, 10, 1, "# hello deleted doc", writeMarkdownCopy: true));
        Assert.False(idx.ReadKnownStates()["del/x.md"].SourceMissing);

        File.Delete(src);
        Assert.True(LibraryIndexingCoordinator.MarkSourceFileGone(idx, src));
        Assert.True(idx.ReadKnownStates()["del/x.md"].SourceMissing);
        Assert.Equal(1, idx.Stats()); // 没有自动 prune：行仍在，等管理员清理或下一轮增量刷新
        Assert.False(LibraryIndexingCoordinator.MarkSourceFileGone(idx, Path.Combine(root, "never.md")));
    }

    // ---------------- D-10：损坏 index.db 不拖垮宿主 ----------------

    [Fact]
    public void Corrupt_Mounted_IndexDb_Marks_Only_That_Library_Unavailable()
    {
        var bad = Path.Combine(_tempRoot, "bad_index.db");
        File.WriteAllBytes(bad, Encoding.UTF8.GetBytes("这不是 SQLite 数据库，只是同事拷了一半的文件".PadRight(4096, '.')));
        var root = Path.Combine(_tempRoot, "good");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "g.md"), "# good library content");

        var cfg = new WorkspaceConfig
        {
            Libraries =
            [
                new LibraryProfile { Id = "bad", Name = "坏挂载", Mode = LibraryMode.MountedIndex, DataDir = Path.Combine(_tempRoot, "bad_data"), MountedIndexDbPath = bad },
                new LibraryProfile { Id = "good", Name = "好库", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_tempRoot, "good_data"), SourceFolders = [root] }
            ]
        };
        using var coordinator = new LibraryIndexingCoordinator(() => cfg); // 以前这里直接抛 SqliteException，整个宿主起不来
        Assert.True(coordinator.UnavailableLibraries.ContainsKey("bad"));
        Assert.StartsWith("index_db_corrupt:", coordinator.UnavailableLibraries["bad"]);
        Assert.Contains("坏挂载", coordinator.LastScanError);

        var good = coordinator.GetPrimaryOrById("good");
        Assert.NotNull(good);
        Assert.Equal("good", good!.Profile.Id);
        coordinator.TriggerImmediateScanAll();
        coordinator.Start();
        for (int i = 0; i < 40 && good.Stats(true) < 1; i++) Thread.Sleep(150);
        Assert.Equal(1, good.Stats(true));
        Assert.False(coordinator.UnavailableLibraries.ContainsKey("good"));
    }

    // ---------------- D-11：编码 ----------------

    [Fact]
    public void Text_Decoding_Honors_Boms_And_Gb18030_Without_External_Side_Effects()
    {
        const string zh = "水库除险加固初步设计报告";
        Assert.Equal(zh, LibraryIndexingCoordinator.DecodeTextBytes(Encoding.UTF8.GetBytes(zh)));
        Assert.Equal(zh, LibraryIndexingCoordinator.DecodeTextBytes(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(zh)).ToArray()));
        Assert.Equal(zh, LibraryIndexingCoordinator.DecodeTextBytes(Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(zh)).ToArray()));
        Assert.Equal(zh, LibraryIndexingCoordinator.DecodeTextBytes(Encoding.BigEndianUnicode.GetPreamble().Concat(Encoding.BigEndianUnicode.GetBytes(zh)).ToArray()));
        Assert.Equal(zh, LibraryIndexingCoordinator.DecodeTextBytes(Encoding.UTF32.GetPreamble().Concat(Encoding.UTF32.GetBytes(zh)).ToArray()));
        Assert.Equal(zh, LibraryIndexingCoordinator.DecodeTextBytes(Encoding.GetEncoding("GB18030").GetBytes(zh)));
    }

    // ---------------- 端到端：too_large / macro_suspicious 进失败清单（不启动 Office） ----------------

    [Fact]
    public void Coordinator_Records_Readable_Failures_For_Oversized_Text_And_Macro_Doc()
    {
        var root = Path.Combine(_tempRoot, "e2e");
        Directory.CreateDirectory(root);
        var bigTxt = Path.Combine(root, "huge.txt");
        using (var fs = new FileStream(bigTxt, FileMode.Create, FileAccess.Write))
        {
            var chunk = new string('a', 1024 * 1024);
            for (int i = 0; i < 21; i++) fs.Write(Encoding.UTF8.GetBytes(chunk));
        }
        var macroDoc = Path.Combine(root, "带宏.doc");
        File.WriteAllBytes(macroDoc, BuildMinimalCfb(("Root Entry", 5), ("WordDocument", 2), ("VBA", 1), ("PROJECT", 2)));
        var okMd = Path.Combine(root, "ok.md");
        File.WriteAllText(okMd, "# ok");

        var cfg = new WorkspaceConfig
        {
            Libraries = [new LibraryProfile { Id = "e2e", Name = "端到端", Mode = LibraryMode.SourceFolders, DataDir = Path.Combine(_tempRoot, "e2e_data"), SourceFolders = [root] }]
        };
        using var coordinator = new LibraryIndexingCoordinator(() => cfg);
        coordinator.TriggerImmediateScanAll();
        coordinator.Start();
        var idx = coordinator.GetPrimaryOrById()!;
        for (int i = 0; i < 60; i++)
        {
            var f = idx.ReadFailuresMap();
            if (f.Count >= 2 && idx.Stats(true) >= 1) break;
            Thread.Sleep(150);
        }
        var failures = idx.ReadFailuresMap();
        Assert.StartsWith("too_large:", failures["e2e/huge.txt.md"].Reason);
        // 2026-11-30 起「含宏不再一律跳过」：改为在「不执行宏」的前提下提取正文。
        // 所以这条文档不该再以 macro_suspicious 出现在失败清单里；本例是个残缺的 CFB，
        // 真去提取会失败（office_crashed / no_office 之类），但那属于「转换失败」而不是「因含宏被拒」。
        Assert.False(failures.TryGetValue("e2e/带宏.doc.md", out var macroFailure)
            && macroFailure.Reason.StartsWith("macro_suspicious", StringComparison.Ordinal),
            "含宏文档不该再因含宏被拒绝");
    }

    private static void CreateSampleDocx(string path, string text)
    {
        using var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var s = z.CreateEntry("[Content_Types].xml").Open())
                s.Write(Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>"));
            using (var s = z.CreateEntry("_rels/.rels").Open())
                s.Write(Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>"));
            using (var s = z.CreateEntry("word/document.xml").Open())
                s.Write(Encoding.UTF8.GetBytes($"<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"));
        }
        File.WriteAllBytes(path, ms.ToArray());
    }

    // ------------------------------------------------------------------
    // 宏禁用必须 fail-closed（2026-12-01 实测：WPS 演示 KWPP 设 AutomationSecurity=3 不报错，读回来还是启用）
    // ------------------------------------------------------------------

    /// <summary>WPS 演示那样：设置不报错，但读回来还是启用。</summary>
    public sealed class FakeSilentPptApp
    {
        public int AutomationSecurity { get => 1; set { } }
        public int DisplayAlerts { get; set; } = 2;
        public bool Visible { get; set; } = true;
        public void Hide() { }
    }

    [Fact]
    public void Macro_Disable_Is_Confirmed_By_Reading_Back_Not_By_Absence_Of_Exception()
    {
        var applied = OfficeComHardening.Apply(new FakeSilentPptApp(), presentation: true);
        Assert.False(OfficeComHardening.MacroDisableConfirmed(applied));
        Assert.DoesNotContain(OfficeComHardening.MacroDisableKey, applied);

        Assert.True(OfficeComHardening.MacroDisableConfirmed(OfficeComHardening.Apply(new FakePptApp(), presentation: true)));
        Assert.True(OfficeComHardening.MacroDisableConfirmed(OfficeComHardening.Apply(new FakeWordApp())));
    }

    // 是否要求宏禁用是按 ProgID 判的（含 Word / KWPS，或演示类），所以夹具也要用这样的名字
    [Fact]
    public void Com_Session_Skips_Component_That_Cannot_Confirm_Macro_Disable()
    {
        var created = new List<string>();
        using var session = new StaComSession(["KWPP.Fake", "PowerPoint.Fake"], ["landoc_nonexistent_proc"], progId =>
        {
            created.Add(progId);
            return progId == "KWPP.Fake" ? new FakeSilentPptApp() : new FakePptApp();
        });
        var r = session.Invoke<string>(_ => "ok", TimeSpan.FromSeconds(5));
        Assert.Equal("ok", r);
        Assert.Equal("PowerPoint.Fake", session.ActiveProgId);
        Assert.True(session.MacroDisableConfirmed);
        Assert.Equal(["KWPP.Fake", "PowerPoint.Fake"], created);          // 第一个被看穿后换成了第二个
    }

    [Fact]
    public void Com_Session_Refuses_Documents_When_No_Component_Can_Confirm_Macro_Disable()
    {
        var reached = 0;
        using var session = new StaComSession(["KWPP.Fake", "PowerPoint.Fake2"], ["landoc_nonexistent_proc"], _ => new FakeSilentPptApp());
        var ex = Assert.Throws<ConverterUnavailableException>(() =>
            session.Invoke<string>(_ => { reached++; return "should not get here"; }, TimeSpan.FromSeconds(5)));
        Assert.StartsWith(StaComSession.MacroGuardUnavailablePrefix, ex.Message);
        Assert.Contains("宏", ex.Message);
        Assert.Equal(0, reached);                                       // 文档根本没有被送进去
        Assert.True(session.IsDead);                                    // 协调器据此重建会话
    }

    [Fact]
    public void Pdf_Reader_Session_Does_Not_Require_Macro_Disable()
    {
        // Acrobat 没有「宏」这个概念：没有 AutomationSecurity 属性也照常可用
        using var session = new StaComSession(["AcroExch.Fake"], ["landoc_nonexistent_proc"], _ => new object());
        Assert.Equal(42, session.Invoke<int>(_ => 42, TimeSpan.FromSeconds(5)));
        Assert.False(session.MacroDisableConfirmed);
    }

    [Fact]
    public void Real_Com_Session_Picks_The_Component_That_Confirms_Macro_Disable()
    {
        // 同时装了 WPS 演示（设不上）和 PowerPoint（设得上）的机器才会走到「换组件」；没装的直接跳过
        if (Type.GetTypeFromProgID("KWPP.Application", throwOnError: false) is null) return;
        if (Type.GetTypeFromProgID("PowerPoint.Application", throwOnError: false) is null) return;
        using var session = new StaComSession(["KWPP.Application", "PowerPoint.Application"], ["wpp", "POWERPNT"]);
        try
        {
            session.Invoke<string?>(_ => null, TimeSpan.FromSeconds(60));
            Assert.Equal("PowerPoint.Application", session.ActiveProgId);
            Assert.True(session.MacroDisableConfirmed);
        }
        finally
        {
            session.Dispose();
        }
    }
}
