using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using LanDocShare.Core.Models;
using Windows.Globalization;
using Windows.Media.Ocr;

namespace LanDocShare.Converters;

public enum FileContentKind
{
    Plain,
    Encrypted,
    Blocked,
    /// <summary>
    /// v1.3.3：非空文件，但头部不在白名单里（既不是加密头、OLE、PK、PDF，也不是老 WPS / RTF / Word XML 伪装）。
    /// 与 <see cref="Blocked"/> 区分：Blocked 是「真的读不到/0 字节」，这个是「读得到但认不出格式」，
    /// 界面文案不能再误导用户以为源文件是 0 字节。
    /// </summary>
    UnsupportedHeader
}

/// <summary>
/// v1.3.3：Classify 的带原因版本。Kind 与 <see cref="FileProbe.Classify(string)"/> 一致，
/// Reason 是可直接落失败清单的中文原因（unsupported_header 时带前 8 字节十六进制）。
/// </summary>
public readonly record struct FileProbeResult(FileContentKind Kind, string Reason)
{
    public bool IsPlain => Kind == FileContentKind.Plain;
    public bool IsRunnable => Kind is FileContentKind.Plain or FileContentKind.Encrypted;
}

/// <summary>
/// 输入被拒绝/超过硬上限：Message 固定为「token: 可读原因」，直接进入失败清单（复审第十轮 D-4/D-1）。
/// </summary>
public sealed class DocumentRejectedException(string token, string detail) : IOException($"{token}: {detail}")
{
    public string Token { get; } = token;
    public string Detail { get; } = detail;
}

public sealed record EnvironmentHealthReport(
    bool HasOfficeOrWpsWriter,
    string WriterProvider,
    bool HasPowerPointOrWpp,
    string PptProvider,
    bool HasAdobeAcrobat,
    bool HasDisguisePdfTool,
    bool HasWindowsNativeOcr,
    bool HasTesseractFallback,
    string OcrDescription);

public static class FileProbe
{
    // 单位透明加密文件头前 4 字节 17DA5FA0 (完整 8 字节 17da5fa01633cd9a)
    private static readonly byte[] EncryptedPrefix = [0x17, 0xDA, 0x5F, 0xA0];
    private static readonly byte[] ZipPrefix = [0x50, 0x4B, 0x03, 0x04];
    private static readonly byte[] OlePrefix = [0xD0, 0xCF, 0x11, 0xE0];
    private static readonly byte[] PdfPrefix = "%PDF"u8.ToArray();
    // v1.3.3：老版金山 WPS 2000/2001 原生二进制头 90 FF 57 50 53 32 30 30（= 90 FF "WPS200"）
    private static readonly byte[] LegacyWpsPrefix = [0x90, 0xFF, 0x57, 0x50, 0x53, 0x32, 0x30, 0x30];
    // v1.3.3：经典老 WPS 头（WPS for DOS / 早期版本 .wps）
    private static readonly byte[] ClassicWpsPrefix = [0xFF, 0x00, 0x02, 0x00];
    // v1.3.3：RTF 伪装 .doc / .wps
    private static readonly byte[] RtfPrefix = "{\\rtf"u8.ToArray();

    /// <summary>v1.3.3：这些扩展名额外接受老 WPS / RTF / Word XML 伪装头（最终都走 WPS/Word COM 且强制禁用宏）。</summary>
    private static readonly HashSet<string> LegacyOfficeExts = new(StringComparer.OrdinalIgnoreCase) { ".wps", ".doc", ".docx" };

    private static readonly string[] AcrobatCandidates =
    [
        @"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
        @"C:\Program Files (x86)\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
        @"C:\Program Files (x86)\Adobe\Acrobat 11.0\Acrobat\Acrobat.exe"
    ];

    public static FileContentKind Classify(string filePath) => ClassifyDetailed(filePath).Kind;

    /// <summary>
    /// v1.3.3：带原因的版本（保持 <see cref="Classify(string)"/> 签名向后兼容）。
    /// 重点是把「真读不到 / 0 字节」与「读得到但文件头不识别」分开，不再把后者说成 0 字节：
    ///   · fs.Length == 0 / 打开失败 / 权限拒绝 → Blocked + unreadable
    ///   · 非空且头不在白名单 → UnsupportedHeader + unsupported_header: 文件头格式不识别（头部 12-34-...）
    /// </summary>
    public static FileProbeResult ClassifyDetailed(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length == 0) return new FileProbeResult(FileContentKind.Blocked, "unreadable");

            var ext = Path.GetExtension(filePath).ToLowerInvariant();

            // 读前 32 字节：老 WPS 头 8 字节、RTF 头 5 字节、XML/HTML 头要跳过 BOM 与空白
            Span<byte> head = stackalloc byte[32];
            int read = fs.Read(head);
            var buf = head[..Math.Max(read, 0)];

            if (buf.Length >= 4 && buf[..4].SequenceEqual(EncryptedPrefix))
                return new FileProbeResult(FileContentKind.Encrypted, "encrypted");
            if (buf.Length >= 4 && (buf[..4].SequenceEqual(ZipPrefix) || buf[..4].SequenceEqual(OlePrefix) || buf[..4].SequenceEqual(PdfPrefix)))
                return new FileProbeResult(FileContentKind.Plain, "plain");
            if (ext is ".md" or ".txt")
                return new FileProbeResult(FileContentKind.Plain, "plain");

            // v1.3.3：老式 WPS / RTF / Word XML 伪装的 Office 扩展名白名单（都交回 WPS/Word COM，且强制禁用宏）
            if (LegacyOfficeExts.Contains(ext) && IsLegacyOfficeHead(buf))
                return new FileProbeResult(FileContentKind.Plain, "plain");

            // 读得到、非空，但头不在白名单：是「认不出格式」，不是「读不到」
            return new FileProbeResult(FileContentKind.UnsupportedHeader,
                $"unsupported_header: 文件头格式不识别（头部 {HexHead(buf)}），可能是损坏或特殊旧格式");
        }
        catch
        {
            return new FileProbeResult(FileContentKind.Blocked, "unreadable");
        }
    }

    /// <summary>
    /// v1.3.3：老式 Office 兼容文件头识别（针对 .wps/.doc/.docx 扩展名）：
    ///   1) 老版金山 WPS 2000/2001 原生头 90 FF 57 50 53 32 30 30；
    ///   2) 经典老 WPS 头 FF 00 02 00；
    ///   3) RTF 伪装（{\rtf）；
    ///   4) Word XML / HTML / MHTML 伪装（可选 UTF-8 BOM + 前导空白后的 &lt;?xml / &lt;!doctype html / &lt;html / MIME-Version:，忽略大小写）。
    /// </summary>
    public static bool IsLegacyOfficeHead(ReadOnlySpan<byte> head)
    {
        if (head.Length >= LegacyWpsPrefix.Length && head[..LegacyWpsPrefix.Length].SequenceEqual(LegacyWpsPrefix)) return true;
        if (head.Length >= ClassicWpsPrefix.Length && head[..ClassicWpsPrefix.Length].SequenceEqual(ClassicWpsPrefix)) return true;
        if (head.Length >= RtfPrefix.Length && head[..RtfPrefix.Length].SequenceEqual(RtfPrefix)) return true;

        // 去掉 UTF-8 BOM 与前导空白（空格 / Tab / CR / LF），再看文本型头
        var i = 0;
        if (head.Length >= 3 && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF) i = 3;
        while (i < head.Length && head[i] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n') i++;
        var text = Encoding.Latin1.GetString(head[i..]).TrimStart();
        if (text.Length == 0) return false;
        if (text.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase)) return true;
        if (text.StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase)) return true;
        if (text.StartsWith("<html", StringComparison.OrdinalIgnoreCase)) return true;
        if (text.StartsWith("MIME-Version:", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>头部字节的可读十六进制（最多 8 字节，形如 12-34-56-78）。</summary>
    public static string HexHead(ReadOnlySpan<byte> head, int maxBytes = 8)
    {
        var n = Math.Min(head.Length, Math.Max(1, maxBytes));
        if (n <= 0) return "(空)";
        return string.Join("-", head[..n].ToArray().Select(b => b.ToString("X2")));
    }

    public static bool IsOoxmlZip(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Span<byte> head = stackalloc byte[4];
            return fs.Read(head) == 4 && head.SequenceEqual(ZipPrefix);
        }
        catch
        {
            return false;
        }
    }

    public static bool HasOleHeader(ReadOnlySpan<byte> head) => head.Length >= 4 && head.SequenceEqual(OlePrefix);

    public static bool HasOleHeader(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Span<byte> head = stackalloc byte[4];
            return fs.Read(head) == 4 && head.SequenceEqual(OlePrefix);
        }
        catch
        {
            return false;
        }
    }

    // ---------------- VBA 存储探测（复审第十轮 D-1：带宏的 .doc/.ppt 一律不交给 Office COM） ----------------

    /// <summary>
    /// Office 二进制文档里 VBA 工程所在的存储/流名称（Word/Excel/PowerPoint 共用）。
    /// 只有目录项中真的出现这些名字才判定含宏；普通 .doc 的 WordDocument/1Table/Data 等不会命中。
    /// </summary>
    public static readonly HashSet<string> VbaStorageNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "VBA", "_VBA_PROJECT", "VBAProject", "PROJECT", "PROJECTwm"
    };

    /// <summary>
    /// 解析 OLE 复合文档（CFB）目录，判断是否含 VBA 存储。
    /// 做法：校验头 → 从 DIFAT 读 FAT → 沿目录起始扇区走链 → 逐 128 字节目录项读名字。
    /// 只按需读取头/FAT/目录扇区，不把整个文件读进内存；任何解析异常都返回 false（不误拒），
    /// 真正含宏的文件其 VBA 目录项一定在目录链上，不会漏。
    /// </summary>
    /// <summary>The names found at all. Null = couldn't parse. Same walker as ContainsVbaStorage but tells you which.</summary>
    public static List<string> FindVbaStorageNames(string filePath)
    {
        var hits = new List<string>();
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 512) return hits;
            foreach (var name in EnumerateCompoundFileEntryNames(fs))
                if (VbaStorageNames.Contains(name)) hits.Add(name);
        }
        catch { }
        return hits;
    }

    public static bool ContainsVbaStorage(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 512) return false;
            foreach (var name in EnumerateCompoundFileEntryNames(fs))
            {
                if (VbaStorageNames.Contains(name))
                    return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    public static bool ContainsVbaStorage(ReadOnlySpan<byte> file)
    {
        using var ms = new MemoryStream(file.ToArray(), writable: false);
        foreach (var name in EnumerateCompoundFileEntryNames(ms))
        {
            if (VbaStorageNames.Contains(name))
                return true;
        }
        return false;
    }

    /// <summary>只读取 CFB 目录项名字（用于探测），解析失败返回空序列。</summary>
    public static List<string> EnumerateCompoundFileEntryNames(Stream stream)
    {
        var names = new List<string>();
        Span<byte> header = stackalloc byte[512];
        if (!ReadExactly(stream, 0, header)) return names;
        // 完整签名 D0 CF 11 E0 A1 B1 1A E1
        if (!header.Slice(0, 4).SequenceEqual(OlePrefix) || header[4] != 0xA1 || header[5] != 0xB1 || header[6] != 0x1A || header[7] != 0xE1)
            return names;

        ushort sectorShift = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(30, 2));
        if (sectorShift < 7 || sectorShift > 20) return names;
        int sectorSize = 1 << sectorShift;
        long length = stream.CanSeek ? stream.Length : long.MaxValue;

        uint dirStart = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(48, 4));
        uint difatStart = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(68, 4));
        uint difatCount = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(72, 4));
        const uint FreeSect = 0xFFFFFFFF, EndOfChain = 0xFFFFFFFE;

        bool TryReadSector(uint sector, out byte[]? buffer)
        {
            long offset = ((long)sector + 1) * sectorSize;
            if (sector > 0x7FFFFFF || offset + sectorSize > length)
            {
                buffer = null;
                return false;
            }
            var buf = new byte[sectorSize];
            buffer = ReadExactly(stream, offset, buf) ? buf : null;
            return buffer is not null;
        }

        // 1) 从 DIFAT 收集 FAT 扇区号：头内 109 项 + DIFAT 链
        var fatSectors = new List<uint>();
        for (int i = 0; i < 109; i++)
        {
            uint s = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(76 + i * 4, 4));
            if (s is not (FreeSect or EndOfChain)) fatSectors.Add(s);
        }
        int perDifat = sectorSize / 4 - 1;
        int difatSectorsToRead = (int)Math.Min(difatCount, 64_000u);
        uint cur = difatStart;
        for (int n = 0; n < difatSectorsToRead && cur is not (FreeSect or EndOfChain); n++)
        {
            if (!TryReadSector(cur, out var difatSector) || difatSector is null) break;
            for (int i = 0; i < perDifat; i++)
            {
                uint s = BinaryPrimitives.ReadUInt32LittleEndian(difatSector.AsSpan(i * 4, 4));
                if (s is not (FreeSect or EndOfChain)) fatSectors.Add(s);
            }
            cur = BinaryPrimitives.ReadUInt32LittleEndian(difatSector.AsSpan(perDifat * 4, 4));
        }

        // 2) 读 FAT 表（链表覆盖全部扇区；上限与文件大小成正比，200 MB 文件约 1.6 MB）
        var fat = new List<uint>(fatSectors.Count * (sectorSize / 4));
        foreach (var fs in fatSectors)
        {
            if (!TryReadSector(fs, out var sec) || sec is null) return names;
            for (int off = 0; off + 4 <= sec.Length; off += 4)
                fat.Add(BinaryPrimitives.ReadUInt32LittleEndian(sec.AsSpan(off, 4)));
        }
        if (fat.Count == 0 || dirStart >= fat.Count) return names;

        // 3) 沿目录链逐扇区、逐 128 字节条目读名字
        var visited = new HashSet<uint>();
        uint dirSector = dirStart;
        while (dirSector is not (FreeSect or EndOfChain) && visited.Add(dirSector))
        {
            if (dirSector >= fat.Count || !TryReadSector(dirSector, out var sec) || sec is null) break;
            for (int off = 0; off + 128 <= sec.Length; off += 128)
            {
                var entry = sec.AsSpan(off, 128);
                int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(entry.Slice(64, 2));
                byte type = entry[66];
                // 名字长度含结尾 NULL（必须为偶数）；对象类型只认 存储=1 / 流=2 / 根=5
                if (nameLen < 2 || nameLen > 64 || (nameLen & 1) != 0 || type is not (1 or 2 or 5))
                    continue;
                string name = Encoding.Unicode.GetString(entry.Slice(0, nameLen - 2));
                if (name.Length > 0) names.Add(name);
            }
            dirSector = fat[(int)dirSector];
        }
        return names;
    }

    private static bool ReadExactly(Stream stream, long offset, Span<byte> buffer)
    {
        try
        {
            if (!stream.CanSeek) return false;
            stream.Position = offset;
            int total = 0;
            while (total < buffer.Length)
            {
                int n = stream.Read(buffer.Slice(total));
                if (n <= 0) return false;
                total += n;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    // ---------------- 环境探测 ----------------

    /// <summary>
    /// v1.3.3：ProgID 是否「可用」—— 与 <see cref="ComProgIdRegistry.HasServerRegistration"/> 同口径
    /// （双注册表视图 + CurVer 链 + LocalServer32/InprocServer32 有效值），
    /// 避免「环境检测说装了、转换却说没检测到（或反过来）」。
    /// </summary>
    public static bool IsProgIdRegistered(string progId)
    {
        try
        {
            return ComProgIdRegistry.HasServerRegistration(progId);
        }
        catch
        {
            return false;
        }
    }

    public static bool HasAdobeAcrobat()
    {
        if (IsProgIdRegistered("AcroExch.App") || IsProgIdRegistered("AcroExch.PDDoc"))
            return true;
        return AcrobatCandidates.Any(File.Exists);
    }

    public static bool HasWindowsChineseOcr()
    {
        try
        {
            foreach (var tag in new[] { "zh-Hans-CN", "zh-Hans", "zh-CN" })
            {
                var lang = new Language(tag);
                if (OcrEngine.IsLanguageSupported(lang))
                    return true;
            }
            return OcrEngine.AvailableRecognizerLanguages.Any(l =>
                l.LanguageTag.StartsWith("zh", StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
    }

    public static string? FindTesseractExe()
    {
        var baseDir = AppContext.BaseDirectory;
        foreach (var cand in new[]
                 {
                     Path.Combine(baseDir, "tools", "tesseract", "tesseract.exe"),
                     Path.Combine(baseDir, "landoc", "tools", "tesseract", "tesseract.exe"),
                     @"C:\Program Files\Tesseract-OCR\tesseract.exe",
                     @"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"
                 })
        {
            if (File.Exists(cand)) return cand;
        }
        return null;
    }

    /// <summary>
    /// 透明加密 PDF 辅助阅读器路径：只接受「管理员在配置里填的目录」与「随程序发布的固定 工具 目录」。
    /// 不再读取环境变量 LANDOC_ACROBAT_TOOL_DIR（复审第十轮 D-14：能改用户环境变量即可让服务进程执行任意 exe）。
    /// </summary>
    public static IReadOnlyList<string> AcrobatToolSearchDirs(string? configuredDir)
    {
        var dirs = new List<string>();
        if (!string.IsNullOrWhiteSpace(configuredDir)) dirs.Add(configuredDir!.Trim());
        dirs.Add(Path.Combine(AppContext.BaseDirectory, "工具"));
        return dirs;
    }

    public static string? FindDisguiseAcrobatTool(string? configuredDir)
    {
        foreach (var d in AcrobatToolSearchDirs(configuredDir))
        {
            try
            {
                var exe = Path.GetFullPath(Path.Combine(d, "acrobat.exe"));
                if (File.Exists(exe)) return exe;
            }
            catch { }
        }
        return null;
    }

    public static EnvironmentHealthReport InspectEnvironment(string? acrobatToolDir = null)
    {
        bool hasWps = IsProgIdRegistered("KWPS.Application");
        bool hasWord = IsProgIdRegistered("Word.Application");
        bool hasWpp = IsProgIdRegistered("KWPP.Application");
        bool hasPpt = IsProgIdRegistered("PowerPoint.Application");
        bool hasAcrobat = HasAdobeAcrobat();
        bool hasDisguise = FindDisguiseAcrobatTool(acrobatToolDir) is not null;
        bool hasWinOcr = HasWindowsChineseOcr();
        bool hasTess = FindTesseractExe() is not null;

        string writerName = hasWps && hasWord ? "WPS 文字 + MS Word" : (hasWps ? "WPS 文字" : (hasWord ? "MS Word" : "未安装"));
        string pptName = hasWpp && hasPpt ? "WPS 演示 + PowerPoint" : (hasWpp ? "WPS 演示" : (hasPpt ? "MS PowerPoint" : "未安装"));
        string ocrDesc = hasWinOcr
            ? "Windows 原生中文 OCR（零开销直调）"
            : (hasTess ? "Tesseract 本地 OCR 兜底" : "未检测到中文 OCR 语言包");

        return new EnvironmentHealthReport(
            hasWps || hasWord,
            writerName,
            hasWpp || hasPpt,
            pptName,
            hasAcrobat,
            hasDisguise,
            hasWinOcr,
            hasTess,
            ocrDesc);
    }
}

public static class SystemIdleDetector
{
    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    [DllImport("user32.dll")]
    private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll")]
    private static extern bool CloseDesktop(IntPtr hDesk);

    public static bool IsUserIdleOrLocked(double idleMinutes = 5.0)
    {
        try
        {
            // 锁屏状态下 OpenInputDesktop 返回零句柄
            var hDesk = OpenInputDesktop(0, false, 0x0100);
            if (hDesk == IntPtr.Zero) return true;
            CloseDesktop(hDesk);

            var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
            if (!GetLastInputInfo(ref info)) return false;
            uint elapsedMs = unchecked((uint)Environment.TickCount - info.dwTime);
            return elapsedMs >= idleMinutes * 60_000.0;
        }
        catch
        {
            return false;
        }
    }
}
