using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using LanDocShare.Core.Models;
using Microsoft.Win32;
using Windows.Globalization;
using Windows.Media.Ocr;

namespace LanDocShare.Converters;

public enum FileContentKind
{
    Plain,
    Encrypted,
    Blocked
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

    private static readonly string[] AcrobatCandidates =
    [
        @"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
        @"C:\Program Files (x86)\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
        @"C:\Program Files (x86)\Adobe\Acrobat 11.0\Acrobat\Acrobat.exe"
    ];

    public static FileContentKind Classify(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length == 0) return FileContentKind.Blocked;
            Span<byte> head = stackalloc byte[4];
            int read = fs.Read(head);
            if (read < 4)
            {
                var extShort = Path.GetExtension(filePath).ToLowerInvariant();
                return extShort is ".md" or ".txt" ? FileContentKind.Plain : FileContentKind.Blocked;
            }

            if (head.SequenceEqual(EncryptedPrefix))
                return FileContentKind.Encrypted;
            if (head.SequenceEqual(ZipPrefix) || head.SequenceEqual(OlePrefix) || head.SequenceEqual(PdfPrefix))
                return FileContentKind.Plain;

            var ext = Path.GetExtension(filePath).ToLowerInvariant();
            if (ext is ".md" or ".txt")
                return FileContentKind.Plain;

            return FileContentKind.Blocked;
        }
        catch
        {
            return FileContentKind.Blocked;
        }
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

    public static bool IsProgIdRegistered(string progId)
    {
        try
        {
            using var key = Registry.ClassesRoot.OpenSubKey(progId);
            return key is not null;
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
