using System.Diagnostics;
using System.Runtime.InteropServices;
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

    public static string? FindDisguiseAcrobatTool(string? configuredDir)
    {
        var dirs = new List<string>();
        if (!string.IsNullOrWhiteSpace(configuredDir)) dirs.Add(configuredDir!);
        var env = Environment.GetEnvironmentVariable("LANDOC_ACROBAT_TOOL_DIR");
        if (!string.IsNullOrWhiteSpace(env)) dirs.Add(env!);
        dirs.Add(Path.Combine(AppContext.BaseDirectory, "工具"));

        foreach (var d in dirs)
        {
            var exe = Path.Combine(d, "acrobat.exe");
            if (File.Exists(exe)) return exe;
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
    private static extern bool CloseDesktop(IntPtr hDesktop);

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
