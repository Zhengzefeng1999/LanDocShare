using System.Globalization;
using System.Text;
using SkiaSharp;

namespace LanDocShare.Tests;

/// <summary>
/// 测试用的最小 PDF 生成器（全部现场生成，不依赖任何机器上的真实文件）。
/// </summary>
internal static class TinyPdf
{
    /// <summary>
    /// 两页纯文字 PDF：第 1 页用内嵌 TrueType 字体，但把字体目录里的 head 表改掉（PdfPig 读这一页会抛
    /// InvalidFontFormatException: The head table is required）；第 2 页用标准字体 Helvetica，完全正常。
    /// 复刻 2026-11-30 用户实测那份 WPS 导出 PDF 的毛病：一页字体有问题，此前整份文档的文字全丢。
    /// </summary>
    public static string WriteTwoPagePdfWithOneBadFontPage(string path, string badFontPageText, string normalPageText)
    {
        var hex = new StringBuilder("<");
        var cids = new SortedDictionary<int, int>();
        foreach (var ch in badFontPageText)
        {
            int code = ch <= 0xFFFF ? ch : 0x25A1;
            cids[code] = code;
            hex.Append(code.ToString("X4", CultureInfo.InvariantCulture));
        }
        hex.Append('>');
        var toUnicode = new StringBuilder();
        toUnicode.Append("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n");
        toUnicode.Append("/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n");
        toUnicode.Append("/CMapName /BrokenFont-UCS def\n/CMapType 2 def\n");
        toUnicode.Append("1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n");
        foreach (var group in cids.Chunk(80))
        {
            toUnicode.Append(group.Length).Append(" beginbfchar\n");
            foreach (var kv in group)
                toUnicode.Append('<').Append(kv.Key.ToString("X4", CultureInfo.InvariantCulture)).Append("> <")
                    .Append(kv.Value.ToString("X4", CultureInfo.InvariantCulture)).Append(">\n");
            toUnicode.Append("endbfchar\n");
        }
        toUnicode.Append("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");

        var brokenFont = TrueTypeWithoutHead();
        var objects = new List<byte[]>
        {
            Ascii("<< /Type /Catalog /Pages 2 0 R >>"),
            Ascii("<< /Type /Pages /Kids [3 0 R 10 0 R] /Count 2 >>"),
            Ascii("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"),
            Stream(Ascii("BT\n/F1 22 Tf\n1 0 0 1 50 760 Tm " + hex + " Tj\nET\n"), null),
            Ascii("<< /Type /Font /Subtype /Type0 /BaseFont /BrokenFont /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>"),
            Ascii("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /BrokenFont /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
                  + "/FontDescriptor 8 0 R /DW 1000 /CIDToGIDMap /Identity >>"),
            Stream(Ascii(toUnicode.ToString()), null),
            Ascii("<< /Type /FontDescriptor /FontName /BrokenFont /Flags 4 /FontBBox [0 -200 1000 900] /ItalicAngle 0 /Ascent 900 /Descent -200 "
                  + "/CapHeight 700 /StemV 80 /FontFile2 9 0 R >>"),
            Stream(brokenFont, "/Length1 " + brokenFont.Length),
            Ascii("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F2 12 0 R >> >> /Contents 11 0 R >>"),
            Stream(Ascii("BT\n/F2 20 Tf\n1 0 0 1 50 760 Tm (" + normalPageText + ") Tj\nET\n"), null),
            Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        };
        WritePdf(path, objects);
        return path;
    }

    /// <summary>
    /// 一页「扫描件」：整页只有一张位图，没有任何文字层。
    /// 用 SkiaSharp 自带的 PDF 输出（和随包的渲染库同一套原生组件，测试里不用再引第三方库）。
    /// </summary>
    public static void WriteScannedImagePdf(string path, params string[] lines)
    {
        const int width = 1240, height = 1754;   // A4 @ 150 dpi
        using var page = new SKBitmap(width, height, SKColorType.Rgb888x, SKAlphaType.Opaque);
        using (var g = new SKCanvas(page))
        {
            g.Clear(SKColors.White);
            using var typeface = LoadCjkTypeface();
            using var font = new SKFont(typeface, 46);
            using var paint = new SKPaint { Color = SKColors.Black, IsAntialias = true };
            float y = 220;
            foreach (var line in lines)
            {
                g.DrawText(line, 90, y, SKTextAlign.Left, font, paint);
                y += 86;
            }
        }

        using var pdf = new MemoryStream();
        using (var wstream = new SKManagedWStream(pdf))
        using (var doc = SKDocument.CreatePdf(wstream))
        {
            var canvas = doc.BeginPage(width, height);
            using var paint2 = new SKPaint();
            canvas.DrawBitmap(page, 0, 0, SKSamplingOptions.Default, paint2);
            doc.EndPage();
            doc.Close();
        }
        File.WriteAllBytes(path, pdf.ToArray());
    }

    /// <summary>系统里找一个带汉字字形的字体（微软雅黑 → 宋体 → 黑体 → 楷体），都没有就用默认字体。</summary>
    internal static SKTypeface LoadCjkTypeface()
    {
        var fontsDir = Environment.GetFolderPath(Environment.SpecialFolder.Fonts);
        foreach (var name in new[] { "msyh.ttc", "msyh.ttf", "simsun.ttc", "simhei.ttf" })
        {
            var full = Path.Combine(fontsDir, name);
            if (File.Exists(full))
            {
                var tf = SKTypeface.FromFile(full);
                if (tf is not null) return tf;
            }
        }
        return SKTypeface.Default;
    }

    private static byte[]? _brokenFontCache;

    /// <summary>
    /// 拿一个真实的 TrueType 字体，把目录里的 head 表改名——其余表都在，只有 head 缺失。
    /// 这和用户那份 WPS 导出 PDF 里的坏字体是同一种毛病（PdfPig：The head table is required）。
    /// 找不到系统字体时退回一段全 0 的假字体。
    /// </summary>
    private static byte[] TrueTypeWithoutHead()
    {
        if (_brokenFontCache is not null) return _brokenFontCache;

        var fontsDir = Environment.GetFolderPath(Environment.SpecialFolder.Fonts);
        string? source = new[] { "simhei.ttf", "simfang.ttf", "simkai.ttf", "simsun.ttc", "msyh.ttc", "arial.ttf" }
            .Select(name => Path.Combine(fontsDir, name)).FirstOrDefault(File.Exists);
        if (source is null)
            return _brokenFontCache = new byte[300];

        var font = File.ReadAllBytes(source);
        int offset = font.Length > 16 && font[0] == (byte)'t' && font[1] == (byte)'t' && font[2] == (byte)'c' && font[3] == (byte)'f'
            ? (int)BitConverter.ToUInt32(font, 12)      // 字体集合：取第一个字体的偏移
            : 0;
        int numTables = offset + 12 <= font.Length ? BitConverter.ToUInt16(font, offset + 4) : 0;
        for (int i = 0; i < numTables; i++)
        {
            int record = offset + 12 + i * 16;
            if (record + 16 > font.Length) break;
            if (font[record] == (byte)'h' && font[record + 1] == (byte)'e' && font[record + 2] == (byte)'a' && font[record + 3] == (byte)'d')
            {
                // 只改目录里的标签，不动任何表数据（偏移全部保持有效）
                font[record] = (byte)'h'; font[record + 1] = (byte)'e'; font[record + 2] = (byte)'a'; font[record + 3] = (byte)'X';
                break;
            }
        }
        return _brokenFontCache = font;
    }

    private static byte[] Ascii(string text) => Encoding.ASCII.GetBytes(text);

    private static byte[] Stream(byte[] data, string? extra)
    {
        var head = Encoding.ASCII.GetBytes("<< /Length " + data.Length + (extra is null ? "" : " " + extra) + " >>\nstream\n");
        var tail = Encoding.ASCII.GetBytes("\nendstream");
        return [.. head, .. data, .. tail];
    }

    private static void WritePdf(string path, List<byte[]> objects)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.ASCII, leaveOpen: true);
        var offsets = new long[objects.Count + 1];
        w.Write(Encoding.ASCII.GetBytes("%PDF-1.4\n%âãÏÓ\n"));
        for (int i = 0; i < objects.Count; i++)
        {
            offsets[i + 1] = ms.Length;
            w.Write(Encoding.ASCII.GetBytes((i + 1) + " 0 obj\n"));
            w.Write(objects[i]);
            w.Write(Encoding.ASCII.GetBytes("\nendobj\n"));
        }
        long xrefAt = ms.Length;
        w.Write(Encoding.ASCII.GetBytes("xref\n0 " + (objects.Count + 1) + "\n"));
        w.Write(Encoding.ASCII.GetBytes("0000000000 65535 f \n"));
        for (int i = 1; i <= objects.Count; i++)
            w.Write(Encoding.ASCII.GetBytes(offsets[i].ToString("D10", CultureInfo.InvariantCulture) + " 00000 n \n"));
        w.Write(Encoding.ASCII.GetBytes("trailer\n<< /Size " + (objects.Count + 1) + " /Root 1 0 R >>\nstartxref\n" + xrefAt + "\n%%EOF\n"));
        w.Flush();
        File.WriteAllBytes(path, ms.ToArray());
    }
}
