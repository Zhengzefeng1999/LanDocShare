using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Wordprocessing;
using P = DocumentFormat.OpenXml.Presentation;
using A = DocumentFormat.OpenXml.Drawing;

namespace LanDocShare.Converters;

/// <summary>
/// Word (.docx 及经 COM WordOpenXML 重建的字节流) -> Markdown
/// 修复原版 2.4 缺陷：
/// 1) 保留修订插入 (w:ins)、超链接、内容控件 (w:sdt)，同时严格剔除删除线内容 (w:del) 与内部批注 (comments.xml)
/// 2) 单张损坏/畸形合并单元格表格独立容错降级，绝不废掉整篇报告
/// </summary>
public static class OpenXmlConverters
{
    private static readonly Regex HeadingStyleRegex = new(@"^(?:heading|标题)\s*([1-6])$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly XNamespace PkgNs = "http://schemas.microsoft.com/office/2006/xmlPackage";

    public static string ConvertDocxBytesToMarkdown(byte[] docxBytes)
    {
        using var ms = new MemoryStream(docxBytes, writable: false);
        using var doc = WordprocessingDocument.Open(ms, isEditable: false);
        var body = doc.MainDocumentPart?.Document?.Body;
        if (body is null) return "";

        var styleMap = BuildStyleNameMap(doc.MainDocumentPart?.StyleDefinitionsPart?.Styles);
        var blocks = new List<string>();
        ProcessBodyElements(body.ChildElements, styleMap, blocks);
        return string.Join("\n\n", blocks.Where(b => !string.IsNullOrWhiteSpace(b)));
    }

    private static Dictionary<string, string> BuildStyleNameMap(Styles? styles)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (styles is null) return map;
        foreach (var s in styles.Elements<Style>())
        {
            var id = s.StyleId?.Value;
            var name = s.StyleName?.Val?.Value;
            if (!string.IsNullOrWhiteSpace(id) && !string.IsNullOrWhiteSpace(name))
                map[id!] = name!;
        }
        return map;
    }

    private static void ProcessBodyElements(
        IEnumerable<OpenXmlElement> elements,
        Dictionary<string, string> styleMap,
        List<string> blocks)
    {
        foreach (var child in elements)
        {
            switch (child)
            {
                case Paragraph para:
                {
                    var text = ExtractParagraphTextWithoutDeleted(para).Trim();
                    if (string.IsNullOrEmpty(text)) break;
                    int level = ResolveHeadingLevel(para, styleMap);
                    blocks.Add(level > 0 ? $"{new string('#', level)} {text}" : text);
                    break;
                }
                case Table table:
                {
                    var mdTable = RenderWordTableSafe(table);
                    if (!string.IsNullOrWhiteSpace(mdTable))
                        blocks.Add(mdTable);
                    break;
                }
                case SdtBlock sdt:
                {
                    if (sdt.SdtContentBlock is not null)
                        ProcessBodyElements(sdt.SdtContentBlock.ChildElements, styleMap, blocks);
                    break;
                }
            }
        }
    }

    private static string ExtractParagraphTextWithoutDeleted(OpenXmlElement container)
    {
        var sb = new StringBuilder();
        AppendVisibleTextRecursive(container, sb);
        return sb.ToString();
    }

    private static void AppendVisibleTextRecursive(OpenXmlElement node, StringBuilder sb)
    {
        // 绝不收录修订删除的内容 (w:del / w:moveFrom) 或批注引用
        if (node is DeletedRun or DeletedText or DeletedMathControl or MoveFromRun)
            return;

        if (node is Text t)
        {
            sb.Append(t.Text);
            return;
        }
        if (node is Break or CarriageReturn)
        {
            sb.Append(' ');
            return;
        }
        if (node is TabChar)
        {
            sb.Append(' ');
            return;
        }

        foreach (var child in node.ChildElements)
            AppendVisibleTextRecursive(child, sb);
    }

    private static int ResolveHeadingLevel(Paragraph para, Dictionary<string, string> styleMap)
    {
        var styleId = para.ParagraphProperties?.ParagraphStyleId?.Val?.Value;
        if (!string.IsNullOrWhiteSpace(styleId))
        {
            var checkNames = new List<string> { styleId! };
            if (styleMap.TryGetValue(styleId!, out var mappedName))
                checkNames.Insert(0, mappedName);

            foreach (var name in checkNames)
            {
                var trimmed = name.Trim();
                var m = HeadingStyleRegex.Match(trimmed);
                if (m.Success && int.TryParse(m.Groups[1].Value, out int lv))
                    return Math.Clamp(lv, 1, 6);
                if (trimmed.Equals("Title", StringComparison.OrdinalIgnoreCase) || trimmed == "标题")
                    return 1;
            }
        }

        var outline = para.ParagraphProperties?.OutlineLevel?.Val?.Value;
        if (outline is >= 0 and <= 5)
            return outline.Value + 1;

        return 0;
    }

    private static string RenderWordTableSafe(Table table)
    {
        try
        {
            var rows = new List<List<string>>();
            foreach (var tr in table.Elements<TableRow>())
            {
                var cells = new List<string>();
                foreach (var tc in tr.Elements<TableCell>())
                {
                    var cellText = string.Join(" ",
                        tc.Elements<Paragraph>()
                          .Select(ExtractParagraphTextWithoutDeleted)
                          .Select(s => s.Trim())
                          .Where(s => s.Length > 0));
                    cellText = cellText.Replace("\r", " ").Replace("\n", " ").Replace("|", "\\|").Trim();
                    cells.Add(cellText);
                }
                if (cells.Count > 0)
                    rows.Add(cells);
            }

            return FormatGfmTable(rows);
        }
        catch
        {
            // 单表结构损坏时降级提取表格内可见文字，不废掉整篇报告
            var fallback = ExtractParagraphTextWithoutDeleted(table).Replace("\r", " ").Replace("\n", " ").Trim();
            return string.IsNullOrWhiteSpace(fallback) ? "" : fallback;
        }
    }

    public static string ConvertPlainPptxToMarkdown(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var doc = PresentationDocument.Open(fs, isEditable: false);
        var presPart = doc.PresentationPart;
        var slideIds = presPart?.Presentation?.SlideIdList?.Elements<P.SlideId>().ToList();
        if (presPart is null || slideIds is null || slideIds.Count == 0)
            return "";

        var blocks = new List<string>();
        int slideNo = 1;
        foreach (var slideId in slideIds)
        {
            var relId = slideId.RelationshipId?.Value;
            if (string.IsNullOrEmpty(relId)) continue;
            if (presPart.GetPartById(relId!) is not SlidePart slidePart) continue;

            blocks.Add($"## 第 {slideNo++} 页");
            var spTree = slidePart.Slide?.CommonSlideData?.ShapeTree;
            if (spTree is null) continue;

            foreach (var elem in spTree.ChildElements)
            {
                if (elem is P.GraphicFrame gf)
                {
                    var aTable = gf.Descendants<A.Table>().FirstOrDefault();
                    if (aTable is not null)
                    {
                        var rows = new List<List<string>>();
                        foreach (var tr in aTable.Elements<A.TableRow>())
                        {
                            var rowCells = tr.Elements<A.TableCell>()
                                .Select(tc => string.Join(" ", tc.Descendants<A.Text>().Select(t => t.Text.Trim())).Replace("\n", " ").Replace("|", "\\|").Trim())
                                .ToList();
                            if (rowCells.Count > 0) rows.Add(rowCells);
                        }
                        var gfm = FormatGfmTable(rows);
                        if (!string.IsNullOrEmpty(gfm)) blocks.Add(gfm);
                    }
                }
                else
                {
                    var text = string.Join("\n", elem.Descendants<A.Paragraph>()
                        .Select(p => string.Concat(p.Descendants<A.Text>().Select(t => t.Text)).Trim())
                        .Where(s => s.Length > 0));
                    if (!string.IsNullOrWhiteSpace(text))
                        blocks.Add(text);
                }
            }
        }
        return string.Join("\n\n", blocks);
    }

    public static string FormatGfmTable(List<List<string>> rows)
    {
        if (rows.Count == 0) return "";
        int width = rows.Max(r => r.Count);
        if (width == 0) return "";

        var lines = new List<string>(rows.Count + 1);
        for (int i = 0; i < rows.Count; i++)
        {
            var padded = rows[i].Concat(Enumerable.Repeat("", width - rows[i].Count));
            lines.Add("| " + string.Join(" | ", padded) + " |");
            if (i == 0)
                lines.Add("|" + string.Concat(Enumerable.Repeat("---|", width)));
        }
        return string.Join("\n", lines);
    }

    /// <summary>
    /// 把 Office COM 内存取回的 Flat OPC XML 重建为标准 .docx 字节流（纯内存合成 [Content_Types].xml，零明文落盘）
    /// </summary>
    public static byte[] RebuildDocxFromFlatOpcXml(string flatOpcXml)
    {
        var root = XElement.Parse(flatOpcXml, LoadOptions.PreserveWhitespace);
        var parts = new List<(string Name, byte[] Payload)>();
        var overrides = new List<(string Name, string ContentType)>();
        var defaults = new SortedSet<(string Ext, string ContentType)>();

        foreach (var part in root.Elements(PkgNs + "part"))
        {
            var name = (part.Attribute(PkgNs + "name")?.Value ?? "").TrimStart('/');
            if (string.IsNullOrEmpty(name)) continue;
            // 绝不打包 comments.xml，防止内部评审批注进入索引
            if (name.EndsWith("comments.xml", StringComparison.OrdinalIgnoreCase))
                continue;

            var ctype = part.Attribute(PkgNs + "contentType")?.Value ?? "";
            var xmlData = part.Element(PkgNs + "xmlData");
            var binData = part.Element(PkgNs + "binaryData");

            byte[] payload;
            if (xmlData is not null && xmlData.Elements().FirstOrDefault() is { } firstElem)
            {
                using var ms = new MemoryStream();
                using (var xw = System.Xml.XmlWriter.Create(ms, new System.Xml.XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = false }))
                {
                    new XDocument(new XDeclaration("1.0", "UTF-8", "yes"), firstElem).Save(xw);
                }
                payload = ms.ToArray();
            }
            else if (binData is not null && !string.IsNullOrWhiteSpace(binData.Value))
            {
                var compact = Regex.Replace(binData.Value, @"\s+", "");
                payload = Convert.FromBase64String(compact);
            }
            else
            {
                continue;
            }

            parts.Add((name, payload));
            overrides.Add((name, ctype));
            var ext = name.Contains('.') ? name[(name.LastIndexOf('.') + 1)..].ToLowerInvariant() : "bin";
            defaults.Add((ext, ResolveDefaultContentType(ext, ctype)));
        }

        if (parts.Count == 0)
            throw new InvalidOperationException("Flat OPC XML 中未包含任何有效 pkg:part");

        var contentTypesBytes = BuildContentTypesXml(overrides, defaults);
        using var zipBuf = new MemoryStream();
        using (var archive = new ZipArchive(zipBuf, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteZipEntry(archive, "[Content_Types].xml", contentTypesBytes);
            foreach (var (pName, pBytes) in parts)
                WriteZipEntry(archive, pName, pBytes);
        }
        return zipBuf.ToArray();
    }

    private static void WriteZipEntry(ZipArchive archive, string entryName, byte[] data)
    {
        var entry = archive.CreateEntry(entryName, CompressionLevel.Fastest);
        using var s = entry.Open();
        s.Write(data, 0, data.Length);
    }

    private static byte[] BuildContentTypesXml(
        List<(string Name, string ContentType)> overrides,
        SortedSet<(string Ext, string ContentType)> defaults)
    {
        XNamespace ctNs = "http://schemas.openxmlformats.org/package/2006/content-types";
        var types = new XElement(ctNs + "Types");
        foreach (var (ext, ctype) in defaults)
        {
            if (ext == "rels") continue;
            types.Add(new XElement(ctNs + "Default",
                new XAttribute("Extension", ext),
                new XAttribute("ContentType", ctype)));
        }
        types.Add(new XElement(ctNs + "Default",
            new XAttribute("Extension", "rels"),
            new XAttribute("ContentType", "application/vnd.openxmlformats-package.relationships+xml")));

        foreach (var (name, ctype) in overrides)
        {
            types.Add(new XElement(ctNs + "Override",
                new XAttribute("PartName", "/" + name),
                new XAttribute("ContentType", ctype)));
        }

        using var ms = new MemoryStream();
        using (var xw = System.Xml.XmlWriter.Create(ms, new System.Xml.XmlWriterSettings { Encoding = new UTF8Encoding(false) }))
        {
            new XDocument(new XDeclaration("1.0", "UTF-8", "yes"), types).Save(xw);
        }
        return ms.ToArray();
    }

    private static string ResolveDefaultContentType(string ext, string declared)
    {
        if (ext == "xml") return "application/xml";
        if (!string.IsNullOrWhiteSpace(declared)) return declared;
        return "application/octet-stream";
    }
}
