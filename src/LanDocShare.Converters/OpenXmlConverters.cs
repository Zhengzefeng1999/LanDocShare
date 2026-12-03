using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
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

    // ---------------- 解压上限（复审第十轮 D-4：docx/pptx zip bomb 只能在服务进程里解） ----------------
    /// <summary>zip 条目数上限。</summary>
    public const int MaxZipEntries = 2000;
    /// <summary>单个条目解压后上限。</summary>
    public const long MaxZipEntryBytes = 64L << 20;
    /// <summary>全部条目解压后合计上限。</summary>
    public const long MaxZipTotalBytes = 200L << 20;
    /// <summary>解压比上限（只对解压后 ≥ 1 MB 的条目生效，小条目的比值只是噪声）。</summary>
    public const int MaxZipRatio = 100;
    /// <summary>Flat OPC XML 字符数上限（DtdProcessing=Prohibit，防实体膨胀）。
    /// v1.3.3：默认从 64M 提到 128M——32.5 MB 的含图 .doc 经 WordOpenXML 序列化后基本都会超 64M；
    /// 配合 <see cref="StripFlatOpcBinaryData"/> 剥离图片/音视频 Base64 载荷，纯 XML 正文远不到这个量。</summary>
    public const long MaxFlatOpcChars = 128_000_000;

    /// <summary>
    /// v1.3.3：原始 Flat OPC 字符串的硬保护上限（在剥离 binaryData 之前）。
    /// 剥离是线性的、不建 XML DOM，只是扫字符串，所以可以放得比正文上限宽得多；
    /// 目的是防极端恶意巨型字符串把内存打爆，而不是限制正文。
    /// </summary>
    public static long RawFlatOpcHardCap(long maxChars) => Math.Max(maxChars * 8L, 512_000_000L);

    /// <summary>打开 OOXML 前先过一遍压缩包：条目数 / 单条解压后大小 / 合计 / 解压比，超限抛 <see cref="DocumentRejectedException"/>（zip_limits_exceeded）。</summary>
    public static void ValidateZipLimits(Stream stream, string fileNameForMessage)
    {
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        ValidateZipLimits(archive.Entries, fileNameForMessage);
    }

    /// <summary>
    /// 二进制媒体条目（word/media/、ppt/media/、xl/media/ 等目录，以及常见图片/音视频/内嵌对象扩展名）。
    /// 正文提取器根本不读它们：跳过全量解压字节计数与解压比校验（v1.3.2 #4：几张大图就误拒整份 PPT/Word 的日子结束了）；
    /// 条目数上限仍然生效。所有 .xml / .rels / [Content_Types].xml 继续严格执行单条 / 总计 / 压缩比 zip bomb 校验。
    /// </summary>
    public static bool IsSkippedMediaEntry(string entryName)
    {
        var name = (entryName ?? "").Replace('\\', '/');
        foreach (var seg in name.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg.Equals("media", StringComparison.OrdinalIgnoreCase)) return true;
        }
        var ext = Path.GetExtension(name);
        return ext.ToLowerInvariant() is
            ".png" or ".jpg" or ".jpeg" or ".jpe" or ".gif" or ".bmp" or ".dib" or
            ".tif" or ".tiff" or ".wmf" or ".emf" or ".pict" or
            ".mp3" or ".wav" or ".wma" or ".m4a" or ".aac" or
            ".avi" or ".wmv" or ".mp4" or ".m4v" or ".mov" or
            ".odttf" or ".odtf" or ".vml" or ".bin";
    }

    /// <summary>
    /// 不信任中央目录里声明的解压后大小（可伪造）：逐条目实际解压计数，一旦越线立即停止读取。
    /// 代价是每篇文档多解压一次（正常文档 ≤ 200 MB，秒级），换来的是 zip bomb 无法把 OpenXml SDK 的 DOM 撑爆。
    /// </summary>
    public static void ValidateZipLimits(IEnumerable<ZipArchiveEntry> entries, string fileNameForMessage)
    {
        long total = 0;
        int count = 0;
        var buffer = new byte[64 * 1024];
        foreach (var entry in entries)
        {
            count++;
            if (count > MaxZipEntries)
                throw new DocumentRejectedException("zip_limits_exceeded", $"{fileNameForMessage}：压缩包条目 {count} 个，超过上限 {MaxZipEntries}");

            // 媒体条目：正文提取器不读它们，只数条目数，不做解压计数与解压比校验（含声明大小）——
            // 不误拒「带几张大图」的正常文档，也不会真的解压它们（零内存代价）。
            if (IsSkippedMediaEntry(entry.FullName))
                continue;

            long declared = entry.Length;
            if (declared > MaxZipEntryBytes)
                throw new DocumentRejectedException("zip_limits_exceeded", $"{fileNameForMessage}：条目 {entry.FullName} 解压后 {declared / (1024 * 1024)} MB，超过单条上限 {MaxZipEntryBytes / (1024 * 1024)} MB");
            if (total + declared > MaxZipTotalBytes)
                throw new DocumentRejectedException("zip_limits_exceeded", $"{fileNameForMessage}：解压后合计超过 {MaxZipTotalBytes / (1024 * 1024)} MB");

            long len = 0;
            using var s = entry.Open();
            int n;
            while ((n = s.Read(buffer, 0, buffer.Length)) > 0)
            {
                len += n;
                if (len > MaxZipEntryBytes)
                    throw new DocumentRejectedException("zip_limits_exceeded", $"{fileNameForMessage}：条目 {entry.FullName} 实际解压超过单条上限 {MaxZipEntryBytes / (1024 * 1024)} MB");
                if (total + len > MaxZipTotalBytes)
                    throw new DocumentRejectedException("zip_limits_exceeded", $"{fileNameForMessage}：实际解压合计超过 {MaxZipTotalBytes / (1024 * 1024)} MB");
            }
            total += len;
            long compressed = Math.Max(1, entry.CompressedLength);
            if (len >= 1024 * 1024 && len / compressed > MaxZipRatio)
                throw new DocumentRejectedException("zip_limits_exceeded", $"{fileNameForMessage}：条目 {entry.FullName} 解压比 {len / compressed}:1 超过 {MaxZipRatio}:1");
        }
    }

    public static string ConvertDocxBytesToMarkdown(byte[] docxBytes)
    {
        using var ms = new MemoryStream(docxBytes, writable: false);
        ValidateZipLimits(ms, "docx");
        ms.Position = 0;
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
        ValidateZipLimits(fs, Path.GetFileName(filePath));
        fs.Position = 0;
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
    /// 把 Office COM 内存取回的 Flat OPC XML 重建为标准 .docx 字节流（纯内存合成 [Content_Types].xml，零明文落盘）。
    /// v1.3.2 #4：不再删除 comments.xml —— 临时内存 zip 绝不落盘，正文提取器本来就只读 MainDocumentPart.Document.Body
    /// 和 StyleDefinitionsPart，不会读 CommentsPart，且 AppendVisibleTextRecursive 持续过滤 w:del / MoveFromRun。
    /// 此前删掉它反而把 document.xml.rels 里指向 comments.xml 的关系变成悬空引用，OpenXml SDK 直接抛
    /// 「Specified part does not exist in the package.」。现在重建所有部件后统一做 .rels 悬空目标清洗兜底。
    /// </summary>
    public static byte[] RebuildDocxFromFlatOpcXml(string flatOpcXml, long? maxFlatOpcChars = null)
    {
        var root = ParseFlatOpcStrict(flatOpcXml, maxFlatOpcChars);
        var parts = new List<(string Name, byte[] Payload)>();
        var overrides = new List<(string Name, string ContentType)>();
        var defaults = new SortedSet<(string Ext, string ContentType)>();

        foreach (var part in root.Elements(PkgNs + "part"))
        {
            var name = (part.Attribute(PkgNs + "name")?.Value ?? "").TrimStart('/');
            if (string.IsNullOrEmpty(name)) continue;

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

        // v1.3.2 #4：悬空关系清洗。源包里本来就有指向上游已丢部件的关系（另存/脱密过程常见），
        // OpenXml SDK 打开时直接抛 "Specified part does not exist in the package."。
        // 对每个 *.rels 部件解析 <Relationship>：TargetMode 非 External 且目标不在已打包部件集合里的关系一律移除。
        CleanDanglingRelationships(parts);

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

    /// <summary>
    /// v1.3.2 #4：.rels 悬空目标清洗（就地替换 parts 里的字节）。
    /// 规则：对每个 *.rels XML 部件解析 <Relationship>；TargetMode 非 "External" 的关系按其基准目录计算目标包内路径
    ///（_rels/x.rels → 基准目录是 x 的父目录；_rels/.rels → 包根；Target 以 / 开头则直接是包内绝对路径）；
    /// 目标不在已打包部件集合中的关系移除，其余原样保留。彻底消除 Specified part does not exist。
    /// </summary>
    internal static void CleanDanglingRelationships(List<(string Name, byte[] Payload)> parts)
    {
        var partNames = new HashSet<string>(parts.Select(p => NormalizePartName(p.Name)), StringComparer.Ordinal);
        XNamespace relsNs = "http://schemas.openxmlformats.org/package/2006/relationships";
        for (int i = 0; i < parts.Count; i++)
        {
            var (name, payload) = parts[i];
            var norm = NormalizePartName(name);
            if (!norm.EndsWith(".rels", StringComparison.OrdinalIgnoreCase)) continue;

            XDocument doc;
            try
            {
                using var ms = new MemoryStream(payload, writable: false);
                doc = XDocument.Load(ms, LoadOptions.PreserveWhitespace);
            }
            catch
            {
                continue;   // 坏的 .rels 由后续包读取自然报错，这里不添乱
            }

            var relsRoot = doc.Root;
            if (relsRoot is null) continue;
            bool changed = false;
            var baseDir = ResolveRelsBaseDirectory(norm);
            foreach (var rel in relsRoot.Elements(relsNs + "Relationship").ToList())
            {
                var mode = rel.Attribute("TargetMode")?.Value;
                if (string.Equals(mode, "External", StringComparison.OrdinalIgnoreCase)) continue;
                var target = rel.Attribute("Target")?.Value ?? "";
                if (string.IsNullOrWhiteSpace(target)) continue;
                var resolved = ResolvePackagePath(baseDir, target);
                if (resolved is null || partNames.Contains(resolved)) continue;
                rel.Remove();
                changed = true;
            }
            if (!changed) continue;

            try
            {
                using var ms = new MemoryStream();
                using (var xw = System.Xml.XmlWriter.Create(ms, new System.Xml.XmlWriterSettings
                {
                    Encoding = new UTF8Encoding(false),
                    Indent = false
                }))
                {
                    doc.Save(xw);
                }
                parts[i] = (name, ms.ToArray());
            }
            catch
            {
                // 序列化失败时保持原字节（宁可不清洗也不能把好的 .rels 写坏）
            }
        }
    }

    private static string NormalizePartName(string name)
    {
        var n = name.Replace('\\', '/').TrimStart('/');
        return n;
    }

    /// <summary>word/_rels/document.xml.rels → "word/"；_rels/.rels → ""（包根）。</summary>
    private static string ResolveRelsBaseDirectory(string relsPartName)
    {
        var slash = relsPartName.LastIndexOf('/');
        if (slash < 0) return "";
        var parentDir = relsPartName[..slash];                        // word/_rels
        var baseSlash = parentDir.LastIndexOf('/');
        return baseSlash < 0 ? "" : parentDir[..(baseSlash + 1)];     // word/
    }

    /// <summary>把 OPC 关系的 Target 解析成包内路径；解析不出来返回 null（保留原关系，交给包读取器判）。</summary>
    private static string? ResolvePackagePath(string baseDir, string target)
    {
        try
        {
            var t = target.Replace('\\', '/');
            // 去掉 OPC 特有的 /xxx.xml 后可能带的定位段（极少见）：Target 不应包含查询/片段，有也按段前处理
            int hash = t.IndexOf('#');
            if (hash >= 0) t = t[..hash];
            string combined = t.StartsWith('/')
                ? t.TrimStart('/')
                : CombineRelative(baseDir, t);
            return combined.Length == 0 ? null : combined;
        }
        catch
        {
            return null;
        }
    }

    private static string CombineRelative(string baseDir, string target)
    {
        var segments = new List<string>();
        if (baseDir.Length > 0)
            segments.AddRange(baseDir.Split('/', StringSplitOptions.RemoveEmptyEntries));
        foreach (var seg in target.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg == ".") continue;
            if (seg == "..")
            {
                if (segments.Count > 0) segments.RemoveAt(segments.Count - 1);
                continue;
            }
            segments.Add(seg);
        }
        return string.Join('/', segments);
    }

    /// <summary>
    /// 解析 COM 返回的 Flat OPC（复审第十轮 D-13）：显式禁止 DTD、不解析外部实体、限制字符数，超限给出可读原因。
    /// v1.3.2 #4：maxFlatOpcChars 可由「大文件转换上限」设置注入。
    /// v1.3.3：进 XML DOM 之前先剥离 &lt;pkg:binaryData&gt; 图片/音视频载荷，再对剩下的纯 XML 文本执行字符数上限。
    /// </summary>
    public static XElement ParseFlatOpcStrict(string flatOpcXml, long? maxFlatOpcChars = null)
    {
        if (flatOpcXml is null) throw new ArgumentNullException(nameof(flatOpcXml));
        long limit = Math.Max(1_000_000, maxFlatOpcChars ?? MaxFlatOpcChars);

        // 原始字符串硬帽：剥离前只防「恶意巨型字符串」，正常文档的图片载荷远小于它
        long hardCap = RawFlatOpcHardCap(limit);
        if (flatOpcXml.Length > hardCap)
            throw new DocumentRejectedException("flat_opc_too_large",
                $"Word 返回的内容 {flatOpcXml.Length / 1_000_000}M 字符，超过硬上限 {hardCap / 1_000_000}M");

        // 剥离 <pkg:binaryData>…</pkg:binaryData>（嵌入图片/音视频 Base64）——正文提取器根本不读它们
        var trimmed = StripFlatOpcBinaryData(flatOpcXml);

        if (trimmed.Length > limit)
            throw new DocumentRejectedException("flat_opc_too_large",
                $"Word 返回的 XML 正文 {trimmed.Length / 1_000_000}M 字符，超过上限 {limit / 1_000_000}M");

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = limit,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            IgnoreWhitespace = false
        };
        try
        {
            using var reader = XmlReader.Create(new StringReader(trimmed), settings);
            return XElement.Load(reader, LoadOptions.PreserveWhitespace);
        }
        catch (XmlException ex) when (ex.Message.Contains("MaxCharactersInDocument", StringComparison.OrdinalIgnoreCase))
        {
            throw new DocumentRejectedException("flat_opc_too_large", $"Word 返回的内容超过 {limit / 1_000_000}M 字符上限");
        }
        catch (XmlException ex) when (ex.Message.Contains("DTD", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("实体", StringComparison.Ordinal))
        {
            throw new DocumentRejectedException("flat_opc_dtd_rejected", "Word 返回的 XML 含 DTD/实体声明，已拒绝解析");
        }
    }

    /// <summary>
    /// v1.3.3：线性 O(N)、零回溯地跳过所有 &lt;pkg:binaryData ...&gt;…&lt;/pkg:binaryData&gt; 块。
    /// 嵌入图片/音频/视频的 Base64 载荷（常常 几十 MB）是导致 Flat OPC 撞上字符上限的元凶，
    /// 而正文提取器（MainDocumentPart.Document.Body + StyleDefinitionsPart）完全不读媒体部件。
    ///
    /// 安全边界（不降低防护）：
    ///   · 只匹配 pkg 命名空间下确切的 binaryData 元素；绝不碰 &lt;pkg:xmlData&gt;（正文/样式就在里面）；
    ///   · 绝不碰 &lt;!DOCTYPE / &lt;!ENTITY —— 它们是否出现在剥离后的文本里不受影响，
    ///     仍由 XmlReaderSettings.DtdProcessing = Prohibit 严格拦截（见 ParseFlatOpcStrict）；
    ///   · 不是 XML 解析器，只是扫描器：遇到不配对的开始/结束标签不抛异常，原样保留（交给正规解析器报错）。
    /// </summary>
    public static string StripFlatOpcBinaryData(string flatOpcXml)
    {
        if (string.IsNullOrEmpty(flatOpcXml)) return flatOpcXml ?? string.Empty;
        const string openTag = "<pkg:binaryData";
        const string closeTag = "</pkg:binaryData>";
        if (flatOpcXml.IndexOf(openTag, StringComparison.Ordinal) < 0) return flatOpcXml;

        var sb = new StringBuilder(flatOpcXml.Length > 1_000_000 ? 4096 : flatOpcXml.Length);
        int pos = 0;
        while (pos < flatOpcXml.Length)
        {
            int open = flatOpcXml.IndexOf(openTag, pos, StringComparison.Ordinal);
            if (open < 0)
            {
                sb.Append(flatOpcXml, pos, flatOpcXml.Length - pos);
                break;
            }

            // 开始标签结束位置：'>'（自闭合的 <pkg:binaryData/> 也一并处理）
            int tagEnd = flatOpcXml.IndexOf('>', open + openTag.Length);
            if (tagEnd < 0)
            {
                sb.Append(flatOpcXml, pos, flatOpcXml.Length - pos);
                break;   // 畸形标签：原样保留，交给正规解析器报错
            }
            sb.Append(flatOpcXml, pos, open - pos);

            bool selfClosing = flatOpcXml[tagEnd - 1] == '/';
            if (selfClosing)
            {
                pos = tagEnd + 1;   // 空元素，没有载荷，直接跳过整个标签
                continue;
            }

            int close = flatOpcXml.IndexOf(closeTag, tagEnd + 1, StringComparison.Ordinal);
            if (close < 0)
            {
                // 没有配对的结束标签：保留原开始标签，并从其后继续扫描（不吞后续正文）
                sb.Append(flatOpcXml, open, tagEnd + 1 - open);
                pos = tagEnd + 1;
                continue;
            }
            // 整个 binaryData 块（含标签与载荷）丢弃
            pos = close + closeTag.Length;
        }
        return sb.ToString();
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
