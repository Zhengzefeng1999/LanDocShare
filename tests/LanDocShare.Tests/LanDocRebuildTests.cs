using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Wordprocessing;
using LanDocShare.Converters;
using LanDocShare.Core.Models;
using LanDocShare.Core.Network;
using LanDocShare.Core.Security;
using LanDocShare.Core.Storage;
using LanDocShare.Server;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

[Collection("NativeRender")]
public sealed class LanDocRebuildTests : IDisposable
{
    private readonly string _tempRoot;

    public LanDocRebuildTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"landoc_rebuild_tests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    [Fact]
    public void Skips_All_Standalone_Spreadsheet_Files_While_Extracting_Embedded_Docx_Tables()
    {
        var srcDir = Path.Combine(_tempRoot, "项目报告");
        Directory.CreateDirectory(srcDir);

        // 放入不该收录的独立表格文件 (.xlsx / .xls / .csv / .et)
        File.WriteAllText(Path.Combine(srcDir, "中间断面计算表.xlsx"), "fake xlsx");
        File.WriteAllText(Path.Combine(srcDir, "原始雨量台账.csv"), "a,b,c\n1,2,3");
        File.WriteAllText(Path.Combine(srcDir, "调洪演算试算.xls"), "fake xls");

        // 放入含修订插入(w:ins)、删除线(w:del)、内容控件(w:sdt)与内嵌成果表的真实 .docx
        var docxPath = Path.Combine(srcDir, "玉田水库除险加固初步设计报告.docx");
        CreateSampleComplexDocx(docxPath);

        var cfg = new WorkspaceConfig
        {
            OwnerName = "测试员",
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "lib1",
                    Name = "测试库",
                    Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_tempRoot, "data"),
                    SourceFolders = [srcDir]
                }
            ]
        };

        using var coordinator = new LibraryIndexingCoordinator(() => cfg);
        coordinator.TriggerImmediateScanAll();
        coordinator.Start();

        // 等待扫描完成
        for (int i = 0; i < 30; i++)
        {
            if ((coordinator.GetPrimaryOrById()?.Stats(true) ?? 0) >= 1) break;
            Thread.Sleep(150);
        }

        var idx = coordinator.GetPrimaryOrById()!;
        Assert.Equal(1, idx.Stats(true)); // 3 个表格文件全部被严格跳过，只有 1 篇 docx 入库！

        // 验证修订插入 (w:ins) 文字与内容控件 (w:sdt) 可搜到，而删除线文字 (w:del) 绝不入库
        var (insHits, _) = idx.Search("马斯京根削峰", "", 10, true);
        Assert.Single(insHits);
        Assert.True(insHits[0].TableCount >= 1);

        var (sdtHits, _) = idx.Search("GIS流域分析", "", 10, true);
        Assert.Single(sdtHits);
        // 验证大写 GIS 被正确高亮为 <<GIS>>
        Assert.Contains("<<GIS", sdtHits[0].Snippet);

        var (delHits, _) = idx.Search("已废弃旧参数", "", 10, true);
        Assert.Empty(delHits);

        // 验证文档内嵌成果汇总表能精准提取
        var tables = idx.ExtractTables(insHits[0].Path, true);
        Assert.NotNull(tables);
        Assert.Single(tables!);
        Assert.Contains("正常蓄水位", tables![0].Markdown);
        Assert.Contains("128.50", tables[0].Markdown);
    }

    [Fact]
    public void Mounts_Existing_Legacy_IndexDb_And_Markdown_Folder_Without_Modifying_Original_Db()
    {
        var existingKbDir = Path.Combine(_tempRoot, "ExistingColleagueKB");
        var mdDir = Path.Combine(existingKbDir, "markdown");
        Directory.CreateDirectory(mdDir);

        var mdFile = Path.Combine(mdDir, "2025规划/乐平水利枢纽专题.md");
        Directory.CreateDirectory(Path.GetDirectoryName(mdFile)!);
        File.WriteAllText(mdFile, """
            # 乐平水利枢纽专题报告

            本工程采用马斯京根法开展河道洪水演进计算。

            | 特征指标 | 数值 | 单位 |
            |---|---|---|
            | 设计洪峰流量 | 5680 | m3/s |
            """, Encoding.UTF8);

        // 模拟职工早期用 doc2md 建的旧版 index.db（使用默认 unicode61 分词、无 withdrawn 列）
        var legacyDbPath = Path.Combine(existingKbDir, "index.db");
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = legacyDbPath }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE documents (
                    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                    rel_path TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    ext TEXT,
                    source_path TEXT,
                    src_size INTEGER NOT NULL,
                    src_mtime REAL NOT NULL,
                    content TEXT NOT NULL,
                    indexed_at TEXT
                );
                CREATE VIRTUAL TABLE documents_fts USING fts5(title, content);
                INSERT INTO documents (rel_path, title, ext, source_path, src_size, src_mtime, content, indexed_at)
                VALUES ('2025规划/乐平水利枢纽专题.md', '乐平水利枢纽专题报告', 'md', 'D:\secret\raw.docx', 200, 1700000000,
                        '乐平水利枢纽专题报告 本工程采用马斯京根法开展河道洪水演进计算。', '2026-08-01 10:00:00');
                """;
            cmd.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();
        var originalBytes = File.ReadAllBytes(legacyDbPath);

        // 1) 自动探测测试
        var (detMd, docCount, hint, err) = LibraryIndex.InspectExistingIndexDb(legacyDbPath);
        Assert.Null(err);
        Assert.Equal(mdDir, detMd);
        Assert.Equal(1, docCount);
        Assert.Contains("旁路", hint);

        // 2) 挂载并执行 2 字短词 + 4 字 trigram 检索 + 提取表格
        var profile = new LibraryProfile
        {
            Id = "mounted1",
            Name = "挂载的历史知识库",
            Mode = LibraryMode.MountedIndex,
            DataDir = Path.Combine(_tempRoot, "overlay_store"),
            MountedIndexDbPath = legacyDbPath,
            MountedMarkdownDir = detMd!
        };

        using (var mountedIndex = new LibraryIndex(profile))
        {
            var (hits4, _) = mountedIndex.Search("马斯京根", "", 10, false);
            Assert.Single(hits4);

            // 验证 2 字短词检索分值不再是 0.0，而是负相关度分（修复按姓氏截断 Bug）
            var (hits2, _) = mountedIndex.Search("乐平", "", 10, false);
            Assert.Single(hits2);
            Assert.True(hits2[0].Score < -1.0);

            var tables = mountedIndex.ExtractTables(hits4[0].Path, false);
            Assert.NotNull(tables);
            Assert.Single(tables!);
            Assert.Contains("5680", tables![0].Markdown);
        }

        SqliteConnection.ClearAllPools();
        // 3) 铁证：原 index.db 一字节都没被修改！
        var afterBytes = File.ReadAllBytes(legacyDbPath);
        Assert.Equal(originalBytes, afterBytes);
    }

    [Fact]
    public void Intranet_Fence_And_SchemeB_StaticIp_Plus_DeviceKey_Pairing_Work_Correctly()
    {
        // 验证家用网段 192.168.1.x 与个人热点 172.20.10.x 识别拦截
        Assert.True(NetworkUtils.IsTypicalHomeOrHotspotIp("192.168.1.105"));
        Assert.True(NetworkUtils.IsTypicalHomeOrHotspotIp("172.20.10.4"));
        Assert.False(NetworkUtils.IsTypicalHomeOrHotspotIp("10.91.249.23"));

        var deptPeers = new List<AuthorizedPeer>
        {
            new()
            {
                Name = "张三",
                Department = "水资源所",
                StaticIps = ["10.91.249.23"]
            }
        };
        var cfg = new WorkspaceConfig
        {
            OwnerName = "王工",
            LoadedFromPath = Path.Combine(_tempRoot, "auth_ws.json"),
            DefaultScope = ShareScope.Department,
            StrictStaticIpOnly = false,
            Fence = new IntranetFenceConfig
            {
                // 单测环境下关闭本机物理网卡判断，专门测试来访请求围栏与中心花名册鉴权逻辑
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["10.91.0.0/16"], // 10.91.1.x 有线 + 10.91.20.x 办公 Wi-Fi
                DeniedCidrs = ["10.91.253.0/24"]
            },
            AllowedPeers = deptPeers
        };

        var ownerIdentity = NodeIdentityStore.LoadOrCreate(Path.Combine(_tempRoot, "owner_id"));
        using var fence = new IntranetFenceService(() => cfg);
        var auth = new PeerAuthService(() => cfg, fence, ownerIdentity, getDepartmentPeers: () => deptPeers);

        // 1. 未在中心花名册中的 IP 访问 -> 401 拒绝
        var unauthDec = auth.Authorize("10.91.249.88", "GET", "/api/search?q=a", null, null, null, null);
        Assert.False(unauthDec.Allowed);
        Assert.Equal(401, unauthDec.HttpStatus);

        // 2. 家庭网段 192.168.1.50 访问 -> 403 拒绝
        var homeDec = auth.Authorize("192.168.1.50", "GET", "/api/search?q=a", null, null, null, null);
        Assert.False(homeDec.Allowed);
        Assert.Equal(403, homeDec.HttpStatus);

        // 3. 张三在工位有线固定 IP (10.91.249.23) 访问 -> 直接放行！
        var wiredDec = auth.Authorize("10.91.249.23", "GET", "/api/search?q=a", null, null, null, null);
        Assert.True(wiredDec.Allowed);
        Assert.Equal("张三", wiredDec.AuditName);
        Assert.Equal("DeptStaticIp", wiredDec.AuthMethod);

        // 4. 张三抱笔记本去会议室连院内办公 Wi-Fi（动态 IP 10.91.252.166），设备绑定前 -> 401
        var wifiBefore = auth.Authorize("10.91.252.166", "GET", "/api/search?q=a", null, null, null, null);
        Assert.False(wifiBefore.Allowed);

        // 5. 张三通过设备公私钥绑定后，办公 Wi-Fi 动态 IP 漫游放行
        var zhangLaptop = NodeIdentityStore.LoadOrCreate(Path.Combine(_tempRoot, "zhang_laptop"));
        deptPeers[0].BoundDevices.Add(new BoundDevice
        {
            DeviceId = zhangLaptop.DeviceId,
            DeviceLabel = "张三笔记本",
            PublicKeyPem = zhangLaptop.PublicKeyPem
        });

        // 6. 张三笔记本第二天办公 Wi-Fi IP 变成了 10.91.252.209，凭设备签名自动漫游放行！
        var pathAndQuery = "/api/search?q=flood";
        var signedHeaders = zhangLaptop.SignOutboundHeaders("GET", pathAndQuery, "张三");
        var wifiAfter = auth.Authorize("10.91.252.209", "GET", pathAndQuery, "张三", null, signedHeaders, null);
        Assert.True(wifiAfter.Allowed);
        Assert.Equal("张三", wifiAfter.AuditName);
        Assert.Equal("DeptDeviceKey", wifiAfter.AuthMethod);

        // 7. 若开启「严格仅认静态 IP」开关 -> 动态 Wi-Fi 立即被挡回
        cfg.StrictStaticIpOnly = true;
        var strictBlock = auth.Authorize("10.91.252.209", "GET", pathAndQuery, "张三", null, signedHeaders, null);
        Assert.False(strictBlock.Allowed);
    }

    [Fact]
    public async Task EndToEnd_Server_Hub_Mcp_And_NoFullTextLeak_Security_Boundary()
    {
        var docDir = Path.Combine(_tempRoot, "水文成果");
        Directory.CreateDirectory(docDir);
        File.WriteAllText(Path.Combine(docDir, "鄱阳湖防洪调度规程.md"),
            "---\nsource_path: C:\\PrivateSecret\\绝密路径.docx\n---\n# 鄱阳湖防洪调度\n\n第1章 总则：水安全保障。\n\n" +
            new string('填', 800) +
            "\n\n第8章 核心指标：鄱阳湖水安全特征水位表如下：\n\n| 站点 | 警戒水位 |\n|---|---|\n| 星子站 | 19.00 |\n",
            Encoding.UTF8);

        int hubPort = NetworkUtils.PickAvailablePort(19767);
        var cfg = new WorkspaceConfig
        {
            OwnerName = "测试库主",
            DefaultScope = ShareScope.Department,
            EnableHubServer = true,
            HubPort = hubPort,
            // 第十轮 P0-5 之后，回环来源不再自动等于库主：让中心地址用本机局域网 IP，
            // 库向中心登记的就是局域网 IP，Skill（一个没有令牌的普通客户端）按「本机 IP = 花名册成员」的正常路径访问
            RegistryUrl = $"http://{NetworkUtils.GetPreferredLanIp()}:{hubPort}",
            Fence = new IntranetFenceConfig
            {
                EnforceIntranetOnly = false,
                AllowedIntranetCidrs = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
            },
            Libraries =
            [
                new LibraryProfile
                {
                    Id = "e2e",
                    Name = "测试库主水文库",
                    Mode = LibraryMode.SourceFolders,
                    DataDir = Path.Combine(_tempRoot, "e2e_lib"),
                    SourceFolders = [docDir],
                    Scope = ShareScope.Department
                }
            ]
        };

        await using var runtime = new LanDocRuntimeHost(cfg, Path.Combine(_tempRoot, "ws.json"), Path.Combine(_tempRoot, "appdata"));
        await runtime.StartAsync(overridePort: 0);
        // 第十轮 T1：回环不再自动等于库主。本机匿名客户端（如第 5 步的 Python Skill，不带管理令牌）
        // 必须在中心花名册里登记为固定 IP 127.0.0.1 才能读——与真实部署里「Skill 从同事机器按固定 IP 访问」同一条路径。
        Assert.True(runtime.HubStore.UpsertUser("本机Skill", "防洪减灾所", UserRole.Member, ["127.0.0.1"], actorRole: UserRole.SuperAdmin).Ok);
        Assert.True(await runtime.SyncDepartmentRosterAsync(force: true));
        runtime.Coordinator.TriggerImmediateScanAll();

        for (int i = 0; i < 25; i++)
        {
            if (runtime.Coordinator.GetWorkspaceSummary().TotalVisibleDocs >= 1) break;
            await Task.Delay(120);
        }

        await runtime.Federation.SendHeartbeatOnceAsync();
        // 心跳后中心已为本库主建好账号（固定 IP = 本机局域网 IP）；拉一次花名册，本机的 Skill 请求才能按成员身份通过库端鉴权
        await runtime.SyncDepartmentRosterAsync(force: true);

        using var http = new HttpClient();
        // 第十轮 T1：回环不再自动等于库主，库主工作台的读取请求带 X-LanDoc-Admin（与 LibraryServerBuilder 的取值一致）
        http.DefaultRequestHeaders.Add("X-LanDoc-Admin", runtime.Identity.LocalAdminToken);
        var baseUrl = $"http://127.0.0.1:{runtime.ListeningPort}";

        // 1) 验证 v0.2.x 兼容 /api/search 接口：同篇多处命中窗口均被捕获，且绝不含 source_path 或完整长正文！
        var searchJson = await http.GetStringAsync($"{baseUrl}/api/search?q={Uri.EscapeDataString("水安全")}");
        Assert.DoesNotContain("PrivateSecret", searchJson);
        Assert.DoesNotContain("source_path", searchJson);
        Assert.True(searchJson.Length < 1500); // 400*2 字填充正文绝不会被全量返回！
        using (var sDoc = JsonDocument.Parse(searchJson))
        {
            var hit = sDoc.RootElement.GetProperty("results")[0];
            Assert.Equal(1, hit.GetProperty("table_count").GetInt32());
            Assert.True(hit.GetProperty("snippets").GetArrayLength() >= 2); // 第1章与第8章两处命中窗口都被提取！
        }

        // 2) 验证没有原文下载接口
        var dlResp = await http.GetAsync($"{baseUrl}/api/download?path=水文成果/鄱阳湖防洪调度规程.md.md");
        Assert.Equal(HttpStatusCode.NotFound, dlResp.StatusCode);

        // 3) 验证登记中心 Hub /libraries 与 /api/anchor-challenge 正常工作
        var hubLibsJson = await http.GetStringAsync($"http://127.0.0.1:{hubPort}/libraries");
        Assert.Contains("测试库主水文库", hubLibsJson);

        var anchorJson = await http.GetStringAsync($"http://127.0.0.1:{hubPort}/api/anchor-challenge?nonce=test123");
        using (var aDoc = JsonDocument.Parse(anchorJson))
        {
            Assert.True(aDoc.RootElement.GetProperty("ok").GetBoolean());
            var okVerify = NodeIdentityStore.VerifyAnchorSignature(
                aDoc.RootElement.GetProperty("publicKeyPem").GetString()!,
                aDoc.RootElement.GetProperty("hubId").GetString()!,
                "test123",
                aDoc.RootElement.GetProperty("signature").GetString()!);
            Assert.True(okVerify);
        }

        // 4) 验证标准 MCP Server (/mcp) JSON-RPC 工具调用
        var mcpResp = await http.PostAsJsonAsync($"{baseUrl}/mcp", new
        {
            jsonrpc = "2.0",
            id = 1,
            method = "tools/call",
            @params = new
            {
                name = "search_lan_knowledge",
                arguments = new { query = "星子站", scope = "local" }
            }
        });
        mcpResp.EnsureSuccessStatusCode();
        var mcpText = await mcpResp.Content.ReadAsStringAsync();
        Assert.Contains("鄱阳湖防洪调度规程", mcpText);
        Assert.DoesNotContain("PrivateSecret", mcpText);

        // 5) 回环不参与中心固定 IP 认证。为测试成员签发临时只读凭据，验证真实代理链路。
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var queryPy = Path.Combine(repoRoot, "skill", "lan-lib-search", "scripts", "query.py");
        if (File.Exists(queryPy))
        {
            var skillHome = Path.Combine(_tempRoot, "skill_home");
            var (_, _, code) = runtime.HubStore.CreateActivationCode("本机Skill", UserRole.SuperAdmin);
            Assert.NotNull(code);
            var binding = runtime.HubStore.BindSkillToken("127.0.0.1", "本机Skill", code.Code, "test");
            Assert.True(binding.Ok, binding.Error);
            Directory.CreateDirectory(skillHome);
            File.WriteAllText(Path.Combine(skillHome, "skill_token.json"), JsonSerializer.Serialize(new { token = binding.SkillToken }));
            var psi = new ProcessStartInfo("python", $"\"{queryPy}\" search 水安全 --json")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            psi.Environment["LANLIB_REGISTRY"] = $"http://127.0.0.1:{hubPort}";
            psi.Environment["LANLIB_HOME"] = skillHome;
            psi.Environment["PYTHONIOENCODING"] = "utf-8";
            // 本机可能有真实的 LanDocShare：把 skill 读「本机自己的库」的那条路指到空目录，
            // 否则它会去查本机真实库并和本测试的假中心混在一起（本测试只关心联邦检索这一段）。
            psi.Environment["LANDOC_HOME"] = skillHome;
            psi.Environment["LANDOC_SHARE_NO_LOCAL"] = "1";
            using var proc = Process.Start(psi)!;
            var pyOut = await proc.StandardOutput.ReadToEndAsync();
            var pyErr = await proc.StandardError.ReadToEndAsync();
            await proc.WaitForExitAsync();
            Assert.True(proc.ExitCode == 0, $"Skill 退出码 {proc.ExitCode}：{pyErr} / stdout={pyOut}");
            using var skillOutput = JsonDocument.Parse(pyOut);
            Assert.Equal("hub", skillOutput.RootElement.GetProperty("channel").GetString());
            Assert.True(skillOutput.RootElement.GetProperty("complete").GetBoolean());
            Assert.Contains("鄱阳湖防洪调度", pyOut);
            Assert.DoesNotContain("PrivateSecret", pyOut);
        }
    }

    private static void CreateSampleComplexDocx(string filePath)
    {
        using var doc = WordprocessingDocument.Create(filePath, WordprocessingDocumentType.Document);
        var main = doc.AddMainDocumentPart();
        var body = new Body();

        // 标题
        body.Append(new Paragraph(
            new ParagraphProperties(new OutlineLevel { Val = 0 }),
            new Run(new Text("玉田水库除险加固初步设计"))));

        // 含修订插入 (w:ins) 和修订删除 (w:del) 的段落
        var revPara = new Paragraph(
            new Run(new Text("本次洪水演算方法采用：")),
            new InsertedRun(new Run(new Text("马斯京根削峰演算法"))),
            new DeletedRun(new DeletedText("已废弃旧参数方案")));
        body.Append(revPara);

        // 内容控件 (w:sdt) 里的正文（带全大写缩写 GIS）
        var sdt = new SdtBlock(
            new SdtContentBlock(
                new Paragraph(new Run(new Text("采用 GIS流域分析提取汇流参数。")))));
        body.Append(sdt);

        // 内嵌成果表
        var tbl = new Table();
        tbl.Append(new TableRow(
            new TableCell(new Paragraph(new Run(new Text("特征水位名称")))),
            new TableCell(new Paragraph(new Run(new Text("高程(m)"))))));
        tbl.Append(new TableRow(
            new TableCell(new Paragraph(new Run(new Text("正常蓄水位")))),
            new TableCell(new Paragraph(new Run(new Text("128.50"))))));
        body.Append(tbl);

        main.Document = new Document(body);
        main.Document.Save();
    }
}
