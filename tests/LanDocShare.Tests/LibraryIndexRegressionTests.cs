using LanDocShare.Converters;
using LanDocShare.Core.Models;
using LanDocShare.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LanDocShare.Tests;

public sealed class LibraryIndexRegressionTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"landoc_index_tests_{Guid.NewGuid():N}");

    [Fact]
    public void ChangingSourceFoldersWithdrawsDocumentsFromThePreviousFolderBeforeRescanning()
    {
        var oldFolder = Directory.CreateDirectory(Path.Combine(_root, "previous", "Reports")).FullName;
        var newFolder = Directory.CreateDirectory(Path.Combine(_root, "current", "Reports")).FullName;
        var oldFile = Path.Combine(oldFolder, "report.txt");
        File.WriteAllText(oldFile, "previous report");

        var config = new WorkspaceConfig
        {
            Libraries = [new LibraryProfile { Id = "reports", DataDir = Path.Combine(_root, "library"), SourceFolders = [oldFolder] }]
        };
        using var coordinator = new LibraryIndexingCoordinator(() => config);
        coordinator.GetPrimaryOrById()!.UpsertDocument("Reports/report.txt.md", "Previous report", "txt", oldFile, 15, 1, "previous report");
        Assert.Single(coordinator.GetPrimaryOrById()!.Search("re").Results);

        config.Libraries[0] = new LibraryProfile { Id = "reports", DataDir = config.Libraries[0].DataDir, SourceFolders = [newFolder] };
        coordinator.ReloadLibraries();

        var index = coordinator.GetPrimaryOrById()!;
        Assert.Equal(newFolder, Assert.Single(index.Profile.SourceFolders));
        Assert.Equal(0, index.Stats());
        Assert.Empty(index.Search("re").Results);
        Assert.Equal(1, index.Stats(includeWithdrawn: true));
        Assert.False(index.UpsertDocument("Reports/report.txt.md", "Previous report", "txt", oldFile, 15, 1, "previous report", writeMarkdownCopy: true));
    }

    [Fact]
    public void TableLookupDistinguishesBetweenAnUnknownDocumentAndADocumentWithoutTables()
    {
        using var index = new LibraryIndex(new LibraryProfile { DataDir = Path.Combine(_root, "library") });
        index.UpsertDocument("report.txt.md", "Report", "txt", "", 6, 1, "report");

        Assert.Null(index.ExtractTables("unknown.txt.md"));
        Assert.Empty(index.ExtractTables("report.txt.md")!);
        Assert.Empty(index.ExtractTables("report.txt")!);
    }

    [Theory]
    [InlineData("re")]
    [InlineData("report")]
    public void DocumentTypeFilterIsAppliedBeforeTheResultLimit(string query)
    {
        using var index = new LibraryIndex(new LibraryProfile { DataDir = Path.Combine(_root, "library") });
        for (var number = 0; number < 85; number++)
            index.UpsertDocument($"draft{number}.txt.md", "report", "txt", "", 6, 1, "report");
        index.UpsertDocument("report.pdf.md", "Final document", "pdf", "", 13, 1, "report content");

        Assert.Equal("txt", Assert.Single(index.Search(query, limit: 1).Results).Ext);
        Assert.Equal("pdf", Assert.Single(index.Search(query, limit: 1, extFilter: ".PDF").Results).Ext);
    }

    [Fact]
    public void SidecarReconcilesWithdrawalAndDeletionBeforeShowingCachedDocuments()
    {
        Directory.CreateDirectory(_root);
        var source = Path.Combine(_root, "index.db");
        Execute(source, """
            CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, content TEXT, withdrawn INTEGER DEFAULT 0);
            INSERT INTO documents (rel_path, title, content) VALUES ('first.md', 'First report', 'example first'),
                 ('second.md', 'Second report', 'example second');
            """);
        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex, MountedIndexDbPath = source, DataDir = Path.Combine(_root, "overlay")
        };
        using (var first = new LibraryIndex(profile))
            Assert.Equal(2, first.Stats());

        Execute(source, "UPDATE documents SET withdrawn=1 WHERE rel_path='first.md'; DELETE FROM documents WHERE rel_path='second.md';");
        SqliteConnection.ClearAllPools();
        var bytes = File.ReadAllBytes(source);
        using var mounted = new LibraryIndex(profile, deferInitialMountSync: true);
        Assert.Empty(mounted.Search("example").Results);
        mounted.RefreshMountedLibrary();
        Assert.Empty(mounted.Search("example").Results);
        Assert.Equal("first.md", Assert.Single(mounted.Search("example", includeWithdrawn: true).Results).Path);
        Assert.Equal(bytes, File.ReadAllBytes(source));
    }

    [Fact]
    public void SidecarWarmStartupSkipsUnchangedRescanAndDetectsChangeCounterOnMutation()
    {
        Directory.CreateDirectory(_root);
        var source = Path.Combine(_root, "index.db");
        Execute(source, """
            CREATE TABLE documents (rel_path TEXT PRIMARY KEY, title TEXT, content TEXT, withdrawn INTEGER DEFAULT 0);
            INSERT INTO documents (rel_path, title, content) VALUES ('alpha.md', 'Alpha', 'hydrology baseline'),
                 ('beta.md', 'Beta', 'hydrology spillway');
            """);
        var profile = new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex, MountedIndexDbPath = source, DataDir = Path.Combine(_root, "overlay_fast")
        };

        using (var initial = new LibraryIndex(profile))
            Assert.Equal(2, initial.Stats());

        // 未改动源库时，带 force: false 的热启动走 SQLite change_counter 极速通道，无需遍历进度回调
        using (var warm = new LibraryIndex(profile, deferInitialMountSync: true))
        {
            int progressCalls = 0;
            Assert.Equal(2, warm.RefreshMountedLibrary((_, _, _) => progressCalls++, force: false));
            Assert.Equal(0, progressCalls);
            Assert.Equal(2, warm.Stats());
        }

        // 源库发生撤回变动后（即使在同一毫秒内），SQLite change_counter 立即变化，热启动增量对账精确撤回
        Execute(source, "UPDATE documents SET withdrawn=1 WHERE rel_path='alpha.md';");
        SqliteConnection.ClearAllPools();
        using var updated = new LibraryIndex(profile, deferInitialMountSync: true);
        Assert.Equal(2, updated.RefreshMountedLibrary(force: false));
        Assert.Equal(1, updated.Stats());
        Assert.Equal("beta.md", Assert.Single(updated.Search("hydrology").Results).Path);
    }

    [Fact]
    public void MarkdownOnlyMountRemovesDocumentsDeletedAtTheSource()
    {
        var markdown = Directory.CreateDirectory(Path.Combine(_root, "markdown")).FullName;
        var report = Path.Combine(markdown, "report.md");
        File.WriteAllText(report, "report contents");
        using var mounted = new LibraryIndex(new LibraryProfile
        {
            Mode = LibraryMode.MountedIndex, MountedMarkdownDir = markdown, DataDir = Path.Combine(_root, "overlay")
        });
        Assert.Single(mounted.Search("report").Results);

        File.Delete(report);
        mounted.InvalidateMountedSnapshot();
        Assert.Empty(mounted.GetRecent());
        Assert.Equal(0, mounted.RefreshMountedLibrary());
        Assert.Empty(mounted.Search("report", includeWithdrawn: true).Results);
    }

    [Fact]
    public void MultiTerm_Hybrid_Path_Phrase_Exclude_And_Strict_Search_Work_Accurately()
    {
        using var index = new LibraryIndex(new LibraryProfile { DataDir = Path.Combine(_root, "precision_search") });

        // 文档 A：跨段分离（丰城与水面线相距很远）
        index.UpsertDocument("2024年项目/其他报告.md", "其他报告", "docx", "", 100, 1,
            "丰城地区背景介绍。" + new string('水', 450) + "后续附带水面线说明。");
        // 文档 B：同段共现 + 路径带 2025（排名应明显靠前，且片段直接命中同段共现！）
        index.UpsertDocument("2025年项目/丰城堤防/第4章.md", "堤防第4章", "docx", "", 120, 1,
            "本节重点开展丰城河段设计洪水水面线推求与糙率分析，其中\"设计洪水位\"成果见表1。");
        // 文档 C：带“草稿”字样，用于验证 -排除词
        index.UpsertDocument("2025年项目/丰城草稿.md", "丰城水面线草稿", "docx", "", 80, 1,
            "丰城水面线草稿版本，尚未校审。");

        // 1) 中文全角空格 \u3000 + 混合 2 字短词（丰城）与 3 字长词（水面线）-> 精确命中 A、B、C（排除草稿后仅剩 A、B），且 B 同段共现排第一
        var hits = index.Search("丰城\u3000水面线 -草稿", strictAnd: true);
        Assert.False(hits.FellBack);
        Assert.Equal(2, hits.Results.Count);
        Assert.Equal("2025年项目/丰城堤防/第4章.md", hits.Results[0].Path);
        Assert.Contains("<<丰城>>", hits.Results[0].Snippet);
        Assert.Contains("<<水面线>>", hits.Results[0].Snippet);

        // 2) 路径年份（2025）+ 短词（丰城）+ 长词（水面线）联合匹配，精确锁死 B
        var pathHits = index.Search("2025 丰城 水面线 -草稿", strictAnd: true);
        Assert.False(pathHits.FellBack);
        Assert.Equal("2025年项目/丰城堤防/第4章.md", Assert.Single(pathHits.Results).Path);

        // 3) 引号精确短语
        var phraseHits = index.Search("\"设计洪水位\"", strictAnd: true);
        Assert.Equal("2025年项目/丰城堤防/第4章.md", Assert.Single(phraseHits.Results).Path);

        // 4) strictAnd=true 不静默放宽为 OR；strictAnd=false 放宽为 OR 且仍尊重 -草稿 排除词
        var strictMiss = index.Search("水面线 不存在的火星词汇", strictAnd: true);
        Assert.False(strictMiss.FellBack);
        Assert.Empty(strictMiss.Results);

        var relaxed = index.Search("水面线 不存在的火星词汇 -草稿", strictAnd: false);
        Assert.True(relaxed.FellBack);
        Assert.Equal(2, relaxed.Results.Count);
        Assert.DoesNotContain(relaxed.Results, r => r.Title.Contains("草稿"));
    }

    [Fact]
    public void Search_Returns_Both_Body_And_Directory_Only_Matches()
    {
        using var index = new LibraryIndex(new LibraryProfile { DataDir = Path.Combine(_root, "path_plus_body") });
        index.UpsertDocument("其他目录/专题报告.md", "专题报告", "docx", "", 50, 1, "本文深入分析丰城河道整治工程设计。");
        index.UpsertDocument("2025/丰城河道/总报告.md", "总报告", "docx", "", 50, 1, "工程综述与主要技术参数汇总表。");

        var res = index.Search("丰城河道", strictAnd: true);
        Assert.False(res.FellBack);
        Assert.Equal(2, res.Results.Count);
        Assert.Contains(res.Results, r => r.Path == "其他目录/专题报告.md");
        Assert.Contains(res.Results, r => r.Path == "2025/丰城河道/总报告.md");
    }

    private static void Execute(string path, string sql)
    {
        using var connection = new SqliteConnection($"Data Source={path}");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
