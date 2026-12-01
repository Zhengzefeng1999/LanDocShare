using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using LanDocShare.Core.Storage;
using Xunit;
using Xunit.Abstractions;

namespace LanDocShare.Tests;

/// <summary>
/// 第九轮第二轮探针：审计隐私脱敏。
///
/// 用户诉求（2026-11-29）：
///   「访问与缺口审计那里，普通用户只有其他人在指定仅搜索自己的库时才能看到访问人和查询词等信息，
///     管理员的保持现状，这也是保护搜索人的隐私。」
///
/// 判定口径：
///   管理员        —— 访问人 / IP / 查询词 / 缺口榜 / 被拦截记录，全部照旧。
///   普通用户      —— 只有 /api/search?...&amp;lib=我的库（别人明确点名只搜我这个库）才显示访问人与查询词；
///                    泛搜记录一律显示「已保护隐私」并清空 Ip/Query/Dir/Scope。
///                    访问人清单、被拦截记录、零命中热词榜都不下发。
///
/// 反射点：BuildAuditPayload 与 IsScopeTargetingMyLibrary 都是 private static。
/// 之所以允许反射，是因为它们承载的正是产品决策；如果以后重构成别的形状，
/// 这个测试会立刻 failure 提醒（而不是静默通过）。
/// </summary>
public class AuditPrivacyProbe
{
    private readonly ITestOutputHelper _out;
    public AuditPrivacyProbe(ITestOutputHelper output) => _out = output;

    private static AuditEventDto Ev(string name, string query, string scope, string ip = "10.91.249.50")
        => new(1, "2026-11-29 10:00:00", ip, name, "/api/search", 200, query, "", 0, false, scope);

    private static object? InvokeBuild(object events, object denied, object zero, object visitors,
        int totalCount, int page, int pageSize, bool includeDenied, object canShowDetail, object? extra)
    {
        var t = System.Type.GetType("LanDocShare.Server.LibraryServerBuilder, LanDocShare.Server");
        Assert.NotNull(t);
        var m = t!.GetMethod("BuildAuditPayload", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(m);
        return m!.Invoke(null, [events, denied, zero, visitors, totalCount, page, pageSize, includeDenied, canShowDetail, extra]);
    }

    [Fact]
    public void 普通用户_泛搜记录的访问人与查询词被清空()
    {
        var events = new List<AuditEventDto>
        {
            Ev("张三", "四方井特征水位", scope: ""),          // 泛搜
            Ev("李四", "潦河防洪", scope: "李四的资料库")     // 指名别人的库
        };
        Func<AuditEventDto, bool> none = _ => false;         // 普通用户：一条都不许显示详情

        var payload = InvokeBuild(events, new List<AuditEventDto>(), new List<ZeroHitTermDto>(),
            new List<string> { "张三", "李四" }, 2, 1, 50, includeDenied: false, none, null);
        var dict = (Dictionary<string, object?>)payload!;
        var rows = (List<AuditEventDto>)dict["recentEvents"]!;

        Assert.Equal(2, rows.Count);
        foreach (var r in rows)
        {
            Assert.Equal("已保护隐私", r.Name);
            Assert.Equal("", r.Ip);
            Assert.Equal("", r.Query);
            Assert.Equal("", r.Dir);
            Assert.Equal("", r.Scope);
            _out.WriteLine($"脱敏行: name={r.Name} query='{r.Query}' ip='{r.Ip}'");
        }
        Assert.Equal(2, (int)dict["maskedCount"]!);
        _out.WriteLine("普通用户：泛搜记录全部脱敏，maskedCount=2");
    }

    [Fact]
    public void 普通用户_别人点名只搜我的库时保留访问人与查询词()
    {
        var events = new List<AuditEventDto> { Ev("张三", "四方井特征水位", scope: "张三的资料库") };
        // 模拟 IsScopeTargetingMyLibrary 命中
        Func<AuditEventDto, bool> mine = ev => ev.Scope == "张三的资料库";

        var payload = InvokeBuild(events, new List<AuditEventDto>(), new List<ZeroHitTermDto>(),
            new List<string>(), 1, 1, 50, includeDenied: false, mine, null);
        var dict = (Dictionary<string, object?>)payload!;
        var rows = (List<AuditEventDto>)dict["recentEvents"]!;

        Assert.Single(rows);
        Assert.Equal("张三", rows[0].Name);          // 访问人可见
        Assert.Equal("四方井特征水位", rows[0].Query); // 查询词可见
        Assert.Equal(0, (int)dict["maskedCount"]!);
        _out.WriteLine("别人点名只搜我的库：访问人与查询词保留（这是用户要求放开的那一种）");
    }

    [Fact]
    public void 普通用户_访问人清单_被拦截记录_缺口榜都不下发()
    {
        var events = new List<AuditEventDto> { Ev("张三", "x", scope: "") };
        var denied = new List<AuditEventDto> { new(2, "2026-11-29 11:00:00", "10.91.249.99", "陌生IP", "/api/search", 401, "", "", 0, false) };
        var zero = new List<ZeroHitTermDto> { new("缺口词", 3, "2026-11-29 09:00:00") };

        Func<AuditEventDto, bool> none = _ => false;
        var payload = InvokeBuild(events, denied, zero, new List<string> { "张三", "李四" },
            1, 1, 50, includeDenied: false, none, null);
        var dict = (Dictionary<string, object?>)payload!;

        Assert.Empty((IEnumerable<string>)dict["distinctVisitors"]!);   // 谁找过我 → 不下发
        Assert.Empty((IEnumerable<AuditEventDto>)dict["deniedEvents"]!); // 被拦截记录 → 不下发
        Assert.Empty((IEnumerable<ZeroHitTermDto>)dict["zeroHitTerms"]!); // 别人搜了什么 → 不下发
        Assert.False((bool)dict["includeDenied"]!);
        _out.WriteLine("普通用户：访问人清单 / 被拦截记录 / 零命中热词榜 全部不下发");
    }

    [Fact]
    public void 管理员_保持现状_一切都可见()
    {
        var events = new List<AuditEventDto> { Ev("张三", "四方井特征水位", scope: "") };
        var denied = new List<AuditEventDto> { new(2, "2026-11-29 11:00:00", "10.91.249.99", "陌生IP", "/api/search", 401, "", "", 0, false) };
        var zero = new List<ZeroHitTermDto> { new("缺口词", 3, "2026-11-29 09:00:00") };
        Func<AuditEventDto, bool> all = _ => true;   // 管理员

        var payload = InvokeBuild(events, denied, zero, new List<string> { "张三" },
            1, 1, 50, includeDenied: true, all, null);
        var dict = (Dictionary<string, object?>)payload!;
        var rows = (List<AuditEventDto>)dict["recentEvents"]!;

        Assert.Equal("张三", rows[0].Name);
        Assert.Equal("四方井特征水位", rows[0].Query);
        Assert.Equal("10.91.249.50", rows[0].Ip);
        Assert.Equal(0, (int)dict["maskedCount"]!);
        Assert.Single((IEnumerable<string>)dict["distinctVisitors"]!);
        Assert.Single((IEnumerable<AuditEventDto>)dict["deniedEvents"]!);
        Assert.Single((IEnumerable<ZeroHitTermDto>)dict["zeroHitTerms"]!);
        Assert.True((bool)dict["includeDenied"]!);
        _out.WriteLine("管理员：访问人 / IP / 查询词 / 缺口榜 / 被拦截记录 全部照旧");
    }

    [Fact]
    public void 审计记录默认不带scope_老数据不会因为缺字段而崩()
    {
        var legacy = new AuditEventDto(1, "ts", "ip", "name", "/api/search", 200, "q", "", 0, false);
        Assert.Equal("", legacy.Scope);
        _out.WriteLine("旧构造（10 个参数）仍可用，Scope 默认空 = 视为泛搜 → 非管理员看不到详情");
    }
}
