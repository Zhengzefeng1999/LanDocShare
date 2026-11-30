using LanDocShare.Converters;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 2026-11-30 用户实测问题 4：「单篇解析超过 120 秒超时」到底是怎么回事、怎么判。
/// 这里只测判定规则本身（纯逻辑），不依赖机器上装没装 Office。
/// </summary>
public sealed class ComWaitPolicyTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(120);
    private readonly ComWaitPolicy _policy = new();

    [Theory]
    [InlineData(5, false)]     // 刚开始，还没到宽限期
    [InlineData(30, true)]     // 过了宽限期
    public void Dialog_BeforeGrace_IsIgnored(double seconds, bool expectAbort)
    {
        var v = _policy.Evaluate(Timeout, TimeSpan.FromSeconds(seconds), busy: false, "Microsoft Word");
        Assert.Equal(expectAbort ? ComWaitPolicy.Outcome.StuckDialog : ComWaitPolicy.Outcome.KeepWaiting, v.Outcome);
    }

    [Fact]
    public void PasswordDialog_IsReportedAsPasswordProtected()
    {
        var v = _policy.Evaluate(Timeout, TimeSpan.FromSeconds(20), busy: false, "请输入打开文档的密码");
        Assert.Equal(ComWaitPolicy.Outcome.PasswordDialog, v.Outcome);
    }

    [Fact]
    public void Dialog_WhileOfficeIsStillComputing_IsNotTreatedAsStuck()
    {
        // Word 打开大文件时的进度框也是弹窗，但 CPU 在走，不能当成卡住
        var v = _policy.Evaluate(Timeout, TimeSpan.FromSeconds(40), busy: true, "正在打开文件…");
        Assert.Equal(ComWaitPolicy.Outcome.KeepWaiting, v.Outcome);
    }

    [Fact]
    public void NoDialog_BeforeTimeout_KeepsWaiting()
    {
        var v = _policy.Evaluate(Timeout, TimeSpan.FromSeconds(119), busy: false, null);
        Assert.Equal(ComWaitPolicy.Outcome.KeepWaiting, v.Outcome);
    }

    [Fact]
    public void AtTimeout_Idle_IsTimeout()
    {
        var v = _policy.Evaluate(Timeout, Timeout, busy: false, null);
        Assert.Equal(ComWaitPolicy.Outcome.Timeout, v.Outcome);
        Assert.Contains("120 秒", v.Message);
    }

    [Fact]
    public void AtTimeout_StillComputing_GetsMoreTime()
    {
        // 文档确实大、Office 还在算：不能在 120 秒一刀切
        var v = _policy.Evaluate(Timeout, TimeSpan.FromSeconds(300), busy: true, null);
        Assert.Equal(ComWaitPolicy.Outcome.KeepWaiting, v.Outcome);
    }

    [Fact]
    public void ShortWaits_AreNeverExtended()
    {
        // 退出 Office 时的 5 秒等待：到点就得放手，不能因为「还在算」拖到 10 分钟
        var quit = TimeSpan.FromSeconds(5);
        var v = _policy.Evaluate(quit, TimeSpan.FromSeconds(6), busy: true, null);
        Assert.Equal(ComWaitPolicy.Outcome.Timeout, v.Outcome);
    }

    [Fact]
    public void AtHardCap_StillComputing_GivesUp_WithHonestReason()
    {
        var v = _policy.Evaluate(Timeout, ComWaitPolicy.HardCap, busy: true, null);
        Assert.Equal(ComWaitPolicy.Outcome.HardCapReached, v.Outcome);
        Assert.Contains("文档很大", v.Message);
    }

    [Fact]
    public void UntitledDialog_GetsAReadableTitle()
    {
        var v = _policy.Evaluate(Timeout, TimeSpan.FromSeconds(20), busy: false, "   ");
        Assert.Equal(ComWaitPolicy.Outcome.StuckDialog, v.Outcome);
        Assert.Contains("无标题", v.Message);
    }
}
