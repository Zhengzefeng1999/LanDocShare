using LanDocShare.Converters;
using Xunit;

namespace LanDocShare.Tests;

/// <summary>
/// 2026-12-01 第三方审查 M3：解密出来的明文副本的善后。
/// 删除前不清只读属性、调用方不看返回值——解密工具「另存为」出来的副本若带只读，明文就留在临时目录里了。
/// </summary>
public sealed class PlaintextWipeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "landoc-wipe-" + Guid.NewGuid().ToString("N")[..8]);

    public PlaintextWipeTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void M3_WipeFile_Removes_A_ReadOnly_Plaintext_Copy()
    {
        var file = Path.Combine(_root, "解密副本1.pdf");
        File.WriteAllText(file, "明文内容");
        File.SetAttributes(file, FileAttributes.ReadOnly);
        Assert.True(new FileInfo(file).IsReadOnly);

        Assert.True(PdfAndOcrEngine.WipeFile(file));
        Assert.False(File.Exists(file));
        Assert.True(PdfAndOcrEngine.WipeFile(file));       // 已经不在了也算成功
    }

    [Fact]
    public void M3_WipeFile_Reports_Honestly_When_Another_Process_Holds_The_File()
    {
        var file = Path.Combine(_root, "held.pdf");
        File.WriteAllText(file, "明文内容");
        // 别的进程允许写共享：截断成功（内容先没了），删除也成功（允许删除共享）
        using (var lenient = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            Assert.True(PdfAndOcrEngine.WipeFile(file));
        }
        Assert.False(File.Exists(file));

        // 别的进程只给读共享：文件系统不允许截断也不允许删除——这是做不到的，所以必须如实返回「没成功」，
        // 让调用方去记日志（程序里的顺序是先结束解密工具进程再擦除，正常不会遇到这种情况）
        File.WriteAllText(file, "明文内容");
        using (var strict = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.False(PdfAndOcrEngine.WipeFile(file));
        }
        Assert.True(PdfAndOcrEngine.WipeFile(file));       // 句柄放开之后再擦就成功了
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void M3_DeleteDirectoryWithRetry_Handles_ReadOnly_Files()
    {
        var dir = Path.Combine(_root, "landoc_pdf_x");
        Directory.CreateDirectory(dir);
        var readOnly = Path.Combine(dir, "解密副本1.pdf");
        File.WriteAllText(readOnly, "明文内容");
        File.SetAttributes(readOnly, FileAttributes.ReadOnly);
        File.WriteAllText(Path.Combine(dir, "input.pdf"), "x");

        Assert.True(PdfAndOcrEngine.DeleteDirectoryWithRetry(dir));
        Assert.False(Directory.Exists(dir));
    }
}
