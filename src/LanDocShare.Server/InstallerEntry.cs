using System.Text;
using Microsoft.Win32;

namespace LanDocShare.Server;

/// <summary>
/// 安装版（Inno Setup）在「应用和功能」里显示的版本和大小，是安装包写进注册表卸载项的；在线更新只换程序文件，
/// 没人改它——升过级的人看到的还是装机时的版本号。
///
/// 这里让新版本启动后自己核对一次，不管是怎么升上来的（旧版本的更新程序、一键修复工具、手工覆盖）都能对上。
/// 更新脚本里也有一份同样的逻辑（见 UpdateService 生成的 Sync-UninstallVersion），但它有个绕不过去的限制：
/// 执行升级的脚本永远是「升级前的旧版本」生成的。2026-12-01 发 1.2.33 时实测：修复是在 1.2.32 之后才加进更新脚本的，
/// 于是 1.2.32 → 1.2.33 这次升级用的旧脚本里没有这段，「应用和功能」里仍显示 1.2.32。这里是兜底。
///
/// 只认「InstallLocation 就是本程序目录」的那一项；只改本来就有的值，不新建、不删；便携版没有这一项，什么都不做。
/// </summary>
public static class InstallerEntry
{
    /// <summary>
    /// 核对并同步。返回给人看的说明（写进日志用），任何失败都不抛——这一步绝不能影响程序启动。
    /// </summary>
    /// <param name="appDir">本程序的安装目录（AppContext.BaseDirectory）</param>
    /// <param name="version">本程序版本（三段，如 1.2.34）</param>
    /// <param name="subKey">注册表里的卸载项位置（相对 HKCU / HKLM）。默认是安装包的 AppId；测试传专用路径。</param>
    public static string Sync(string appDir, string version, string? subKey = null)
    {
        subKey ??= UpdateService.InstallerUninstallSubKey;
        var note = new StringBuilder();
        try
        {
            if (string.IsNullOrWhiteSpace(version)) return "版本号为空，未核对卸载项";
            var appFull = Path.GetFullPath(appDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                using var key = hive.OpenSubKey(subKey, writable: true);
                if (key is null) continue;                                             // 这一台没有（或是便携版）

                var location = key.GetValue("InstallLocation") as string;
                if (string.IsNullOrWhiteSpace(location)) continue;
                string locationFull;
                try { locationFull = Path.GetFullPath(location).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
                catch { continue; }                                                    // 登记的安装位置不是合法路径：不认
                if (!locationFull.Equals(appFull, StringComparison.OrdinalIgnoreCase)) continue;   // 不是这一份安装

                // P3-9：确认「就是这一份安装」之后才去算目录体积。便携版（没有卸载项）以前会先把整个程序目录
                // 递归数一遍字节，白花几百毫秒到几秒（带符号链接或网络盘时更久），而结果根本用不上。
                var sizeKb = DirectorySizeKilobytes(appFull);

                var current = key.GetValue("DisplayVersion") as string ?? "";
                // P3：EstimatedSize 正常情况下是 REG_DWORD，但被别的安装器 / 手工改成 REG_SZ、QWORD、
                // REG_EXPAND_SZ 的情况真的存在。原来的 `(int)currentSize` 对非 int 值会抛 InvalidCastException，
                // 而这里只 catch 了最外层 —— 结果整段同步直接跳过，连 DisplayVersion 都不再更新。
                // 现在先用「安全取整数」读，读不出来就当成「未知大小」，继续同步版本号。
                var currentSizeRaw = key.GetValue("EstimatedSize");
                var currentSize = TryReadRegistryInt(currentSizeRaw);
                bool versionOk = current == version;
                bool sizeOk = currentSize is null || Math.Abs(currentSize.Value - sizeKb) <= 1024;    // 相差不到 1 MB 就算一致（省得每次启动都写）
                if (versionOk && sizeOk) return "卸载项已是 " + version;

                var changed = new List<string>();
                if (!versionOk)
                {
                    key.SetValue("DisplayVersion", version, RegistryValueKind.String);
                    changed.Add("DisplayVersion " + current + " → " + version);
                }

                var parts = version.Split('.');
                if (parts.Length >= 2 && int.TryParse(parts[0], out var major) && int.TryParse(parts[1], out var minor))
                {
                    // P3：VersionMajor/Minor 也可能是字符串型（同上，强转 (int) 会崩）
                    foreach (var name in new[] { "VersionMajor", "MajorVersion" })
                        if (TryReadRegistryInt(key.GetValue(name)) is { } v && v != major) { key.SetValue(name, major, RegistryValueKind.DWord); changed.Add(name + " " + v + " → " + major); }
                    foreach (var name in new[] { "VersionMinor", "MinorVersion" })
                        if (TryReadRegistryInt(key.GetValue(name)) is { } v && v != minor) { key.SetValue(name, minor, RegistryValueKind.DWord); changed.Add(name + " " + v + " → " + minor); }
                }

                if (currentSize is { } size && sizeKb > 0 && !sizeOk)
                {
                    var newValue = (int)Math.Min(sizeKb, int.MaxValue);
                    key.SetValue("EstimatedSize", newValue, RegistryValueKind.DWord);
                    changed.Add("EstimatedSize " + size + " → " + newValue + " KB");
                }

                return changed.Count == 0
                    ? "卸载项已是 " + version
                    : "卸载项已同步：" + string.Join("；", changed);
            }
        }
        catch (Exception ex)
        {
            note.Append("核对卸载项时出错（").Append(ex.GetType().Name).Append("：").Append(ex.Message).Append("）");
        }
        return note.Length > 0 ? note.ToString() : "没有与本程序目录匹配的卸载项（便携版，或不是安装包装的）";
    }

    /// <summary>
    /// P3：把注册表值安全读成 int。REG_DWORD 直接是 int；字符串 / QWORD / byte[] 尽力转换；
    /// 转不出来返回 null（调用方视为「未知」，绝不因此抛异常中断整段同步）。
    /// </summary>
    internal static int? TryReadRegistryInt(object? raw)
    {
        switch (raw)
        {
            case null: return null;
            case int i: return i;
            case long l: return l is >= int.MinValue and <= int.MaxValue ? (int)l : null;
            case short sh: return sh;
            case byte b: return b;
            case string s:
                return int.TryParse(s.Trim(), out var parsed) ? parsed : null;
            case byte[] bytes when bytes.Length == 4:
                return BitConverter.ToInt32(bytes, 0);
            default:
                return int.TryParse(Convert.ToString(raw), out var conv) ? conv : null;
        }
    }

    /// <summary>
    /// 目录总大小（KB，整除 1024），与安装包写 EstimatedSize 的算法一致。读不了的目录按 0 算。
    /// P3-9：跳过 reparse point（符号链接 / 目录联接）—— 否则一个指向上层目录或网络盘的链接
    /// 就能让「数一下体积」变成无限递归或几十分钟的 SMB 等待（主线程启动路径上不能出现这种开销）。
    /// 注意 AttributesToSkip 是覆盖而不是追加默认值（默认是 Hidden|System），所以这里要写全。
    /// </summary>
    private static int DirectorySizeKilobytes(string dir)
    {
        long bytes = 0;
        try
        {
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Hidden | FileAttributes.System
            };
            foreach (var file in Directory.EnumerateFiles(dir, "*", options))
            {
                try
                {
                    var info = new FileInfo(file);
                    if (info.LinkTarget is not null) continue;   // 兜底：单文件级符号链接同样不计
                    bytes += info.Length;
                }
                catch { }
            }
        }
        catch { return 0; }
        return (int)Math.Min(bytes / 1024, int.MaxValue);
    }
}
