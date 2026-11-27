using System.Drawing.Drawing2D;
using Microsoft.Win32;

namespace LanDocShare.Desktop;

public static class AutostartManager
{
    private const string RunRegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "LanDocShare";

    public static bool IsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunRegistryKey, writable: false);
            var val = key?.GetValue(ValueName) as string;
            return !string.IsNullOrWhiteSpace(val);
        }
        catch
        {
            return false;
        }
    }

    public static void SetEnabled(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunRegistryKey, writable: true);
            if (key is null) return;
            if (!enable)
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
                return;
            }
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath)) return;
            key.SetValue(ValueName, $"\"{exePath}\" --autostart");
        }
        catch { }
    }
}

public static class TrayIconRenderer
{
    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public static Icon CreateStatusIcon(Color badgeColor)
    {
        using var bmp = new Bitmap(64, 64);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            // 优先叠加打包的精密水利规划主图标，并在右下角渲染实时运行状态灯（绿/蓝/琥珀）
            var icoPath = Path.Combine(AppContext.BaseDirectory, "landoc.ico");
            if (File.Exists(icoPath))
            {
                try
                {
                    using var baseIcon = new Icon(icoPath, 64, 64);
                    using var baseBmp = baseIcon.ToBitmap();
                    g.DrawImage(baseBmp, new Rectangle(0, 0, 58, 58));
                }
                catch
                {
                    DrawFallbackHydroEmblem(g);
                }
            }
            else
            {
                DrawFallbackHydroEmblem(g);
            }

            // 右下角实时状态圆点（绿=院内共享中，蓝=建库中，琥珀=离网熔断或暂停）
            var dotRect = new Rectangle(40, 40, 20, 20);
            using var ringBrush = new SolidBrush(Color.White);
            g.FillEllipse(ringBrush, new Rectangle(37, 37, 26, 26));
            using var dotBrush = new SolidBrush(badgeColor);
            g.FillEllipse(dotBrush, dotRect);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var temp = Icon.FromHandle(hIcon);
            return (Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    private static void DrawFallbackHydroEmblem(Graphics g)
    {
        using var bgBrush = new LinearGradientBrush(
            new Rectangle(4, 4, 52, 54),
            Color.FromArgb(10, 46, 92),
            Color.FromArgb(14, 165, 233),
            45f);
        using var path = RoundedRect(new Rectangle(4, 4, 52, 54), 13);
        g.FillPath(bgBrush, path);

        using var bookBrush = new SolidBrush(Color.White);
        g.FillPolygon(bookBrush, new[] { new Point(14, 19), new Point(29, 23), new Point(29, 39), new Point(14, 36) });
        g.FillPolygon(bookBrush, new[] { new Point(46, 19), new Point(31, 23), new Point(31, 39), new Point(46, 36) });

        using var wavePen = new Pen(Color.FromArgb(186, 230, 253), 4.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        g.DrawBezier(wavePen, new Point(10, 45), new Point(22, 39), new Point(36, 50), new Point(49, 43));
    }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        int d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(bounds.Left, bounds.Top, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Top, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.Left, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}
