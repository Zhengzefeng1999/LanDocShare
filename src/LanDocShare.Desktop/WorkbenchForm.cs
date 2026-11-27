using System.Diagnostics;
using System.Runtime.InteropServices;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace LanDocShare.Desktop;

public sealed class WorkbenchForm : Form
{
    private const int WmHotkey = 0x0312;
    private const int HotkeyIdSummon = 9001;
    private const uint ModAlt = 0x0001;
    private const uint VkSpace = 0x20;

    [DllImport("user32.dll")]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll")]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    private readonly LanDocRuntimeHost _runtime;
    private readonly EventWaitHandle _activateSignal;
    private readonly WebView2 _webView;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _statusMenuItem;
    private readonly ToolStripMenuItem _pauseMenuItem;
    private readonly ToolStripMenuItem _scanMenuItem;
    private readonly ToolStripMenuItem _autostartMenuItem;

    private bool _allowExit;
    private bool _firstMinimizeTipShown;
    private Icon? _currentTrayIcon;

    public WorkbenchForm(LanDocRuntimeHost runtime, EventWaitHandle activateSignal, bool startHiddenInTray)
    {
        _runtime = runtime;
        _activateSignal = activateSignal;

        Text = "LanDocShare · 内网个人知识库共享工作台";
        Size = new Size(1260, 820);
        MinimumSize = new Size(980, 640);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(248, 250, 252);

        var icoPath = Path.Combine(AppContext.BaseDirectory, "landoc.ico");
        if (File.Exists(icoPath))
        {
            try { Icon = new Icon(icoPath); } catch { }
        }

        // 注入原生文件夹/文件选择器与自启开关到 RuntimeHost
        _runtime.NativeFolderPicker = PickFolderOnStaAsync;
        _runtime.NativeFilePicker = PickFileOnStaAsync;
        _runtime.IsAutostartEnabled = AutostartManager.IsEnabled;
        _runtime.SetAutostartEnabled = enabled =>
        {
            AutostartManager.SetEnabled(enabled);
            BeginInvoke(RefreshTrayUi);
        };
        _runtime.RequestShutdownForUpdate = () =>
        {
            if (!IsDisposed && IsHandleCreated)
                BeginInvoke(async () => await ExitApplicationAsync());
        };

        _webView = new WebView2 { Dock = DockStyle.Fill };
        Controls.Add(_webView);

        // 托盘右键菜单
        var menu = new ContextMenuStrip();
        _statusMenuItem = new ToolStripMenuItem("启动中…") { Enabled = false };
        var openItem = new ToolStripMenuItem("显示主工作台 (Alt+Space)", null, (_, _) => PresentWindow()) { Font = new Font(Font, FontStyle.Bold) };
        var openWebItem = new ToolStripMenuItem("在外部浏览器中打开检索页", null, (_, _) => OpenInBrowser(_runtime.GetShareUrl()));
        _scanMenuItem = new ToolStripMenuItem("立即扫描更新索引", null, (_, _) => ToggleScanFromTray());
        _pauseMenuItem = new ToolStripMenuItem("暂停对外共享", null, (_, _) => TogglePauseFromTray());
        var copyUrlItem = new ToolStripMenuItem("复制本机共享地址", null, (_, _) =>
        {
            Clipboard.SetText(_runtime.GetShareUrl());
            ShowBalloon("已复制共享地址：" + _runtime.GetShareUrl());
        });
        _autostartMenuItem = new ToolStripMenuItem("开机自动启动", null, (_, _) =>
        {
            AutostartManager.SetEnabled(!AutostartManager.IsEnabled());
            RefreshTrayUi();
        });
        var exitItem = new ToolStripMenuItem("退出 LanDocShare", null, async (_, _) => await ExitApplicationAsync());

        menu.Items.AddRange(new ToolStripItem[]
        {
            _statusMenuItem,
            new ToolStripSeparator(),
            openItem,
            openWebItem,
            _scanMenuItem,
            _pauseMenuItem,
            copyUrlItem,
            _autostartMenuItem,
            new ToolStripSeparator(),
            exitItem
        });

        _currentTrayIcon = TrayIconRenderer.CreateStatusIcon(Color.FromArgb(22, 163, 74));
        _trayIcon = new NotifyIcon
        {
            Icon = _currentTrayIcon,
            Text = "LanDocShare · 内网个人知识库",
            ContextMenuStrip = menu,
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => PresentWindow();

        _runtime.RuntimeStatusChanged += () =>
        {
            if (!IsDisposed && IsHandleCreated)
                BeginInvoke(RefreshTrayUi);
        };
        _runtime.Coordinator.NotificationRequested += msg =>
        {
            if (!IsDisposed && IsHandleCreated)
                BeginInvoke(() => ShowBalloon(msg));
        };

        if (startHiddenInTray)
        {
            WindowState = FormWindowState.Minimized;
            ShowInTaskbar = false;
        }

        Load += async (_, _) =>
        {
            try { RegisterHotKey(Handle, HotkeyIdSummon, ModAlt, VkSpace); } catch { }
            StartSecondInstanceWatcher();
            RefreshTrayUi();
            await InitializeWebViewAsync();
            if (startHiddenInTray)
            {
                Hide();
                ShowBalloon("LanDocShare 已在托盘静默运行；双击图标或按 Alt+Space 呼出工作台。");
            }
        };
    }

    private async Task InitializeWebViewAsync()
    {
        try
        {
            var userDataFolder = Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "webview2");
            var env = await CoreWebView2Environment.CreateAsync(null, userDataFolder);
            await _webView.EnsureCoreWebView2Async(env);
            _webView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = true;
            _webView.CoreWebView2.Settings.IsStatusBarEnabled = false;
            _webView.Source = new Uri(_runtime.GetWorkbenchUrl());
        }
        catch
        {
            // 若极少数精简系统未安装 Edge WebView2 Runtime，自动用默认浏览器打开本地工作台
            OpenInBrowser(_runtime.GetWorkbenchUrl());
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            ShowInTaskbar = false;
            if (!_firstMinimizeTipShown)
            {
                _firstMinimizeTipShown = true;
                ShowBalloon("工作台已最小化到系统托盘，共享服务仍在后台运行。双击图标或按 Alt+Space 可随时打开。");
            }
            return;
        }
        base.OnFormClosing(e);
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WmHotkey && m.WParam.ToInt32() == HotkeyIdSummon)
        {
            PresentWindow();
            return;
        }
        base.WndProc(ref m);
    }

    public void PresentWindow()
    {
        ShowInTaskbar = true;
        Show();
        if (WindowState == FormWindowState.Minimized)
            WindowState = FormWindowState.Normal;
        Activate();
        BringToFront();
    }

    private void RefreshTrayUi()
    {
        var (docs, _, building) = _runtime.Coordinator.GetWorkspaceSummary();
        var fence = _runtime.Fence.Current;
        var config = _runtime.Config;
        var paused = config.Paused;
        var enabledLibraries = config.Libraries.Where(library => library.Enabled).ToArray();
        var sharedLibraryCount = enabledLibraries.Count(library => PeerAuthService.GetEffectiveScope(config, library, _runtime.IsCurrentUserAdmin, _runtime.IsCurrentUserAdmin, _runtime.RequiresAccountLogin) switch
        {
            ShareScope.Lan => true,
            ShareScope.Department => _runtime.GetDepartmentRosterSnapshot().Members.Count > 0,
            ShareScope.People => (library.UseCustomAccess ? library.CustomAllowedPeers : config.AllowedPeers).Count > 0,
            _ => false
        });

        Color dotColor;
        string summary;
        if (!fence.IsAllowedToShare)
        {
            dotColor = Color.FromArgb(217, 119, 6); // 琥珀色：离网熔断保护
            summary = $"离网保护锁定 · {docs} 篇（仅本机可查）";
        }
        else if (paused)
        {
            dotColor = Color.FromArgb(100, 116, 139); // 灰色：暂停共享
            summary = $"共享已暂停 · {docs} 篇";
        }
        else if (building)
        {
            dotColor = Color.FromArgb(37, 99, 235); // 蓝色：正在建库
            summary = $"正在索引转换文档… · 已收录 {docs} 篇";
        }
        else if (sharedLibraryCount == 0)
        {
            dotColor = Color.FromArgb(100, 116, 139);
            summary = enabledLibraries.Length == 0 ? "尚无已启用的知识库" : $"仅本机可查 · {docs} 篇";
        }
        else
        {
            dotColor = Color.FromArgb(22, 163, 74); // 绿色：正常共享
            summary = $"院内共享中 · {sharedLibraryCount} 个库";
        }

        _statusMenuItem.Text = summary;
        _pauseMenuItem.Checked = paused;
        _pauseMenuItem.Text = paused ? "恢复对外共享" : "暂停对外共享";
        _scanMenuItem.Text = building ? "停止当前建库" : "立即扫描更新索引";
        _autostartMenuItem.Checked = AutostartManager.IsEnabled();

        var tooltip = $"LanDocShare · {summary}";
        _trayIcon.Text = tooltip.Length > 63 ? tooltip[..63] : tooltip;

        var oldIcon = _currentTrayIcon;
        _currentTrayIcon = TrayIconRenderer.CreateStatusIcon(dotColor);
        _trayIcon.Icon = _currentTrayIcon;
        oldIcon?.Dispose();
    }

    private void TogglePauseFromTray()
    {
        _runtime.Config.Paused = !_runtime.Config.Paused;
        _runtime.SaveConfig();
        _runtime.Coordinator.ReloadLibraries();
        RefreshTrayUi();
    }

    private void ToggleScanFromTray()
    {
        var (_, _, building) = _runtime.Coordinator.GetWorkspaceSummary();
        if (building) _runtime.Coordinator.StopCurrentScan();
        else _runtime.Coordinator.TriggerImmediateScanAll();
        RefreshTrayUi();
    }

    private void ShowBalloon(string text)
    {
        try
        {
            _trayIcon.ShowBalloonTip(2500, "LanDocShare", text, ToolTipIcon.Info);
        }
        catch { }
    }

    private static void OpenInBrowser(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
    }

    private Task<string?> PickFolderOnStaAsync(string title)
    {
        var tcs = new TaskCompletionSource<string?>();
        BeginInvoke(() =>
        {
            using var dlg = new FolderBrowserDialog
            {
                Description = title,
                UseDescriptionForTitle = true,
                ShowNewFolderButton = false
            };
            var res = dlg.ShowDialog(this);
            tcs.TrySetResult(res == DialogResult.OK ? dlg.SelectedPath : "");
        });
        return tcs.Task;
    }

    private Task<string?> PickFileOnStaAsync(string title, string filter)
    {
        var tcs = new TaskCompletionSource<string?>();
        BeginInvoke(() =>
        {
            using var dlg = new OpenFileDialog
            {
                Title = title,
                Filter = filter,
                CheckFileExists = true
            };
            var res = dlg.ShowDialog(this);
            tcs.TrySetResult(res == DialogResult.OK ? dlg.FileName : "");
        });
        return tcs.Task;
    }

    private void StartSecondInstanceWatcher()
    {
        _ = Task.Run(() =>
        {
            while (!IsDisposed)
            {
                if (_activateSignal.WaitOne(1000))
                {
                    if (!IsDisposed && IsHandleCreated)
                        BeginInvoke(PresentWindow);
                }
            }
        });
    }

    private async Task ExitApplicationAsync()
    {
        _allowExit = true;
        try { UnregisterHotKey(Handle, HotkeyIdSummon); } catch { }
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _currentTrayIcon?.Dispose();
        await _runtime.DisposeAsync();
        Application.Exit();
    }
}
