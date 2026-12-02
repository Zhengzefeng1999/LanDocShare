using System.Diagnostics;
using System.Runtime.InteropServices;
using LanDocShare.Core.Models;
using LanDocShare.Core.Security;
using LanDocShare.Server;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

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

    // P3-5：全局托管对象（COM/ActiveX 控件、ReadOnly 剪贴板、打印机）一律禁止从网页脚本访问。
    // 工作台页面只跑在 127.0.0.1 上，但一旦前端被 XSS，window.external 就是条通往本机的捷径。
    private const bool AreHostObjectsAllowed = false;

    private bool _allowExit;
    private bool _firstMinimizeTipShown;
    private bool _allowInitialShow = false;
    private bool _loadHandlerInvoked;
    private Icon? _currentTrayIcon;
    private readonly SessionEndingEventHandler _sessionEndingHandler;

    public WorkbenchForm(LanDocRuntimeHost runtime, EventWaitHandle activateSignal, bool startHiddenInTray)
    {
        _runtime = runtime;
        _activateSignal = activateSignal;

        Text = "LanDocShare · 内网个人知识库共享工作台";
        Size = new Size(1260, 820);
        MinimumSize = new Size(980, 640);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(248, 250, 252);
        // P1-8：全程恒为 true。WinForms 运行期改 ShowInTaskbar 会触发 RecreateHandle()，
        // 毁掉 WebView2 绑定并被 Win32 强制弹全屏白窗；托盘隐藏一律走 SetVisibleCore/Hide()。
        ShowInTaskbar = true;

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
        // P3-5：初始化完成时再关一次宿主对象（Settings 在 CoreWebView2 就绪后才可写）。
        _webView.CoreWebView2InitializationCompleted += (_, e) =>
        {
            if (e.IsSuccess && _webView.CoreWebView2 is { } coreInit)
                coreInit.Settings.AreHostObjectsAllowed = AreHostObjectsAllowed;
        };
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
            // P1-8：--autostart 保留最小化即可；隐藏交给 SetVisibleCore 门禁，
            // 绝不在此改 ShowInTaskbar（RecreateHandle 会毁掉 WebView2 → 全屏白窗）。
            WindowState = FormWindowState.Minimized;
        }
        else
        {
            _allowInitialShow = true;
        }

        // P3-5：注销 / 关机 / 重启时必须先把托盘图标、热键、运行时收干净再退，
        // 否则 pending 的 SQLite 写与 WebView2 子进程会被系统强杀，下次启动就得跑修复。
        // SessionEnding 在 UI 线程同步派发，不能 await；这里做同步收尾，异步部分交给 RuntimeHost。
        _sessionEndingHandler = (_, e) =>
        {
            if (!_allowExit) _allowExit = true;
            try { UnregisterHotKey(Handle, HotkeyIdSummon); } catch { }
            try
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                _currentTrayIcon?.Dispose();
            }
            catch { }
            try { _ = _runtime.DisposeAsync(); } catch { }
            e.Cancel = false;   // 用户已选关机/注销，不拦
        };
        SystemEvents.SessionEnding += _sessionEndingHandler;

        Load += async (_, _) =>
        {
            if (_loadHandlerInvoked) return; // SetVisibleCore 门禁可能已手动触发过一次 Load
            _loadHandlerInvoked = true;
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
            var workbenchUri = new Uri(_runtime.GetWorkbenchUrl());
            var workbenchPort = workbenchUri.Port;
            var userDataFolder = Path.Combine(WorkspaceConfig.DefaultAppDataDir(), "webview2");
            var env = await CoreWebView2Environment.CreateAsync(null, userDataFolder);
            await _webView.EnsureCoreWebView2Async(env);

            // 复审第十轮 E-5：WebView2 零加固。工作台只承载本机管理页，一律按最小权限收紧：
            // 关闭开发者工具 / 右键菜单 / 脚本对话框 / 缩放 / 浏览器快捷键 / 内置错误页 / 状态栏。
            var settings = _webView.CoreWebView2.Settings;
            settings.AreDevToolsEnabled = false;
            settings.AreHostObjectsAllowed = AreHostObjectsAllowed;   // P3-5：网页不得访问宿主 COM 对象
            settings.AreDefaultContextMenusEnabled = false;
            // 【不要关】工作台的「立即更新」「退出账号」「删除知识库」「从花名册删除」等都靠 window.confirm() 把关，
            // 「加入授权名单」靠 window.prompt() 取名字。关掉之后 confirm() 直接返回 false、prompt() 返回 null，
            // 这些按钮会静默失效——v1.2.26 关过一次，全员「点立即更新没反应」（v1.2.28 已恢复；有源码级回归测试把关）。
            settings.AreDefaultScriptDialogsEnabled = true;
            settings.IsZoomControlEnabled = false;
            settings.AreBrowserAcceleratorKeysEnabled = false;
            settings.IsBuiltInErrorPageEnabled = false;
            settings.IsStatusBarEnabled = false;

            var core = _webView.CoreWebView2;
            // 1) 页面只允许停在本机工作台自身（http://127.0.0.1:{port} / http://localhost:{port}）；
            //    即便前端出现 XSS，也不能把带 admin_token 的页面导航到外部站点。
            core.NavigationStarting += (_, e) =>
            {
                if (Uri.TryCreate(e.Uri, UriKind.Absolute, out var target) &&
                    WorkbenchNavigationPolicy.IsAllowedWorkbenchUri(target, workbenchPort))
                    return;
                e.Cancel = true;
            };
            // 1b) P3-5：子框架（iframe / frame）同样限制在白名单内，
            //     否则页面里一个 <iframe src="http://10.x.x.x/"> 就能把任意内网页面嵌进工作台，
            //     诱骗用户在该面板里点击 / 输入（点击劫持的镜像面）。
            core.FrameNavigationStarting += (_, e) =>
            {
                if (e.IsRedirected) return;   // 重定向由 NavigationStarting 再判一次
                var ok = Uri.TryCreate(e.Uri, UriKind.Absolute, out var frameTarget) &&
                         (WorkbenchNavigationPolicy.IsAllowedWorkbenchUri(frameTarget, workbenchPort) ||
                          WorkbenchNavigationPolicy.IsAllowedTrustedFrameUri(frameTarget));
                if (!ok) e.Cancel = true;
            };
            // 2) target="_blank" / window.open 不再弹 WebView2 无地址栏新窗口：
            //    仅 http(s) + IP 字面量 / localhost 的地址交给系统默认浏览器（带地址栏），其余忽略。
            core.NewWindowRequested += (_, e) =>
            {
                e.Handled = true;
                if (WorkbenchNavigationPolicy.TryParseAllowedExternalUri(e.Uri, out var external) && external is not null)
                    OpenInBrowser(external.AbsoluteUri);
            };
            // 3) 页面不得向用户索要摄像头 / 麦克风 / 定位 / 通知等权限
            core.PermissionRequested += (_, e) =>
            {
                e.State = CoreWebView2PermissionState.Deny;
            };

            // 4) 内置错误页已关闭：若工作台服务尚未就绪导致首次导航失败（ConnectionRefused 等），
            //    不让用户停在空白页——最多重试 3 次，每次间隔 1 秒。
            var navAttempts = 0;
            core.NavigationCompleted += (_, e) =>
            {
                // 只对「连不上服务」重试；被取消的导航（OperationCanceled）与 HTTP 错误码不重试，避免形成循环
                var status = e.WebErrorStatus;
                var connectFailure = status == CoreWebView2WebErrorStatus.ConnectionAborted ||
                                     status == CoreWebView2WebErrorStatus.CannotConnect ||
                                     status == CoreWebView2WebErrorStatus.ConnectionReset ||
                                     status == CoreWebView2WebErrorStatus.Timeout ||
                                     status == CoreWebView2WebErrorStatus.ServerUnreachable ||
                                     status == CoreWebView2WebErrorStatus.HostNameNotResolved;
                if (e.IsSuccess || !connectFailure || navAttempts >= 3) return;
                navAttempts++;
                _ = Task.Delay(1000).ContinueWith(_ =>
                {
                    if (!_webView.IsDisposed && !_webView.Disposing) core.Navigate(workbenchUri.AbsoluteUri);
                }, TaskScheduler.FromCurrentSynchronizationContext());
            };

            core.Navigate(workbenchUri.AbsoluteUri);
        }
        catch
        {
            // 若极少数精简系统未安装 Edge WebView2 Runtime，自动用默认浏览器打开本地工作台
            OpenInBrowser(_runtime.GetWorkbenchUrl());
        }
    }

    protected override void SetVisibleCore(bool value)
    {
        if (!_allowInitialShow && value)
        {
            // P1-8：--autostart 启动时隐藏到托盘，但绝不运行期改 ShowInTaskbar
            // （RecreateHandle 会毁掉 WebView2 → 全屏白窗）。
            if (!IsHandleCreated) CreateHandle();
            base.SetVisibleCore(false);
            // Load 只在首次可见时由 base.SetVisibleCore(true) 触发；托盘静默启动永不“可见”，
            // 需手动触发一次，否则热键注册 / 第二实例监听 / WebView2 初始化 / 托盘状态刷新不会执行。
            if (!_loadHandlerInvoked)
            {
                _loadHandlerInvoked = true;
                OnLoad(EventArgs.Empty);
            }
            return;
        }
        base.SetVisibleCore(value);
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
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
        _allowInitialShow = true;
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
            ShareScope.Department => _runtime.GetDepartmentRosterSnapshot().Members.Count > 0,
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
        // P2-10：托盘与设置页会同时改配置。原来这里不持锁直接改 Config 再 SaveConfig，
        // 与 /api/v2/admin/settings 的「拷贝—改—写回」交错时，后写的一方会丢掉另一方刚保存的字段
        // （典型现象：在设置页改完端口回到托盘点一下暂停，端口设置没了）。
        if (!_runtime.SettingsLock.Wait(TimeSpan.FromSeconds(5)))
        {
            ShowBalloon("设置正在被其它操作修改，请稍后再试。");
            return;
        }
        try
        {
            _runtime.Config.Paused = !_runtime.Config.Paused;
            _runtime.SaveConfig();
            _runtime.Coordinator.ReloadLibraries();
        }
        finally
        {
            _runtime.SettingsLock.Release();
        }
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
        // P3-5：交给 ShellExecute 的地址必须自己先验一遍——先是 URI（能拦住 javascript:/file:/ms-settings: 之类），
        // 再限定 http/https（file:/// 指向本地 exe 时 ShellExecute 会直接把它跑起来）。
        // 两条都不过就什么也不做，而不是把未校验的字符串交给系统默认处理程序。
        if (!Uri.TryCreate((url ?? "").Trim(), UriKind.Absolute, out var target)) return;
        var scheme = target.Scheme;
        if (!string.Equals(scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return;
        try { Process.Start(new ProcessStartInfo(target.AbsoluteUri) { UseShellExecute = true }); } catch { }
    }

    // P2-10：这两个回调由 HTTP 请求线程调用。窗口已释放时 BeginInvoke 会抛 InvalidOperationException，
    // TaskCompletionSource 永远不完成 → 那次「选择文件夹」请求挂到超时，界面上是一个转不完的圈。
    // 现在先判 IsDisposed / IsHandleCreated，并把 BeginInvoke 与对话框都包进 try/catch，任何异常都以空结果收尾。
    private Task<string?> PickFolderOnStaAsync(string title)
    {
        var tcs = new TaskCompletionSource<string?>();
        if (IsDisposed || Disposing || !IsHandleCreated)
        {
            tcs.TrySetResult("");
            return tcs.Task;
        }
        try
        {
            BeginInvoke(() =>
            {
                try
                {
                    using var dlg = new FolderBrowserDialog
                    {
                        Description = title,
                        UseDescriptionForTitle = true,
                        ShowNewFolderButton = false
                    };
                    var res = dlg.ShowDialog(this);
                    tcs.TrySetResult(res == DialogResult.OK ? dlg.SelectedPath : "");
                }
                catch
                {
                    tcs.TrySetResult("");
                }
            });
        }
        catch
        {
            tcs.TrySetResult("");
        }
        return tcs.Task;
    }

    private Task<string?> PickFileOnStaAsync(string title, string filter)
    {
        var tcs = new TaskCompletionSource<string?>();
        if (IsDisposed || Disposing || !IsHandleCreated)
        {
            tcs.TrySetResult("");
            return tcs.Task;
        }
        try
        {
            BeginInvoke(() =>
            {
                try
                {
                    using var dlg = new OpenFileDialog
                    {
                        Title = title,
                        Filter = filter,
                        CheckFileExists = true
                    };
                    var res = dlg.ShowDialog(this);
                    tcs.TrySetResult(res == DialogResult.OK ? dlg.FileName : "");
                }
                catch
                {
                    tcs.TrySetResult("");
                }
            });
        }
        catch
        {
            tcs.TrySetResult("");
        }
        return tcs.Task;
    }

    private void StartSecondInstanceWatcher()
    {
        _ = Task.Run(() =>
        {
            while (true)
            {
                try
                {
                    // P2-10：窗口释放后 _activateSignal 会被 Dispose，WaitOne 抛 ObjectDisposedException。
                    // 原来只判 IsDisposed，退出瞬间仍可能踩在「已释放但还没置位」的窗口里，把异常抛到线程池。
                    if (!_activateSignal.WaitOne(1000)) continue;
                    if (!IsDisposed && IsHandleCreated)
                        BeginInvoke(PresentWindow);
                }
                catch (ObjectDisposedException)
                {
                    return;   // 正常退出：信号量已释放，监听自然结束
                }
                catch (InvalidOperationException)
                {
                    // 句柄在判活与 BeginInvoke 之间被销毁：换下一轮再判
                }
                if (IsDisposed) return;
            }
        });
    }

    private async Task ExitApplicationAsync()
    {
        _allowExit = true;
        UnsubscribeSessionEnding();
        try { UnregisterHotKey(Handle, HotkeyIdSummon); } catch { }
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _currentTrayIcon?.Dispose();
        await _runtime.DisposeAsync();
        Application.Exit();
    }

    /// <summary>P3-5：SystemEvents 是进程级静态事件，不退订就会把已释放的窗口挂在它的委托链上（泄漏 + 退出时 NRE）。</summary>
    private void UnsubscribeSessionEnding()
    {
        try { SystemEvents.SessionEnding -= _sessionEndingHandler; } catch { }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) UnsubscribeSessionEnding();
        base.Dispose(disposing);
    }
}
