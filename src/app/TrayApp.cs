using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace OffTun
{
    public sealed class OffTunRuntime : IDisposable
    {
        public string ConfigPath { get; private set; }
        public string DllDir { get; private set; }
        public OffTunConfig Config { get; private set; }
        public UpstreamProxyInfo CurrentProxy { get; private set; }
        public UpstreamProxyInfo DetectedSystemProxy { get; private set; }
        public SharedMap Shm { get; private set; }
        public ProxyBridge Bridge { get; private set; }
        public ProcessWatcher Watcher { get; private set; }

        private readonly SystemProxyWatcher _regWatcher;
        private string _lastProxySig = "";
        private string _lastSysSig = "";
        private readonly object _sync = new object();

        public event Action OnStateChanged;

        public OffTunRuntime(string configPath, string dllDir, bool enableWatcher, string shmName = null)
        {
            ConfigPath = configPath;
            DllDir = dllDir;
            Config = OffTunConfig.LoadOrCreate(configPath);
            DetectedSystemProxy = SystemProxy.ReadWindowsSystemProxy();
            _lastSysSig = DetectedSystemProxy.Signature();
            CurrentProxy = ResolveUsingCachedSys(Config, DetectedSystemProxy);
            _lastProxySig = CurrentProxy.Signature();

            Shm = new SharedMap(shmName);
            Bridge = new ProxyBridge(Shm, CurrentProxy);
            Shm.Initialize(Process.GetCurrentProcess().Id, Bridge.PortV4, Bridge.PortV6, DllDir, Config, CurrentProxy);
            Bridge.Start();

            Logger.Info(string.Format("OffTun bridge started on 127.0.0.1:{0} (v6:{1})", Bridge.PortV4, Bridge.PortV6));
            Logger.Info("Upstream proxy: " + CurrentProxy.DisplayString());

            if (enableWatcher)
            {
                Watcher = new ProcessWatcher(DllDir, Config);
                Watcher.Start();
            }

            // Event-driven Windows registry watcher (0% idle CPU, instant reaction)
            _regWatcher = new SystemProxyWatcher(OnRegistryProxyChanged);
        }

        private static UpstreamProxyInfo ResolveUsingCachedSys(OffTunConfig cfg, UpstreamProxyInfo sysProxy)
        {
            if (cfg != null && !cfg.FollowSystemProxy && !string.IsNullOrEmpty(cfg.ManualProxy))
            {
                UpstreamProxyInfo manual = SystemProxy.ParseProxyEndpoint(cfg.ManualProxy.Trim());
                manual.Enabled = (manual.Port > 0 && !string.IsNullOrEmpty(manual.Host));
                return manual;
            }
            return sysProxy ?? new UpstreamProxyInfo();
        }

        private void OnRegistryProxyChanged()
        {
            try
            {
                UpstreamProxyInfo latestSys = SystemProxy.ReadWindowsSystemProxy();
                string sysSig = latestSys.Signature();
                UpstreamProxyInfo latestActive = null;
                bool activeChanged = false;
                bool sysChanged = false;

                lock (_sync)
                {
                    if (sysSig != _lastSysSig)
                    {
                        _lastSysSig = sysSig;
                        DetectedSystemProxy = latestSys;
                        sysChanged = true;
                    }
                    latestActive = ResolveUsingCachedSys(Config, DetectedSystemProxy);
                    string sig = latestActive.Signature();
                    if (sig != _lastProxySig)
                    {
                        _lastProxySig = sig;
                        CurrentProxy = latestActive;
                        Bridge.UpdateUpstream(latestActive);
                        Shm.ApplyConfig(Config, latestActive);
                        activeChanged = true;
                    }
                }

                if (activeChanged)
                {
                    Logger.Info("System proxy changed -> " + latestActive.DisplayString());
                }
                if (activeChanged || sysChanged)
                {
                    RaiseStateChanged();
                }
            }
            catch (Exception ex)
            {
                Logger.Warn("Proxy watch error: " + ex.Message);
            }
        }

        public int LaunchAndTrack(string exePath, string args, string workDir, out string err)
        {
            int pid = Injector.LaunchWithHook(exePath, args, workDir, DllDir, CurrentProxy, out err);
            if (pid > 0 && Watcher != null)
            {
                Watcher.RegisterExternalHooked(pid, Path.GetFileName(exePath));
            }
            return pid;
        }

        public void ReloadConfig()
        {
            lock (_sync)
            {
                Config = OffTunConfig.LoadOrCreate(ConfigPath);
                DetectedSystemProxy = SystemProxy.ReadWindowsSystemProxy();
                _lastSysSig = DetectedSystemProxy.Signature();
                CurrentProxy = ResolveUsingCachedSys(Config, DetectedSystemProxy);
                _lastProxySig = CurrentProxy.Signature();
                Bridge.UpdateUpstream(CurrentProxy);
                Shm.ApplyConfig(Config, CurrentProxy);
                if (Watcher != null) Watcher.UpdateConfig(Config);
            }
            Logger.Info("Config reloaded. Upstream: " + CurrentProxy.DisplayString());
            RaiseStateChanged();
        }

        public void SaveAndApply()
        {
            lock (_sync)
            {
                Config.Save(ConfigPath);
                CurrentProxy = ResolveUsingCachedSys(Config, DetectedSystemProxy);
                _lastProxySig = CurrentProxy.Signature();
                Bridge.UpdateUpstream(CurrentProxy);
                Shm.ApplyConfig(Config, CurrentProxy);
                if (Watcher != null) Watcher.UpdateConfig(Config);
            }
            RaiseStateChanged();
        }

        private void RaiseStateChanged()
        {
            Action cb = OnStateChanged;
            if (cb != null)
            {
                try { cb(); } catch { }
            }
        }

        public void Dispose()
        {
            if (_regWatcher != null) _regWatcher.Dispose();
            if (Watcher != null) Watcher.Dispose();
            if (Shm != null) Shm.ClearActiveOnExit();
            if (Bridge != null) Bridge.Dispose();
            if (Shm != null) Shm.Dispose();
        }
    }

    public sealed class TrayApp : ApplicationContext
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetProcessWorkingSetSize(IntPtr hProcess, IntPtr dwMinimumWorkingSetSize, IntPtr dwMaximumWorkingSetSize);

        private readonly OffTunRuntime _rt;
        private readonly NotifyIcon _tray;
        private readonly Control _uiMarshal;
        private readonly ToolStripMenuItem _miStatus;
        private readonly ToolStripMenuItem _miStats;
        private readonly ToolStripMenuItem _miEnable;
        private readonly ToolStripMenuItem _miFakeDns;
        private readonly ToolStripMenuItem _miBlockQuic;
        private readonly ToolStripMenuItem _miAutoStart;
        private readonly System.Windows.Forms.Timer _uiTimer;
        private readonly EventWaitHandle _showEvent;
        private readonly Font _boldMenuFont;
        private volatile bool _exiting;

        private Icon _iconGreen;
        private Icon _iconAmber;
        private Icon _iconGray;
        private IntPtr _hIconGreen;
        private IntPtr _hIconAmber;
        private IntPtr _hIconGray;
        private OffTun.MainForm _mainForm;

        public TrayApp(OffTunRuntime rt, bool startMinimized, EventWaitHandle showEvent)
        {
            _rt = rt;
            _showEvent = showEvent;

            // Dedicated lightweight hidden control ensures a valid HWND for BeginInvoke even when --minimized
            _uiMarshal = new Control();
            IntPtr unusedHandle = _uiMarshal.Handle;

            _iconGreen = CreateCircleIcon(Color.FromArgb(34, 197, 94), out _hIconGreen);
            _iconAmber = CreateCircleIcon(Color.FromArgb(245, 158, 11), out _hIconAmber);
            _iconGray = CreateCircleIcon(Color.FromArgb(148, 163, 184), out _hIconGray);

            ContextMenuStrip menu = new ContextMenuStrip();
            // Refresh live stats on-demand right when user opens tray menu (zero background polling!)
            menu.Opening += (s, e) => RefreshTrayOnly();

            _miStatus = new ToolStripMenuItem("OffTun 初始化中...") { Enabled = false };
            _miStats = new ToolStripMenuItem("进程: 0 | 连接: 0") { Enabled = false };

            ToolStripMenuItem miOpenPanel = new ToolStripMenuItem("打开可视化控制面板...");
            _boldMenuFont = new Font(miOpenPanel.Font, FontStyle.Bold);
            miOpenPanel.Font = _boldMenuFont;
            miOpenPanel.Click += (s, e) => ShowMainForm();

            _miEnable = new ToolStripMenuItem("启用透明代理接管") { CheckOnClick = true, Checked = _rt.Config.Enabled };
            _miEnable.Click += OnToggleEnable;

            _miFakeDns = new ToolStripMenuItem("启用 Fake-IP DNS 防污染") { CheckOnClick = true, Checked = _rt.Config.HookDnsFakeIp };
            _miFakeDns.Click += OnToggleFakeDns;

            _miBlockQuic = new ToolStripMenuItem("屏蔽 QUIC (UDP:443) 强制 TCP") { CheckOnClick = true, Checked = _rt.Config.BlockQuicUdp443 };
            _miBlockQuic.Click += OnToggleBlockQuic;

            ToolStripMenuItem miLaunchAg = new ToolStripMenuItem("通过 OffTun 启动 Antigravity");
            miLaunchAg.Click += OnLaunchAntigravity;

            ToolStripMenuItem miLaunchCustom = new ToolStripMenuItem("选择任意程序通过 OffTun 启动...");
            miLaunchCustom.Click += OnLaunchCustom;

            ToolStripMenuItem miReloadCfg = new ToolStripMenuItem("重新加载 offtun.json");
            miReloadCfg.Click += OnReloadConfig;

            _miAutoStart = new ToolStripMenuItem("开机自动启动") { CheckOnClick = true, Checked = OffTun.MainForm.IsAutoStartEnabled() };
            _miAutoStart.Click += OnToggleAutoStart;

            ToolStripMenuItem miExit = new ToolStripMenuItem("彻底退出 OffTun");
            miExit.Click += OnExit;

            menu.Items.Add(_miStatus);
            menu.Items.Add(_miStats);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miOpenPanel);
            menu.Items.Add(_miEnable);
            menu.Items.Add(_miFakeDns);
            menu.Items.Add(_miBlockQuic);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miLaunchAg);
            menu.Items.Add(miLaunchCustom);
            menu.Items.Add(miReloadCfg);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_miAutoStart);
            menu.Items.Add(miExit);

            _tray = new NotifyIcon();
            _tray.ContextMenuStrip = menu;
            _tray.Visible = true;
            _tray.DoubleClick += (s, e) => ShowMainForm();

            _rt.OnStateChanged += RefreshUiSafe;

            // UI stats timer ONLY ticks while MainForm is visible (0% idle CPU in tray)
            _uiTimer = new System.Windows.Forms.Timer();
            _uiTimer.Interval = 1500;
            _uiTimer.Tick += (s, e) =>
            {
                if (_mainForm != null && !_mainForm.IsDisposed && _mainForm.Visible)
                {
                    RefreshUi();
                }
                else
                {
                    _uiTimer.Stop();
                }
            };

            if (_showEvent != null)
            {
                Thread waiter = new Thread(WaitForShowSignal);
                waiter.IsBackground = true;
                waiter.Name = "OffTun-SingleInstance";
                waiter.Start();
            }

            RefreshTrayOnly();

            if (!startMinimized)
            {
                ShowMainForm();
            }
            else
            {
                _tray.ShowBalloonTip(2000, "OffTun 已在后台运行", "当前上游代理: " + _rt.CurrentProxy.DisplayString(), ToolTipIcon.Info);
                TrimWorkingSet();
            }
        }

        private void WaitForShowSignal()
        {
            while (!_exiting)
            {
                try
                {
                    if (_showEvent.WaitOne(500) && !_exiting)
                    {
                        if (!_uiMarshal.IsDisposed && _uiMarshal.IsHandleCreated)
                        {
                            _uiMarshal.BeginInvoke(new Action(ShowMainForm));
                        }
                    }
                }
                catch
                {
                    if (_exiting) break;
                }
            }
        }

        public void ShowMainForm()
        {
            if (_mainForm == null || _mainForm.IsDisposed)
            {
                _mainForm = new OffTun.MainForm(_rt, RefreshUiSafe, OnMainFormHidden);
                _mainForm.Icon = GetCurrentStatusIcon();
            }
            _mainForm.SyncMissedLogs();
            _mainForm.RefreshLiveStats();
            if (!_mainForm.Visible) _mainForm.Show();
            if (_mainForm.WindowState == FormWindowState.Minimized)
            {
                _mainForm.WindowState = FormWindowState.Normal;
            }
            _mainForm.BringToFront();
            _mainForm.Activate();
            if (!_uiTimer.Enabled) _uiTimer.Start();
        }

        private void OnMainFormHidden()
        {
            _uiTimer.Stop();
            TrimWorkingSet();
        }

        private void RefreshUiSafe()
        {
            if (_exiting) return;
            if (!_uiMarshal.IsDisposed && _uiMarshal.IsHandleCreated && _uiMarshal.InvokeRequired)
            {
                try { _uiMarshal.BeginInvoke(new Action(RefreshUi)); } catch { }
            }
            else
            {
                RefreshUi();
            }
        }

        private Icon GetCurrentStatusIcon()
        {
            bool active = _rt.Config.Enabled && _rt.CurrentProxy != null && _rt.CurrentProxy.Enabled;
            return !_rt.Config.Enabled ? _iconGray : (active ? _iconGreen : _iconAmber);
        }

        private void RefreshTrayOnly()
        {
            if (_exiting) return;
            bool active = _rt.Config.Enabled && _rt.CurrentProxy != null && _rt.CurrentProxy.Enabled;
            Icon curIcon = GetCurrentStatusIcon();
            _tray.Icon = curIcon;

            string proxyStr = _rt.CurrentProxy != null ? _rt.CurrentProxy.DisplayString() : "无";
            string tip = string.Format("OffTun ({0}) - {1}",
                !_rt.Config.Enabled ? "已暂停" : (active ? "接管中" : "等待系统代理"),
                proxyStr);
            if (tip.Length > 63) tip = tip.Substring(0, 63);
            _tray.Text = tip;

            _miStatus.Text = string.Format("状态: {0} | 上游: {1}",
                !_rt.Config.Enabled ? "已暂停" : (active ? "运行中" : "系统代理未开启"),
                proxyStr);

            int hooked = _rt.Watcher != null ? _rt.Watcher.HookedCount : 0;
            _miStats.Text = string.Format("已接管进程: {0} | 活跃连接: {1} | 累计: {2}",
                hooked, _rt.Bridge.ActiveConnections, _rt.Bridge.TotalConnections);

            _miEnable.Checked = _rt.Config.Enabled;
            _miFakeDns.Checked = _rt.Config.HookDnsFakeIp;
            _miBlockQuic.Checked = _rt.Config.BlockQuicUdp443;
            _miAutoStart.Checked = OffTun.MainForm.IsAutoStartEnabled();
        }

        private void RefreshUi()
        {
            RefreshTrayOnly();
            if (_mainForm != null && !_mainForm.IsDisposed && _mainForm.Visible)
            {
                _mainForm.Icon = GetCurrentStatusIcon();
                _mainForm.RefreshLiveStats();
            }
        }

        private void OnToggleEnable(object sender, EventArgs e)
        {
            _rt.Config.Enabled = _miEnable.Checked;
            _rt.SaveAndApply();
            Logger.Info("Interception toggled -> " + (_rt.Config.Enabled ? "ON" : "OFF"));
            RefreshUi();
        }

        private void OnToggleFakeDns(object sender, EventArgs e)
        {
            _rt.Config.HookDnsFakeIp = _miFakeDns.Checked;
            _rt.SaveAndApply();
            if (_mainForm != null && !_mainForm.IsDisposed) _mainForm.LoadConfigToUi();
            RefreshUi();
        }

        private void OnToggleBlockQuic(object sender, EventArgs e)
        {
            _rt.Config.BlockQuicUdp443 = _miBlockQuic.Checked;
            _rt.SaveAndApply();
            if (_mainForm != null && !_mainForm.IsDisposed) _mainForm.LoadConfigToUi();
            RefreshUi();
        }

        private void OnLaunchAntigravity(object sender, EventArgs e)
        {
            string exe = _rt.Config.AntigravityPath;
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
            {
                exe = OffTunConfig.DetectDefaultAntigravityPath();
            }
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
            {
                MessageBox.Show("未找到 Antigravity.exe，请在控制面板中浏览选择 Antigravity 路径。",
                    "OffTun", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                ShowMainForm();
                return;
            }
            string err;
            int pid = _rt.LaunchAndTrack(exe, "", Path.GetDirectoryName(exe), out err);
            if (pid > 0)
            {
                Logger.Info("Launched Antigravity via OffTun (PID " + pid + ")");
            }
            else
            {
                MessageBox.Show("启动失败: " + err, "OffTun", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OnLaunchCustom(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "选择要通过 OffTun 启动的程序";
                ofd.Filter = "可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*";
                if (ofd.ShowDialog() == DialogResult.OK)
                {
                    string err;
                    int pid = _rt.LaunchAndTrack(ofd.FileName, "", Path.GetDirectoryName(ofd.FileName), out err);
                    if (pid > 0)
                    {
                        Logger.Info("Launched " + Path.GetFileName(ofd.FileName) + " via OffTun (PID " + pid + ")");
                    }
                    else
                    {
                        MessageBox.Show("启动失败: " + err, "OffTun", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        private void OnReloadConfig(object sender, EventArgs e)
        {
            _rt.ReloadConfig();
            if (_mainForm != null && !_mainForm.IsDisposed) _mainForm.LoadConfigToUi();
            RefreshUi();
            _tray.ShowBalloonTip(1500, "OffTun", "配置已重新加载", ToolTipIcon.Info);
        }

        private void OnToggleAutoStart(object sender, EventArgs e)
        {
            OffTun.MainForm.SetAutoStart(_miAutoStart.Checked);
            if (_mainForm != null && !_mainForm.IsDisposed) _mainForm.LoadConfigToUi();
        }

        private void OnExit(object sender, EventArgs e)
        {
            _exiting = true;
            _uiTimer.Stop();
            _tray.Visible = false;
            if (_mainForm != null && !_mainForm.IsDisposed)
            {
                _mainForm.AllowExitClose();
                _mainForm.Close();
            }
            _rt.Dispose();
            ExitThread();
        }

        private static void TrimWorkingSet()
        {
            try
            {
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, false);
                SetProcessWorkingSetSize(Process.GetCurrentProcess().Handle, new IntPtr(-1), new IntPtr(-1));
            }
            catch { }
        }

        private static Icon CreateCircleIcon(Color fillColor, out IntPtr rawHIcon)
        {
            using (Bitmap bmp = new Bitmap(32, 32))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (Brush b = new SolidBrush(fillColor))
                {
                    g.FillEllipse(b, 2, 2, 28, 28);
                }
                using (Pen p = new Pen(Color.White, 3.2f))
                {
                    g.DrawEllipse(p, 9, 9, 14, 14);
                }
                rawHIcon = bmp.GetHicon();
                return Icon.FromHandle(rawHIcon);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _exiting = true;
                if (_uiTimer != null) _uiTimer.Dispose();
                if (_tray != null)
                {
                    _tray.Visible = false;
                    if (_tray.ContextMenuStrip != null) _tray.ContextMenuStrip.Dispose();
                    _tray.Dispose();
                }
                if (_boldMenuFont != null) _boldMenuFont.Dispose();
                if (_uiMarshal != null) _uiMarshal.Dispose();
                if (_iconGreen != null) _iconGreen.Dispose();
                if (_iconAmber != null) _iconAmber.Dispose();
                if (_iconGray != null) _iconGray.Dispose();
                if (_hIconGreen != IntPtr.Zero) { DestroyIcon(_hIconGreen); _hIconGreen = IntPtr.Zero; }
                if (_hIconAmber != IntPtr.Zero) { DestroyIcon(_hIconAmber); _hIconAmber = IntPtr.Zero; }
                if (_hIconGray != IntPtr.Zero) { DestroyIcon(_hIconGray); _hIconGray = IntPtr.Zero; }
            }
            base.Dispose(disposing);
        }
    }
}
