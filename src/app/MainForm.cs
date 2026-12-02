using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace OffTun
{
    public sealed class MainForm : Form
    {
        private const string AutoStartRegPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string AutoStartValueName = "OffTun";

        private readonly OffTunRuntime _rt;
        private readonly Action _onRefreshTray;
        private readonly Action _onHidden;

        // Palette
        private static readonly Color BgLight = Color.FromArgb(248, 250, 252);
        private static readonly Color CardBg = Color.White;
        private static readonly Color AccentBlue = Color.FromArgb(37, 99, 235);
        private static readonly Color SuccessGreen = Color.FromArgb(22, 163, 74);
        private static readonly Color WarnAmber = Color.FromArgb(217, 119, 6);
        private static readonly Color MutedGray = Color.FromArgb(100, 116, 139);
        private static readonly Color DarkLogBg = Color.FromArgb(24, 24, 27);
        private static readonly Color DarkLogFg = Color.FromArgb(228, 228, 231);

        // Overview controls
        private Panel _pnlStatusBanner;
        private Label _lblStatusBadge;
        private Label _lblStatusDetail;
        private Button _btnToggleMaster;
        private Label _lblCardProxy;
        private Label _lblCardBridge;
        private Label _lblCardStats;
        private TextBox _txtAgPath;
        private ListBox _lstActiveHooked;
        private Button _btnTestProxy;
        private Label _lblTestResult;

        // Processes tab controls
        private ListBox _lstWatch;
        private TextBox _txtAddWatch;
        private ListBox _lstIgnore;
        private TextBox _txtAddIgnore;
        private Label _lblProcToast;

        // Settings tab controls
        private RadioButton _rbFollowSys;
        private RadioButton _rbManualProxy;
        private Label _lblDetectedSysProxy;
        private ComboBox _cmbManualScheme;
        private TextBox _txtManualHost;
        private NumericUpDown _numManualPort;
        private CheckBox _chkFakeDns;
        private CheckBox _chkBlockQuic;
        private CheckBox _chkHookChildren;
        private CheckBox _chkAutoStart;
        private NumericUpDown _numWatchInterval;
        private TextBox _txtBypassDomains;
        private TextBox _txtBypassCidrs;
        private Label _lblSettingsToast;

        // Logs tab controls
        private TextBox _txtLogs;
        private CheckBox _chkAutoScroll;
        private bool _logsDirtyWhileHidden;

        private bool _allowCloseExit;

        public MainForm(OffTunRuntime rt, Action onRefreshTray, Action onHidden = null)
        {
            _rt = rt;
            _onRefreshTray = onRefreshTray;
            _onHidden = onHidden;

            AutoScaleMode = AutoScaleMode.Dpi;
            Text = "OffTun - 免 TUN 透明代理控制台";
            Size = new Size(880, 640);
            MinimumSize = new Size(780, 560);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgLight;
            Font = new Font("Microsoft YaHei UI", 9f);

            BuildUi();
            LoadConfigToUi();
            RefreshLiveStats();

            SyncMissedLogs();
            Logger.OnLogLine += AppendLogSafe;
            FormClosing += OnMainFormClosing;
            FormClosed += (s, e) => Logger.OnLogLine -= AppendLogSafe;
        }

        public void AllowExitClose()
        {
            _allowCloseExit = true;
        }

        private void OnMainFormClosing(object sender, FormClosingEventArgs e)
        {
            if (!_allowCloseExit && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                if (_onHidden != null)
                {
                    try { _onHidden(); } catch { }
                }
            }
        }

        public void SyncMissedLogs()
        {
            if (IsDisposed) return;
            if (!_logsDirtyWhileHidden && _txtLogs.TextLength > 0) return;
            _logsDirtyWhileHidden = false;

            string[] lines = Logger.GetRecentLines();
            _txtLogs.SuspendLayout();
            _txtLogs.Text = lines.Length > 0 ? (string.Join(Environment.NewLine, lines) + Environment.NewLine) : "";
            if (_chkAutoScroll.Checked)
            {
                _txtLogs.SelectionStart = _txtLogs.TextLength;
                _txtLogs.ScrollToCaret();
            }
            _txtLogs.ResumeLayout();
        }

        private void BuildUi()
        {
            TabControl tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.Padding = new Point(14, 7);
            tabs.Font = new Font("Microsoft YaHei UI", 9.5f);

            TabPage tabOverview = new TabPage("概览与启动");
            tabOverview.BackColor = BgLight;
            tabOverview.Padding = new Padding(14);
            BuildOverviewTab(tabOverview);

            TabPage tabProcesses = new TabPage("代理进程管理");
            tabProcesses.BackColor = BgLight;
            tabProcesses.Padding = new Padding(14);
            BuildProcessesTab(tabProcesses);

            TabPage tabSettings = new TabPage("代理与分流设置");
            tabSettings.BackColor = BgLight;
            tabSettings.Padding = new Padding(14);
            BuildSettingsTab(tabSettings);

            TabPage tabLogs = new TabPage("实时连接日志");
            tabLogs.BackColor = BgLight;
            tabLogs.Padding = new Padding(14);
            BuildLogsTab(tabLogs);

            tabs.TabPages.Add(tabOverview);
            tabs.TabPages.Add(tabProcesses);
            tabs.TabPages.Add(tabSettings);
            tabs.TabPages.Add(tabLogs);

            Controls.Add(tabs);
        }

        private void BuildOverviewTab(TabPage page)
        {
            _pnlStatusBanner = CreateCardPanel();
            _pnlStatusBanner.Dock = DockStyle.Top;
            _pnlStatusBanner.Height = 84;
            _pnlStatusBanner.Padding = new Padding(16, 12, 16, 12);

            _btnToggleMaster = new Button();
            _btnToggleMaster.Dock = DockStyle.Right;
            _btnToggleMaster.Width = 140;
            _btnToggleMaster.FlatStyle = FlatStyle.Flat;
            _btnToggleMaster.FlatAppearance.BorderSize = 0;
            _btnToggleMaster.Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold);
            _btnToggleMaster.ForeColor = Color.White;
            _btnToggleMaster.Cursor = Cursors.Hand;
            _btnToggleMaster.Click += (s, e) =>
            {
                _rt.Config.Enabled = !_rt.Config.Enabled;
                _rt.SaveAndApply();
                RefreshLiveStats();
                NotifyTray();
            };

            _lblStatusBadge = new Label();
            _lblStatusBadge.AutoSize = true;
            _lblStatusBadge.Location = new Point(16, 14);
            _lblStatusBadge.Font = new Font("Microsoft YaHei UI", 12.5f, FontStyle.Bold);

            _lblStatusDetail = new Label();
            _lblStatusDetail.AutoSize = true;
            _lblStatusDetail.Location = new Point(18, 46);
            _lblStatusDetail.ForeColor = MutedGray;

            _pnlStatusBanner.Controls.Add(_lblStatusBadge);
            _pnlStatusBanner.Controls.Add(_lblStatusDetail);
            _pnlStatusBanner.Controls.Add(_btnToggleMaster);

            TableLayoutPanel statsGrid = new TableLayoutPanel();
            statsGrid.Dock = DockStyle.Top;
            statsGrid.Height = 76;
            statsGrid.ColumnCount = 3;
            statsGrid.RowCount = 1;
            statsGrid.Padding = new Padding(0, 10, 0, 10);
            statsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 36f));
            statsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 28f));
            statsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 36f));

            _lblCardProxy = AddMetricCard(statsGrid, 0, "当前上游代理");
            _lblCardBridge = AddMetricCard(statsGrid, 1, "本地透明桥接");
            _lblCardStats = AddMetricCard(statsGrid, 2, "连接与 DNS 统计");

            Panel pnlLaunch = CreateCardPanel();
            pnlLaunch.Dock = DockStyle.Top;
            pnlLaunch.Height = 128;
            pnlLaunch.Padding = new Padding(14, 10, 14, 10);

            Label lblLaunchTitle = new Label();
            lblLaunchTitle.Text = "快捷启动与连通性测试";
            lblLaunchTitle.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold);
            lblLaunchTitle.Location = new Point(14, 10);
            lblLaunchTitle.AutoSize = true;

            Label lblAg = new Label();
            lblAg.Text = "Antigravity 路径:";
            lblAg.Location = new Point(14, 41);
            lblAg.AutoSize = true;

            _txtAgPath = new TextBox();
            _txtAgPath.Location = new Point(122, 38);
            _txtAgPath.Width = 440;
            _txtAgPath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            Button btnBrowseAg = CreateFlatButton("浏览...", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnBrowseAg.Location = new Point(570, 36);
            btnBrowseAg.Size = new Size(76, 27);
            btnBrowseAg.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnBrowseAg.Click += OnBrowseAntigravity;

            Button btnLaunchAg = CreateFlatButton("启动 Antigravity", AccentBlue, Color.White);
            btnLaunchAg.Location = new Point(654, 36);
            btnLaunchAg.Size = new Size(146, 27);
            btnLaunchAg.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnLaunchAg.Click += OnLaunchAntigravity;

            Button btnLaunchAny = CreateFlatButton("选择任意程序启动...", Color.FromArgb(51, 65, 85), Color.White);
            btnLaunchAny.Location = new Point(14, 78);
            btnLaunchAny.Size = new Size(165, 32);
            btnLaunchAny.Click += OnLaunchCustomExe;

            _btnTestProxy = CreateFlatButton("测试上游代理连通性", Color.FromArgb(15, 118, 110), Color.White);
            _btnTestProxy.Location = new Point(190, 78);
            _btnTestProxy.Size = new Size(165, 32);
            _btnTestProxy.Click += OnTestProxyClick;

            _lblTestResult = new Label();
            _lblTestResult.Location = new Point(368, 86);
            _lblTestResult.AutoSize = true;
            _lblTestResult.ForeColor = MutedGray;
            _lblTestResult.Text = "提示：若 Antigravity 已运行，建议通过上方按钮重启或确保新连接走代理";

            pnlLaunch.Controls.AddRange(new Control[] {
                lblLaunchTitle, lblAg, _txtAgPath, btnBrowseAg, btnLaunchAg,
                btnLaunchAny, _btnTestProxy, _lblTestResult
            });

            Panel spacer = new Panel();
            spacer.Dock = DockStyle.Top;
            spacer.Height = 10;

            Panel pnlActive = CreateCardPanel();
            pnlActive.Dock = DockStyle.Fill;
            pnlActive.Padding = new Padding(14, 10, 14, 12);

            Panel activeHeader = new Panel();
            activeHeader.Dock = DockStyle.Top;
            activeHeader.Height = 34;

            Label lblActiveTitle = new Label();
            lblActiveTitle.Text = "当前已接管的运行中进程";
            lblActiveTitle.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold);
            lblActiveTitle.Location = new Point(0, 6);
            lblActiveTitle.AutoSize = true;

            Button btnManualInject = CreateFlatButton("手动注入运行中进程...", AccentBlue, Color.White);
            btnManualInject.Dock = DockStyle.Right;
            btnManualInject.Width = 175;
            btnManualInject.Click += OnManualInjectClick;

            activeHeader.Controls.Add(lblActiveTitle);
            activeHeader.Controls.Add(btnManualInject);

            _lstActiveHooked = new ListBox();
            _lstActiveHooked.Dock = DockStyle.Fill;
            _lstActiveHooked.Font = new Font("Consolas", 9.5f);
            _lstActiveHooked.BorderStyle = BorderStyle.FixedSingle;

            pnlActive.Controls.Add(_lstActiveHooked);
            pnlActive.Controls.Add(activeHeader);

            page.Controls.Add(pnlActive);
            page.Controls.Add(spacer);
            page.Controls.Add(pnlLaunch);
            page.Controls.Add(statsGrid);
            page.Controls.Add(_pnlStatusBanner);
        }

        private void BuildProcessesTab(TabPage page)
        {
            Panel bottomBar = new Panel();
            bottomBar.Dock = DockStyle.Bottom;
            bottomBar.Height = 36;
            _lblProcToast = new Label();
            _lblProcToast.Dock = DockStyle.Fill;
            _lblProcToast.TextAlign = ContentAlignment.MiddleLeft;
            _lblProcToast.ForeColor = SuccessGreen;
            _lblProcToast.Text = "提示：添加或移除规则后会自动保存并立即生效（支持任意通配符如 steam*.exe、*python*.exe）";
            bottomBar.Controls.Add(_lblProcToast);

            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.Orientation = Orientation.Horizontal;
            split.SplitterDistance = 290;
            split.BackColor = BgLight;

            Panel pnlWatch = CreateCardPanel();
            pnlWatch.Dock = DockStyle.Fill;
            pnlWatch.Padding = new Padding(14);

            Label lblW = new Label();
            lblW.Text = "自动接管进程列表（WatchProcesses）— 检测到这些进程运行即自动透明代理";
            lblW.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold);
            lblW.Dock = DockStyle.Top;
            lblW.Height = 26;

            Panel watchTopTools = new Panel();
            watchTopTools.Dock = DockStyle.Top;
            watchTopTools.Height = 72;

            _txtAddWatch = new TextBox();
            _txtAddWatch.Location = new Point(0, 6);
            _txtAddWatch.Width = 260;

            Button btnAddWatch = CreateFlatButton("添加进程名", AccentBlue, Color.White);
            btnAddWatch.Location = new Point(268, 4);
            btnAddWatch.Size = new Size(96, 27);
            btnAddWatch.Click += (s, e) => AddWatchEntry(_txtAddWatch.Text);

            Button btnPickRunning = CreateFlatButton("从运行中进程选择...", Color.FromArgb(15, 118, 110), Color.White);
            btnPickRunning.Location = new Point(372, 4);
            btnPickRunning.Size = new Size(150, 27);
            btnPickRunning.Click += OnPickRunningForWatch;

            Button btnBrowseExe = CreateFlatButton("浏览 .exe...", Color.FromArgb(51, 65, 85), Color.White);
            btnBrowseExe.Location = new Point(530, 4);
            btnBrowseExe.Size = new Size(96, 27);
            btnBrowseExe.Click += OnBrowseExeForWatch;

            Button btnRemoveWatch = CreateFlatButton("移除选中", Color.FromArgb(220, 38, 38), Color.White);
            btnRemoveWatch.Location = new Point(634, 4);
            btnRemoveWatch.Size = new Size(88, 27);
            btnRemoveWatch.Click += (s, e) => RemoveSelectedWatch();

            Label lblPreset = new Label();
            lblPreset.Text = "快捷预设:";
            lblPreset.Location = new Point(0, 44);
            lblPreset.AutoSize = true;
            lblPreset.ForeColor = MutedGray;

            Button btnPresetAg = CreateFlatButton("+ Antigravity 默认", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnPresetAg.Location = new Point(72, 39);
            btnPresetAg.Size = new Size(138, 26);
            btnPresetAg.Click += (s, e) => AddWatchBatch(new[] { "Antigravity.exe", "language_server.exe" });

            Button btnPresetDev = CreateFlatButton("+ 常用开发 CLI (git/curl/uv/pip/node/go)", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnPresetDev.Location = new Point(218, 39);
            btnPresetDev.Size = new Size(270, 26);
            btnPresetDev.Click += (s, e) => AddWatchBatch(new[] { "git.exe", "git-remote-https.exe", "curl.exe", "uv.exe", "pip.exe", "python.exe", "node.exe", "go.exe" });

            watchTopTools.Controls.AddRange(new Control[] {
                _txtAddWatch, btnAddWatch, btnPickRunning, btnBrowseExe, btnRemoveWatch,
                lblPreset, btnPresetAg, btnPresetDev
            });

            _lstWatch = new ListBox();
            _lstWatch.Dock = DockStyle.Fill;
            _lstWatch.Font = new Font("Consolas", 10f);
            _lstWatch.BorderStyle = BorderStyle.FixedSingle;

            pnlWatch.Controls.Add(_lstWatch);
            pnlWatch.Controls.Add(watchTopTools);
            pnlWatch.Controls.Add(lblW);
            split.Panel1.Controls.Add(pnlWatch);

            Panel pnlIgn = CreateCardPanel();
            pnlIgn.Dock = DockStyle.Fill;
            pnlIgn.Padding = new Padding(14);

            Label lblI = new Label();
            lblI.Text = "排除进程列表（IgnoreProcesses）— 永不注入（如反作弊游戏、系统关键进程）";
            lblI.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold);
            lblI.Dock = DockStyle.Top;
            lblI.Height = 26;

            Panel ignTools = new Panel();
            ignTools.Dock = DockStyle.Top;
            ignTools.Height = 36;

            _txtAddIgnore = new TextBox();
            _txtAddIgnore.Location = new Point(0, 5);
            _txtAddIgnore.Width = 260;

            Button btnAddIgn = CreateFlatButton("添加到排除", Color.FromArgb(51, 65, 85), Color.White);
            btnAddIgn.Location = new Point(268, 3);
            btnAddIgn.Size = new Size(100, 27);
            btnAddIgn.Click += (s, e) => AddIgnoreEntry(_txtAddIgnore.Text);

            Button btnRemIgn = CreateFlatButton("移除选中", Color.FromArgb(220, 38, 38), Color.White);
            btnRemIgn.Location = new Point(376, 3);
            btnRemIgn.Size = new Size(88, 27);
            btnRemIgn.Click += (s, e) => RemoveSelectedIgnore();

            ignTools.Controls.AddRange(new Control[] { _txtAddIgnore, btnAddIgn, btnRemIgn });

            _lstIgnore = new ListBox();
            _lstIgnore.Dock = DockStyle.Fill;
            _lstIgnore.Font = new Font("Consolas", 9.5f);
            _lstIgnore.BorderStyle = BorderStyle.FixedSingle;

            pnlIgn.Controls.Add(_lstIgnore);
            pnlIgn.Controls.Add(ignTools);
            pnlIgn.Controls.Add(lblI);
            split.Panel2.Controls.Add(pnlIgn);

            page.Controls.Add(split);
            page.Controls.Add(bottomBar);
        }

        private void BuildSettingsTab(TabPage page)
        {
            Panel saveBar = new Panel();
            saveBar.Dock = DockStyle.Bottom;
            saveBar.Height = 46;
            saveBar.Padding = new Padding(0, 8, 0, 0);

            Button btnSave = CreateFlatButton("保存配置并立即生效", AccentBlue, Color.White);
            btnSave.Size = new Size(168, 34);
            btnSave.Location = new Point(0, 8);
            btnSave.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold);
            btnSave.Click += OnSaveSettings;

            Button btnReset = CreateFlatButton("恢复默认设置", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnReset.Size = new Size(120, 34);
            btnReset.Location = new Point(178, 8);
            btnReset.Click += OnResetDefaults;

            Button btnOpenJson = CreateFlatButton("编辑 offtun.json", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnOpenJson.Size = new Size(132, 34);
            btnOpenJson.Location = new Point(308, 8);
            btnOpenJson.Click += (s, e) =>
            {
                try { Process.Start("notepad.exe", "\"" + _rt.ConfigPath + "\""); } catch { }
            };

            _lblSettingsToast = new Label();
            _lblSettingsToast.Location = new Point(452, 16);
            _lblSettingsToast.AutoSize = true;
            _lblSettingsToast.ForeColor = SuccessGreen;

            saveBar.Controls.AddRange(new Control[] { btnSave, btnReset, btnOpenJson, _lblSettingsToast });

            Panel pnlProxy = CreateCardPanel();
            pnlProxy.Dock = DockStyle.Top;
            pnlProxy.Height = 104;
            pnlProxy.Padding = new Padding(14, 10, 14, 10);

            Label lblPTitle = new Label();
            lblPTitle.Text = "上游代理设置（手动代理支持 user:pass@host 格式鉴权）";
            lblPTitle.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold);
            lblPTitle.Location = new Point(14, 10);
            lblPTitle.AutoSize = true;

            _rbFollowSys = new RadioButton();
            _rbFollowSys.Text = "自动跟随 Windows 系统代理";
            _rbFollowSys.Location = new Point(16, 38);
            _rbFollowSys.AutoSize = true;
            _rbFollowSys.CheckedChanged += (s, e) => UpdateManualProxyControlsState();

            _lblDetectedSysProxy = new Label();
            _lblDetectedSysProxy.Location = new Point(235, 40);
            _lblDetectedSysProxy.AutoSize = true;
            _lblDetectedSysProxy.ForeColor = AccentBlue;

            _rbManualProxy = new RadioButton();
            _rbManualProxy.Text = "手动指定上游代理:";
            _rbManualProxy.Location = new Point(16, 68);
            _rbManualProxy.AutoSize = true;
            _rbManualProxy.CheckedChanged += (s, e) => UpdateManualProxyControlsState();

            _cmbManualScheme = new ComboBox();
            _cmbManualScheme.DropDownStyle = ComboBoxStyle.DropDownList;
            _cmbManualScheme.Items.AddRange(new object[] { "http", "socks5" });
            _cmbManualScheme.Location = new Point(166, 66);
            _cmbManualScheme.Width = 82;

            _txtManualHost = new TextBox();
            _txtManualHost.Location = new Point(256, 66);
            _txtManualHost.Width = 220;

            Label lblColon = new Label();
            lblColon.Text = ":";
            lblColon.Location = new Point(480, 69);
            lblColon.AutoSize = true;

            _numManualPort = new NumericUpDown();
            _numManualPort.Minimum = 1;
            _numManualPort.Maximum = 65535;
            _numManualPort.Value = 10808;
            _numManualPort.Location = new Point(492, 66);
            _numManualPort.Width = 80;

            pnlProxy.Controls.AddRange(new Control[] {
                lblPTitle, _rbFollowSys, _lblDetectedSysProxy, _rbManualProxy,
                _cmbManualScheme, _txtManualHost, lblColon, _numManualPort
            });

            Panel sp1 = new Panel { Dock = DockStyle.Top, Height = 10 };
            Panel pnlOpts = CreateCardPanel();
            pnlOpts.Dock = DockStyle.Top;
            pnlOpts.Height = 136;
            pnlOpts.Padding = new Padding(14, 10, 14, 10);

            Label lblOTitle = new Label();
            lblOTitle.Text = "拦截行为与系统选项";
            lblOTitle.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold);
            lblOTitle.Location = new Point(14, 10);
            lblOTitle.AutoSize = true;

            _chkFakeDns = new CheckBox();
            _chkFakeDns.Text = "启用 Fake-IP DNS 防污染（推荐：分配 198.18.x.x 并将真实域名发给上游代理）";
            _chkFakeDns.Location = new Point(16, 36);
            _chkFakeDns.AutoSize = true;

            _chkBlockQuic = new CheckBox();
            _chkBlockQuic.Text = "屏蔽非局域网 QUIC (UDP:443) 强制回退 TCP（推荐：解决 Electron / Chromium 卡顿或绕过）";
            _chkBlockQuic.Location = new Point(16, 60);
            _chkBlockQuic.AutoSize = true;

            _chkHookChildren = new CheckBox();
            _chkHookChildren.Text = "自动继承子进程（被接管进程启动的子进程自动注入 Hook）";
            _chkHookChildren.Location = new Point(16, 84);
            _chkHookChildren.AutoSize = true;

            _chkAutoStart = new CheckBox();
            _chkAutoStart.Text = "开机自动启动（静默运行到托盘）";
            _chkAutoStart.Location = new Point(16, 108);
            _chkAutoStart.AutoSize = true;

            Label lblInt = new Label();
            lblInt.Text = "进程扫描间隔 (ms):";
            lblInt.Location = new Point(430, 110);
            lblInt.AutoSize = true;

            _numWatchInterval = new NumericUpDown();
            _numWatchInterval.Minimum = 400;
            _numWatchInterval.Maximum = 10000;
            _numWatchInterval.Increment = 200;
            _numWatchInterval.Value = 1200;
            _numWatchInterval.Location = new Point(560, 107);
            _numWatchInterval.Width = 80;

            pnlOpts.Controls.AddRange(new Control[] {
                lblOTitle, _chkFakeDns, _chkBlockQuic, _chkHookChildren,
                _chkAutoStart, lblInt, _numWatchInterval
            });

            Panel sp2 = new Panel { Dock = DockStyle.Top, Height = 10 };
            TableLayoutPanel bypassGrid = new TableLayoutPanel();
            bypassGrid.Dock = DockStyle.Fill;
            bypassGrid.ColumnCount = 2;
            bypassGrid.RowCount = 1;
            bypassGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
            bypassGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));

            Panel pnlDom = CreateCardPanel();
            pnlDom.Dock = DockStyle.Fill;
            pnlDom.Padding = new Padding(10);
            pnlDom.Margin = new Padding(0, 0, 6, 0);
            Label lblDom = new Label { Text = "直连域名规则 (BypassDomains，每行一条，支持 *.suffix)", Dock = DockStyle.Top, Height = 24, Font = new Font("Microsoft YaHei UI", 8.8f, FontStyle.Bold) };
            _txtBypassDomains = new TextBox { Dock = DockStyle.Fill, Multiline = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9.5f) };
            pnlDom.Controls.Add(_txtBypassDomains);
            pnlDom.Controls.Add(lblDom);

            Panel pnlCidr = CreateCardPanel();
            pnlCidr.Dock = DockStyle.Fill;
            pnlCidr.Padding = new Padding(10);
            pnlCidr.Margin = new Padding(6, 0, 0, 0);
            Label lblCidr = new Label { Text = "直连 IP/网段 (BypassCidrs，每行一条，CIDR 格式)", Dock = DockStyle.Top, Height = 24, Font = new Font("Microsoft YaHei UI", 8.8f, FontStyle.Bold) };
            _txtBypassCidrs = new TextBox { Dock = DockStyle.Fill, Multiline = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9.5f) };
            pnlCidr.Controls.Add(_txtBypassCidrs);
            pnlCidr.Controls.Add(lblCidr);

            bypassGrid.Controls.Add(pnlDom, 0, 0);
            bypassGrid.Controls.Add(pnlCidr, 1, 0);

            page.Controls.Add(bypassGrid);
            page.Controls.Add(sp2);
            page.Controls.Add(pnlOpts);
            page.Controls.Add(sp1);
            page.Controls.Add(pnlProxy);
            page.Controls.Add(saveBar);
        }

        private void BuildLogsTab(TabPage page)
        {
            Panel topBar = new Panel();
            topBar.Dock = DockStyle.Top;
            topBar.Height = 38;

            _chkAutoScroll = new CheckBox();
            _chkAutoScroll.Text = "自动滚动到底部";
            _chkAutoScroll.Checked = true;
            _chkAutoScroll.Location = new Point(0, 8);
            _chkAutoScroll.AutoSize = true;

            Button btnClear = CreateFlatButton("清空视图", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnClear.Location = new Point(140, 4);
            btnClear.Size = new Size(92, 28);
            btnClear.Click += (s, e) => _txtLogs.Clear();

            Button btnOpenLog = CreateFlatButton("打开日志文件", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnOpenLog.Location = new Point(242, 4);
            btnOpenLog.Size = new Size(110, 28);
            btnOpenLog.Click += (s, e) =>
            {
                try { if (File.Exists(Logger.LogFilePath)) Process.Start("notepad.exe", "\"" + Logger.LogFilePath + "\""); } catch { }
            };

            Button btnOpenDir = CreateFlatButton("打开程序目录", Color.FromArgb(226, 232, 240), Color.FromArgb(30, 41, 59));
            btnOpenDir.Location = new Point(362, 4);
            btnOpenDir.Size = new Size(110, 28);
            btnOpenDir.Click += (s, e) =>
            {
                try { Process.Start("explorer.exe", "\"" + _rt.DllDir + "\""); } catch { }
            };

            topBar.Controls.AddRange(new Control[] { _chkAutoScroll, btnClear, btnOpenLog, btnOpenDir });

            _txtLogs = new TextBox();
            _txtLogs.Dock = DockStyle.Fill;
            _txtLogs.Multiline = true;
            _txtLogs.ReadOnly = true;
            _txtLogs.ScrollBars = ScrollBars.Both;
            _txtLogs.WordWrap = false;
            _txtLogs.Font = new Font("Consolas", 9f);
            _txtLogs.BackColor = DarkLogBg;
            _txtLogs.ForeColor = DarkLogFg;

            page.Controls.Add(_txtLogs);
            page.Controls.Add(topBar);
        }

        private static Panel CreateCardPanel()
        {
            Panel p = new Panel();
            p.BackColor = CardBg;
            p.BorderStyle = BorderStyle.FixedSingle;
            return p;
        }

        private static Button CreateFlatButton(string text, Color back, Color fore)
        {
            Button b = new Button();
            b.Text = text;
            b.BackColor = back;
            b.ForeColor = fore;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.Cursor = Cursors.Hand;
            return b;
        }

        private static Label AddMetricCard(TableLayoutPanel grid, int col, string title)
        {
            Panel card = CreateCardPanel();
            card.Dock = DockStyle.Fill;
            card.Margin = new Padding(col == 0 ? 0 : 5, 0, col == 2 ? 0 : 5, 0);
            card.Padding = new Padding(10, 6, 10, 6);

            Label lblTitle = new Label();
            lblTitle.Text = title;
            lblTitle.ForeColor = MutedGray;
            lblTitle.Font = new Font("Microsoft YaHei UI", 8.2f);
            lblTitle.Location = new Point(10, 7);
            lblTitle.AutoSize = true;

            Label lblVal = new Label();
            lblVal.Text = "-";
            lblVal.Font = new Font("Consolas", 9.8f, FontStyle.Bold);
            lblVal.Location = new Point(10, 27);
            lblVal.AutoSize = true;

            card.Controls.Add(lblTitle);
            card.Controls.Add(lblVal);
            grid.Controls.Add(card, col, 0);
            return lblVal;
        }

        public void LoadConfigToUi()
        {
            OffTunConfig cfg = _rt.Config;
            _txtAgPath.Text = cfg.AntigravityPath ?? "";

            _lstWatch.Items.Clear();
            if (cfg.WatchProcesses != null)
            {
                foreach (string p in cfg.WatchProcesses) _lstWatch.Items.Add(p);
            }

            _lstIgnore.Items.Clear();
            if (cfg.IgnoreProcesses != null)
            {
                foreach (string p in cfg.IgnoreProcesses) _lstIgnore.Items.Add(p);
            }

            _rbFollowSys.Checked = cfg.FollowSystemProxy;
            _rbManualProxy.Checked = !cfg.FollowSystemProxy;

            UpstreamProxyInfo manualParsed = SystemProxy.ParseProxyEndpoint(
                string.IsNullOrWhiteSpace(cfg.ManualProxy) ? "http://127.0.0.1:10808" : cfg.ManualProxy);
            _cmbManualScheme.SelectedItem = (manualParsed.Type == UpstreamProxyType.Socks5) ? "socks5" : "http";
            string hostText = string.IsNullOrEmpty(manualParsed.Host) ? "127.0.0.1" : manualParsed.Host;
            if (manualParsed.HasAuth)
            {
                hostText = manualParsed.Username + ":" + (manualParsed.Password ?? "") + "@" + hostText;
            }
            _txtManualHost.Text = hostText;
            int port = (manualParsed.Port >= 1 && manualParsed.Port <= 65535) ? manualParsed.Port : 10808;
            _numManualPort.Value = port;

            _chkFakeDns.Checked = cfg.HookDnsFakeIp;
            _chkBlockQuic.Checked = cfg.BlockQuicUdp443;
            _chkHookChildren.Checked = cfg.HookChildProcesses;
            _chkAutoStart.Checked = IsAutoStartEnabled();
            _numWatchInterval.Value = Math.Max(400, Math.Min(10000, cfg.WatchIntervalMs));

            _txtBypassDomains.Text = (cfg.BypassDomains != null)
                ? string.Join(Environment.NewLine, cfg.BypassDomains.ToArray())
                : "";
            _txtBypassCidrs.Text = (cfg.BypassCidrs != null)
                ? string.Join(Environment.NewLine, cfg.BypassCidrs.ToArray())
                : "";

            UpdateManualProxyControlsState();
        }

        private void UpdateManualProxyControlsState()
        {
            bool manual = _rbManualProxy.Checked;
            _cmbManualScheme.Enabled = manual;
            _txtManualHost.Enabled = manual;
            _numManualPort.Enabled = manual;
        }

        public void RefreshLiveStats()
        {
            if (IsDisposed) return;

            bool enabled = _rt.Config.Enabled;
            UpstreamProxyInfo proxy = _rt.CurrentProxy;
            bool active = enabled && proxy != null && proxy.Enabled;

            if (!enabled)
            {
                _lblStatusBadge.Text = "● 透明代理已暂停";
                _lblStatusBadge.ForeColor = MutedGray;
                _lblStatusDetail.Text = "所有已注入进程当前自动直连，不会影响正常上网";
                _btnToggleMaster.Text = "开启接管";
                _btnToggleMaster.BackColor = SuccessGreen;
            }
            else if (active)
            {
                _lblStatusBadge.Text = "● 透明代理接管中（免 TUN 模式）";
                _lblStatusBadge.ForeColor = SuccessGreen;
                _lblStatusDetail.Text = "目标进程（含子进程）的 Winsock / DNS 连接正透明转发至系统代理";
                _btnToggleMaster.Text = "暂停接管";
                _btnToggleMaster.BackColor = Color.FromArgb(220, 38, 38);
            }
            else
            {
                _lblStatusBadge.Text = "● 等待上游代理开启";
                _lblStatusBadge.ForeColor = WarnAmber;
                _lblStatusDetail.Text = "当前未检测到启用的系统代理，请先开启 Clash / v2rayN 系统代理或改用手动代理";
                _btnToggleMaster.Text = "暂停接管";
                _btnToggleMaster.BackColor = MutedGray;
            }

            _lblCardProxy.Text = proxy != null ? proxy.DisplayString() : "无";
            _lblCardBridge.Text = string.Format("127.0.0.1:{0}", _rt.Bridge.PortV4);
            _lblCardStats.Text = string.Format("活跃 {0} / 累计 {1} / DNS {2}",
                _rt.Bridge.ActiveConnections, _rt.Bridge.TotalConnections, _rt.Shm.TotalFakeIpDns);

            // Use event-driven cached system proxy instead of hitting registry every tick
            UpstreamProxyInfo sysNow = _rt.DetectedSystemProxy;
            _lblDetectedSysProxy.Text = "(当前系统代理: " + (sysNow != null ? sysNow.DisplayString() : "无") + ")";

            List<string> hooked = _rt.Watcher != null ? _rt.Watcher.GetHookedSummary() : new List<string>();
            if (hooked.Count == 0)
            {
                if (_lstActiveHooked.Items.Count != 1 || !_lstActiveHooked.Items[0].ToString().StartsWith("("))
                {
                    _lstActiveHooked.Items.Clear();
                    _lstActiveHooked.Items.Add("(当前暂无正在接管的进程 — 可在“代理进程管理”添加或在上方快捷启动)");
                }
            }
            else
            {
                bool same = (_lstActiveHooked.Items.Count == hooked.Count);
                if (same)
                {
                    for (int i = 0; i < hooked.Count; i++)
                    {
                        if (!string.Equals(_lstActiveHooked.Items[i].ToString(), hooked[i], StringComparison.Ordinal))
                        {
                            same = false;
                            break;
                        }
                    }
                }
                if (!same)
                {
                    _lstActiveHooked.BeginUpdate();
                    _lstActiveHooked.Items.Clear();
                    foreach (string s in hooked) _lstActiveHooked.Items.Add(s);
                    _lstActiveHooked.EndUpdate();
                }
            }
        }

        // --- Overview Event Handlers ---

        private void OnBrowseAntigravity(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "选择 Antigravity.exe";
                ofd.Filter = "可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*";
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    _txtAgPath.Text = ofd.FileName;
                    _rt.Config.AntigravityPath = ofd.FileName;
                    _rt.SaveAndApply();
                }
            }
        }

        private void OnLaunchAntigravity(object sender, EventArgs e)
        {
            string exe = _txtAgPath.Text.Trim();
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
            {
                exe = OffTunConfig.DetectDefaultAntigravityPath();
            }
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
            {
                MessageBox.Show(this, "未找到 Antigravity.exe，请点击“浏览...”选择路径。", "OffTun",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _rt.Config.AntigravityPath = exe;
            _rt.SaveAndApply();

            string err;
            int pid = _rt.LaunchAndTrack(exe, "", Path.GetDirectoryName(exe), out err);
            if (pid > 0)
            {
                Logger.Info("GUI Launched Antigravity via OffTun (PID " + pid + ")");
                _lblTestResult.ForeColor = SuccessGreen;
                _lblTestResult.Text = "已通过 OffTun 启动 Antigravity (PID " + pid + ")";
                RefreshLiveStats();
            }
            else
            {
                MessageBox.Show(this, "启动失败: " + err, "OffTun", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OnLaunchCustomExe(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "选择要通过 OffTun 启动的程序";
                ofd.Filter = "可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*";
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    string err;
                    int pid = _rt.LaunchAndTrack(ofd.FileName, "", Path.GetDirectoryName(ofd.FileName), out err);
                    if (pid > 0)
                    {
                        Logger.Info("GUI Launched " + Path.GetFileName(ofd.FileName) + " (PID " + pid + ")");
                        _lblTestResult.ForeColor = SuccessGreen;
                        _lblTestResult.Text = "已启动 " + Path.GetFileName(ofd.FileName) + " (PID " + pid + ")";
                        RefreshLiveStats();
                    }
                    else
                    {
                        MessageBox.Show(this, "启动失败: " + err, "OffTun", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        private async void OnTestProxyClick(object sender, EventArgs e)
        {
            _btnTestProxy.Enabled = false;
            _lblTestResult.ForeColor = AccentBlue;
            _lblTestResult.Text = "正在测试上游代理隧道连通性...";
            try
            {
                string msg = await ProxyBridge.TestUpstreamConnectivityAsync(_rt.CurrentProxy);
                if (!IsDisposed)
                {
                    _lblTestResult.ForeColor = msg.StartsWith("连通成功") ? SuccessGreen : Color.FromArgb(220, 38, 38);
                    _lblTestResult.Text = msg;
                }
                Logger.Info("[TEST] " + msg);
            }
            finally
            {
                if (!IsDisposed) _btnTestProxy.Enabled = true;
            }
        }

        private void OnManualInjectClick(object sender, EventArgs e)
        {
            using (ProcessPickerDialog dlg = new ProcessPickerDialog(true))
            {
                if (dlg.ShowDialog(this) == DialogResult.OK && dlg.SelectedPid > 0)
                {
                    string err;
                    if (Injector.InjectProcess(dlg.SelectedPid, _rt.DllDir, out err))
                    {
                        if (_rt.Watcher != null)
                        {
                            _rt.Watcher.RegisterExternalHooked(dlg.SelectedPid, dlg.SelectedExeName);
                        }
                        Logger.Info(string.Format("Manually injected {0} (PID {1})", dlg.SelectedExeName, dlg.SelectedPid));
                        if (dlg.AlsoAddToWatch && !string.IsNullOrEmpty(dlg.SelectedExeName))
                        {
                            AddWatchEntry(dlg.SelectedExeName);
                        }
                        RefreshLiveStats();
                        MessageBox.Show(this,
                            string.Format("成功注入 {0} (PID {1})！\r\n该进程的新建网络连接将自动走代理。",
                                dlg.SelectedExeName, dlg.SelectedPid),
                            "OffTun", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    else
                    {
                        MessageBox.Show(this,
                            string.Format("注入失败 ({0} PID {1}):\r\n{2}\r\n\r\n若目标是以管理员权限运行的程序，请以管理员身份运行 OffTun。",
                                dlg.SelectedExeName, dlg.SelectedPid, err),
                            "OffTun", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            }
        }

        // --- Processes Tab Event Handlers ---

        private void AddWatchEntry(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            string name = raw.Trim();
            if (!name.Contains("*") && !name.Contains("?") && !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                name = name + ".exe";
            }
            foreach (object item in _lstWatch.Items)
            {
                if (string.Equals(item.ToString(), name, StringComparison.OrdinalIgnoreCase))
                {
                    _lblProcToast.Text = "规则已存在: " + name;
                    return;
                }
            }
            _lstWatch.Items.Add(name);
            _txtAddWatch.Clear();
            SyncProcessListsAndSave("✓ 已添加并生效: " + name);
        }

        private void AddWatchBatch(string[] names)
        {
            int added = 0;
            foreach (string raw in names)
            {
                bool exists = false;
                foreach (object item in _lstWatch.Items)
                {
                    if (string.Equals(item.ToString(), raw, StringComparison.OrdinalIgnoreCase))
                    {
                        exists = true;
                        break;
                    }
                }
                if (!exists)
                {
                    _lstWatch.Items.Add(raw);
                    added++;
                }
            }
            SyncProcessListsAndSave(added > 0 ? ("✓ 已批量添加 " + added + " 项并立即生效") : "预设进程均已在列表中");
        }

        private void RemoveSelectedWatch()
        {
            if (_lstWatch.SelectedIndex < 0) return;
            string removed = _lstWatch.SelectedItem.ToString();
            _lstWatch.Items.RemoveAt(_lstWatch.SelectedIndex);
            SyncProcessListsAndSave("✓ 已移除规则: " + removed);
        }

        private void OnPickRunningForWatch(object sender, EventArgs e)
        {
            using (ProcessPickerDialog dlg = new ProcessPickerDialog(false))
            {
                if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrEmpty(dlg.SelectedExeName))
                {
                    AddWatchEntry(dlg.SelectedExeName);
                }
            }
        }

        private void OnBrowseExeForWatch(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "选择要加入自动代理监控的可执行文件";
                ofd.Filter = "可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*";
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    AddWatchEntry(Path.GetFileName(ofd.FileName));
                }
            }
        }

        private void AddIgnoreEntry(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            string name = raw.Trim();
            if (!name.Contains("*") && !name.Contains("?") && !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                name = name + ".exe";
            }
            foreach (object item in _lstIgnore.Items)
            {
                if (string.Equals(item.ToString(), name, StringComparison.OrdinalIgnoreCase)) return;
            }
            _lstIgnore.Items.Add(name);
            _txtAddIgnore.Clear();
            SyncProcessListsAndSave("✓ 已添加到排除列表: " + name);
        }

        private void RemoveSelectedIgnore()
        {
            if (_lstIgnore.SelectedIndex < 0) return;
            string removed = _lstIgnore.SelectedItem.ToString();
            _lstIgnore.Items.RemoveAt(_lstIgnore.SelectedIndex);
            SyncProcessListsAndSave("✓ 已从排除列表移除: " + removed);
        }

        private void SyncProcessListsAndSave(string toast)
        {
            List<string> watch = new List<string>();
            foreach (object item in _lstWatch.Items) watch.Add(item.ToString());
            List<string> ignore = new List<string>();
            foreach (object item in _lstIgnore.Items) ignore.Add(item.ToString());

            _rt.Config.WatchProcesses = watch;
            _rt.Config.IgnoreProcesses = ignore;
            _rt.SaveAndApply();
            _lblProcToast.Text = toast;
            NotifyTray();
        }

        // --- Settings Tab Event Handlers ---

        private void OnSaveSettings(object sender, EventArgs e)
        {
            OffTunConfig cfg = _rt.Config;
            cfg.FollowSystemProxy = _rbFollowSys.Checked;
            string scheme = (_cmbManualScheme.SelectedItem != null) ? _cmbManualScheme.SelectedItem.ToString() : "http";
            string host = _txtManualHost.Text.Trim();
            if (string.IsNullOrEmpty(host)) host = "127.0.0.1";
            cfg.ManualProxy = string.Format("{0}://{1}:{2}", scheme, host, (int)_numManualPort.Value);

            cfg.HookDnsFakeIp = _chkFakeDns.Checked;
            cfg.BlockQuicUdp443 = _chkBlockQuic.Checked;
            cfg.HookChildProcesses = _chkHookChildren.Checked;
            cfg.WatchIntervalMs = (int)_numWatchInterval.Value;
            cfg.AntigravityPath = _txtAgPath.Text.Trim();

            cfg.BypassDomains = ParseLines(_txtBypassDomains.Text);
            cfg.BypassCidrs = ParseLines(_txtBypassCidrs.Text);

            SetAutoStart(_chkAutoStart.Checked);
            _rt.SaveAndApply();
            RefreshLiveStats();
            NotifyTray();

            _lblSettingsToast.Text = string.Format("✓ 已保存并热生效 ({0:HH:mm:ss})", DateTime.Now);
        }

        private void OnResetDefaults(object sender, EventArgs e)
        {
            if (MessageBox.Show(this, "确定要将所有设置还原为默认配置吗？", "OffTun",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            {
                return;
            }
            OffTunConfig def = new OffTunConfig();
            _rt.Config.Enabled = def.Enabled;
            _rt.Config.HookDnsFakeIp = def.HookDnsFakeIp;
            _rt.Config.BlockQuicUdp443 = def.BlockQuicUdp443;
            _rt.Config.HookChildProcesses = def.HookChildProcesses;
            _rt.Config.FollowSystemProxy = def.FollowSystemProxy;
            _rt.Config.ManualProxy = def.ManualProxy;
            _rt.Config.WatchIntervalMs = def.WatchIntervalMs;
            _rt.Config.WatchProcesses = def.WatchProcesses;
            _rt.Config.IgnoreProcesses = def.IgnoreProcesses;
            _rt.Config.BypassDomains = def.BypassDomains;
            _rt.Config.BypassCidrs = def.BypassCidrs;
            _rt.SaveAndApply();
            LoadConfigToUi();
            RefreshLiveStats();
            NotifyTray();
            _lblSettingsToast.Text = "✓ 已恢复默认设置并生效";
        }

        private static List<string> ParseLines(string text)
        {
            List<string> list = new List<string>();
            if (string.IsNullOrWhiteSpace(text)) return list;
            string[] lines = text.Split(new[] { '\r', '\n', ';', ',' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in lines)
            {
                string t = raw.Trim();
                if (!string.IsNullOrEmpty(t) && !list.Contains(t)) list.Add(t);
            }
            return list;
        }

        public static bool IsAutoStartEnabled()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(AutoStartRegPath, false))
                {
                    return key != null && key.GetValue(AutoStartValueName) != null;
                }
            }
            catch { return false; }
        }

        public static void SetAutoStart(bool enable)
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(AutoStartRegPath, true))
                {
                    if (key == null) return;
                    if (enable)
                    {
                        // Prefer windowless offtun-tray.exe so boot never flashes a black console window
                        string curExe = Process.GetCurrentProcess().MainModule.FileName;
                        string trayExe = Path.Combine(Path.GetDirectoryName(curExe), "offtun-tray.exe");
                        string targetExe = File.Exists(trayExe) ? trayExe : curExe;
                        key.SetValue(AutoStartValueName, "\"" + targetExe + "\" tray --minimized");
                    }
                    else
                    {
                        key.DeleteValue(AutoStartValueName, false);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Warn("Failed to update autostart: " + ex.Message);
            }
        }

        private void NotifyTray()
        {
            if (_onRefreshTray != null)
            {
                try { _onRefreshTray(); } catch { }
            }
        }

        private void AppendLogSafe(string line)
        {
            if (IsDisposed) return;
            if (!Visible || !IsHandleCreated)
            {
                _logsDirtyWhileHidden = true;
                return;
            }
            try
            {
                BeginInvoke(new Action(() => AppendLogLine(line)));
            }
            catch { }
        }

        private void AppendLogLine(string line)
        {
            if (IsDisposed) return;
            if (_txtLogs.TextLength > 80000)
            {
                _txtLogs.Text = _txtLogs.Text.Substring(40000);
            }
            _txtLogs.AppendText(line + Environment.NewLine);
            if (_chkAutoScroll.Checked)
            {
                _txtLogs.SelectionStart = _txtLogs.TextLength;
                _txtLogs.ScrollToCaret();
            }
        }
    }

    public sealed class ProcessPickerDialog : Form
    {
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        private class ProcRow
        {
            public int Pid;
            public string ExeName;
            public string Title;
        }

        private readonly bool _injectMode;
        private readonly TextBox _txtSearch;
        private readonly ListView _lv;
        private readonly CheckBox _chkAlsoWatch;
        private readonly List<ProcRow> _all = new List<ProcRow>();

        public int SelectedPid { get; private set; }
        public string SelectedExeName { get; private set; }
        public bool AlsoAddToWatch { get { return _chkAlsoWatch != null && _chkAlsoWatch.Checked; } }

        public ProcessPickerDialog(bool injectMode)
        {
            _injectMode = injectMode;
            AutoScaleMode = AutoScaleMode.Dpi;
            Text = injectMode ? "选择要立即注入的运行中进程" : "从运行中进程添加到自动代理列表";
            Size = new Size(620, 460);
            StartPosition = FormStartPosition.CenterParent;
            Font = new Font("Microsoft YaHei UI", 9f);

            Panel top = new Panel { Dock = DockStyle.Top, Height = 42, Padding = new Padding(10, 8, 10, 6) };
            Label lbl = new Label { Text = "搜索:", Location = new Point(10, 12), AutoSize = true };
            _txtSearch = new TextBox { Location = new Point(54, 9), Width = 430, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            _txtSearch.TextChanged += (s, e) => RenderList();

            Button btnRefresh = new Button { Text = "刷新", Location = new Point(494, 8), Size = new Size(96, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnRefresh.Click += (s, e) => { LoadProcesses(); RenderList(); };
            top.Controls.AddRange(new Control[] { lbl, _txtSearch, btnRefresh });

            _lv = new ListView();
            _lv.Dock = DockStyle.Fill;
            _lv.View = View.Details;
            _lv.FullRowSelect = true;
            _lv.GridLines = true;
            _lv.MultiSelect = false;
            _lv.Columns.Add("进程名", 210);
            _lv.Columns.Add("PID", 80);
            _lv.Columns.Add("窗口标题", 290);
            _lv.DoubleClick += (s, e) => ConfirmSelection();

            Panel bottom = new Panel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(10, 8, 10, 8) };
            if (injectMode)
            {
                _chkAlsoWatch = new CheckBox { Text = "同时加入自动监控列表 (WatchProcesses)", Checked = true, Location = new Point(10, 13), AutoSize = true };
                bottom.Controls.Add(_chkAlsoWatch);
            }

            Button btnOk = new Button { Text = injectMode ? "注入选中进程" : "添加到监控列表", Size = new Size(130, 30), Location = new Point(360, 8), Anchor = AnchorStyles.Right | AnchorStyles.Top };
            btnOk.Click += (s, e) => ConfirmSelection();

            Button btnCancel = new Button { Text = "取消", Size = new Size(90, 30), Location = new Point(500, 8), Anchor = AnchorStyles.Right | AnchorStyles.Top };
            btnCancel.Click += (s, e) => { DialogResult = DialogResult.Cancel; Close(); };

            bottom.Controls.Add(btnOk);
            bottom.Controls.Add(btnCancel);

            Controls.Add(_lv);
            Controls.Add(top);
            Controls.Add(bottom);

            LoadProcesses();
            RenderList();
        }

        private void LoadProcesses()
        {
            _all.Clear();
            int selfPid = Process.GetCurrentProcess().Id;

            // Lightweight native EnumWindows + Toolhelp32 (zero Process object allocations)
            Dictionary<int, string> titles = new Dictionary<int, string>();
            StringBuilder titleBuf = new StringBuilder(256);
            EnumWindows((hWnd, lp) =>
            {
                if (!IsWindowVisible(hWnd)) return true;
                uint wpid;
                GetWindowThreadProcessId(hWnd, out wpid);
                int ipid = (int)wpid;
                if (ipid > 4 && !titles.ContainsKey(ipid))
                {
                    titleBuf.Clear();
                    if (GetWindowTextW(hWnd, titleBuf, titleBuf.Capacity) > 0)
                    {
                        titles[ipid] = titleBuf.ToString();
                    }
                }
                return true;
            }, IntPtr.Zero);

            Injector.EnumerateProcesses((pid, exeName) =>
            {
                if (pid <= 4 || pid == selfPid || string.IsNullOrEmpty(exeName)) return;
                string title;
                titles.TryGetValue(pid, out title);
                _all.Add(new ProcRow { Pid = pid, ExeName = exeName, Title = title ?? "" });
            });

            _all.Sort((a, b) =>
            {
                int cmp = string.Compare(a.ExeName, b.ExeName, StringComparison.OrdinalIgnoreCase);
                return cmp != 0 ? cmp : a.Pid.CompareTo(b.Pid);
            });
        }

        private void RenderList()
        {
            string q = (_txtSearch.Text ?? "").Trim();
            _lv.BeginUpdate();
            _lv.Items.Clear();

            HashSet<string> seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (ProcRow r in _all)
            {
                if (!string.IsNullOrEmpty(q) &&
                    r.ExeName.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 &&
                    r.Title.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 &&
                    !r.Pid.ToString().Contains(q))
                {
                    continue;
                }

                if (!_injectMode && !seenNames.Add(r.ExeName)) continue;

                ListViewItem item = new ListViewItem(r.ExeName);
                item.SubItems.Add(r.Pid.ToString());
                item.SubItems.Add(r.Title);
                item.Tag = r;
                _lv.Items.Add(item);
            }
            _lv.EndUpdate();
        }

        private void ConfirmSelection()
        {
            if (_lv.SelectedItems.Count == 0) return;
            ProcRow r = _lv.SelectedItems[0].Tag as ProcRow;
            if (r == null) return;
            SelectedPid = r.Pid;
            SelectedExeName = r.ExeName;
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
