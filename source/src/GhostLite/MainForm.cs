using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using GhostLite.Application;
using GhostLite.Infrastructure;
using GhostLite.Models;

namespace GhostLite
{
    internal sealed class MainForm : Form
    {
        private const int MaxUiLogCharacters = 120000;
        private readonly RuntimeLayout layout;
        private readonly SettingsStore uiStore;
        private readonly LogSink log;
        private readonly SessionCoordinator coordinator;
        private readonly HashSet<string> expandedTargetIds = new HashSet<string>();
        private UiSettings uiSettings;
        private ListView targetList;
        private TextBox proxyBox;
        private TextBox dnsBox;
        private TextBox logBox;
        private CheckBox treeCoverageBox;
        private CheckBox closeToTrayBox;
        private Panel statusIndicator;
        private Label statusHeadline;
        private Label statusDetail;
        private ToolStripStatusLabel footerState;
        private ToolStripStatusLabel footerRuntime;
        private ContextMenuStrip addMenu;
        private ContextMenuStrip trayMenu;
        private NotifyIcon trayIcon;
        private ToolTip toolTips;
        private Timer uiTimer;
        private bool allowClose;
        private bool trayNoticeLogged;
        private bool resourcesDisposed;

        public MainForm(string rootDirectory)
        {
            layout = new RuntimeLayout(rootDirectory);
            layout.EnsureWritableDirectories();
            uiStore = new SettingsStore(layout);
            uiSettings = uiStore.LoadUiSettings();
            log = new LogSink(layout.LogPath);
            BuildUi();
            log.MessageLogged += OnMessageLogged;
            coordinator = new SessionCoordinator(layout, log);
            coordinator.StatusChanged += OnStatusChanged;
            coordinator.TargetsChanged += OnTargetsChanged;

            GhostConfig config = coordinator.Config;
            proxyBox.Text = config.ActiveUpstream().Address;
            dnsBox.Text = config.Dns.Server;
            RefreshTargets(null);
            SetVisualState(SessionState.Idle, "Ready");

            uiTimer = new Timer();
            uiTimer.Interval = 1000;
            uiTimer.Tick += OnUiTick;
            uiTimer.Start();
            log.Append("Ghost Lite is ready. Add an EXE or shortcut to begin.");
        }

        private void BuildUi()
        {
            Text = "Ghost Lite - process proxy controller";
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1060, 680);
            MinimumSize = new Size(900, 580);
            Font = new Font("Microsoft YaHei UI", 9F);
            AllowDrop = true;
            FormClosing += OnFormClosing;
            toolTips = new ToolTip();
            BuildTrayIcon();

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 3;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 68F));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 24F));
            Controls.Add(root);

            Panel statusBand = new Panel();
            statusBand.Dock = DockStyle.Fill;
            statusBand.BackColor = Color.FromArgb(247, 249, 251);
            statusBand.Padding = new Padding(16, 10, 16, 8);
            root.Controls.Add(statusBand, 0, 0);

            statusIndicator = new Panel();
            statusIndicator.Location = new Point(17, 18);
            statusIndicator.Size = new Size(12, 12);
            statusIndicator.BackColor = Color.Gray;
            statusBand.Controls.Add(statusIndicator);

            statusHeadline = new Label();
            statusHeadline.Location = new Point(40, 10);
            statusHeadline.Size = new Size(430, 23);
            statusHeadline.Font = new Font(Font, FontStyle.Bold);
            statusHeadline.Text = "待命";
            statusBand.Controls.Add(statusHeadline);

            statusDetail = new Label();
            statusDetail.Location = new Point(40, 35);
            statusDetail.Size = new Size(970, 23);
            statusDetail.ForeColor = Color.FromArgb(75, 83, 92);
            statusDetail.Text = "核心 0 | 活动进程 0 | 代理 0 | 直连 0 | 连接 0";
            statusBand.Controls.Add(statusDetail);

            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.Orientation = Orientation.Vertical;
            split.FixedPanel = FixedPanel.Panel2;
            split.SizeChanged += delegate
            {
                int desired = split.Width - 360;
                if (desired >= 500 && desired <= split.Width - 250 && split.SplitterDistance != desired)
                    split.SplitterDistance = desired;
            };
            root.Controls.Add(split, 0, 1);

            TableLayoutPanel targetArea = new TableLayoutPanel();
            targetArea.Dock = DockStyle.Fill;
            targetArea.Padding = new Padding(12, 10, 6, 10);
            targetArea.ColumnCount = 1;
            targetArea.RowCount = 2;
            targetArea.RowStyles.Add(new RowStyle(SizeType.Absolute, 42F));
            targetArea.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            split.Panel1.Controls.Add(targetArea);

            FlowLayoutPanel commands = new FlowLayoutPanel();
            commands.Dock = DockStyle.Fill;
            commands.WrapContents = false;
            targetArea.Controls.Add(commands, 0, 0);

            Button addButton = MakeButton("添加程序", 88);
            Button launchButton = MakeButton("监听/启动", 104);
            Button injectButton = MakeButton("接管运行中", 104);
            Button removeButton = MakeButton("移除记录", 78);
            Button stopButton = MakeButton("停止全部", 78);
            commands.Controls.Add(addButton);
            commands.Controls.Add(launchButton);
            commands.Controls.Add(injectButton);
            commands.Controls.Add(removeButton);
            commands.Controls.Add(stopButton);
            toolTips.SetToolTip(launchButton, "已运行则接管现有进程；未运行才启动新进程。");
            toolTips.SetToolTip(injectButton, "只处理已经运行的进程，不启动新进程。");
            toolTips.SetToolTip(removeButton, "从列表移除并停止该项后续监听；不会卸载已注入进程。");
            toolTips.SetToolTip(stopButton, "停止所有 Ghost 监听器；程序列表保留；已注入进程到退出前仍可能继续走代理。");

            addMenu = new ContextMenuStrip();
            ToolStripMenuItem addDesktopItem = new ToolStripMenuItem("EXE 或快捷方式...");
            ToolStripMenuItem addCodexItem = new ToolStripMenuItem("Microsoft Store Codex");
            addMenu.Items.Add(addDesktopItem);
            addMenu.Items.Add(addCodexItem);

            targetList = new ListView();
            targetList.Dock = DockStyle.Fill;
            targetList.View = View.Details;
            targetList.FullRowSelect = true;
            targetList.HideSelection = false;
            targetList.MultiSelect = true;
            targetList.AllowDrop = true;
            targetList.Columns.Add("程序", 150);
            targetList.Columns.Add("PID", 70);
            targetList.Columns.Add("网络", 72);
            targetList.Columns.Add("路径", 260);
            targetList.Columns.Add("状态", 250);
            targetArea.Controls.Add(targetList, 0, 1);

            TableLayoutPanel side = new TableLayoutPanel();
            side.Dock = DockStyle.Fill;
            side.Padding = new Padding(8, 10, 12, 10);
            side.ColumnCount = 1;
            side.RowCount = 10;
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 24F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 24F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 31F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 24F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 31F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 38F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 32F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 26F));
            side.RowStyles.Add(new RowStyle(SizeType.Absolute, 26F));
            side.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            split.Panel2.Controls.Add(side);

            side.Controls.Add(MakeLabel("代理配置", true), 0, 0);
            side.Controls.Add(MakeLabel("上游代理（IP:端口）", false), 0, 1);
            proxyBox = new TextBox();
            proxyBox.Dock = DockStyle.Top;
            side.Controls.Add(proxyBox, 0, 2);
            side.Controls.Add(MakeLabel("DNS 服务器", false), 0, 3);
            dnsBox = new TextBox();
            dnsBox.Dock = DockStyle.Top;
            side.Controls.Add(dnsBox, 0, 4);

            Button saveButton = MakeButton("保存配置", 96);
            saveButton.Dock = DockStyle.Left;
            side.Controls.Add(saveButton, 0, 5);

            treeCoverageBox = new CheckBox();
            treeCoverageBox.Dock = DockStyle.Fill;
            treeCoverageBox.Text = "持续覆盖桌面子进程";
            treeCoverageBox.Checked = true;
            side.Controls.Add(treeCoverageBox, 0, 6);
            closeToTrayBox = new CheckBox();
            closeToTrayBox.Dock = DockStyle.Fill;
            closeToTrayBox.Text = "关闭按钮隐藏到托盘";
            closeToTrayBox.Checked = uiSettings.CloseToTray;
            toolTips.SetToolTip(closeToTrayBox, "勾选后点窗口关闭按钮只隐藏到托盘；最小化仍留在任务栏；托盘左键单击恢复。");
            side.Controls.Add(closeToTrayBox, 0, 7);
            side.Controls.Add(MakeLabel("运行日志", true), 0, 8);

            logBox = new TextBox();
            logBox.Dock = DockStyle.Fill;
            logBox.Multiline = true;
            logBox.ReadOnly = true;
            logBox.ScrollBars = ScrollBars.Vertical;
            logBox.Font = new Font("Consolas", 8.5F);
            side.Controls.Add(logBox, 0, 9);

            StatusStrip footer = new StatusStrip();
            footer.SizingGrip = false;
            footerState = new ToolStripStatusLabel("状态：待命");
            footerRuntime = new ToolStripStatusLabel("统计端口：45002 | 代理 0 | 直连 0");
            footerRuntime.Spring = true;
            footerRuntime.TextAlign = ContentAlignment.MiddleRight;
            footer.Items.Add(footerState);
            footer.Items.Add(footerRuntime);
            root.Controls.Add(footer, 0, 2);

            DragEventHandler dragEnter = delegate(object sender, DragEventArgs args)
            {
                args.Effect = args.Data != null && args.Data.GetDataPresent(DataFormats.FileDrop)
                    ? DragDropEffects.Copy
                    : DragDropEffects.None;
            };
            DragEventHandler dragDrop = delegate(object sender, DragEventArgs args)
            {
                RunUiAction("拖入程序", delegate
                {
                    string[] files = args.Data == null ? null : args.Data.GetData(DataFormats.FileDrop) as string[];
                    if (files == null)
                        return;
                    string selectedId = null;
                    for (int i = 0; i < files.Length; i++)
                        selectedId = coordinator.AddTarget(files[i], null).Id;
                    RefreshTargets(selectedId);
                });
            };
            DragEnter += dragEnter;
            DragDrop += dragDrop;
            targetList.DragEnter += dragEnter;
            targetList.DragDrop += dragDrop;

            addButton.Click += delegate { addMenu.Show(addButton, new Point(0, addButton.Height)); };
            addDesktopItem.Click += delegate { RunUiAction("添加程序", AddTargetsWithDialog); };
            addCodexItem.Click += delegate { RunUiAction("添加 Microsoft Store Codex", AddMicrosoftStoreCodex); };
            launchButton.Click += delegate
            {
                RunUiAction("监听/启动", delegate
                {
                    SaveSettings();
                    coordinator.StartAndLaunch(SelectedTargets());
                });
            };
            injectButton.Click += delegate
            {
                RunUiAction("接管运行中程序", delegate
                {
                    SaveSettings();
                    coordinator.InjectRunning(SelectedTargets());
                });
            };
            removeButton.Click += delegate
            {
                RunUiAction("移除程序", delegate
                {
                    TargetItem[] selected = SelectedTargets();
                    for (int i = 0; i < selected.Length; i++)
                        expandedTargetIds.Remove(selected[i].Id);
                    coordinator.RemoveTargets(selected);
                });
            };
            stopButton.Click += delegate { RunUiAction("停止监听", coordinator.StopAll); };
            saveButton.Click += delegate { RunUiAction("保存配置", SaveSettings); };
            closeToTrayBox.CheckedChanged += delegate { RunUiAction("保存界面设置", SaveUiSettings); };
            targetList.DoubleClick += delegate
            {
                RunUiAction("展开进程", ToggleSelectedTargetProcesses);
            };
        }

        private void BuildTrayIcon()
        {
            trayMenu = new ContextMenuStrip();
            ToolStripMenuItem showItem = new ToolStripMenuItem("显示窗口");
            ToolStripMenuItem exitItem = new ToolStripMenuItem("退出 Ghost Lite");
            showItem.Click += delegate { RestoreFromTray(); };
            exitItem.Click += delegate { ExitFromTray(); };
            trayMenu.Items.Add(showItem);
            trayMenu.Items.Add(exitItem);

            trayIcon = new NotifyIcon();
            trayIcon.Text = "Ghost Lite";
            try
            {
                trayIcon.Icon = Icon.ExtractAssociatedIcon(System.Windows.Forms.Application.ExecutablePath);
                if (trayIcon.Icon == null)
                    trayIcon.Icon = SystemIcons.Application;
            }
            catch
            {
                trayIcon.Icon = SystemIcons.Application;
            }
            trayIcon.ContextMenuStrip = trayMenu;
            trayIcon.Visible = false;
            trayIcon.MouseClick += delegate(object sender, MouseEventArgs args)
            {
                if (args.Button == MouseButtons.Left)
                    RestoreFromTray();
            };
        }

        private void OnFormClosing(object sender, FormClosingEventArgs args)
        {
            if (allowClose || resourcesDisposed)
                return;
            if (args.CloseReason == CloseReason.UserClosing &&
                closeToTrayBox != null &&
                closeToTrayBox.Checked)
            {
                args.Cancel = true;
                HideToTray();
            }
        }

        private void HideToTray()
        {
            if (trayIcon != null)
                trayIcon.Visible = true;
            ShowInTaskbar = false;
            Hide();
            if (!trayNoticeLogged)
            {
                trayNoticeLogged = true;
                log.Append("Ghost Lite hidden to tray. Left-click the tray icon to restore, or use the tray menu to exit.");
            }
        }

        private void RestoreFromTray()
        {
            if (IsDisposed)
                return;
            ShowInTaskbar = true;
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private void ExitFromTray()
        {
            allowClose = true;
            if (trayIcon != null)
                trayIcon.Visible = false;
            Close();
        }

        private static Button MakeButton(string text, int width)
        {
            Button button = new Button();
            button.Text = text;
            button.Width = width;
            button.Height = 30;
            button.Margin = new Padding(0, 0, 7, 0);
            return button;
        }

        private Label MakeLabel(string text, bool bold)
        {
            Label label = new Label();
            label.Text = text;
            label.Dock = DockStyle.Fill;
            label.TextAlign = ContentAlignment.BottomLeft;
            if (bold)
                label.Font = new Font(Font, FontStyle.Bold);
            return label;
        }

        private void AddTargetsWithDialog()
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Title = "选择要通过代理启动的程序";
                dialog.Filter = "程序或快捷方式 (*.exe;*.lnk)|*.exe;*.lnk|所有文件 (*.*)|*.*";
                dialog.Multiselect = true;
                dialog.CheckFileExists = true;
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                string selectedId = null;
                for (int i = 0; i < dialog.FileNames.Length; i++)
                    selectedId = coordinator.AddTarget(dialog.FileNames[i], null).Id;
                RefreshTargets(selectedId);
            }
        }

        private void AddMicrosoftStoreCodex()
        {
            TargetItem target = coordinator.AddMicrosoftStoreCodex();
            RefreshTargets(target.Id);
        }

        private void SaveSettings()
        {
            coordinator.UpdateSettings(proxyBox.Text, dnsBox.Text);
        }

        private void SaveUiSettings()
        {
            uiSettings.CloseToTray = closeToTrayBox.Checked;
            uiStore.SaveUiSettings(uiSettings);
            log.Append("UI settings saved: close-to-tray " +
                (uiSettings.CloseToTray ? "enabled" : "disabled") + ".");
        }

        private TargetItem[] SelectedTargets()
        {
            List<TargetItem> selected = new List<TargetItem>();
            foreach (ListViewItem item in targetList.SelectedItems)
            {
                TargetItem target = item.Tag as TargetItem;
                if (target != null)
                    selected.Add(target);
            }
            if (selected.Count == 0 && targetList.Items.Count == 1)
            {
                targetList.Items[0].Selected = true;
                selected.Add((TargetItem)targetList.Items[0].Tag);
            }
            if (selected.Count == 0)
                throw new InvalidOperationException("请先选择一个程序。");
            return selected.ToArray();
        }

        private void ToggleSelectedTargetProcesses()
        {
            if (targetList.SelectedItems.Count == 0)
                return;
            TargetItem target = targetList.SelectedItems[0].Tag as TargetItem;
            if (target == null)
            {
                TargetProcessView process = targetList.SelectedItems[0].Tag as TargetProcessView;
                if (process == null)
                    return;
                if (expandedTargetIds.Contains(process.TargetId))
                    RefreshTargets(process.TargetId);
                return;
            }
            if (!expandedTargetIds.Remove(target.Id))
                expandedTargetIds.Add(target.Id);
            RefreshTargets(target.Id);
        }

        private void RefreshTargets(string selectedId)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string>(RefreshTargets), selectedId);
                return;
            }
            targetList.BeginUpdate();
            try
            {
                targetList.Items.Clear();
                TargetItem[] items = coordinator.Targets;
                for (int i = 0; i < items.Length; i++)
                {
                    bool expanded = expandedTargetIds.Contains(items[i].Id);
                    ListViewItem row = new ListViewItem((expanded ? "- " : "+ ") + items[i].Name);
                    row.SubItems.Add("-");
                    row.SubItems.Add("");
                    row.SubItems.Add(items[i].Path);
                    row.SubItems.Add(coordinator.IsTargetWatching(items[i]) ? "监听中" : "待命");
                    row.Tag = items[i];
                    row.Font = new Font(targetList.Font, FontStyle.Bold);
                    targetList.Items.Add(row);
                    if (items[i].Id == selectedId)
                    {
                        row.Selected = true;
                        row.Focused = true;
                    }
                    if (!expanded)
                        continue;
                    TargetProcessView[] processes = coordinator.GetTargetProcessViews(items[i]);
                    for (int processIndex = 0; processIndex < processes.Length; processIndex++)
                    {
                        TargetProcessView process = processes[processIndex];
                        ListViewItem processRow = new ListViewItem("    " + process.Name);
                        processRow.SubItems.Add(process.Pid.ToString());
                        processRow.SubItems.Add(process.NetworkStatus);
                        processRow.SubItems.Add(process.Path);
                        processRow.SubItems.Add(process.NetworkDetail);
                        processRow.Tag = process;
                        if (string.Equals(process.NetworkStatus, "直连", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(process.NetworkStatus, "混合", StringComparison.OrdinalIgnoreCase))
                            processRow.ForeColor = Color.Firebrick;
                        else if (string.Equals(process.NetworkStatus, "代理", StringComparison.OrdinalIgnoreCase))
                            processRow.ForeColor = Color.FromArgb(25, 125, 72);
                        targetList.Items.Add(processRow);
                    }
                }
            }
            finally
            {
                targetList.EndUpdate();
            }
        }

        private void OnUiTick(object sender, EventArgs args)
        {
            try
            {
                coordinator.Tick(treeCoverageBox.Checked);
                RefreshTraffic();
            }
            catch (Exception ex)
            {
                log.Append("Background update failed: " + ex.Message);
                SetVisualState(SessionState.Degraded, "Background update failed");
            }
        }

        private void RefreshTraffic()
        {
            LiveProcessStats[] active = coordinator.ActiveStats;
            NetworkObservation network = coordinator.CurrentNetwork;
            ulong up = 0;
            ulong down = 0;
            int connections = 0;
            int latency = -1;
            string node = "Active Proxy";
            string dns = "system";
            for (int i = 0; i < active.Length; i++)
            {
                up += active[i].Up;
                down += active[i].Down;
                connections += active[i].Connections;
                latency = Math.Max(latency, active[i].Latency);
                if (!string.IsNullOrWhiteSpace(active[i].Node))
                    node = active[i].Node;
                if (!string.IsNullOrWhiteSpace(active[i].Dns))
                    dns = active[i].Dns;
            }

            if (network == null)
                network = NetworkObservation.Empty;

            string tcpText = network.Available
                ? " | 代理 " + network.ProxyConnectionCount + " | 直连 " + network.DirectExternalConnectionCount
                : " | TCP监视不可用";
            statusDetail.ForeColor = network.HasDirectExternalRisk
                ? Color.Firebrick
                : Color.FromArgb(75, 83, 92);
            statusDetail.Text = "核心 " + active.Length +
                " | 活动进程 " + network.ActiveProcessCount +
                tcpText +
                " | 连接 " + connections +
                " | 上行 " + FormatBytes(up) +
                " | 下行 " + FormatBytes(down) +
                " | DNS " + dns +
                (latency >= 0 ? " | " + latency + " ms" : string.Empty) +
                " | " + node;
            footerRuntime.Text = network.Available
                ? "统计端口：45002 | 代理 " + network.ProxyConnectionCount +
                    " | 直连 " + network.DirectExternalConnectionCount
                : "统计端口：45002 | TCP监视不可用";
        }

        private static string FormatBytes(ulong bytes)
        {
            if (bytes >= 1073741824UL)
                return ((double)bytes / 1073741824D).ToString("0.00") + " GB";
            if (bytes >= 1048576UL)
                return ((double)bytes / 1048576D).ToString("0.00") + " MB";
            if (bytes >= 1024UL)
                return ((double)bytes / 1024D).ToString("0.00") + " KB";
            return bytes + " B";
        }

        private void OnStatusChanged(object sender, CoordinatorStatus status)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<object, CoordinatorStatus>(OnStatusChanged), sender, status);
                return;
            }
            SetVisualState(status.State, status.Message);
        }

        private void SetVisualState(SessionState state, string message)
        {
            Color color;
            string headline;
            switch (state)
            {
                case SessionState.Active:
                    color = Color.FromArgb(25, 175, 92);
                    headline = "代理运行正常";
                    break;
                case SessionState.Watching:
                case SessionState.Injecting:
                    color = Color.FromArgb(224, 158, 28);
                    headline = state == SessionState.Injecting ? "正在注入" : "正在监听";
                    break;
                case SessionState.Degraded:
                case SessionState.Faulted:
                    color = Color.Firebrick;
                    headline = state == SessionState.Faulted ? "运行时错误" : "部分功能异常";
                    break;
                case SessionState.Stopping:
                    color = Color.FromArgb(78, 106, 132);
                    headline = "正在停止";
                    break;
                default:
                    color = Color.Gray;
                    headline = "待命";
                    break;
            }
            statusIndicator.BackColor = color;
            statusHeadline.Text = headline + " - " + message;
            footerState.Text = "状态：" + state;
        }

        private void OnTargetsChanged(object sender, EventArgs args)
        {
            RefreshTargets(null);
        }

        private void OnMessageLogged(object sender, LogMessageEventArgs args)
        {
            if (IsDisposed || logBox == null)
                return;
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action<object, LogMessageEventArgs>(OnMessageLogged), sender, args); }
                catch (InvalidOperationException) { }
                return;
            }

            if (logBox.TextLength > MaxUiLogCharacters)
            {
                int remove = logBox.TextLength - (MaxUiLogCharacters - 20000);
                int newline = logBox.Text.IndexOf(Environment.NewLine, remove, StringComparison.Ordinal);
                if (newline < 0)
                    newline = remove;
                logBox.Select(0, newline + Environment.NewLine.Length);
                logBox.SelectedText = string.Empty;
            }
            logBox.AppendText(args.Line + Environment.NewLine);
        }

        private void RunUiAction(string action, Action work)
        {
            try
            {
                work();
            }
            catch (Exception ex)
            {
                log.Append(action + " failed: " + ex.Message);
                SetVisualState(SessionState.Degraded, action + " failed");
                MessageBox.Show(this, ex.Message, action + "失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        internal void RunDropSmokeTest(string file)
        {
            TargetItem item = coordinator.AddTarget(file, null);
            string marker = "PASS|" + item.Name + "|" + item.Path + "|" + DateTime.Now.ToString("s");
            File.WriteAllText(Path.Combine(layout.DataDirectory, "ui-smoke.txt"), marker, new UTF8Encoding(false));
        }

        internal void ConfigureLaunchIntegrationTest(string file, string arguments, int durationMilliseconds)
        {
            Shown += delegate
            {
                RunUiAction("集成测试", delegate
                {
                    TargetItem target = coordinator.AddTarget(file, arguments);
                    RefreshTargets(target.Id);
                    coordinator.StartAndLaunch(new[] { target });
                    File.WriteAllText(
                        Path.Combine(layout.DataDirectory, "integration-started.txt"),
                        "STARTED|" + file + "|" + DateTime.Now.ToString("s"),
                        new UTF8Encoding(false));
                });

                Timer closeTimer = new Timer();
                closeTimer.Interval = Math.Max(5000, durationMilliseconds);
                closeTimer.Tick += delegate
                {
                    closeTimer.Stop();
                    closeTimer.Dispose();
                    File.WriteAllText(
                        Path.Combine(layout.DataDirectory, "integration-finished.txt"),
                        "FINISHED|" + file + "|" + DateTime.Now.ToString("s"),
                        new UTF8Encoding(false));
                    allowClose = true;
                    Close();
                };
                closeTimer.Start();
            };
        }

        internal void ConfigureCodexIntegrationTest(int durationMilliseconds)
        {
            Shown += delegate
            {
                RunUiAction("Codex 集成测试", delegate
                {
                    TargetItem target = coordinator.AddMicrosoftStoreCodex();
                    RefreshTargets(target.Id);
                    coordinator.InjectRunning(new[] { target });
                    File.WriteAllText(
                        Path.Combine(layout.DataDirectory, "codex-integration-started.txt"),
                        "STARTED|" + DateTime.Now.ToString("s"),
                        new UTF8Encoding(false));
                });

                Timer closeTimer = new Timer();
                closeTimer.Interval = Math.Max(5000, durationMilliseconds);
                closeTimer.Tick += delegate
                {
                    closeTimer.Stop();
                    closeTimer.Dispose();
                    File.WriteAllText(
                        Path.Combine(layout.DataDirectory, "codex-integration-finished.txt"),
                        "FINISHED|" + DateTime.Now.ToString("s"),
                        new UTF8Encoding(false));
                    allowClose = true;
                    Close();
                };
                closeTimer.Start();
            };
        }

        internal void ConfigureCodexLaunchIntegrationTest(int durationMilliseconds)
        {
            Shown += delegate
            {
                RunUiAction("Codex launch integration test", delegate
                {
                    TargetItem target = coordinator.AddMicrosoftStoreCodex();
                    RefreshTargets(target.Id);
                    coordinator.StartAndLaunch(new[] { target });
                    File.WriteAllText(
                        Path.Combine(layout.DataDirectory, "codex-launch-integration-started.txt"),
                        "STARTED|" + DateTime.Now.ToString("s"),
                        new UTF8Encoding(false));
                });

                Timer closeTimer = new Timer();
                closeTimer.Interval = Math.Max(5000, durationMilliseconds);
                closeTimer.Tick += delegate
                {
                    closeTimer.Stop();
                    closeTimer.Dispose();
                    File.WriteAllText(
                        Path.Combine(layout.DataDirectory, "codex-launch-integration-finished.txt"),
                        "FINISHED|" + DateTime.Now.ToString("s"),
                        new UTF8Encoding(false));
                    allowClose = true;
                    Close();
                };
                closeTimer.Start();
            };
        }

        internal void ConfigureCodexAutoStart()
        {
            Shown += delegate
            {
                RunUiAction("启动 Codex 监控", delegate
                {
                    TargetItem target = coordinator.AddMicrosoftStoreCodex();
                    RefreshTargets(target.Id);
                    coordinator.InjectRunning(new[] { target });
                });
            };
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !resourcesDisposed)
            {
                resourcesDisposed = true;
                FormClosing -= OnFormClosing;
                if (uiTimer != null)
                {
                    uiTimer.Stop();
                    uiTimer.Dispose();
                }
                if (coordinator != null)
                {
                    coordinator.StatusChanged -= OnStatusChanged;
                    coordinator.TargetsChanged -= OnTargetsChanged;
                    coordinator.Dispose();
                }
                if (addMenu != null)
                    addMenu.Dispose();
                if (trayIcon != null)
                {
                    trayIcon.Visible = false;
                    trayIcon.Dispose();
                }
                if (trayMenu != null)
                    trayMenu.Dispose();
                if (toolTips != null)
                    toolTips.Dispose();
                if (log != null)
                    log.MessageLogged -= OnMessageLogged;
            }
            base.Dispose(disposing);
        }
    }
}
