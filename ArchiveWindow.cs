using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace WeChatArchive
{
    internal sealed class ArchiveWindow : Form
    {
        private const int PageSize = 200;
        private readonly Button open = new Button { Text = "打开数据库快照…" };
        private readonly Button create = new Button { Text = "创建可读快照…" };
        private readonly Button discovery = new Button { Text = "检查微信目录" };
        private readonly Button export = new Button { Text = "导出全部会话…" };
        private readonly Button previous = new Button { Text = "更新消息" };
        private readonly Button next = new Button { Text = "更早消息" };
        private readonly Label status = new Label();
        private readonly Label summary = new Label();
        private readonly Label pageLabel = new Label();
        private readonly ListBox conversations = new ListBox();
        private readonly TextBox search = new TextBox();
        private readonly DataGridView messages = new DataGridView();
        private readonly TextBox details = new TextBox();
        private ArchiveCatalog catalog;
        private ArchiveCatalog.Conversation selected;
        private int offset;
        private bool filtering;
        private bool busy;

        public ArchiveWindow()
        {
            Text = "微信历史档案";
            Font = new Font("Microsoft YaHei UI", 10);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(1020, 690);
            MinimumSize = new Size(820, 480);
            BackColor = Color.FromArgb(243, 246, 250);

            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(16), ColumnCount = 1, RowCount = 4 };
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Controls.Add(layout);

            var toolbar = Toolbar();
            Configure(open);
            Configure(create);
            Configure(discovery);
            Configure(export);
            open.BackColor = Color.FromArgb(28, 63, 105);
            open.ForeColor = Color.White;
            open.FlatAppearance.BorderSize = 0;
            toolbar.Controls.AddRange(new Control[] { discovery, open, create, export });
            layout.Controls.Add(toolbar, 0, 0);

            summary.AutoSize = true;
            summary.Margin = new Padding(0, 4, 0, 12);
            summary.Text = "打开一个账号的可读微信 4.x 数据库快照。";
            layout.Controls.Add(summary, 0, 1);

            var panes = new SplitContainer { Dock = DockStyle.Fill, Margin = new Padding(0), Width = 980, SplitterDistance = 265 };
            panes.Panel1MinSize = 180;
            panes.Panel2MinSize = 420;
            layout.Controls.Add(panes, 0, 2);

            var sidebar = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
            sidebar.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            sidebar.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            sidebar.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            sidebar.Controls.Add(new Label { AutoSize = true, Text = "搜索会话", Margin = new Padding(0, 0, 0, 5) }, 0, 0);
            search.Dock = DockStyle.Fill;
            search.Margin = new Padding(0, 0, 6, 8);
            search.AccessibleName = "搜索会话名称或编号";
            sidebar.Controls.Add(search, 0, 1);
            conversations.Dock = DockStyle.Fill;
            conversations.Margin = new Padding(0, 0, 6, 0);
            conversations.DisplayMember = "Label";
            conversations.IntegralHeight = false;
            conversations.HorizontalScrollbar = true;
            sidebar.Controls.Add(conversations, 0, 2);
            panes.Panel1.Controls.Add(sidebar);

            var content = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            content.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            content.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
            var paging = Toolbar();
            Configure(previous);
            Configure(next);
            pageLabel.AutoSize = true;
            pageLabel.Margin = new Padding(8, 8, 0, 0);
            paging.Controls.AddRange(new Control[] { previous, next, pageLabel });
            content.Controls.Add(paging, 0, 0);

            messages.Dock = DockStyle.Fill;
            messages.Margin = new Padding(0, 4, 0, 4);
            messages.ReadOnly = true;
            messages.MultiSelect = false;
            messages.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            messages.AllowUserToAddRows = false;
            messages.AllowUserToDeleteRows = false;
            messages.AllowUserToResizeRows = false;
            messages.RowHeadersVisible = false;
            messages.BackgroundColor = Color.White;
            messages.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "时间", Width = 190, SortMode = DataGridViewColumnSortMode.NotSortable });
            messages.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "发送者", Width = 145, SortMode = DataGridViewColumnSortMode.NotSortable });
            messages.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "消息", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, SortMode = DataGridViewColumnSortMode.NotSortable });
            content.Controls.Add(messages, 0, 1);

            details.Dock = DockStyle.Fill;
            details.Margin = new Padding(0, 4, 0, 0);
            details.Multiline = true;
            details.ReadOnly = true;
            details.ScrollBars = ScrollBars.Vertical;
            details.AccessibleName = "所选消息正文";
            content.Controls.Add(details, 0, 2);
            panes.Panel2.Controls.Add(content);

            status.Dock = DockStyle.Fill;
            status.Height = 42;
            status.Margin = new Padding(0, 8, 0, 0);
            status.Text = "选择单个账号目录、db_storage 或包含 message 分片的目录。";
            layout.Controls.Add(status, 0, 3);

            open.Click += async (sender, args) => await ChooseFolder();
            create.Click += async (sender, args) => await CreateSnapshot();
            discovery.Click += async (sender, args) => await ShowDiscovery();
            export.Click += async (sender, args) => await SaveAll();
            search.TextChanged += async (sender, args) => {
                RebuildList();
                await ShowSelection();
            };
            conversations.SelectedIndexChanged += async (sender, args) => {
                if (!filtering)
                    await ShowSelection();
            };
            previous.Click += async (sender, args) => await LoadPage(offset - PageSize);
            next.Click += async (sender, args) => await LoadPage(offset + PageSize);
            messages.SelectionChanged += (sender, args) => ShowMessage();
            UpdateButtons();
        }

        private static FlowLayoutPanel Toolbar()
        {
            return new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = new Padding(0) };
        }

        private static void Configure(Button button)
        {
            button.AutoSize = true;
            button.FlatStyle = FlatStyle.Flat;
            button.Padding = new Padding(7, 4, 7, 4);
            button.Margin = new Padding(0, 0, 8, 4);
        }

        private async Task ChooseFolder()
        {
            string path = ChooseDirectory("选择单个微信 4.x 账号的可读数据库快照");
            if (path != null)
                await OpenFolder(path);
        }

        private string ChooseDirectory(string description)
        {
            using (var dialog = new FolderBrowserDialog {
                Description = description, ShowNewFolderButton = false,
                SelectedPath = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
            })
                return dialog.ShowDialog(this) == DialogResult.OK ? dialog.SelectedPath : null;
        }

        private async Task ShowDiscovery()
        {
            await Run("正在检查微信运行状态和常见目录…", async () => {
                var result = await Task.Run(() => new {
                    processes = ArchiveDiscovery.RunningCount(),
                    folders = ArchiveDiscovery.DefaultDirectories()
                });
                if (IsDisposed)
                    return;
                var folders = result.folders.Length == 0
                    ? "常见位置未找到微信目录。可在微信设置的存储位置中查看自定义目录。"
                    : string.Join("\n", result.folders);
                MessageBox.Show(this, "运行中的微信进程数  " + result.processes + "\n\n" + folders,
                    "微信运行状态和目录", MessageBoxButtons.OK, MessageBoxIcon.Information);
                status.Text = "已完成目录检查。";
            });
        }

        private async Task CreateSnapshot()
        {
            string path = ChooseDirectory("选择已有的可读 SQLite 数据目录");
            if (path == null)
                return;
            string parent = ChooseDirectory("选择保存新快照的上一级目录");
            if (parent == null)
                return;
            string name = "WeChatSnapshot-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
            string target = Path.Combine(parent, name);
            bool created = await Run("正在创建快照…", () => Task.Run(() => ArchiveSnapshot.Create(path, target)));
            if (created && !IsDisposed)
                await OpenFolder(target);
        }

        private async Task OpenFolder(string path)
        {
            bool opened = await Run("正在扫描会话和消息分片…", async () => {
                var loaded = await Task.Run(() => ArchiveCatalog.Open(path));
                if (IsDisposed)
                    return;
                catalog = loaded;
                summary.Text = string.Format("{0:N0} 个会话 · {1:N0} 条消息记录 · {2} 个分片",
                    catalog.Conversations.Count, catalog.RecordCount, catalog.ShardCount);
                status.Text = catalog.HasContactNames ? "已打开快照。"
                    : "已打开快照。联系人备注和昵称不可用时显示会话编号。";
                RebuildList();
            });
            if (opened && !IsDisposed)
                await ShowSelection();
        }

        private void RebuildList()
        {
            if (catalog == null)
                return;
            filtering = true;
            conversations.BeginUpdate();
            try
            {
                var term = search.Text.Trim();
                var items = catalog.Conversations.Where(chat => chat.Title.IndexOf(term, StringComparison.CurrentCultureIgnoreCase) >= 0
                    || chat.Id.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0)
                    .Select(chat => (object)new ChatListItem(chat)).ToArray();
                conversations.Items.Clear();
                conversations.Items.AddRange(items);
                if (items.Length > 0)
                    conversations.SelectedIndex = 0;
            }
            finally
            {
                conversations.EndUpdate();
                filtering = false;
            }
        }

        private async Task ShowSelection()
        {
            var item = conversations.SelectedItem as ChatListItem;
            selected = item == null ? null : item.Chat;
            offset = 0;
            messages.Rows.Clear();
            pageLabel.Text = selected == null ? "无匹配会话" : "";
            UpdateButtons();
            if (selected != null)
                await LoadPage(0);
        }

        private async Task LoadPage(int start)
        {
            var chat = selected;
            var current = catalog;
            if (chat == null || start < 0 || start >= chat.Count)
                return;
            await Run("正在读取消息…", async () => {
                var page = await Task.Run(() => {
                    current.CheckSource();
                    var rows = current.Read(chat, true).Skip(start).Take(PageSize).ToArray();
                    current.CheckSource();
                    return rows;
                });
                if (IsDisposed)
                    return;
                offset = start;
                messages.Rows.Clear();
                foreach (var row in page)
                {
                    string body = row.PreviewText() ?? (row.rawContent != null || row.rawCompressedContent != null
                        ? "〔保留了原始二进制内容〕" : "〔该条记录无文本正文〕");
                    string preview = body.Replace('\r', ' ').Replace('\n', ' ');
                    if (preview.Length > 300)
                        preview = preview.Substring(0, 300) + "…";
                    int index = messages.Rows.Add(row.time ?? "", row.sender ?? "", preview);
                    messages.Rows[index].Tag = body;
                }
                ShowMessage();
                pageLabel.Text = string.Format("{0:N0}–{1:N0} / {2:N0}", start + 1, start + page.Length, chat.Count);
                status.Text = string.Format("快照内时间范围  {0} 至 {1}。",
                    ArchiveMessage.FormatTime(chat.Oldest) ?? "未知", ArchiveMessage.FormatTime(chat.Newest) ?? "未知");
            });
        }

        private void ShowMessage()
        {
            var row = messages.CurrentRow;
            details.Text = row == null ? "" : row.Tag as string ?? "";
        }

        private async Task SaveAll()
        {
            var current = catalog;
            if (current == null)
                return;
            string path;
            using (var dialog = new SaveFileDialog {
                Filter = "JSON Lines (*.jsonl)|*.jsonl|CSV 表格 (*.csv)|*.csv|HTML 网页 (*.html)|*.html",
                FileName = "wechat-archive-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"),
                OverwritePrompt = true
            })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                path = dialog.FileName;
            }
            await Run("正在导出全部会话…", async () => {
                long count = await Task.Run(() => WriteExport(current, path));
                if (!IsDisposed)
                    status.Text = string.Format("已导出 {0:N0} 个会话、{1:N0} 条记录。", current.Conversations.Count, count);
            });
        }

        internal static long WriteExport(ArchiveCatalog current, string destination)
        {
            return ArchiveExport.Write(current, destination);
        }

        private async Task<bool> Run(string description, Func<Task> operation)
        {
            if (busy)
                return false;
            busy = true;
            UpdateButtons();
            status.Text = description;
            try
            {
                await operation();
                return true;
            }
            catch (Exception exception)
            {
                if (!IsDisposed)
                    status.Text = exception is IOException || exception is InvalidDataException || exception is UnauthorizedAccessException
                        ? exception.Message : "打开或导出失败（" + exception.GetType().Name + "）。";
                return false;
            }
            finally
            {
                busy = false;
                if (!IsDisposed)
                    UpdateButtons();
            }
        }

        private void UpdateButtons()
        {
            open.Enabled = !busy;
            create.Enabled = !busy;
            discovery.Enabled = !busy;
            export.Enabled = !busy && catalog != null;
            search.Enabled = !busy && catalog != null;
            conversations.Enabled = !busy && catalog != null;
            previous.Enabled = !busy && offset > 0;
            next.Enabled = !busy && selected != null && (long)offset + PageSize < selected.Count
                && offset <= int.MaxValue - PageSize;
        }

        private sealed class ChatListItem
        {
            public ArchiveCatalog.Conversation Chat { get; private set; }
            public string Label { get { return string.Format("{0}  ({1:N0})", Chat.Title, Chat.Count); } }
            public ChatListItem(ArchiveCatalog.Conversation chat) { Chat = chat; }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new ArchiveWindow());
        }
    }
}
