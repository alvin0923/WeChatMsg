using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace WeChatArchive
{
    internal sealed class ArchiveCatalog
    {
        private static readonly Regex ShardName = new Regex(@"^(biz_)?message_[0-9]+\.db$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly Regex TableName = new Regex(@"^Msg_[0-9a-f]{32}$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private readonly Dictionary<string, string> displayNames = new Dictionary<string, string>(StringComparer.Ordinal);
        private readonly List<Shard> shards = new List<Shard>();
        public List<Conversation> Conversations { get; private set; }
        public bool HasContactNames { get; private set; }
        public int ShardCount { get { return shards.Count; } }
        public long RecordCount { get { return Conversations.Sum(chat => chat.Count); } }

        private ArchiveCatalog() { }

        public static ArchiveCatalog Open(string selected)
        {
            string directory = FindMessageDirectory(selected);
            var paths = MessagePaths(directory);

            var catalog = new ArchiveCatalog();
            var ids = new HashSet<string>(StringComparer.Ordinal);
            catalog.ReadContacts(LocateMetadata(directory, "contact"), ids);
            ReadSessions(LocateMetadata(directory, "session"), ids);
            var groups = new Dictionary<string, Conversation>(StringComparer.OrdinalIgnoreCase);

            foreach (var path in paths)
            {
                var shard = new Shard { Path = path, Stamp = FileStamp(path), Index = catalog.shards.Count };
                catalog.shards.Add(shard);
                using (var db = new ArchiveDb(path))
                {
                    var nameColumns = db.Columns("Name2Id");
                    if (nameColumns.Contains("user_name"))
                    {
                        using (var names = db.Query("SELECT rowid, user_name FROM Name2Id"))
                        {
                            while (names.Next())
                            {
                                string id = names.Text(1);
                                if (string.IsNullOrEmpty(id))
                                    continue;
                                shard.Names[names.Int64(0)] = id;
                                ids.Add(id);
                            }
                        }
                    }

                    using (var tables = db.Query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"))
                    {
                        while (tables.Next())
                        {
                            string table = tables.Text(0);
                            if (TableName.IsMatch(table))
                                AddTable(groups, shard, db, table);
                        }
                    }
                }
            }

            var byHash = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            using (var md5 = MD5.Create())
            {
                foreach (string id in ids)
                {
                    var hash = BitConverter.ToString(md5.ComputeHash(Encoding.UTF8.GetBytes(id))).Replace("-", "");
                    if (!byHash.ContainsKey(hash))
                        byHash.Add(hash, id);
                }
            }

            foreach (var chat in groups.Values)
            {
                string id;
                chat.Id = byHash.TryGetValue(chat.Table.Substring(4), out id) ? id : chat.Table;
                chat.Title = catalog.DisplayName(chat.Id);
            }
            catalog.Conversations = groups.Values.OrderByDescending(chat => chat.Newest)
                .ThenBy(chat => chat.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
            if (catalog.Conversations.Count == 0)
                throw new InvalidDataException("消息分片可读，但没有找到有记录的微信会话表。");
            catalog.CheckSource();
            return catalog;
        }

        internal static string[] MessagePaths(string directory)
        {
            var paths = Directory.EnumerateFiles(directory, "*.db")
                .Where(path => ShardName.IsMatch(Path.GetFileName(path)))
                .OrderBy(path => path, StringComparer.OrdinalIgnoreCase).ToArray();
            if (paths.Length == 0)
                throw new InvalidDataException("选定目录没有微信 4.x 的消息分片。请选择单个账号的可读快照文件夹。");

            int protectedFiles = paths.Count(path => !ArchiveDb.HasSqliteHeader(path));
            if (protectedFiles > 0)
                throw new InvalidDataException(string.Format(
                    "发现 {0} 个消息分片，其中 {1} 个不能作为普通 SQLite 读取。当前入口需要可读取的微信数据库快照。",
                    paths.Length, protectedFiles));

            return paths;
        }

        internal static string FindMessageDirectory(string selected)
        {
            string root = Path.GetFullPath(selected);
            if (!Directory.Exists(root))
                throw new DirectoryNotFoundException("找不到所选数据库快照目录。");
            return new[] { Path.Combine(root, "db_storage", "message"), Path.Combine(root, "message"), root }
                .First(Directory.Exists);
        }

        internal static string LocateMetadata(string directory, string database)
        {
            string parent = Path.GetDirectoryName(directory.TrimEnd(Path.DirectorySeparatorChar));
            string name = database + ".db";
            var candidates = new List<string> { Path.Combine(directory, name) };
            if (parent != null)
                candidates.Add(Path.Combine(parent, database, name));
            return candidates.FirstOrDefault(path => File.Exists(path) && ArchiveDb.HasSqliteHeader(path));
        }

        private void ReadContacts(string path, HashSet<string> ids)
        {
            if (path == null)
                return;
            using (var db = new ArchiveDb(path))
            {
                var columns = db.Columns("contact");
                if (!columns.Contains("username"))
                    return;
                using (var rows = db.Query("SELECT username, " + Optional(columns, "remark") + ", " +
                    Optional(columns, "nick_name") + " FROM contact"))
                {
                    while (rows.Next())
                    {
                        string id = rows.Text(0);
                        if (string.IsNullOrEmpty(id))
                            continue;
                        ids.Add(id);
                        var name = new[] { rows.Text(1), rows.Text(2) }.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
                        if (name != null)
                            displayNames[id] = name;
                    }
                }
            }
            HasContactNames = displayNames.Count > 0;
        }

        private static void ReadSessions(string path, HashSet<string> ids)
        {
            if (path == null)
                return;
            using (var db = new ArchiveDb(path))
            {
                if (!db.Columns("SessionTable").Contains("username"))
                    return;
                using (var rows = db.Query("SELECT username FROM SessionTable"))
                    while (rows.Next())
                    {
                        string id = rows.Text(0);
                        if (!string.IsNullOrEmpty(id))
                            ids.Add(id);
                    }
            }
        }

        private static void AddTable(Dictionary<string, Conversation> groups, Shard shard, ArchiveDb db, string table)
        {
            var columns = db.Columns(table);
            if (!columns.Contains("local_id") || !columns.Contains("create_time")
                || !(columns.Contains("message_content") || columns.Contains("compress_content")))
                throw new InvalidDataException("检测到一个未知的微信消息表结构，已停止读取以免遗漏记录。");
            string quoted = ArchiveDb.Quote(table);
            using (var stats = db.Query("SELECT count(*), min(create_time), max(create_time) FROM " + quoted))
            {
                if (!stats.Next() || stats.Int64(0) == 0)
                    return;
                Conversation chat;
                if (!groups.TryGetValue(table, out chat))
                {
                    chat = new Conversation { Table = table, Oldest = long.MaxValue };
                    groups.Add(table, chat);
                }
                chat.Count += stats.Int64(0);
                chat.Oldest = Math.Min(chat.Oldest, stats.Int64(1));
                chat.Newest = Math.Max(chat.Newest, stats.Int64(2));
                chat.Parts.Add(new MessagePart(shard, quoted, columns));
            }
        }

        private string DisplayName(string id)
        {
            if (id == null)
                return null;
            string name;
            return displayNames.TryGetValue(id, out name) ? name : id;
        }

        private static string Optional(HashSet<string> columns, string column, string fallback = "NULL")
        {
            return columns.Contains(column) ? ArchiveDb.Quote(column) : fallback;
        }

        internal static string FileStamp(string path)
        {
            return Attributes(path) + "/" + Attributes(path + "-wal");
        }

        private static string Attributes(string path)
        {
            var file = new FileInfo(path);
            return file.Exists ? file.Length + ":" + file.LastWriteTimeUtc.Ticks : "-";
        }

        public void CheckSource()
        {
            foreach (var shard in shards)
                if (shard.Stamp != FileStamp(shard.Path))
                    throw new InvalidDataException("源数据库已变化，请重新打开稳定的快照再读取或导出。");
        }

        public IEnumerable<ArchiveMessage> Read(Conversation chat, bool newestFirst)
        {
            var cursors = new List<Cursor>();
            try
            {
                foreach (var part in chat.Parts)
                {
                    var cursor = new Cursor(part, newestFirst);
                    cursors.Add(cursor);
                    cursor.Next();
                }

                while (true)
                {
                    Cursor next = null;
                    foreach (var cursor in cursors.Where(item => item.HasRow))
                        if (next == null || Earlier(cursor, next, newestFirst))
                            next = cursor;
                    if (next == null)
                        yield break;
                    var message = next.Message(chat, DisplayName);
                    next.Next();
                    yield return message;
                }
            }
            finally
            {
                foreach (var cursor in cursors)
                    cursor.Dispose();
            }
        }

        private static bool Earlier(Cursor left, Cursor right, bool newestFirst)
        {
            int order = left.Rows.Int64(0).CompareTo(right.Rows.Int64(0));
            if (order == 0)
                order = left.Rows.Int64(1).CompareTo(right.Rows.Int64(1));
            if (order == 0)
                order = left.Rows.Int64(2).CompareTo(right.Rows.Int64(2));
            if (order == 0)
                order = left.Shard.Index.CompareTo(right.Shard.Index);
            return newestFirst ? order > 0 : order < 0;
        }

        public long ExportTo(TextWriter output)
        {
            var serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            long count = 0;
            foreach (var message in ReadAll())
            {
                output.WriteLine(serializer.Serialize(message));
                count++;
            }
            return count;
        }

        public IEnumerable<ArchiveMessage> ReadAll()
        {
            CheckSource();
            long count = 0;
            foreach (var chat in Conversations)
            {
                foreach (var message in Read(chat, false))
                {
                    count++;
                    yield return message;
                }
            }
            CheckSource();
            if (count != RecordCount)
                throw new InvalidDataException("导出行数与扫描结果不同，未生成最终文件。");
        }

        internal sealed class Conversation
        {
            public string Table;
            public string Id;
            public string Title;
            public long Count;
            public long Oldest;
            public long Newest;
            public readonly List<MessagePart> Parts = new List<MessagePart>();
        }

        internal sealed class Shard
        {
            public string Path;
            public string Stamp;
            public int Index;
            public readonly Dictionary<long, string> Names = new Dictionary<long, string>();
        }

        internal sealed class MessagePart
        {
            private readonly string quoted;
            private readonly HashSet<string> columns;
            public readonly Shard Shard;

            public MessagePart(Shard shard, string quoted, HashSet<string> columns)
            {
                Shard = shard;
                this.quoted = quoted;
                this.columns = columns;
            }

            public string Select(bool newestFirst)
            {
                string sort = newestFirst ? " DESC" : " ASC";
                string order = "COALESCE(" + Optional(columns, "sort_seq") + ", local_id) AS entry_order";
                return string.Join(", ", new[] { "SELECT COALESCE(create_time, 0)", order, "local_id",
                    Optional(columns, "server_id"), Optional(columns, "local_type"), Optional(columns, "real_sender_id"),
                    Optional(columns, "message_content"), Optional(columns, "compress_content") })
                    + " FROM " + quoted + " ORDER BY 1" + sort + ", 2" + sort + ", 3" + sort;
            }
        }

        private sealed class Cursor : IDisposable
        {
            private readonly ArchiveDb db;
            public readonly ArchiveDb.DbRows Rows;
            public readonly Shard Shard;
            public bool HasRow { get; private set; }

            public Cursor(MessagePart part, bool newestFirst)
            {
                Shard = part.Shard;
                db = new ArchiveDb(Shard.Path);
                try { Rows = db.Query(part.Select(newestFirst)); }
                catch { db.Dispose(); throw; }
            }

            public void Next() { HasRow = Rows.Next(); }

            public ArchiveMessage Message(Conversation chat, Func<string, string> name)
            {
                string sender;
                Shard.Names.TryGetValue(Rows.Int64(5), out sender);
                var message = new ArchiveMessage {
                    conversationId = chat.Id,
                    conversation = chat.Title,
                    localId = Rows.Int64(2).ToString(CultureInfo.InvariantCulture),
                    serverId = Rows.Text(3),
                    messageType = Rows.Text(4),
                    time = ArchiveMessage.FormatTime(Rows.Int64(0)),
                    timestamp = Rows.Int64(0),
                    senderId = sender,
                    sender = name(sender),
                    sourceShard = Path.GetFileName(Shard.Path),
                    sourceTable = chat.Table
                };
                message.SetContent(Rows.Bytes(6), Rows.Bytes(7));
                message.rich = ArchiveRichContent.Parse(message.content, message.messageType);
                return message;
            }

            public void Dispose()
            {
                Rows.Dispose();
                db.Dispose();
            }
        }
    }

    internal sealed class ArchiveMessage
    {
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);
        public string conversationId { get; set; }
        public string conversation { get; set; }
        public string localId { get; set; }
        public string serverId { get; set; }
        public string messageType { get; set; }
        public long timestamp { get; set; }
        public string time { get; set; }
        public string senderId { get; set; }
        public string sender { get; set; }
        public string sourceShard { get; set; }
        public string sourceTable { get; set; }
        public string content { get; set; }
        public string contentEncoding { get; set; }
        public string rawContent { get; set; }
        public string rawCompressedContent { get; set; }
        public ArchiveRichContent rich { get; set; }

        public string PreviewText()
        {
            return rich != null ? rich.Preview() : content;
        }

        public void SetContent(byte[] main, byte[] compressed)
        {
            if (compressed != null && compressed.Length > 0)
                rawCompressedContent = Convert.ToBase64String(compressed);
            if (main == null || main.Length == 0)
            {
                contentEncoding = rawCompressedContent == null ? "empty" : "base64";
                return;
            }
            bool zstd = main.Length >= 4 && main[0] == 0x28 && main[1] == 0xb5
                && main[2] == 0x2f && main[3] == 0xfd;
            if (!zstd && Array.IndexOf(main, (byte)0) < 0)
            {
                try
                {
                    content = StrictUtf8.GetString(main);
                    contentEncoding = "utf-8";
                    return;
                }
                catch (DecoderFallbackException) { }
            }
            rawContent = Convert.ToBase64String(main);
            contentEncoding = zstd ? "zstd+base64" : "base64";
        }

        public static string FormatTime(long value)
        {
            if (value <= 0)
                return null;
            try
            {
                var stamp = value > 100000000000L ? DateTimeOffset.FromUnixTimeMilliseconds(value)
                    : DateTimeOffset.FromUnixTimeSeconds(value);
                return stamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture);
            }
            catch (ArgumentOutOfRangeException) { return null; }
        }
    }
}
