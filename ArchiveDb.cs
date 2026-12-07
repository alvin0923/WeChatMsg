using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WeChatArchive
{
    internal sealed class ArchiveDb : IDisposable
    {
        private const string Library = "winsqlite3.dll";
        private IntPtr handle;

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_open_v2(byte[] filename, out IntPtr db, int flags, IntPtr vfs);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_close_v2(IntPtr db);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int length, out IntPtr statement, IntPtr tail);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_errmsg16(IntPtr db);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_backup_init(IntPtr destination, byte[] destinationName,
            IntPtr source, byte[] sourceName);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_backup_step(IntPtr backup, int pages);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_backup_remaining(IntPtr backup);
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_backup_finish(IntPtr backup);

        public ArchiveDb(string path) : this(path, "?mode=ro&immutable=1", 0x01) { }

        private ArchiveDb(string path, string options, int mode)
        {
            var source = new Uri(Path.GetFullPath(path)).AbsoluteUri + options;
            int result = sqlite3_open_v2(Encoding.UTF8.GetBytes(source + "\0"), out handle, mode | 0x40, IntPtr.Zero);
            if (result != 0)
            {
                var exception = Error();
                Dispose();
                throw exception;
            }
        }

        public static void CopyReadable(string sourcePath, string destinationPath)
        {
            if (!HasSqliteHeader(sourcePath))
                throw new InvalidDataException("备份源必须是可用普通 SQLite 打开的数据库。");

            using (var source = new ArchiveDb(sourcePath, "?mode=ro", 0x01))
            using (var destination = new ArchiveDb(destinationPath, "?mode=rwc", 0x06))
            {
                var main = Encoding.UTF8.GetBytes("main\0");
                IntPtr backup = sqlite3_backup_init(destination.handle, main, source.handle, main);
                if (backup == IntPtr.Zero)
                    throw destination.Error();

                int finish;
                try
                {
                    int fewestPagesRemaining = int.MaxValue;
                    var withoutProgress = Stopwatch.StartNew();
                    while (true)
                    {
                        int step = sqlite3_backup_step(backup, 128);
                        if (step == 101)
                            break;
                        if (step == 0)
                        {
                            int remaining = sqlite3_backup_remaining(backup);
                            if (remaining < fewestPagesRemaining)
                            {
                                fewestPagesRemaining = remaining;
                                withoutProgress.Restart();
                            }
                        }
                        else if (step == 5 || step == 6)
                            Thread.Sleep(100);
                        else
                            throw destination.Error();
                        if (withoutProgress.ElapsedMilliseconds >= 3500)
                            throw new IOException("SQLite 正忙或持续变化，快照已取消。请在数据稳定后重试。");
                    }
                }
                finally
                {
                    finish = sqlite3_backup_finish(backup);
                }
                if (finish != 0)
                    throw destination.Error();
            }
        }

        public static bool HasSqliteHeader(string path)
        {
            var prefix = new byte[16];
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                return file.Read(prefix, 0, prefix.Length) == prefix.Length
                    && Encoding.ASCII.GetString(prefix) == "SQLite format 3\0";
        }

        public DbRows Query(string sql)
        {
            IntPtr statement;
            int result = sqlite3_prepare_v2(handle, Encoding.UTF8.GetBytes(sql + "\0"),
                -1, out statement, IntPtr.Zero);
            if (result != 0)
                throw Error();
            return new DbRows(this, statement);
        }

        public HashSet<string> Columns(string table)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var rows = Query("PRAGMA table_info(" + Quote(table) + ")"))
                while (rows.Next())
                    names.Add(rows.Text(1));
            return names;
        }

        public static string Quote(string identifier)
        {
            return "\"" + identifier.Replace("\"", "\"\"") + "\"";
        }

        private InvalidDataException Error()
        {
            var detail = handle == IntPtr.Zero ? "" : Marshal.PtrToStringUni(sqlite3_errmsg16(handle));
            return new InvalidDataException("SQLite 读取失败。 " + detail);
        }

        public void Dispose()
        {
            if (handle == IntPtr.Zero)
                return;
            sqlite3_close_v2(handle);
            handle = IntPtr.Zero;
        }

        internal sealed class DbRows : IDisposable
        {
            private readonly ArchiveDb db;
            private IntPtr statement;

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            private static extern int sqlite3_step(IntPtr statement);
            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            private static extern int sqlite3_finalize(IntPtr statement);
            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            private static extern int sqlite3_column_type(IntPtr statement, int index);
            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            private static extern long sqlite3_column_int64(IntPtr statement, int index);
            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            private static extern IntPtr sqlite3_column_text(IntPtr statement, int index);
            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            private static extern IntPtr sqlite3_column_blob(IntPtr statement, int index);
            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            private static extern int sqlite3_column_bytes(IntPtr statement, int index);

            public DbRows(ArchiveDb db, IntPtr statement)
            {
                this.db = db;
                this.statement = statement;
            }

            public bool Next()
            {
                int result = sqlite3_step(statement);
                if (result == 100)
                    return true;
                if (result == 101)
                    return false;
                throw db.Error();
            }

            public long Int64(int index)
            {
                return sqlite3_column_int64(statement, index);
            }

            public string Text(int index)
            {
                var data = sqlite3_column_text(statement, index);
                return data == IntPtr.Zero ? null : Encoding.UTF8.GetString(Copy(data, index));
            }

            public byte[] Bytes(int index)
            {
                if (sqlite3_column_type(statement, index) == 5)
                    return null;
                return Copy(sqlite3_column_blob(statement, index), index);
            }

            private byte[] Copy(IntPtr data, int index)
            {
                int length = sqlite3_column_bytes(statement, index);
                var buffer = new byte[length];
                if (length > 0)
                    Marshal.Copy(data, buffer, 0, length);
                return buffer;
            }

            public void Dispose()
            {
                if (statement != IntPtr.Zero)
                    sqlite3_finalize(statement);
                statement = IntPtr.Zero;
            }
        }
    }
}
