using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace WeChatArchive
{
    internal static class ArchiveSnapshot
    {
        public static void Create(string selected, string output)
        {
            string source = ArchiveCatalog.FindMessageDirectory(selected);
            var shards = ArchiveCatalog.MessagePaths(source);
            var metadata = new[] { "contact", "session" }
                .Select(kind => new { Kind = kind, Path = ArchiveCatalog.LocateMetadata(source, kind) })
                .Where(item => item.Path != null).ToArray();
            var stamps = shards.Concat(metadata.Select(item => item.Path))
                .ToDictionary(path => path, ArchiveCatalog.FileStamp, StringComparer.OrdinalIgnoreCase);

            string destination = Path.GetFullPath(output);
            if (destination == Path.GetPathRoot(destination))
                throw new IOException("请选择一个新的快照目录名。");
            destination = destination.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string parent = Path.GetDirectoryName(destination);
            if (parent == null || !Directory.Exists(parent))
                throw new DirectoryNotFoundException("快照目标的上一级目录必须存在。");
            if (Directory.Exists(destination) || File.Exists(destination))
                throw new IOException("快照目标已存在。请选择一个新的目录名。");

            string staging = Path.Combine(parent, ".wechat-snapshot-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(staging);
            try
            {
                string messages = Directory.CreateDirectory(Path.Combine(staging, "message")).FullName;
                foreach (string shard in shards)
                    ArchiveDb.CopyReadable(shard, Path.Combine(messages, Path.GetFileName(shard)));

                foreach (var item in metadata)
                {
                    string folder = Directory.CreateDirectory(Path.Combine(staging, item.Kind)).FullName;
                    ArchiveDb.CopyReadable(item.Path, Path.Combine(folder, Path.GetFileName(item.Path)));
                }

                VerifySource(source, shards, stamps);
                ArchiveCatalog.Open(staging);
                VerifySource(source, shards, stamps);
                Directory.Move(staging, destination);
            }
            finally
            {
                if (Directory.Exists(staging) && string.Equals(Path.GetDirectoryName(staging), parent,
                    StringComparison.OrdinalIgnoreCase))
                    Directory.Delete(staging, true);
            }
        }

        private static void VerifySource(string source, string[] shards,
            Dictionary<string, string> stamps)
        {
            if (!shards.SequenceEqual(ArchiveCatalog.MessagePaths(source), StringComparer.OrdinalIgnoreCase)
                || stamps.Any(file => ArchiveCatalog.FileStamp(file.Key) != file.Value))
                throw new IOException("生成快照期间源数据库有变化，未发布快照。请在数据稳定后重试。");
        }
    }
}
