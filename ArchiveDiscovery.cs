using System;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace WeChatArchive
{
    internal static class ArchiveDiscovery
    {
        public static int RunningCount()
        {
            var processes = Process.GetProcessesByName("Weixin").Concat(Process.GetProcessesByName("WeChat")).ToArray();
            foreach (var process in processes)
                process.Dispose();
            return processes.Length;
        }

        public static string[] DefaultDirectories()
        {
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return new[] { docs, home }.Where(folder => !string.IsNullOrEmpty(folder))
                .SelectMany(folder => new[] { Path.Combine(folder, "xwechat_files"), Path.Combine(folder, "WeChat Files") })
                .Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists).ToArray();
        }
    }
}
