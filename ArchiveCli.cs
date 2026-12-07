using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;

namespace WeChatArchive
{
    internal static class ArchiveCli
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

        private static int Main(string[] args)
        {
            Console.OutputEncoding = new UTF8Encoding(false);
            string command = args.Length == 0 ? "" : args[0];
            try
            {
                switch (command)
                {
                    case "doctor":
                        if (args.Length != 1)
                            return Usage();
                        return Print(new {
                            ok = true,
                            processCount = ArchiveDiscovery.RunningCount(),
                            existingDefaultDirectories = ArchiveDiscovery.DefaultDirectories()
                        });
                    case "inspect":
                        if (args.Length != 2)
                            return Usage();
                        var catalog = ArchiveCatalog.Open(args[1]);
                        return Print(new {
                            ok = true,
                            conversations = catalog.Conversations.Count,
                            records = catalog.RecordCount,
                            shards = catalog.ShardCount,
                            earliestTime = ArchiveMessage.FormatTime(catalog.Conversations
                                .Where(chat => chat.Oldest > 0).Select(chat => chat.Oldest).DefaultIfEmpty(0).Min()),
                            latestTime = ArchiveMessage.FormatTime(catalog.Conversations.Max(chat => chat.Newest))
                        });
                    case "snapshot":
                        if (args.Length != 3)
                            return Usage();
                        ArchiveSnapshot.Create(args[1], args[2]);
                        return Print(new { ok = true, directory = Path.GetFullPath(args[2]) });
                    case "export":
                        if (args.Length != 3)
                            return Usage();
                        var input = ArchiveCatalog.Open(args[1]);
                        long records = ArchiveExport.Write(input, args[2]);
                        return Print(new { ok = true, records = records, file = Path.GetFullPath(args[2]) });
                    default:
                        return Usage();
                }
            }
            catch (Exception exception)
            {
                string message = exception is IOException || exception is InvalidDataException || exception is UnauthorizedAccessException
                    || exception is ArgumentException ? exception.Message : "处理失败（" + exception.GetType().Name + "）。";
                return Fail(1, message);
            }
        }

        private static int Usage()
        {
            return Fail(2, "Commands: doctor | inspect <folder> | snapshot <folder> <new-folder> | export <folder> <file>");
        }

        private static int Fail(int code, string message)
        {
            Console.WriteLine(Json.Serialize(new { ok = false, error = message }));
            return code;
        }

        private static int Print(object result)
        {
            Console.WriteLine(Json.Serialize(result));
            return 0;
        }
    }
}
