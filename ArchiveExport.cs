using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace WeChatArchive
{
    internal static class ArchiveExport
    {
        public static long Write(ArchiveCatalog catalog, string destination)
        {
            string path = Path.GetFullPath(destination);
            string extension = Path.GetExtension(path).ToLowerInvariant();
            if (extension != ".jsonl" && extension != ".csv" && extension != ".html" && extension != ".htm")
                throw new InvalidDataException("请选择 .jsonl、.csv 或 .html 作为导出文件扩展名。");

            string temporary = Path.Combine(Path.GetDirectoryName(path), ".wechat-export-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                long count;
                using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var output = new StreamWriter(file, new UTF8Encoding(extension == ".csv")))
                {
                    if (extension == ".csv")
                        count = WriteCsv(catalog, output);
                    else if (extension == ".jsonl")
                        count = catalog.ExportTo(output);
                    else
                        count = WriteHtml(catalog, output);
                }
                if (File.Exists(path))
                    File.Replace(temporary, path, null);
                else
                    File.Move(temporary, path);
                return count;
            }
            finally
            {
                if (File.Exists(temporary))
                    File.Delete(temporary);
            }
        }

        private static long WriteCsv(ArchiveCatalog catalog, TextWriter output)
        {
            output.WriteLine("conversationId,conversation,localId,serverId,messageType,timestamp,time,senderId,sender,sourceShard,sourceTable,content,contentEncoding,rawContent,rawCompressedContent,richKind,richTitle,richDescription,richUrl,quotedText");
            long count = 0;
            foreach (var row in catalog.ReadAll())
            {
                string[] fields = {
                    row.conversationId, row.conversation, row.localId, row.serverId, row.messageType,
                    row.timestamp.ToString(CultureInfo.InvariantCulture), row.time, row.senderId, row.sender,
                    row.sourceShard, row.sourceTable, row.content, row.contentEncoding, row.rawContent,
                    row.rawCompressedContent, row.rich == null ? null : row.rich.kind,
                    row.rich == null ? null : row.rich.title, row.rich == null ? null : row.rich.description,
                    row.rich == null ? null : row.rich.url, row.rich == null ? null : row.rich.quotedText
                };
                output.WriteLine(string.Join(",", fields.Select(CsvField)));
                count++;
            }
            return count;
        }

        private static string CsvField(string field)
        {
            string value = field ?? "";
            string trimmed = value.TrimStart();
            if (value.Length > 0 && (value[0] == '\t' || value[0] == '\r' || value[0] == '\n'
                || (trimmed.Length > 0 && "=+-@＝＋－＠".IndexOf(trimmed[0]) >= 0)))
                value = "'" + value;
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        private static long WriteHtml(ArchiveCatalog catalog, TextWriter output)
        {
            output.WriteLine("<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\">");
            output.WriteLine("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
            output.WriteLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
            output.WriteLine("<title>微信历史档案</title><style>body{margin:2rem auto;padding:0 1rem;max-width:54rem;font:16px system-ui;color:#182536;background:#f5f7fa}section{background:white;padding:1rem 1.5rem;margin:1.25rem 0;border:1px solid #d8e0e9;border-radius:.6rem}article{padding:.8rem 0;border-top:1px solid #e1e8ef}small{color:#4e5d6d}p{white-space:pre-wrap;overflow-wrap:anywhere;margin:.4rem 0}</style>");
            output.WriteLine("<body><h1>微信历史档案</h1>");
            output.WriteLine("<p>" + catalog.Conversations.Count.ToString(CultureInfo.InvariantCulture) + " 个会话，"
                + catalog.RecordCount.ToString(CultureInfo.InvariantCulture) + " 条记录</p>");
            string lastTable = null;
            long count = 0;
            foreach (var row in catalog.ReadAll())
            {
                if (lastTable != row.sourceTable)
                {
                    if (lastTable != null)
                        output.WriteLine("</section>");
                    lastTable = row.sourceTable;
                    output.WriteLine("<section><h2>" + Html(row.conversation) + "</h2>");
                }
                string body = row.PreviewText() ?? (row.rawContent != null || row.rawCompressedContent != null
                    ? "〔原始数据可在 JSONL 或 CSV 导出中查看〕" : "〔该条记录无文本正文〕");
                output.WriteLine("<article><small>" + Html(row.time) + "　" + Html(row.sender)
                    + "</small><p>" + Html(body) + "</p></article>");
                count++;
            }
            if (lastTable != null)
                output.WriteLine("</section>");
            output.WriteLine("</body></html>");
            return count;
        }

        private static string Html(string value)
        {
            return WebUtility.HtmlEncode(value ?? "");
        }
    }
}
