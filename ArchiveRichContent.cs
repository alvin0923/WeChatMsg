using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Xml;
using System.Xml.Linq;

namespace WeChatArchive
{
    internal sealed class ArchiveRichContent
    {
        private const int MaxXmlLength = 262144;
        public string kind { get; set; }
        public string title { get; set; }
        public string description { get; set; }
        public string url { get; set; }
        public string quotedText { get; set; }

        public static ArchiveRichContent Parse(string body, string messageType)
        {
            if (body != null && body.Length <= MaxXmlLength)
            {
                string xml = body.TrimStart();
                int groupPrefix = xml.IndexOf(":\n", StringComparison.Ordinal);
                if (groupPrefix > 0 && groupPrefix < 128 && !xml.StartsWith("<", StringComparison.Ordinal))
                    xml = xml.Substring(groupPrefix + 2).TrimStart();
                if (xml.StartsWith("<msg", StringComparison.Ordinal) || xml.StartsWith("<?xml", StringComparison.Ordinal)
                    || xml.StartsWith("<appmsg", StringComparison.Ordinal))
                {
                    try
                    {
                        using (var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings {
                            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxXmlLength
                        }))
                        {
                            var root = XElement.Load(reader);
                            var app = root.Name.LocalName == "appmsg" ? root : root.Element("appmsg");
                            if (app != null)
                                return ParseAppMessage(app);
                            var location = root.Element("location");
                            if (location != null)
                                return new ArchiveRichContent {
                                    kind = "location",
                                    title = (string)location.Attribute("poiname"),
                                    description = (string)location.Attribute("label")
                                };
                            foreach (var name in new[] { "img", "voicemsg", "videomsg", "emoji" })
                            {
                                if (root.Element(name) == null)
                                    continue;
                                return new ArchiveRichContent {
                                    kind = name == "img" ? "image" : name == "voicemsg" ? "voice" :
                                        name == "videomsg" ? "video" : "emoji"
                                };
                            }
                        }
                    }
                    catch (XmlException) { }
                }
            }

            long rawType;
            if (long.TryParse(messageType, NumberStyles.Integer, CultureInfo.InvariantCulture, out rawType))
            {
                switch (unchecked((int)rawType))
                {
                    case 3: return new ArchiveRichContent { kind = "image" };
                    case 34: return new ArchiveRichContent { kind = "voice" };
                    case 43: return new ArchiveRichContent { kind = "video" };
                    case 47: return new ArchiveRichContent { kind = "emoji" };
                }
            }
            return null;
        }

        private static ArchiveRichContent ParseAppMessage(XElement app)
        {
            string kind;
            switch ((string)app.Element("type"))
            {
                case "5": kind = "link"; break;
                case "6": kind = "file"; break;
                case "19": kind = "forwarded_history"; break;
                case "33":
                case "36": kind = "mini_program"; break;
                case "57": kind = "quote"; break;
                default: kind = "card"; break;
            }
            var quoted = app.Element("refermsg");
            return new ArchiveRichContent {
                kind = kind,
                title = (string)app.Element("title"),
                description = (string)app.Element("des"),
                url = (string)app.Element("url"),
                quotedText = quoted == null ? null : (string)quoted.Element("content")
            };
        }

        public string Preview()
        {
            string label;
            switch (kind)
            {
                case "link": label = "链接"; break;
                case "file": label = "文件"; break;
                case "mini_program": label = "小程序"; break;
                case "quote": label = "引用"; break;
                case "forwarded_history": label = "合并转发"; break;
                case "location": label = "位置"; break;
                case "image": label = "图片"; break;
                case "voice": label = "语音"; break;
                case "video": label = "视频"; break;
                case "emoji": label = "表情"; break;
                default: label = "卡片"; break;
            }
            return "〔" + label + "〕" + string.Join("\n", new[] { title, description,
                string.IsNullOrWhiteSpace(quotedText) ? null : "引用：" + quotedText }
                .Where(text => !string.IsNullOrWhiteSpace(text)));
        }
    }
}
