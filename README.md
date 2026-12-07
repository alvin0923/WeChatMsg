# 微信历史档案 · Windows

这个工具在本机按会话读取微信 4.x **可读 SQLite 快照**。在 64 位 Windows 10 或 11 上解压并运行 `WeChatArchive.exe`，点击「打开数据库快照」。需要一个账号的完整快照目录，可选择账号目录、`db_storage` 或包含消息分片的目录。

## 快照包含什么

- 会话和消息取自目录中所有编号的 `message_*.db` 和 `biz_message_*.db`。保留已有但无法映射名称的会话。可读的 `contact.db` 和 `session.db` 可补充名称映射。
- 会话可搜索，消息可翻页。「导出全部会话」支持 JSON Lines、CSV 和 HTML。每个会话内按时间排序。JSONL 与 CSV 保留源分片、记录编号、消息类型和识别出的发言人。HTML 可离线打开浏览。
- 桌面与 HTML 预览支持已解析的引用、链接、文件卡片、小程序、合并转发和位置等结构。JSONL 与 CSV 保留原文以及解析字段。图片、语音、视频和表情可以标记类型。压缩或二进制正文保留为 Base64，附件原件和删除记录恢复超出本版范围。

电脑版微信安装目录和原始受保护的消息库无法直接导入此版。目标快照应已经是普通 SQLite，并包含所需历史的全部分片。请在软件中用会话数、消息数和时间范围核对导出覆盖。工具以只读方式打开快照，导出前后会检查源文件是否变化。已有导出文件只会在完整导出成功后被替换。

## 命令行接入

其它程序交给 `WeChatArchiveCli.exe` 的输入是**已经可用普通 SQLite 打开的一整个账号目录**。支持以下任一布局。

- 账号根目录包含 `db_storage/message/`。
- 选中 `db_storage/`，其中包含 `message/`，可选 `contact/contact.db` 与 `session/session.db`。
- 直接选择包含 `message_0.db` 等分片的目录。可读的 `contact.db` 与 `session.db` 也可放在同一目录。

在 PowerShell 中调用，目录和文件名可包含空格。

```powershell
& .\WeChatArchiveCli.exe doctor
& .\WeChatArchiveCli.exe inspect 'D:\Backups\ReadableWeChat'
& .\WeChatArchiveCli.exe snapshot 'D:\Backups\ReadableWeChat' 'D:\Backups\WeChatSnapshot'
& .\WeChatArchiveCli.exe export 'D:\Backups\WeChatSnapshot' 'D:\Backups\wechat.jsonl'
```

每个命令在标准输出返回一行 UTF-8 JSON。成功退出码为 `0`，参数错误为 `2`，处理失败为 `1`。桌面程序的「检查微信目录」「创建可读快照」复用同一套功能。目录检查只列出已存在的常见位置，自定义位置可以手动选择。快照使用 SQLite Online Backup 读取数据库及已提交的 WAL 内容，目标目录必须尚不存在。检测到分片有改动或锁等待超时时，命令返回失败并取消发布。这不提供多个数据库之间的单事务保证，最好从稳定的只读数据目录制作快照。

## 使用本地 MCP

`WeChatArchiveMcp.exe` 通过标准输入输出与 MCP 客户端通信。客户端启动它时，传入一个账号快照目录的绝对路径。参考压缩包中的 `mcp-config.example.json`，把程序和快照的路径换成自己的路径。

- `list_conversations` 列出会话、消息数和时间范围，可按名称筛选。
- `get_chat_history` 按会话 ID 读取历史，从较新的消息开始。
- `search_messages` 在可读正文中查找关键词，可按会话 ID 限定范围。

三个工具都支持 `offset` 和 `limit`。如果返回的 `nextOffset` 有值，可传回 `offset` 读取下一页。MCP 查询正文有长度上限，完整明文可通过桌面程序导出。服务只接收指定快照的查询，不开启网络监听，也不提供写入或发送消息功能。是否把查到的聊天内容交给模型处理，取决于连接的 MCP 客户端及其设置。

## 从源码编译

在本目录运行 `./build.ps1`。程序使用 Windows 自带的 SQLite 和 .NET Framework 运行时。
