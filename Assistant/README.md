# WeChatMsg2（微信 4.0 本地数据框架）

这是一个面向 **微信 PC 4.0（`xwechat_files` / `db_storage`）** 的模块化聊天记录读取与展示最小可用框架，已完成以下 5 个环节中的 **1、3、4、5 步**，并为 **第 2 步（提供解密密钥）** 预留了标准插件钩子：

1. **进程与数据目录定位**（[`src/wechat_msg/locator.py`](src/wechat_msg/locator.py)）：只读检测 `Weixin.exe` 是否运行，扫描 `xwechat_files\<wxid>\db_storage\` 下的 `session/session.db`、`contact/contact.db`、`message/message_*.db`，并读取每个 `.db` 文件头前 16 字节 `salt_hex`。
2. **密钥提供钩子（你来实现）**（[`src/wechat_msg/key_provider.py`](src/wechat_msg/key_provider.py) & [`plugins/custom_key_provider.py`](plugins/custom_key_provider.py)）：通过 `KeyProvider` 抽象接口解耦，默认支持 `CustomKeyProvider` 钩子、`keys.json` 文件以及环境变量。
3. **安全文件拷贝**（[`src/wechat_msg/copier.py`](src/wechat_msg/copier.py)）：连同 `-wal` / `-shm` 一起拷贝到临时工作目录 `data/workspace/copied/`，避免锁冲突。
4. **SQLCipher 4 离线解密**（[`src/wechat_msg/decryptor.py`](src/wechat_msg/decryptor.py)）：使用标准 SQLCipher 4 参数（Page Size 4096、PBKDF2-HMAC-SHA512 256000 次、HMAC-SHA512）将加密库导出为明文 SQLite；若是未加密测试库则直接透传。
5. **表结构解析与 Web 预览 UI**（[`src/wechat_msg/parser.py`](src/wechat_msg/parser.py) & [`src/wechat_msg/server.py`](src/wechat_msg/server.py)）：自动兼容统一 `message` 表与分片 `Msg_<md5>` 表，提供左栏会话列表 + 右栏消息时间线的本地 Web 界面。

---

## 快速开始

### 1. 环境准备

需安装 **Python 3.10+**。

* 如果只运行内置 `--demo` 演示模式，**无需安装任何第三方包**（全部基于 Python 标准库）。
* 如果需要解密真实加密的 SQLCipher 4 数据库或解压 Zstd 压缩消息，请安装可选依赖：

```powershell
pip install -r requirements.txt
```

### 2. 先跑通 Demo 最小版本

```powershell
python run.py --demo
```

浏览器会自动打开 `http://127.0.0.1:8765/`，展示内置示例数据的全部会话和消息列表。

### 3. 运行单元测试

```powershell
python -m unittest discover -s tests -v
```

---

## 如何接入你的“第 2 步：提取/提供解密密钥”

框架提供了两种零侵入接入方式，推荐直接编辑 [`plugins/custom_key_provider.py`](plugins/custom_key_provider.py)：

### 方式 A：实现 `CustomKeyProvider` 钩子（推荐）

打开 `plugins/custom_key_provider.py`，实现 `get_key`（逐库获取）或 `get_keys`（一次性批量获取）：

```python
from typing import Iterable, Optional
from wechat_msg.key_provider import KeyProvider
from wechat_msg.models import DatabaseTarget, ProcessStatus


class CustomKeyProvider(KeyProvider):
    def get_keys(
        self,
        targets: Iterable[DatabaseTarget],
        process_status: Optional[ProcessStatus] = None,
    ) -> dict[str, str]:
        """
        入参说明：
        - process_status.is_running / process_status.pids: 微信进程状态与 PID
        - 每个 target 包含：
          - target.rel_path: 例如 'session/session.db'、'contact/contact.db'、'message/message_0.db'
          - target.db_name:  例如 'message_0.db'
          - target.db_path:  原始 .db 文件路径 (Path)
          - target.salt_hex: 原始 .db 文件头前 16 字节十六进制（32 位 hex）
          - target.wxid:     账号目录名

        返回值：
        - dict[str, str]: 键为 target.rel_path，值为对应的密钥字符串。
          支持 3 种密钥格式：
          1) 64 位十六进制 raw key（32 字节）
          2) SQLCipher 原生格式 "x'<64位key><32位salt>'" 或 "x'<64位key>'"
          3) 普通 passphrase 字符串
        """
        result: dict[str, str] = {}
        for target in targets:
            # key = your_resolver(target, process_status)
            # if key:
            #     result[target.rel_path] = key
            pass
        return result

    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        return None
```

`SyncPipeline` 在启动和每次点击页面右上角 **“重新同步与解密”** 时，都会自动加载 `plugins/custom_key_provider.py` 并调用你的实现。

### 方式 B：通过 `keys.json` 传入（适合先用独立脚本生成密钥映射）

复制 `keys.example.json` 为 `keys.json`，按相对路径、文件名或 `salt_hex` 填入密钥：

```json
{
  "session/session.db": "<64位hex密钥>",
  "contact/contact.db": "<64位hex密钥>",
  "message/message_0.db": "<64位hex密钥>"
}
```

然后直接运行：

```powershell
python run.py
```

如需手动指定目录，可传 `--db-storage "C:\Users\你的用户名\Documents\xwechat_files\wxid_xxx\db_storage"`。
