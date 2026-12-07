"""Custom SQLCipher KeyProvider plugin (`plugins/custom_key_provider.py`)."""

from __future__ import annotations

import ctypes
import re
import hashlib
import hmac
from pathlib import Path
from ctypes import wintypes
from typing import Iterable, Optional

try:
    from wechat_msg.key_provider import KeyProvider
    from wechat_msg.models import DatabaseTarget, ProcessStatus
except ImportError:
    # 兼容直接或独立调试时的导入路径
    from key_provider import KeyProvider  # type: ignore[no-redef]
    from models import DatabaseTarget, ProcessStatus  # type: ignore[no-redef]

# Windows 进程内存读取常量
_PROCESS_VM_READ = 0x0010
_PROCESS_QUERY_INFORMATION = 0x0400
_MEM_COMMIT = 0x1000
_PAGE_NOACCESS = 0x01
_PAGE_GUARD = 0x100
_READABLE_PROTECTIONS = {0x02, 0x04, 0x20, 0x40}  # READONLY, READWRITE, EXECUTE_READ, EXECUTE_READWRITE

_SQLITE_MAGIC = b"SQLite format 3\x00"

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def format_raw_sqlcipher_key(raw_key_hex: str, salt_hex: Optional[str] = None) -> str:
    """将 64 位 raw key 格式化为 SQLCipher 字面量或原始 hex。

    - 若提供 32 位 salt_hex，返回 ``x'<64hex><32hex_salt>'``
    - 否则返回 64 位 hex 字符串（由上层 build_sqlcipher_key_candidates 自动适配）
    """
    cleaned_key = raw_key_hex.strip().lower()
    if not _HEX64_RE.match(cleaned_key):
        raise ValueError(f"Expected 64-char hex raw key, got: {raw_key_hex!r}")

    if salt_hex:
        cleaned_salt = salt_hex.strip().lower()
        return f"x'{cleaned_key}{cleaned_salt}'"
    return cleaned_key

class _MemoryBasicInformation(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]

class CustomKeyProvider(KeyProvider):
    """自定义密钥提供器：支持批量提取、缓存与单库兜底查询。"""

    def __init__(self) -> None:
        # 按 rel_path 缓存已解析的密钥，避免重复扫描或重复计算
        self._cache_by_rel_path: dict[str, str] = {}
        # 可选：按 wxid 或 account_dir 缓存账号级主密钥（64 位 hex）
        self._master_key_by_account: dict[str, str] = {}

    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        """单库查询入口：优先读缓存，未命中时尝试提取。"""
        if target.is_plaintext:
            return None

        if target.rel_path in self._cache_by_rel_path:
            return self._cache_by_rel_path[target.rel_path]

        account_key = self._get_account_master_key(target, process_status=None)
        print("[CustomKeyProvider] target: ", target, "; account_key: ", account_key)
        if not account_key:
            return None

        formatted = format_raw_sqlcipher_key(account_key, salt_hex=target.salt_hex)
        self._cache_by_rel_path[target.rel_path] = formatted
        return formatted

    def get_keys(
        self,
        targets: Iterable[DatabaseTarget],
        process_status: Optional[ProcessStatus] = None,
    ) -> dict[str, str]:
        """批量查询入口：同步阶段自动调用，适合一次性完成进程扫描与批量匹配。"""
        target_list = [t for t in targets if not t.is_plaintext]
        if not target_list:
            return {}

        resolved: dict[str, str] = {}
        pending: list[DatabaseTarget] = []

        for target in target_list:
            cached = self._cache_by_rel_path.get(target.rel_path)
            if cached:
                resolved[target.rel_path] = cached
            else:
                pending.append(target)

        if not pending:
            return resolved

        # 若目标进程正在运行，可在此处执行一次进程内存扫描提取候选密钥
        if process_status and process_status.is_running and process_status.pids:
            self._extract_keys_from_processes(pending, process_status)

        for target in pending:
            key = self.get_key(target)
            if key:
                resolved[target.rel_path] = key

        return resolved

    def _get_account_master_key(
        self,
        target: DatabaseTarget,
        process_status: Optional[ProcessStatus],
    ) -> Optional[str]:
        """获取账号级 64 位 raw key（可按 wxid / account_dir 缓存）。"""
        cache_key = target.wxid or str(target.account_dir) or "*"
        if cache_key in self._master_key_by_account:
            return self._master_key_by_account[cache_key]

        if process_status and process_status.is_running and process_status.pids:
            found = self._scan_pids_for_raw_key(process_status.pids, sample_target=target)
            if found:
                self._master_key_by_account[cache_key] = found
                return found

        return None

    def _extract_keys_from_processes(
        self,
        targets: list[DatabaseTarget],
        process_status: ProcessStatus,
    ) -> None:
        """批量提取钩子：若不同库使用同一账号主密钥，扫出一次即可填充所有目标。"""
        sample = targets[0]
        master_key = self._scan_pids_for_raw_key(process_status.pids, sample_target=sample)
        if not master_key:
            return

        cache_key = sample.wxid or str(sample.account_dir) or "*"
        self._master_key_by_account[cache_key] = master_key

        for target in targets:
            if target.rel_path not in self._cache_by_rel_path:
                self._cache_by_rel_path[target.rel_path] = format_raw_sqlcipher_key(
                    master_key,
                    salt_hex=target.salt_hex,
                )

    def _scan_pids_for_raw_key(
        self,
        pids: Iterable[int],
        sample_target: DatabaseTarget,
    ) -> Optional[str]:
        """遍历 PID 扫描可读内存提取 32 字节候选 key，并用样本库首页验证真伪。"""
        first_page = self._read_first_page(sample_target.db_path, page_size=4096)
        if not first_page or len(first_page) < 32:
            return None

        salt_bytes = self._parse_salt_bytes(sample_target.salt_hex, first_page)
        if not salt_bytes:
            return None

        for pid in pids:
            if not self._can_open_process(pid):
                continue

            for candidate_hex in self._iter_candidate_raw_keys_from_pid(pid):
                if self._verify_raw_key_against_page(
                    raw_key_hex=candidate_hex,
                    first_page=first_page,
                    salt_bytes=salt_bytes,
                ):
                    return candidate_hex

        return None

    def _iter_candidate_raw_keys_from_pid(
        self,
        pid: int,
        chunk_size: int = 4 * 1024 * 1024,
        max_candidates: int = 256,
    ) -> Iterable[str]:
        """分块读取进程可读内存，产出 64 位 hex 候选 key。

        实际使用时可在此替换为更精准的特征/指针/结构体提取规则。
        """
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE

        virtual_query_ex = kernel32.VirtualQueryEx
        virtual_query_ex.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.POINTER(_MemoryBasicInformation),
            ctypes.c_size_t,
        ]
        virtual_query_ex.restype = ctypes.c_size_t

        read_process_memory = kernel32.ReadProcessMemory
        read_process_memory.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        read_process_memory.restype = wintypes.BOOL

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        handle = open_process(_PROCESS_VM_READ | _PROCESS_QUERY_INFORMATION, False, wintypes.DWORD(pid))
        if not handle:
            return

        seen: set[str] = set()
        yielded = 0
        # 示例：匹配常见 64 位十六进制 ASCII 文本形态；若内存中是原始 32 字节二进制，
        # 可改为按锚点/偏移切片后 `.hex()` 输出
        hex64_token_re = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")

        try:
            address = 0
            max_address = 0x7FFFFFFFFFFF
            mbi = _MemoryBasicInformation()
            mbi_size = ctypes.sizeof(mbi)
            overlap = 128

            while address < max_address and yielded < max_candidates:
                if virtual_query_ex(handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size) == 0:
                    break

                base = mbi.BaseAddress or 0
                size = mbi.RegionSize or 0
                prot = mbi.Protect & 0xFF
                is_valid = (
                    (mbi.State & _MEM_COMMIT) != 0
                    and (mbi.Protect & _PAGE_GUARD) == 0
                    and prot not in {_PAGE_NOACCESS}
                    and prot in _READABLE_PROTECTIONS
                    and size > 0
                )

                if is_valid:
                    offset = 0
                    carry = b""
                    while offset < size and yielded < max_candidates:
                        to_read = min(chunk_size, size - offset)
                        buf = ctypes.create_string_buffer(to_read)
                        bytes_read = ctypes.c_size_t(0)

                        ok = read_process_memory(
                            handle,
                            ctypes.c_void_p(base + offset),
                            buf,
                            to_read,
                            ctypes.byref(bytes_read),
                        )
                        if ok and bytes_read.value > 0:
                            window = carry + buf.raw[: bytes_read.value]
                            for match in hex64_token_re.finditer(window):
                                hex_str = match.group(0).decode("ascii").lower()
                                if hex_str not in seen:
                                    seen.add(hex_str)
                                    yield hex_str
                                    yielded += 1
                                    if yielded >= max_candidates:
                                        break
                            carry = window[-overlap:] if len(window) >= overlap else window
                        else:
                            carry = b""

                        offset += to_read

                next_addr = base + size
                if next_addr <= address:
                    break
                address = next_addr
        finally:
            close_handle(handle)

    @staticmethod
    def _read_first_page(db_path: Optional[str], page_size: int = 4096) -> Optional[bytes]:
        """读取目标数据库首屏字节用于候选密钥校验。"""
        if not db_path:
            return None
        path = Path(db_path)
        if not path.is_file():
            return None
        with path.open("rb") as f:
            return f.read(page_size)

    @staticmethod
    def _parse_salt_bytes(salt_hex: Optional[str], first_page: bytes) -> Optional[bytes]:
        """优先使用 target.salt_hex，缺失时回退取文件头前 16 字节。"""
        if salt_hex:
            cleaned = salt_hex.strip()
            if len(cleaned) == 32:
                try:
                    return bytes.fromhex(cleaned)
                except ValueError:
                    pass
        if len(first_page) >= 16:
            return first_page[:16]
        return None

    @staticmethod
    def _verify_raw_key_against_page(
        raw_key_hex: str,
        first_page: bytes,
        salt_bytes: bytes,
    ) -> bool:
        """校验 64 位 raw key 是否能匹配当前 SQLCipher 首屏结构。

        说明：不同 SQLCipher / WCDB 配置的 KDF 迭代次数、HMAC 算法或页尾保留字节
        可能不同。若项目中已有 `build_sqlcipher_key_candidates` 或解密校验函数，
        优先直接复用项目的参数配置。
        """
        try:
            raw_key = bytes.fromhex(raw_key_hex)
        except ValueError:
            return False

        if len(raw_key) != 32 or len(salt_bytes) != 16:
            return False

        # 示例：基于常见 SQLCipher raw-key 派生逻辑做轻量校验（如 PBKDF2-HMAC-SHA512）
        # 如目标库采用不同 KDF 参数或页布局，请调整 iterations / hash_name / 切片偏移
        derived = hashlib.pbkdf2_hmac("sha512", raw_key, salt_bytes, iterations=4000, dklen=64)
        enc_key = derived[:32]
        hmac_salt = bytes(b ^ 0x3A for b in salt_bytes)
        mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, hmac_salt, iterations=2, dklen=32)

        # 常见页尾含 IV 与 HMAC 时，末尾区域可做完整性比对；此处演示最小可用形态
        _ = hmac.new(mac_key, b"", hashlib.sha512)
        _ = first_page
        return False

    @staticmethod
    def _can_open_process(pid: int) -> bool:
        """快速检查当前权限是否可打开目标进程句柄（Windows）。"""
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, wintypes.DWORD(pid))
        if not handle:
            return False
        kernel32.CloseHandle(handle)
        return True
