"""Custom SQLCipher KeyProvider plugin (`plugins/custom_key_provider.py`)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import re
import struct
from pathlib import Path
from typing import Iterable, Optional

try:
    from wechat_msg.key_provider import KeyProvider
    from wechat_msg.models import DatabaseTarget, ProcessStatus
except ImportError:
    from key_provider import KeyProvider  # type: ignore[no-redef]
    from models import DatabaseTarget, ProcessStatus  # type: ignore[no-redef]

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80  # IV(16) + HMAC-SHA512(64)
SQLITE_HDR = b"SQLite format 3\x00"

# com.Tencent.WCDB.Config.Cipher blob XOR mask
MASK = bytes.fromhex("d2c7442458020000004889442450488b450048844c2448488944254048584c24")
NEEDLE = b"com.Tencent.WCDB.Config.Cipher"
BLOB_MAX = 1024
MAX_USER = 0x0000_8000_0000_0000
MAX_READ_SZ = 64 << 20
MAX_REGION_SZ = 500 << 20
MAX_SCAN_ADDR = 0x7FFFFFFF0000

_MEM_COMMIT = 0x1000
_READABLE_PROTECTIONS = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_LIT_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")

DEBUG = True
SKIP_REPEAT_SCAN_ON_MISS = True

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.ReadProcessMemory.argtypes = [
    wt.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]


class _MemoryBasicInformation(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


k32.VirtualQueryEx.argtypes = [
    wt.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(_MemoryBasicInformation),
    ctypes.c_size_t,
]


def _dbg(msg: str) -> None:
    if DEBUG:
        print(f"[CustomKeyProvider:DBG] {msg}", flush=True)


def format_raw_sqlcipher_key(raw_key_hex: str, salt_hex: Optional[str] = None) -> str:
    """将 64 位 raw key 格式化为 SQLCipher 字面量或原始 hex。

    - 若提供 32 位 salt_hex，返回 ``x'<64hex><32hex_salt>'``
    - 否则返回 64 位 hex 字符串
    """
    cleaned_key = raw_key_hex.strip().lower()
    if not _HEX64_RE.match(cleaned_key):
        raise ValueError(f"Expected 64-char hex raw key, got: {raw_key_hex!r}")

    if salt_hex:
        cleaned_salt = salt_hex.strip().lower()
        return f"x'{cleaned_key}{cleaned_salt}'"
    return cleaned_key


def _u64(data: bytes, off: int) -> int:
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, off)[0]


def _key_ok(raw: bytes) -> bool:
    return (
        len(raw) == KEY_SZ
        and len(set(raw)) >= 15
        and raw != b"\x00" * KEY_SZ
        and raw != b"\xff" * KEY_SZ
    )


def _verify_page1(enc_key: bytes, page1: bytes) -> bool:
    """SQLCipher 4 首页 HMAC-SHA512 校验。"""
    if len(page1) < PAGE_SZ or len(enc_key) != KEY_SZ:
        return False
    mac_salt = bytes(b ^ 0x3A for b in page1[:SALT_SZ])
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
    hm = hmac_mod.new(
        mac_key,
        page1[SALT_SZ : PAGE_SZ - RESERVE_SZ + IV_SZ],
        hashlib.sha512,
    )
    hm.update(struct.pack("<I", 1))
    return hmac_mod.compare_digest(hm.digest(), page1[PAGE_SZ - HMAC_SZ : PAGE_SZ])


def _decode_cipher_blob(blob: bytes) -> list[tuple[str, Optional[str]]]:
    """还原 XOR 掩码后的 cipher blob 并提取 (64位key_hex, 可选32位salt_hex)。"""
    dec = bytes(v ^ MASK[i % len(MASK)] for i, v in enumerate(blob))
    out: list[tuple[str, Optional[str]]] = []
    for match in _LIT_RE.finditer(dec):
        run = match.group(1).decode("ascii", errors="ignore").lower()
        starts = [0]
        if len(run) > 96:
            starts.extend(range(0, len(run) - 63, 32))
            starts.append(len(run) - 64)
        for start in dict.fromkeys(starts):
            if start < 0 or start + 64 > len(run):
                continue
            key_hex = run[start : start + 64]
            try:
                raw_key = bytes.fromhex(key_hex)
            except ValueError:
                continue
            if not _key_ok(raw_key):
                continue
            salt = run[start + 64 : start + 96] if start + 96 <= len(run) else None
            pair = (raw_key.hex(), salt)
            if pair not in out:
                out.append(pair)
    return out


def _read_mem(handle: wt.HANDLE, addr: int, size: int) -> Optional[bytes]:
    if not addr or size <= 0 or size > MAX_READ_SZ:
        return None
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(
        handle,
        ctypes.c_void_p(addr),
        buf,
        size,
        ctypes.byref(got),
    )
    if ok and got.value > 0:
        return buf.raw[: got.value]
    return None


def _enum_regions(handle: wt.HANDLE) -> list[tuple[int, int]]:
    regions: list[tuple[int, int]] = []
    addr = 0
    mbi = _MemoryBasicInformation()
    mbi_size = ctypes.sizeof(mbi)
    while addr < MAX_SCAN_ADDR:
        if not k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_size):
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize or 0
        if mbi.State == _MEM_COMMIT and mbi.Protect in _READABLE_PROTECTIONS and 0 < size < MAX_REGION_SZ:
            regions.append((base, size))
        nxt = base + size
        if nxt <= addr:
            break
        addr = nxt
    return regions


def _iter_chunks(
    handle: wt.HANDLE,
    regions: list[tuple[int, int]],
    chunk_size: int = 2 << 20,
    overlap: int = 0,
):
    for base, size in regions:
        off = 0
        tail = b""
        tail_base = base
        while off < size:
            cur = min(chunk_size, size - off)
            data = _read_mem(handle, base + off, cur) or b""
            dbase = tail_base if tail else base + off
            whole = tail + data
            if whole:
                yield dbase, whole
                if overlap:
                    tail = whole[-overlap:]
                    tail_base = dbase + max(0, len(whole) - len(tail))
                else:
                    tail = b""
                    tail_base = base + off + cur
            else:
                tail = b""
                tail_base = base + off + cur
            off += cur


class CustomKeyProvider(KeyProvider):
    """通过扫描微信进程内 WCDB Cipher 配置提取并校验各数据库密钥的提供器。"""

    def __init__(self) -> None:
        self._cache_by_rel_path: dict[str, str] = {}
        self._missed_scopes: set[str] = set()

    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        """单库查询入口：优先读取缓存，未命中时返回 None（批量同步走 get_keys）。"""
        if target.is_plaintext:
            return None
        return self._cache_by_rel_path.get(target.rel_path)

    def get_keys(
        self,
        targets: Iterable[DatabaseTarget],
        process_status: Optional[ProcessStatus] = None,
    ) -> dict[str, str]:
        """批量查询入口：按 salt 匹配目标库并回填 {target.rel_path: key}。"""
        target_list = [t for t in targets if not t.is_plaintext]
        if not target_list:
            return {}

        _dbg(
            f"get_keys targets={len(target_list)} "
            f"running={getattr(process_status, 'is_running', None)} "
            f"pids={getattr(process_status, 'pids', None)}"
        )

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

        if not (process_status and process_status.is_running and process_status.pids):
            _dbg("skip scan: process_status unavailable or process not running")
            return resolved

        scope_key = self._build_scope_key(pending, process_status)
        if SKIP_REPEAT_SCAN_ON_MISS and scope_key in self._missed_scopes:
            _dbg(f"skip repeat scan for scope={scope_key} (already missed)")
            return resolved

        by_salt, salt_to_targets = self._prepare_salt_index(pending)
        if not by_salt:
            return resolved

        found_by_salt = self._scan_pids_for_salt_keys(process_status.pids, by_salt)
        for salt_hex, key_hex in found_by_salt.items():
            for target in salt_to_targets.get(salt_hex, []):
                effective_salt = target.salt_hex or salt_hex
                formatted = format_raw_sqlcipher_key(key_hex, salt_hex=effective_salt)
                self._cache_by_rel_path[target.rel_path] = formatted
                resolved[target.rel_path] = formatted

        if not resolved:
            self._missed_scopes.add(scope_key)
        else:
            self._missed_scopes.discard(scope_key)

        return resolved

    @staticmethod
    def _build_scope_key(targets: list[DatabaseTarget], process_status: ProcessStatus) -> str:
        account_part = targets[0].wxid or str(targets[0].account_dir or "*")
        pids_part = ",".join(str(p) for p in sorted(set(process_status.pids)))
        return f"{account_part}@{pids_part}"

    def _prepare_salt_index(
        self,
        targets: list[DatabaseTarget],
    ) -> tuple[dict[str, list[dict]], dict[str, list[DatabaseTarget]]]:
        """为待解密目标读取 page1 并建立按 salt 索引的数据结构。"""
        by_salt: dict[str, list[dict]] = {}
        salt_to_targets: dict[str, list[DatabaseTarget]] = {}

        for target in targets:
            page1 = self._read_page1(target.db_path)
            if not page1:
                _dbg(f"skip unreadable or short db: {target.rel_path} ({target.db_path})")
                continue

            salt_hex = self._resolve_salt_hex(target.salt_hex, page1)
            if not salt_hex:
                _dbg(f"skip invalid salt for db: {target.rel_path}")
                continue

            by_salt.setdefault(salt_hex, []).append(
                {
                    "rel": target.rel_path,
                    "path": str(target.db_path),
                    "salt": salt_hex,
                    "page1": page1,
                }
            )
            salt_to_targets.setdefault(salt_hex, []).append(target)

        return by_salt, salt_to_targets

    @staticmethod
    def _read_page1(db_path: Optional[Path | str]) -> Optional[bytes]:
        if not db_path:
            return None
        path = Path(db_path)
        if not path.is_file():
            return None
        try:
            if path.stat().st_size < PAGE_SZ:
                return None
            with path.open("rb") as f:
                page1 = f.read(PAGE_SZ)
        except OSError:
            return None
        if len(page1) < PAGE_SZ or page1[:16] == SQLITE_HDR:
            return None
        return page1

    @staticmethod
    def _resolve_salt_hex(salt_hex: Optional[str], page1: bytes) -> Optional[str]:
        if salt_hex:
            cleaned = salt_hex.strip().lower()
            if len(cleaned) == SALT_SZ * 2:
                try:
                    bytes.fromhex(cleaned)
                    return cleaned
                except ValueError:
                    pass
        if len(page1) >= SALT_SZ:
            return page1[:SALT_SZ].hex()
        return None

    def _scan_pids_for_salt_keys(
        self,
        pids: Iterable[int],
        by_salt: dict[str, list[dict]],
    ) -> dict[str, str]:
        """扫描指定 PID 列表中的 WCDB Cipher blob，用首页 HMAC 校验并返回 {salt_hex: key_hex}。"""
        remaining = set(by_salt.keys())
        keymap: dict[str, str] = {}
        needle_len = len(NEEDLE)

        for pid in pids:
            if not remaining:
                break

            handle = k32.OpenProcess(0x0010 | 0x0400, False, int(pid))
            if not handle:
                _dbg(f"pid={pid} OpenProcess failed, err={ctypes.get_last_error()}")
                continue

            try:
                regions = _enum_regions(handle)
                needle_addrs: set[int] = set()
                for base, data in _iter_chunks(handle, regions, overlap=needle_len - 1):
                    pos = data.find(NEEDLE)
                    while pos >= 0:
                        needle_addrs.add(base + pos)
                        pos = data.find(NEEDLE, pos + 1)

                _dbg(f"pid={pid} regions={len(regions)} needle_hits={len(needle_addrs)}")
                if not needle_addrs:
                    continue

                patterns = [
                    (struct.pack("<Q", addr) + struct.pack("<Q", needle_len), addr)
                    for addr in needle_addrs
                ]
                seen_candidates: set[tuple[str, Optional[str]]] = set()

                for base, data in _iter_chunks(handle, regions, overlap=0x80):
                    if not remaining:
                        break
                    for pat, _addr in patterns:
                        pos = data.find(pat)
                        while pos >= 0:
                            qaddr = base + pos
                            node = _read_mem(handle, qaddr - 0x10, 0x50)
                            if (
                                node
                                and len(node) >= 0x40
                                and _u64(node, 0x10) in needle_addrs
                                and _u64(node, 0x18) == needle_len
                            ):
                                cfg = _u64(node, 0x28)
                                if 0x10000 <= cfg < MAX_USER:
                                    obj = _read_mem(handle, cfg + 0x88, 0x28)
                                    if obj and len(obj) >= 0x18:
                                        dptr, dlen = _u64(obj, 0x8), _u64(obj, 0x10)
                                        if 0 < dlen <= BLOB_MAX and 0x10000 <= dptr < MAX_USER:
                                            blob = _read_mem(handle, dptr, int(dlen))
                                            if blob and len(blob) == dlen:
                                                for key_hex, blob_salt in _decode_cipher_blob(blob):
                                                    pair = (key_hex, blob_salt)
                                                    if pair in seen_candidates:
                                                        continue
                                                    seen_candidates.add(pair)
                                                    raw_key = bytes.fromhex(key_hex)
                                                    candidate_salts = (
                                                        [blob_salt]
                                                        if blob_salt in remaining
                                                        else list(remaining)
                                                    )
                                                    for salt_hex in candidate_salts:
                                                        for db_info in by_salt.get(salt_hex, []):
                                                            if _verify_page1(raw_key, db_info["page1"]):
                                                                keymap[salt_hex] = key_hex
                                                                remaining.discard(salt_hex)
                                                                _dbg(
                                                                    f"pid={pid} matched salt={salt_hex} "
                                                                    f"via db={db_info['rel']}"
                                                                )
                                                                break
                            pos = data.find(pat, pos + 1)

                _dbg(
                    f"pid={pid} candidates={len(seen_candidates)} "
                    f"matched_so_far={len(keymap)} remaining_salts={len(remaining)}"
                )
            finally:
                k32.CloseHandle(handle)

        return keymap