#!/usr/bin/env python3
"""Windows 独立脚本：扫描 Weixin.exe / WeChat.exe 内存提取并打印候选 32 字节 rawKey。

定位模式：
1. 模式 A（GetKeyAddrStub）：匹配 [00*8][0x20][00*7][0x2f][00*7]（共 24 字节），其前 8 字节为指向 32 字节 key 的小端指针。
2. 模式 B：匹配设备字符串（"iphone\\0"、"android\\0"、"ipad\\0"）向前扫描 8 字节对齐指针。
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import struct
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Iterable, Optional

try:
    import psutil  # 可选：用于按进程名与工作集排序查找进程
except ImportError:
    psutil = None

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    Cipher = None
    algorithms = None
    modes = None

# Windows API 常量
PROCESS_ALL_ACCESS = 0x1F0FFF
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
READABLE_PROTECTIONS = {0x02, 0x04, 0x20, 0x40}

KEY_SIZE = 32
CHUNK_SIZE = 8 * 1024 * 1024
OVERLAP_SIZE = 128
BACKWARD_SCAN_STEPS = 2048
USER_SPACE_LIMIT = 0x0000_7FFF_FFFF_0000

DEVICE_STRINGS = (
    b"iphone\x00",
    b"android\x00",
    b"ipad\x00",
)


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
OpenProcess.restype = wintypes.HANDLE

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

VirtualQueryEx = kernel32.VirtualQueryEx
VirtualQueryEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    ctypes.c_size_t,
]
VirtualQueryEx.restype = ctypes.c_size_t

ReadProcessMemory = kernel32.ReadProcessMemory
ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
ReadProcessMemory.restype = wintypes.BOOL


def is_plausible_pointer(ptr: int) -> bool:
    return 0x10000 < ptr < USER_SPACE_LIMIT


def looks_like_key(key: bytes) -> bool:
    if len(key) != KEY_SIZE:
        return False
    return len(set(key)) >= 8


def find_target_pids(explicit_pids: list[int] | None) -> list[tuple[int, str]]:
    """查找目标进程（默认 Weixin / WeChat / WeChatAppEx，优先按内存占用降序）。"""
    if explicit_pids:
        return [(pid, "manual") for pid in explicit_pids]

    target_names = {"weixin.exe", "wechat.exe", "wechatappex.exe"}
    results: list[tuple[int, str, int]] = []

    if psutil is not None:
        for proc in psutil.process_iter(["pid", "name", "memory_info"]):
            name = (proc.info.get("name") or "").lower()
            if name in target_names:
                rss = proc.info["memory_info"].rss if proc.info.get("memory_info") else 0
                results.append((int(proc.info["pid"]), name, int(rss)))
        results.sort(key=lambda item: item[2], reverse=True)
        return [(pid, name) for pid, name, _ in results]

    # 无 psutil 时回退使用 tasklist 解析 PID
    import subprocess

    out = subprocess.check_output(["tasklist", "/FO", "CSV", "/NH"], text=True, encoding="utf-8", errors="ignore")
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2 and parts[0].lower() in target_names:
            try:
                results.append((int(parts[1]), parts[0].lower(), 0))
            except ValueError:
                pass
    return [(pid, name) for pid, name, _ in results]


def enumerate_private_committed_regions(handle: int) -> list[tuple[int, int]]:
    """枚举 MEM_COMMIT 且 MEM_PRIVATE 的可读内存区域。"""
    regions: list[tuple[int, int]] = []
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(mbi)

    while address < USER_SPACE_LIMIT:
        ret = VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size)
        if ret == 0:
            break

        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize or 0)
        if size <= 0:
            break

        prot = int(mbi.Protect) & 0xFF
        is_private_commit = (
            (int(mbi.State) & MEM_COMMIT) != 0
            and (int(mbi.Type) & MEM_PRIVATE) != 0
            and (int(mbi.Protect) & PAGE_GUARD) == 0
            and prot != PAGE_NOACCESS
            and prot in READABLE_PROTECTIONS
        )
        if is_private_commit:
            regions.append((base, size))

        next_addr = base + size
        if next_addr <= address:
            break
        address = next_addr

    return regions


def scan_pattern_a(buf: bytes, length: int, found_ptrs: list[int]) -> None:
    """模式 A（GetKeyAddrStub）：[00*8][0x20][00*7][0x2f][00*7]，前 8 字节为密钥指针。"""
    if length < 24:
        return
    limit = length - 16
    for i in range(8, limit):
        if buf[i] == 0x20 and buf[i + 8] == 0x2F:
            if any(buf[j] != 0 for j in range(i - 8, i)):
                continue
            if any(buf[j] != 0 for j in range(i + 1, i + 8)):
                continue
            if any(buf[j] != 0 for j in range(i + 9, i + 16)):
                continue

            (ptr,) = struct.unpack_from("<Q", buf, i - 8)
            if is_plausible_pointer(ptr):
                found_ptrs.append(ptr)


def scan_pattern_b(buf: bytes, length: int, found_ptrs: list[int]) -> None:
    """模式 B：匹配设备字符串后向前按 8 字节步进扫描疑似指针。"""
    for dev in DEVICE_STRINGS:
        pos = 0
        while pos < length:
            idx = buf.find(dev, pos, length)
            if idx < 0:
                break
            start = max(0, idx - BACKWARD_SCAN_STEPS * 8)
            p = ((idx - 8) // 8) * 8
            while p >= start:
                (ptr,) = struct.unpack_from("<Q", buf, p)
                if is_plausible_pointer(ptr):
                    found_ptrs.append(ptr)
                p -= 8
            pos = idx + len(dev)


def read_process_bytes(handle: int, address: int, size: int) -> Optional[bytes]:
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ok = ReadProcessMemory(handle, ctypes.c_void_p(address), buf, size, ctypes.byref(bytes_read))
    if not ok or bytes_read.value == 0:
        return None
    return buf.raw[: bytes_read.value]


def verify_raw_key_optional(
    key: bytes,
    first_page: Optional[bytes],
    page_size: int = 4096,
    kdf_iter: int = 4000,
    reserve: int = 48,
) -> Optional[bool]:
    """若提供样本数据库首页，做轻量 HMAC/AES 校验；未提供则返回 None。"""
    if not first_page or len(first_page) < page_size:
        return None
    salt = first_page[:16]
    iv_start = page_size - reserve
    hmac_start = iv_start + 16
    hmac_end = hmac_start + 32
    if iv_start <= 16 or hmac_end > page_size:
        return None

    derived = hashlib.pbkdf2_hmac("sha512", key, salt, iterations=kdf_iter, dklen=64)
    enc_key = derived[:32]
    hmac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, hmac_salt, iterations=2, dklen=32)

    stored_hmac = first_page[hmac_start:hmac_end]
    mac_input = first_page[16:hmac_start] + (1).to_bytes(4, "little")
    calc_hmac = hmac.new(mac_key, mac_input, hashlib.sha512).digest()[:32]
    if not hmac.compare_digest(calc_hmac, stored_hmac):
        return False

    if Cipher is not None and algorithms is not None and modes is not None:
        iv = first_page[iv_start:hmac_start]
        dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
        _ = dec.update(first_page[16:iv_start]) + dec.finalize()
    return True


def dump_keys_from_pid(
    pid: int,
    proc_name: str,
    first_page: Optional[bytes],
    max_print: int = 50,
    stop_on_verified: bool = False,
) -> None:
    handle = OpenProcess(PROCESS_ALL_ACCESS, False, wintypes.DWORD(pid))
    if not handle:
        err = ctypes.get_last_error()
        handle = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, wintypes.DWORD(pid))
        if not handle:
            print(f"[!] 无法打开进程 PID={pid} ({proc_name})，错误码={err}（请尝试以管理员身份运行）", flush=True)
            return

    try:
        regions = enumerate_private_committed_regions(handle)
        print(f"[*] PID={pid} ({proc_name}) 私有已提交可读区域数: {len(regions)}", flush=True)

        candidate_ptrs: list[int] = []
        scanned_bytes = 0
        log_step = 256 * 1024 * 1024
        next_log = log_step

        for base, size in regions:
            offset = 0
            while offset < size:
                to_read = min(CHUNK_SIZE + OVERLAP_SIZE, size - offset)
                chunk = read_process_bytes(handle, base + offset, to_read)
                if chunk:
                    scan_pattern_a(chunk, len(chunk), candidate_ptrs)
                    scan_pattern_b(chunk, len(chunk), candidate_ptrs)
                    scanned_bytes += len(chunk)
                    if scanned_bytes >= next_log:
                        print(f"[*] PID={pid} 已扫描 {scanned_bytes // (1024 * 1024)} MB...", flush=True)
                        next_log += log_step
                offset += CHUNK_SIZE

        print(f"[*] PID={pid} 收集到 {len(candidate_ptrs)} 个候选指针，开始读取并打印候选 key...", flush=True)

        seen_ptrs: set[int] = set()
        seen_keys_hex: set[str] = set()
        printed = 0

        for ptr in candidate_ptrs:
            if ptr in seen_ptrs:
                continue
            seen_ptrs.add(ptr)

            key_bytes = read_process_bytes(handle, ptr, KEY_SIZE)
            if not key_bytes or not looks_like_key(key_bytes):
                continue

            key_hex = key_bytes.hex()
            if key_hex in seen_keys_hex:
                continue
            seen_keys_hex.add(key_hex)

            verified = verify_raw_key_optional(key_bytes, first_page)
            status_tag = ""
            if verified is True:
                status_tag = " [VERIFIED=TRUE]"
            elif verified is False:
                status_tag = " [VERIFIED=FALSE]"

            print(f"[KEY] pid={pid} ptr=0x{ptr:016X} raw_key={key_hex}{status_tag}", flush=True)
            printed += 1

            if stop_on_verified and verified is True:
                print(f"[+] 已找到校验通过的密钥，提前结束 PID={pid} 扫描。", flush=True)
                return

            if max_print > 0 and printed >= max_print:
                print(f"[*] 已达到打印上限 (--max-print {max_print})，停止继续打印。", flush=True)
                return

        print(f"[*] PID={pid} 扫描完成，共打印 {printed} 个不重复候选 key。", flush=True)
    finally:
        CloseHandle(handle)


def main() -> int:
    parser = argparse.ArgumentParser(description="Windows 独立脚本：扫描微信进程内存并打印候选 rawKey")
    parser.add_argument("--pid", type=int, nargs="*", default=None, help="指定一个或多个目标 PID（不传则自动查找微信进程）")
    parser.add_argument("--db", type=Path, default=None, help="可选：传入任一加密 .db 文件路径用于校验/对照")
    parser.add_argument("--max-print", type=int, default=50, help="最多打印多少个候选 key（0 表示不限制，默认 50）")
    parser.add_argument("--stop-on-verified", action="store_true", help="配合 --db 使用：一旦校验通过即停止")
    args = parser.parse_args()

    first_page: Optional[bytes] = None
    if args.db:
        if args.db.is_file():
            first_page = args.db.read_bytes()[:4096]
            print(f"[*] 已加载校验库: {args.db} (salt={first_page[:16].hex()})", flush=True)
        else:
            print(f"[!] 指定的 --db 不存在: {args.db}", flush=True)

    targets = find_target_pids(args.pid)
    if not targets:
        print("[!] 未找到运行中的 Weixin.exe / WeChat.exe / WeChatAppEx.exe 进程。", flush=True)
        return 1

    for pid, name in targets:
        dump_keys_from_pid(
            pid=pid,
            proc_name=name,
            first_page=first_page,
            max_print=args.max_print,
            stop_on_verified=args.stop_on_verified,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())