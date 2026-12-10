"""独立验证脚本：自动提取微信 4.x 数据库密钥并解密验证前 10 条会话记录。

功能：
1. 自动查找运行中的 Weixin.exe / WeChat.exe PID（支持 --pid 指定）
2. 自动定位 xwechat_files 数据根目录（支持 --data-root 指定）
3. 扫描内存提取各数据库对应的 raw enc_key 并打印
4. 解密 session/session.db 到临时文件并读取前 10 条会话记录做数据验证（不修改原始文件）
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import os
import re
import sqlite3
import struct
import sys
import tempfile
import time

# 强制 UTF-8 输出，防止 Windows 控制台 GBK 乱码
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80  # IV(16) + HMAC-SHA512(64)
SQLITE_HDR = b"SQLite format 3\x00"

MASK = bytes.fromhex("d2c7442458020000004889442450488b450048844c2448488944254048584c24")
NEEDLE = b"com.Tencent.WCDB.Config.Cipher"
BLOB_MAX = 1024
MAX_USER = 0x0000_8000_0000_0000
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
LIT_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
bcrypt = ctypes.WinDLL("bcrypt")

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
k32.QueryFullProcessImageNameW.argtypes = [
    wt.HANDLE,
    wt.DWORD,
    wt.LPWSTR,
    ctypes.POINTER(wt.DWORD),
]


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]


class WinAES256CBC:
    """基于 Windows CNG (bcrypt.dll) 的 AES-256-CBC 解密器，无需第三方依赖。"""

    bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(wt.HANDLE),
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_ulong,
    ]
    bcrypt.BCryptSetProperty.argtypes = [
        wt.HANDLE,
        ctypes.c_wchar_p,
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    bcrypt.BCryptGenerateSymmetricKey.argtypes = [
        wt.HANDLE,
        ctypes.POINTER(wt.HANDLE),
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    bcrypt.BCryptDecrypt.argtypes = [
        wt.HANDLE,
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_ulong,
    ]
    bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]

    def __init__(self, key: bytes) -> None:
        self.alg = wt.HANDLE()
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(self.alg), "AES", None, 0) != 0:
            raise OSError("BCryptOpenAlgorithmProvider failed")
        mode = "ChainingModeCBC\x00".encode("utf-16-le")
        if bcrypt.BCryptSetProperty(self.alg, "ChainingMode", mode, len(mode), 0) != 0:
            raise OSError("BCryptSetProperty failed")
        self.hkey = wt.HANDLE()
        if (
            bcrypt.BCryptGenerateSymmetricKey(
                self.alg, ctypes.byref(self.hkey), None, 0, key, len(key), 0
            )
            != 0
        ):
            raise OSError("BCryptGenerateSymmetricKey failed")

    def decrypt(self, iv: bytes, data: bytes) -> bytes:
        ivb = ctypes.create_string_buffer(iv, IV_SZ)
        out = ctypes.create_string_buffer(len(data))
        n = ctypes.c_ulong(0)
        st = bcrypt.BCryptDecrypt(
            self.hkey, data, len(data), None, ivb, IV_SZ, out, len(out), ctypes.byref(n), 0
        )
        if st != 0:
            raise OSError(f"BCryptDecrypt failed: {st:#x}")
        return out.raw[: n.value]

    def close(self) -> None:
        bcrypt.BCryptDestroyKey(self.hkey)
        bcrypt.BCryptCloseAlgorithmProvider(self.alg, 0)


def find_weixin_pids() -> list[int]:
    """扫描当前运行中的 Weixin.exe / WeChat.exe PID。"""
    pids: list[int] = []
    for pid in range(4, 120000, 4):
        h = k32.OpenProcess(0x0400, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            continue
        try:
            buf = ctypes.create_unicode_buffer(512)
            n = wt.DWORD(512)
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
                exe = buf.value.lower()
                if exe.endswith("weixin.exe") or exe.endswith("wechat.exe"):
                    pids.append(pid)
        finally:
            k32.CloseHandle(h)
    return pids


def candidate_data_roots() -> list[str]:
    """自动探测常见的微信 4.x 数据根目录。"""
    home = os.path.expanduser("~")
    cands = [
        os.path.join(home, "xwechat_files"),
        os.path.join(home, "Documents", "xwechat_files"),
        os.path.join(home, "Documents", "WeChat Files"),
        os.path.join(home, "Desktop", "xwechat_files"),
    ]
    for drive in "CDEFGHIJ":
        cands.extend(
            [
                f"{drive}:\\WeChatData\\xwechat_files",
                f"{drive}:\\xwechat_files",
                f"{drive}:\\WeChat Files",
            ]
        )
    seen: list[str] = []
    for c in cands:
        norm = os.path.abspath(c)
        if os.path.isdir(norm) and norm not in seen:
            seen.append(norm)
    return seen


def pick_data_root(explicit: str | None) -> str:
    if explicit:
        path = os.path.abspath(explicit)
        if not os.path.isdir(path):
            raise SystemExit(f"指定的 --data-root 不存在: {path}")
        return path

    found = candidate_data_roots()
    if not found:
        raise SystemExit("未自动找到微信数据目录，请通过 --data-root 显式指定（包含 wxid_* 的目录）")

    # 优先选择包含 wxid_* 子目录的路径
    for path in found:
        try:
            if any(name.startswith("wxid_") for name in os.listdir(path)):
                return path
        except OSError:
            continue
    return found[0]


def collect_dbs(root: str, account_filter: str | None = None) -> list[dict]:
    """收集目录下所有加密的 .db 文件及其 salt 和首页数据。"""
    out: list[dict] = []
    for dirpath, _dirs, files in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        if account_filter and not rel_dir.startswith(account_filter):
            continue
        for name in files:
            if not name.endswith(".db") or name.endswith("-shm") or name.endswith("-wal"):
                continue
            full_path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(full_path) < PAGE_SZ:
                    continue
                with open(full_path, "rb") as f:
                    page1 = f.read(PAGE_SZ)
            except OSError:
                continue
            if len(page1) < PAGE_SZ or page1[:16] == SQLITE_HDR:
                continue
            rel = os.path.relpath(full_path, root).replace("\\", "/")
            out.append(
                {
                    "rel": rel,
                    "path": full_path,
                    "salt": page1[:SALT_SZ].hex(),
                    "page1": page1,
                }
            )
    return out


def read_mem(h: wt.HANDLE, addr: int, size: int) -> bytes | None:
    if not addr or size <= 0 or size > (64 << 20):
        return None
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)) and got.value:
        return buf.raw[: got.value]
    return None


def enum_regions(h: wt.HANDLE) -> list[tuple[int, int]]:
    regs: list[tuple[int, int]] = []
    addr = 0
    mbi = MBI()
    while addr < 0x7FFFFFFF0000:
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if mbi.State == 0x1000 and mbi.Protect in READABLE and 0 < size < (500 << 20):
            regs.append((base, size))
        nxt = base + size
        if nxt <= addr:
            break
        addr = nxt
    return regs


def iter_chunks(h: wt.HANDLE, regs: list[tuple[int, int]], chunk: int = 2 << 20, overlap: int = 0):
    for base, size in regs:
        off = 0
        tail = b""
        tail_base = base
        while off < size:
            cur = min(chunk, size - off)
            data = read_mem(h, base + off, cur) or b""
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


def u64(data: bytes, off: int) -> int:
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, off)[0]


def key_ok(b: bytes) -> bool:
    return len(b) == 32 and len(set(b)) >= 15 and b != b"\x00" * 32 and b != b"\xff" * 32


def verify_page1(enc_key: bytes, page1: bytes) -> bool:
    """SQLCipher 4 首页 HMAC-SHA512 校验。"""
    mac_salt = bytes(b ^ 0x3A for b in page1[:SALT_SZ])
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
    hm = hmac_mod.new(mac_key, page1[SALT_SZ : PAGE_SZ - RESERVE_SZ + IV_SZ], hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hm.digest() == page1[PAGE_SZ - HMAC_SZ : PAGE_SZ]


def decode_blob(blob: bytes) -> list[tuple[str, str | None]]:
    dec = bytes(v ^ MASK[i % len(MASK)] for i, v in enumerate(blob))
    out: list[tuple[str, str | None]] = []
    for m in LIT_RE.finditer(dec):
        run = m.group(1).decode().lower()
        starts = [0]
        if len(run) > 96:
            starts += list(range(0, len(run) - 63, 32))
            starts.append(len(run) - 64)
        for s in dict.fromkeys(starts):
            if s < 0 or s + 64 > len(run):
                continue
            try:
                k = bytes.fromhex(run[s : s + 64])
            except ValueError:
                continue
            if not key_ok(k):
                continue
            salt = run[s + 64 : s + 96] if s + 96 <= len(run) else None
            if (k.hex(), salt) not in out:
                out.append((k.hex(), salt))
    return out


def extract_keys_from_pids(pids: list[int], by_salt: dict[str, list[dict]]) -> dict[str, str]:
    """扫描进程中的 WCDB Cipher Config，返回 {salt_hex: enc_key_hex}。"""
    remaining = set(by_salt.keys())
    keymap: dict[str, str] = {}
    t0 = time.time()

    for pid in pids:
        if not remaining:
            break
        h = k32.OpenProcess(0x0010 | 0x0400, False, pid)  # VM_READ | QUERY_LIMITED
        if not h:
            print(f"[!] PID {pid}: OpenProcess 失败 (err={ctypes.get_last_error()})，请确认权限一致")
            continue

        try:
            regs = enum_regions(h)
            needle_addrs: set[int] = set()
            for base, data in iter_chunks(h, regs, overlap=len(NEEDLE) - 1):
                pos = data.find(NEEDLE)
                while pos >= 0:
                    needle_addrs.add(base + pos)
                    pos = data.find(NEEDLE, pos + 1)

            print(f"[*] PID {pid}: 可读内存区={len(regs)}, 命中特征字符串={len(needle_addrs)}")
            if not needle_addrs:
                continue

            patterns = [(struct.pack("<Q", a) + struct.pack("<Q", len(NEEDLE)), a) for a in needle_addrs]
            cand: set[tuple[str, str | None]] = set()

            for base, data in iter_chunks(h, regs, overlap=0x80):
                if not remaining:
                    break
                for pat, _addr in patterns:
                    pos = data.find(pat)
                    while pos >= 0:
                        qaddr = base + pos
                        node = read_mem(h, qaddr - 0x10, 0x50)
                        if (
                            node
                            and len(node) >= 0x40
                            and u64(node, 0x10) in needle_addrs
                            and u64(node, 0x18) == len(NEEDLE)
                        ):
                            cfg = u64(node, 0x28)
                            if 0x10000 <= cfg < MAX_USER:
                                obj = read_mem(h, cfg + 0x88, 0x28)
                                if obj and len(obj) >= 0x18:
                                    dptr, dlen = u64(obj, 0x8), u64(obj, 0x10)
                                    if 0 < dlen <= BLOB_MAX and 0x10000 <= dptr < MAX_USER:
                                        blob = read_mem(h, dptr, int(dlen))
                                        if blob and len(blob) == dlen:
                                            for khex, salt in decode_blob(blob):
                                                if (khex, salt) in cand:
                                                    continue
                                                cand.add((khex, salt))
                                                k = bytes.fromhex(khex)
                                                targets = [salt] if salt in remaining else list(remaining)
                                                for s in targets:
                                                    for d in by_salt.get(s, []):
                                                        if verify_page1(k, d["page1"]):
                                                            keymap[s] = khex
                                                            remaining.discard(s)
                                                            break
                        pos = data.find(pat, pos + 1)

            print(
                f"[*] PID {pid}: 候选数={len(cand)}, 已匹配密钥={len(keymap)}, 耗时={time.time() - t0:.1f}s"
            )
        finally:
            k32.CloseHandle(h)

    return keymap


def decrypt_db_to_file(db_path: str, key_hex: str, out_path: str) -> None:
    """将单个 SQLCipher 数据库解密写入 out_path。"""
    enc_key = bytes.fromhex(key_hex)
    size = os.path.getsize(db_path)
    total_pages = (size + PAGE_SZ - 1) // PAGE_SZ

    with open(db_path, "rb") as f:
        page1 = f.read(PAGE_SZ)
    if len(page1) < PAGE_SZ:
        page1 += b"\x00" * (PAGE_SZ - len(page1))
    if not verify_page1(enc_key, page1):
        raise ValueError("首页 HMAC 校验失败")

    aes = WinAES256CBC(enc_key)
    try:
        pad = b"\x00" * RESERVE_SZ
        with open(db_path, "rb") as fin, open(out_path, "wb") as fout:
            for pgno in range(1, total_pages + 1):
                page = fin.read(PAGE_SZ)
                if len(page) < PAGE_SZ:
                    page += b"\x00" * (PAGE_SZ - len(page))
                iv = page[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + IV_SZ]
                if pgno == 1:
                    pt = aes.decrypt(iv, page[SALT_SZ : PAGE_SZ - RESERVE_SZ])
                    fout.write(SQLITE_HDR + pt + pad)
                else:
                    pt = aes.decrypt(iv, page[: PAGE_SZ - RESERVE_SZ])
                    fout.write(pt + pad)
    finally:
        aes.close()


def inspect_top_sessions(session_db_path: str, limit: int = 10) -> None:
    """读取解密后的 session.db 并打印前 N 条会话记录验证数据可用性。"""
    con = sqlite3.connect(f"file:{session_db_path}?mode=ro", uri=True)
    try:
        tables = [
            r[0]
            for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
        ]
        print(f"    数据库表列表: {tables}")

        target_table = None
        for candidate in ("SessionTable", "session", "Session"):
            if candidate in tables:
                target_table = candidate
                break
        if not target_table and tables:
            target_table = tables[0]

        if not target_table:
            print("    [!] 未找到可用数据表")
            return

        cols = [r[1] for r in con.execute(f"PRAGMA table_info({target_table})").fetchall()]
        print(f"    使用表 [{target_table}]，字段: {cols}")

        # 优先选取常见展示字段，若结构不同则回退为 SELECT *
        preferred = [
            c
            for c in ("username", "summary", "last_timestamp", "sort_timestamp", "unread_count", "nick_name")
            if c in cols
        ]
        select_expr = ", ".join(preferred) if preferred else "*"
        order_col = next((c for c in ("sort_timestamp", "last_timestamp", "rowid") if c in cols), "rowid")

        rows = con.execute(
            f"SELECT {select_expr} FROM {target_table} ORDER BY {order_col} DESC LIMIT ?",
            (limit,),
        ).fetchall()

        print(f"    前 {len(rows)} 条记录:")
        for idx, row in enumerate(rows, 1):
            print(f"      [{idx:02d}] {row}")
    finally:
        con.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="提取微信 4.x 密钥并解密 session.db 验证前 10 条会话")
    ap.add_argument("--data-root", help="微信数据根目录（包含 wxid_* 的 xwechat_files 目录）")
    ap.add_argument("--pid", action="append", type=int, default=[], help="指定 Weixin.exe PID（可多次传入）")
    ap.add_argument("--account", help="可选：只处理指定账号目录名，如 wxid_xxx_017b")
    ap.add_argument("--limit", type=int, default=10, help="验证时打印的 session 条数（默认 10）")
    args = ap.parse_args()

    data_root = pick_data_root(args.data_root)
    print(f"[1/4] 数据目录: {data_root}")

    dbs = collect_dbs(data_root, account_filter=args.account)
    if not dbs:
        raise SystemExit("未扫描到任何加密 .db 文件，请检查 --data-root 或账号是否已登录")

    by_salt: dict[str, list[dict]] = {}
    for d in dbs:
        by_salt.setdefault(d["salt"], []).append(d)
    print(f"[2/4] 发现加密库: {len(dbs)} 个（去重 salt 数: {len(by_salt)}）")

    pids = args.pid or find_weixin_pids()
    if not pids:
        raise SystemExit("未找到运行中的 Weixin.exe / WeChat.exe 进程，请先登录微信或使用 --pid 指定")
    print(f"[3/4] 目标进程 PIDs: {pids}")

    keymap = extract_keys_from_pids(pids, by_salt)
    print(f"\n================ 提取到的密钥 ({len(keymap)}/{len(by_salt)}) ================")
    for d in dbs:
        khex = keymap.get(d["salt"])
        status = f"x'{khex}{d['salt']}'" if khex else "未找到"
        print(f"  {d['rel']:<36} | salt={d['salt']} | key={status}")

    # 寻找第一个已拿到密钥的 session.db 进行解密验证
    session_dbs = [d for d in dbs if d["rel"].endswith("session/session.db") and d["salt"] in keymap]
    if not session_dbs:
        print("\n[4/4] 未获取到 session.db 的密钥，跳过会话表读取验证。")
        return

    print(f"\n[4/4] 开始解密并验证 session.db（共 {len(session_dbs)} 个账号）...")
    for target in session_dbs:
        print(f"\n>>> 验证数据库: {target['rel']}")
        tmp_fd, tmp_path = tempfile.mkstemp(prefix="wx_session_verify_", suffix=".db")
        os.close(tmp_fd)
        try:
            decrypt_db_to_file(target["path"], keymap[target["salt"]], tmp_path)
            inspect_top_sessions(tmp_path, limit=args.limit)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


if __name__ == "__main__":
    main()