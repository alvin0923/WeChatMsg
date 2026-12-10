"""Shared helpers for the wechat-dump skill (Windows, WeChat 4.x).

Read-only: nothing here writes to the WeChat data directory.
"""
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import json
import os
import struct
import sys

# Logs may contain non-ASCII text; force UTF-8 so redirected output is not mangled by the Windows GBK code page.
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
RESERVE_SZ = 80  # IV(16) + HMAC(64)
SQLITE_HDR = b"SQLite format 3\x00"

# com.Tencent.WCDB.Config.Cipher blob mask (see wcdb-key-tool).
MASK = bytes.fromhex("d2c7442458020000004889442450488b450048844c2448488944254048584c24")
NEEDLE = b"com.Tencent.WCDB.Config.Cipher"
BLOB_MAX = 1024
MAX_USER = 0x0000_8000_0000_0000

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
bcrypt = ctypes.WinDLL("bcrypt")

k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]


k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]

READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}


def find_weixin_pids():
    """Find Weixin.exe PIDs without toolhelp (works when enumeration is filtered)."""
    out = []
    for pid in range(4, 120000, 4):
        h = k32.OpenProcess(0x0400, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            continue
        try:
            buf = ctypes.create_unicode_buffer(512)
            n = wt.DWORD(512)
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
                p = buf.value.lower()
                if p.endswith("weixin.exe") or p.endswith("wechat.exe"):
                    out.append(pid)
        finally:
            k32.CloseHandle(h)
    return out


def open_full(pid):
    return k32.OpenProcess(0x0010 | 0x0400, False, pid)  # VM_READ | QUERY_LIMITED


def read_mem(h, addr, size):
    if not addr or size <= 0 or size > (64 << 20):
        return None
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)) and got.value:
        return buf.raw[:got.value]
    return None


def enum_regions(h):
    regs = []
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


def chunks(h, regs, chunk=2 << 20, overlap=0):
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


def u64(data, off):
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, off)[0]


def verify_page1(enc_key, page1):
    """SQLCipher 4 page-1 HMAC check: mac_key = PBKDF2-SHA512(key, salt^0x3a, 2)."""
    mac_salt = bytes(b ^ 0x3A for b in page1[:SALT_SZ])
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
    hm = hmac_mod.new(mac_key, page1[SALT_SZ:PAGE_SZ - RESERVE_SZ + IV_SZ], hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hm.digest() == page1[PAGE_SZ - HMAC_SZ:PAGE_SZ]


def key_ok(b):
    return len(b) == 32 and len(set(b)) >= 15 and b != b"\x00" * 32 and b != b"\xff" * 32


class AES:
    """AES-256-CBC via Windows CNG (no third-party crypto needed)."""

    bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.c_wchar_p,
                                                  ctypes.c_wchar_p, ctypes.c_ulong]
    bcrypt.BCryptSetProperty.argtypes = [wt.HANDLE, ctypes.c_wchar_p, ctypes.c_char_p,
                                         ctypes.c_ulong, ctypes.c_ulong]
    bcrypt.BCryptGenerateSymmetricKey.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HANDLE), ctypes.c_char_p,
                                                  ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    bcrypt.BCryptDecrypt.argtypes = [wt.HANDLE, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p,
                                     ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong,
                                     ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]

    def __init__(self, key):
        self.alg = wt.HANDLE()
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(self.alg), "AES", None, 0) != 0:
            raise OSError("BCryptOpenAlgorithmProvider failed")
        mode = ("ChainingModeCBC\x00").encode("utf-16-le")
        if bcrypt.BCryptSetProperty(self.alg, "ChainingMode", mode, len(mode), 0) != 0:
            raise OSError("BCryptSetProperty failed")
        self.hkey = wt.HANDLE()
        if bcrypt.BCryptGenerateSymmetricKey(self.alg, ctypes.byref(self.hkey), None, 0,
                                             key, len(key), 0) != 0:
            raise OSError("BCryptGenerateSymmetricKey failed")

    def dec(self, iv, data):
        ivb = ctypes.create_string_buffer(iv, IV_SZ)
        out = ctypes.create_string_buffer(len(data))
        n = ctypes.c_ulong(0)
        st = bcrypt.BCryptDecrypt(self.hkey, data, len(data), None, ivb, IV_SZ,
                                  out, len(out), ctypes.byref(n), 0)
        if st != 0:
            raise OSError(f"BCryptDecrypt failed {st:#x}")
        return out.raw[:n.value]

    def close(self):
        bcrypt.BCryptDestroyKey(self.hkey)
        bcrypt.BCryptCloseAlgorithmProvider(self.alg, 0)


def collect_dbs(root):
    """All encrypted .db files under root with their salt + first page."""
    out = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if not name.endswith(".db") or name.endswith("-shm") or name.endswith("-wal"):
                continue
            p = os.path.join(dirpath, name)
            try:
                if os.path.getsize(p) < PAGE_SZ:
                    continue
                with open(p, "rb") as f:
                    page1 = f.read(PAGE_SZ)
            except OSError:
                continue
            if page1[:16] == SQLITE_HDR:
                continue  # already plaintext
            out.append({"rel": os.path.relpath(p, root).replace("\\", "/"),
                        "path": p, "salt": page1[:SALT_SZ].hex(), "page1": page1})
    return out


def decrypt_db(db_path, key_hex, out_path, limit_pages=None):
    enc_key = bytes.fromhex(key_hex)
    size = os.path.getsize(db_path)
    total = (size + PAGE_SZ - 1) // PAGE_SZ
    if limit_pages:
        total = min(total, limit_pages)
    with open(db_path, "rb") as f:
        page1 = f.read(PAGE_SZ)
    if len(page1) < PAGE_SZ:
        page1 = page1 + b"\x00" * (PAGE_SZ - len(page1))
    if not verify_page1(enc_key, page1):
        return False, "hmac-fail", 0
    aes = AES(enc_key)
    try:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        pad = b"\x00" * RESERVE_SZ
        with open(db_path, "rb") as fin, open(out_path, "wb") as fout:
            for pgno in range(1, total + 1):
                page = fin.read(PAGE_SZ)
                if len(page) < PAGE_SZ:
                    page = page + b"\x00" * (PAGE_SZ - len(page))
                if pgno == 1:
                    iv = page[PAGE_SZ - RESERVE_SZ:PAGE_SZ - RESERVE_SZ + IV_SZ]
                    pt = aes.dec(iv, page[SALT_SZ:PAGE_SZ - RESERVE_SZ])
                    fout.write(SQLITE_HDR + pt + pad)
                else:
                    iv = page[PAGE_SZ - RESERVE_SZ:PAGE_SZ - RESERVE_SZ + IV_SZ]
                    pt = aes.dec(iv, page[:PAGE_SZ - RESERVE_SZ])
                    fout.write(pt + pad)
    finally:
        aes.close()
    return True, "ok", total


def candidate_data_roots():
    """Guess WeChat 4.x data roots (the dir that contains all_users/)."""
    cands = []
    home = os.path.expanduser("~")
    cands += [os.path.join(home, "Documents", "xwechat_files"),
              os.path.join(home, "Documents", "WeChat Files"),
              os.path.join(home, "Desktop", "xwechat_files")]
    for drive in "CDEFGHIJ":
        cands += [f"{drive}:\\WeChatData\\xwechat_files",
                  f"{drive}:\\xwechat_files",
                  f"{drive}:\\WeChat Files"]
    return [c for c in cands if os.path.isdir(c)]


def pick_data_root(explicit=None):
    if explicit:
        return os.path.abspath(explicit)
    found = candidate_data_roots()
    if not found:
        raise SystemExit("WeChat data dir not found; pass --data-root (the directory that contains all_users and the wxid_* folders)")
    if len(found) > 1:
        print("Multiple candidate data dirs found; using the first one. Use --data-root to choose another:")
        for f in found:
            print("  ", f)
    return found[0]


def list_accounts(data_root):
    out = []
    for name in sorted(os.listdir(data_root)):
        p = os.path.join(data_root, name)
        if os.path.isdir(p) and (name.startswith("wxid_") or name in ("all_users",)):
            if name == "all_users":
                continue
            if os.path.isdir(os.path.join(p, "db_storage")):
                out.append({"account": name, "path": p})
    return out


def load_keys(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("keys", data)


def save_keys(path, keys, remaining):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"keys": keys, "remaining_salts": sorted(remaining)}, f, indent=1)