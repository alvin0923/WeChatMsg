from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import mmap
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def normalize_hex64(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    s = value.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s if _HEX64_RE.match(s) else None


def read_shared_memory_key(shm_name: str, size: int = 256) -> Optional[str]:
    """从命名共享内存读取候选密钥（首 4 字节小端长度 + 文本内容）。"""
    if not shm_name:
        return None
    try:
        shm = mmap.mmap(-1, size, tagname=shm_name, access=mmap.ACCESS_READ)
    except OSError:
        return None

    try:
        raw = shm.read(size)
        if len(raw) < 5:
            return None
        length = int.from_bytes(raw[:4], "little")
        if length <= 0 or length > size - 4 or 4 + length > len(raw):
            return None
        payload = raw[4 : 4 + length].decode("utf-8", errors="ignore").strip()
        return normalize_hex64(payload)
    finally:
        shm.close()


def verify_page_hmac(
    raw_key_hex: str,
    db_path: str,
    salt_hex: str,
    page_size: int = 4096,
    kdf_iter: int = 4000,
    reserve: int = 48,
) -> bool:
    """使用数据库首页与盐值校验 64 位 raw key 的 HMAC。"""
    key_clean = normalize_hex64(raw_key_hex)
    if not key_clean or not db_path:
        return False

    p = Path(db_path)
    if not p.is_file():
        return False

    first_page = p.read_bytes()[:page_size]
    if len(first_page) < page_size:
        return False

    if salt_hex and len(salt_hex.strip()) == 32:
        try:
            salt = bytes.fromhex(salt_hex.strip())
        except ValueError:
            salt = first_page[:16]
    else:
        salt = first_page[:16]

    iv_start = page_size - reserve
    hmac_start = iv_start + 16
    hmac_end = hmac_start + 32
    if iv_start <= 16 or hmac_end > page_size:
        return False

    raw_key = bytes.fromhex(key_clean)
    derived = hashlib.pbkdf2_hmac("sha512", raw_key, salt, iterations=kdf_iter, dklen=64)
    enc_key = derived[:32]
    hmac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, hmac_salt, iterations=2, dklen=32)

    stored_hmac = first_page[hmac_start:hmac_end]
    mac_input = first_page[16:hmac_start] + (1).to_bytes(4, "little")
    calc_hmac = hmac.new(mac_key, mac_input, hashlib.sha512).digest()[:32]
    return hmac.compare_digest(calc_hmac, stored_hmac)


def invoke_external_step(injector_path: Optional[Path], pid: int, dll_path: Optional[Path], shm_name: str) -> bool:
    """调用外部辅助程序（若已配置且存在），失败时安全返回 False。"""
    if not injector_path or not injector_path.is_file():
        return False
    cmd = [str(injector_path), "--pid", str(pid), "--shm", shm_name]
    if dll_path:
        cmd.extend(["--dll", str(dll_path)])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False)
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run_pipeline(
    pids: list[int],
    db_path: str,
    salt_hex: str,
    base_shm: str,
    injector_path: Optional[Path],
    dll_path: Optional[Path],
    wait_sec: float = 5.0,
    skip_verify: bool = False,
) -> Optional[str]:
    shm_targets = [base_shm] if base_shm else []
    for pid in pids:
        shm_name = f"Local\\WeChatKeyHook_{pid}"
        shm_targets.append(shm_name)
        invoke_external_step(injector_path, pid=pid, dll_path=dll_path, shm_name=shm_name)

    deadline = time.monotonic() + max(0.2, wait_sec)
    while time.monotonic() < deadline:
        for name in shm_targets:
            cand = read_shared_memory_key(name)
            if not cand:
                continue
            if skip_verify or verify_page_hmac(cand, db_path=db_path, salt_hex=salt_hex):
                return cand
        time.sleep(0.1)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Key helper pipeline")
    parser.add_argument("--wxid", default="")
    parser.add_argument("--db", default="")
    parser.add_argument("--salt", default="")
    parser.add_argument("--pids", default="")
    parser.add_argument("--shm", default="Local\\WeChatKeyHook_Demo")
    parser.add_argument("--injector", default="")
    parser.add_argument("--dll", default="")
    parser.add_argument("--wait-sec", type=float, default=5.0)
    parser.add_argument("--skip-verify", action="store_true")
    parser.add_argument("--rel-paths", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    pids = [int(x) for x in args.pids.split(",") if x.strip().isdigit()]
    injector_path = Path(args.injector) if args.injector else None
    dll_path = Path(args.dll) if args.dll else None

    key = run_pipeline(
        pids=pids,
        db_path=args.db,
        salt_hex=args.salt,
        base_shm=args.shm,
        injector_path=injector_path,
        dll_path=dll_path,
        wait_sec=args.wait_sec,
        skip_verify=args.skip_verify,
    )
    if not key:
        print("[key_helper] key verification failed or timed out", file=sys.stderr)
        return 1

    if args.json:
        rel_paths = [r.strip() for r in args.rel_paths.split(",") if r.strip()]
        if rel_paths:
            salt = args.salt.strip().lower()
            out = {rp: (f"x'{key}{salt}'" if len(salt) == 32 else key) for rp in rel_paths}
        else:
            out = {"key": key}
        print(json.dumps(out, ensure_ascii=False))
    else:
        print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main())