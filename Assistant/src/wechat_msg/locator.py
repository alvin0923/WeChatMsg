"""Step 1: Locate WeChat 4.0 process status and on-disk db_storage directories."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import re
from pathlib import Path
from typing import Optional

from .models import AccountStorage, DatabaseTarget, ProcessStatus

SQLITE_HEADER = b"SQLite format 3\x00"

# Core databases needed for minimal viewer (sessions, contacts, numeric message shards)
_CORE_DB_RE = re.compile(
    r"^(?:session/session\.db|contact/contact\.db|message/message_\d+\.db)$",
    re.IGNORECASE,
)


def _list_windows_processes() -> list[tuple[str, int]]:
    """Enumerate running (exe_name, pid) tuples via CreateToolhelp32Snapshot."""
    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE or not snapshot:
        return []

    results: list[tuple[str, int]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                results.append((entry.szExeFile, int(entry.th32ProcessID)))
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snapshot)
    return results


def detect_wechat_process() -> ProcessStatus:
    """Check whether Weixin.exe (4.0+) or WeChat.exe (3.x) is running.

    This is a read-only OS process-list check and does not open target process
    handles or read process memory.
    """
    if os.name != "nt":
        return ProcessStatus(is_running=False)

    processes = _list_windows_processes()
    for image_name in ("Weixin.exe", "WeChat.exe"):
        pids = tuple(pid for name, pid in processes if name.lower() == image_name.lower())
        if pids:
            return ProcessStatus(
                is_running=True,
                process_name=image_name,
                pids=pids,
            )

    return ProcessStatus(is_running=False)


def _read_registry_file_save_path() -> Optional[Path]:
    """Read custom Weixin file save path from Windows Registry if present."""
    if os.name != "nt":
        return None
    try:
        import winreg

        for subkey in (r"Software\Tencent\Weixin", r"Software\Tencent\WeChat"):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                    val, _ = winreg.QueryValueEx(key, "FileSavePath")
                    if isinstance(val, str) and val.strip():
                        p = Path(val.strip())
                        if p.exists():
                            return p
            except OSError:
                continue
    except ImportError:
        return None
    return None


def _read_xwechat_ini_paths() -> list[Path]:
    """Read custom xwechat_files / MyDocument paths from AppData Tencent xwechat ini files."""
    if os.name != "nt":
        return []
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return []
    config_dir = Path(appdata) / "Tencent" / "xwechat" / "config"
    if not config_dir.exists() or not config_dir.is_dir():
        return []

    found: list[Path] = []
    try:
        ini_files = sorted(config_dir.glob("*.ini"))
    except OSError:
        return []

    for ini_file in ini_files:
        try:
            text = ini_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";", "[")):
                continue
            # Handle both key=value and key: value formats
            for sep in ("=", ":"):
                if sep in stripped:
                    _, raw_val = stripped.split(sep, 1)
                    val = raw_val.strip().strip('"').strip("'")
                    if len(val) >= 3 and val[1] == ":":
                        p = Path(val)
                        found.append(p / "xwechat_files")
                        found.append(p)
                    break
    return found


def find_xwechat_root_candidates() -> list[Path]:
    """Return candidate directories where WeChat 4.0 xwechat_files may live."""
    candidates: list[Path] = []
    home = Path.home()
    userprofile = Path(os.environ.get("USERPROFILE", str(home)))

    reg_path = _read_registry_file_save_path()
    if reg_path:
        candidates.append(reg_path / "xwechat_files")
        candidates.append(reg_path)

    candidates.extend(_read_xwechat_ini_paths())

    candidates.extend(
        [
            home / "xwechat_files",
            userprofile / "xwechat_files",
            home / "Documents" / "xwechat_files",
            userprofile / "Documents" / "xwechat_files",
            home / "OneDrive" / "Documents" / "xwechat_files",
        ]
    )

    seen: set[Path] = set()
    existing: list[Path] = []
    for cand in candidates:
        try:
            if not cand.exists() or not cand.is_dir():
                continue
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved not in seen:
            seen.add(resolved)
            existing.append(resolved)
    return existing


def inspect_db_header(db_path: Path) -> tuple[str, bool]:
    """Read the first 16 bytes of a .db file to extract its salt hex and plaintext flag."""
    try:
        with db_path.open("rb") as f:
            header = f.read(16)
    except OSError:
        return "", False

    is_plaintext = header == SQLITE_HEADER
    salt_hex = "" if is_plaintext else header.hex()
    return salt_hex, is_plaintext


def scan_db_storage(
    db_storage_dir: Path,
    wxid: Optional[str] = None,
    account_dir: Optional[Path] = None,
    core_only: bool = True,
) -> AccountStorage:
    """Scan a WeChat 4.0 db_storage directory and collect DatabaseTarget metadata."""
    db_storage_dir = db_storage_dir.resolve()
    resolved_account = (account_dir or db_storage_dir.parent).resolve()
    resolved_wxid = wxid or resolved_account.name

    targets: list[DatabaseTarget] = []
    for db_file in sorted(db_storage_dir.rglob("*.db")):
        rel_path = db_file.relative_to(db_storage_dir).as_posix()
        if core_only and not _CORE_DB_RE.match(rel_path):
            continue
        salt_hex, is_plaintext = inspect_db_header(db_file)
        targets.append(
            DatabaseTarget(
                rel_path=rel_path,
                db_name=db_file.name,
                db_path=db_file,
                account_dir=resolved_account,
                wxid=resolved_wxid,
                salt_hex=salt_hex,
                is_plaintext=is_plaintext,
            )
        )

    return AccountStorage(
        wxid=resolved_wxid,
        account_dir=resolved_account,
        db_storage_dir=db_storage_dir,
        databases=tuple(targets),
    )


def _account_sort_key(account: AccountStorage) -> float:
    """Sort accounts by most recently modified core database / directory."""
    latest = 0.0
    for target in account.databases:
        try:
            latest = max(latest, target.db_path.stat().st_mtime)
        except OSError:
            continue
    if latest == 0.0:
        try:
            latest = account.db_storage_dir.stat().st_mtime
        except OSError:
            latest = 0.0
    return latest


def discover_accounts(
    custom_path: Optional[Path] = None,
    core_only: bool = True,
) -> list[AccountStorage]:
    """Discover WeChat 4.0 account db_storage directories automatically or from a path."""
    accounts: list[AccountStorage] = []

    if custom_path is not None:
        p = custom_path.expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(f"Specified path does not exist: {p}")
        if p.name == "db_storage" and p.is_dir():
            return [scan_db_storage(p, core_only=core_only)]
        if (p / "db_storage").is_dir():
            return [scan_db_storage(p / "db_storage", wxid=p.name, account_dir=p, core_only=core_only)]
        # Otherwise treat custom_path as an xwechat_files root
        for child in sorted(p.iterdir()):
            db_storage = child / "db_storage"
            if child.is_dir() and db_storage.is_dir():
                accounts.append(
                    scan_db_storage(db_storage, wxid=child.name, account_dir=child, core_only=core_only)
                )
        accounts.sort(key=_account_sort_key, reverse=True)
        return accounts

    seen_storage: set[Path] = set()
    for root in find_xwechat_root_candidates():
        if root.name == "db_storage":
            if root not in seen_storage:
                seen_storage.add(root)
                accounts.append(scan_db_storage(root, core_only=core_only))
            continue
        for child in sorted(root.iterdir()):
            db_storage = child / "db_storage"
            if child.is_dir() and db_storage.is_dir() and db_storage.resolve() not in seen_storage:
                seen_storage.add(db_storage.resolve())
                accounts.append(
                    scan_db_storage(db_storage, wxid=child.name, account_dir=child, core_only=core_only)
                )

    accounts.sort(key=_account_sort_key, reverse=True)
    return accounts
