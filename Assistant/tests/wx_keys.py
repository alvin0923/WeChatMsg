"""Extract per-database SQLCipher keys from a running WeChat 4.x process.

Approach (wcdb-key-tool): scan readable private memory for the UTF-8 string
"com.Tencent.WCDB.Config.Cipher" (a std::string inside the config object), follow
the SSO pointer pair to the config struct, read the XOR-masked cipher blob, decode
x'<64hex>' candidates, and confirm each against a database's page-1 HMAC.

Read-only: opens processes with VM_READ only.

Usage:
  python wx_keys.py [--data-root DIR] [--out keys.json] [--pid PID ...]
"""
import argparse
import json
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wx_common as wx  # noqa: E402

LIT_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")


def decode_blob(blob):
    dec = bytes(v ^ wx.MASK[i % len(wx.MASK)] for i, v in enumerate(blob))
    out = []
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
                k = bytes.fromhex(run[s:s + 64])
            except ValueError:
                continue
            if not wx.key_ok(k):
                continue
            salt = run[s + 64:s + 96] if s + 96 <= len(run) else None
            if (k.hex(), salt) not in out:
                out.append((k.hex(), salt))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-root")
    ap.add_argument("--out", default="keys.json")
    ap.add_argument("--pid", action="append", type=int, default=[])
    args = ap.parse_args()

    root = wx.pick_data_root(args.data_root)
    dbs = wx.collect_dbs(root)
    by_salt = {}
    for d in dbs:
        by_salt.setdefault(d["salt"], []).append(d)
    remaining = set(by_salt)
    print(f"data_root={root} encrypted_dbs={len(dbs)} distinct_salts={len(by_salt)}", flush=True)
    if not by_salt:
        raise SystemExit("no encrypted databases found (is WeChat logged in? is --data-root correct?)")

    pids = args.pid or wx.find_weixin_pids()
    if not pids:
        raise SystemExit("no running Weixin.exe found - WeChat must be logged in (keys live only in process memory)")
    print("weixin_pids", pids, flush=True)

    keymap = {}
    t0 = time.time()
    for pid in pids:
        if not remaining:
            break
        h = wx.open_full(pid)
        if not h:
            print(f"pid {pid}: open failed (need the same or a higher privilege than WeChat)", flush=True)
            continue
        try:
            regs = wx.enum_regions(h)
            needle_addrs = set()
            for base, data in wx.chunks(h, regs, overlap=len(wx.NEEDLE) - 1):
                pos = data.find(wx.NEEDLE)
                while pos >= 0:
                    needle_addrs.add(base + pos)
                    pos = data.find(wx.NEEDLE, pos + 1)
            print(f"pid {pid}: regions={len(regs)} needle={len(needle_addrs)}", flush=True)
            if not needle_addrs:
                continue
            patterns = [(struct.pack("<Q", a) + struct.pack("<Q", len(wx.NEEDLE)), a) for a in needle_addrs]
            cand = set()
            for base, data in wx.chunks(h, regs, overlap=0x80):
                if not remaining:
                    break
                for pat, addr in patterns:
                    pos = data.find(pat)
                    while pos >= 0:
                        qaddr = base + pos
                        node = wx.read_mem(h, qaddr - 0x10, 0x50)
                        if node and len(node) >= 0x40 and wx.u64(node, 0x10) in needle_addrs \
                                and wx.u64(node, 0x18) == len(wx.NEEDLE):
                            cfg = wx.u64(node, 0x28)
                            if 0x10000 <= cfg < wx.MAX_USER:
                                obj = wx.read_mem(h, cfg + 0x88, 0x28)
                                if obj and len(obj) >= 0x18:
                                    dptr, dlen = wx.u64(obj, 0x8), wx.u64(obj, 0x10)
                                    if 0 < dlen <= wx.BLOB_MAX and 0x10000 <= dptr < wx.MAX_USER:
                                        blob = wx.read_mem(h, dptr, int(dlen))
                                        if blob and len(blob) == dlen:
                                            for khex, salt in decode_blob(blob):
                                                if (khex, salt) in cand:
                                                    continue
                                                cand.add((khex, salt))
                                                k = bytes.fromhex(khex)
                                                targets = [salt] if salt in remaining else list(remaining)
                                                for s in targets:
                                                    for d in by_salt.get(s, []):
                                                        if wx.verify_page1(k, d["page1"]):
                                                            keymap[s] = khex
                                                            remaining.discard(s)
                                                            print(f"  key ok salt={s} db={d['rel']}", flush=True)
                                                            break
                        pos = data.find(pat, pos + 1)
            print(f"pid {pid}: candidates={len(cand)} total_keys={len(keymap)} t={time.time()-t0:.0f}s", flush=True)
        finally:
            wx.k32.CloseHandle(h)

    wx.save_keys(args.out, keymap, remaining)
    print(f"done keys={len(keymap)} unresolved={len(remaining)} {time.time()-t0:.0f}s -> {os.path.abspath(args.out)}", flush=True)
    if remaining:
        print("Unresolved salts usually belong to accounts that are not logged in; log in and re-run.", flush=True)
    print(json.dumps({"keys": len(keymap), "remaining": len(remaining)}))


if __name__ == "__main__":
    main()