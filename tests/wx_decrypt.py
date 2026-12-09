"""Decrypt WeChat 4.x SQLCipher databases with keys from wx_keys.py.

Writes plaintext copies under --out (never touches the originals).

Usage:
  python wx_decrypt.py --keys keys.json --out dec
  python wx_decrypt.py --keys keys.json --out dec --account wxid_xxx_abcd
  python wx_decrypt.py --keys keys.json --out dec --only session,contact,message
"""
import argparse
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wx_common as wx  # noqa: E402


def account_wxid(account_dir):
    name = os.path.basename(account_dir.rstrip("\\/"))
    if "_" in name:
        head, tail = name.rsplit("_", 1)
        if len(tail) == 4:
            return head
    return name


def self_nickname(contact_db, wxid):
    try:
        con = sqlite3.connect(f"file:{contact_db}?mode=ro", uri=True)
        try:
            row = con.execute(
                "select remark, nick_name, alias from contact where username=?", (wxid,)
            ).fetchone()
        finally:
            con.close()
    except sqlite3.Error:
        return None
    if not row:
        return None
    remark, nick, alias = [(v or "") for v in row]
    return remark or nick or alias or None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-root")
    ap.add_argument("--keys", default="keys.json")
    ap.add_argument("--out", default="dec")
    ap.add_argument("--account", action="append", default=[],
                    help="account directory name (default: all accounts)")
    ap.add_argument("--only", default="",
                    help="only decrypt databases whose relative path contains one of these, comma separated")
    ap.add_argument("--limit-pages", type=int, default=0, help="debug: decrypt only the first N pages")
    args = ap.parse_args()

    root = wx.pick_data_root(args.data_root)
    keys = wx.load_keys(args.keys)
    if not keys:
        raise SystemExit(f"no keys in {args.keys}; run wx_keys.py first")

    wanted = [s.strip() for s in args.only.split(",") if s.strip()]
    accounts = wx.list_accounts(root)
    if args.account:
        accounts = [a for a in accounts if a["account"] in args.account]
    if not accounts:
        raise SystemExit("no matching account directory")

    total_ok = total_fail = total_bytes = 0
    t0 = time.time()
    for acct in accounts:
        print(f"== {acct['account']}", flush=True)
        dbs = wx.collect_dbs(acct["path"])
        outdir = os.path.join(args.out, acct["account"])
        got_contacts = None
        for d in dbs:
            if wanted and not any(w in d["rel"] for w in wanted):
                continue
            key = keys.get(d["salt"])
            if not key:
                print(f"  skip (no key) {d['rel']}", flush=True)
                continue
            out_path = os.path.join(outdir, *d["rel"].split("/"))
            ok, msg, pages = wx.decrypt_db(d["path"], key, out_path, args.limit_pages or None)
            size = os.path.getsize(out_path) if ok else 0
            total_bytes += size
            if ok:
                total_ok += 1
                print(f"  ok {d['rel']} pages={pages} {size/1048576:.1f} MB", flush=True)
                if d["rel"].endswith("contact/contact.db"):
                    got_contacts = out_path
            else:
                total_fail += 1
                print(f"  FAIL {d['rel']} ({msg})", flush=True)
        if got_contacts:
            nick = self_nickname(got_contacts, account_wxid(acct["account"]))
            if nick:
                print(f"  self = {account_wxid(acct['account'])}  nickname = {nick}", flush=True)

    print(f"done decrypted={total_ok} failed={total_fail} "
          f"size={total_bytes/1048576:.0f}MB {time.time()-t0:.1f}s -> {os.path.abspath(args.out)}", flush=True)


if __name__ == "__main__":
    main()
