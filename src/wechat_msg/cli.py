"""Command-line entry point for WeChatMsg2."""

from __future__ import annotations

import argparse
from pathlib import Path

from .demo import create_demo_db_storage
from .pipeline import SyncPipeline, build_default_key_provider
from .server import run_server


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="wechat-msg",
        description="WeChat 4.0 local database copy, SQLCipher 4 decrypt, and session/message viewer.",
    )
    parser.add_argument(
        "--db-storage",
        type=Path,
        default=None,
        help="Path to xwechat_files, an account folder, or db_storage directory.",
    )
    parser.add_argument(
        "--wxid",
        type=str,
        default=None,
        help="Target wxid account name when multiple accounts exist.",
    )
    parser.add_argument(
        "--keys-file",
        type=Path,
        default=Path("keys.json"),
        help="Path to JSON file mapping db rel_path/name/salt_hex to key (default: keys.json).",
    )
    parser.add_argument(
        "--plugin",
        type=Path,
        default=Path("plugins/custom_key_provider.py"),
        help="Path to custom KeyProvider hook file (default: plugins/custom_key_provider.py).",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=Path("data/workspace"),
        help="Working cache directory for copied and decrypted databases.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate and open a sample plaintext WeChat 4.0 dataset.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP server bind host.")
    parser.add_argument("--port", type=int, default=8765, help="HTTP server bind port.")
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically.")
    parser.add_argument(
        "--headless-check",
        action="store_true",
        help="Run pipeline once, print session/message counts, and exit without starting web server.",
    )
    parser.add_argument(
        "--debug-keys",
        action="store_true",
        help="Print keys returned by the configured KeyProvider during sync.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    db_storage = args.db_storage
    if args.demo:
        db_storage = create_demo_db_storage(Path("data/demo"))

    key_provider = build_default_key_provider(
        keys_file=args.keys_file,
        plugin_file=args.plugin,
    )
    pipeline = SyncPipeline(
        work_dir=args.work_dir,
        key_provider=key_provider,
        custom_db_storage=db_storage,
    )

    if args.headless_check:
        report, reader = pipeline.sync_account(
            account_wxid=args.wxid,
            progress_cb=lambda msg: print(msg, flush=True),
        )
        print(f"Process running: {report.process_status.is_running} ({report.process_status.process_name})")
        print(f"Account: {report.account_wxid} | Dir: {report.db_storage_dir}")
        print(f"Discovered: {report.discovered_count}, Copied: {report.copied_count}, Ready: {report.decrypted_count}")
        if args.debug_keys:
            print(f"Resolved keys ({len(pipeline.last_resolved_keys)}):")
            for rel_path, key in sorted(pipeline.last_resolved_keys.items()):
                print(f"  {rel_path}: {key}")
        if report.skipped_missing_key:
            print(f"Skipped (missing key): {report.skipped_missing_key}")
        if report.errors:
            print(f"Errors: {report.errors}")
        if reader:
            sessions = reader.list_sessions()
            print(f"Sessions ({len(sessions)}):")
            for s in sessions:
                msgs = reader.list_messages(s.username)
                print(f"  - {s.display_name} ({s.username}): {len(msgs)} msgs | latest={s.summary}")
        return 0

    run_server(
        pipeline=pipeline,
        host=args.host,
        port=args.port,
        account_wxid=args.wxid,
        open_browser=not args.no_browser,
        debug_keys=args.debug_keys,
    )
    return 0
