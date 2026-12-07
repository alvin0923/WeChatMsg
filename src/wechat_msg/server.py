"""Minimal zero-dependency HTTP server for the WeChatMsg2 viewer UI."""

from __future__ import annotations

import json
import threading
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .models import PipelineReport
from .parser import WeChatDataReader
from .pipeline import SyncPipeline

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


class AppState:
    """Thread-safe container holding the latest sync report and data reader."""

    def __init__(self, pipeline: SyncPipeline, account_wxid: Optional[str] = None) -> None:
        self.pipeline = pipeline
        self.account_wxid = account_wxid
        self.lock = threading.Lock()
        self.report: Optional[PipelineReport] = None
        self.reader: Optional[WeChatDataReader] = None

    def sync(self, progress_cb: object = None) -> PipelineReport:
        with self.lock:
            report, reader = self.pipeline.sync_account(
                self.account_wxid,
                progress_cb=progress_cb,  # type: ignore[arg-type]
            )
            self.report = report
            self.reader = reader
            return report


def make_handler(state: AppState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, payload: object, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                html = STATIC_INDEX.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            if parsed.path == "/api/status":
                with state.lock:
                    report = state.report
                if report is None:
                    report = state.sync()
                self._send_json(asdict(report))
                return

            if parsed.path == "/api/sessions":
                with state.lock:
                    reader = state.reader
                sessions = [asdict(s) for s in reader.list_sessions()] if reader else []
                self._send_json({"sessions": sessions})
                return

            if parsed.path == "/api/messages":
                qs = parse_qs(parsed.query)
                talker = (qs.get("talker") or [""])[0]
                limit = int((qs.get("limit") or ["200"])[0])
                offset = int((qs.get("offset") or ["0"])[0])
                if not talker:
                    self._send_json({"error": "missing talker"}, status=HTTPStatus.BAD_REQUEST)
                    return
                with state.lock:
                    reader = state.reader
                messages = (
                    [asdict(m) for m in reader.list_messages(talker, limit=limit, offset=offset)]
                    if reader
                    else []
                )
                self._send_json({"talker": talker, "messages": messages})
                return

            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/sync":
                report = state.sync()
                self._send_json(asdict(report))
                return
            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

    return Handler


def run_server(
    pipeline: SyncPipeline,
    host: str = "127.0.0.1",
    port: int = 8765,
    account_wxid: Optional[str] = None,
    open_browser: bool = True,
    debug_keys: bool = False,
) -> None:
    state = AppState(pipeline, account_wxid=account_wxid)
    report = state.sync(progress_cb=lambda msg: print(msg, flush=True))
    if debug_keys:
        print(f"Resolved keys ({len(pipeline.last_resolved_keys)}):", flush=True)
        for rel_path, key in sorted(pipeline.last_resolved_keys.items()):
            print(f"  {rel_path}: {key}", flush=True)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    url = f"http://{host}:{port}/"
    print(f"WeChatMsg2 running at {url}")
    print(
        f"Account: {report.account_wxid or '-'} | "
        f"Discovered: {report.discovered_count} | "
        f"Decrypted/Ready: {report.decrypted_count}"
    )
    if report.skipped_missing_key:
        print(f"Missing keys for: {', '.join(report.skipped_missing_key)}")

    if open_browser:
        import webbrowser

        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down WeChatMsg2...")
    finally:
        server.server_close()
