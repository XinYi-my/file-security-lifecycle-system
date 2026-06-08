from __future__ import annotations

import contextlib
import http.client
import importlib
import json
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, Tuple


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


class IsolatedRuntime:
    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="eviguard-tests-")
        self.root = Path(self._tmp.name)
        self.data = self.root / "data"
        self.ui = self.root / "ui"
        self.uploads = self.root / "demo_data" / "web_uploads"
        self.received = self.data / "received"
        self.trust = self.data / "trust"
        self.modules: Dict[str, Any] = {}
        self._prepare_filesystem()
        self._load_and_patch_modules()

    def _prepare_filesystem(self) -> None:
        for path in [
            self.data / "shared" / "public",
            self.data / "shared" / "internal",
            self.data / "shared" / "confidential",
            self.data / "shared" / "secret",
            self.data / "workspace",
            self.data / "outbox",
            self.data / "audit",
            self.data / "meta",
            self.data / "keys",
            self.received,
            self.trust,
            self.ui,
            self.uploads,
            self.root / "scripts",
        ]:
            path.mkdir(parents=True, exist_ok=True)

        (self.ui / "index.html").write_text("<html><body>test ui</body></html>", encoding="utf-8")
        (self.root / "scripts" / "config.py").write_text("SECRET = True\n", encoding="utf-8")
        users = {
            "users": {
                "pm01": {"role": "Owner"},
                "legal01": {"role": "Editor"},
                "finance01": {"role": "Viewer"},
                "partner01": {"role": "External", "recipient": "partner@example.com"},
            }
        }
        (self.data / "meta" / "users.json").write_text(
            json.dumps(users, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (self.data / "meta" / "file_meta.json").write_text("{}", encoding="utf-8")
        (self.data / "meta" / "approvals.json").write_text("{}", encoding="utf-8")
        (self.data / "meta" / "version_chain.jsonl").write_text("", encoding="utf-8")
        (self.data / "audit" / "audit.log").write_text("", encoding="utf-8")

    def _reload(self, name: str) -> Any:
        module = importlib.import_module(name)
        module = importlib.reload(module)
        self.modules[name] = module
        return module

    def _load_and_patch_modules(self) -> None:
        config = self._reload("config")
        paths = {
            "BASE_DIR": str(self.root),
            "DATA_DIR": str(self.data),
            "SHARED_DIR": str(self.data / "shared"),
            "WORKSPACE": str(self.data / "workspace"),
            "OUTBOX_DIR": str(self.data / "outbox"),
            "AUDIT_DIR": str(self.data / "audit"),
            "META_DIR": str(self.data / "meta"),
            "KEYS_DIR": str(self.data / "keys"),
            "META_FILE": str(self.data / "meta" / "file_meta.json"),
            "CHAIN_FILE": str(self.data / "meta" / "version_chain.jsonl"),
            "AUDIT_FILE": str(self.data / "audit" / "audit.log"),
            "APPROVAL_FILE": str(self.data / "meta" / "approvals.json"),
            "MEK_FILE": str(self.data / "keys" / "mek.key"),
            "USER_DB_FILE": str(self.data / "meta" / "users.json"),
        }
        for key, value in paths.items():
            setattr(config, key, value)

        crypto = self._reload("crypto_utils")
        audit = self._reload("audit_log")
        audit.AUDIT_DIR = paths["AUDIT_DIR"]
        audit.AUDIT_FILE = paths["AUDIT_FILE"]

        store = self._reload("encrypt_store")
        store.META_FILE = paths["META_FILE"]
        store.CHAIN_FILE = paths["CHAIN_FILE"]
        store.MEK_FILE = paths["MEK_FILE"]
        store.SHARED_DIR = paths["SHARED_DIR"]

        opener = self._reload("open_session")
        opener.META_FILE = paths["META_FILE"]
        opener.CHAIN_FILE = paths["CHAIN_FILE"]
        opener.MEK_FILE = paths["MEK_FILE"]
        opener.WORKSPACE = paths["WORKSPACE"]

        saver = self._reload("save_back")
        saver.META_FILE = paths["META_FILE"]
        saver.CHAIN_FILE = paths["CHAIN_FILE"]
        saver.MEK_FILE = paths["MEK_FILE"]
        if hasattr(saver, "WORKSPACE"):
            saver.WORKSPACE = paths["WORKSPACE"]

        sender = self._reload("send_sec")
        sender.META_FILE = paths["META_FILE"]
        sender.CHAIN_FILE = paths["CHAIN_FILE"]
        sender.MEK_FILE = paths["MEK_FILE"]
        sender.OUTBOX_DIR = paths["OUTBOX_DIR"]
        sender.APPROVAL_FILE = paths["APPROVAL_FILE"]

        verifier = self._reload("verify_chain")
        verifier.CHAIN_FILE = paths["CHAIN_FILE"]
        verifier.META_FILE = paths["META_FILE"]
        verifier.MEK_FILE = paths["MEK_FILE"]

        web = self._reload("web_api_server")
        web.BASE_DIR = self.root
        web.UPLOAD_DIR = self.uploads
        web.RECEIVED_DIR = self.received
        web.TRUST_DIR = self.trust
        web.SIGNATURES_FILE = self.trust / "signatures.json"
        web.USER_KEYS_FILE = self.trust / "user_keys.json"
        web.APPROVAL_FILE = paths["APPROVAL_FILE"]
        web.AUDIT_FILE = paths["AUDIT_FILE"]
        web.CHAIN_FILE = paths["CHAIN_FILE"]
        web.META_FILE = paths["META_FILE"]
        web.OUTBOX_DIR = paths["OUTBOX_DIR"]
        web.SHARED_DIR = paths["SHARED_DIR"]
        web.USER_DB_FILE = paths["USER_DB_FILE"]
        web.WORKSPACE = paths["WORKSPACE"]
        web.SESSIONS.clear()

        crypto.generate_mek(paths["MEK_FILE"])

    def module(self, name: str) -> Any:
        return self.modules[name]

    def write_plaintext(self, name: str = "contract.txt", content: str = "合同初稿") -> Path:
        path = self.root / "input" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def store_file(
        self,
        *,
        name: str = "contract.txt",
        content: str = "合同初稿",
        label: str = "CONFIDENTIAL",
        user: str = "pm01",
        project: str = "projA",
    ) -> str:
        path = self.write_plaintext(name, content)
        return self.module("encrypt_store").encrypt_and_store(
            str(path), label, user, project
        )

    def read_json(self, path: Path) -> Any:
        return json.loads(path.read_text(encoding="utf-8"))

    def read_jsonl(self, path: Path) -> list[dict[str, Any]]:
        rows = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows

    def close(self) -> None:
        self._tmp.cleanup()


@contextlib.contextmanager
def running_server(runtime: IsolatedRuntime) -> Iterator[Tuple[str, int]]:
    web = runtime.module("web_api_server")
    server = ThreadingHTTPServer(("127.0.0.1", 0), web.EviguardHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield str(host), int(port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def request_json(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    payload: Dict[str, Any] | None = None,
    token: str = "",
) -> Tuple[int, Dict[str, Any]]:
    body = json.dumps(payload or {}).encode("utf-8") if method != "GET" else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Auth-Token"] = token
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        return response.status, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def request_bytes(host: str, port: int, path: str) -> Tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()

