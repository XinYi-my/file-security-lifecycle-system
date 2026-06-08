from __future__ import annotations

import datetime
import hashlib
import json
import unittest
import base64
from pathlib import Path

from tests.test_support import (
    IsolatedRuntime,
    request_bytes,
    request_json,
    running_server,
)


class RuntimeTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.rt = IsolatedRuntime()

    def tearDown(self) -> None:
        self.rt.close()


class WebExposureTests(RuntimeTestCase):
    def test_sensitive_project_paths_are_not_public(self) -> None:
        with running_server(self.rt) as (host, port):
            for path in [
                "/data/keys/mek.key",
                "/data/meta/file_meta.json",
                "/data/audit/audit.log",
                "/scripts/config.py",
            ]:
                status, _ = request_bytes(host, port, path)
                self.assertEqual(status, 404, path)
            status, body = request_bytes(host, port, "/ui/index.html")
            self.assertEqual(status, 200)
            self.assertIn(b"test ui", body)

    def test_accounts_endpoint_never_returns_passwords(self) -> None:
        with running_server(self.rt) as (host, port):
            status, payload = request_json(host, port, "GET", "/api/accounts")
        self.assertEqual(status, 200)
        serialized = json.dumps(payload).lower()
        self.assertNotIn("password", serialized)
        self.assertNotIn("pm@2026", serialized)


class ExternalIdentityTests(RuntimeTestCase):
    def _create_package(self) -> str:
        file_id = self.rt.store_file()
        sender = self.rt.module("send_sec")
        sender.create_approval(
            "AP-EXT", "pm01", file_id, "victim@example.com", 7
        )
        return sender.send_secure(
            file_id, "pm01", "victim@example.com", "AP-EXT"
        )

    def test_external_session_cannot_claim_another_recipient(self) -> None:
        sec_path = self._create_package()
        with running_server(self.rt) as (host, port):
            _, login = request_json(
                host,
                port,
                "POST",
                "/api/login",
                payload={
                    "username": "partner01",
                    "password": "Partner@2026",
                    "portal": "External",
                },
            )
            token = login["session"]["token"]
            status, payload = request_json(
                host,
                port,
                "POST",
                "/api/decrypt",
                token=token,
                payload={
                    "sec_path": str(Path(sec_path).relative_to(self.rt.root)),
                    "recipient": "victim@example.com",
                },
            )
        self.assertIn(status, (403, 500))
        self.assertFalse(payload["ok"])

    def test_external_state_only_lists_bound_recipient_packages(self) -> None:
        self._create_package()
        file_id = self.rt.store_file(name="other.txt", content="其他合同")
        sender = self.rt.module("send_sec")
        sender.create_approval(
            "AP-PARTNER", "pm01", file_id, "partner@example.com", 7
        )
        sender.send_secure(
            file_id, "pm01", "partner@example.com", "AP-PARTNER"
        )
        with running_server(self.rt) as (host, port):
            _, login = request_json(
                host,
                port,
                "POST",
                "/api/login",
                payload={
                    "username": "partner01",
                    "password": "Partner@2026",
                    "portal": "External",
                },
            )
            status, state = request_json(
                host,
                port,
                "GET",
                "/api/state",
                token=login["session"]["token"],
            )
        self.assertEqual(status, 200)
        recipients = {row["header"]["recipient"] for row in state["outbox"]}
        self.assertEqual(recipients, {"partner@example.com"})


class PlaintextBoundaryTests(RuntimeTestCase):
    def test_web_store_removes_temporary_plaintext(self) -> None:
        with running_server(self.rt) as (host, port):
            _, login = request_json(
                host,
                port,
                "POST",
                "/api/login",
                payload={
                    "username": "pm01",
                    "password": "Pm@2026",
                    "portal": "Owner",
                },
            )
            status, payload = request_json(
                host,
                port,
                "POST",
                "/api/store",
                token=login["session"]["token"],
                payload={
                    "label": "CONFIDENTIAL",
                    "project": "projA",
                    "filename": "web-contract.txt",
                    "content": "Web 上传合同明文",
                },
            )
        self.assertEqual(status, 200, payload)
        self.assertFalse((self.rt.uploads / "web-contract.txt").exists())

    def test_direct_save_rejects_plaintext_outside_workspace(self) -> None:
        file_id = self.rt.store_file()
        arbitrary = self.rt.write_plaintext("attacker.txt", "恶意覆盖内容")
        saver = self.rt.module("save_back")
        with self.assertRaises(PermissionError):
            saver.save_back(
                file_id=file_id,
                user="legal01",
                plain_path=str(arbitrary),
            )


class VersionChainTests(RuntimeTestCase):
    def test_broken_prev_hash_is_detected_even_when_record_hash_is_valid(self) -> None:
        self.rt.store_file()
        chain_path = self.rt.data / "meta" / "version_chain.jsonl"
        rows = self.rt.read_jsonl(chain_path)
        first = rows[0]
        timestamp = datetime.datetime.now().isoformat(timespec="seconds")
        bad_prev = "f" * 64
        sha256_value = hashlib.sha256(b"second").hexdigest()
        second = {
            "file_id": first["file_id"],
            "action": "DECRYPT",
            "sha256": sha256_value,
            "prev_hash": bad_prev,
            "timestamp": timestamp,
            "user": "legal01",
        }
        second["chain_hash"] = hashlib.sha256(
            (
                second["sha256"]
                + second["prev_hash"]
                + second["timestamp"]
                + second["user"]
            ).encode()
        ).hexdigest()
        chain_path.write_text(
            "\n".join(
                json.dumps(row, ensure_ascii=False) for row in [first, second]
            )
            + "\n",
            encoding="utf-8",
        )
        verifier = self.rt.module("verify_chain")
        self.assertGreater(verifier.verify_chain(verbose=False)["failed"], 0)
        web = self.rt.module("web_api_server")
        self.assertGreater(web._chain_check_records([first, second])["failed"], 0)


class ReportSecurityTests(RuntimeTestCase):
    def test_st_01_viewer_is_denied_before_session_creation(self) -> None:
        file_id = self.rt.store_file()
        opener = self.rt.module("open_session")
        before = list((self.rt.data / "workspace").glob("*/*"))
        with self.assertRaises(PermissionError):
            opener.open_session(file_id, "finance01")
        after = list((self.rt.data / "workspace").glob("*/*"))
        self.assertEqual(after, before)
        audit = self.rt.read_jsonl(self.rt.data / "audit" / "audit.log")
        self.assertEqual(audit[-1]["action"], "ACCESS_DENIED")

    def test_st_02_workspace_plaintext_is_removed_after_save_back(self) -> None:
        file_id = self.rt.store_file()
        opener = self.rt.module("open_session")
        saver = self.rt.module("save_back")
        plain_path = Path(opener.open_session(file_id, "legal01"))
        self.assertTrue(
            plain_path.resolve().is_relative_to(
                (self.rt.data / "workspace" / "legal01").resolve()
            )
        )
        saver.save_back(session_dir=str(plain_path.parent))
        self.assertFalse(plain_path.exists())

    def test_st_03_external_package_rejects_wrong_expired_and_tampered_inputs(self) -> None:
        file_id = self.rt.store_file()
        sender = self.rt.module("send_sec")
        sender.create_approval(
            "AP-ST03", "pm01", file_id, "partner@example.com", 7
        )
        sec_path = Path(
            sender.send_secure(
                file_id, "pm01", "partner@example.com", "AP-ST03"
            )
        )
        with self.assertRaises(PermissionError):
            sender.decrypt_sec_package(str(sec_path), "attacker@example.com")

        package = json.loads(sec_path.read_text(encoding="utf-8"))
        package["header"]["expiry"] = "2000-01-01T00:00:00"
        sec_path.write_text(
            json.dumps(package, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        with self.assertRaises(PermissionError):
            sender.decrypt_sec_package(str(sec_path), "partner@example.com")

        package["header"]["expiry"] = "2999-01-01T00:00:00"
        raw_ciphertext = bytearray(base64.b64decode(package["body"]["ciphertext"]))
        raw_ciphertext[0] ^= 1
        package["body"]["ciphertext"] = base64.b64encode(raw_ciphertext).decode()
        sec_path.write_text(
            json.dumps(package, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        with self.assertRaises(Exception):
            sender.decrypt_sec_package(str(sec_path), "partner@example.com")

    def test_st_04_ciphertext_and_version_chain_tampering_are_detected(self) -> None:
        file_id = self.rt.store_file()
        meta = self.rt.read_json(self.rt.data / "meta" / "file_meta.json")
        enc_path = Path(meta[file_id]["enc_path"])
        encrypted = json.loads(enc_path.read_text(encoding="utf-8"))
        raw_ciphertext = bytearray(base64.b64decode(encrypted["ciphertext"]))
        raw_ciphertext[-1] ^= 1
        encrypted["ciphertext"] = base64.b64encode(raw_ciphertext).decode()
        enc_path.write_text(
            json.dumps(encrypted, ensure_ascii=False), encoding="utf-8"
        )
        verifier = self.rt.module("verify_chain")
        self.assertFalse(verifier.verify_file_now(file_id))

        chain_path = self.rt.data / "meta" / "version_chain.jsonl"
        rows = self.rt.read_jsonl(chain_path)
        rows[0]["user"] = "tampered_user"
        chain_path.write_text(
            "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
            encoding="utf-8",
        )
        self.assertGreater(verifier.verify_chain(verbose=False)["failed"], 0)

    def test_st_05_high_frequency_open_creates_alert(self) -> None:
        file_id = self.rt.store_file()
        opener = self.rt.module("open_session")
        audit_module = self.rt.module("audit_log")
        for _ in range(audit_module.ALERT_READ_LIMIT + 1):
            opener.open_session(file_id, "legal01")
        audit = self.rt.read_jsonl(self.rt.data / "audit" / "audit.log")
        self.assertTrue(
            any(
                row.get("action") == "ALERT"
                and row.get("user") == "legal01"
                and row.get("file_id") == file_id
                for row in audit
            )
        )

    def test_st_06_signature_fails_when_bound_chain_record_is_tampered(self) -> None:
        file_id = self.rt.store_file()
        web = self.rt.module("web_api_server")
        chain_record = web._latest_chain_record(file_id, "STORE")
        web._sign_trusted_action(
            "pm01", "APPROVE_CONFIRM", file_id, chain_record=chain_record
        )
        self.assertEqual(web._verify_trust_records()["failed"], 0)

        chain_path = self.rt.data / "meta" / "version_chain.jsonl"
        rows = self.rt.read_jsonl(chain_path)
        rows[0]["user"] = "tampered_user"
        chain_path.write_text(
            "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(web._verify_trust_records()["failed"], 1)


if __name__ == "__main__":
    unittest.main()
