from __future__ import annotations

import json
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag

from tests.test_support import IsolatedRuntime


class UnitSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rt = IsolatedRuntime()

    def tearDown(self) -> None:
        self.rt.close()

    def test_ut_01_aes_gcm_rejects_wrong_key(self) -> None:
        crypto = self.rt.module("crypto_utils")
        plaintext = "合同核心条款".encode("utf-8")
        key = crypto.generate_dek()
        encrypted = crypto.encrypt_file(plaintext, key)
        self.assertEqual(crypto.decrypt_file(encrypted, key), plaintext)
        with self.assertRaises(InvalidTag):
            crypto.decrypt_file(encrypted, crypto.generate_dek())

    def test_ut_02_role_label_permission_matrix(self) -> None:
        store = self.rt.module("encrypt_store")
        self.assertTrue(store.check_permission("pm01", "SECRET"))
        self.assertTrue(store.check_permission("legal01", "CONFIDENTIAL"))
        self.assertFalse(store.check_permission("finance01", "SECRET"))
        self.assertFalse(store.check_permission("partner01", "INTERNAL"))

    def test_ut_03_store_creates_ciphertext_metadata_chain_and_audit(self) -> None:
        file_id = self.rt.store_file()
        meta = self.rt.read_json(self.rt.data / "meta" / "file_meta.json")
        chain = self.rt.read_jsonl(self.rt.data / "meta" / "version_chain.jsonl")
        audit = self.rt.read_jsonl(self.rt.data / "audit" / "audit.log")
        self.assertTrue(Path(meta[file_id]["enc_path"]).exists())
        self.assertIn("enc_dek", meta[file_id])
        self.assertEqual(chain[-1]["action"], "STORE")
        self.assertEqual(audit[-1]["action"], "STORE")

    def test_ut_04_open_allows_editor_and_denies_viewer(self) -> None:
        file_id = self.rt.store_file()
        opener = self.rt.module("open_session")
        plain_path = Path(opener.open_session(file_id, "legal01"))
        self.assertTrue(plain_path.exists())
        self.assertTrue(
            plain_path.resolve().is_relative_to((self.rt.data / "workspace").resolve())
        )
        with self.assertRaises(PermissionError):
            opener.open_session(file_id, "finance01")
        audit = self.rt.read_jsonl(self.rt.data / "audit" / "audit.log")
        self.assertEqual(audit[-1]["action"], "ACCESS_DENIED")

    def test_ut_05_save_back_rotates_dek_and_removes_plaintext(self) -> None:
        file_id = self.rt.store_file(content="版本一")
        opener = self.rt.module("open_session")
        saver = self.rt.module("save_back")
        meta_path = self.rt.data / "meta" / "file_meta.json"
        old_dek = self.rt.read_json(meta_path)[file_id]["enc_dek"]
        plain_path = Path(opener.open_session(file_id, "legal01"))
        plain_path.write_text("版本二：法务修改", encoding="utf-8")
        saver.save_back(session_dir=str(plain_path.parent))
        new_meta = self.rt.read_json(meta_path)
        self.assertNotEqual(new_meta[file_id]["enc_dek"], old_dek)
        self.assertFalse(plain_path.exists())
        chain = self.rt.read_jsonl(self.rt.data / "meta" / "version_chain.jsonl")
        self.assertEqual(chain[-1]["action"], "SAVE_BACK")

    def test_ut_06_secure_send_enforces_recipient_and_approval(self) -> None:
        file_id = self.rt.store_file()
        sender = self.rt.module("send_sec")
        sender.create_approval(
            "AP-001", "pm01", file_id, "partner@example.com", 7
        )
        sec_path = sender.send_secure(
            file_id, "pm01", "partner@example.com", "AP-001"
        )
        self.assertEqual(
            sender.decrypt_sec_package(sec_path, "partner@example.com"),
            "合同初稿".encode("utf-8"),
        )
        with self.assertRaises(PermissionError):
            sender.decrypt_sec_package(sec_path, "attacker@example.com")

    def test_ut_07_version_chain_detects_record_tampering(self) -> None:
        self.rt.store_file()
        verifier = self.rt.module("verify_chain")
        self.assertEqual(verifier.verify_chain(verbose=False)["failed"], 0)
        chain_path = self.rt.data / "meta" / "version_chain.jsonl"
        rows = self.rt.read_jsonl(chain_path)
        rows[0]["user"] = "tampered"
        chain_path.write_text(
            "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
            encoding="utf-8",
        )
        self.assertGreater(verifier.verify_chain(verbose=False)["failed"], 0)

    def test_ut_08_high_frequency_access_creates_alert(self) -> None:
        audit = self.rt.module("audit_log")
        for _ in range(audit.ALERT_READ_LIMIT):
            audit.log_event("DECRYPT", "legal01", "projA/confidential/contract.txt")
        self.assertTrue(
            audit.check_anomaly_access(
                "legal01", "projA/confidential/contract.txt"
            )
        )
        rows = self.rt.read_jsonl(self.rt.data / "audit" / "audit.log")
        self.assertEqual(rows[-1]["action"], "ALERT")

    def test_ut_09_trusted_signature_detects_tampering(self) -> None:
        file_id = self.rt.store_file()
        web = self.rt.module("web_api_server")
        chain = web._latest_chain_record(file_id, "STORE")
        record = web._sign_trusted_action(
            "pm01", "APPROVE_CONFIRM", file_id, chain_record=chain
        )
        self.assertEqual(web._verify_trust_records()["failed"], 0)
        rows = json.loads(
            (self.rt.data / "trust" / "signatures.json").read_text(encoding="utf-8")
        )
        rows[0]["payload"]["user"] = "attacker"
        (self.rt.data / "trust" / "signatures.json").write_text(
            json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        self.assertEqual(web._verify_trust_records()["failed"], 1)


if __name__ == "__main__":
    unittest.main()

