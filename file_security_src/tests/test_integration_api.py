from __future__ import annotations

import unittest

from tests.test_support import IsolatedRuntime, request_json, running_server


class ApiIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rt = IsolatedRuntime()

    def tearDown(self) -> None:
        self.rt.close()

    def _login(
        self, host: str, port: int, username: str, password: str, portal: str
    ) -> str:
        status, payload = request_json(
            host,
            port,
            "POST",
            "/api/login",
            payload={"username": username, "password": password, "portal": portal},
        )
        self.assertEqual(status, 200, payload)
        return payload["session"]["token"]

    def _run_workflow(self, stop_after: int) -> dict:
        result: dict = {}
        with running_server(self.rt) as (host, port):
            owner = self._login(host, port, "pm01", "Pm@2026", "Owner")
            editor = self._login(
                host, port, "legal01", "Legal@2026", "Editor"
            )
            viewer = self._login(
                host, port, "finance01", "Finance@2026", "Viewer"
            )
            external = self._login(
                host, port, "partner01", "Partner@2026", "External"
            )

            status, stored = request_json(
                host,
                port,
                "POST",
                "/api/store",
                token=owner,
                payload={
                    "label": "CONFIDENTIAL",
                    "project": "integration",
                    "filename": "contract.txt",
                    "content": "合同初稿",
                },
            )
            self.assertEqual(status, 200, stored)
            result["stored"] = stored
            file_id = stored["file_id"]
            if stop_after == 1:
                return result

            status, opened = request_json(
                host,
                port,
                "POST",
                "/api/open",
                token=editor,
                payload={"file_id": file_id},
            )
            self.assertEqual(status, 200, opened)
            status, saved = request_json(
                host,
                port,
                "POST",
                "/api/save",
                token=editor,
                payload={
                    "session_dir": opened["session_dir"],
                    "content": "合同修订稿：法务已确认",
                },
            )
            self.assertEqual(status, 200, saved)
            result["opened"] = opened
            result["saved"] = saved
            if stop_after == 2:
                return result

            status, denied = request_json(
                host,
                port,
                "POST",
                "/api/open",
                token=viewer,
                payload={"file_id": file_id},
            )
            self.assertEqual(status, 403, denied)
            result["denied"] = denied
            if stop_after == 3:
                return result

            status, approved = request_json(
                host,
                port,
                "POST",
                "/api/approve",
                token=owner,
                payload={
                    "file_id": file_id,
                    "recipient": "partner@example.com",
                    "approval_id": "AP-INTEGRATION",
                    "days": 7,
                },
            )
            self.assertEqual(status, 200, approved)
            status, sent = request_json(
                host,
                port,
                "POST",
                "/api/send",
                token=owner,
                payload={
                    "file_id": file_id,
                    "recipient": "partner@example.com",
                    "approval_id": "AP-INTEGRATION",
                    "days": 7,
                },
            )
            self.assertEqual(status, 200, sent)
            result["approved"] = approved
            result["sent"] = sent
            if stop_after == 4:
                return result

            status, received = request_json(
                host,
                port,
                "POST",
                "/api/decrypt",
                token=external,
                payload={
                    "sec_path": sent["sec_path"],
                    "recipient": "partner@example.com",
                    "file_id": file_id,
                },
            )
            self.assertEqual(status, 200, received)
            result["received"] = received
            if stop_after == 5:
                return result

            status, verified = request_json(
                host,
                port,
                "POST",
                "/api/verify",
                token=owner,
                payload={"file_id": file_id, "now": True},
            )
            self.assertEqual(status, 200, verified)
            result["verified"] = verified
        return result

    def test_it_01_owner_store_updates_ciphertext_and_chain(self) -> None:
        result = self._run_workflow(1)
        self.assertIn("file_id", result["stored"])
        self.assertEqual(result["stored"]["state"]["chain"][-1]["action"], "STORE")

    def test_it_02_editor_open_save_and_sign(self) -> None:
        result = self._run_workflow(2)
        self.assertEqual(
            result["saved"]["signature"]["payload"]["action"],
            "SAVE_BACK_CONFIRM",
        )
        self.assertEqual(result["saved"]["state"]["chain"], [])
        chain = self.rt.read_jsonl(self.rt.data / "meta" / "version_chain.jsonl")
        self.assertEqual(chain[-1]["action"], "SAVE_BACK")

    def test_it_03_viewer_confidential_access_is_denied(self) -> None:
        result = self._run_workflow(3)
        self.assertFalse(result["denied"]["ok"])
        audit = self.rt.read_jsonl(self.rt.data / "audit" / "audit.log")
        self.assertEqual(audit[-1]["action"], "ACCESS_DENIED")

    def test_it_04_owner_approval_generates_sec_package(self) -> None:
        result = self._run_workflow(4)
        self.assertEqual(result["approved"]["approval"]["status"], "APPROVED")
        self.assertTrue(result["sent"]["sec_path"].endswith(".sec"))

    def test_it_05_external_receive_creates_confirmation(self) -> None:
        result = self._run_workflow(5)
        self.assertIn("法务已确认", result["received"]["content"])
        self.assertEqual(
            result["received"]["signature"]["payload"]["action"],
            "RECEIVE_CONFIRM",
        )

    def test_it_06_owner_verifies_chain_file_and_trust(self) -> None:
        result = self._run_workflow(6)
        verified = result["verified"]
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["result"]["failed"], 0)
        self.assertEqual(verified["trusted"]["failed"], 0)
        self.assertTrue(verified["current_file_ok"])


if __name__ == "__main__":
    unittest.main()
