from __future__ import annotations

import contextlib
import io
import json
import os
import platform
import sys
import time
import traceback
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any

import cryptography


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
OUTPUT_DIR = PROJECT_ROOT / "test-results"
RESULT_FILE = OUTPUT_DIR / "development-test-results.json"
LOG_FILE = OUTPUT_DIR / "development-test-output.log"

CATEGORIES = {
    "unit": "tests.test_unit_security",
    "integration": "tests.test_integration_api",
    "security": "tests.test_security_attacks",
}

DESCRIPTIONS = {
    "UT-01": "AES-GCM correct-key recovery and wrong-key authentication failure",
    "UT-02": "Role-label permission matrix",
    "UT-03": "Encrypted store, metadata, version-chain and audit records",
    "UT-04": "Authorized open and unauthorized access denial",
    "UT-05": "Save-back DEK rotation and plaintext cleanup",
    "UT-06": "Secure-send recipient and approval constraints",
    "UT-07": "Version-chain tamper detection",
    "UT-08": "High-frequency access alert",
    "UT-09": "Trusted action signature verification",
    "IT-01": "Owner login and encrypted store",
    "IT-02": "Editor open, edit, save-back and signature confirmation",
    "IT-03": "Viewer confidential-file denial and audit trail",
    "IT-04": "Owner approval and .sec package generation",
    "IT-05": "External receive and signature confirmation",
    "IT-06": "Owner chain, ciphertext and trust verification",
    "ST-01": "Unauthorized Viewer access is blocked before decryption",
    "ST-02": "Workspace plaintext is removed after save-back",
    "ST-03": "Wrong, expired and tampered external packages are rejected",
    "ST-04": "Ciphertext and version-chain tampering are detected",
    "ST-05": "Burst access creates an ALERT record",
    "ST-06": "Signature verification fails after bound-chain tampering",
    "ST-A01": "External account cannot claim another recipient",
    "ST-A02": "External state only lists packages for its bound recipient",
    "ST-A03": "Direct save-back rejects plaintext outside workspace",
    "ST-A04": "Web store removes temporary upload plaintext",
    "ST-A05": "Broken prev_hash is detected even with a valid record hash",
    "ST-A06": "Public accounts endpoint does not disclose passwords",
    "ST-A07": "Unauthenticated static requests cannot download protected files",
}

EXTRA_SECURITY_IDS = {
    "test_external_session_cannot_claim_another_recipient": "ST-A01",
    "test_external_state_only_lists_bound_recipient_packages": "ST-A02",
    "test_direct_save_rejects_plaintext_outside_workspace": "ST-A03",
    "test_web_store_removes_temporary_plaintext": "ST-A04",
    "test_broken_prev_hash_is_detected_even_when_record_hash_is_valid": "ST-A05",
    "test_accounts_endpoint_never_returns_passwords": "ST-A06",
    "test_sensitive_project_paths_are_not_public": "ST-A07",
}


def case_id(test: unittest.TestCase) -> str:
    method = test._testMethodName
    parts = method.split("_")
    if len(parts) >= 3 and parts[1] in {"ut", "it", "st"} and parts[2].isdigit():
        return f"{parts[1].upper()}-{int(parts[2]):02d}"
    return EXTRA_SECURITY_IDS.get(method, method)


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args: Any, category: str, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.category = category
        self.started: dict[str, float] = {}
        self.records: list[dict[str, Any]] = []

    def startTest(self, test: unittest.TestCase) -> None:
        self.started[test.id()] = time.perf_counter()
        super().startTest(test)

    def _record(
        self,
        test: unittest.TestCase,
        status: str,
        detail: str = "",
    ) -> None:
        elapsed = time.perf_counter() - self.started.get(test.id(), time.perf_counter())
        identifier = case_id(test)
        self.records.append(
            {
                "id": identifier,
                "category": self.category,
                "test": test.id(),
                "name": test._testMethodName,
                "description": DESCRIPTIONS.get(identifier, test._testMethodName),
                "status": status,
                "duration_seconds": round(elapsed, 4),
                "detail": detail,
            }
        )

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self._record(test, "PASS")

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        super().addFailure(test, err)
        self._record(test, "FAIL", "".join(traceback.format_exception(*err)))

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        super().addError(test, err)
        self._record(test, "ERROR", "".join(traceback.format_exception(*err)))

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self._record(test, "SKIP", reason)


def run_category(category: str, module_name: str) -> tuple[dict[str, Any], str]:
    suite = unittest.defaultTestLoader.loadTestsFromName(module_name)
    output = io.StringIO()

    def result_factory(*args: Any, **kwargs: Any) -> RecordingResult:
        return RecordingResult(*args, category=category, **kwargs)

    runner = unittest.TextTestRunner(
        stream=output,
        verbosity=2,
        resultclass=result_factory,
    )
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
        started = time.perf_counter()
        result = runner.run(suite)
        elapsed = time.perf_counter() - started

    records = sorted(result.records, key=lambda row: row["id"])
    summary = {
        "category": category,
        "total": result.testsRun,
        "passed": sum(row["status"] == "PASS" for row in records),
        "failed": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "duration_seconds": round(elapsed, 4),
        "cases": records,
    }
    log = f"===== {category.upper()} =====\n{output.getvalue()}{captured.getvalue()}"
    return summary, log


def count_file(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    return {
        "file": str(path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        "physical_lines": len(lines),
        "nonblank_lines": sum(bool(line.strip()) for line in lines),
    }


def code_statistics() -> dict[str, Any]:
    groups = {
        "backend_python": sorted((PROJECT_ROOT / "scripts").glob("*.py")),
        "frontend_html": sorted((PROJECT_ROOT / "ui").glob("*.html")),
        "deployment_shell": [PROJECT_ROOT / "scripts" / "setup_env.sh"],
        "automated_tests": sorted(
            p for p in (PROJECT_ROOT / "tests").glob("*.py")
            if p.name != "__init__.py"
        ),
    }
    result: dict[str, Any] = {}
    for name, files in groups.items():
        rows = [count_file(path) for path in files if path.exists()]
        result[name] = {
            "files": rows,
            "file_count": len(rows),
            "physical_lines": sum(row["physical_lines"] for row in rows),
            "nonblank_lines": sum(row["nonblank_lines"] for row in rows),
        }
    result["total"] = {
        "file_count": sum(group["file_count"] for group in result.values()),
        "physical_lines": sum(group["physical_lines"] for group in result.values()),
        "nonblank_lines": sum(group["nonblank_lines"] for group in result.values()),
    }
    return result


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")

    categories = {}
    logs = []
    started = time.perf_counter()
    for category, module_name in CATEGORIES.items():
        summary, log = run_category(category, module_name)
        categories[category] = summary
        logs.append(log)
    elapsed = time.perf_counter() - started

    workspace = PROJECT_ROOT / "data" / "workspace"
    result = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "project": "Eviguard enterprise sensitive file security prototype",
        "environment": {
            "platform": platform.platform(),
            "python": sys.version,
            "python_executable": sys.executable,
            "cryptography": cryptography.__version__,
            "workspace_path": str(workspace),
            "workspace_is_mount": os.path.ismount(workspace),
            "tmpfs_system_check": (
                "PASS" if os.name == "posix" and os.path.ismount(workspace)
                else "NOT_EXECUTED_ON_WINDOWS"
            ),
            "posix_acl_system_check": (
                "NOT_EXECUTED_ON_WINDOWS" if os.name != "posix"
                else "REQUIRES_PRIVILEGED_DEPLOYMENT_CHECK"
            ),
        },
        "categories": categories,
        "summary": {
            "total": sum(item["total"] for item in categories.values()),
            "passed": sum(item["passed"] for item in categories.values()),
            "failed": sum(item["failed"] for item in categories.values()),
            "errors": sum(item["errors"] for item in categories.values()),
            "skipped": sum(item["skipped"] for item in categories.values()),
            "duration_seconds": round(elapsed, 4),
        },
        "code_statistics": code_statistics(),
    }

    RESULT_FILE.write_text(
        json.dumps(result, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    LOG_FILE.write_text("\n".join(logs), encoding="utf-8")

    summary = result["summary"]
    print(
        f"Tests: {summary['passed']}/{summary['total']} passed; "
        f"failures={summary['failed']}; errors={summary['errors']}; "
        f"skipped={summary['skipped']}"
    )
    print(f"Result JSON: {RESULT_FILE}")
    print(f"Detailed log: {LOG_FILE}")
    return 0 if summary["failed"] == 0 and summary["errors"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
