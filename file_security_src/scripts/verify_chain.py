"""
verify_chain.py — SHA-256 版本链完整性校验
对应生命周期切面：归档与追溯
功能：从头重新计算每条版本链记录的 chain_hash，
      若全部一致 → 完整性通过；若任一不符 → 触发告警并报告断点位置
用法：python scripts/verify_chain.py [--file-id projA/confidential/report.txt]
"""
import os
import sys
import json
import hashlib
import argparse
import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import CHAIN_FILE, META_FILE, MEK_FILE
from audit_log import log_event


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_chain_legacy(file_id: str = None, verbose: bool = True) -> dict:
    """
    验证版本链完整性。
    file_id=None 时验证全部文件的链；否则只验证指定文件。

    返回：{
        "total":   总记录数,
        "passed":  通过数,
        "failed":  失败数,
        "errors":  [{record, expected, actual}, ...]
    }
    """
    if not os.path.exists(CHAIN_FILE):
        print("版本链文件不存在，请先入库文件")
        return {"total": 0, "passed": 0, "failed": 0, "errors": []}

    records = []
    with open(CHAIN_FILE) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    r = json.loads(line)
                    if file_id is None or r.get("file_id") == file_id:
                        records.append(r)
                except Exception:
                    pass

    if not records:
        scope = f"文件 {file_id}" if file_id else "所有文件"
        print(f"（{scope} 无版本链记录）")
        return {"total": 0, "passed": 0, "failed": 0, "errors": []}

    total  = len(records)
    passed = 0
    failed = 0
    errors = []

    if verbose:
        print(f"\n{'='*70}")
        print(f"  SHA-256 版本链完整性校验")
        scope_str = f"文件: {file_id}" if file_id else "全部文件"
        print(f"  范围: {scope_str}  |  共 {total} 条记录")
        print(f"{'='*70}")

    for i, r in enumerate(records):
        # 重新计算 chain_hash
        chain_input   = r["sha256"] + r["prev_hash"] + r["timestamp"] + r["user"]
        expected_hash = _sha256(chain_input.encode())
        actual_hash   = r.get("chain_hash", "")

        ok = (expected_hash == actual_hash)

        if verbose:
            status = "✅ OK" if ok else "❌ TAMPERED"
            print(f"  [{i+1:03d}] {status} | {r['action']:12s} | "
                  f"user={r['user']:8s} | ts={r['timestamp']} | "
                  f"file={r.get('file_id','')[:35]}")
            if not ok:
                print(f"        期望 chain_hash: {expected_hash}")
                print(f"        实际 chain_hash: {actual_hash}")

        if ok:
            passed += 1
        else:
            failed += 1
            errors.append({
                "index":    i,
                "record":   r,
                "expected": expected_hash,
                "actual":   actual_hash,
            })

    if verbose:
        print(f"{'─'*70}")
        if failed == 0:
            print(f"  ✅ 完整性验证通过（{passed}/{total} 条记录全部一致）")
        else:
            print(f"  ❌ 完整性验证失败！{failed} 条记录被篡改 / 断链")
            print(f"  ⚠️  系统告警：版本链完整性校验失败，请立即排查！")
        print(f"{'='*70}\n")

    # 写入审计日志
    scope = file_id or "ALL"
    if failed == 0:
        log_event("VERIFY", "system", scope,
                  detail=f"通过 {passed}/{total} 条")
    else:
        log_event("VERIFY", "system", scope,
                  detail=f"失败 {failed}/{total} 条",
                  alert=f"版本链断点: {[e['index'] for e in errors]}")

    return {"total": total, "passed": passed, "failed": failed, "errors": errors}


def validate_chain_records(records: list[dict], file_id: str = None) -> dict:
    """Validate both record hashes and physical prev_hash continuity."""
    passed = 0
    failed = 0
    errors = []
    total = 0

    for index, record in enumerate(records):
        if file_id is not None and record.get("file_id") != file_id:
            continue
        total += 1
        issues = []
        required = ("sha256", "prev_hash", "timestamp", "user", "chain_hash")
        missing = [key for key in required if key not in record]
        if missing:
            issues.append({"kind": "missing_fields", "fields": missing})
        else:
            chain_input = (
                record["sha256"] + record["prev_hash"]
                + record["timestamp"] + record["user"]
            )
            expected_hash = _sha256(chain_input.encode())
            if expected_hash != record.get("chain_hash", ""):
                issues.append({
                    "kind": "record_hash",
                    "expected": expected_hash,
                    "actual": record.get("chain_hash", ""),
                })

            expected_prev = (
                "0" * 64 if index == 0
                else records[index - 1].get("chain_hash", "")
            )
            if record.get("prev_hash") != expected_prev:
                issues.append({
                    "kind": "prev_hash",
                    "expected": expected_prev,
                    "actual": record.get("prev_hash", ""),
                })

        if issues:
            failed += 1
            errors.append({"index": index, "record": record, "issues": issues})
        else:
            passed += 1

    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
    }


def verify_chain(file_id: str = None, verbose: bool = True) -> dict:
    if not os.path.exists(CHAIN_FILE):
        return {"total": 0, "passed": 0, "failed": 0, "errors": []}

    records = []
    parse_errors = []
    with open(CHAIN_FILE, encoding="utf-8") as f:
        for line_number, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except Exception as exc:
                parse_errors.append({
                    "index": line_number - 1,
                    "record": {"raw": line},
                    "issues": [{"kind": "parse_error", "message": str(exc)}],
                })

    result = validate_chain_records(records, file_id=file_id)
    if file_id is None and parse_errors:
        result["total"] += len(parse_errors)
        result["failed"] += len(parse_errors)
        result["errors"].extend(parse_errors)

    if verbose:
        scope = file_id or "ALL"
        print(
            f"Version chain verification: scope={scope} "
            f"passed={result['passed']} failed={result['failed']}"
        )
        for error in result["errors"]:
            kinds = ",".join(issue.get("kind", "unknown") for issue in error["issues"])
            print(f"  index={error['index']} issues={kinds}")

    scope = file_id or "ALL"
    if result["failed"] == 0:
        log_event("VERIFY", "system", scope,
                  detail=f"passed {result['passed']}/{result['total']}")
    else:
        log_event(
            "VERIFY",
            "system",
            scope,
            detail=f"failed {result['failed']}/{result['total']}",
            alert=f"version chain breakpoints: {[e['index'] for e in result['errors']]}",
        )
    return result


def verify_file_now(file_id: str) -> bool:
    """
    验证当前磁盘上密文文件的 SHA-256 是否与版本链最新记录一致。
    用于回存后立即校验，快速发现磁盘篡改。
    """
    from config import META_FILE
    from crypto_utils import load_mek, decrypt_dek, load_encrypted_file, decrypt_file

    meta = {}
    if os.path.exists(META_FILE):
        with open(META_FILE) as f:
            meta = json.load(f)

    if file_id not in meta:
        print(f"[verify_file_now] 元数据不存在: {file_id}")
        return False

    file_meta = meta[file_id]
    mek       = load_mek(MEK_FILE)
    dek       = decrypt_dek(file_meta["enc_dek"], mek)
    enc_data  = load_encrypted_file(file_meta["enc_path"])

    try:
        plaintext = decrypt_file(enc_data, dek)
    except Exception as e:
        print(f"❌ 解密失败（GCM 认证标签错误，文件可能被篡改）: {e}")
        return False

    actual_sha256 = hashlib.sha256(plaintext).hexdigest()

    # 找版本链中此文件最新记录
    last_record = None
    if os.path.exists(CHAIN_FILE):
        with open(CHAIN_FILE) as f:
            for line in f:
                line = line.strip()
                if line:
                    r = json.loads(line)
                    if r.get("file_id") == file_id:
                        last_record = r

    if not last_record:
        print(f"版本链中无此文件记录: {file_id}")
        return False

    expected_sha256 = last_record["sha256"]
    ok = (actual_sha256 == expected_sha256)

    print(f"\n{'─'*60}")
    print(f"  文件即时完整性校验: {file_id}")
    print(f"  版本链最新 SHA-256: {expected_sha256}")
    print(f"  当前磁盘 SHA-256  : {actual_sha256}")
    if ok:
        print(f"  ✅ 一致，文件未被篡改")
    else:
        print(f"  ❌ 不一致！文件可能已被篡改")
    print(f"{'─'*60}\n")

    return ok


# ── CLI ──────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SHA-256 版本链完整性校验")
    parser.add_argument("--file-id", default=None,
                        help="指定文件 ID（不填则校验所有文件）")
    parser.add_argument("--now", action="store_true",
                        help="同时校验当前磁盘密文与版本链最新记录是否一致")
    parser.add_argument("--quiet", action="store_true",
                        help="不打印逐条记录（只输出汇总）")

    args = parser.parse_args()

    result = verify_chain(file_id=args.file_id, verbose=not args.quiet)

    if args.now and args.file_id:
        verify_file_now(args.file_id)

    sys.exit(0 if result["failed"] == 0 else 1)
