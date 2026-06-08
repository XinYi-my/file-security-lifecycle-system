#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
web_api_server.py — 多身份 Web 前后端联动服务（纯标准库实现，无需 Flask/FastAPI）

新增能力：
1. 四个身份入口：Owner / Editor / Viewer / External；
2. 每个身份使用独立账号密码登录，后端签发临时 token；
3. 后端按角色进行 API 权限控制，避免低权限页面看到完整流转细节；
4. Owner 可查看完整审计、版本链、审批、外发与告警；其他身份仅看到与自身相关的有限信息。

默认演示账号：
  pm01      / Pm@2026       Owner    项目经理/最高权限
  legal01   / Legal@2026    Editor   法务编辑
  finance01 / Finance@2026  Viewer   财务只读
  partner01 / Partner@2026  External 外部接收方

运行：
  cd ~/eviguard_file_security_role_pages
  source .venv/bin/activate
  python3 scripts/web_api_server.py --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sys
import traceback
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

# ── 项目路径 ───────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).resolve().parent
BASE_DIR = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

# ── 复用原有安全模块 ───────────────────────────────────────────────────────
from audit_log import log_event  # noqa: E402
from config import (  # noqa: E402
    APPROVAL_FILE,
    AUDIT_FILE,
    CHAIN_FILE,
    LABELS,
    META_FILE,
    OUTBOX_DIR,
    ROLE_LABEL_POLICY,
    SHARED_DIR,
    USER_DB_FILE,
    WORKSPACE,
    get_user_role,
    load_user_roles,
)
from encrypt_store import encrypt_and_store  # noqa: E402
from open_session import open_session  # noqa: E402
from save_back import save_back  # noqa: E402
from send_sec import create_approval, decrypt_sec_package, send_secure  # noqa: E402
from verify_chain import validate_chain_records, verify_chain, verify_file_now  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
    from cryptography.hazmat.primitives import serialization  # noqa: E402
except Exception:  # pragma: no cover - 演示环境缺依赖时给出清晰错误
    ed25519 = None
    serialization = None

UPLOAD_DIR = BASE_DIR / "demo_data" / "web_uploads"
RECEIVED_DIR = BASE_DIR / "data" / "received"
TRUST_DIR = BASE_DIR / "data" / "trust"
SIGNATURES_FILE = TRUST_DIR / "signatures.json"
USER_KEYS_FILE = TRUST_DIR / "user_keys.json"

# Web 登录默认演示账号。若 users.json 中没有 password_hash，则使用这里的默认密码。
DEFAULT_WEB_ACCOUNTS: Dict[str, Dict[str, str]] = {
    "pm01": {
        "role": "Owner", "password": "Pm@2026", "display_name": "项目经理 / Owner", "portal": "Owner",
        "desc": "最高权限者，可查看完整流转、审计、版本链、审批与告警。",
    },
    "legal01": {
        "role": "Editor", "password": "Legal@2026", "display_name": "法务专员 / Editor", "portal": "Editor",
        "desc": "授权编辑者，可解密到 tmpfs、编辑并回存。",
    },
    "finance01": {
        "role": "Viewer", "password": "Finance@2026", "display_name": "财务专员 / Viewer", "portal": "Viewer",
        "desc": "只读核对者，只能查看 PUBLIC/INTERNAL；对 CONFIDENTIAL 会被拒绝。",
    },
    "partner01": {
        "role": "External", "password": "Partner@2026", "display_name": "合作方 / External", "portal": "External",
        "desc": "外部接收者，只能通过 .sec 密文包在有效期内接收文件。",
    },
}

# 内存会话表：演示系统足够；生产系统应替换为服务端 session 存储/Redis。
SESSIONS: Dict[str, Dict[str, Any]] = {}
TOKEN_TTL_SECONDS = 2 * 60 * 60


# ── 基础读写工具 ───────────────────────────────────────────────────────────
def _json_response(handler: SimpleHTTPRequestHandler, payload: Dict[str, Any], status: int = 200) -> None:
    body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type, X-Auth-Token")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _read_json_file(path: str | Path, default: Any) -> Any:
    path = Path(path)
    if not path.exists() or path.stat().st_size == 0:
        return default
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _read_jsonl(path: str | Path, limit: int | None = None) -> List[Dict[str, Any]]:
    path = Path(path)
    rows: List[Dict[str, Any]] = []
    if not path.exists():
        return rows
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                rows.append({"_parse_error": True, "raw": line})
    if limit:
        return rows[-limit:]
    return rows


def _read_body(handler: SimpleHTTPRequestHandler) -> Dict[str, Any]:
    length = int(handler.headers.get("Content-Length", "0") or "0")
    raw = handler.rfile.read(length) if length else b"{}"
    if not raw:
        return {}
    content_type = handler.headers.get("Content-Type", "")
    try:
        if "application/json" in content_type:
            return json.loads(raw.decode("utf-8"))
        parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
        return {k: v[-1] if v else "" for k, v in parsed.items()}
    except Exception:
        return {"_raw": raw.decode("utf-8", errors="replace")}


def _safe_filename(name: str) -> str:
    name = os.path.basename((name or "contract.txt").strip())
    keep = []
    for ch in name:
        if ch.isalnum() or ch in (".", "_", "-", " ", "（", "）"):
            keep.append(ch)
        else:
            keep.append("_")
    cleaned = "".join(keep).strip(" .")
    return cleaned or "contract.txt"


def _require(data: Dict[str, Any], *keys: str) -> Tuple[bool, str]:
    for k in keys:
        if data.get(k) in (None, ""):
            return False, f"缺少参数: {k}"
    return True, ""


# ── 账号、密码与会话 ──────────────────────────────────────────────────────
def _load_raw_user_objects() -> Dict[str, Dict[str, Any]]:
    raw = _read_json_file(USER_DB_FILE, {})
    source = raw.get("users", raw) if isinstance(raw, dict) else {}
    result: Dict[str, Dict[str, Any]] = {}
    for username, value in source.items():
        if isinstance(value, dict):
            result[str(username)] = dict(value)
        else:
            result[str(username)] = {"role": value}
    return result


def _hash_password(password: str, salt_hex: Optional[str] = None, iterations: int = 160000) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def _verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iterations, salt_hex, digest_hex = encoded.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        expected = _hash_password(password, salt_hex=salt_hex, iterations=int(iterations))
        return hmac.compare_digest(expected, encoded)
    except Exception:
        return False


def _default_password_for_user(username: str, role: str) -> str:
    if username in DEFAULT_WEB_ACCOUNTS:
        return DEFAULT_WEB_ACCOUNTS[username]["password"]
    return {
        "Owner": "Pm@2026",
        "Editor": "Legal@2026",
        "Viewer": "Finance@2026",
        "External": "Partner@2026",
    }.get(role, f"{username}@2026")


def _account_for_user(username: str) -> Optional[Dict[str, Any]]:
    roles = load_user_roles()
    if username not in roles:
        return None
    raw = _load_raw_user_objects().get(username, {})
    role = roles[username]
    default = DEFAULT_WEB_ACCOUNTS.get(username, {})
    return {
        "username": username,
        "role": role,
        "display_name": raw.get("display_name") or default.get("display_name") or f"{username} / {role}",
        "portal": raw.get("portal") or default.get("portal") or role,
        "desc": raw.get("desc") or default.get("desc") or "演示账号",
        "recipient": (
            raw.get("recipient")
            or default.get("recipient")
            or ("partner@example.com" if role == "External" and username == "partner01" else "")
        ),
        "password_hash": raw.get("password_hash"),
        "default_password": _default_password_for_user(username, role),
    }


def _public_accounts() -> List[Dict[str, Any]]:
    rows = []
    for username, role in sorted(load_user_roles().items()):
        acc = _account_for_user(username) or {}
        rows.append({
            "username": username,
            "role": role,
            "display_name": acc.get("display_name") or f"{username} / {role}",
            "portal": acc.get("portal") or role,
            # 演示系统为方便课堂打开四个页面，返回默认密码提示；生产环境不可这样做。
            "desc": acc.get("desc") or "",
        })
    return rows


def _login(username: str, password: str, portal: str = "") -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    username = username.strip()
    acc = _account_for_user(username)
    if not acc:
        return False, "用户不存在或未写入 users.json", None
    if portal and acc["role"].lower() != portal.lower():
        return False, f"该入口仅允许 {portal} 角色登录，当前账号角色为 {acc['role']}", None
    encoded = acc.get("password_hash")
    if encoded:
        ok = _verify_password(password, encoded)
    else:
        ok = hmac.compare_digest(password, acc.get("default_password") or "")
    if not ok:
        return False, "密码错误", None
    token = secrets.token_urlsafe(32)
    sess = {
        "token": token,
        "username": username,
        "user": username,
        "role": acc["role"],
        "display_name": acc["display_name"],
        "portal": acc["portal"],
        "recipient": acc.get("recipient") or "",
        "login_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "expires_at": (_dt.datetime.now() + _dt.timedelta(seconds=TOKEN_TTL_SECONDS)).isoformat(timespec="seconds"),
    }
    SESSIONS[token] = sess
    log_event("LOGIN", username, "WEB", detail=f"role={acc['role']} portal={portal or acc['portal']}")
    return True, "登录成功", sess


def _session_from_handler(handler: SimpleHTTPRequestHandler) -> Optional[Dict[str, Any]]:
    token = handler.headers.get("X-Auth-Token", "").strip()
    if not token:
        parsed = urlparse(handler.path)
        token = parse_qs(parsed.query).get("token", [""])[-1]
    sess = SESSIONS.get(token)
    if not sess:
        return None
    try:
        expires = _dt.datetime.fromisoformat(sess["expires_at"])
        if _dt.datetime.now() > expires:
            SESSIONS.pop(token, None)
            return None
    except Exception:
        return None
    return sess


def _require_role(sess: Dict[str, Any], allowed: List[str]) -> None:
    if sess["role"] not in allowed:
        raise PermissionError(f"当前角色 {sess['role']} 无权执行该操作，需要角色: {', '.join(allowed)}")



# ── 可信签名确认机制 ─────────────────────────────────────────────────────
def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def _load_trust_json(path: Path, default: Any) -> Any:
    return _read_json_file(path, default)


def _save_trust_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _ensure_user_keypair(username: str) -> Dict[str, str]:
    """为演示账号准备 Ed25519 密钥。生产环境中私钥应由用户终端或证书介质持有。"""
    if ed25519 is None or serialization is None:
        raise RuntimeError("缺少 cryptography，无法执行可信签名验证")
    keys = _load_trust_json(USER_KEYS_FILE, {})
    if username in keys:
        return keys[username]
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    keys[username] = {
        "alg": "Ed25519",
        "private_key_b64": _b64e(priv_raw),
        "public_key_b64": _b64e(pub_raw),
        "created_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "note": "原型演示中私钥由服务端托管；生产环境应放在用户终端、UKey或证书介质中。",
    }
    _save_trust_json(USER_KEYS_FILE, keys)
    return keys[username]


def _canonical_payload(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _load_signatures() -> List[Dict[str, Any]]:
    data = _load_trust_json(SIGNATURES_FILE, [])
    return data if isinstance(data, list) else []


def _save_signatures(rows: List[Dict[str, Any]]) -> None:
    _save_trust_json(SIGNATURES_FILE, rows)


def _latest_chain_record(file_id: str, action: str | None = None) -> Optional[Dict[str, Any]]:
    rows = _read_jsonl(CHAIN_FILE)
    for r in reversed(rows):
        if r.get("file_id") == file_id and (action is None or r.get("action") == action):
            return r
    return None


def _sign_trusted_action(user: str, action: str, file_id: str, *, ref_id: str = "", chain_record: Optional[Dict[str, Any]] = None, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """用户对关键动作进行签名确认。解决“做到一半被拿走算谁的/是否本人确认”的责任问题。"""
    kp = _ensure_user_keypair(user)
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(kp["private_key_b64"]))
    now = _dt.datetime.now().isoformat(timespec="seconds")
    payload = {
        "action": action,
        "user": user,
        "file_id": file_id,
        "ref_id": ref_id,
        "confirmed_at": now,
        "chain_hash": (chain_record or {}).get("chain_hash", ""),
        "sha256": (chain_record or {}).get("sha256", ""),
        "extra": extra or {},
    }
    sig = priv.sign(_canonical_payload(payload))
    record = {
        "id": hashlib.sha256((user + action + file_id + ref_id + now).encode()).hexdigest()[:18],
        "alg": kp.get("alg", "Ed25519"),
        "public_key_id": hashlib.sha256(kp["public_key_b64"].encode()).hexdigest()[:16],
        "public_key_b64": kp["public_key_b64"],
        "signature_b64": _b64e(sig),
        "payload": payload,
        "status": "SIGNED",
    }
    rows = _load_signatures()
    rows.append(record)
    _save_signatures(rows)
    log_event("SIGN", user, file_id, detail=f"action={action} ref={ref_id or (chain_record or {}).get('chain_hash','')[:16]} signature={record['id']}")
    return record


def _verify_trust_records() -> Dict[str, Any]:
    rows = _load_signatures()
    chain_rows = _read_jsonl(CHAIN_FILE)
    chain_result = validate_chain_records(chain_rows)
    invalid_indexes = {e.get("index") for e in chain_result.get("errors", [])}
    chain_hashes = {
        r.get("chain_hash") for index, r in enumerate(chain_rows)
        if index not in invalid_indexes and r.get("chain_hash")
    }
    passed, failed, details = 0, 0, []
    for r in rows:
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(r["public_key_b64"]))
            payload = r.get("payload", {})
            pub.verify(_b64d(r["signature_b64"]), _canonical_payload(payload))
            chain_hash = payload.get("chain_hash")
            if chain_hash and chain_hash not in chain_hashes:
                raise ValueError("签名绑定的版本链记录已不存在或被篡改")
            passed += 1
            ok = True
            msg = "签名有效"
        except Exception as e:
            failed += 1
            ok = False
            msg = str(e)
        details.append({
            "id": r.get("id"),
            "ok": ok,
            "message": msg,
            "action": (r.get("payload") or {}).get("action"),
            "user": (r.get("payload") or {}).get("user"),
            "file_id": (r.get("payload") or {}).get("file_id"),
            "confirmed_at": (r.get("payload") or {}).get("confirmed_at"),
        })
    return {"total": len(rows), "passed": passed, "failed": failed, "details": details}

# ── 状态统计与按角色脱敏 ─────────────────────────────────────────────────
def _chain_check_records(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    return validate_chain_records(records)


def _list_outbox() -> List[Dict[str, Any]]:
    rows = []
    outbox = Path(OUTBOX_DIR)
    if not outbox.exists():
        return rows
    for p in sorted(outbox.glob("*.sec"), key=lambda x: x.stat().st_mtime, reverse=True):
        item: Dict[str, Any] = {
            "name": p.name,
            "path": str(p.relative_to(BASE_DIR)),
            "size": p.stat().st_size,
            "mtime": _dt.datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="seconds"),
        }
        try:
            pkg = _read_json_file(p, {})
            item["header"] = pkg.get("header", {})
        except Exception:
            item["header"] = {}
        rows.append(item)
    return rows


def _list_sessions() -> List[Dict[str, Any]]:
    rows = []
    root = Path(WORKSPACE)
    if not root.exists():
        return rows
    for info_path in root.glob("*/*/.session_info.json"):
        try:
            info = _read_json_file(info_path, {})
            plain = Path(info.get("plain_path", ""))
            content = ""
            if plain.exists() and plain.is_file():
                content = plain.read_text(encoding="utf-8", errors="replace")
            rows.append({
                "user": info.get("user"),
                "file_id": info.get("file_id"),
                "session_id": info.get("session_id"),
                "session_dir": info.get("session_dir"),
                "plain_path": info.get("plain_path"),
                "exists": plain.exists(),
                "content": content,
                "created_at": _dt.datetime.fromtimestamp(info_path.stat().st_mtime).isoformat(timespec="seconds"),
            })
        except Exception:
            continue
    return sorted(rows, key=lambda x: x.get("created_at", ""), reverse=True)


def _workflow_progress(state: Dict[str, Any]) -> Dict[str, Any]:
    actions = [r.get("action") for r in state.get("chain", [])]
    audit_actions = [r.get("action") for r in state.get("audit", [])]
    stages = [
        ("草案入库", bool(state.get("files")), "Owner 上传后转为 .enc 密文"),
        ("授权访问", "DECRYPT" in actions or "ACCESS_DENIED" in audit_actions, "通过角色—标签策略后进入 tmpfs"),
        ("编辑回存", "SAVE_BACK" in actions, "回存后重新加密并轮换 DEK"),
        ("签名确认", bool(state.get("signatures")), "关键动作由本人签名确认"),
        ("审批外发", bool(state.get("approvals")), "审批记录绑定收件人与有效期"),
        ("密文包生成", bool(state.get("outbox")), ".sec 包绑定审批、收件人、有效期"),
        ("接收校验", "RECEIVE" in audit_actions, "收件人/有效期/摘要三项校验"),
        ("完整性校验", "VERIFY" in audit_actions, "SHA-256 链式哈希校验"),
        ("异常告警", state.get("stats", {}).get("alerts", 0) > 0 or state.get("chain_status", {}).get("failed", 0) > 0, "访问异常或版本链断裂会告警"),
    ]
    done = [name for name, ok, _ in stages if ok]
    current = done[-1] if done else "待入库"
    return {
        "current_stage": current,
        "stages": [{"name": n, "done": ok, "desc": d} for n, ok, d in stages],
        "file_count": len(state.get("files", {})),
        "package_count": len(state.get("outbox", [])),
        "alert_count": state.get("stats", {}).get("alerts", 0),
        "chain_failed": state.get("chain_status", {}).get("failed", 0),
        "trusted_failed": state.get("trust_status", {}).get("failed", 0),
    }


def _state() -> Dict[str, Any]:
    users = load_user_roles()
    meta = _read_json_file(META_FILE, {})
    approvals = _read_json_file(APPROVAL_FILE, {})
    chain = _read_jsonl(CHAIN_FILE)
    audit = _read_jsonl(AUDIT_FILE)
    outbox = _list_outbox()
    sessions = _list_sessions()
    chain_status = _chain_check_records(chain)
    signatures = _load_signatures()
    trust_status = _verify_trust_records()
    alerts = [r for r in audit if r.get("action") == "ALERT" or r.get("alert")]
    base = {
        "ok": True,
        "base_dir": str(BASE_DIR),
        "now": _dt.datetime.now().isoformat(timespec="seconds"),
        "accounts": _public_accounts(),
        "users": users,
        "role_policy": ROLE_LABEL_POLICY,
        "labels": LABELS,
        "files": meta,
        "approvals": approvals,
        "chain": chain,
        "chain_status": chain_status,
        "signatures": signatures,
        "trust_status": trust_status,
        "audit": audit[-200:],
        "outbox": outbox,
        "sessions": sessions,
        "stats": {
            "users": len(users),
            "files": len(meta),
            "chain": len(chain),
            "audit": len(audit),
            "signatures": len(signatures),
            "trusted_failed": trust_status.get("failed", 0),
            "alerts": len(alerts),
            "outbox": len(outbox),
            "sessions": len(sessions),
        },
    }
    base["progress"] = _workflow_progress(base)
    return base


def _label_allowed(role: str, label: str) -> bool:
    return label in ROLE_LABEL_POLICY.get(role, [])


def _filter_state_for_session(state: Dict[str, Any], sess: Dict[str, Any]) -> Dict[str, Any]:
    role = sess["role"]
    user = sess["user"]
    # Owner 是唯一最高权限者：能看到完整链路信息。
    if role == "Owner":
        state = dict(state)
        state["viewer"] = {"user": user, "role": role, "full_visibility": True}
        return state

    files = state.get("files", {})
    # 低权限者只能看到自身可访问标签的文件元数据；不显示密文路径、密钥、链式哈希等敏感字段。
    visible_files: Dict[str, Any] = {}
    for fid, meta in files.items():
        label = meta.get("label", "")
        if _label_allowed(role, label):
            visible_files[fid] = {
                "label": label,
                "project": meta.get("project"),
                "owner": meta.get("owner"),
                "created_at": meta.get("created_at"),
                "modified_at": meta.get("modified_at"),
                "modified_by": meta.get("modified_by"),
            }

    own_audit = [r for r in state.get("audit", []) if r.get("user") == user or (role == "External" and r.get("action") == "RECEIVE")][-60:]
    own_sessions = [s for s in state.get("sessions", []) if s.get("user") == user]

    limited = {
        "ok": True,
        "base_dir": state.get("base_dir"),
        "now": state.get("now"),
        "viewer": {"user": user, "role": role, "full_visibility": False},
        "accounts": [],
        "users": {user: role},
        "role_policy": {role: ROLE_LABEL_POLICY.get(role, [])},
        "labels": ROLE_LABEL_POLICY.get(role, []),
        "files": visible_files,
        "progress": state.get("progress"),
        "audit": own_audit,
        "sessions": own_sessions,
        "stats": {
            "files": len(visible_files),
            "own_audit": len(own_audit),
            "own_sessions": len(own_sessions),
            "current_stage": state.get("progress", {}).get("current_stage"),
        },
        # 低权限者不返回完整 chain/hash/approval/outbox；External 只返回发给指定 partner@example.com 的包头。
        "chain": [],
        "signatures": [r for r in state.get("signatures", []) if (r.get("payload") or {}).get("user") == user],
        "trust_status": {"message": "仅控制面板可查看全量可信验证结果"},
        "chain_status": {"total": None, "passed": None, "failed": None, "message": "仅控制面板可查看完整版本链"},
        "approvals": {},
        "outbox": [],
    }
    if role == "External":
        # 外部用户只看到可尝试接收的包路径和收件人，不知道内部审批/版本链细节。
        limited["outbox"] = [
            {
                "name": o.get("name"),
                "path": o.get("path"),
                "header": {
                    "recipient": o.get("header", {}).get("recipient"),
                    "expiry": o.get("header", {}).get("expiry"),
                    "approval_id": o.get("header", {}).get("approval_id"),
                },
            }
            for o in state.get("outbox", [])
            if o.get("header", {}).get("recipient") == sess.get("recipient")
        ]
    return limited


# ── API Handler ───────────────────────────────────────────────────────────
class EviguardHandler(SimpleHTTPRequestHandler):
    server_version = "EviguardWebAPI/2.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE_DIR), **kwargs)

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"[{_dt.datetime.now().strftime('%H:%M:%S')}] {self.client_address[0]} {fmt % args}")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Auth-Token")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/ui/control.html")
            self.end_headers()
            return
        if path == "/api/health":
            return _json_response(self, {"ok": True, "service": "FileFlow Web API", "base_dir": str(BASE_DIR)})
        if path == "/api/accounts":
            return _json_response(self, {"ok": True, "accounts": _public_accounts()})
        if path == "/api/me":
            sess = _session_from_handler(self)
            return _json_response(self, {"ok": bool(sess), "session": sess})
        if path == "/api/state":
            sess = _session_from_handler(self)
            if not sess:
                return _json_response(self, {"ok": False, "error": "未登录或登录已过期"}, 401)
            return _json_response(self, _filter_state_for_session(_state(), sess))
        if path.startswith("/ui/"):
            ui_root = (BASE_DIR / "ui").resolve()
            requested = (BASE_DIR / unquote(path).lstrip("/")).resolve()
            try:
                allowed = requested.is_relative_to(ui_root)
            except AttributeError:
                allowed = os.path.commonpath([str(requested), str(ui_root)]) == str(ui_root)
            if allowed and requested.is_file():
                return super().do_GET()
        self.send_error(404, "Not Found")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        data = _read_body(self)
        try:
            if path == "/api/login":
                ok, msg, sess = _login(str(data.get("username", "")), str(data.get("password", "")), str(data.get("portal", "")))
                if not ok:
                    return _json_response(self, {"ok": False, "error": msg}, 401)
                return _json_response(self, {"ok": True, "message": msg, "session": sess, "state": _filter_state_for_session(_state(), sess)})
            if path == "/api/logout":
                sess = _session_from_handler(self)
                if sess:
                    SESSIONS.pop(sess["token"], None)
                return _json_response(self, {"ok": True, "message": "已退出登录"})

            sess = _session_from_handler(self)
            if not sess:
                return _json_response(self, {"ok": False, "error": "未登录或登录已过期"}, 401)

            if path == "/api/store":
                return self._api_store(data, sess)
            if path == "/api/open":
                return self._api_open(data, sess)
            if path == "/api/save":
                return self._api_save(data, sess)
            if path == "/api/approve":
                return self._api_approve(data, sess)
            if path == "/api/send":
                return self._api_send(data, sess)
            if path == "/api/decrypt":
                return self._api_decrypt(data, sess)
            if path == "/api/verify":
                return self._api_verify(data, sess)
            if path == "/api/trust/verify":
                return self._api_trust_verify(data, sess)
            if path == "/api/demo/burst":
                return self._api_burst(data, sess)
            if path == "/api/demo/tamper_chain":
                return self._api_tamper_chain(data, sess)
            if path == "/api/demo/clean":
                return self._api_clean(data, sess)
            return _json_response(self, {"ok": False, "error": f"未知 API: {path}"}, 404)
        except PermissionError as e:
            return _json_response(self, {"ok": False, "error": str(e), "type": type(e).__name__}, 403)
        except FileNotFoundError as e:
            return _json_response(self, {"ok": False, "error": str(e), "type": type(e).__name__}, 404)
        except ValueError as e:
            return _json_response(self, {"ok": False, "error": str(e), "type": type(e).__name__}, 400)
        except Exception as e:
            traceback.print_exc()
            return _json_response(self, {"ok": False, "error": str(e), "type": type(e).__name__}, 500)

    def _api_store(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner"])
        ok, msg = _require(data, "label", "project", "filename", "content")
        if not ok:
            return _json_response(self, {"ok": False, "error": msg}, 400)
        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        filename = _safe_filename(data.get("filename") or "contract.txt")
        path = UPLOAD_DIR / filename
        path.write_text(str(data.get("content", "")), encoding="utf-8")
        try:
            file_id = encrypt_and_store(str(path), str(data["label"]).upper(), sess["user"], str(data["project"]))
        finally:
            path.unlink(missing_ok=True)
        return _json_response(self, {"ok": True, "message": "Owner 入库完成：明文已转为 .enc 密文", "file_id": file_id, "state": _filter_state_for_session(_state(), sess)})

    def _api_open(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner", "Editor", "Viewer"])
        ok, msg = _require(data, "file_id")
        if not ok:
            return _json_response(self, {"ok": False, "error": msg}, 400)
        plain_path = open_session(str(data["file_id"]), sess["user"])
        session_dir = str(Path(plain_path).parent)
        content = Path(plain_path).read_text(encoding="utf-8", errors="replace")
        return _json_response(self, {"ok": True, "message": f"{sess['role']} 授权访问成功，明文已进入 tmpfs", "plain_path": plain_path, "session_dir": session_dir, "content": content, "state": _filter_state_for_session(_state(), sess)})

    def _api_save(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner", "Editor"])
        ok, msg = _require(data, "session_dir", "content")
        if not ok:
            return _json_response(self, {"ok": False, "error": msg}, 400)
        session_dir = Path(str(data["session_dir"]))
        info = _read_json_file(session_dir / ".session_info.json", {})
        if sess["role"] != "Owner" and info.get("user") != sess["user"]:
            raise PermissionError("只能回存自己打开的 tmpfs 会话")
        plain_path = Path(info.get("plain_path", ""))
        if not plain_path.exists():
            raise FileNotFoundError(f"明文文件不存在，可能已回存或 tmpfs 已清空: {plain_path}")
        file_id = info.get("file_id")
        plain_path.write_text(str(data.get("content", "")), encoding="utf-8")
        enc_path = save_back(session_dir=str(session_dir))
        chain_rec = _latest_chain_record(str(file_id), "SAVE_BACK")
        sig = _sign_trusted_action(sess["user"], "SAVE_BACK_CONFIRM", str(file_id), chain_record=chain_rec, extra={"purpose":"编辑者确认本次回存内容"})
        return _json_response(self, {"ok": True, "message": "回存完成：已重加密、清除 tmpfs 明文，并完成本人签名确认", "enc_path": enc_path, "signature": sig, "state": _filter_state_for_session(_state(), sess)})

    def _api_approve(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner"])
        ok, msg = _require(data, "file_id", "recipient")
        if not ok:
            return _json_response(self, {"ok": False, "error": msg}, 400)
        approval_id = str(data.get("approval_id") or f"WF-{_dt.datetime.now().strftime('%Y%m%d%H%M%S')}")
        days = int(data.get("days") or 7)
        ap = create_approval(approval_id, sess["user"], str(data["file_id"]), str(data["recipient"]), days)
        log_event("APPROVE", sess["user"], str(data["file_id"]), detail=f"approval={approval_id} recipient={data['recipient']} days={days}")
        sig = _sign_trusted_action(sess["user"], "APPROVE_CONFIRM", str(data["file_id"]), ref_id=approval_id, extra={"recipient": str(data["recipient"]), "days": days, "status": "APPROVED"})
        return _json_response(self, {"ok": True, "message": "审批记录已创建，并由审批人完成签名确认", "approval": ap, "signature": sig, "state": _filter_state_for_session(_state(), sess)})

    def _api_send(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner"])
        ok, msg = _require(data, "file_id", "recipient", "approval_id")
        if not ok:
            return _json_response(self, {"ok": False, "error": msg}, 400)
        sec_path = send_secure(str(data["file_id"]), sess["user"], str(data["recipient"]), str(data["approval_id"]), int(data.get("days") or 7))
        return _json_response(self, {"ok": True, "message": ".sec 外发密文包已生成", "sec_path": sec_path, "state": _filter_state_for_session(_state(), sess)})

    def _api_decrypt(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["External", "Owner"])
        ok, msg = _require(data, "sec_path", "recipient")
        if not ok:
            return _json_response(self, {"ok": False, "error": msg}, 400)
        sec_path = str(data["sec_path"])
        if not os.path.isabs(sec_path):
            sec_path = str(BASE_DIR / sec_path)
        sec_resolved = Path(sec_path).resolve()
        outbox_root = Path(OUTBOX_DIR).resolve()
        try:
            in_outbox = sec_resolved.is_relative_to(outbox_root)
        except AttributeError:
            in_outbox = os.path.commonpath([str(sec_resolved), str(outbox_root)]) == str(outbox_root)
        if not in_outbox or sec_resolved.suffix != ".sec":
            raise PermissionError("only .sec packages in outbox can be received")

        requested_recipient = str(data["recipient"])
        if sess["role"] == "External":
            bound_recipient = str(sess.get("recipient") or "")
            if not bound_recipient:
                raise PermissionError("external account has no bound recipient")
            if requested_recipient != bound_recipient:
                raise PermissionError("recipient does not match the external account")
            recipient = bound_recipient
        else:
            recipient = requested_recipient

        plaintext = decrypt_sec_package(str(sec_resolved), recipient)
        RECEIVED_DIR.mkdir(parents=True, exist_ok=True)
        out_path = RECEIVED_DIR / (Path(sec_path).stem + f"_{sess['user']}_received.txt")
        out_path.write_bytes(plaintext)
        log_event("RECEIVE", sess["user"], str(data.get("file_id") or sec_path), detail=f"recipient={recipient} out={out_path}")
        sig = _sign_trusted_action(sess["user"], "RECEIVE_CONFIRM", str(data.get("file_id") or sec_path), ref_id=str(Path(sec_path).name), extra={"recipient": recipient, "out_path": str(out_path.relative_to(BASE_DIR))})
        return _json_response(self, {"ok": True, "message": "接收校验通过，并由接收方签名确认", "out_path": str(out_path.relative_to(BASE_DIR)), "content": plaintext.decode('utf-8', errors='replace'), "signature": sig, "state": _filter_state_for_session(_state(), sess)})

    def _api_verify(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner"])
        file_id = data.get("file_id") or None
        result = verify_chain(file_id=file_id, verbose=False)
        now_ok = None
        if data.get("now") and file_id:
            now_ok = verify_file_now(file_id)
        trust = _verify_trust_records()
        ok = result.get("failed", 0) == 0 and (now_ok is not False) and trust.get("failed", 0) == 0
        return _json_response(self, {"ok": ok, "message": "版本链与可信签名校验完成" if ok else "版本链、当前密文或可信签名校验失败", "result": result, "trusted": trust, "current_file_ok": now_ok, "state": _filter_state_for_session(_state(), sess)}, 200 if ok else 409)

    def _api_trust_verify(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner"])
        trust = _verify_trust_records()
        ok = trust.get("failed", 0) == 0
        return _json_response(self, {"ok": ok, "message": "可信签名验证通过" if ok else "存在签名失效或绑定记录异常", "trusted": trust, "state": _filter_state_for_session(_state(), sess)}, 200 if ok else 409)

    def _api_burst(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner", "Editor"])
        ok, msg = _require(data, "file_id")
        if not ok:
            return _json_response(self, {"ok": False, "error": msg}, 400)
        count = int(data.get("count") or 6)
        target_user = sess["user"] if sess["role"] != "Owner" else str(data.get("user") or sess["user"])
        created = []
        last_error = None
        for _ in range(count):
            try:
                plain_path = open_session(str(data["file_id"]), target_user)
                created.append(str(Path(plain_path).parent))
            except Exception as e:
                last_error = str(e)
                break
        return _json_response(self, {"ok": last_error is None, "message": f"已模拟 {len(created)} 次高频访问，超过阈值会触发 ALERT", "sessions": created, "error": last_error, "state": _filter_state_for_session(_state(), sess)})

    def _api_tamper_chain(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner"])
        chain_path = Path(CHAIN_FILE)
        if not chain_path.exists():
            return _json_response(self, {"ok": False, "error": "版本链不存在，请先入库文件"}, 400)
        lines = [l for l in chain_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        if not lines:
            return _json_response(self, {"ok": False, "error": "版本链为空"}, 400)
        backup = chain_path.with_suffix(".jsonl.bak")
        if not backup.exists():
            shutil.copy2(chain_path, backup)
        idx = int(data.get("index") or 0)
        idx = max(0, min(idx, len(lines) - 1))
        rec = json.loads(lines[idx])
        rec["user"] = str(data.get("user") or "tampered_user")
        rec["tampered_at"] = _dt.datetime.now().isoformat(timespec="seconds")
        lines[idx] = json.dumps(rec, ensure_ascii=False)
        chain_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        log_event("TAMPER", "attacker", rec.get("file_id", "UNKNOWN"), detail=f"version_chain index={idx} user字段被篡改", alert="版本链人为篡改演示")
        return _json_response(self, {"ok": True, "message": f"已篡改第 {idx + 1} 条版本链记录，Owner 再执行完整性校验会看到断链", "backup": str(backup.relative_to(BASE_DIR)), "state": _filter_state_for_session(_state(), sess)})

    def _api_clean(self, data: Dict[str, Any], sess: Dict[str, Any]) -> None:
        _require_role(sess, ["Owner"])
        confirm = str(data.get("confirm", "")).lower()
        if confirm not in ("yes", "true", "1", "清空"):
            return _json_response(self, {"ok": False, "error": "需要 confirm=yes 才会清空演示数据"}, 400)
        for path in [META_FILE, CHAIN_FILE, APPROVAL_FILE, AUDIT_FILE]:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.name.endswith(".json"):
                p.write_text("{}", encoding="utf-8")
            else:
                p.write_text("", encoding="utf-8")
        for folder in [OUTBOX_DIR, RECEIVED_DIR, UPLOAD_DIR, TRUST_DIR]:
            p = Path(folder)
            if p.exists():
                shutil.rmtree(p)
            p.mkdir(parents=True, exist_ok=True)
        for label_dir in Path(SHARED_DIR).glob("*"):
            if label_dir.is_dir():
                for enc in label_dir.glob("*.enc"):
                    try:
                        enc.unlink()
                    except Exception:
                        pass
        w = Path(WORKSPACE)
        if w.exists():
            for item in w.iterdir():
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
        log_event("CLEAN", sess["user"], "ALL", detail="演示数据已清空，保留MEK和用户表；签名密钥将按需重建")
        return _json_response(self, {"ok": True, "message": "演示数据已清空，MEK 与用户表已保留", "state": _filter_state_for_session(_state(), sess)})


def main() -> None:
    parser = argparse.ArgumentParser(description="Eviguard Multi-role Web API Server")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址；虚拟机给 Windows 访问可用 0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    RECEIVED_DIR.mkdir(parents=True, exist_ok=True)
    Path(OUTBOX_DIR).mkdir(parents=True, exist_ok=True)
    Path(WORKSPACE).mkdir(parents=True, exist_ok=True)

    addr = (args.host, args.port)
    httpd = ThreadingHTTPServer(addr, EviguardHandler)
    print("=" * 76)
    print("  企业敏感文件多身份前后端联动服务已启动")
    print(f"  项目目录: {BASE_DIR}")
    print(f"  控制面板   : http://127.0.0.1:{args.port}/ui/control.html")
    print(f"  Owner入口   : http://127.0.0.1:{args.port}/ui/owner.html")
    print(f"  Editor入口  : http://127.0.0.1:{args.port}/ui/editor.html")
    print(f"  Viewer入口  : http://127.0.0.1:{args.port}/ui/viewer.html")
    print(f"  External入口: http://127.0.0.1:{args.port}/ui/external.html")
    print("  停止服务: Ctrl + C")
    print("=" * 76)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")


if __name__ == "__main__":
    main()
