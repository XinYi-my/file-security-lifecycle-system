"""
save_back.py — 编辑回存加密
对应生命周期切面：协同修改与回存
功能：从 tmpfs 读取修改后的明文 → 重新加密 → 写回共享目录密文 →
      追加版本链 SAVE_BACK 记录 → 审计日志
用法：python scripts/save_back.py --session-dir data/workspace/bob/20260407_120000
  或：python scripts/save_back.py --file-id projA/confidential/report.txt --user bob
"""
import os
import sys
import json
import hashlib
import datetime
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (META_FILE, CHAIN_FILE, MEK_FILE, WORKSPACE,
                    ROLE_LABEL_POLICY, get_user_role)
from crypto_utils import (load_mek, decrypt_dek, generate_dek,
                          encrypt_dek, encrypt_file, save_encrypted_file)
from audit_log import log_event


def _load_meta() -> dict:
    if os.path.exists(META_FILE):
        with open(META_FILE) as f:
            return json.load(f)
    return {}


def _save_meta(meta: dict):
    with open(META_FILE, "w") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)


def _last_chain_hash() -> str:
    if not os.path.exists(CHAIN_FILE):
        return "0" * 64
    last = None
    with open(CHAIN_FILE) as f:
        for line in f:
            line = line.strip()
            if line:
                last = json.loads(line)
    return last["chain_hash"] if last else "0" * 64


def _append_chain(record: dict):
    os.makedirs(os.path.dirname(CHAIN_FILE), exist_ok=True)
    with open(CHAIN_FILE, "a") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def _save_back_impl(session_dir: str = None, file_id: str = None,
                    user: str = None, plain_path: str = None) -> str:
    """
    回存加密主函数（两种调用方式）：
    方式1：提供 session_dir（自动读取 .session_info.json）
    方式2：直接提供 file_id + user + plain_path
    """

    # ── 读取会话信息 ──────────────────────────────────────────
    if session_dir:
        info_path = os.path.join(session_dir, ".session_info.json")
        if not os.path.exists(info_path):
            raise FileNotFoundError(f"会话信息文件不存在: {info_path}")
        with open(info_path) as f:
            info = json.load(f)
        file_id   = info["file_id"]
        user      = info["user"]
        plain_path = info["plain_path"]

    if not all([file_id, user, plain_path]):
        raise ValueError("请提供 session_dir 或 (file_id + user + plain_path)")

    if not os.path.exists(plain_path):
        raise FileNotFoundError(f"明文文件不存在: {plain_path}（tmpfs 可能已被卸载？）")

    # ── 读取修改后的明文 ─────────────────────────────────────
    with open(plain_path, "rb") as f:
        new_plaintext = f.read()

    meta      = _load_meta()
    file_meta = meta.get(file_id)
    if not file_meta:
        raise FileNotFoundError(f"元数据不存在: {file_id}")

    # ── 生成新 DEK（每次回存轮换 DEK，提升密钥安全性）────────
    mek     = load_mek(MEK_FILE)
    new_dek = generate_dek()
    enc_dek = encrypt_dek(new_dek, mek)

    # ── AES-256-GCM 重新加密 ──────────────────────────────────
    enc_data = encrypt_file(new_plaintext, new_dek)
    save_encrypted_file(enc_data, file_meta["enc_path"])

    # ── 更新元数据库（更新 DEK 和修改时间）───────────────────
    meta[file_id]["enc_dek"]     = enc_dek
    meta[file_id]["modified_at"] = datetime.datetime.now().isoformat(timespec="seconds")
    meta[file_id]["modified_by"] = user
    _save_meta(meta)

    # ── 版本链：追加 SAVE_BACK 记录 ──────────────────────────
    sha256_val  = hashlib.sha256(new_plaintext).hexdigest()
    prev_hash   = _last_chain_hash()
    timestamp   = datetime.datetime.now().isoformat(timespec="seconds")
    chain_input = sha256_val + prev_hash + timestamp + user
    chain_hash  = hashlib.sha256(chain_input.encode()).hexdigest()

    _append_chain({
        "file_id":    file_id,
        "action":     "SAVE_BACK",
        "sha256":     sha256_val,
        "prev_hash":  prev_hash,
        "chain_hash": chain_hash,
        "timestamp":  timestamp,
        "user":       user,
    })

    # ── 审计日志 ──────────────────────────────────────────────
    log_event("SAVE_BACK", user, file_id,
              detail=f"新sha256={sha256_val[:16]}... enc_path={file_meta['enc_path']}")

    # ── 清理 tmpfs 中的明文 ───────────────────────────────────
    os.remove(plain_path)
    print(f"\n✅ 回存加密完成")
    print(f"   文件 ID    : {file_id}")
    print(f"   密文路径   : {file_meta['enc_path']}")
    print(f"   新 SHA-256 : {sha256_val}")
    print(f"   chain_hash : {chain_hash[:16]}...")
    print(f"   tmpfs 明文 : 已清除（{plain_path}）")

    return file_meta["enc_path"]


# ── CLI ──────────────────────────────────────────────────────
def _is_within(path: str, root: str) -> bool:
    path_abs = os.path.realpath(path)
    root_abs = os.path.realpath(root)
    try:
        return os.path.commonpath([path_abs, root_abs]) == root_abs
    except ValueError:
        return False


def save_back(session_dir: str = None, file_id: str = None,
              user: str = None, plain_path: str = None) -> str:
    """Validate the open-session boundary before replacing stored ciphertext."""
    candidate_dir = session_dir or (os.path.dirname(plain_path) if plain_path else "")
    if not candidate_dir:
        raise ValueError("missing session directory")

    info_path = os.path.join(candidate_dir, ".session_info.json")
    if not os.path.exists(info_path):
        raise PermissionError("save-back requires a valid workspace session")
    with open(info_path, encoding="utf-8") as f:
        info = json.load(f)

    session_user = str(info.get("user") or "")
    session_file_id = str(info.get("file_id") or "")
    session_plain_path = str(info.get("plain_path") or "")
    session_root = os.path.join(WORKSPACE, session_user)

    if not session_user or not session_file_id or not session_plain_path:
        raise PermissionError("incomplete session metadata")
    if user and user != session_user:
        raise PermissionError("request user does not own the session")
    if file_id and file_id != session_file_id:
        raise PermissionError("request file does not match the session")
    if plain_path and os.path.realpath(plain_path) != os.path.realpath(session_plain_path):
        raise PermissionError("request plaintext path does not match the session")
    if not _is_within(candidate_dir, session_root):
        raise PermissionError("session is outside the user's workspace")
    if not _is_within(session_plain_path, candidate_dir):
        raise PermissionError("plaintext is outside the session directory")

    meta = _load_meta()
    file_meta = meta.get(session_file_id)
    if not file_meta:
        raise FileNotFoundError(f"metadata not found: {session_file_id}")
    role = get_user_role(session_user)
    allowed_labels = ROLE_LABEL_POLICY.get(role, [])
    if role not in ("Owner", "Editor") or file_meta.get("label") not in allowed_labels:
        log_event("ACCESS_DENIED", session_user, session_file_id,
                  detail="save-back permission denied")
        raise PermissionError(f"user {session_user} cannot save this file")

    return _save_back_impl(session_dir=candidate_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="编辑回存：重加密并追加版本链")
    group  = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--session-dir", help="会话目录路径（含 .session_info.json）")
    group.add_argument("--file-id",     help="文件 ID（需同时提供 --user 和 --plain-path）")

    parser.add_argument("--user",       help="操作用户（--file-id 方式时必填）")
    parser.add_argument("--plain-path", help="明文路径（--file-id 方式时必填）")

    args = parser.parse_args()

    try:
        if args.session_dir:
            save_back(session_dir=args.session_dir)
        else:
            if not args.user or not args.plain_path:
                parser.error("--file-id 方式需要同时提供 --user 和 --plain-path")
            save_back(file_id=args.file_id, user=args.user, plain_path=args.plain_path)
    except Exception as e:
        print(f"\n❌ 错误: {e}")
        sys.exit(1)
