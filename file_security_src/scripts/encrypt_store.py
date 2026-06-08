"""
encrypt_store.py — 文件入库加密
对应生命周期切面：入库与分类
功能：明文 → 密文入库 + 首条 SHA-256 摘要登记（版本链起点）
用法：python scripts/encrypt_store.py --file <明文路径> --label CONFIDENTIAL --user alice
"""
import os
import sys
import json
import hashlib
import datetime
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (META_FILE, CHAIN_FILE, MEK_FILE, SHARED_DIR,
                    LABELS, ROLE_LABEL_POLICY, get_user_role)
from crypto_utils import (load_mek, generate_mek, generate_dek,
                          encrypt_dek, encrypt_file, save_encrypted_file)
from audit_log import log_event


def _load_meta() -> dict:
    if os.path.exists(META_FILE):
        with open(META_FILE) as f:
            return json.load(f)
    return {}


def _save_meta(meta: dict):
    os.makedirs(os.path.dirname(META_FILE), exist_ok=True)
    with open(META_FILE, "w") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _last_chain_hash() -> str:
    """取版本链最后一条记录的 chain_hash，作为新记录的 prev_hash"""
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
    """追加一条版本链记录（仅追加，不可覆盖）"""
    os.makedirs(os.path.dirname(CHAIN_FILE), exist_ok=True)
    with open(CHAIN_FILE, "a") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def check_permission(user: str, label: str) -> bool:
    """角色-标签权限检查：用户是否有权限将文件入库到该标签目录"""
    role = get_user_role(user)
    if role is None:
        return False
    allowed = ROLE_LABEL_POLICY.get(role, [])
    return label in allowed


def encrypt_and_store(plaintext_path: str, label: str, user: str,
                      project: str = "projA") -> str:
    """
    入库主函数：
    1. 权限检查
    2. 读取明文，生成 DEK，AES-256-GCM 加密
    3. 密文写入共享目录（.enc 文件）
    4. 加密 DEK 写入元数据库
    5. 计算 SHA-256，写入版本链（首条记录）
    6. 审计日志
    返回：文件 ID（file_id）
    """
    if not os.path.exists(plaintext_path):
        raise FileNotFoundError(f"明文文件不存在: {plaintext_path}")

    label = label.upper()
    if label not in LABELS:
        raise ValueError(f"无效标签 {label}，可选: {LABELS}")

    if not check_permission(user, label):
        log_event("ACCESS_DENIED", user, plaintext_path,
                  detail=f"无权限入库 {label} 级文件")
        raise PermissionError(f"用户 {user} 无权限入库 {label} 标签文件")

    # ── 读取明文 ─────────────────────────────────────────────
    with open(plaintext_path, "rb") as f:
        plaintext = f.read()

    filename = os.path.basename(plaintext_path)
    file_id  = f"{project}/{label.lower()}/{filename}"  # 逻辑 ID

    # ── 两层密钥：生成 DEK，用 MEK 加密 DEK ─────────────────
    if not os.path.exists(MEK_FILE):
        print("[警告] MEK 不存在，自动生成（建议通过 setup_env.sh 初始化）")
        mek = generate_mek(MEK_FILE)
    else:
        mek = load_mek(MEK_FILE)

    dek     = generate_dek()
    enc_dek = encrypt_dek(dek, mek)

    # ── AES-256-GCM 加密文件 ─────────────────────────────────
    enc_data = encrypt_file(plaintext, dek)

    # ── 写入共享目录密文文件 ──────────────────────────────────
    label_dir  = os.path.join(SHARED_DIR, label.lower())
    os.makedirs(label_dir, exist_ok=True)
    enc_path   = os.path.join(label_dir, filename + ".enc")
    save_encrypted_file(enc_data, enc_path)

    # ── 更新元数据库（file_id → enc_dek + 元信息）────────────
    meta = _load_meta()
    meta[file_id] = {
        "enc_dek":   enc_dek,
        "label":     label,
        "project":   project,
        "owner":     user,
        "enc_path":  enc_path,
        "created_at": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    _save_meta(meta)

    # ── SHA-256 摘要 → 写入版本链（首条，prev_hash 全零）────
    sha256_val = _sha256(plaintext)
    prev_hash  = _last_chain_hash()
    timestamp  = datetime.datetime.now().isoformat(timespec="seconds")

    chain_input = sha256_val + prev_hash + timestamp + user
    chain_hash  = _sha256(chain_input.encode())

    chain_record = {
        "file_id":    file_id,
        "action":     "STORE",
        "sha256":     sha256_val,
        "prev_hash":  prev_hash,
        "chain_hash": chain_hash,
        "timestamp":  timestamp,
        "user":       user,
    }
    _append_chain(chain_record)

    # ── 审计日志 ──────────────────────────────────────────────
    log_event("STORE", user, file_id,
              detail=f"label={label} enc_path={enc_path} sha256={sha256_val[:16]}...")

    print(f"\n✅ 入库完成")
    print(f"   文件 ID  : {file_id}")
    print(f"   密文路径 : {enc_path}")
    print(f"   SHA-256  : {sha256_val}")
    print(f"   版本链   : chain_hash={chain_hash[:16]}...")
    return file_id


# ── CLI ──────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="文件入库加密（明文→密文）")
    parser.add_argument("--file",    required=True, help="明文文件路径")
    parser.add_argument("--label",   required=True, help="安全标签: PUBLIC/INTERNAL/CONFIDENTIAL/SECRET")
    parser.add_argument("--user",    required=True, help="操作用户名")
    parser.add_argument("--project", default="projA", help="项目名称（默认 projA）")
    args = parser.parse_args()

    try:
        encrypt_and_store(args.file, args.label, args.user, args.project)
    except (PermissionError, ValueError, FileNotFoundError) as e:
        print(f"\n❌ 错误: {e}")
        sys.exit(1)
