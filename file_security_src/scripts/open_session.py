"""
open_session.py — 授权访问（解密到 tmpfs 受控工作区）
对应生命周期切面：授权访问
功能：身份+权限校验 → 从元数据库取加密 DEK → MEK 解密 DEK → 解密文件 →
      明文写入 tmpfs 会话目录（不落磁盘）→ 审计日志
用法：python scripts/open_session.py --file-id projA/confidential/report.pdf --user bob
"""
import os
import sys
import json
import hashlib
import datetime
import argparse
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (META_FILE, CHAIN_FILE, MEK_FILE, WORKSPACE,
                    ROLE_LABEL_POLICY, get_user_role)
from crypto_utils import load_mek, decrypt_dek, load_encrypted_file, decrypt_file
from audit_log import log_event, check_anomaly_access


def _load_meta() -> dict:
    if os.path.exists(META_FILE):
        with open(META_FILE) as f:
            return json.load(f)
    return {}


def _append_chain(record: dict):
    from config import CHAIN_FILE
    os.makedirs(os.path.dirname(CHAIN_FILE), exist_ok=True)
    with open(CHAIN_FILE, "a") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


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


def check_permission(user: str, label: str) -> bool:
    role = get_user_role(user)
    if not role:
        return False
    return label in ROLE_LABEL_POLICY.get(role, [])


def open_session(file_id: str, user: str) -> str:
    """
    授权访问主函数：
    1. 检查用户角色权限
    2. 检测异常频繁访问
    3. 从元数据库获取加密 DEK，用 MEK 解密
    4. 解密文件内容（AES-256-GCM）
    5. 明文写入 tmpfs 会话目录（data/workspace/<user>/<session_id>/）
    6. 写入版本链 DECRYPT 记录
    7. 审计日志
    返回：明文在 tmpfs 内的路径
    """
    meta = _load_meta()
    if file_id not in meta:
        raise FileNotFoundError(f"文件 ID 不存在: {file_id}\n请先用 encrypt_store.py 入库")

    file_meta = meta[file_id]
    label     = file_meta["label"]

    # ── 权限检查 ──────────────────────────────────────────────
    if not check_permission(user, label):
        log_event("ACCESS_DENIED", user, file_id,
                  detail=f"无 {label} 标签读取权限")
        raise PermissionError(
            f"用户 {user}（角色={get_user_role(user) or '未登记'}）"
            f"无权限访问 {label} 级文件"
        )

    # ── 异常访问检测 ─────────────────────────────────────────
    if check_anomaly_access(user, file_id):
        print(f"\n⚠️  [系统告警] 用户 {user} 对文件 {file_id} 访问频率异常，请检查审计日志！")

    # ── 加载 MEK，解密 DEK ───────────────────────────────────
    mek     = load_mek(MEK_FILE)
    dek     = decrypt_dek(file_meta["enc_dek"], mek)

    # ── 解密文件 ──────────────────────────────────────────────
    enc_data  = load_encrypted_file(file_meta["enc_path"])
    plaintext = decrypt_file(enc_data, dek)

    # ── 写入 tmpfs 会话目录 ───────────────────────────────────
    session_id  = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    session_dir = os.path.join(WORKSPACE, user, session_id)
    os.makedirs(session_dir, exist_ok=True)

    filename   = os.path.basename(file_meta["enc_path"]).replace(".enc", "")
    plain_path = os.path.join(session_dir, filename)

    with open(plain_path, "wb") as f:
        f.write(plaintext)

    # ── 版本链：追加 DECRYPT 记录 ─────────────────────────────
    sha256_val  = hashlib.sha256(plaintext).hexdigest()
    prev_hash   = _last_chain_hash()
    timestamp   = datetime.datetime.now().isoformat(timespec="seconds")
    chain_input = sha256_val + prev_hash + timestamp + user
    chain_hash  = hashlib.sha256(chain_input.encode()).hexdigest()

    _append_chain({
        "file_id":    file_id,
        "action":     "DECRYPT",
        "sha256":     sha256_val,
        "prev_hash":  prev_hash,
        "chain_hash": chain_hash,
        "timestamp":  timestamp,
        "user":       user,
        "session":    session_id,
    })

    # ── 审计日志 ──────────────────────────────────────────────
    log_event("DECRYPT", user, file_id,
              detail=f"session={session_id} plain_path={plain_path}")

    print(f"\n✅ 授权访问成功")
    print(f"   文件 ID    : {file_id}")
    print(f"   会话目录   : {session_dir}  （tmpfs内存盘，退出后自动清空）")
    print(f"   明文路径   : {plain_path}")
    print(f"   会话 ID    : {session_id}")
    print(f"\n   ⚠️  请在受控工作区内编辑，完成后运行 save_back.py 回存加密！")

    # 将会话信息写入临时文件，供 save_back.py 读取
    session_info = {
        "file_id":    file_id,
        "user":       user,
        "session_id": session_id,
        "plain_path": plain_path,
        "session_dir": session_dir,
    }
    info_path = os.path.join(session_dir, ".session_info.json")
    with open(info_path, "w") as f:
        json.dump(session_info, f, indent=2)

    return plain_path


# ── CLI ──────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="授权访问：解密文件到tmpfs受控工作区")
    parser.add_argument("--file-id", required=True, help="文件 ID（如 projA/confidential/report.txt）")
    parser.add_argument("--user",    required=True, help="访问用户名")
    args = parser.parse_args()

    try:
        open_session(args.file_id, args.user)
    except (PermissionError, FileNotFoundError) as e:
        print(f"\n❌ 错误: {e}")
        sys.exit(1)
