"""
send_sec.py — 外发重加密密文包
对应生命周期切面：邮件外发与审阅
功能：MEK解密DEK → 生成外发DEK → 重新加密文件 → 写.sec密文包（含收件人/有效期/审批ID）→ 审计
用法：python scripts/send_sec.py --file-id projA/confidential/contract.pdf \
      --sender alice --recipient dave@example.com --approval-id WF-2026001 [--days 7]
"""
import os
import sys
import json
import hashlib
import datetime
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (META_FILE, CHAIN_FILE, MEK_FILE, OUTBOX_DIR,
                    APPROVAL_FILE, DEFAULT_EXPIRY_SECONDS, get_user_role)
from crypto_utils import (load_mek, decrypt_dek, generate_dek,
                          encrypt_dek, encrypt_file, decrypt_file,
                          load_encrypted_file, save_encrypted_file)
from audit_log import log_event


def _load_meta() -> dict:
    if os.path.exists(META_FILE):
        with open(META_FILE) as f:
            return json.load(f)
    return {}


def _load_approvals() -> dict:
    if os.path.exists(APPROVAL_FILE):
        with open(APPROVAL_FILE) as f:
            return json.load(f)
    return {}


def _save_approvals(approvals: dict):
    os.makedirs(os.path.dirname(APPROVAL_FILE), exist_ok=True)
    with open(APPROVAL_FILE, "w") as f:
        json.dump(approvals, f, ensure_ascii=False, indent=2)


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


def check_send_permission(user: str) -> bool:
    """只有 Owner 和 Editor 可以发起外发流程"""
    role = get_user_role(user)
    return role in ("Owner", "Editor")


def create_approval(approval_id: str, sender: str, file_id: str,
                    recipient: str, days: int) -> dict:
    """
    原型阶段：直接在本地创建并通过审批记录（模拟审批通过状态）
    生产环境：此处应对接 OA/审批系统 API，等待人工审批
    """
    approvals = _load_approvals()
    expiry    = (datetime.datetime.now() +
                 datetime.timedelta(days=days)).isoformat(timespec="seconds")

    record = {
        "approval_id": approval_id,
        "status":      "APPROVED",   # 原型阶段直接置为通过
        "sender":      sender,
        "file_id":     file_id,
        "recipient":   recipient,
        "expiry":      expiry,
        "created_at":  datetime.datetime.now().isoformat(timespec="seconds"),
        "executed":    False,
    }
    approvals[approval_id] = record
    _save_approvals(approvals)
    return record


def check_approval(approval_id: str, file_id: str, recipient: str) -> dict:
    """校验审批记录：ID 存在 + 状态 APPROVED + 未过期 + 文件/收件人匹配"""
    approvals = _load_approvals()
    if approval_id not in approvals:
        raise PermissionError(f"审批 ID 不存在: {approval_id}，请先创建审批")

    ap = approvals[approval_id]

    if ap["status"] != "APPROVED":
        raise PermissionError(f"审批 {approval_id} 状态为 {ap['status']}，非 APPROVED")

    expiry = datetime.datetime.fromisoformat(ap["expiry"])
    if datetime.datetime.now() > expiry:
        ap["status"] = "EXPIRED"
        approvals[approval_id] = ap
        _save_approvals(approvals)
        raise PermissionError(f"审批 {approval_id} 已过期（{ap['expiry']}）")

    if ap["file_id"] != file_id:
        raise PermissionError(f"审批 {approval_id} 授权文件为 {ap['file_id']}，与请求文件 {file_id} 不符")

    if ap["recipient"] != recipient:
        raise PermissionError(f"审批 {approval_id} 收件人为 {ap['recipient']}，与请求收件人 {recipient} 不符")

    return ap


def send_secure(file_id: str, sender: str, recipient: str,
                approval_id: str, days: int = 7) -> str:
    """
    外发重加密主函数：
    1. 发件人权限检查
    2. 审批记录校验
    3. MEK 解密 DEK → 解密文件明文（内存中）
    4. 生成外发专用 DEK，重新加密
    5. 构造 .sec 密文包（JSON 头部 + 密文体）
    6. 写入 outbox 目录
    7. 更新审批状态为 EXECUTED
    8. 版本链 + 审计日志
    返回：.sec 文件路径
    """
    # ── 发件人权限检查 ────────────────────────────────────────
    if not check_send_permission(sender):
        log_event("ACCESS_DENIED", sender, file_id,
                  detail=f"无外发权限，角色={get_user_role(sender) or '未登记'}")
        raise PermissionError(f"用户 {sender} 无外发权限（需 Owner 或 Editor 角色）")

    # ── 审批校验 ──────────────────────────────────────────────
    ap = check_approval(approval_id, file_id, recipient)

    # ── 读取原始密文，解密为明文（内存中，不落盘）────────────
    meta      = _load_meta()
    file_meta = meta.get(file_id)
    if not file_meta:
        raise FileNotFoundError(f"文件元数据不存在: {file_id}")

    mek       = load_mek(MEK_FILE)
    dek       = decrypt_dek(file_meta["enc_dek"], mek)
    enc_data  = load_encrypted_file(file_meta["enc_path"])
    plaintext = decrypt_file(enc_data, dek)

    # ── 生成外发专用 DEK，重新加密 ───────────────────────────
    send_dek     = generate_dek()
    send_enc_dek = encrypt_dek(send_dek, mek)   # MEK 加密外发 DEK，随包头存储
    send_enc     = encrypt_file(plaintext, send_dek)

    # ── 构造 .sec 密文包（头部 + 密文体）────────────────────
    filename    = os.path.basename(file_meta["enc_path"]).replace(".enc", "")
    sec_filename = f"{filename}_{approval_id}.sec"
    sec_path     = os.path.join(OUTBOX_DIR, sec_filename)
    os.makedirs(OUTBOX_DIR, exist_ok=True)

    sec_package = {
        "header": {
            "file_id":      file_id,
            "approval_id":  approval_id,
            "sender":       sender,
            "recipient":    recipient,
            "expiry":       ap["expiry"],
            "created_at":   datetime.datetime.now().isoformat(timespec="seconds"),
            "enc_send_dek": send_enc_dek,         # 外发 DEK（仅 MEK 持有者可解）
            "original_sha256": hashlib.sha256(plaintext).hexdigest(),
        },
        "body": send_enc,    # {"iv": ..., "ciphertext": ...}
    }

    with open(sec_path, "w") as f:
        json.dump(sec_package, f, ensure_ascii=False, indent=2)

    # ── 更新审批状态为 EXECUTED ──────────────────────────────
    approvals = _load_approvals()
    approvals[approval_id]["status"]      = "EXECUTED"
    approvals[approval_id]["executed"]    = True
    approvals[approval_id]["executed_at"] = datetime.datetime.now().isoformat(timespec="seconds")
    _save_approvals(approvals)

    # ── 版本链：追加 SEND 记录 ────────────────────────────────
    sha256_val  = hashlib.sha256(plaintext).hexdigest()
    prev_hash   = _last_chain_hash()
    timestamp   = datetime.datetime.now().isoformat(timespec="seconds")
    chain_input = sha256_val + prev_hash + timestamp + sender
    chain_hash  = hashlib.sha256(chain_input.encode()).hexdigest()

    _append_chain({
        "file_id":     file_id,
        "action":      "SEND",
        "sha256":      sha256_val,
        "prev_hash":   prev_hash,
        "chain_hash":  chain_hash,
        "timestamp":   timestamp,
        "user":        sender,
        "recipient":   recipient,
        "approval_id": approval_id,
    })

    # ── 审计日志 ──────────────────────────────────────────────
    log_event("SEND", sender, file_id,
              detail=f"recipient={recipient} approval={approval_id} sec={sec_path}")

    print(f"\n✅ 外发密文包生成完成")
    print(f"   文件 ID    : {file_id}")
    print(f"   收件人     : {recipient}")
    print(f"   有效期至   : {ap['expiry']}")
    print(f"   密文包路径 : {sec_path}")
    print(f"   审批 ID    : {approval_id}")
    print(f"\n   ⚠️  收件方需持有 MEK 方可解密，密文包不含明文！")

    return sec_path


def decrypt_sec_package(sec_path: str, recipient: str) -> bytes:
    """
    收件方解密 .sec 密文包（演示用：仍需 MEK）
    生产环境应改为基于收件方证书的非对称加密
    """
    with open(sec_path) as f:
        pkg = json.load(f)

    header = pkg["header"]

    # 检查收件人
    if header["recipient"] != recipient:
        raise PermissionError(f"收件人不匹配：包头={header['recipient']}, 请求={recipient}")

    # 检查有效期
    expiry = datetime.datetime.fromisoformat(header["expiry"])
    if datetime.datetime.now() > expiry:
        raise PermissionError(f"密文包已过期（{header['expiry']}）")

    # 解密外发 DEK
    mek      = load_mek(MEK_FILE)
    send_dek = decrypt_dek(header["enc_send_dek"], mek)

    # 解密文件
    plaintext = decrypt_file(pkg["body"], send_dek)

    # 校验原始摘要
    sha256_actual = hashlib.sha256(plaintext).hexdigest()
    if sha256_actual != header["original_sha256"]:
        raise ValueError("⚠️  完整性校验失败：密文包内容与原始摘要不符！")

    print(f"\n✅ 外发密文包解密成功")
    print(f"   收件人   : {recipient}")
    print(f"   原始摘要 : {header['original_sha256']}")
    print(f"   实际摘要 : {sha256_actual}  ✓ 一致")
    return plaintext


# ── CLI ──────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="外发重加密密文包")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    # send 子命令
    p_send = subparsers.add_parser("send", help="发起外发")
    p_send.add_argument("--file-id",     required=True)
    p_send.add_argument("--sender",      required=True)
    p_send.add_argument("--recipient",   required=True)
    p_send.add_argument("--approval-id", required=True)
    p_send.add_argument("--days",        type=int, default=7, help="有效天数（默认7天）")

    # approve 子命令（原型阶段模拟审批通过）
    p_ap = subparsers.add_parser("approve", help="创建审批记录（原型模拟）")
    p_ap.add_argument("--approval-id", required=True)
    p_ap.add_argument("--sender",      required=True)
    p_ap.add_argument("--file-id",     required=True)
    p_ap.add_argument("--recipient",   required=True)
    p_ap.add_argument("--days",        type=int, default=7)

    # decrypt 子命令（收件方解密演示）
    p_dec = subparsers.add_parser("decrypt", help="解密 .sec 密文包（收件方演示）")
    p_dec.add_argument("--sec-path",   required=True)
    p_dec.add_argument("--recipient",  required=True)
    p_dec.add_argument("--out",        help="解密后输出路径（可选）")

    args = parser.parse_args()

    try:
        if args.cmd == "approve":
            ap = create_approval(args.approval_id, args.sender,
                                 args.file_id, args.recipient, args.days)
            print(f"\n✅ 审批记录创建完成: {args.approval_id}")
            print(f"   状态: {ap['status']}, 有效期至: {ap['expiry']}")

        elif args.cmd == "send":
            send_secure(args.file_id, args.sender, args.recipient,
                        args.approval_id, args.days)

        elif args.cmd == "decrypt":
            plaintext = decrypt_sec_package(args.sec_path, args.recipient)
            if args.out:
                with open(args.out, "wb") as f:
                    f.write(plaintext)
                print(f"   输出路径 : {args.out}")
            else:
                print(f"   内容预览 : {plaintext[:200]}")

    except Exception as e:
        print(f"\n❌ 错误: {e}")
        sys.exit(1)
