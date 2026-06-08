"""
crypto_utils.py — 加密工具库
实现：AES-256-GCM 对称加密 + 两层密钥管理（MEK → DEK → 文件）
"""
import os
import base64
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ─────────────────────────────────────────────
# MEK（主密钥）管理
# ─────────────────────────────────────────────

def load_mek(mek_file: str) -> bytes:
    """从文件加载 MEK（Base64 编码的 32 字节 AES-256 密钥）"""
    if not os.path.exists(mek_file):
        raise FileNotFoundError(f"MEK 文件不存在: {mek_file}\n请先运行 sudo bash scripts/setup_env.sh")
    with open(mek_file, "rb") as f:
        return base64.b64decode(f.read().strip())


def generate_mek(mek_file: str) -> bytes:
    """生成新 MEK 并保存（仅在初始化时调用）"""
    mek = os.urandom(32)
    os.makedirs(os.path.dirname(mek_file), exist_ok=True)
    with open(mek_file, "wb") as f:
        f.write(base64.b64encode(mek))
    os.chmod(mek_file, 0o600)
    return mek


# ─────────────────────────────────────────────
# DEK（数据密钥）操作
# ─────────────────────────────────────────────

def generate_dek() -> bytes:
    """生成 32 字节随机 DEK（逐文件唯一）"""
    return os.urandom(32)


def encrypt_dek(dek: bytes, mek: bytes) -> str:
    """用 MEK 加密 DEK，返回 Base64 字符串（含 IV）存入元数据库"""
    iv = os.urandom(12)
    aesgcm = AESGCM(mek)
    ct = aesgcm.encrypt(iv, dek, None)
    # 格式：base64(iv + ciphertext)
    return base64.b64encode(iv + ct).decode()


def decrypt_dek(enc_dek_b64: str, mek: bytes) -> bytes:
    """从元数据库取出加密 DEK，用 MEK 解密还原"""
    raw = base64.b64decode(enc_dek_b64)
    iv, ct = raw[:12], raw[12:]
    aesgcm = AESGCM(mek)
    return aesgcm.decrypt(iv, ct, None)


# ─────────────────────────────────────────────
# 文件加密 / 解密（AES-256-GCM）
# ─────────────────────────────────────────────

def encrypt_file(plaintext: bytes, dek: bytes) -> dict:
    """
    用 DEK 加密文件内容（AES-256-GCM）
    返回：{"iv": base64, "ciphertext": base64}
    GCM 认证标签自动附在密文末尾（cryptography 库行为）
    """
    iv = os.urandom(12)
    aesgcm = AESGCM(dek)
    ct = aesgcm.encrypt(iv, plaintext, None)
    return {
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ct).decode(),
    }


def decrypt_file(enc_data: dict, dek: bytes) -> bytes:
    """
    用 DEK 解密文件内容
    enc_data：encrypt_file 返回的字典
    若 GCM 认证标签校验失败会抛出 InvalidTag 异常（表明文件被篡改）
    """
    iv = base64.b64decode(enc_data["iv"])
    ct = base64.b64decode(enc_data["ciphertext"])
    aesgcm = AESGCM(dek)
    return aesgcm.decrypt(iv, ct, None)


def save_encrypted_file(enc_data: dict, out_path: str):
    """将加密结果序列化为 JSON 写入磁盘（密文文件格式）"""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(enc_data, f)


def load_encrypted_file(path: str) -> dict:
    """从磁盘读取密文 JSON"""
    with open(path, "r") as f:
        return json.load(f)
