"""
config.py — 全局配置：路径、角色策略、动态用户表

说明：
1. 业务角色仍保持报告中的 Owner / Editor / Viewer / External 四类。
2. 用户名不再写死为 alice、bob、carol、dave；默认演示账号改为 pm01、legal01、finance01、partner01。
3. 真实运行时从 data/meta/users.json 读取用户—角色映射，可通过 scripts/user_admin.py 或 setup_env.sh 修改。
"""
from __future__ import annotations

import json
import os
from typing import Dict, Optional

# ── 项目根目录（自动推断）──────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_DIR     = os.path.join(BASE_DIR, "data")
SHARED_DIR   = os.path.join(DATA_DIR, "shared")
WORKSPACE    = os.path.join(DATA_DIR, "workspace")    # tmpfs 受控工作区
OUTBOX_DIR   = os.path.join(DATA_DIR, "outbox")
AUDIT_DIR    = os.path.join(DATA_DIR, "audit")
META_DIR     = os.path.join(DATA_DIR, "meta")
KEYS_DIR     = os.path.join(DATA_DIR, "keys")

# 元数据文件
META_FILE     = os.path.join(META_DIR, "file_meta.json")       # 文件→加密DEK映射
CHAIN_FILE    = os.path.join(META_DIR, "version_chain.jsonl")  # SHA-256版本链（仅追加）
AUDIT_FILE    = os.path.join(AUDIT_DIR, "audit.log")           # 审计日志
APPROVAL_FILE = os.path.join(META_DIR, "approvals.json")       # 审批记录
MEK_FILE      = os.path.join(KEYS_DIR, "mek.key")              # 主密钥
USER_DB_FILE  = os.path.join(META_DIR, "users.json")           # 动态用户—角色映射

# 文件标签（安全级别）
LABELS = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]

# 业务角色 → 允许访问的标签
# 注意：这里是策略口径；setup_env.sh 会把同一矩阵落实为 POSIX ACL 组权限。
ROLE_LABEL_POLICY = {
    "Owner":    ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"],
    "Editor":   ["PUBLIC", "INTERNAL", "CONFIDENTIAL"],
    "Viewer":   ["PUBLIC", "INTERNAL"],
    "External": ["PUBLIC"],
}

# 首次初始化用的演示用户。它们不是代码逻辑的固定用户，可随时替换。
DEFAULT_USER_ROLES = {
    "pm01": "Owner",          # 项目经理/文件所有者
    "legal01": "Editor",      # 法务/编辑者
    "finance01": "Viewer",    # 财务/只读者
    "partner01": "External",  # 外部合作方
}

# POSIX ACL 使用的角色组名。
ROLE_GROUPS = {
    "Owner":    "eviguard_owner",
    "Editor":   "eviguard_editor",
    "Viewer":   "eviguard_viewer",
    "External": "eviguard_external",
}

# 外发有效期默认值（秒）
DEFAULT_EXPIRY_SECONDS = 7 * 24 * 3600  # 7天


def normalize_role(role: str) -> str:
    """标准化角色名，允许 owner/editor 等小写输入。"""
    if not role:
        raise ValueError("角色不能为空")
    role_map = {r.lower(): r for r in ROLE_LABEL_POLICY}
    key = str(role).strip().lower()
    if key not in role_map:
        raise ValueError(f"无效角色 {role}，可选: {list(ROLE_LABEL_POLICY.keys())}")
    return role_map[key]


def _parse_user_db(raw) -> Dict[str, str]:
    """
    兼容两种 users.json 格式：
    1) {"alice": "Owner", "bob": "Editor"}
    2) {"users": {"alice": {"role": "Owner"}, "bob": {"role": "Editor"}}}
    """
    if not isinstance(raw, dict):
        return {}

    source = raw.get("users", raw)
    users: Dict[str, str] = {}
    for username, value in source.items():
        username = str(username).strip()
        if not username:
            continue
        role = value.get("role") if isinstance(value, dict) else value
        try:
            users[username] = normalize_role(str(role))
        except Exception:
            # 跳过非法角色，避免单条坏数据导致系统无法启动。
            continue
    return users


def load_user_roles() -> Dict[str, str]:
    """从 data/meta/users.json 加载用户角色；不存在时返回默认演示用户。"""
    path = os.environ.get("EVIGUARD_USER_DB", USER_DB_FILE)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                loaded = _parse_user_db(json.load(f))
            if loaded:
                return loaded
        except Exception:
            pass
    return dict(DEFAULT_USER_ROLES)


def save_user_roles(user_roles: Dict[str, str]) -> None:
    """保存用户角色映射到 data/meta/users.json。"""
    os.makedirs(os.path.dirname(USER_DB_FILE), exist_ok=True)
    data = {
        "users": {
            user: {"role": normalize_role(role)}
            for user, role in sorted(user_roles.items())
        }
    }
    with open(USER_DB_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def get_user_role(user: str) -> Optional[str]:
    """获取用户角色；未登记返回 None。"""
    return load_user_roles().get(user)


def check_user_exists(user: str) -> bool:
    return get_user_role(user) is not None


# 兼容旧代码的全局变量：每次脚本启动时自动读取当前 users.json。
USER_ROLES = load_user_roles()
