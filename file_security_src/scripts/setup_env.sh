#!/bin/bash
# setup_env.sh — 初始化目录、角色组、动态用户表、ACL 规则与 tmpfs 受控工作区
# 用法：
#   sudo bash scripts/setup_env.sh
#   sudo bash scripts/setup_env.sh --reset-users --users "pm01:Owner,legal01:Editor,finance01:Viewer,partner01:External"

set -euo pipefail

BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="$BASE_DIR/data"
SHARED_DIR="$DATA_DIR/shared"
OUTBOX_DIR="$DATA_DIR/outbox"
AUDIT_DIR="$DATA_DIR/audit"
TMPFS_DIR="$DATA_DIR/workspace"
META_DIR="$DATA_DIR/meta"
KEYS_DIR="$DATA_DIR/keys"
USER_DB_FILE="$META_DIR/users.json"
MEK_FILE="$KEYS_DIR/mek.key"

RUNTIME_GROUP="eviguard_runtime"
ROLE_OWNER="eviguard_owner"
ROLE_EDITOR="eviguard_editor"
ROLE_VIEWER="eviguard_viewer"
ROLE_EXTERNAL="eviguard_external"

USERS_SPEC=""
RESET_USERS=0
CREATE_LINUX_USERS=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --users)
            USERS_SPEC="${2:-}"
            shift 2
            ;;
        --reset-users)
            RESET_USERS=1
            shift
            ;;
        --no-linux-users)
            CREATE_LINUX_USERS=0
            shift
            ;;
        -h|--help)
            cat <<EOF
用法：sudo bash scripts/setup_env.sh [选项]

选项：
  --users "u1:Owner,u2:Editor,u3:Viewer,u4:External"
      用自定义用户表替换或初始化 data/meta/users.json。
  --reset-users
      即使 users.json 已存在，也强制按 --users 或默认演示账号重写。
  --no-linux-users
      只写入 users.json，不创建 Ubuntu 本地用户。

示例：
  sudo bash scripts/setup_env.sh --reset-users --users "pm01:Owner,legal01:Editor,finance01:Viewer,partner01:External"
EOF
            exit 0
            ;;
        *)
            echo "未知参数: $1" >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "请使用 sudo 运行：sudo bash scripts/setup_env.sh" >&2
    exit 1
fi

OPERATOR_USER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
[[ "$OPERATOR_USER" == "root" ]] && OPERATOR_USER="$(logname 2>/dev/null || echo root)"

PYTHON_BIN="$(command -v python3)"

cat <<'EOF'
========================================
  企业敏感文件安全方案 — 环境初始化
========================================
EOF

echo "[1/7] 创建目录结构..."
mkdir -p "$SHARED_DIR"/{confidential,secret,internal,public}
mkdir -p "$OUTBOX_DIR" "$AUDIT_DIR" "$META_DIR" "$KEYS_DIR" "$TMPFS_DIR"

echo "[2/7] 初始化动态用户表..."
if [[ -n "$USERS_SPEC" || "$RESET_USERS" -eq 1 || ! -f "$USER_DB_FILE" ]]; then
    USERS_SPEC="$USERS_SPEC" RESET_USERS="$RESET_USERS" USER_DB_FILE="$USER_DB_FILE" "$PYTHON_BIN" - <<'PY'
import json, os, sys, hashlib, secrets
user_db = os.environ["USER_DB_FILE"]
spec = os.environ.get("USERS_SPEC", "").strip()
role_order = {"owner":"Owner", "editor":"Editor", "viewer":"Viewer", "external":"External"}

def hash_password(password: str) -> str:
    iterations = 160000
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"

def default_password(user, role):
    fixed = {
        "pm01": "Pm@2026",
        "legal01": "Legal@2026",
        "finance01": "Finance@2026",
        "partner01": "Partner@2026",
    }
    by_role = {
        "Owner": "Pm@2026",
        "Editor": "Legal@2026",
        "Viewer": "Finance@2026",
        "External": "Partner@2026",
    }
    return fixed.get(user, by_role.get(role, f"{user}@2026"))

def parse_spec(s):
    # 支持 username:Role 或 username:Role:Password
    if not s:
        s = "pm01:Owner:Pm@2026,legal01:Editor:Legal@2026,finance01:Viewer:Finance@2026,partner01:External:Partner@2026"
    users = {}
    for item in s.split(','):
        item = item.strip()
        if not item:
            continue
        parts = [x.strip() for x in item.split(':')]
        if len(parts) not in (2, 3):
            raise SystemExit(f"用户格式错误: {item}，应为 username:Role 或 username:Role:Password")
        user, role = parts[0], parts[1]
        if not user:
            raise SystemExit("用户名不能为空")
        role_key = role.lower()
        if role_key not in role_order:
            raise SystemExit(f"角色错误: {role}，可选 Owner/Editor/Viewer/External")
        norm_role = role_order[role_key]
        password = parts[2] if len(parts) == 3 and parts[2] else default_password(user, norm_role)
        users[user] = {
            "role": norm_role,
            "password_hash": hash_password(password),
            "display_name": {
                "Owner": "项目经理 / Owner",
                "Editor": "法务专员 / Editor",
                "Viewer": "财务专员 / Viewer",
                "External": "合作方 / External",
            }.get(norm_role, f"{user} / {norm_role}"),
            "portal": norm_role,
        }
        if norm_role == "External":
            users[user]["recipient"] = (
                "partner@example.com" if user == "partner01"
                else f"{user}@example.com"
            )
    if not users:
        raise SystemExit("未解析到任何用户")
    return users

os.makedirs(os.path.dirname(user_db), exist_ok=True)
with open(user_db, 'w', encoding='utf-8') as f:
    json.dump({"users": parse_spec(spec)}, f, ensure_ascii=False, indent=2)
print(f"  用户表已写入: {user_db}")
print("  默认 Web 密码：pm01/Pm@2026，legal01/Legal@2026，finance01/Finance@2026，partner01/Partner@2026")
PY
else
    echo "  users.json 已存在，保留当前动态用户表"
fi

echo "[3/7] 创建角色组，并按 users.json 绑定用户..."
for g in "$RUNTIME_GROUP" "$ROLE_OWNER" "$ROLE_EDITOR" "$ROLE_VIEWER" "$ROLE_EXTERNAL"; do
    if ! getent group "$g" >/dev/null; then
        groupadd "$g"
        echo "  创建组: $g"
    else
        echo "  组已存在: $g"
    fi
done

# 读取 users.json 中的 username:role 列表
mapfile -t USER_ROLE_LINES < <("$PYTHON_BIN" - <<PY
import json
path = r"$USER_DB_FILE"
with open(path, encoding="utf-8") as f:
    data = json.load(f).get("users", {})
for u, v in data.items():
    role = v.get("role") if isinstance(v, dict) else v
    print(f"{u}:{role}")
PY
)

role_to_group() {
    case "$1" in
        Owner) echo "$ROLE_OWNER" ;;
        Editor) echo "$ROLE_EDITOR" ;;
        Viewer) echo "$ROLE_VIEWER" ;;
        External) echo "$ROLE_EXTERNAL" ;;
        *) echo "" ;;
    esac
}

for line in "${USER_ROLE_LINES[@]}"; do
    user="${line%%:*}"
    role="${line#*:}"
    group="$(role_to_group "$role")"
    if [[ -z "$group" ]]; then
        echo "  跳过非法角色: $line"
        continue
    fi
    if [[ "$CREATE_LINUX_USERS" -eq 1 ]]; then
        if ! id "$user" &>/dev/null; then
            useradd -m -s /bin/bash "$user" 2>/dev/null || true
            echo "  创建 Ubuntu 用户: $user"
        else
            echo "  Ubuntu 用户已存在: $user"
        fi
        usermod -aG "$group","$RUNTIME_GROUP" "$user" 2>/dev/null || true
    fi
    echo "  角色绑定: $user -> $role ($group)"
done

# 让实际执行脚本的当前用户可以读写 data/keys/meta/audit，避免 sudo 初始化后普通用户运行 Python 报 Permission denied。
if id "$OPERATOR_USER" &>/dev/null; then
    usermod -aG "$RUNTIME_GROUP" "$OPERATOR_USER" 2>/dev/null || true
    echo "  运行用户加入运行组: $OPERATOR_USER -> $RUNTIME_GROUP"
fi

echo "[4/7] 配置 POSIX ACL（项目-角色-文件标签三维矩阵）..."
if ! command -v setfacl &>/dev/null; then
    echo "缺少 setfacl，请先安装 ACL 工具：sudo apt update && sudo apt install -y acl" >&2
    exit 1
fi

# 清理并重设共享目录 ACL。目录需要 x 权限才能进入；默认 ACL 确保新文件继承策略。
set_dir_acl() {
    local dir="$1"; shift
    setfacl -b "$dir"
    chmod 770 "$dir"
    setfacl -m g:"$RUNTIME_GROUP":rwx "$dir"
    setfacl -d -m g:"$RUNTIME_GROUP":rwx "$dir"
    for entry in "$@"; do
        setfacl -m "$entry" "$dir"
        setfacl -d -m "$entry" "$dir"
    done
}

set_dir_acl "$SHARED_DIR/secret" \
    g:"$ROLE_OWNER":rwx \
    g:"$ROLE_EDITOR":--- \
    g:"$ROLE_VIEWER":--- \
    g:"$ROLE_EXTERNAL":---
echo "  secret: Owner=rwx, Editor/Viewer/External=禁止"

set_dir_acl "$SHARED_DIR/confidential" \
    g:"$ROLE_OWNER":rwx \
    g:"$ROLE_EDITOR":rwx \
    g:"$ROLE_VIEWER":--- \
    g:"$ROLE_EXTERNAL":---
echo "  confidential: Owner=rwx, Editor=rwx, Viewer/External=禁止"

set_dir_acl "$SHARED_DIR/internal" \
    g:"$ROLE_OWNER":rwx \
    g:"$ROLE_EDITOR":rwx \
    g:"$ROLE_VIEWER":r-x \
    g:"$ROLE_EXTERNAL":---
echo "  internal: Owner/Editor=rwx, Viewer=r-x, External=禁止"

set_dir_acl "$SHARED_DIR/public" \
    g:"$ROLE_OWNER":rwx \
    g:"$ROLE_EDITOR":rwx \
    g:"$ROLE_VIEWER":r-x \
    g:"$ROLE_EXTERNAL":r-x
echo "  public: Owner/Editor=rwx, Viewer/External=r-x"

echo "[5/7] 初始化主密钥 MEK..."
if [[ ! -f "$MEK_FILE" ]]; then
    MEK_FILE="$MEK_FILE" "$PYTHON_BIN" - <<'PY'
import os, base64
mek_file = os.environ["MEK_FILE"]
os.makedirs(os.path.dirname(mek_file), exist_ok=True)
mek = os.urandom(32)
with open(mek_file, 'wb') as f:
    f.write(base64.b64encode(mek))
print('  MEK 生成完成（32字节 AES-256 密钥）')
PY
else
    echo "  MEK 已存在，跳过"
fi
chgrp "$RUNTIME_GROUP" "$MEK_FILE" 2>/dev/null || true
chmod 640 "$MEK_FILE"

echo "[6/7] 挂载 tmpfs 内存盘（受控工作区）..."
if mountpoint -q "$TMPFS_DIR"; then
    echo "  tmpfs 已挂载，跳过"
else
    if mount -t tmpfs -o size=256m,mode=1777 tmpfs "$TMPFS_DIR"; then
        echo "  tmpfs 挂载完成：$TMPFS_DIR（256MB，重启后自动清空）"
    else
        echo "  ⚠️ tmpfs 挂载失败：可继续跑除明文残留外的功能；Ubuntu VM 中请确认使用 sudo。"
    fi
fi

echo "[7/7] 初始化元数据库和审计日志..."
META_FILE="$META_DIR/file_meta.json"
CHAIN_FILE="$META_DIR/version_chain.jsonl"
AUDIT_FILE="$AUDIT_DIR/audit.log"
APPROVAL_FILE="$META_DIR/approvals.json"

[[ -f "$META_FILE" ]] || echo "{}" > "$META_FILE"
[[ -f "$CHAIN_FILE" ]] || touch "$CHAIN_FILE"
[[ -f "$AUDIT_FILE" ]] || touch "$AUDIT_FILE"
[[ -f "$APPROVAL_FILE" ]] || echo "{}" > "$APPROVAL_FILE"

# 运行数据目录归属给实际操作用户，组给运行组，便于 sudo 初始化后直接 python3 运行。
if id "$OPERATOR_USER" &>/dev/null; then
    chown -R "$OPERATOR_USER":"$RUNTIME_GROUP" "$DATA_DIR" 2>/dev/null || true
else
    chgrp -R "$RUNTIME_GROUP" "$DATA_DIR" 2>/dev/null || true
fi
chmod -R g+rwX "$DATA_DIR" 2>/dev/null || true
find "$DATA_DIR" -type d -exec chmod g+s {} \; 2>/dev/null || true

cat <<EOF

========================================
  初始化完成！
  项目目录 : $BASE_DIR
  用户表   : $USER_DB_FILE
  运行用户 : $OPERATOR_USER（已加入 $RUNTIME_GROUP）

  当前用户表：
EOF
"$PYTHON_BIN" "$BASE_DIR/scripts/user_admin.py" list || true
cat <<EOF
  提示：若刚把当前用户加入组，重新打开终端后组权限一定生效。
========================================
EOF
