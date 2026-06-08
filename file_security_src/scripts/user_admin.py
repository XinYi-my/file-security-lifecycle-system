#!/usr/bin/env python3
"""
user_admin.py — 动态用户与角色管理工具

用途：解决原型账号 alice/bob/carol/dave 固定的问题。
通过 data/meta/users.json 维护用户—角色映射；安全策略仍使用报告中的四类角色。

示例：
  python3 scripts/user_admin.py list
  python3 scripts/user_admin.py add --user pm01 --role Owner
  python3 scripts/user_admin.py set-role --user legal01 --role Editor
  python3 scripts/user_admin.py remove --user alice
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from typing import Dict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (DEFAULT_USER_ROLES, ROLE_GROUPS, ROLE_LABEL_POLICY,
                    USER_DB_FILE, load_user_roles, normalize_role, save_user_roles)


def _save(users: Dict[str, str]) -> None:
    save_user_roles(users)
    print(f"已更新用户表: {USER_DB_FILE}")


def list_users() -> None:
    users = load_user_roles()
    print("\n当前用户—角色映射：")
    print("-" * 44)
    for user, role in sorted(users.items()):
        labels = ",".join(ROLE_LABEL_POLICY.get(role, []))
        print(f"{user:<18} {role:<10} labels=[{labels}]")
    print("-" * 44)
    print("说明：alice/bob/carol/dave 只是默认演示账号，可删除或替换。\n")


def add_user(username: str, role: str) -> None:
    users = load_user_roles()
    role = normalize_role(role)
    users[username] = role
    _save(users)
    print(f"新增/更新用户: {username} -> {role}")


def remove_user(username: str) -> None:
    users = load_user_roles()
    if username not in users:
        print(f"用户不存在: {username}")
        return
    role = users.pop(username)
    _save(users)
    print(f"已删除用户: {username}（原角色 {role}）")


def reset_defaults() -> None:
    save_user_roles(DEFAULT_USER_ROLES)
    print("已恢复默认演示用户表。")


def emit_acl_commands(username: str, role: str) -> None:
    group = ROLE_GROUPS[normalize_role(role)]
    print("\n如需把该用户也创建为 Ubuntu 本地用户并加入角色组，可执行：")
    print(f"  sudo useradd -m -s /bin/bash {username} 2>/dev/null || true")
    print(f"  sudo usermod -aG {group} {username}")
    print("然后重新运行：")
    print("  sudo bash scripts/setup_env.sh\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="动态用户/角色管理")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="列出当前用户表")

    p_add = sub.add_parser("add", help="新增或更新用户角色")
    p_add.add_argument("--user", required=True, help="用户名，如 pm01/legal01")
    p_add.add_argument("--role", required=True, choices=list(ROLE_LABEL_POLICY.keys()),
                       help="角色：Owner/Editor/Viewer/External")
    p_add.add_argument("--show-acl-cmd", action="store_true",
                       help="输出 Ubuntu 本地用户/组绑定命令")

    p_set = sub.add_parser("set-role", help="修改已有用户角色")
    p_set.add_argument("--user", required=True)
    p_set.add_argument("--role", required=True, choices=list(ROLE_LABEL_POLICY.keys()))
    p_set.add_argument("--show-acl-cmd", action="store_true")

    p_rm = sub.add_parser("remove", help="删除用户")
    p_rm.add_argument("--user", required=True)

    sub.add_parser("reset-defaults", help="恢复默认演示用户表")

    args = parser.parse_args()
    if args.cmd == "list":
        list_users()
    elif args.cmd in ("add", "set-role"):
        add_user(args.user, args.role)
        if args.show_acl_cmd:
            emit_acl_commands(args.user, args.role)
    elif args.cmd == "remove":
        remove_user(args.user)
    elif args.cmd == "reset-defaults":
        reset_defaults()


if __name__ == "__main__":
    main()
