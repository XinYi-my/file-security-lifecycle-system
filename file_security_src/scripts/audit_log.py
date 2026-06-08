"""
audit_log.py — 审计记录模块
记录：访问、修改、外发、解密、校验等关键操作
格式：结构化 JSON 行（JSONL），便于 安全规则层读取和告警匹配
"""
import json
import os
import sys
import time
import datetime
import argparse

# 允许直接运行或被其他脚本 import
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import AUDIT_FILE, AUDIT_DIR

# ── 告警阈值（短时间内同一文件读取次数）──────────────────────
ALERT_WINDOW_SEC = 60    # 时间窗口（秒）
ALERT_READ_LIMIT = 5     # 窗口内超过此次数触发异常访问告警


def _now_iso() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def log_event(action: str, user: str, file_id: str,
              detail: str = "", alert: str = "") -> dict:
    """
    写入一条审计记录。
    action: STORE / DECRYPT / EDIT / SAVE_BACK / SEND / VERIFY / ACCESS_DENIED / ALERT
    返回写入的记录字典。
    """
    os.makedirs(AUDIT_DIR, exist_ok=True)
    record = {
        "timestamp": _now_iso(),
        "action":    action,
        "user":      user,
        "file_id":   file_id,
        "detail":    detail,
        "alert":     alert,
    }
    with open(AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def check_anomaly_access(user: str, file_id: str) -> bool:
    """
    检查同一用户在 ALERT_WINDOW_SEC 秒内读取同一文件是否超过阈值。
    超过则写入 ALERT 记录并返回 True。
    安全规则层：读取频率异常 → 触发告警。
    """
    if not os.path.exists(AUDIT_FILE):
        return False

    now = time.time()
    cutoff = now - ALERT_WINDOW_SEC
    count = 0

    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
                if (r.get("user") == user and
                        r.get("file_id") == file_id and
                        r.get("action") in ("DECRYPT", "ACCESS") and
                        datetime.datetime.fromisoformat(r["timestamp"]).timestamp() > cutoff):
                    count += 1
            except Exception:
                pass

    if count >= ALERT_READ_LIMIT:
        log_event(
            action="ALERT",
            user=user,
            file_id=file_id,
            alert=f"异常频繁访问：{count} 次 / {ALERT_WINDOW_SEC}s，已超过阈值 {ALERT_READ_LIMIT}",
        )
        return True
    return False


def print_log(last_n: int = 20, filter_user: str = None,
              filter_action: str = None, filter_file: str = None):
    """打印最近 N 条审计记录（支持过滤）"""
    if not os.path.exists(AUDIT_FILE):
        print("（审计日志为空）")
        return

    records = []
    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
                if filter_user and r.get("user") != filter_user:
                    continue
                if filter_action and r.get("action") != filter_action:
                    continue
                if filter_file and r.get("file_id") != filter_file:
                    continue
                records.append(r)
            except Exception:
                pass

    records = records[-last_n:]
    if not records:
        print("（没有匹配的审计记录）")
        return

    print(f"\n{'─'*80}")
    print(f"  审计日志（最近 {len(records)} 条）")
    print(f"{'─'*80}")
    for r in records:
        alert_flag = " ⚠️  ALERT" if r.get("alert") else ""
        print(f"[{r['timestamp']}] {r['action']:15s} user={r['user']:8s} "
              f"file={r['file_id']:30s} {r.get('detail','')}{alert_flag}")
        if r.get("alert"):
            print(f"    ↳ 告警详情: {r['alert']}")
    print(f"{'─'*80}\n")


# ── CLI 入口 ───────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="审计日志查看工具")
    parser.add_argument("--n",      type=int, default=20,  help="显示最近N条")
    parser.add_argument("--user",   type=str, default=None, help="按用户过滤")
    parser.add_argument("--action", type=str, default=None, help="按操作类型过滤")
    parser.add_argument("--file",   type=str, default=None, help="按文件ID过滤")

    args = parser.parse_args()
    print_log(last_n=args.n, filter_user=args.user,
              filter_action=args.action, filter_file=args.file)
