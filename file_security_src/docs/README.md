# 企业敏感文件流转与存储安全保护 — Ubuntu运行手册

本版本已把原来写死的 `alice / bob / carol / dave` 改成**动态用户—角色映射**。  
报告中的业务角色仍保持四类：`Owner`、`Editor`、`Viewer`、`External`，但用户名可以自己指定，例如 `pm01 / legal01 / finance01 / partner01`。

---

## 1. 目录结构

```text
eviguard_file_security/
├── scripts/
│   ├── config.py           # 全局配置 + 动态用户表加载
│   ├── user_admin.py       # 新增：动态用户/角色管理
│   ├── setup_env.sh        # 初始化目录、用户表、角色组、ACL、tmpfs、MEK
│   ├── encrypt_store.py    # 文件入库加密
│   ├── open_session.py     # 授权访问，解密到 tmpfs
│   ├── save_back.py        # 编辑回存，重新加密并轮换 DEK
│   ├── send_sec.py         # 外发重加密密文包
│   ├── verify_chain.py     # SHA-256 版本链校验
│   └── audit_log.py        # 审计日志与告警
├── tests/run_experiments.py
├── ui/index.html
├── demo_data/contract.txt
└── data/                   # 运行时自动生成
```

---

## 2. Ubuntu虚拟机准备

```bash
sudo apt update
sudo apt install -y python3 python3-pip acl
pip3 install -r requirements.txt
```

如果没有 `requirements.txt`，直接执行：

```bash
pip3 install cryptography
```

---

## 3. 初始化环境：使用自定义用户，不再固定alice/bob

进入项目目录：

```bash
cd eviguard_file_security
```

### 方案A：直接使用自定义用户名

```bash
sudo bash scripts/setup_env.sh --reset-users \
  --users "pm01:Owner,legal01:Editor,finance01:Viewer,partner01:External"
```

含义：

| 用户名 | 角色 | 对应报告主体 |
|---|---|---|
| pm01 | Owner | 项目经理/文件所有者 |
| legal01 | Editor | 法务专员/编辑者 |
| finance01 | Viewer | 财务专员/只读者 |
| partner01 | External | 外部合作方 |

### 方案B：先初始化，再单独添加用户

```bash
sudo bash scripts/setup_env.sh
python3 scripts/user_admin.py add --user pm01 --role Owner
python3 scripts/user_admin.py add --user legal01 --role Editor
python3 scripts/user_admin.py add --user finance01 --role Viewer
python3 scripts/user_admin.py add --user partner01 --role External
python3 scripts/user_admin.py list
```

重新运行 `setup_env.sh` 可以把新用户同步到 Ubuntu 角色组和 ACL：

```bash
sudo bash scripts/setup_env.sh
```

> 提示：如果刚加入了新的 Linux 用户组，重新打开终端后组权限会更稳定。

---

## 4. 核心演示流程

### 4.1 文件入库：Owner把合同加密入库

```bash
python3 scripts/encrypt_store.py \
  --file demo_data/contract.txt \
  --label CONFIDENTIAL \
  --user pm01 \
  --project projA
```

成功后会生成：

```text
data/shared/confidential/contract.txt.enc
```

### 4.2 授权访问：Editor解密到tmpfs工作区

```bash
python3 scripts/open_session.py \
  --file-id projA/confidential/contract.txt \
  --user legal01
```

输出里会显示会话目录，例如：

```text
data/workspace/legal01/20260523_120000_123456
```

### 4.3 编辑文件并回存

```bash
nano data/workspace/legal01/20260523_120000_123456/contract.txt

python3 scripts/save_back.py \
  --session-dir data/workspace/legal01/20260523_120000_123456
```

回存后明文会从工作区删除，密文会重新加密，DEK会轮换。

### 4.4 外发审批与密文包生成

```bash
python3 scripts/send_sec.py approve \
  --approval-id WF-2026001 \
  --sender pm01 \
  --file-id projA/confidential/contract.txt \
  --recipient partner@example.com \
  --days 7

python3 scripts/send_sec.py send \
  --file-id projA/confidential/contract.txt \
  --sender pm01 \
  --recipient partner@example.com \
  --approval-id WF-2026001
```

生成外发密文包：

```text
data/outbox/contract.txt_WF-2026001.sec
```

### 4.5 收件方解密演示

```bash
python3 scripts/send_sec.py decrypt \
  --sec-path data/outbox/contract.txt_WF-2026001.sec \
  --recipient partner@example.com \
  --out /tmp/contract_received.txt
```

### 4.6 完整性校验

```bash
python3 scripts/verify_chain.py \
  --file-id projA/confidential/contract.txt \
  --now
```

---

## 5. 用户/角色管理命令

```bash
# 查看用户表
python3 scripts/user_admin.py list

# 新增或更新用户
python3 scripts/user_admin.py add --user zhangsan --role Editor

# 修改角色
python3 scripts/user_admin.py set-role --user zhangsan --role Viewer

# 删除用户
python3 scripts/user_admin.py remove --user zhangsan

# 恢复默认演示账号
python3 scripts/user_admin.py reset-defaults
```

四类角色权限口径：

| 角色 | 可访问标签 | 说明 |
|---|---|---|
| Owner | PUBLIC / INTERNAL / CONFIDENTIAL / SECRET | 可入库、编辑、外发 |
| Editor | PUBLIC / INTERNAL / CONFIDENTIAL | 可编辑中低密级文件，可外发 |
| Viewer | PUBLIC / INTERNAL | 只读核对，不能访问机密/秘密 |
| External | PUBLIC | 不进入内部共享目录，主要通过.sec密文包接收 |

---

## 6. 对照实验

```bash
python3 tests/run_experiments.py --exp all
```

也可以单独运行：

```bash
python3 tests/run_experiments.py --exp 1
python3 tests/run_experiments.py --exp 2
python3 tests/run_experiments.py --exp 3
python3 tests/run_experiments.py --exp 4
python3 tests/run_experiments.py --exp 5
```

---

## 7. 监控页面

在项目目录启动静态服务器：

```bash
python3 -m http.server 8000
```

浏览器打开：

```text
http://127.0.0.1:8000/ui/index.html
```

页面会读取 `data/audit/audit.log`、`data/meta/version_chain.jsonl`、`data/meta/file_meta.json` 和 `data/meta/approvals.json` 展示审计日志、版本链、文件状态和审批记录。
