# 文件安全方案开发测试 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复报告方案要求但当前代码缺失的安全边界，建立可自动判定的单元、集成和安全测试，并用真实结果更新报告 3.3，同时保持现有截图不变。

**Architecture:** 保持现有 Python 标准库 HTTP 服务和安全模块结构，通过少量可测试的路径校验、身份绑定和版本链校验函数收紧边界。测试使用 Python `unittest`、临时数据目录和本地 HTTP 服务执行，结果导出为 JSON 后用于报告表格。

**Tech Stack:** Python 3、`unittest`、`cryptography`、标准库 `http.server`、`python-docx`、LibreOffice DOCX 渲染工具。

---

### Task 1: 建立隔离测试基架

**Files:**
- Create: `tests/test_support.py`
- Create: `tests/test_unit_security.py`
- Create: `tests/test_integration_api.py`
- Create: `tests/test_security_attacks.py`

- [ ] **Step 1: 创建临时运行目录和模块重载工具**

实现 `isolated_runtime()`，复制源码到临时目录或通过环境变量重定向数据路径，初始化四角色用户、MEK、元数据、审计和共享目录。

- [ ] **Step 2: 写入基础冒烟测试**

验证测试环境能够导入核心模块、生成 MEK 并写入临时数据目录。

- [ ] **Step 3: 运行测试确认基架通过**

Run:

```powershell
python -m unittest tests.test_support -v
```

Expected: 基架测试通过，原始 `data` 目录未改变。

### Task 2: 修复 Web 暴露面与账号信息泄露

**Files:**
- Modify: `scripts/web_api_server.py`
- Test: `tests/test_security_attacks.py`

- [ ] **Step 1: 写失败测试**

启动本地服务后请求 `/data/keys/mek.key`、`/data/meta/file_meta.json`、`/scripts/config.py`，期望 404；请求 `/api/accounts`，期望响应中不存在 `demo_password` 或其他密码字段。

- [ ] **Step 2: 运行测试确认失败原因**

Run:

```powershell
python -m unittest tests.test_security_attacks.WebExposureTests -v
```

Expected: 当前实现可访问项目文件或返回演示密码，因此测试失败。

- [ ] **Step 3: 最小实现**

覆盖静态 GET 分发，只允许 `/ui/` 下经过解析后仍位于 UI 根目录的普通文件。`/api/accounts` 只返回用户名、角色、显示名和入口，不返回密码。

- [ ] **Step 4: 运行测试确认通过**

Run:

```powershell
python -m unittest tests.test_security_attacks.WebExposureTests -v
```

Expected: PASS。

### Task 3: 修复 External 接收身份绑定

**Files:**
- Modify: `scripts/config.py`
- Modify: `scripts/web_api_server.py`
- Modify: `scripts/setup_env.sh`
- Test: `tests/test_integration_api.py`
- Test: `tests/test_security_attacks.py`

- [ ] **Step 1: 写失败测试**

External 登录后尝试把请求体 `recipient` 改成另一个包的接收者，期望拒绝；状态接口只应展示绑定给当前 External 账号的包。

- [ ] **Step 2: 运行测试确认当前可冒用**

Run:

```powershell
python -m unittest tests.test_security_attacks.ExternalIdentityTests -v
```

Expected: 当前实现信任客户端 recipient，测试失败。

- [ ] **Step 3: 最小实现**

为用户记录增加可选 `recipient` 字段；默认 `partner01` 绑定 `partner@example.com`。登录会话携带该字段，External 解密时强制使用服务端绑定值并过滤 outbox。

- [ ] **Step 4: 运行测试确认通过**

Run:

```powershell
python -m unittest tests.test_security_attacks.ExternalIdentityTests -v
```

Expected: PASS。

### Task 4: 清理 Web 入库临时明文并约束回存路径

**Files:**
- Modify: `scripts/web_api_server.py`
- Modify: `scripts/save_back.py`
- Test: `tests/test_unit_security.py`
- Test: `tests/test_security_attacks.py`

- [ ] **Step 1: 写失败测试**

验证 `/api/store` 完成后上传明文不存在；验证 `save_back(file_id, user, arbitrary_plain_path)` 不能从 workspace 外覆盖密文；验证会话用户和调用用户不一致时拒绝。

- [ ] **Step 2: 运行测试确认失败**

Run:

```powershell
python -m unittest tests.test_security_attacks.PlaintextBoundaryTests -v
```

Expected: 上传明文残留或任意路径回存被接受。

- [ ] **Step 3: 最小实现**

`_api_store` 使用 `try/finally` 删除临时明文。`save_back` 只接受带 `.session_info.json` 的 workspace 会话，校验解析路径位于 `WORKSPACE/<user>/` 且元数据用户、文件和明文路径一致。

- [ ] **Step 4: 运行测试确认通过**

Run:

```powershell
python -m unittest tests.test_security_attacks.PlaintextBoundaryTests -v
```

Expected: PASS。

### Task 5: 完整校验版本链

**Files:**
- Modify: `scripts/verify_chain.py`
- Modify: `scripts/web_api_server.py`
- Test: `tests/test_unit_security.py`
- Test: `tests/test_security_attacks.py`

- [ ] **Step 1: 写失败测试**

构造每条 `chain_hash` 自身有效、但第二条 `prev_hash` 不等于第一条 `chain_hash` 的链，期望验证失败；构造按单个 file_id 过滤后仍能正确依赖全局前序记录的测试。

- [ ] **Step 2: 运行测试确认漏检**

Run:

```powershell
python -m unittest tests.test_security_attacks.VersionChainTests -v
```

Expected: 当前实现错误通过。

- [ ] **Step 3: 最小实现**

按文件物理顺序读取所有链记录，逐条校验自身哈希和前向链接，再按 `file_id` 决定结果展示范围。Web 控制面板复用同一校验逻辑。

- [ ] **Step 4: 运行测试确认通过**

Run:

```powershell
python -m unittest tests.test_security_attacks.VersionChainTests -v
```

Expected: PASS。

### Task 6: 完成报告规定的 UT-01 至 UT-09

**Files:**
- Modify: `tests/test_unit_security.py`

- [ ] **Step 1: 为每项单元测试写明确断言**

覆盖密码、权限、入库、打开、回存、外发、版本链、告警和签名，并检查返回值、数据记录和异常分支。

- [ ] **Step 2: 运行完整单元测试**

Run:

```powershell
python -m unittest tests.test_unit_security -v
```

Expected: 9 项测试全部通过。

### Task 7: 完成 IT-01 至 IT-06 HTTP 集成测试

**Files:**
- Modify: `tests/test_integration_api.py`

- [ ] **Step 1: 启动随机端口测试服务器**

使用 `ThreadingHTTPServer` 和后台线程，仅绑定 `127.0.0.1`。

- [ ] **Step 2: 按四角色业务流调用真实 API**

完成登录、入库、打开、回存、越权拒绝、审批、发送、接收和校验。

- [ ] **Step 3: 运行集成测试**

Run:

```powershell
python -m unittest tests.test_integration_api -v
```

Expected: IT-01 至 IT-06 全部通过。

### Task 8: 完成 ST-01 至 ST-06 与附加暴露面测试

**Files:**
- Modify: `tests/test_security_attacks.py`
- Modify: `tests/run_experiments.py`

- [ ] **Step 1: 补齐攻击流断言**

覆盖越权、明文边界、外发约束、密文和链篡改、高频访问、签名篡改、未认证静态下载和账号密码泄露。

- [ ] **Step 2: 修正演示脚本退出状态**

让 `result(False, ...)` 记录失败并使最终进程返回非零；输出各实验通过/失败统计。

- [ ] **Step 3: 运行安全测试**

Run:

```powershell
python -m unittest tests.test_security_attacks -v
```

Expected: ST-01 至 ST-06 和附加安全用例全部通过。

### Task 9: 生成统一测试结果和代码量统计

**Files:**
- Create: `tests/run_full_suite.py`
- Create: `test-results/development-test-results.json`

- [ ] **Step 1: 实现统一测试运行器**

运行三个测试模块，收集编号、状态、耗时、失败原因、环境信息和 tmpfs 挂载状态。

- [ ] **Step 2: 统计代码量**

按核心后端、Web 前端、部署脚本和自动化测试统计物理行数。

- [ ] **Step 3: 执行全量测试并导出 JSON**

Run:

```powershell
python tests/run_full_suite.py
```

Expected: 退出码 0，JSON 中单元、集成、安全测试失败数均为 0；环境限制字段明确记录 Windows 未挂载 tmpfs 和未执行 POSIX ACL 系统级检查。

### Task 10: 更新报告 3.3 并保持截图

**Files:**
- Modify: `系统安全课设报告.docx`
- Create: `系统安全课设报告-开发测试完成版.docx`

- [ ] **Step 1: 备份并定位 3.3 内容边界**

记录 3.3 至 4.1 之间的段落、表格和图片关系，保存 3.3 内图片对象数量、关系 ID、顺序和尺寸。

- [ ] **Step 2: 替换 3.3 文字与测试表格**

根据 JSON 结果编写 3.3.1、3.3.2、3.3.3。保留所有现有截图对象、顺序、尺寸和题注，只调整截图前后的文字说明。

- [ ] **Step 3: 结构校验**

确认 3.3 内图片数量和关系 ID 未减少，3.3 之外正文与媒体关系未改变。

- [ ] **Step 4: 渲染并逐页检查**

Run:

```powershell
python render_docx.py 系统安全课设报告-开发测试完成版.docx --output_dir docx-render
```

Expected: 每页 PNG 生成成功；3.3 表格无截断，现有截图完整，4.1 标题和后续内容未错位。

### Task 11: 最终验证

**Files:**
- Verify: all modified code and final DOCX

- [ ] **Step 1: 编译检查**

Run:

```powershell
python -m compileall -q scripts tests
```

Expected: PASS。

- [ ] **Step 2: 运行全量自动化测试**

Run:

```powershell
python tests/run_full_suite.py
```

Expected: 退出码 0。

- [ ] **Step 3: 核对交付物**

确认修复后的工程目录、JSON 测试结果和最终 DOCX 均存在，原始 ZIP 和原始报告未被覆盖。
