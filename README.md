# ARTEX-ICS — 工控软件漏洞挖掘平台

ARTEX-ICS 是在 [ARTEX](https://github.com/Autumn-27/ARTEX) 多智能体框架上二次开发的 **Windows 工控软件漏洞挖掘平台**。它面向本地安装的工控软件（CODESYS、组态/仿真软件、运行时服务、网关等），用多智能体协作完成：

**自然语言目标接入 → 主机资产定位 → 攻击面测绘 → 静态分析 / Fuzz 发现 → 动态验证 → 独立复核 → 中文漏洞报告**

平台不用于网络渗透测试，也不主动攻击 PLC 或生产网络；所有动态测试默认限定在本机实验环境。

---

## 主要能力

| 能力 | 说明 |
| --- | --- |
| 自然语言目标解析 | 用户输入 `C:\apps\1.exe`、`CODESYS runtime` 或一段描述，resolver 在主机上定位安装目录、服务、进程、监听端口、文件与附件，形成可审计的资产清单 |
| 三级资产模型 | **分析目标**（产品/路径）→ **软件组件**（EXE/DLL/服务/配置/样本）→ **代码功能块**（函数/处理器/基本块），另有入口点、假设、证据工件 |
| 多方法漏洞发现 | 静态分析（IDA）、Fuzzing（WinAFL/AFL++/自建 harness）、动态验证（x64dbg headless）互补；由 planner 根据代码清晰度、样本可用性和耗时自主选择，不是固定流水线 |
| 资源感知调度 | worker 数量在 3–5 之间随 CPU/内存压力动态调整；长时间 fuzz 任务单独限流，避免占满所有 worker |
| 证据链 | 静态结论只能成为 hypothesis；动态复现并留下可校验 artifact 后才能成为 executed finding；retester 独立复核 |
| 中文报告 | reporter 生成中文 Markdown 漏洞报告，包含组件/函数/RVA、复现步骤、证据工件、ICS 影响与修复建议 |
| 工具能力可视化 | `System → Analysis Tools` 展示 IDA、x64dbg、Wireshark、WinAFL、Python 等能力的安装/配置状态；LLM 只使用已确认可用的能力 |

---

## 环境要求

- **Windows 10/11 x64**（当前阶段仅支持 Windows 目标；Linux 目标为后续规划）
- **Go 1.26+**（唯一需要用户预装的构建依赖）
- 首次安装需要联网下载 PostgreSQL 与 Node.js（脚本自动完成）
- 动态验证/服务控制建议在**管理员 PowerShell** 中运行
- 强烈建议在**专用实验虚拟机**中运行，并提前创建快照

> PostgreSQL、Node.js、前端和 `artex.exe` 都由 `setup` 脚本自动安装/构建，无需手工配置数据库或前端。

---

## 快速开始

### 1. 一次性安装

在项目根目录运行：

```powershell
# 双击 setup.bat，或：
powershell -ExecutionPolicy Bypass -File scripts\ics\setup.ps1
```

选择 **1) 初始安装**。脚本会：

1. 检测 `psql`；不存在则下载便携版 PostgreSQL 16 并初始化集群；
2. 启动 PostgreSQL，创建 `artex` 用户和 `artex` 数据库；
3. 生成 `config.yaml`（主机、端口、用户、密码、库名与数据库实际配置一致）；
4. 检测 `npm`；不存在则下载便携版 Node.js LTS；
5. 安装前端依赖并构建静态前端；
6. 把前端嵌入后端，编译 `artex.exe`（`-tags embedui`）。

安装完成后，后续只需运行 `run` 脚本。

### 2. 启动

```powershell
# 双击 run.bat，或：
powershell -ExecutionPolicy Bypass -File scripts\ics\run.ps1
```

`run` 会：

- 如果 PostgreSQL 未监听 `127.0.0.1:5432`，先启动它（重启电脑后也只需这一步）；
- 直接启动已编译的 `artex.exe`，**不会重新编译**；
- 访问 <http://127.0.0.1:8787>，按控制台打印的 setup token 设置首个管理员密码。

### 3. 修改代码后重新编译

```powershell
powershell -ExecutionPolicy Bypass -File scripts\ics\setup.ps1
# 选择 2) 重新编译；或直接：
powershell -ExecutionPolicy Bypass -File scripts\ics\setup.ps1 -Mode rebuild
```

重新编译会重建前端并重新生成 `artex.exe`，不会动数据库。

### 4. 手动构建（开发）

```powershell
# 后端（不嵌入前端时可用 next dev 调试前端）
go build -o artex.exe ./cmd/artex

# 前端开发服务器
cd web
npm install
npm run dev

# 单文件发布（前端嵌入）
cd web; npm run build:static
# 将 web/out 复制到 server/webui/dist
go build -tags embedui -o artex.exe ./cmd/artex
```

---

## 创建分析任务

进入 **Tasks → New task**，必填三项：

| 字段 | 说明 | 示例 |
| --- | --- | --- |
| **Task name** | 可识别的任务名 | `CODESYS Control Win 分析` |
| **Analysis target** | 自然语言分析目标，无固定格式 | `C:\Program Files (x86)\CODESYS\CODESYSControlService.exe` / `CODESYS runtime` / `分析本机的 CODESYS Control Win 服务` |
| **Goals** | 想达成的漏洞挖掘目标 | `挖掘并动态验证可导致 RCE 的内存破坏漏洞` |

框架会结合 LLM 处理这两个输入：

- **Target**：
  - 明确的文件/目录路径 → 直接校验并分析该资产；
  - 产品名/服务名/描述 → resolver 通过注册表卸载项、服务、进程、监听端口、Program Files、快捷方式等定位候选安装，必要时暂停让用户选择；
  - 目标为单个 EXE/DLL 时，自动把其父目录作为安装根。
- **Goals**：goal decomposer 会把自然语言目标抽象成 1–4 条可验证的最终目标（例如“在 X 的协议解析面找到并验证一个未授权信息泄露漏洞”），而不是分析步骤。

可选填写安装路径、附件目录、备注；也可以直接上传样本文件，其绝对路径会写入备注，resolver 只读索引。

---

## 分析工作流

```
S0 目标解析（resolver，只读）
   ↓
S1 攻击面测绘（ics_recon）
   ↓
S2 静态假设（ics_static / IDA）  ⇄  S2b Fuzzing（ics_fuzzer / WinAFL）
   ↓                                   ↓
S3 动态验证（ics_dynamic / x64dbg） ←──┘
   ↓
S4 影响与 ICS 后果评估
   ↓
S5 独立复核（retester）+ 中文报告（reporter）
```

方法选择是**情境化**的：

- 逻辑清晰、入口明确 → 静态分析最快形成 hypothesis；
- 符号剥离、控制流巨大、解析器复杂、已有样本 → 先 fuzz 打开突破口，再把崩溃交给静态/动态分诊；
- 已有静态假设或可复现崩溃 → 动态验证确认可控性与影响；
- 不会对每个目标强制执行所有方法，planner 根据实际进展决定。

**资源纪律**：fuzz 意图标记为 `heavy`，同一任务默认只允许 1 个 heavy 意图并发；worker 总数在 min/max 之间随主机负载变化，保证 fuzz 不会让所有 worker 长时间停摆。

### 证据阶梯

1. `observed` / `static_supported`：静态看到可疑模式或 source→sink 链；
2. `dynamic_confirmed`：在干净进程中复现并捕获 artifact；
3. `executed finding`：有 ≥1 个服务端校验通过的证据工件，才能 `prove_goal`；
4. `retester`：只凭 artifact 独立复现。

静态结论不会直接成为“已确认漏洞”；fuzz 崩溃也只是线索，必须经过分诊。

---

## 分析资产

`Function → Analysis assets` 展示全平台或单任务的资产视图：

- **分析目标**：产品、版本、安装根、厂商、签名、resolver 置信度；
- **软件组件**：EXE、DLL、服务、驱动、配置、插件、样本、更新器；含路径、SHA-256、服务/进程、端口、状态；
- **代码功能块**：函数/处理器/基本块、RVA、作用、来源（recon/static/fuzz/dynamic）、状态（如 `fuzz_target`、`fuzz_done`）；
- **入口点**：网络监听、文件格式、命名管道、Web 路由、CLI、注册表、更新包等，含协议、认证要求、信任边界、样本路径；
- **假设与 fuzz campaign**：任务详情页 `Target & analysis` 标签可查看。

---

## 分析工具

平台**不会自动安装工具**。`System → Analysis Tools` 展示每个能力的探测状态：

- `available`：已安装且可用，LLM 可以使用；
- `installed_unconfigured`：二进制存在但 MCP/配置未就绪；
- `not_installed`：未检测到，页面给出安装命令/链接；
- `error` / `disabled`：探测失败或用户禁用。

当某个阶段缺少必需能力时，worker 会通过 `ask_operator` 给出一条可复制的安装/配置命令并暂停，而不是猜测或换工具。

常见工具与安装方式见 [`docs/ics/TOOLS.md`](docs/ics/TOOLS.md)。

---

## 配置

首次安装会生成 `config.yaml`：

```yaml
database:
  host: 127.0.0.1
  port: 5432
  user: artex
  password: <generated>
  dbname: artex
  sslmode: disable
```

配置解析顺序：

1. 环境变量 `ARTEX_CONFIG` 指定的文件；
2. 当前目录的 `config.yaml` / `config.yml` / `config.json`；
3. 可执行文件同目录的上述文件。

数据库连接优先级：

1. `ARTEX_PG_DSN`；
2. `ARTEX_PG_HOST/PORT/USER/PASSWORD/DBNAME/SSLMODE`；
3. `config.yaml` 的 `database` 字段。

常用环境变量：

| 变量 | 作用 |
| --- | --- |
| `ARTEX_CONFIG` | 指定配置文件路径 |
| `ARTEX_DATA` | 运行数据目录（默认 `%USERPROFILE%\artex-data`） |
| `ARTEX_PG_DSN` | 直接指定 PostgreSQL DSN |
| `ARTEX_SKILL_DIR` | 技能目录（默认项目 `skills/`） |
| `ARTEX_JWT_KEY_DIR` | JWT/secret key 目录 |

默认监听 `127.0.0.1:8787`；`-proxy ""` 关闭 HTTP MITM（ICS 阶段默认推荐）。如需分析 Web 管理面，可在 `run.ps1` 中去掉 `-proxy ""` 或改为实际地址。

---

## 目录结构

```text
cmd/artex/               后端入口
agent/                   智能体：resolver、planner、worker、ICS 工具、提示词
server/                  引擎、HTTP API、任务/工作流、资源调度
db/                      PostgreSQL 存储与迁移（migrations/0017_ics_native.sql）
skills/ics-*             ICS 方法论技能（surface/static/fuzz/dynamic/impact/protocol）
scripts/ics/             setup.ps1 / run.ps1
web/                     Next.js 前端
docs/ics/                ICS 设计、实现状态、工具说明
testdata/icslab/         自建 Windows 靶标（仅实验用）
```

---

## 安全说明

- 平台默认用于**本机实验环境**；动态测试前请在 VM 中创建快照。
- resolver 只读；不会启动/停止目标、不会执行目标、不会写入目标目录。
- 动态验证/服务控制仅允许任务 scope 内的目标；越界路径会被拒绝。
- **禁止**：向 PLC/OT 设备写入、访问生产网络、修改非目标服务、持久化、凭据转储、关闭安全软件。
- 崩溃 dump、pcap、PoC 可能包含敏感内存，仅保存在本机任务数据目录，不会自动外传。
- 以管理员运行是为了调试器附加与目标服务控制；请把平台本身视为高权限组件，使用专用 VM 和网络隔离。

---

## 测试

```powershell
go build ./...
go test ./...                # 需要 PostgreSQL 的测试会按现有测试框架跳过/使用测试库
cd web; npx tsc --noEmit
cd web; npm run build:static
```

ICS 端到端靶标见 `testdata/icslab/README.md`。

---

## 文档

- [ICS 工具安装与配置](docs/ics/TOOLS.md)
- [第一阶段设计与工作分解](docs/ics/PHASE1_DESIGN.md)
- [实现状态与已知差距](docs/ics/IMPLEMENTATION_STATUS.md)

---

## 许可证

见 [LICENSE](LICENSE)。
