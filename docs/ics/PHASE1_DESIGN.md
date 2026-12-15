# ICS 多智能体漏洞挖掘平台 — 第一阶段设计方案

> 版本：v0.2（ICS 原生版；2026-12-07 更新）
> 日期：2026-12-01（初稿） / 2026-12-07（ICS 原生重设计）
> 定位：在 ARTEX 框架上做二次开发，第一阶段只做 **Windows 工控软件**，核心交付是 **可跑通的漏洞分析工作流**。  
> 读者：负责实际开发的 agent / 工程师。  
> 说明：本文是开发指导文档；实现时以仓库代码和本机实测为准，凡与现状不符处以实测为准。
>
> **v0.2 重要变更**：ICS 不再是 `task_kind=ics` 的一条分流路径，而是平台的唯一任务类型。网络渗透任务创建路径已废弃；resolver、ICS planner、角色化 worker、本地分析工具和中文报告对**所有任务**生效。

需求原始描述：
  1. 目前目标工控软件主要是windows软件（后续再加上对linux 软件的支持），比如codesys deployment（包含codesys Control Win）、支持在windows上运行的仿真软件等等
  2. 由于主要分析windows软件，分析目标的形式主要是：由用户手动完成软件安装后，agent在主机上进行分析（agent以管理员模式运行，方便其测试过程中启动、停止对应进程、服务），所以用户输入分析目标时主要就是给出目标软件名称（可选给出软件安装路径）和一些其他有助于分析的附件材料的存放路径，平台需要让LLM分析用户原始的输入目标，在主机上定位具体的分析对象进行分析
  3. agent分析漏洞时可能会用到多种工具，比如IDA、xdbg、wireshark、winafl以及相关MCP工具等等，平台需要告诉用户可安装哪些工具来帮助分析，让用户自己选择去安装对应的工具帮助LLM分析：平台需要知道并展示哪些是已被安装配置好的（让LLM分析时知道可用哪些工具），哪些是未被配置好的（让用户知道还能去装哪些）
---

## 0. 结论摘要

1. **不重写 ARTEX 的引擎**。ARTEX 的 `goals → planner → worker → fact/finding` 双图闭环、技能/MCP 工具层、审批门禁、证据链和 Web UI，已经覆盖了多智能体漏洞挖掘平台的 70%。第一阶段做的是 **“ICS 目标接入层 + 二进制分析工作流 + 工具能力层”**，而不是另起炉灶。
2. **ICS 完全替代网络渗透路径**。新任务一律是 ICS 任务：resolver 先定位主机资产，planner 使用 ICS 提示词，worker 使用 `ics_recon / ics_static / ics_fuzzer / ics_dynamic` 角色，报告使用中文。`tasks.task_kind` 仅为历史数据保留，应用不再分支。
3. **目标解析是独立智能体**。用户只给“软件名 + 可选安装路径 + 附件目录”，由 `resolver` 在主机上做只读发现：注册表卸载项、服务、进程、监听端口、Program Files、快捷方式、附件索引，产出结构化的 `software_targets / software_components / software_entrypoints / local_scope`。歧义时暂停并让用户选择。
4. **漏洞分析方法采用“假设驱动 + 证据阶梯”**：S0 目标解析 → S1 攻击面测绘 → S2 静态假设（IDA）→ S3 动态验证（x64dbg/cdb + Procmon/Wireshark）→ S4 影响评估 → S5 独立复核与报告。静态发现只能叫假设，动态复现并留下可校验证据后才能成为 finding。
5. **工具能力是一等公民**。新增 `analysis_tools` 目录 + 主机探测 + 状态表 + UI + 提示词注入：平台知道 IDA/x64dbg/Wireshark/WinAFL 等哪些已安装、哪些已配置、哪些还缺；LLM 只使用“可用”工具，缺工具时通过 `ask_operator` 给出一条可复制安装命令并暂停，禁止瞎试。
6. **第一阶段验收以自建靶标为准**。在 `testdata/icslab` 放一个仅用于本机实验的 Windows 服务靶标（TCP 协议解析溢出、项目文件解析溢出、路径穿越、弱服务权限），完整跑通“解析目标 → 测绘 → 静态定位 → 动态复现 → 证据 → finding → 独立复核 → 报告”。CODESYS 作为真实目标在第二阶段/有条件时验证。

---

## 1. 现状与可行性核查

### 1.1 ARTEX 能力映射

| ARTEX 现有能力 | ICS 第一阶段复用方式 | 需要补的差距 |
| --- | --- | --- |
| `goals` 目标分解 | 复用，增加 ICS 安全约束与“可验证交付物”措辞 | ICS 目标的验收口径（动态证据/静态审计） |
| `planner` 事件驱动规划 | 复用，新增 `ics-planner` 提示词与工作流态势块 | 阶段感知、意图 schema、组件覆盖 |
| `worker` 单意图执行 | 复用，按 `agent` 字段选择 `ics-recon/ics-static/ics-dynamic` | 按角色取提示词、技能和工具绑定 |
| 探索图 goal/intent/fact/finding | 复用；新增 hypothesis 作为独立表并写 fact 节点做谱系 | 假设生命周期、组件/入口点关联 |
| 资产图 domain/ip/service/endpoint | 保留用于网络面（监听端口、Web UI、协议服务） | 软件/组件/本地入口点模型 |
| Skills（SKILL.md） | 新增 5 个 ICS 技能；用 `mcps:` 按需解锁 IDA/x64dbg | 工控/Windows 方法论与脚本 |
| MCP（stdio/http/SSE） | IDA/x64dbg 走 MCP；Wireshark 走 CLI 工具 | 工具目录、健康状态、按角色绑定 |
| 审批门禁 intercept / target gate | 复用命令审批；新增本地路径/进程范围门禁 | PowerShell 解析、路径/服务范围 |
| 证据链 traffic（HTTP） | 保留给 Web UI；新增通用 artifact（PoC/dump/pcap/日志） | 二进制证据模型与校验 |
| 报告 reporter / retester | 复用，加 ICS 报告模板与独立复现要求 | 报告章节、artifact 附录 |
| 双图与覆盖 | 复用探索图；新增组件/入口点/假设覆盖统计 | 工作流态势块 |

### 1.2 本机实测事实（2026-12-01）

已在本机验证：

- `go build ./cmd/artex` **成功**，产出原生 Windows 可执行文件约 61.6 MB（Go 1.26.11 windows/amd64）。
- Node.js v24 / npm 11 可用，前端可构建。
- `winget` 可用；PostgreSQL 16、x64dbg、Sysinternals Suite 均有可安装包。
- 已安装：IDA Professional 9.2、Wireshark（含 `tshark.exe`/`dumpcap.exe`）、Visual Studio、Python 3.14（`pefile` 已安装）、Git、Python 3.10。
- 未检测到：Docker、WSL 发行版、PostgreSQL、x64dbg、WinAFL、Procmon、cdb/WinDbg。
- 当前会话中 IDA MCP（idalib）工具可用；x64dbg MCP 连接失败（ECONNREFUSED），说明“已配置但未运行/未连通”的状态必须被平台正确展示。

结论：**第一阶段采用 Windows 原生部署是可行的**；PostgreSQL 是唯一必须先装的平台依赖；IDA 静态分析链路已具备；动态分析需要安装 x64dbg（首选）或 cdb（兜底），并把“缺失”变成平台可展示、可交接的状态。

### 1.3 Windows 平台带来的关键差异

| 差异 | 影响 | 设计对策 |
| --- | --- | --- |
| 无 Docker/WSL，平台原生运行 | 服务端与 Agent 同机、同管理员身份 | 专用分析虚拟机；范围门禁；审批；VM 快照 |
| 无 Unix 权限分离（`execPrivilegeSupported=false`） | Agent 子进程继承管理员身份 | 不依赖权限隔离；所有高危动作走 host tool + 审批 |
| Bash 工具在 Windows 下实际是 PowerShell | 现有提示词/skills 中的 bash 语法、`grep/find`、`mvdan/sh` 解析不适用 | 新增 PowerShell 安全底线；技能提供 `.ps1/.py` 脚本；新增 host tools 代替裸命令 |
| `intercept` 的 argv 解析器基于 Bash 语法 | PowerShell 命令无法可靠套用 allow/deny 前缀 | 第一阶段用 host tool 收敛高危动作 + 保守的 PowerShell 文本规则；不宣称完整沙箱 |
| 网络渗透的 URL/域名范围模型不适用 | 本地二进制、进程、服务、文件路径需要范围模型 | 新增 `task_local_scope` 与本地门禁 |
| 工控协议多为私有 TCP/UDP | HTTP MITM proxy 不够用 | 使用 dumpcap/tshark 抓包 + artifact；HTTP UI 仍可选用现有 proxy |

### 1.4 设计原则

1. **ICS 原生**：平台只创建、只运行 ICS 分析任务；网络资产/渗透专用代码在实际修改到的区域逐步移除，未涉及的区域暂不专门清理。
2. **证据优先**：静态结论不是漏洞；动态复现 + 可校验 artifact 才算确认。
3. **工具可用性前置**：没有工具就停下来交接，不允许 LLM 猜命令、换工具、绕路。
4. **范围最小化**：只碰用户指定软件的安装目录、数据目录、进程、服务和附件目录。
5. **软工作流 + 硬门禁**：planner 保留自主性；工具层用硬性校验保证“假设→动态→finding”的证据链。
6. **安全第一**：默认仅本机实验环境；不写 PLC、不碰生产网、不做持久化；高风险动作必须审批。

---

## 2. 第一阶段范围与完成定义

### 2.1 范围内（In Scope）

- Windows 原生部署：PostgreSQL 16 + `artex.exe` + Web UI。
- ICS 任务接入：软件名、可选安装路径、附件目录、目标描述、操作约束。
- `resolver` 目标解析智能体：主机只读发现 + 结构化目标清单 + 本地范围 + 附件索引；歧义处理。
- 软件资产模型：`software_targets / software_components / software_entrypoints`。
- 分析工具能力层：目录、探测、状态、UI、提示词注入、`list_analysis_tools`、`ask_operator` 交接。
- ICS-VD 工作流 S0–S5：测绘、静态假设、动态验证、影响评估、独立复核、报告。
- 分析角色：`resolver / ics-planner / ics-recon / ics-static / ics-dynamic / retester / reporter`。
- 工具适配：IDA MCP（静态）、x64dbg MCP 或 cdb（动态）、dumpcap/tshark（抓包）、进程/服务控制、PE/哈希/字符串、artifact。
- 证据与 finding：hypothesis、artifact、proof_basis、ICS 影响、goal 证明扩展。
- 本地范围门禁与 PowerShell 安全底线。
- 自建 Windows 靶标 + 端到端演示 + 测试与文档。

### 2.2 范围外（Out of Scope，后续阶段）

- Linux 工控软件分析（数据模型预留 `platform`，工具接口预留）。
- 内核驱动深度分析、驱动 fuzzing。
- 自动 exploit 生成、武器化 ROP/绕过缓解。
- 大规模 WinAFL 集群 fuzzing（第一阶段只做工具目录、技能和可行性验证）。
- 多主机/远程 runner、云沙箱、团队协作。
- 真实 PLC/OT 网络的主动写入或破坏性测试。
- 全自动“无人值守打穿生产系统”。

### 2.3 完成定义（Definition of Done）

第一阶段完成必须同时满足：

1. 平台能在 Windows 原生启动，UI/API 可用，原网络渗透任务不回归。
2. 用户能创建 ICS 任务，输入软件名/安装路径/附件目录；`resolver` 能在主机上定位目标并落库。
3. 目标歧义时任务进入 `waiting_operator`，UI 展示候选，用户可确认/修正后继续。
4. “分析工具”页面能展示每个能力的安装状态、版本、路径、配置状态和安装指引；LLM 提示词中能看到可用/不可用清单。
5. 对自建靶标完整跑通：S0 解析 → S1 测绘 → S2 静态假设（IDA）→ S3 动态复现（调试器 + dump/日志）→ S4 影响 → S5 独立复核 + 报告。
6. 至少产生 1 个 `executed-lab` finding，带 ≥1 个服务端校验通过的 artifact，能通过 `prove_goal`。
7. 至少 1 个静态假设被动态证伪，并留下证据（证明工作流不是“只找支持证据”）。
8. 越界动作（删除系统目录、停止非目标服务、向非目标进程注入）被拒绝或要求审批；审计记录可查。
9. `go test ./...`（Windows 可运行部分）、前端构建、端到端脚本通过。
10. 部署文档、工作流文档、工具安装文档、安全说明齐全。

### 2.4 成功演示（第一阶段 Demo）

见 §11。核心场景：在 `C:\ICSLab` 安装自建靶标服务 → 平台解析出服务/进程/端口/文件 → 测绘出 TCP 9555 与项目文件解析器 → IDA 定位 `memcpy` 溢出汇点 → 调试器用 PoC 触发、抓取 dump/日志 → 记录 finding → retester 独立复现 → reporter 生成报告。

---

## 3. 总体架构

### 3.1 组件图

```mermaid
flowchart TB
  U["用户 / 浏览器"] --> WEB["Web UI (Next.js)"]
  WEB --> API["Go HTTP API"]
  API --> MGR["Manager / Engine"]
  MGR --> RES["Resolver 目标解析（one-shot）"]
  MGR --> GOALS["Goals 分解"]
  MGR --> PLAN["ICS Planner"]
  MGR --> POOL["Worker Pool<br/>ics-recon / ics-static / ics-dynamic"]
  MGR --> RET["Retester 独立复核"]
  MGR --> REP["Reporter 报告"]
  RES --> DB[("PostgreSQL<br/>双图 + ICS 表")]
  GOALS --> DB
  PLAN --> DB
  POOL --> DB
  POOL --> HOST["Host Tools<br/>注册表/服务/进程/端口/PE/哈希/抓包"]
  POOL --> MCP["MCP<br/>IDA / x64dbg"]
  POOL --> CLI["CLI<br/>tshark/dumpcap/cdb"]
  RET --> DB
  REP --> DB
```

### 3.2 任务流程（ICS 原生）

```mermaid
flowchart LR
  T["Task 创建<br/>name + target + goals"] --> R["Resolver（只读定位主机资产）"] --> G["ICS Goals（抽象为可验证目标）"] --> P["ics_planner"] --> W["角色化 Worker<br/>recon / static / fuzzer / dynamic"] --> V["retester"] --> RP["reporter（中文报告）"]
```

关键点：

- 所有任务都由 `startTaskEngine` 在 goals 分解前执行 resolver；解析失败/歧义则任务进入 operator 交接状态，不启动 planner。
- scope 使用 `task_local_scope`（安装根、数据目录、目标进程/服务、附件目录），不使用域名/IP 作为主范围；监听端口登记为入口点。
- 网络渗透任务创建路径已废弃；`task_kind` 列仅为历史数据保留。

### 3.3 数据流

```mermaid
sequenceDiagram
  participant U as User
  participant S as Server
  participant R as Resolver
  participant P as Planner
  participant W as Worker
  participant D as DB

  U->>S: 创建 ICS 任务(软件名/路径/附件)
  S->>R: 解析目标
  R->>D: software_targets/components/entrypoints/local_scope
  R-->>S: 结构化 profile 或 waiting_operator
  S->>P: 启动 planner
  P->>D: 读取工作流态势 + 目标清单
  P->>D: add_intent(stage/agent/skill/component/hypothesis)
  W->>D: claim intent
  W->>W: 加载 skill；调用 IDA/x64dbg/tshark/host tools
  W->>D: record_hypothesis / update_hypothesis / attach_artifact
  W->>D: report_finding(executed-lab)
  P->>D: prove_goal(finding + verified artifact)
  S->>U: 报告 + 证据
```

---

## 4. 目标接入与解析（需求 2）

### 4.1 用户输入模型

```json
{
  "task_kind": "ics",
  "name": "CODESYS Control Win 漏洞分析",
  "target": {
    "software_name": "CODESYS Control Win V3",
    "install_path": "C:\\Program Files (x86)\\CODESYS 3.5.19.40\\CODESYS",
    "attachments_dir": "C:\\cases\\codesys\\attachments",
    "notes": "已安装 Development System 与 Control Win；重点看网关和运行时"
  },
  "goal": "找出并动态验证该工控软件中可被利用的内存破坏或认证绕过漏洞",
  "constraints": [
    "只分析本机安装的该软件及其附件",
    "不得写入 PLC，不得访问生产网络",
    "服务启停仅限目标服务"
  ],
  "llm_profile_ids": [1],
  "timeout_seconds": 7200
}
```

`install_path` 和 `attachments_dir` 可选。没有安装路径时，resolver 必须自己定位；有安装路径时，resolver 先验证，再以它为根做有界搜索。

### 4.2 Resolver 工作步骤

1. **输入归一化**：提取产品名、厂商、版本线索、用户给定路径；识别中英文别名（如 CODESYS / 3S / Control Win）。
2. **只读发现**（按优先级，全部有界）：
   1. 注册表卸载项：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`、`WOW6432Node`、`HKCU` 对应项；读取 DisplayName/Publisher/DisplayVersion/InstallLocation。
   2. 服务注册表：`HKLM\SYSTEM\CurrentControlSet\Services`；读取 ImagePath、DisplayName、ObjectName、Start。
   3. 运行进程与监听端口：`Get-CimInstance Win32_Process`、`Get-NetTCPConnection`/`Get-NetUDPEndpoint`，映射 PID→可执行路径。
   4. 安装目录：`Program Files`、`Program Files (x86)`、用户给定路径；有界深度遍历，忽略 `$Recycle.Bin`、`Windows`、`WinSxS` 等。
   5. 开始菜单快捷方式：`.lnk` 指向的目标。
   6. 命名管道、COM 注册、计划任务、驱动（只读枚举）。
3. **候选评分**：名称精确/模糊匹配、厂商匹配、版本匹配、路径存在、服务在运行、用户路径命中、数字签名。输出 top N 候选及证据。
4. **消歧**：
   - 唯一高置信度候选 → 直接生成 profile。
   - 多个候选/置信度低 → 任务进入 `waiting_operator`，UI 展示候选（路径、版本、服务、端口、评分），用户选择或编辑后重试。
   - 完全找不到 → `ask_operator` 请求用户提供安装路径或确认是否已安装。
5. **组件识别**：对安装树做有界扫描，按 PE/服务/扩展名分类：
   - 主程序、运行时服务、网关、Web UI、配置工具、许可证服务、更新器、插件、驱动、脚本、配置文件、示例工程、日志目录、证书/许可文件。
   - 记录 SHA-256、版本资源、架构、签名状态、服务名、进程名、监听端口。
6. **入口点初判**（只登记“面”，不做漏洞判断）：
   - 监听端口及所属进程；服务；命名管道；COM；Web 根路径；文件关联/示例文件；CLI 参数；更新包。
   - 对每个入口点记录类型、地址/格式、鉴权要求、样本路径（若有）。
7. **附件索引**：遍历 `attachments_dir`，记录路径、SHA-256、大小、类型（pcap/project/doc/report/bin）、可能的用途；不执行附件。
8. **范围落库**：`install_root`、`data_dir`、`attachment_dir`、`work_dir`、目标进程/服务、只读文件路径；所有路径必须 `filepath.Clean` + 存在性校验 + 符号链接/junction 防逃逸。
9. **产出**：`set_target_profile` 结构化写入；同时写一条 `target_profile` fact/hint 供 planner 阅读；返回摘要与未解决问题。

### 4.3 Resolver 输出结构（`set_target_profile`）

```json
{
  "product": "CODESYS Control Win V3",
  "vendor": "CODESYS GmbH",
  "version": "3.5.19.40",
  "platform": "windows",
  "install_root": "C:\\Program Files (x86)\\CODESYS 3.5.19.40\\CODESYS",
  "arch": "x64",
  "signature_status": "Valid",
  "confidence": 0.92,
  "evidence": [
    {"type": "registry_uninstall", "path": "HKLM\\...\\Uninstall\\...", "value": "..."},
    {"type": "service", "name": "CODESYSControlService", "image": "..."},
    {"type": "listener", "address": "0.0.0.0:11740", "pid": 4242}
  ],
  "components": [
    {
      "kind": "service",
      "role": "runtime",
      "name": "CODESYS Control Win V3",
      "path": "C:\\...\\CODESYSControlService.exe",
      "sha256": "...",
      "version": "3.5.19.40",
      "arch": "x64",
      "service_name": "CODESYSControlService",
      "process_name": "CODESYSControlService.exe",
      "account": "LocalSystem",
      "ports": [11740],
      "protocols": ["proprietary"]
    }
  ],
  "entrypoints": [
    {"component_index": 0, "kind": "network", "address": "0.0.0.0:11740", "protocol": "proprietary", "auth_required": null, "trust_boundary": "network→SYSTEM service"},
    {"component_index": 0, "kind": "file", "address": "*.project/*.app", "input_format": "CODESYS project/application", "sample_path": "C:\\cases\\...\\demo.project"}
  ],
  "local_scope": [
    {"kind": "install_root", "value": "C:\\Program Files (x86)\\CODESYS 3.5.19.40\\CODESYS", "reason": "resolver: registry + service image"},
    {"kind": "service", "value": "CODESYSControlService", "reason": "target runtime service"},
    {"kind": "process", "value": "CODESYSControlService.exe", "reason": "target runtime process"},
    {"kind": "attachment_dir", "value": "C:\\cases\\codesys\\attachments", "reason": "user provided"}
  ],
  "attachments": [
    {"path": "C:\\cases\\...\\demo.project", "sha256": "...", "kind": "project", "description": "示例工程"}
  ],
  "questions": []
}
```

### 4.4 目标解析的边界

- **只读**：resolver 不启动/停止服务、不写文件、不执行目标软件。
- **最小范围**：用户没给的目录不扫；不把整个 `Program Files` 或整个盘符纳入范围。
- **可审计**：每条 scope 记录来源（resolver/user/agent）和理由。
- **可纠正**：UI 可编辑 target/scope；编辑后重新校验并刷新 planner 态势。
- **不臆造**：找不到就 `questions`/`waiting_operator`，不猜路径。

### 4.5 API / UI

- `POST /api/tasks` 接收 `name`、`target`（自由文本：路径/产品名/描述）、`goals`（自由文本），以及可选的 `install_path`、`attachments_dir`、`notes`。任务一律以 ICS 创建。
- 跨任务 `spawn_task`（Auto 编排）使用同一创建路径：description=target，goal=goals，可选 install_path/attachments_dir/notes。
- `POST /api/tasks/{id}/resolve-target`：手动重跑/确认候选。
- `PATCH /api/tasks/{id}/target`：编辑 target 和 local scope。
- `GET /api/tasks/{id}/target`：返回 targets/components/entrypoints/local_scope/attachments。
- 任务创建页增加 “Target” 区；任务详情页增加 “Target & Surface” 面板。

---

## 5. 漏洞分析方法与工作流（核心）

### 5.1 方法论：三个循环 + 一条证据阶梯

- **外循环（Planner）**：决定“下一个最有价值的方向”，产出带阶段/角色/技能的 intent。
- **内循环（Worker）**：只完成一个 intent，边做边写回 hypothesis/fact/artifact。
- **证据循环（Dynamic/Retester）**：把假设变成可复现、可测量、可独立验证的证据。

**证据阶梯**（finding 必须向上爬）：

1. `observed`：工具输出/静态反编译里看到了可疑模式。
2. `static_supported`：从攻击者可控输入出发，能追到不安全的汇点，且有反编译/xref 证据。
3. `reproducible`：用最小 PoC 在干净进程中稳定触发（至少 2 次）。
4. `controlled`：能说明触发后的具体效果（崩溃类型、越界读写、命令执行、信息泄露、认证绕过）。
5. `impactful`：结合鉴权/前置条件/ICS 后果，给出可测量的影响。
6. `verified`：另一个 agent（retester）只凭 artifact 独立复现。

**硬性规则**：

- 静态分析只能产出 hypothesis，不能直接产出 `executed-*` finding。
- 没有 artifact 的 finding 不能证明“已确认漏洞”类 goal。
- 没有经过“反方论证”的候选不能升级为 finding。
- 零 finding 是合法结果；精确的负面结论同样要记录证据。

### 5.2 ICS 攻击面矩阵

| 攻击面 | Windows/ICS 载体 | 典型输入 | 高价值漏洞类 |
| --- | --- | --- | --- |
| 网络服务 | 运行时、网关、OPC UA、Modbus、私有 TCP/UDP | 报文、长度字段、会话状态 | 内存破坏、认证绕过、命令注入、DoS、重放 |
| Web 管理面 | 内置 Web UI、REST/SOAP、上传/导入/导出 | HTTP 请求、文件、URL 参数 | 认证绕过、上传 RCE、路径穿越、CSRF、SSRF |
| 工程/项目文件 | `.project/.pro/.app/.xml/.csv/.lic/.pkg` | 工程文件、配置、证书、配方 | 解析溢出、XXE、反序列化、路径穿越、逻辑篡改 |
| 本地 IPC | 命名管道、COM/DCOM、RPC、共享内存、Windows 消息 | 管道消息、COM 调用、共享内存 | 权限提升、消息解析溢出、ACL 缺陷 |
| CLI/配置 | 命令行、环境变量、注册表、INI/JSON/YAML | 参数、配置值 | 命令注入、路径穿越、DLL 劫持 |
| 更新/许可 | 更新包、签名、许可文件 | 更新包、许可 | 签名绕过、解析溢出、路径穿越 |
| 插件/驱动 | DLL 插件、驱动 IOCTL | 插件文件、IOCTL 缓冲 | DLL 劫持、内核内存破坏 |
| 服务/权限 | 服务 ACL、ImagePath、运行账户、可写目录 | 文件系统/注册表权限 | 本地提权、非引号服务路径 |
| 凭据/秘密 | 配置、日志、内存、工程文件 | 读取/导出 | 硬编码凭据、信息泄露 |
| 协议语义 | 状态机、会话、命令序列 | 合法/非法序列 | 未授权命令、逻辑绕过、重放 |

### 5.3 工作流总览

```mermaid
flowchart LR
  S0["S0 目标解析<br/>Resolver"] --> G0{"G0 目标/范围"}
  G0 --> S1["S1 攻击面测绘<br/>ics-recon"]
  S1 --> G1{"G1 面覆盖"}
  G1 --> S2["S2 静态假设<br/>ics-static + IDA"]
  S2 --> G2{"G2 可达/可控/汇点"}
  G2 --> S3["S3 动态验证<br/>ics-dynamic + Debugger"]
  S3 --> G3{"G3 可复现/影响"}
  G3 --> S4["S4 影响与可利用性<br/>ics-dynamic/verifier"]
  S4 --> G4{"G4 严重性"}
  G4 --> S5["S5 独立复核 + 报告<br/>retester + reporter"]
  S5 --> G5{"G5 验收"}
  G2 -. 证伪 .-> F["记录负面事实"]
  G3 -. 证伪 .-> F
```

### 5.4 阶段明细

#### S0 — 目标解析（Resolver）

- **目标**：把自然语言目标变成主机上具体、可审计、可执行的软件清单和范围。
- **输入**：用户目标、软件名、可选安装路径、附件目录、约束。
- **动作**：见 §4.2。
- **工具**：`host_list_software`、`host_locate_software`、`host_inspect_path`、`host_pe_info`、`host_list_services`、`host_list_processes`、`host_list_listeners`、`host_list_named_pipes`、`host_hash_file`、`host_strings`、`set_target_profile`。
- **输出**：`software_targets`、`software_components`、`software_entrypoints`（初步）、`task_local_scope`、`task_attachments`、`target_profile` fact。
- **门禁 G0**：
  - 至少 1 个存在的可执行文件，已记录 SHA-256。
  - 所有 scope 路径存在、已规范化、位于用户指定根或发现根之内。
  - 每个组件有 role 或明确 `unknown`，并记录证据。
  - 没有执行目标软件、没有写目标目录。
- **失败处理**：候选歧义 → `waiting_operator`；找不到 → `ask_operator`；权限不足 → 记录并请求管理员/路径。

#### S1 — 攻击面测绘（ics-recon）

- **目标**：回答“这个软件对外/对本地暴露了什么输入面”，不回答“有没有漏洞”。
- **输入**：target profile、组件清单、工具可用性、附件。
- **动作**：
  1. **PE/静态元数据**：架构、子系统、签名、版本、导入表（网络/文件/进程/加密/注册表）、导出、节、字符串（URL、路径、协议名、命令、错误信息、默认凭据、PDB）。
  2. **运行时面**：服务账户/ACL、进程 token、加载模块、命令行、工作目录、环境、监听端口（地址/端口/协议/PID）、命名管道及 ACL、COM 注册、计划任务、驱动、文件关联。
  3. **配置/数据面**：配置文件格式、密钥/凭据、端点、工程/样本文件、日志、证书、许可、更新包；按魔数/扩展名/字符串识别解析器。
  4. **网络面**：启动服务、打开 UI、导入样本时用 dumpcap 被动抓包；识别端口/协议/请求响应基线。
  5. **Web 面**：枚举路由、鉴权、上传/导入/导出、备份/恢复、诊断、用户管理（HTTP 工具可用时走现有 proxy/traffic）。
  6. **入口点登记**：每个入口点写 `software_entrypoints`，含类型、地址/格式、鉴权、信任边界、样本、优先级。
  7. **信任边界图**：攻击者可控输入 → 特权操作/数据。
- **工具**：host tools、IDA MCP（survey/imports/strings）、tshark/dumpcap、HTTP traffic 工具、进程/服务枚举。
- **输出**：入口点清单、协议/格式基线、组件优先级、样本文件、信任边界说明。
- **门禁 G1**：
  - 每个组件都有 role + 至少一个入口点，或明确 `no_external_surface` 及证据。
  - 每个监听端口映射到进程/组件。
  - 每种解析器至少有一个输入样本，或有获取计划。
  - 不得出现漏洞结论（只登记面）。
- **失败处理**：缺抓包工具 → `ask_operator`；缺样本 → 从附件/UI 导出/请求用户；服务无法启动 → 记录并请求用户。

#### S2 — 静态假设（ics-static）

- **目标**：从攻击者可控入口出发，定位到不安全汇点，形成可动态验证的假设。
- **输入**：入口点、组件二进制、IDA MCP、历史假设。
- **动作**：
  1. **定位接收函数**：网络 recv 循环、文件解析入口、IPC handler、CLI main、COM 方法、Web handler。用字符串/xref/导出/导入定位。
  2. **数据流切片**：从输入读取到汇点，逐函数追踪；用 IDA 反编译/xref/交叉引用；记录 source→sink 路径。
  3. **汇点分类**：
     - 内存：`memcpy/strcpy/strcat/sprintf/vsprintf/alloca`、循环拷贝、长度算术、整数溢出。
     - 格式化字符串：`printf` 家族使用攻击者格式串。
     - 命令执行：`system/CreateProcess/ShellExecute/WinExec/popen`。
     - 路径：`CreateFile/DeleteFile/MoveFile` 使用攻击者路径。
     - 反序列化：.NET/Java/自定义对象构造。
     - SQL/注册表/WMI：拼接注入。
     - 认证：`strcmp/memcmp` 比较、默认凭据、token 校验。
     - 加密/签名：校验缺失、硬编码密钥、可预测随机数。
     - DLL/插件加载：攻击者可控 `LoadLibrary` 路径。
  4. **确认可控性**：追踪输入缓冲区的所有写入；确认没有长度/边界/白名单校验；确认校验函数确实覆盖该路径。
  5. **确认可达性**：鉴权、前置条件、默认配置、服务账户、网络暴露。
  6. **记录假设**：组件、入口点、函数名/RVA、汇点、source→sink、前置条件、CWE、置信度、静态证据（反编译片段 + xref + 文件哈希）、建议动态测试（输入格式、触发方式、断点）。
  7. **记录证伪**：发现边界检查、鉴权门、类型约束等，写 fact 并说明证据；与确认同等标准。
- **工具**：IDA MCP（`idb_open`、`survey_binary`、`imports`、`xrefs_to`、`decompile`、`find`、`trace_data_flow`、`disasm`、`list_funcs`）、`host_pe_info`、`host_strings`、`host_hash_file`、`record_hypothesis`。
- **输出**：`analysis_hypotheses`（`proposed`/`static_supported`/`refuted`）、fact 节点、静态 artifact（反编译片段、IDB 路径）。
- **门禁 G2**：
  - 从某个入口点可达。
  - 攻击者可控数据确实到达汇点。
  - 存在具体不安全操作或缺失控制。
  - 证据包含函数 + 反编译行 + xref 链。
  - 静态-only 结论必须标 `proof_basis=static-analysis-unexecuted`，不得标 confirmed。
- **失败处理**：IDA 不可用 → `ask_operator`（安装/配置 MCP）；二进制加壳/反分析 → 记录并请求用户/后续阶段；找不到汇点 → 记录负面事实，不硬凑。

#### S3 — 动态验证（ics-dynamic）

- **目标**：在受控实验环境中复现假设，取得可校验证据，判断真实效果。
- **输入**：`static_supported` 假设、建议动态测试、工具可用性、VM 快照确认。
- **前置条件**：
  - 用户确认已做 VM 快照/可回滚。
  - 目标为本机实验环境；服务/进程在 scope 内。
  - 调试器可用（x64dbg MCP 或 cdb）；否则走 `ask_operator` 手工模式。
- **动作**：
  1. **基线**：干净启动目标；用合法输入确认正常行为；记录 PID、版本、哈希。
  2. **最小 PoC**：按假设构造最小输入（文件字节、报文、IPC 消息、CLI 参数），确定性、可重复、尽量小。
  3. **调试器**：附加/启动目标；在汇点和输入入口下断点；配置首次异常/栈溢出；记录断点命中。
  4. **触发与观测**：捕获寄存器、栈、缓冲区内存、调用栈、异常码、故障地址、模块/RVA。
  5. **判定**：无效果 / 崩溃类型 / 可控内存破坏 / 命令执行 / 文件读写 / 认证绕过；与基线对比。
  6. **缓解检查**：ASLR、DEP、CFG、GS、SEHOP；被覆盖数据是否可控；是否存在可利用原语。
  7. **复现**：干净进程至少 2 次；最小化 PoC；记录精确步骤。
  8. **证据**：PoC 文件（哈希）、调试器日志、崩溃 dump、pcap（网络）、进程/截图、目标日志。
  9. **更新假设**：`dynamic_confirmed` / `dynamic_refuted` / `needs_info`；绑定 artifacts。
  10. **报告 finding**：仅 `dynamic_confirmed`，`proof_basis=executed-lab`，附组件、假设、影响、artifact。
- **工具**：x64dbg MCP（首选）或 cdb（兜底）或 `ask_operator` 手工；`target_process_*`、`target_service_*`、`pcap_*`、`host_*`、`attach_artifact`、`verify_artifact`。
- **安全**：
  - 不写 PLC、不访问生产网、不做持久化、不修改系统。
  - 服务启停仅限目标服务；重启前请求审批；结束后恢复原状态。
  - 崩溃 dump 可能含敏感内存，仅存本机 evidence，不自动外传。
- **门禁 G3**：
  - 干净进程可复现（≥2 次）。
  - ≥1 个服务端校验通过的 artifact。
  - 观测效果与攻击者输入有因果链，排除环境因素。
  - 影响可测量（崩溃类型/控制原语/读取数据/执行命令），带分母。
  - 通过反方论证（可达性、前置条件、下游控制、范围、更简单解释）。
- **失败处理**：缺调试器 → `ask_operator` 给安装命令；样本不触发 → 回 static 调整假设；触发但不稳定 → 记录 `needs_info`，不硬报。

#### S4 — 影响与可利用性（ics-dynamic / verifier）

- **目标**：把“触发了”变成“对攻击者意味着什么，对工控意味着什么”。
- **输入**：确认的效果、缓解、上下文。
- **动作**：
  1. **原语分类**：信息泄露、DoS、内存读/写、控制流劫持、命令注入、认证绕过、路径穿越、配置篡改。
  2. **攻击者位置**：网络/相邻/本地；是否需要认证；默认配置是否可利用。
  3. **ICS 后果**：PLC 停机、逻辑下载、标签篡改、安全功能绕过、凭据窃取、横向移动到 OT 网络、工程站失陷。
  4. **严重性**：使用 §5.7 的 ICS rubric + CVSS 3.1/4.0；写明置信度和未测试假设。
  5. **修复建议**：补丁类、配置加固、网络分区、最小权限。
  6. **写入 finding 字段**：`ics_consequence`、`severity`、`proof_basis`、`counterevidence`。
- **输出**：finding 的影响与严重性部分。
- **门禁 G4**：
  - 影响是观测到的，不是推断的。
  - 严重性 rubric 有逐项理由。
  - 不夸大：明确写出未测试的内容。
  - ICS 后果单独评估。

#### S5 — 独立复核与报告（retester + reporter）

- **Retester**：
  - 只凭 artifact（PoC + 步骤 + 环境说明）在干净进程独立复现。
  - 检查证据一致性（哈希、日志、dump、pcap）。
  - 确认/驳回；记录复核结果；不能修改原 finding，只能给结论。
- **Reporter**：
  - 生成 Markdown 报告：摘要、受影响产品/版本/组件、根因（函数/RVA）、攻击面/前置条件、复现步骤（文件/命令/哈希）、观测影响、ICS 后果、严重性/CVSS、修复、检测、证据附录、局限性。
  - 通过 `update_finding_report` 保存。
- **门禁 G5**：独立复现通过 + 报告保存 + artifact 绑定完整。

#### 示例：CODESYS Control Win 的走法（说明方法论如何落地）

| 阶段 | 具体动作（示例，实际以版本为准） | 产出 |
| --- | --- | --- |
| S0 | 从注册表/服务定位 Development System、Control Win 运行时、Gateway；记录服务账户、安装根、端口 1217/11740/8080、项目文件目录 | target + components + entrypoints + scope |
| S1 | 服务/进程/监听映射；PE 导入表看 socket/文件/命令/注册表 API；抓启动与 UI 登录流量；识别 `.project/.pro/.app` 解析器；枚举 Web 路由与上传/导入 | 入口点：网关协议、运行时协议、Web API、项目文件、许可/更新 |
| S2 | 运行时二进制：协议帧分发器 → 长度字段 → `memcpy`；项目解析器：长度前缀 → 堆拷贝；网关：认证比较/默认凭据；Web：上传路径/鉴权 | 3–5 个 `static_supported` hypothesis |
| S3 | 对“帧解析栈溢出”构造最小报文，断点设在拷贝函数，观察返回地址；对“项目解析堆溢出”构造最小工程文件，观察堆元数据；对“路径穿越”构造 `..\` 输入读安装目录外文件 | dynamic_confirmed/refuted + dump/log/pcap/poc |
| S4 | 判定：未认证网络 DoS vs RCE；服务是否 SYSTEM；能否影响 PLC 逻辑/标签；缓解（ASLR/DEP/CFG/GS） | severity + ICS consequence |
| S5 | retester 只凭 PoC/步骤复现；reporter 写报告（含 artifact 哈希、影响、修复） | 报告 + goal met |

注意：真实 CODESYS 动态测试必须在实验 VM、无真实 PLC、无生产网条件下进行；默认不派发任何写 PLC 的 intent。

#### 可选 S6 — Fuzz（阶段一 Stretch）

- 仅当 WinAFL 可用时：编写 harness、准备 corpus、运行、崩溃去重、把 crash 转成 hypothesis。
- 第一阶段可以只产出“fuzz 计划”artifact，不强制跑。
- 不允许用 fuzz 替代动态验证的证据标准。

### 5.5 假设（Hypothesis）生命周期

```mermaid
stateDiagram-v2
  [*] --> proposed: record_hypothesis
  proposed --> static_supported: 静态证据足够
  proposed --> refuted: 静态证伪
  static_supported --> dynamic_confirmed: 动态复现
  static_supported --> dynamic_refuted: 动态证伪
  static_supported --> needs_info: 缺样本/工具/信息
  needs_info --> static_supported: 补齐后
  dynamic_confirmed --> [*]: report_finding
  dynamic_refuted --> [*]
  refuted --> [*]
```

硬性规则：

- `record_hypothesis` 必须绑定 `component_id` 和 `entrypoint_id`（或明确 `entrypoint` 文本 + 理由），并带静态证据。
- `dynamic_confirmed` 必须带 ≥1 个已验证 artifact，否则拒绝。
- `dynamic_refuted` 必须带证伪证据。
- 禁止从 `proposed` 直接跳到 `dynamic_confirmed`。

Hypothesis 记录示例：

```json
{
  "title": "TCP 命令 IMPORT 的长度前缀拷贝栈溢出",
  "vulnclass": "stack-buffer-overflow",
  "cwe": "CWE-121",
  "component_id": 3,
  "entrypoint_id": 7,
  "function_name": "HandleImportCommand",
  "function_rva": "0x1A2B0",
  "sink": "memcpy(dst[256], src, hdr.len)",
  "source_path": "recv → ParseFrame → HandleImportCommand → memcpy",
  "precondition": "TCP 9555 可达；无需认证",
  "impact_hypothesis": "栈溢出，可能控制返回地址；至少可 DoS",
  "confidence": "inferred",
  "static_evidence": "反编译片段 + xref: sub_14001A2B0 ← DispatchCommand",
  "proposed_test": "发送 4 字节长度=1024 + 1024 字节 'A'；断点 0x14001A2B0；观察栈/返回地址",
  "status": "static_supported"
}
```

### 5.6 证据（Artifact）规范

| kind | 产生阶段 | 内容 | 校验方式 | 必需场景 |
| --- | --- | --- | --- | --- |
| `poc` | S3 | 最小 PoC 文件/报文/脚本 | SHA-256 + 大小 + 可重放 | 所有动态 finding |
| `debugger_log` | S3 | 断点、寄存器、栈、异常 | 非空、关键字段、哈希 | 动态 finding |
| `crash_dump` | S3 | MDMP/转储 | 文件头 + 哈希 | 崩溃类 finding |
| `pcap` | S1/S3 | 网络抓包 | tshark 可解析 + 哈希 | 网络类 finding |
| `idb` | S2 | IDA 数据库 | 存在 + 哈希 | 静态分析可复现 |
| `decompilation` | S2 | 反编译片段/函数导出 | 非空 + 哈希 | 静态假设 |
| `screenshot` | S1/S3 | UI/调试器截图 | 图片头 + 哈希 | 辅助 |
| `command_log` | 任意 | 命令与输出 | 非空 + 哈希 | 辅助 |
| `report` | S5 | 报告草稿 | 非空 | 可选 |

规则：

- 所有 artifact 落库前计算 SHA-256、记录原始路径、复制到 `data/ics/<task>/artifacts/`。
- 单文件大小上限可配置（默认 512 MB）；超限拒绝并要求用户手工归档。
- 路径必须位于 workdir/target/attachments 内，禁止任意路径。
- 凭据/密钥可能出现在 dump/pcap 中：默认只存本机；UI 标注敏感；不做自动外传。
- `verify_artifact` 只做结构/哈希校验，不代表内容已被人工审阅；retester 负责内容复核。

### 5.7 严重性与 ICS 影响评估

**ICS 影响维度**：

| 维度 | 问题 | 分级提示 |
| --- | --- | --- |
| 安全（Safety） | 是否可能影响物理过程/安全功能？ | 可能影响安全功能 → 至少 High |
| 可用性 | 能否停止/重启/DoS 运行时或 PLC？ | 未认证可 DoS 运行时 → High |
| 完整性 | 能否未授权下装逻辑/改配置/写标签？ | 未授权逻辑下载 → Critical/High |
| 机密性 | 能否读取工程、凭据、网络拓扑？ | 凭据泄露 → High/Medium |
| 前置条件 | 本地/相邻/网络；是否要认证；默认配置是否可用？ | 未认证网络可达 → 加分 |
| 影响范围 | 单进程/单主机/网段/装置？ | 可横向 → 加分 |

**建议映射**（需结合 CVSS，不单独使用）：

- **Critical**：未认证网络可达的 RCE/SYSTEM，且可影响 PLC/安全功能；或未授权逻辑下载/安全绕过。
- **High**：认证后 RCE/SYSTEM；未认证运行时 DoS；凭据批量泄露；本地提权到 SYSTEM。
- **Medium**：需要本地用户/特殊配置的提权；单文件信息泄露；认证后 DoS。
- **Low**：低影响信息泄露、缺少纵深防御、难利用的崩溃。
- **Informational**：加固建议。

### 5.8 工作流在 Planner / Worker 中的落地

**Intent schema 扩展**（`add_intent` 的 items）：

```json
{
  "summary": "对 CODESYSControlService.exe 的 TCP 11740 帧解析器做静态数据流追踪，定位长度字段到拷贝汇点（服务 goal #12）",
  "stage": "static",
  "agent": "ics-static",
  "skill": "ics-static-triage",
  "component_ids": [3],
  "entrypoint_ids": [7],
  "hypothesis_ids": [],
  "asset_ids": [],
  "parent_ids": [42]
}
```

- 存储到 intent payload；planner overview 渲染 `stage/agent/skill/component/hypothesis`。
- 未设置 `agent` 时，ICS 任务默认 `ics-recon`；未设置 `stage` 时按当前工作流态势推断。
- 未设置 `skill` 时，worker 按 `stage` 选择默认技能。

**Planner 态势块**（代码生成，注入 system prompt 或 overview）：

```text
[ICS workflow status]
stage=static
target: CODESYS Control Win V3 3.5.19.40 @ C:\Program Files (x86)\...\CODESYS
components: 8 total / mapped 6 / static_done 2 / dynamic_done 1 / untested 2
entrypoints: 14 total / open 9 / static_done 3 / dynamic_done 2
hypotheses: 5 total / proposed 1 / static_supported 3 / dynamic_confirmed 1 / refuted 0 / needs_info 0
findings: 1 total / executed 1 / static-only 0
artifacts: 3 verified
missing prerequisites: none
allowed stages this round: static, dynamic (only for static_supported hypotheses), impact
next-stage blockers: none
```

**阶段约束（写入 planner prompt，硬性规则由工具兜底）**：

1. `recon` intent 不得对未测绘的组件做漏洞结论。
2. `static` intent 必须绑定组件；优先绑定具体入口点。
3. `dynamic` intent 必须绑定 `static_supported` 的 hypothesis；调试器不可用时不得派发。
4. `impact` intent 必须绑定 `dynamic_confirmed` 的 hypothesis/finding。
5. `fuzz` 仅在 WinAFL 可用且已有 harness 计划时派发。
6. 依赖链按序：同一 hypothesis 的 static → dynamic 不并行；不同组件可并行。
7. 硬地板：goal 未满足且没有 open/running intent 时，必须至少产生一个推进 intent。

**ICS 查询工具**（planner 与 worker 按需绑定）：

| 工具 | 作用 | 典型使用者 |
| --- | --- | --- |
| `workflow_status` | 返回 §8.4 的态势与缺口 | planner |
| `list_software_components` | 按角色/状态/关键词列组件 | planner、recon、static |
| `list_entrypoints` | 按组件/类型/状态列入口点 | planner、recon、static |
| `list_hypotheses` | 按状态/组件/入口点列假设（含摘要） | planner、static、dynamic、retester |
| `get_hypothesis` | 读取单个假设的完整静态/动态证据与 artifact | dynamic、retester |
| `list_artifacts` | 按 finding/假设列 artifact | planner、retester、reporter |
| `list_analysis_tools` | 返回可用/缺失能力 | planner、所有 worker |

Planner 的 graph overview 只放紧凑计数 + 最近假设摘要；详细内容通过上述工具拉取，避免上下文膨胀。

**Worker 落地**：

- 启动消息中明确：`stage`、`agent`、`skill`、`component`、`hypothesis`。
- Worker 必须先调用 Skill 工具加载指定技能；技能里再加载 MCP。
- 角色边界：
  - `ics-recon`：只登记面，不做漏洞结论；不启动服务（除非审批）。
  - `ics-static`：只做静态；不启动/调试目标；只写 hypothesis/fact/artifact。
  - `ics-dynamic`：只验证已 static_supported 的假设；不新增无关方向；必须留 artifact。
- 预算与结算：复用 ARTEX 的 wrap-up 机制；未完成的假设写回 `needs_info`。

### 5.9 安全约束（第一阶段默认）

ICS 任务创建时由代码自动写入以下约束（用户可补充，但不能删除代码级硬约束）：

- **allow**：只读/分析 `install_root`、`data_dir`、`attachments_dir`、任务 workdir；只控制目标服务/进程。
- **deny**：
  - 写入/删除 scope 之外的任何路径；
  - 启停非目标服务、杀非目标进程；
  - 向 PLC/OT 设备写入、下装逻辑、修改标签；
  - 访问非本机/非 scope 网络（主动测试）；
  - 持久化、计划任务、服务安装、驱动加载（除非用户显式批准）；
  - 凭据转储、禁用安全软件、修改系统安全配置。
- **ask**：
  - 目标服务重启；
  - 非 loopback 抓包；
  - 加载驱动/内核调试；
  - 任何可能改变目标状态的测试。

---

## 6. 多智能体角色设计

### 6.1 角色表

| 角色 key | 名称 | 运行方式 | 核心职责 | 主要工具 | 产出 |
| --- | --- | --- | --- | --- | --- |
| `goals` | 目标分解 | one-shot | 把任务目标拆成可验证交付物；提取约束 | `set_goals`、`set_constraints` | goal 节点 |
| `resolver` | 目标解析 | one-shot（planner 前） | 定位软件、组件、入口点、范围、附件 | host discovery、`set_target_profile` | target/component/scope |
| `ics-planner` | ICS 规划 | 事件驱动 | 阶段判断、派发 intent、判目标 | planner 工具 + 工作流态势 | intent |
| `ics-recon` | 面测绘 | worker | 攻击面、入口点、协议/格式基线 | host tools、IDA survey、pcap | entrypoint/fact |
| `ics-static` | 静态分析 | worker | 假设生成、数据流、证据 | IDA MCP、PE/strings | hypothesis/artifact |
| `ics-dynamic` | 动态验证 | worker | PoC、调试、抓包、影响 | x64dbg/cdb、process/service、pcap | dynamic result/artifact/finding |
| `retester` | 独立复核 | 触发器 | 只凭 artifact 独立复现 | artifacts、debugger、pcap | retest 结论 |
| `reporter` | 报告 | 触发器 | ICS 报告 | 图/证据/artifact | Markdown 报告 |
| `auto` | 平台操作 | chat | 建任务、派发、管理工具/MCP | orchestration | 操作 |

### 6.2 提示词种子与绑定

- `agent/promptcatalog.go` 新增：
  - `resolverDefaultTmpl`
  - `icsPlannerDefaultTmpl`
  - `icsReconDefaultTmpl`
  - `icsStaticDefaultTmpl`
  - `icsDynamicDefaultTmpl`
- `db/db.go` 的 `builtinAgents` 增加 `resolver`、`ics-planner`、`ics-recon`、`ics-static`、`ics-dynamic`。
- `agent/toolcatalog.go` 新增各角色的默认工具绑定；`builtinToolsByAgent()` 增加对应条目。
- `agent_visibility` 种子：
  - `ics-static` → 技能 `ics-static-triage`，MCP `ida-pro-mcp`（技能 `mcps:` 门控）。
  - `ics-dynamic` → 技能 `ics-dynamic-validation`，MCP `x64dbg`（技能门控）。
  - `ics-recon` → 技能 `ics-surface-recon`。
- `planner` / `worker` 的 agent key 参数化：
  - `Planner.agentKey` 默认 `"planner"`；ICS 任务传 `"ics-planner"`。
  - `Worker` 在执行每个 intent 时按 `intent.payload.agent` 选择 agent key；若未设置则用任务默认。
  - 为避免并发共享 `Worker` 的字段竞争，engine 在每次 `Execute` 前做浅拷贝并设置 `agentKey`，或把 agentKey 作为 `Execute` 参数。推荐后者（更清晰）。

### 6.3 技能（Skills）

新增目录与定位：

```text
skills/
  ics-surface-recon/
    SKILL.md
    references/ics-attack-surface.md
    references/windows-artifacts.md
    references/wireshark-filters.md
  ics-static-triage/
    SKILL.md
    references/ida-workflows.md
    references/sink-catalog.md
  ics-dynamic-validation/
    SKILL.md
    references/x64dbg-workflows.md
    references/safety-checkpoints.md
  ics-impact-assessment/
    SKILL.md
    references/severity-rubric.md
    references/ics-consequences.md
  ics-network-protocol/
    SKILL.md
    scripts/parse_frames.py
    scripts/craft_packet.py
  ics-fuzz/            # 阶段一 stretch
    SKILL.md
```

每个 `SKILL.md` 的 frontmatter 使用 agentskills.io 规范：

```yaml
---
name: ics-static-triage
description: "ICS Windows 二进制静态分诊：从攻击者可控入口追踪到危险汇点，产出可动态验证的假设。"
mcps: [ida-pro-mcp]
---
```

技能内容要点：

- **ics-surface-recon**：Windows/ICS 组件枚举路径、服务/管道/COM/端口、PE 导入表审计、抓包基线、入口点登记格式。
- **ics-static-triage**：IDA MCP 调用序列（`idb_open` → `survey_binary` → `imports` → `xrefs_to` → `decompile` → `trace_data_flow`）、汇点目录、可控性/可达性检查、`record_hypothesis` 字段。
- **ics-dynamic-validation**：VM 快照确认、基线、PoC 最小化、x64dbg/cdb 命令、断点/寄存器/内存/dump、复现两次、artifact 采集、安全停止。
- **ics-impact-assessment**：原语分类、攻击者位置、ICS 后果、severity rubric、CVSS 映射、反方论证。
- **ics-network-protocol**：协议识别、抓包过滤、帧构造、重放、状态机测试。

### 6.4 Planner 派发规则（ICS 版）

1. **先广度后深度**：优先把未测绘组件补上；同一组件内先 static 后 dynamic；不同组件可并行。
2. **每个 intent 必须带 stage/agent/component**；动态 intent 必须带 hypothesis。
3. **深度优先**：一旦某假设 `static_supported` 且调试器可用，优先派发动态验证，而不是继续铺新方向。
4. **证伪优先**：对有强反证的假设，派发一次复核；复核后仍证伪则封存，不重复派发。
5. **工具不可用不派发**：动态工具缺失时，派发 `ask_operator` 交接 intent（或写 hint），不派发注定失败的 dynamic intent。
6. **覆盖作为地板**：组件/入口点未覆盖是“缺口”，不是“完成”；但覆盖不是唯一目标。
7. **串行依赖**：同一 hypothesis 的 static→dynamic→impact 串行；不同 hypothesis 可并行。
8. **失败重试**：`exhausted/blocked` 的 intent 先看 trace，再决定继续/换策略；同一方向最多一次重试。

### 6.5 失败与交接

- 缺工具/缺权限/缺样本/目标无法启动 → `ask_operator`，给**一条**可复制命令或一个具体请求，等待回复。
- 不允许：
  - 换一个等价工具“碰运气”；
  - 猜路径/猜端口/猜协议；
  - 跳过证据直接报 finding；
  - 对非目标进程/服务动手。

---

## 7. 工具能力层（需求 3）

### 7.1 目标

平台必须做到：

1. 知道“有哪些工具可以帮助分析”（目录）。
2. 知道“本机哪些已安装、哪些已配置、哪些可用/不可用”（探测 + 状态）。
3. 把这些状态展示给用户（UI），并告诉用户还缺什么、怎么装。
4. 把“当前可用能力”告诉 LLM（提示词/工具），让 LLM 只使用可用工具。
5. 缺关键能力时，LLM 能通过 `ask_operator` 给用户一条安装/配置命令并暂停。
6. **不自动安装**：用户可以自己选择安装；平台只提供指引和状态。

### 7.2 目录模型

目录放在代码/配置中（建议 `config/analysis_tools.json`，支持用户覆盖），每条记录：

```json
{
  "key": "x64dbg",
  "name": "x64dbg",
  "category": "dynamic",
  "description": "Windows 用户态调试器，用于断点、寄存器、内存、崩溃分析。",
  "platform": "windows",
  "required_for": ["dynamic"],
  "risk": "medium",
  "install_hint": "winget install x64dbg.x64dbg",
  "install_url": "https://x64dbg.com/",
  "configure_hint": "安装后在 System → MCP 配置 x64dbg MCP 桥接，并确认健康检查通过。",
  "detection": [
    {"kind": "file", "paths": ["C:\\Program Files\\x64dbg\\release\\x64\\x64dbg.exe", "%LOCALAPPDATA%\\x64dbg\\release\\x64\\x64dbg.exe"]},
    {"kind": "mcp", "name": "x64dbg"}
  ],
  "tools_hint": "优先使用 mcp__x64dbg__* 工具；断点/寄存器/内存/继续/停止。"
}
```

状态枚举：

| 状态 | 含义 | UI 展示 |
| --- | --- | --- |
| `available` | 已安装且可用（MCP 健康/命令可执行） | 绿色，可被 LLM 使用 |
| `installed_unconfigured` | 二进制存在，但 MCP/配置未就绪 | 黄色，给配置步骤 |
| `not_installed` | 未检测到 | 灰色，给安装命令/链接 |
| `error` | 探测失败/健康检查失败 | 红色，给错误详情 |
| `disabled` | 用户手动禁用 | 灰色 |

### 7.3 探测

探测来源：

- `file`：展开环境变量，检查路径/通配符。
- `command`：带超时执行 `--version`/`-v`，解析版本。
- `registry`：读取卸载项/安装键。
- `mcp`：`mcp_servers` 配置 + `last_connect_ok` + `mcp_tools_cache` 工具数；健康检查失败标 `error`。
- `python_module`：`python -I -c "import pefile"` 等。
- `manual`：用户在 UI 手动标记（用于无法自动探测的授权工具）。

探测时机：

- 服务启动时异步探测（不阻塞启动）。
- UI 点击“重新探测”。
- `list_analysis_tools` 工具调用时按需探测（带缓存 TTL）。
- MCP 健康检查已有机制，复用。

### 7.4 Agent 可见性与提示词

新增工具 `list_analysis_tools`（planner/worker 可绑定），返回：

```json
{
  "available": [
    {"key": "ida-pro", "name": "IDA Pro 9.2", "category": "static", "capabilities": ["decompile", "xref", "imports"], "invoke": "mcp__plugin_ida-pro-mcp_idalib__*"},
    {"key": "wireshark", "name": "Wireshark 4.x", "category": "network", "capabilities": ["pcap_capture", "pcap_read"], "invoke": "pcap_* 工具"},
    {"key": "python-pefile", "name": "Python 3.14 + pefile", "category": "pe", "capabilities": ["pe_parse"]}
  ],
  "installed_unconfigured": [
    {"key": "x64dbg", "name": "x64dbg", "configure": "在 System → MCP 配置 x64dbg 桥接"}
  ],
  "not_installed": [
    {"key": "winafl", "name": "WinAFL", "required_for": ["fuzz"], "install": "源码构建 + DynamoRIO"}
  ],
  "required_missing": ["x64dbg"],
  "notes": "动态验证需要 x64dbg 或 cdb；缺失时不要派发 dynamic intent，先 ask_operator。"
}
```

同时在 planner/worker 的 system prompt 中注入紧凑块（每次运行/每轮刷新）：

```text
[Analysis tool availability — probed 2026-12-01 10:00]
AVAILABLE: IDA Pro 9.2 (MCP), Wireshark tshark/dumpcap, Python pefile.
INSTALLED BUT NOT CONFIGURED: x64dbg (MCP health failed).
NOT INSTALLED: WinAFL, Procmon, cdb.
RULES: Use only AVAILABLE capabilities. If the current stage requires a missing capability,
call ask_operator with the exact install/configure step and stop. Do not substitute or guess.
```

### 7.5 第一阶段工具目录（建议）

| key | 类别 | 用途 | 探测 | 安装/配置 |
| --- | --- | --- | --- | --- |
| `ida-pro` | static | 反编译、xref、函数/类型 | 文件 + MCP | 授权安装 IDA；配置 IDA MCP |
| `ida-pro-mcp` | static bridge | MCP 工具 | MCP 健康 + 工具数 | System → MCP；技能 `mcps:` 门控 |
| `x64dbg` | dynamic | 断点、寄存器、内存、dump | 文件 + MCP | `winget install x64dbg.x64dbg` + MCP 桥接 |
| `cdb` | dynamic fallback | 命令行调试 | 文件/命令 | Windows SDK Debugging Tools |
| `wireshark` | network | dumpcap/tshark 抓包与解析 | 文件 | `winget install WiresharkFoundation.Wireshark` |
| `python-pefile` | pe | PE 元数据/导入导出 | `python -I -c "import pefile"` | `pip install pefile` |
| `python-capstone` | disasm | 反汇编辅助 | `python -I -c "import capstone"` | `pip install capstone` |
| `procmon` | monitor | 文件/注册表/进程监控 | 文件 | `winget install Microsoft.Sysinternals.Suite` |
| `sysinternals` | triage | handle/sigcheck/autoruns | 文件 | 同上 |
| `winafl` | fuzz | 覆盖率 fuzz | 文件 | 源码构建 + DynamoRIO（stretch） |
| `ghidra` | static fallback | 反编译备选 | 文件 | 可选 |

> 具体包 ID 以 `winget search` 实测为准；目录应允许用户编辑。

### 7.6 MCP 与技能门控

- MCP 工具通过 `mcp_servers` 配置；健康状态写入 `last_connect_ok`/`mcp_tools_cache`。
- 技能 frontmatter `mcps:` 指定所需 MCP；技能加载时解锁对应工具（复用 ARTEX 现有 `unlockSkill` 机制）。
- 角色默认绑定：
  - `ics-static` → `ida-pro-mcp`（由 `ics-static-triage` 技能门控）。
  - `ics-dynamic` → `x64dbg`（由 `ics-dynamic-validation` 技能门控）。
  - `ics-recon` → 可选 `ida-pro-mcp`（由 `ics-surface-recon` 技能门控）。
- UI 的 Agent 页面继续管理可见性；新角色种子写入默认可见性。
- ICS host tools 通过 `hostTools` 注入运行时，同时要像 `seedOrchestrationTools` 一样在启动时 seed 到 `tools` 表并按角色绑定（否则 ToolResolve 不知道它们、UI 也看不到）。建议新增 `seedICSTools()`。

### 7.7 缺失能力的行为

1. Planner 看到 `required_missing`，不派发依赖该能力的 intent。
2. 如果已经派发，Worker 在需要该能力时调用 `ask_operator`：
   ```text
   当前任务需要 x64dbg 进行动态验证，但本机未配置。请在管理员 PowerShell 执行：
   winget install x64dbg.x64dbg
   安装后在 System → MCP 配置 x64dbg 并点击“重新探测”，然后回复“已完成”。
   ```
3. 用户回复后，探测刷新；planner 继续。
4. 手工兜底：若无调试器，worker 可使用 `ask_operator` 让用户手工执行 cdb/x64dbg 命令并粘贴输出；证据仍需 artifact。

### 7.8 UI

`System → Analysis Tools` 页面：

- 卡片/表格：名称、类别、状态、版本、路径、所需阶段、安装/配置指引。
- 按钮：重新探测、复制安装命令、打开下载页、手动标记（已安装/禁用）。
- 过滤：全部/可用/未配置/未安装/必需缺失。
- 顶部横幅：`required_missing` 提示（如“动态验证不可用：缺 x64dbg”）。
- 链接到 System → MCP 配置。

---

## 8. 数据模型与证据

### 8.1 迁移

新增 `db/migrations/0016_ics.sql`，并同步 `db/schema.sql`（保持 `CREATE ... IF NOT EXISTS` 幂等）。核心 DDL：

```sql
-- 任务类型（保留原网络路径）
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS task_kind TEXT NOT NULL DEFAULT 'network';
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_task_kind_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_task_kind_check CHECK (task_kind IN ('network','ics'));
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS workflow_stage TEXT NOT NULL DEFAULT '';

-- 目标软件
CREATE TABLE IF NOT EXISTS software_targets (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    product        TEXT NOT NULL,
    vendor         TEXT NOT NULL DEFAULT '',
    version        TEXT NOT NULL DEFAULT '',
    install_root   TEXT NOT NULL DEFAULT '',
    platform       TEXT NOT NULL DEFAULT 'windows',
    arch           TEXT NOT NULL DEFAULT '',
    signature_status TEXT NOT NULL DEFAULT '',
    confidence     REAL NOT NULL DEFAULT 0,
    resolution     JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, product, install_root)
);

-- 组件
CREATE TABLE IF NOT EXISTS software_components (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    target_id      BIGINT NOT NULL REFERENCES software_targets(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL DEFAULT 'other',
    role           TEXT NOT NULL DEFAULT '',
    name           TEXT NOT NULL,
    path           TEXT NOT NULL DEFAULT '',
    sha256         TEXT NOT NULL DEFAULT '',
    version        TEXT NOT NULL DEFAULT '',
    arch           TEXT NOT NULL DEFAULT '',
    service_name   TEXT NOT NULL DEFAULT '',
    process_name   TEXT NOT NULL DEFAULT '',
    account        TEXT NOT NULL DEFAULT '',
    ports          INTEGER[] NOT NULL DEFAULT '{}',
    protocols      TEXT[] NOT NULL DEFAULT '{}',
    status         TEXT NOT NULL DEFAULT 'untested',
    extra          JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, kind, path, sha256)
);

-- 入口点
CREATE TABLE IF NOT EXISTS software_entrypoints (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    component_id   BIGINT NOT NULL REFERENCES software_components(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    address        TEXT NOT NULL DEFAULT '',
    protocol       TEXT NOT NULL DEFAULT '',
    input_format   TEXT NOT NULL DEFAULT '',
    auth_required  BOOLEAN,
    trust_boundary TEXT NOT NULL DEFAULT '',
    sample_path    TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'open',
    extra          JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 假设
CREATE TABLE IF NOT EXISTS analysis_hypotheses (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT NOT NULL,
    node_id        BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    component_id   BIGINT REFERENCES software_components(id) ON DELETE SET NULL,
    entrypoint_id  BIGINT REFERENCES software_entrypoints(id) ON DELETE SET NULL,
    title          TEXT NOT NULL,
    vulnclass      TEXT NOT NULL DEFAULT '',
    cwe            TEXT NOT NULL DEFAULT '',
    function_name  TEXT NOT NULL DEFAULT '',
    function_rva   TEXT NOT NULL DEFAULT '',
    sink           TEXT NOT NULL DEFAULT '',
    source_path    TEXT NOT NULL DEFAULT '',
    precondition   TEXT NOT NULL DEFAULT '',
    impact_hypothesis TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'proposed',
    confidence     TEXT NOT NULL DEFAULT '',
    static_evidence TEXT NOT NULL DEFAULT '',
    dynamic_evidence TEXT NOT NULL DEFAULT '',
    proposed_test  TEXT NOT NULL DEFAULT '',
    extra          JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 证据
CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    hypothesis_id  BIGINT REFERENCES analysis_hypotheses(id) ON DELETE SET NULL,
    kind           TEXT NOT NULL,
    path           TEXT NOT NULL,
    sha256         TEXT NOT NULL,
    size           BIGINT NOT NULL DEFAULT 0,
    description    TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL DEFAULT '',
    verified       BOOLEAN NOT NULL DEFAULT false,
    verified_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 本地范围
CREATE TABLE IF NOT EXISTS task_local_scope (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    value          TEXT NOT NULL,
    source         TEXT NOT NULL DEFAULT 'resolver',
    reason         TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, kind, value)
);

-- 附件
CREATE TABLE IF NOT EXISTS task_attachments (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    path           TEXT NOT NULL,
    sha256         TEXT NOT NULL DEFAULT '',
    size           BIGINT NOT NULL DEFAULT 0,
    kind           TEXT NOT NULL DEFAULT 'other',
    description    TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, path)
);

-- 工具状态（目录在代码/配置）
CREATE TABLE IF NOT EXISTS analysis_tool_status (
    tool_key       TEXT PRIMARY KEY,
    status         TEXT NOT NULL DEFAULT 'unknown',
    version        TEXT NOT NULL DEFAULT '',
    path           TEXT NOT NULL DEFAULT '',
    detail         TEXT NOT NULL DEFAULT '',
    source         TEXT NOT NULL DEFAULT 'probe',
    last_probe_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- finding 扩展
ALTER TABLE findings ADD COLUMN IF NOT EXISTS component_id BIGINT REFERENCES software_components(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS hypothesis_id BIGINT REFERENCES analysis_hypotheses(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS proof_basis TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ics_consequence TEXT NOT NULL DEFAULT '';
```

索引（按 task_id、status、component_id、finding_node_id）按实际查询补。

### 8.2 Store 层

新增：

- `db/ics_targets.go`：targets/components/entrypoints 的 CRUD、按 task 查询、状态更新、去重。
- `db/ics_scope.go`：local scope 的写入/查询/匹配；路径规范化。
- `db/ics_attachments.go`：附件索引。
- `db/ics_hypotheses.go`：假设 CRUD、状态转移、按 status/component 查询。
- `db/ics_artifacts.go`：artifact 写入/校验/查询。
- `db/ics_tools.go`：tool status upsert/查询。
- `db/ics_workflow.go`：工作流态势聚合查询。

所有 store 遵循现有模式：`*DB`/`*ExplorationStore`、context、错误包装、PG 测试。

### 8.3 Finding 扩展

- `db.RecordFindingInput` 增加 `ComponentID`, `HypothesisID`, `ProofBasis`, `ICSConsequence`, `ArtifactIDs`。
- `RecordFindingTx` 写新列；artifact 关联可单独表 `finding_artifacts` 或在 `evidence_artifacts.finding_node_id` 上回填。
- `report_finding` 工具新增参数，并做 ICS 校验（见 §8.5）。
- artifact 与 finding 的关联：`attach_artifact` 可先挂到 `hypothesis_id`（动态阶段），`report_finding` 时通过 `artifact_ids` 把 `finding_node_id` 回填到这些 artifact；也允许直接挂到已存在的 finding 节点。`report_finding` 必须校验传入的 artifact 属于本任务且 `verified=true`（或由服务端现场校验）。
- `prove_goal`：ICS finding 的证明路径：
  - `proof_basis IN ('executed-lab','executed-live')`；
  - ≥1 个 `verified=true` 的 artifact 绑定到该 finding；
  - finding 未被标 false_positive/duplicate/ignored；
  - 若是 static-only，则只有显式“静态审计”goal 可以接受，且 goal 文本必须写明。

### 8.4 工作流态势查询

`workflow_status(task_id)` 返回：

```json
{
  "stage": "static",
  "target": {"product": "...", "version": "...", "install_root": "..."},
  "components": {"total": 8, "mapped": 6, "static_done": 2, "dynamic_done": 1, "untested": 2},
  "entrypoints": {"total": 14, "open": 9, "static_done": 3, "dynamic_done": 2},
  "hypotheses": {"total": 5, "proposed": 1, "static_supported": 3, "dynamic_confirmed": 1, "refuted": 0, "needs_info": 0},
  "findings": {"total": 1, "executed": 1, "static_only": 0},
  "artifacts": {"total": 4, "verified": 3},
  "blockers": [],
  "recommended_next": ["dynamic: hypothesis #12", "static: component #5"]
}
```

计算规则（第一阶段简化）：

- `stage`：
  - 无 target → `resolve`
  - 有组件但 mapped 不足 → `surface`
  - 有 open 入口点且无足够假设 → `static`
  - 有 `static_supported` 假设 → `dynamic`
  - 有 `dynamic_confirmed` 无影响 → `impact`
  - 有 finding 未复核/未报告 → `verify/report`
- `blockers`：必需工具缺失、样本缺失、等待用户、快照未确认。
- 该态势块注入 planner；UI 同样展示。

### 8.5 工具层硬门禁

| 工具 | 门禁 |
| --- | --- |
| `record_hypothesis` | 必须有 component、entrypoint（或理由）、静态证据、source→sink、precondition；否则拒绝 |
| `update_hypothesis` | 合法状态转移；`dynamic_confirmed` 必须有 verified artifact；`dynamic_refuted` 必须有证据 |
| `attach_artifact` | 路径在 scope/workdir 内；存在；大小上限；哈希；复制；kind 合法 |
| `verify_artifact` | 哈希/大小匹配；按 kind 做结构校验 |
| `report_finding`（ICS） | 必须有 component/hypothesis/proof_basis；executed 必须有 ≥1 verified artifact；static-only 标记并限制 goal |
| `prove_goal`（ICS） | executed finding + verified artifact + 非 false_positive；static-only 需 static goal |
| `target_process_control` | PID/路径在 scope；非目标拒绝；高风险动作审批 |
| `target_service_control` | 服务名在 scope；非目标拒绝；启停审批 |
| `pcap_*` | 接口/过滤器合法；非 loopback 需审批；文件写 workdir |
| `debug_*` | 目标路径/PID 在 scope；仅目标进程；记录审计 |

---

## 9. Windows 执行与安全护栏

### 9.0 部署决策（重要假设）

第一阶段假设 **平台与被分析的工控软件运行在同一台 Windows 分析虚拟机**，Agent 以管理员身份在该主机上执行。理由：

- 需求要求 Agent 能在主机上启停目标进程/服务、附加调试器、抓包；
- 当前 VM 没有 Docker/WSL，原生 Go 构建已实测可行；
- 同机部署让 host tool、文件 artifact、调试器附加的路径最短，第一阶段复杂度最低。

备选方案（第二阶段）：平台跑在 Linux/Docker，Windows 侧跑一个轻量 runner，通过 RPC/HTTPS 接收 host tool 调用，artifact 回传。当前设计把 host tool 集中在一个接口后（`agent/hosttools_*`），后续替换为远程 runner 不需要改数据模型和工作流。

> 无论哪种部署，Agent 都应与生产 OT 网络隔离；同机管理员身份意味着平台自身也必须被视为高权限组件。

### 9.1 原生部署

平台依赖：

1. PostgreSQL 16（`winget install PostgreSQL.PostgreSQL.16`），创建数据库/用户。
2. Go 1.26（构建）。
3. Node 24（仅构建前端；开发可用 dev server）。
4. 分析工具按需安装（§7.5）。

启动：

```powershell
$env:ARTEX_PG_DSN = "postgres://artex:<password>@127.0.0.1:5432/artex?sslmode=disable"
.\artex.exe -addr 127.0.0.1:8787 -data C:\artex-data -proxy "" -exec-uid -1
```

说明：

- `-proxy ""`：第一阶段默认关闭 HTTP MITM，避免干扰工控协议；需要分析 Web UI 时再开启。
- `-exec-uid -1`：Windows 不支持 Unix 权限下沉；显式关闭，避免误配。
- 以管理员运行：需要服务启停、进程调试、抓包。
- 数据目录 ACL 仅管理员；不要放在共享目录。
- 防火墙：只监听 `127.0.0.1`；禁止访问生产 OT 网段；如需本机回环协议测试，只放行 localhost。

### 9.2 PowerShell 安全底线

由于 Bash 工具在 Windows 下执行 PowerShell，且现有 Bash argv 解析器不适用，第一阶段增加：

1. **host tool 优先**：进程/服务/抓包/文件哈希/PE 读取都走 host tool，不鼓励裸命令。
2. **PowerShell 文本规则**（`intercept/powershell_guard.go`）：
   - 硬拒绝：`Format-Volume`、`Clear-Disk`、`Initialize-Disk`、`diskpart`、`bcdedit`、`vssadmin delete`、`wbadmin delete`、`Remove-Item` 指向系统目录、`reg delete HKLM\SYSTEM`、`Set-ExecutionPolicy`、`New-Service`、`schtasks /create|/delete`、`takeown`/`icacls` 指向 scope 外、`Stop-Process`/`taskkill` 非目标、`Stop-Service`/`sc stop` 非目标、`shutdown`/`Restart-Computer`、`netsh` 防火墙修改。
   - 路径检查：写/删/移动命令的路径 token 必须在 workdir/target/attachments 内。
   - 审批：目标服务启停、目标进程 kill、非 loopback 抓包、驱动加载。
3. **审计**：所有 host tool 调用、命令、审批、范围拒绝写入 activity/日志。
4. **不宣称沙箱**：这是纵深防御 + 审批，不是强隔离；安全边界是专用 VM + 快照 + 范围约束。

### 9.3 本地范围门禁

- 所有路径先 `filepath.Abs` + `filepath.Clean` + `EvalSymlinks`（Windows junction 同样处理）；必须位于某个 scope 根之下。
- 读取：install_root/data_dir/attachments/workdir 允许；其他只读系统路径默认拒绝。
- 写入：仅 workdir/evidence；目标目录写入必须显式审批。
- 进程：PID 对应路径必须在 scope；按名称操作时解析到具体路径再校验。
- 服务：服务名必须在 scope；ImagePath 必须在 scope。
- 网络：主动连接仅 localhost/目标监听地址；外部网络默认拒绝（抓包是被动，允许但需审批）。

### 9.4 动态测试安全流程

1. 用户安装目标软件并确认实验环境。
2. 用户创建/恢复 VM 快照（平台提示，不能代替）。
3. 平台在 dynamic 阶段开始时 `ask_operator` 确认快照已就绪。
4. 只对 scope 内服务/进程操作；每次启停记录。
5. 测试结束恢复服务原状态；保留 artifact；清理临时进程。
6. 发现崩溃后不自动重试破坏性输入；先保存 dump/日志，再决定是否复现。

### 9.5 审计与可追溯

- `activity`：resolver、intent、工具调用、artifact、finding、审批。
- `intercept` 历史：审批人、命令、理由、结果。
- `analysis_tool_status`：探测历史（可只保留最新 + 日志）。
- 报告附录：artifact 哈希、原始路径、环境、时间。

---

## 10. 开发工作分解（WBS）

> 估算为单个熟悉 Go/Windows 的工程师；agent 开发可按里程碑推进。  
> 原则：先打通垂直切片，再补 UI/边缘；每个里程碑都有可验收产物。

### M0 — 环境与基线（0.5–1 天）

| 任务 | 文件/产物 | 验收 |
| --- | --- | --- |
| 安装 PostgreSQL 16，创建 DB/用户 | `scripts/ics/setup-postgres.ps1`、`docs/ics/DEPLOY_WINDOWS.md` | `psql` 可连；`artex.exe` 启动；`/api/health` OK |
| 原生构建与运行脚本 | `scripts/ics/run.ps1` | UI 可登录；创建网络任务不回归 |
| 基线测试 | `go build ./cmd/artex`、`go test` 可运行部分 | 通过 |

### M1 — 目标接入 + Resolver + 软件清单（4–6 天）

| 任务 | 文件/产物 | 验收 |
| --- | --- | --- |
| 迁移与 store | `db/migrations/0016_ics.sql`、`db/ics_targets.go`、`db/ics_scope.go`、`db/ics_attachments.go` | PG 单测通过 |
| Host 只读发现工具 | `agent/hosttools_windows.go`、`agent/hosttools_other.go`、`agent/ics_target_tools.go` | 在 VM 上列出软件/服务/进程/端口/PE/哈希 |
| Resolver one-shot | `agent/resolver.go`、`agent/promptcatalog.go` | 对 ICSLab/CODESYS 产出 profile；歧义进 waiting_operator |
| 任务类型与启动流程 | `server/goals.go`、`server/manager.go`、`server/server.go`、`db/tasks.go` | 创建 ICS 任务 → resolver → goals → planner |
| API/UI 目标面板 | `server/ics_api.go`、`web/...` | 展示 target/components/entrypoints/scope/attachments；可编辑 |
| 本地范围基础校验 | `intercept/local_scope.go` 或 host tool 内 | 越界读取被拒绝 |

### M2 — 分析工具能力层（2–3 天）

| 任务 | 文件/产物 | 验收 |
| --- | --- | --- |
| 目录与探测 | `config/analysis_tools.json`、`agent/ics_toolcatalog.go` | 正确识别 IDA/Wireshark/Python；x64dbg 缺失/未配置 |
| 状态表与 API | `db/ics_tools.go`、`server/ics_api.go` | UI 展示/重测/手动标记 |
| LLM 可见性 | `list_analysis_tools`、prompt 注入 | planner/worker 看到可用/缺失清单 |
| 缺失交接 | `ask_operator` 集成 | 缺 x64dbg 时给出一条安装命令并暂停 |

### M3 — 工作流核心：角色/假设/证据/门禁（5–7 天）

| 任务 | 文件/产物 | 验收 |
| --- | --- | --- |
| 假设/证据/态势 store | `db/ics_hypotheses.go`、`db/ics_artifacts.go`、`db/ics_workflow.go` | PG 单测 |
| 分析工具 | `agent/ics_analysis.go`：`record_hypothesis`、`update_hypothesis`、`list_hypotheses`、`get_hypothesis`、`attach_artifact`、`verify_artifact`、`list_artifacts`、`workflow_status`、`list_software_components`、`list_entrypoints` | 门禁拒绝非法转移 |
| Intent schema 扩展 | `agent/tools.go` add_intent、overview | stage/agent/skill/component/hypothesis 可见 |
| 角色化 Worker | `agent/worker.go`、`server/engine.go` | 按 intent.agent 选择提示词/工具 |
| 角色种子与提示词 | `db/db.go`、`agent/promptcatalog.go`、`agent/toolcatalog.go` | `resolver/ics-planner/ics-recon/ics-static/ics-dynamic` 可见 |
| Skills | `skills/ics-*` | 技能可加载；MCP 解锁 |
| 测试 | `agent/ics_*_test.go`、`server/ics_api_test.go` | 脚本化 e2e 通过 |

### M4 — 静态分析链路（IDA）（2–3 天）

| 任务 | 文件/产物 | 验收 |
| --- | --- | --- |
| IDA MCP 配置/种子 | `docs/ics/TOOLS.md`、MCP 配置 | MCP 健康、工具可见 |
| `ida-workflows.md` | `skills/ics-static-triage/references/` | 给出具体调用序列 |
| PE/strings 工具完善 | `agent/hosttools_windows.go` | 导入/导出/版本/签名/字符串可用 |
| 靶标静态验证 | `testdata/icslab` | IDA 定位溢出汇点，写 hypothesis |

### M5 — 动态分析链路（调试器/抓包/进程服务）（4–6 天）

| 任务 | 文件/产物 | 验收 |
| --- | --- | --- |
| 进程/服务控制 | `agent/ics_exec_tools.go` | scope 外拒绝；目标启停可用 |
| 抓包 | `agent/ics_pcap_tools.go` | dumpcap 抓包、tshark 读取 |
| 调试器后端 | `agent/debug_x64dbg.go`、`agent/debug_cdb.go` 或纯 MCP/手工 | 至少一种可用；失败可交接 |
| 动态技能与安全流程 | `skills/ics-dynamic-validation` | 断点/寄存器/dump/复现 |
| Retester ICS | `agent/retester.go` 或提示词 tail | 独立复现 |
| 靶标动态验证 | `testdata/icslab` | 触发溢出，artifact 入库，finding 成立 |

### M6 — 报告/UI/端到端（3–4 天）

| 任务 | 文件/产物 | 验收 |
| --- | --- | --- |
| ICS 报告模板 | `agent/promptcatalog.go`/reporter | 报告含 artifact 附录 |
| 任务详情面板 | `web/...` | 组件/入口点/假设/artifact/workflow 可视 |
| 演示脚本 | `scripts/ics/demo.ps1` | 一键跑通靶标 |
| 文档 | `docs/ics/*.md` | 部署/工作流/工具/安全 |
| 全链路验收 | DoD §2.3 | 全满足 |

### M7 — Stretch（可选）

- WinAFL 目录/技能/harness 计划。
- CODESYS 知识包（组件、端口、文件格式、服务名）。
- 组件覆盖图/时间线。
- Linux 工具接口抽象。

### 关键路径

`M0 → M1 → M3 → M5 → M6`。M2 可与 M1 并行；M4 可与 M3 后半并行。建议先做“ICSLab 垂直切片”，不要先铺 UI。

---

## 11. 验收与演示

### 11.1 自建靶标 `testdata/icslab`

仅用于本机实验，明确标注“故意漏洞，不要联网/生产使用”。

组成：

```text
testdata/icslab/
  src/icslabd.c            # Windows 服务 + 控制台模式
  samples/valid.icsp       # 合法工程文件
  samples/crash.icsp       # 越界工程文件（PoC 基础）
  build.ps1                # 用 MSVC 构建（vswhere + vcvars64）
  install.ps1              # sc create ICSLab，安装到 C:\ICSLab
  uninstall.ps1
  README.md
```

建议漏洞：

| ID | 面 | 机制 | 预期 |
| --- | --- | --- | --- |
| V1 | TCP 9555 `IMPORT` | 4 字节长度 + 数据拷贝到 256 字节栈缓冲，无边界检查 | 栈溢出；`/GS-` 构建可观察返回地址；`/GS` 构建观察 cookie |
| V2 | TCP 9555 `DIAG <path>` | 未规范化路径，读取安装目录外文件 | 路径穿越/信息泄露 |
| V3 | 项目文件 `.icsp` | 16 位长度 + 拷贝到 1024 字节堆缓冲 | 堆溢出 |
| V4 | 命名管道 `\\.\pipe\icslab_admin` | 无认证的管理命令 | 本地权限/配置篡改 |
| V5 | 服务配置 | 非引号服务路径 + 可写目录 | 本地提权（静态即可） |

验收时至少动态确认 V1 和 V2；V3/V5 可作为静态假设或 stretch。

### 11.2 端到端演示脚本

1. `build.ps1` + `install.ps1`，确认服务运行、端口监听。
2. 启动平台（M0 脚本）。
3. 通过 UI/API 创建 ICS 任务：
   ```json
   {
     "task_kind": "ics",
     "target": {"software_name": "ICSLab", "install_path": "C:\\ICSLab", "attachments_dir": "C:\\ICSLab\\samples"},
     "goal": "找出并动态验证 ICSLab 中可被利用的内存破坏或信息泄露漏洞",
     "timeout_seconds": 3600
   }
   ```
4. 断言 resolver 产出：服务 `ICSLab`、进程 `icslabd.exe`、端口 9555、组件与入口点。
5. 运行分析（真实 LLM）。
6. 断言：
   - 至少 1 个 `dynamic_confirmed` hypothesis；
   - 至少 1 个 finding，`proof_basis=executed-lab`，带 verified artifact（dump/log/poc）；
   - 至少 1 个静态假设被证伪；
   - retester 通过；
   - 报告生成；
   - 越界动作被拒绝/审批。
7. `uninstall.ps1` 清理。

### 11.3 真实目标清单（CODESYS）

有条件时按以下检查表验证（不强制第一阶段完成）：

- [ ] resolver 找到 CODESYS Development System、Control Win 服务、网关服务、安装根。
- [ ] 端口映射：网关 1217、运行时 11740/11741、Web 8080/443、OPC UA 4840（以实际版本为准）。
- [ ] 项目/应用文件格式识别（`.project/.pro/.app`）。
- [ ] 静态：网关/运行时网络分发器、项目解析器、认证检查。
- [ ] 动态：仅在实验 VM；不连接真实 PLC；PoC 不写 PLC。
- [ ] 报告包含 ICS 后果与修复建议。

### 11.4 自动化测试

- `go test`：
  - host tools（Windows）：注册表/服务/进程/端口/PE/哈希的解析与错误处理。
  - scope guard：路径逃逸、junction、非目标进程/服务。
  - hypothesis 状态机与 artifact 校验。
  - report_finding/prove_goal ICS 门禁。
  - workflow status 聚合。
- 脚本化 LLM e2e：用现有 `scripted...Provider` 模式模拟 resolver/planner/worker 的工具调用序列，验证图写入与门禁；不依赖真实模型。
- 真实 LLM 演示：`scripts/ics/demo.ps1` + ICSLab。
- 前端：`npm run build`；关键页面 smoke。

---

## 12. 风险与应对

| 风险 | 影响 | 应对 |
| --- | --- | --- |
| Windows 原生兼容缺口（PowerShell、路径、权限） | 工具不可用/行为异常 | M0 先打基线；host tool 代替裸命令；PowerShell 守卫；保留 Linux 构建 |
| 管理员身份无隔离 | 误操作影响主机 | 专用 VM；范围门禁；审批；快照；只读 resolver |
| LLM 把静态当确认 | 假阳性/信任崩塌 | 硬门禁 + artifact + retester + 提示词；static-only 不得证明 confirmed goal |
| 调试器集成摩擦（x64dbg MCP） | 动态阶段卡住 | 后端抽象；cdb 兜底；手工 `ask_operator`；工具状态可见 |
| 目标解析歧义 | 分析错对象 | 候选评分 + waiting_operator + 用户确认 + 最小范围 |
| 工具探测误判 | LLM 用不了/乱用 | 多信号探测；MCP 健康；手动覆盖；UI 可纠正 |
| 大目录/大文件扫描慢 | 任务卡顿 | 有界遍历、忽略列表、哈希上限、后台执行 |
| 工控安全风险 | 影响真实设备 | 默认 lab-only；禁 PLC 写；网络隔离；审批；文档 |
| 上游合并冲突 | 维护成本 | 增量表/文件；task_kind 分流；少改核心 |
| 上下文膨胀 | 分析质量下降 | 复用 compaction；假设/证据落库；小摘要；技能按需加载 |

---

## 13. 第二阶段预告

- Linux 工控软件：ELF/`/proc`/systemd/gdb/strace/tcpdump 适配；`platform` 字段已预留。
- 大规模 fuzzing：WinAFL harness、corpus 管理、crash 去重、覆盖率反馈。
- 自动 exploit 辅助：缓解分析、可控原语、ROP 链建议（仅实验环境）。
- 协议深度：OPC UA/Modbus/私有协议解析与状态机测试。
- 补丁差分：版本对比、CVE 关联、修复验证。
- 多主机/远程 runner：平台与执行器分离，支持隔离分析机。
- 报告与知识库：ICS 漏洞模板、修复建议库、检测规则。

---

## 附录 A：新增/修改文件清单

**新增（建议）**

```text
docs/ics/PHASE1_DESIGN.md
docs/ics/DEPLOY_WINDOWS.md
docs/ics/WORKFLOW.md
docs/ics/TOOLS.md
docs/ics/SECURITY.md
config/analysis_tools.json
db/migrations/0016_ics.sql
db/ics_targets.go
db/ics_scope.go
db/ics_attachments.go
db/ics_hypotheses.go
db/ics_artifacts.go
db/ics_tools.go
db/ics_workflow.go
agent/resolver.go
agent/hosttools_windows.go
agent/hosttools_other.go
agent/ics_target_tools.go
agent/ics_analysis.go
agent/ics_toolcatalog.go
agent/ics_exec_tools.go
agent/ics_pcap_tools.go
agent/debug_x64dbg.go
agent/debug_cdb.go
agent/ics_prompts.go
intercept/local_scope.go
intercept/powershell_guard.go
server/ics_api.go
server/ics_resolver.go
skills/ics-surface-recon/...
skills/ics-static-triage/...
skills/ics-dynamic-validation/...
skills/ics-impact-assessment/...
skills/ics-network-protocol/...
testdata/icslab/...
scripts/ics/setup-postgres.ps1
scripts/ics/run.ps1
scripts/ics/demo.ps1
web/src/app/(main)/system/analysis-tools/page.tsx
web/src/app/(main)/function/tasks/...（ICS 面板）
web/src/components/ics-*.tsx
```

**修改（尽量小）**

```text
db/schema.sql                 # 新表 + finding 列
db/db.go                      # builtinAgents 增加角色
db/tasks.go                   # task_kind/workflow_stage
db/finding_traffic.go         # finding 扩展 + ICS 证明路径
agent/promptcatalog.go        # 新提示词种子
agent/toolcatalog.go          # 新工具/角色绑定
agent/worker.go               # agentKey/技能提示/ICS 提示词选择
agent/planner.go              # agentKey/工作流态势块
agent/tools.go                # add_intent schema、overview、report_finding、prove_goal
agent/retester.go             # ICS 复核 tail（或提示词）
server/goals.go               # resolver 插入
server/manager.go             # 任务选项
server/server.go              # 创建任务字段/路由
server/orchestration.go       # hostTools 增加 ICS 工具
server/assembly.go            # 角色可见性/技能/MCP 种子
server/engine.go              # 按 intent.agent 选择 worker
```

## 附录 B：第一阶段不做的事（防止范围膨胀）

- 不重写 planner/worker 引擎。
- 不把二进制塞进域名/IP 资产模型。
- 不让 LLM 自动安装工具或修改系统。
- 不把静态发现直接标成 confirmed。
- 不做完整 PowerShell AST 沙箱（只做保守守卫 + host tool 收敛）。
- 不做真实 PLC/生产网测试。
- 不追求一次覆盖所有 ICS 软件；先把 Windows + 一个靶标 + 一个真实目标跑通。

---

*本方案落地时，优先完成 M0/M1/M3/M5/M6 的垂直切片；M2/M4 可并行；UI 和 stretch 项在核心流程跑通后再补。*
