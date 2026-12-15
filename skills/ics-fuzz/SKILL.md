---
name: ics-fuzz
description: "在 Windows 工控软件上用覆盖率/协议 fuzzing 打开静态分析难以证明的突破口：选点、建 harness、准备语料、限时运行、崩溃去重与分诊，并把崩溃转成可验证的漏洞线索。"
---

# ICS 模糊测试（fuzz）工作法

Fuzzing 是**发现手段**，不是确认手段。一个崩溃只是线索：还需要静态分析定位根因，动态验证确认可控性和影响，才能成为 executed finding。

## 何时值得 fuzz（由 planner 决策，不强制）

优先选择：
- 代码逻辑不清、符号被剥离、控制流巨大（分发器/状态机）的解析器
- 已有合法样本/工程文件/协议报文，可以快速构造语料
- 静态分析能定位解析入口但无法证明长度/边界/可达性
- 网络协议服务：可以写最小客户端驱动，或直接 fuzz 报文
- 有明显文件解析面（.project/.app/.xml/.lic/.pkg 等）

不要为了“多一种方法”而对逻辑清晰的函数 fuzz；静态几分钟能回答的问题不值得几小时。

## 资源纪律

- fuzz 意图应标 `resource_class=heavy`、`est_minutes` 真实估计（如 60–240）。
- 同一任务同时只允许一个重 fuzz 任务（引擎有 heavy 上限）。不要发布多个并行 fuzz 意图抢占全部 worker。
- 先跑**限时首轮**（10–30 分钟或固定 iterations），记录 campaign 进度，再决定是否延长。
- 每次 fuzz 结束后恢复目标进程/服务到原状态。

## 选点与准备

1. 从 `list_software_components` / `list_functions` / `list_entrypoints` 选目标；优先已标 `fuzz_target` 的函数或有样本的解析入口。
2. 确认目标可安全重启：本地 lab、目标进程/服务在 scope 内、崩溃不会影响生产 PLC。
3. 准备：
   - **文件解析**：harness 直接调用解析函数，或用一个最小驱动程序把输入文件喂给目标。
   - **网络协议**：写 Python 客户端/报文构造器；可以先 fuzz 长度字段、命令字段、嵌套 TLV。
   - **语料**：从附件/安装目录/示例工程收集合法样本，放到 `corpus/`；至少 1 个有效样本。
4. 记录 campaign：`record_fuzz_campaign(name, component_id, function_id, target_path, harness_path, corpus_dir, run_args, status="running")`。

## 工具选择（以 `list_analysis_tools` 为准）

- **WinAFL**（Windows 首选）：`afl-fuzz.exe -i corpus -o out -t timeout -- target.exe @@`；无源码时用 DynamoRIO `-dr` 或 persistent mode。
- **AFL++**：有 WSL/兼容环境时可用。
- **libFuzzer**：目标有可用 harness 且能编译时。
- **自定义 Python 变异器**：协议/文件格式简单、时间有限时的兜底；不是覆盖率引导，但可以快速验证边界假设。
- 缺工具时不要猜命令：`ask_operator` 给出确切安装步骤后停止。

## 运行与监控

- 用 Bash 后台运行，输出重定向到任务工作目录（不要写 /tmp 或系统目录）。
- 记录：启动命令、PID、语料数、执行速度、崩溃数、日志路径。
- 周期性 `record_fuzz_campaign(..., status="running", crashes=N, detail="exec/s, corpus, last crash")`，让 planner 看到进展。
- 到达时间/预算上限时停止（kill 进程、保存 out 目录），状态改 `stopped`/`done`。

## 崩溃处理

1. 去重：同一栈/同一异常地址的崩溃合并。
2. 最小化输入（afl-tmin / 手工裁剪）。
3. 复现：在干净进程重复 ≥2 次，记录异常码、故障地址、模块/RVA、栈。
4. 记录：
   - `record_fuzz_crash(component_id, function_id, title, crash_type, artifact_path=崩溃输入, stack, reproduce)`
   - 该工具会创建 fuzz-origin hypothesis 并附加/验证崩溃输入工件。
5. 分诊：
   - 静态：定位根因、可控性、可达性（`record_hypothesis` / `upsert_function`）。
   - 动态：复现并测量影响（`update_hypothesis` → `report_finding`，`proof_basis=executed-lab`）。
6. 不要把“崩溃”直接写成 RCE 或高危结论；写清观测到的事实。

## 安全底线

- 只 fuzz 目标组件/进程；不碰非目标服务、PLC、生产网络。
- 不持久化、不安装驱动/服务，除非操作员明确批准。
- 崩溃 dump / 输入可能含敏感数据：只存本机任务 evidence 目录，不上传。
