package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The analysis-tool catalog is code-owned (installable, described by us) and
// the observed state is persisted in analysis_tool_status. The platform never
// installs anything: it tells the operator what is available, what is missing,
// and the exact command/link to fix it.
//
// Status values:
//   available               detected and usable
//   installed_unconfigured  binary present but its MCP/configuration is not ready
//   not_installed           not detected
//   error                   detected but unhealthy / probe failed
//   disabled                operator override

type AnalysisDetection struct {
	Kind        string   `json:"kind"` // file | command | mcp | python_module | manual
	Paths       []string `json:"paths,omitempty"`
	Command     []string `json:"command,omitempty"`
	VersionArg  string   `json:"version_arg,omitempty"`
	Regex       string   `json:"regex,omitempty"`
	MCPName     string   `json:"mcp_name,omitempty"`
	PyModule    string   `json:"py_module,omitempty"`
}

type AnalysisToolDef struct {
	Key          string              `json:"key"`
	Name         string              `json:"name"`
	Category     string              `json:"category"`
	Description  string              `json:"description"`
	Platform     string              `json:"platform"`
	RequiredFor  []string            `json:"required_for"`
	Risk         string              `json:"risk"`
	InstallHint  string              `json:"install_hint"`
	InstallURL   string              `json:"install_url"`
	ConfigureHint string             `json:"configure_hint"`
	ToolsHint    string              `json:"tools_hint"`
	// FallbackOK: the detected binary is usable without its MCP bridge (e.g.
	// x64dbg headless, cdb, tshark). Such a tool is "available" when the binary
	// exists even if no MCP server is configured.
	FallbackOK   bool                `json:"fallback_ok"`
	Detection    []AnalysisDetection `json:"detection"`
}

// DefaultAnalysisTools is the phase-1 catalog. Keys are stable: they are the
// primary key of analysis_tool_status and are referenced by prompts.
func DefaultAnalysisTools() []AnalysisToolDef {
	return []AnalysisToolDef{
		{
			Key: "ida-pro", Name: "IDA Pro", Category: "static", Platform: "windows",
			Description: "反编译、交叉引用、函数/类型分析；用于静态假设生成。",
			RequiredFor: []string{"static"}, Risk: "medium",
			InstallHint: "安装授权版 IDA Pro 9.x（本机默认路径：C:\\Program Files\\IDA Professional 9.2）",
			InstallURL:  "https://hex-rays.com/ida-pro/",
			ConfigureHint: "安装 IDA MCP 插件或在 System → MCP 配置 ida-pro-mcp；技能 ics-static-triage 会按需解锁其工具。",
			ToolsHint:    "使用 mcp__*ida* 工具：idb_open、survey_binary、imports、xrefs_to、decompile、trace_data_flow。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{
					`C:\Program Files\IDA Professional 9.2\ida.exe`,
					`C:\Program Files\IDA Professional 9.2\idat.exe`,
					`C:\Program Files\IDA*\ida.exe`,
					`C:\Program Files\IDA*\ida64.exe`,
				}},
			},
		},
		{
			Key: "ida-pro-mcp", Name: "IDA MCP bridge", Category: "static", Platform: "windows",
			Description: "把 IDA 的反编译/交叉引用能力暴露为 MCP 工具。",
			RequiredFor: []string{"static"}, Risk: "medium",
			InstallHint:  "在 IDA 中安装 ida-pro-mcp 插件，或在 System → MCP 添加 HTTP/stdio server。",
			InstallURL:   "https://github.com/mrexodia/ida-pro-mcp",
			ConfigureHint: "System → MCP → 新增 server（名称建议 ida-pro-mcp）→ 健康检查通过。",
			ToolsHint:    "技能 ics-static-triage 的 mcps: [ida-pro-mcp] 会在加载时解锁工具。",
			Detection: []AnalysisDetection{
				{Kind: "mcp", MCPName: "ida-pro-mcp"},
				{Kind: "mcp", MCPName: "ida"},
			},
		},
		{
			Key: "x64dbg", Name: "x64dbg", Category: "dynamic", Platform: "windows",
			Description: "用户态调试器：断点、寄存器、内存、崩溃分析。",
			RequiredFor: []string{"dynamic"}, Risk: "medium", FallbackOK: true,
			InstallHint:  "winget install x64dbg.x64dbg",
			InstallURL:   "https://x64dbg.com/",
			ConfigureHint: "安装后配置 x64dbg MCP 桥接（或使用 cdb 兜底），并在 System → MCP 确认健康检查通过。",
			ToolsHint:    "优先使用 mcp__x64dbg__*：launch/attach/bp/run/regs/mem/stack/dump/stop。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{
					`C:\Program Files\x64dbg\release\x64\x64dbg.exe`,
					`%LOCALAPPDATA%\x64dbg\release\x64\x64dbg.exe`,
					`%LOCALAPPDATA%\Microsoft\WinGet\Packages\x64dbg*\release\x64\x64dbg.exe`,
					`%LOCALAPPDATA%\Microsoft\WinGet\Packages\x64dbg*\release\x64\headless.exe`,
				}},
				{Kind: "mcp", MCPName: "x64dbg"},
			},
		},
		{
			Key: "cdb", Name: "cdb (Windows Debugger)", Category: "dynamic", Platform: "windows",
			Description: "命令行调试器兜底：脚本化断点、寄存器、栈、dump。",
			RequiredFor: []string{"dynamic"}, Risk: "medium",
			InstallHint:  "安装 Windows SDK Debugging Tools（或 WinDbg），确保 cdb.exe 在 PATH 或默认位置。",
			InstallURL:   "https://learn.microsoft.com/windows-hardware/drivers/debugger/",
			ConfigureHint: "无需 MCP；平台通过 debug_* 工具或 ask_operator 手工模式驱动。",
			ToolsHint:    "debug_start/debug_attach/debug_command/debug_dump/debug_stop。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`, `C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe`}},
				{Kind: "command", Command: []string{"cdb", "-version"}},
			},
		},
		{
			Key: "wireshark", Name: "Wireshark / tshark", Category: "network", Platform: "windows",
			Description: "抓包与协议解析（dumpcap 抓包，tshark 读取/过滤）。",
			RequiredFor: []string{"surface", "dynamic"}, Risk: "low",
			InstallHint:  "winget install WiresharkFoundation.Wireshark",
			InstallURL:   "https://www.wireshark.org/",
			ConfigureHint: "安装时勾选 Npcap；确保 tshark.exe/dumpcap.exe 可执行。",
			ToolsHint:    "pcap_start / pcap_stop / pcap_list / pcap_read / pcap_interfaces。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{`C:\Program Files\Wireshark\tshark.exe`, `C:\Program Files\Wireshark\dumpcap.exe`}},
				{Kind: "command", Command: []string{"tshark", "-v"}, VersionArg: "-v"},
			},
		},
		{
			Key: "python-pefile", Name: "Python + pefile", Category: "pe", Platform: "any",
			Description: "PE 解析、导入表/节/资源分析脚本。",
			RequiredFor: []string{"surface", "static"}, Risk: "low",
			InstallHint:  "pip install pefile",
			InstallURL:   "https://pypi.org/project/pefile/",
			ConfigureHint: "确保 python 在 PATH；pip install pefile capstone（可选）。",
			ToolsHint:    "host_pe_info 已内置基础 PE 解析；复杂分析可写 Python 脚本。",
			Detection: []AnalysisDetection{
				{Kind: "python_module", PyModule: "pefile", Command: []string{"python"}},
			},
		},
		{
			Key: "procmon", Name: "Process Monitor", Category: "monitor", Platform: "windows",
			Description: "文件/注册表/进程/网络监控，定位解析器读取和写入路径。",
			RequiredFor: []string{"dynamic"}, Risk: "low",
			InstallHint:  "winget install Microsoft.Sysinternals.Suite",
			InstallURL:   "https://learn.microsoft.com/sysinternals/downloads/procmon",
			ConfigureHint: "确保 Procmon.exe 可执行；平台通过 host tools/ask_operator 使用。",
			ToolsHint:    "用于辅助定位文件解析器和写盘行为；证据仍需 PoC + 调试器/日志。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{`C:\Program Files\SysinternalsSuite\Procmon.exe`, `C:\SysinternalsSuite\Procmon.exe`, `%USERPROFILE%\SysinternalsSuite\Procmon.exe`}},
			},
		},
		{
			Key: "sysinternals", Name: "Sysinternals (handle/sigcheck/autoruns)", Category: "triage", Platform: "windows",
			Description: "句柄、签名、启动项快速排查。",
			RequiredFor: nil, Risk: "low",
			InstallHint:  "winget install Microsoft.Sysinternals.Suite",
			InstallURL:   "https://learn.microsoft.com/sysinternals/",
			ConfigureHint: "确保 handle.exe/sigcheck.exe/autorunsc.exe 可用。",
			ToolsHint:    "辅助 recon；不作为 finding 的唯一证据。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{`C:\Program Files\SysinternalsSuite\handle.exe`, `C:\SysinternalsSuite\handle.exe`, `%USERPROFILE%\SysinternalsSuite\handle.exe`}},
			},
		},
		{
			Key: "winafl", Name: "WinAFL", Category: "fuzz", Platform: "windows",
			Description: "覆盖率引导 fuzzing（阶段一 stretch）。",
			RequiredFor: []string{"fuzz"}, Risk: "high",
			InstallHint:  "源码构建 WinAFL + DynamoRIO；需要 Visual Studio 与 Windows SDK。",
			InstallURL:   "https://github.com/googleprojectzero/winafl",
			ConfigureHint: "构建 afl-fuzz.exe 与 winafl.dll，确保在 PATH；fuzz harness 需单独编写。",
			ToolsHint:    "阶段一仅做能力探测与 fuzz 计划；不允许用 fuzz 替代动态验证证据。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{`C:\winafl\bin\afl-fuzz.exe`, `%USERPROFILE%\winafl\bin\afl-fuzz.exe`, `C:\tools\winafl\bin\afl-fuzz.exe`}},
				{Kind: "command", Command: []string{"afl-fuzz.exe", "-h"}},
			},
		},
		{
			Key: "ghidra", Name: "Ghidra", Category: "static", Platform: "any",
			Description: "IDA 不可用时的反编译备选。",
			RequiredFor: nil, Risk: "low",
			InstallHint:  "下载并解压 Ghidra；配置 headless analyzer。",
			InstallURL:   "https://ghidra-sre.org/",
			ConfigureHint: "可选；阶段一优先 IDA。",
			ToolsHint:    "可选。",
			Detection: []AnalysisDetection{
				{Kind: "file", Paths: []string{`C:\ghidra*\ghidraRun.bat`, `C:\Program Files\ghidra*\ghidraRun.bat`}},
			},
		},
	}
}

// ProbeAnalysisTools inspects the host and MCP configuration, upserts the
// observed state, and returns it. It is safe to call on demand (UI refresh).
var analysisProbeMu sync.Mutex

func ProbeAnalysisTools(ctx context.Context, d *db.DB) ([]*db.AnalysisToolStatus, error) {
	if d == nil {
		return nil, fmt.Errorf("database is unavailable")
	}
	// UI recheck, agent calls and the startup probe can overlap; serialize them so
	// a slow command probe cannot race the status writes.
	analysisProbeMu.Lock()
	defer analysisProbeMu.Unlock()
	ics := d.ICS()
	mcps, _ := d.ListMCP()
	mcpByName := map[string]*db.MCPServer{}
	for _, m := range mcps {
		mcpByName[strings.ToLower(m.Name)] = m
	}
	var out []*db.AnalysisToolStatus
	for _, def := range DefaultAnalysisTools() {
		if def.Platform == "windows" && runtime.GOOS != "windows" {
			continue
		}
		st := probeOne(ctx, def, mcpByName)
		if err := ics.UpsertToolStatus(st); err != nil {
			return nil, err
		}
		stCopy := st
		out = append(out, &stCopy)
	}
	return out, nil
}

func probeOne(ctx context.Context, def AnalysisToolDef, mcpByName map[string]*db.MCPServer) db.AnalysisToolStatus {
	st := db.AnalysisToolStatus{ToolKey: def.Key, Status: "not_installed"}
	var installedPath, version string
	var mcpRequired, mcpOK, mcpConfigured bool
	for _, det := range def.Detection {
		switch det.Kind {
		case "file":
			for _, p := range det.Paths {
				p = expandEnvPath(p)
				if matches, _ := filepath.Glob(p); len(matches) > 0 {
					installedPath = matches[0]
					version = guessVersionFromPath(installedPath)
					break
				}
				if _, err := os.Stat(p); err == nil {
					installedPath = p
					version = guessVersionFromPath(p)
					break
				}
			}
		case "command":
			if len(det.Command) == 0 {
				continue
			}
			if p, err := exec.LookPath(det.Command[0]); err == nil {
				if installedPath == "" {
					installedPath = p
				}
				if v := probeCommandVersion(ctx, det.Command); v != "" {
					version = v
				}
			}
		case "mcp":
			mcpRequired = true
			name := strings.ToLower(det.MCPName)
			if m, ok := mcpByName[name]; ok {
				mcpConfigured = true
				if m.Enabled && m.LastConnectOK != nil && *m.LastConnectOK {
					mcpOK = true
				}
			}
		case "python_module":
			py := "python"
			if len(det.Command) > 0 {
				py = det.Command[0]
			}
			if p, err := exec.LookPath(py); err == nil {
				if installedPath == "" {
					installedPath = p
				}
				if v := probePythonModule(ctx, p, det.PyModule); v != "" {
					version = det.PyModule + " " + v
				}
			}
		}
	}
	switch {
	case installedPath == "" && mcpRequired && !mcpConfigured:
		st.Status = "not_installed"
		st.Detail = "not detected; install it and configure the MCP bridge"
	case installedPath == "" && mcpRequired && mcpConfigured && !mcpOK:
		st.Status = "installed_unconfigured"
		st.Detail = "MCP server configured but unhealthy; check System → MCP and recheck"
	case mcpRequired && !mcpOK && installedPath != "":
		if def.FallbackOK {
			st.Status = "available"
			st.Detail = "binary detected; using the CLI/headless backend (MCP bridge optional)"
		} else {
			st.Status = "installed_unconfigured"
			st.Detail = "binary detected but the MCP bridge is not healthy/configured"
		}
	case installedPath != "" || mcpOK:
		st.Status = "available"
		if mcpRequired && mcpOK {
			st.Detail = "MCP bridge healthy"
		} else if mcpRequired {
			st.Detail = "binary detected; MCP bridge not configured (use the CLI/host-tool fallback if available)"
		}
	default:
		st.Status = "not_installed"
		st.Detail = "not detected"
	}
	st.Path = installedPath
	st.Version = version
	st.Source = "probe"
	return st
}

func expandEnvPath(p string) string {
	if strings.HasPrefix(p, "%") {
		if i := strings.Index(p[1:], "%"); i >= 0 {
			key := p[1 : i+1]
			p = os.Getenv(key) + p[i+2:]
		}
	}
	return os.ExpandEnv(p)
}

func guessVersionFromPath(p string) string {
	base := filepath.Base(filepath.Dir(p))
	if base == "." || base == "" {
		return ""
	}
	// Prefer a version-looking directory segment (e.g. "IDA Professional 9.2").
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '\\' || r == '/' }) {
		if strings.ContainsAny(part, "0123456789") && (strings.Contains(part, ".") || strings.Contains(strings.ToLower(part), "v")) {
			return part
		}
	}
	return ""
}

func probeCommandVersion(ctx context.Context, command []string) string {
	if len(command) == 0 {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, command[0], command[1:]...)
	out, _ := cmd.CombinedOutput()
	line := strings.TrimSpace(string(out))
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	if len(line) > 160 {
		line = line[:160]
	}
	return line
}

func probePythonModule(ctx context.Context, python, module string) string {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, python, "-I", "-c", fmt.Sprintf("import %s; print(getattr(%s,'__version__','present'))", module, module))
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// AnalysisToolsTool returns the list_analysis_tools agent tool.
func (t *ToolSet) AnalysisToolsTool() actool.CoreTool {
	return readTool("list_analysis_tools",
		"Return the analysis capabilities available on this host: available, installed-but-unconfigured, and not installed. Use only available capabilities; if a required capability is missing, call ask_operator with the exact install/configure step and stop.",
		obj(map[string]any{"recheck": map[string]any{"type": "boolean", "description": "run a fresh probe instead of reading the cached status"}}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ics == nil {
				return icsUnavailable()
			}
			var a struct {
				Recheck bool `json:"recheck"`
			}
			_ = json.Unmarshal(in, &a)
			var statuses []*db.AnalysisToolStatus
			var err error
			if a.Recheck {
				statuses, err = ProbeAnalysisTools(ctx, t.ics.DB())
			} else {
				statuses, err = t.ics.ListToolStatus()
				// A stale cache is worse than a slow probe: a tool installed after
				// the last probe must become visible without a manual recheck.
				stale := len(statuses) == 0
				if !stale {
					newest := statuses[0].LastProbeAt
					for _, st := range statuses {
						if st.LastProbeAt.After(newest) {
							newest = st.LastProbeAt
						}
					}
					stale = time.Since(newest) > 10*time.Minute
				}
				if err == nil && stale {
					statuses, err = ProbeAnalysisTools(ctx, t.ics.DB())
				}
			}
			if err != nil {
				return actool.Errorf("probe analysis tools: " + err.Error()), nil
			}
			defs := map[string]AnalysisToolDef{}
			for _, d := range DefaultAnalysisTools() {
				defs[d.Key] = d
			}
			available := []map[string]any{}
			unconfigured := []map[string]any{}
			missing := []map[string]any{}
			var missingRequired []string
			for _, st := range statuses {
				d := defs[st.ToolKey]
				row := map[string]any{"key": st.ToolKey, "name": d.Name, "category": d.Category,
					"status": st.Status, "version": st.Version, "path": st.Path, "detail": st.Detail,
					"required_for": d.RequiredFor, "install_hint": d.InstallHint, "install_url": d.InstallURL,
					"configure_hint": d.ConfigureHint, "tools_hint": d.ToolsHint}
				switch st.Status {
				case "available":
					available = append(available, row)
				case "installed_unconfigured", "error":
					unconfigured = append(unconfigured, row)
					for _, stage := range d.RequiredFor {
						if stage == "dynamic" || stage == "static" {
							missingRequired = append(missingRequired, d.Key)
						}
					}
				default:
					missing = append(missing, row)
					for _, stage := range d.RequiredFor {
						if stage == "dynamic" || stage == "static" {
							missingRequired = append(missingRequired, d.Key)
						}
					}
				}
			}
			sort.Strings(missingRequired)
			return jsonResult(map[string]any{
				"available": available, "installed_unconfigured": unconfigured,
				"not_installed": missing, "required_missing": dedupeStrings(missingRequired),
				"notes": "Use only available capabilities. If the current stage requires a missing capability, call ask_operator with the exact install/configure step and stop; do not substitute or guess.",
			})
		})
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
