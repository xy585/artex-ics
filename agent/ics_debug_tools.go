package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Minimal x64dbg headless integration. x64dbg ships headless.exe with -cf
// (script file), -pid (attach) and a target/args form. We use it as the
// debugger backend when no x64dbg MCP bridge is configured: the dynamic worker
// writes a .x64dbg script (bp/run/log/regs/mem/savedata), optionally starts a
// trigger process, and gets the debugger log back as an artifact.
//
// This intentionally does not try to be a general debugger API. It gives the
// workflow a working, reproducible dynamic path on a plain Windows VM.

func (t *ToolSet) ICSDebugTools() []actool.CoreTool {
	return []actool.CoreTool{t.debugRun(), t.debugAttach(), t.debugFindHeadless()}
}

func findX64dbgHeadless() string {
	if v := strings.TrimSpace(os.Getenv("X64DBG_HEADLESS")); v != "" {
		if _, err := os.Stat(v); err == nil {
			return v
		}
	}
	var candidates []string
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		candidates = append(candidates,
			filepath.Join(la, "Microsoft", "WinGet", "Packages"),
		)
	}
	for _, base := range candidates {
		matches, _ := filepath.Glob(filepath.Join(base, "x64dbg*", "release", "x64", "headless.exe"))
		if len(matches) > 0 {
			return matches[0]
		}
	}
	for _, p := range []string{
		`C:\Program Files\x64dbg\release\x64\headless.exe`,
		`C:\Program Files (x86)\x64dbg\release\x64\headless.exe`,
		`C:\x64dbg\release\x64\headless.exe`,
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("headless.exe"); err == nil {
		return p
	}
	return ""
}

func (t *ToolSet) debugFindHeadless() actool.CoreTool {
	return readTool("debug_find_headless",
		"Locate x64dbg headless.exe on this host (read-only).",
		obj(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			p := findX64dbgHeadless()
			if p == "" {
				return jsonResult(map[string]any{"found": false, "hint": "install x64dbg (winget install x64dbg.x64dbg) or set X64DBG_HEADLESS"})
			}
			return jsonResult(map[string]any{"found": true, "path": p})
		})
}

func (t *ToolSet) debugRun() actool.CoreTool {
	return writeRawTool("debug_run",
		"Launch a target under x64dbg headless and run a debugger script. Use for dynamic validation: the script sets breakpoints (bp), runs (run), logs registers/memory (regs/mem/savedata) and can dump a buffer. Optionally start a trigger command (e.g. a Python PoC client) after a delay so the target is ready. Returns the debugger log path; attach it as a debugger_log artifact.",
		obj(map[string]any{
			"exe":              str("absolute target executable path"),
			"args":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "target arguments"},
			"script":           str("x64dbg script contents (commands, one per line)"),
			"script_path":      str("optional existing script file; overrides script"),
			"trigger":          str("optional shell command to start after trigger_delay_ms (e.g. a Python PoC client)"),
			"trigger_delay_ms": intp("delay before starting the trigger (default 5000; the debuggee must pass its entry breakpoint and start its listener first)"),
			"timeout_sec":      intp("debugger wall-clock timeout (default 120, max 600)"),
			"working_dir":      str("optional target working directory"),
		}, "exe"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Exe            string   `json:"exe"`
				Args           []string `json:"args"`
				Script         string   `json:"script"`
				ScriptPath     string   `json:"script_path"`
				Trigger        string   `json:"trigger"`
				TriggerDelayMS int      `json:"trigger_delay_ms"`
				TimeoutSec     int      `json:"timeout_sec"`
				WorkingDir     string   `json:"working_dir"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return t.runDebugger(ctx, a.Exe, a.Args, a.Script, a.ScriptPath, a.Trigger, a.TriggerDelayMS, a.TimeoutSec, a.WorkingDir, 0)
		})
}

func (t *ToolSet) debugAttach() actool.CoreTool {
	return writeRawTool("debug_attach",
		"Attach x64dbg headless to a running target PID and run a debugger script. Same script model as debug_run. Returns the debugger log path.",
		obj(map[string]any{
			"pid":              intp("target process id"),
			"script":           str("x64dbg script contents"),
			"script_path":      str("optional existing script file"),
			"trigger":          str("optional trigger command to start after trigger_delay_ms"),
			"trigger_delay_ms": intp("delay before starting the trigger (default 5000; the debuggee must pass its entry breakpoint and start its listener first)"),
			"timeout_sec":      intp("debugger wall-clock timeout (default 120, max 600)"),
		}, "pid"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				PID            int64  `json:"pid"`
				Script         string `json:"script"`
				ScriptPath     string `json:"script_path"`
				Trigger        string `json:"trigger"`
				TriggerDelayMS int    `json:"trigger_delay_ms"`
				TimeoutSec     int    `json:"timeout_sec"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.PID <= 0 {
				return actool.Errorf("pid is required"), nil
			}
			return t.runDebugger(ctx, "", nil, a.Script, a.ScriptPath, a.Trigger, a.TriggerDelayMS, a.TimeoutSec, "", a.PID)
		})
}

func (t *ToolSet) runDebugger(ctx context.Context, exe string, args []string, script, scriptPath, trigger string, triggerDelayMS, timeoutSec int, workDir string, pid int64) (actool.Result, error) {
	headless := findX64dbgHeadless()
	if headless == "" {
		return actool.Errorf("x64dbg headless.exe not found; install x64dbg (winget install x64dbg.x64dbg) or call ask_operator"), nil
	}
	if t.workBase == "" {
		return actool.Errorf("debugger work dir is unavailable"), nil
	}
	if pid <= 0 {
		if strings.TrimSpace(exe) == "" {
			return actool.Errorf("exe is required when pid is not set"), nil
		}
		if err := t.assertLocalPath(exe, true); err != nil {
			return actool.Errorf("debug target is outside the task's local scope: " + err.Error()), nil
		}
	}
	if workDir != "" {
		if err := t.assertLocalPath(workDir, true); err != nil {
			return actool.Errorf("debug working_dir is outside the task's local scope: " + err.Error()), nil
		}
	}
	dir := filepath.Join(t.workBase, "ics", fmt.Sprintf("task-%d", t.taskID), "debug")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return actool.Errorf("create debug dir: " + err.Error()), nil
	}
	// {outdir} lets the worker write dumps into the task's debug directory without
	// hardcoding a path; expand it before the script is written.
	script = strings.ReplaceAll(script, "{outdir}", dir)
	stamp := time.Now().Format("20060102-150405-000")
	if scriptPath == "" {
		if strings.TrimSpace(script) == "" {
			return actool.Errorf("script or script_path is required"), nil
		}
		scriptPath = filepath.Join(dir, "script-"+stamp+".x64dbg")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			return actool.Errorf("write script: " + err.Error()), nil
		}
	}
	if timeoutSec <= 0 {
		timeoutSec = 120
	}
	if timeoutSec > 600 {
		timeoutSec = 600
	}
	if triggerDelayMS <= 0 {
		triggerDelayMS = 5000
	}
	logPath := filepath.Join(dir, "debug-"+stamp+".log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return actool.Errorf("create log: " + err.Error()), nil
	}
	defer logFile.Close()

	// Start the trigger in the background after a short delay so the target has
	// reached its listener/input loop before the PoC is sent.
	var triggerCmd *exec.Cmd
	if strings.TrimSpace(trigger) != "" {
		ps := fmt.Sprintf("Start-Sleep -Milliseconds %d; %s", triggerDelayMS, trigger)
		triggerCmd = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
		triggerCmd.Stdout = logFile
		triggerCmd.Stderr = logFile
		if err := triggerCmd.Start(); err != nil {
			return actool.Errorf("start trigger: " + err.Error()), nil
		}
	}

	cctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	// x64dbg persists breakpoints/settings in its user directory. A stale
	// breakpoint from an earlier run (e.g. at a sink address) otherwise fires
	// before the script's own log/savedata lines and aborts the script. Give each
	// run an isolated user dir.
	userDir := filepath.Join(dir, "x64user-"+stamp)
	if err := os.MkdirAll(userDir, 0o755); err != nil {
		return actool.Errorf("create x64dbg user dir: " + err.Error()), nil
	}
	var cmd *exec.Cmd
	if pid > 0 {
		cmd = exec.CommandContext(cctx, headless, "-userdir", userDir, "-pid", fmt.Sprintf("%d", pid), "-cf", scriptPath)
	} else {
		if strings.TrimSpace(exe) == "" {
			return actool.Errorf("exe is required when pid is not set"), nil
		}
		argv := []string{"-userdir", userDir, "-cf", scriptPath, exe}
		if len(args) > 0 {
			argv = append(argv, "--")
			argv = append(argv, args...)
		}
		cmd = exec.CommandContext(cctx, headless, argv...)
	}
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	err = cmd.Run()
	timedOut := cctx.Err() == context.DeadlineExceeded
	if triggerCmd != nil {
		_ = triggerCmd.Wait()
	}
	logData, _ := os.ReadFile(logPath)
	tail := string(logData)
	if len(tail) > 6000 {
		tail = tail[len(tail)-6000:]
	}
	out := map[string]any{
		"headless": headless, "script_path": scriptPath, "log_path": logPath,
		"timed_out": timedOut, "output_tail": tail,
	}
	if err != nil && !timedOut {
		out["error"] = err.Error()
	}
	return jsonResult(out)
}
