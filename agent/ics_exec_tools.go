package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Guarded process/service control. These are the only tools the ICS agents
// should use to start/stop the target; raw taskkill/sc commands in Bash are
// still possible but the workflow prompt and the PowerShell safety floor steer
// them here. Every action is checked against task_local_scope first.

func (t *ToolSet) ICSExecTools() []actool.CoreTool {
	return []actool.CoreTool{t.targetProcessControl(), t.targetServiceControl(), t.targetServiceStatus()}
}

func (t *ToolSet) scopeValues(kind string) []string {
	if t.ics == nil || t.taskID <= 0 {
		return nil
	}
	list, err := t.ics.ListLocalScope(t.taskID)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range list {
		if s.Kind == kind {
			out = append(out, s.Value)
		}
	}
	return out
}

func (t *ToolSet) processInScope(pid int64) (string, bool) {
	procs, err := hostListProcessesFn(context.Background())
	if err != nil {
		return "", false
	}
	var path, name string
	for _, p := range procs {
		if p.ProcessID == pid {
			path, name = p.ExecutablePath, p.Name
			break
		}
	}
	if path == "" && name == "" {
		return "", false
	}
	if path != "" {
		abs := path
		if err := t.assertLocalPath(abs, true); err == nil {
			return name, true
		}
	}
	for _, v := range t.scopeValues("process") {
		if strings.EqualFold(v, name) || strings.EqualFold(v, path) {
			return name, true
		}
	}
	for _, v := range t.scopeValues("install_root") {
		if isFilesystemRoot(v) {
			continue
		}
		if path != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(strings.TrimRight(v, `\`))+`\`) {
			return name, true
		}
	}
	return name, false
}

func (t *ToolSet) serviceInScope(name string) (bool, string) {
	services, err := hostListServicesFn(context.Background())
	if err != nil {
		return false, ""
	}
	for _, s := range services {
		if !strings.EqualFold(s.Name, name) {
			continue
		}
		for _, v := range t.scopeValues("service") {
			if strings.EqualFold(v, s.Name) || strings.EqualFold(v, s.DisplayName) {
				return true, s.PathName
			}
		}
		for _, v := range t.scopeValues("install_root") {
			if isFilesystemRoot(v) {
				continue
			}
			if s.PathName != "" && strings.HasPrefix(strings.ToLower(strings.Trim(s.PathName, `"`)), strings.ToLower(strings.TrimRight(v, `\`))+`\`) {
				return true, s.PathName
			}
		}
		return false, s.PathName
	}
	return false, ""
}

func (t *ToolSet) targetProcessControl() actool.CoreTool {
	return writeRawTool("target_process_control",
		"Start, stop or kill a process belonging to the analyzed target. The process path/name must be in task_local_scope (install root, component path or process scope); other processes are refused. Use this instead of raw taskkill/Start-Process.",
		obj(map[string]any{
			"action":  str("start|stop|kill|status"),
			"pid":     intp("target PID (stop/kill/status)"),
			"name":    str("process image name (alternative to pid for status)"),
			"path":    str("executable path (start)"),
			"args":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "start arguments"},
			"workdir": str("optional working directory (must be in scope)"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ics == nil || t.taskID <= 0 {
				return icsUnavailable()
			}
			var a struct {
				Action  string   `json:"action"`
				PID     int64    `json:"pid"`
				Name    string   `json:"name"`
				Path    string   `json:"path"`
				Args    []string `json:"args"`
				WorkDir string   `json:"workdir"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			switch strings.ToLower(a.Action) {
			case "start":
				if strings.TrimSpace(a.Path) == "" {
					return actool.Errorf("path is required to start a process"), nil
				}
				if err := t.assertLocalPath(a.Path, true); err != nil {
					return actool.Errorf("refused: " + err.Error()), nil
				}
				if a.WorkDir != "" {
					if err := t.assertLocalPath(a.WorkDir, true); err != nil {
						return actool.Errorf("refused working dir: " + err.Error()), nil
					}
				}
				cmd := exec.Command(a.Path, a.Args...)
				if a.WorkDir != "" {
					cmd.Dir = a.WorkDir
				}
				if err := cmd.Start(); err != nil {
					return actool.Errorf("start target process: " + err.Error()), nil
				}
				pid := int64(cmd.Process.Pid)
				_ = cmd.Process.Release()
				return jsonResult(map[string]any{"started": true, "pid": pid, "path": a.Path})
			case "stop", "kill":
				if a.PID <= 0 {
					return actool.Errorf("pid is required"), nil
				}
				name, ok := t.processInScope(a.PID)
				if !ok {
					return actool.Errorf(fmt.Sprintf("refused: PID %d is not a process of the target scope", a.PID)), nil
				}
				out, err := exec.Command("taskkill", "/PID", strconv.FormatInt(a.PID, 10), "/T", "/F").CombinedOutput()
				if err != nil {
					return actool.Errorf(fmt.Sprintf("stop %s (pid %d): %v: %s", name, a.PID, err, strings.TrimSpace(string(out)))), nil
				}
				return jsonResult(map[string]any{"stopped": true, "pid": a.PID, "name": name, "output": strings.TrimSpace(string(out))})
			case "status":
				procs, err := hostListProcessesFn(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var rows []hostProcess
				for _, p := range procs {
					if a.PID > 0 && p.ProcessID != a.PID {
						continue
					}
					if a.Name != "" && !strings.EqualFold(p.Name, a.Name) {
						continue
					}
					if a.PID > 0 || a.Name != "" {
						rows = append(rows, p)
					}
				}
				return jsonResult(map[string]any{"processes": rows})
			default:
				return actool.Errorf("action must be start|stop|kill|status"), nil
			}
		})
}

func (t *ToolSet) targetServiceControl() actool.CoreTool {
	return writeRawTool("target_service_control",
		"Start, stop or restart a Windows service belonging to the analyzed target. The service must be in task_local_scope (or its ImagePath under the install root); other services are refused. Requires an elevated process for start/stop.",
		obj(map[string]any{
			"action": str("start|stop|restart"),
			"name":   str("Windows service name"),
		}, "action", "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ics == nil || t.taskID <= 0 {
				return icsUnavailable()
			}
			var a struct {
				Action string `json:"action"`
				Name   string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Name) == "" {
				return actool.Errorf("service name is required"), nil
			}
			ok, image := t.serviceInScope(a.Name)
			if !ok {
				return actool.Errorf(fmt.Sprintf("refused: service %q is not in the target scope (image=%q)", a.Name, image)), nil
			}
			action := strings.ToLower(a.Action)
			if action != "start" && action != "stop" && action != "restart" {
				return actool.Errorf("action must be start|stop|restart"), nil
			}
			run := func(verb string) (string, error) {
				out, err := exec.Command("sc.exe", verb, a.Name).CombinedOutput()
				return strings.TrimSpace(string(out)), err
			}
			var logs []string
			if action == "restart" {
				out, err := run("stop")
				logs = append(logs, out)
				if err != nil {
					return actool.Errorf("stop service: " + err.Error() + ": " + out), nil
				}
				out, err = run("start")
				logs = append(logs, out)
				if err != nil {
					return actool.Errorf("start service: " + err.Error() + ": " + out), nil
				}
			} else {
				out, err := run(action)
				logs = append(logs, out)
				if err != nil {
					return actool.Errorf(action + " service: " + err.Error() + ": " + out), nil
				}
			}
			return jsonResult(map[string]any{"service": a.Name, "action": action, "image": image, "output": logs})
		})
}

func (t *ToolSet) targetServiceStatus() actool.CoreTool {
	return readTool("target_service_status",
		"Read the status of a target service (name must be in scope).",
		obj(map[string]any{"name": str("Windows service name")}, "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ics == nil || t.taskID <= 0 {
				return icsUnavailable()
			}
			var a struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(in, &a)
			ok, image := t.serviceInScope(a.Name)
			if !ok {
				return actool.Errorf(fmt.Sprintf("refused: service %q is not in the target scope (image=%q)", a.Name, image)), nil
			}
			out, err := exec.Command("sc.exe", "query", a.Name).CombinedOutput()
			if err != nil {
				return actool.Errorf("query service: " + err.Error() + ": " + strings.TrimSpace(string(out))), nil
			}
			return jsonResult(map[string]any{"service": a.Name, "image": image, "output": strings.TrimSpace(string(out))})
		})
}
