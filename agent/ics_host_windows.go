//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// Windows host discovery uses PowerShell for the parts where the Win32 API
// surface is broad (uninstall registry keys, CIM services/processes, network
// listeners, named pipes, Authenticode). Everything is read-only.

func init() {
	hostIsWindows = true
	hostListSoftwareFn = psSoftware
	hostListServicesFn = psServices
	hostListProcessesFn = psProcesses
	hostListListenersFn = psListeners
	hostListNamedPipesFn = psPipes
	hostFileVersionInfoFn = psFileVersionInfo
}

func runPS(ctx context.Context, script string) ([]byte, error) {
	preamble := `$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; `
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", preamble+script)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("powershell: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("powershell: %w", err)
	}
	out = bytes.TrimSpace(bytes.TrimPrefix(out, []byte{0xEF, 0xBB, 0xBF}))
	return out, nil
}

// psArray decodes a PowerShell ConvertTo-Json result that can be either an
// array or a single object (Windows PowerShell 5.1 drops the array wrapper for
// a one-element pipeline).
func psArray(data []byte, v any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		return json.Unmarshal(trimmed, v)
	}
	wrapped := append([]byte{'['}, trimmed...)
	wrapped = append(wrapped, ']')
	return json.Unmarshal(wrapped, v)
}

func psSoftware(ctx context.Context) ([]hostSoftware, error) {
	script := `
$paths = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
@(Get-ItemProperty $paths -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName } |
  Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation,UninstallString |
  Sort-Object DisplayName -Unique) | ConvertTo-Json -Depth 4 -Compress`
	out, err := runPS(ctx, script)
	if err != nil {
		return nil, err
	}
	var items []hostSoftware
	if err := psArray(out, &items); err != nil {
		return nil, fmt.Errorf("parse software json: %w", err)
	}
	return items, nil
}

func psServices(ctx context.Context) ([]hostService, error) {
	script := `
@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
  Select-Object Name,DisplayName,State,StartMode,PathName,StartName,ProcessId) |
  ConvertTo-Json -Depth 4 -Compress`
	out, err := runPS(ctx, script)
	if err != nil {
		return nil, err
	}
	var items []hostService
	if err := psArray(out, &items); err != nil {
		return nil, fmt.Errorf("parse services json: %w", err)
	}
	return items, nil
}

func psProcesses(ctx context.Context) ([]hostProcess, error) {
	script := `
@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
  Select-Object ProcessId,Name,ExecutablePath,CommandLine,ParentProcessId) |
  ConvertTo-Json -Depth 4 -Compress`
	out, err := runPS(ctx, script)
	if err != nil {
		return nil, err
	}
	var items []hostProcess
	if err := psArray(out, &items); err != nil {
		return nil, fmt.Errorf("parse processes json: %w", err)
	}
	return items, nil
}

func psListeners(ctx context.Context) ([]hostListener, error) {
	script := `
$tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
  Where-Object { $_.State -eq 'Listen' } |
  Select-Object @{n='Proto';e={'tcp'}},LocalAddress,LocalPort,OwningProcess)
$udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
  Select-Object @{n='Proto';e={'udp'}},LocalAddress,LocalPort,OwningProcess)
@($tcp + $udp) | ConvertTo-Json -Depth 4 -Compress`
	out, err := runPS(ctx, script)
	if err != nil {
		return nil, err
	}
	var items []hostListener
	if err := psArray(out, &items); err != nil {
		return nil, fmt.Errorf("parse listeners json: %w", err)
	}
	procs, _ := psProcesses(ctx)
	byPID := map[int64]hostProcess{}
	for _, p := range procs {
		byPID[p.ProcessID] = p
	}
	for i := range items {
		if p, ok := byPID[items[i].OwningProcess]; ok {
			items[i].ProcessName = p.Name
			items[i].Path = p.ExecutablePath
		}
	}
	return items, nil
}

func psPipes(ctx context.Context) ([]string, error) {
	script := `@(Get-ChildItem -LiteralPath '\\.\pipe\' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) | ConvertTo-Json -Compress`
	out, err := runPS(ctx, script)
	if err != nil {
		return nil, err
	}
	out = bytes.TrimSpace(out)
	if len(out) == 0 || string(out) == "null" {
		return nil, nil
	}
	var items []string
	if err := psArray(out, &items); err != nil {
		return nil, fmt.Errorf("parse pipes json: %w", err)
	}
	return items, nil
}

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func psFileVersionInfo(ctx context.Context, path string) (version, product, company, description, signature string, err error) {
	q := psQuote(path)
	script := fmt.Sprintf(`
$f = Get-Item -LiteralPath %s -ErrorAction Stop
$sig = Get-AuthenticodeSignature -LiteralPath %s -ErrorAction SilentlyContinue
[pscustomobject]@{
  Version = $f.VersionInfo.FileVersion
  Product = $f.VersionInfo.ProductVersion
  Company = $f.VersionInfo.CompanyName
  Description = $f.VersionInfo.FileDescription
  Signature = if ($sig) { $sig.Status.ToString() } else { '' }
} | ConvertTo-Json -Compress`, q, q)
	out, err := runPS(ctx, script)
	if err != nil {
		return "", "", "", "", "", err
	}
	var v struct {
		Version     string `json:"Version"`
		Product     string `json:"Product"`
		Company     string `json:"Company"`
		Description string `json:"Description"`
		Signature   string `json:"Signature"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &v); err != nil {
		return "", "", "", "", "", err
	}
	return strings.TrimSpace(v.Version), strings.TrimSpace(v.Product), strings.TrimSpace(v.Company),
		strings.TrimSpace(v.Description), strings.TrimSpace(v.Signature), nil
}

// processExists is a small helper used by the execution tools later.
func processExists(pid int64) bool {
	if pid <= 0 {
		return false
	}
	out, err := runPS(context.Background(), fmt.Sprintf(`if (Get-Process -Id %d -ErrorAction SilentlyContinue) { '1' } else { '0' }`, pid))
	return err == nil && strings.TrimSpace(string(out)) == "1"
}

var _ = strconv.Itoa
