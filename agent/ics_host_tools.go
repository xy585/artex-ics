package agent

import (
	"context"
	"debug/pe"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// This file defines the read-only host discovery tools the resolver (and the
// recon worker) use to turn "software X is installed" into a concrete,
// auditable inventory. The platform-specific implementation lives in
// ics_host_windows.go; other platforms return a clear "unsupported" error.
//
// Every tool here is read-only. Anything that starts/stops a process or writes
// a file is deliberately NOT in this file.

type hostSoftware struct {
	DisplayName     string `json:"DisplayName"`
	DisplayVersion  string `json:"DisplayVersion"`
	Publisher       string `json:"Publisher"`
	InstallLocation string `json:"InstallLocation"`
	UninstallString string `json:"UninstallString"`
}

type hostService struct {
	Name        string `json:"Name"`
	DisplayName string `json:"DisplayName"`
	State       string `json:"State"`
	StartMode   string `json:"StartMode"`
	PathName    string `json:"PathName"`
	StartName   string `json:"StartName"`
	ProcessID   int64  `json:"ProcessId"`
}

type hostProcess struct {
	ProcessID       int64  `json:"ProcessId"`
	Name            string `json:"Name"`
	ExecutablePath  string `json:"ExecutablePath"`
	CommandLine     string `json:"CommandLine"`
	ParentProcessID int64  `json:"ParentProcessId"`
}

type hostListener struct {
	Proto         string `json:"Proto"`
	LocalAddress  string `json:"LocalAddress"`
	LocalPort     int    `json:"LocalPort"`
	OwningProcess int64  `json:"OwningProcess"`
	ProcessName   string `json:"ProcessName"`
	Path          string `json:"Path,omitempty"`
}

type hostFileEntry struct {
	Path      string           `json:"path"`
	Name      string           `json:"name"`
	IsDir     bool             `json:"is_dir"`
	Size      int64            `json:"size"`
	Ext       string           `json:"ext"`
	SHA256    string           `json:"sha256,omitempty"`
	PE        *hostPEInfo      `json:"pe,omitempty"`
	Version   string           `json:"version,omitempty"`
	Signature string           `json:"signature,omitempty"`
	ModTime   string           `json:"mod_time,omitempty"`
	Children  []hostFileEntry  `json:"children,omitempty"`
	Err       string           `json:"error,omitempty"`
}

type hostPEInfo struct {
	Path       string   `json:"path"`
	Size       int64    `json:"size"`
	SHA256     string   `json:"sha256,omitempty"`
	Machine    string   `json:"machine"`
	Subsystem  string   `json:"subsystem"`
	Is64       bool     `json:"is64"`
	Imports    []string `json:"imports,omitempty"`
	Exports    []string `json:"exports,omitempty"`
	Sections   []string `json:"sections,omitempty"`
	Version    string   `json:"version,omitempty"`
	Product    string   `json:"product,omitempty"`
	Company    string   `json:"company,omitempty"`
	Desc       string   `json:"description,omitempty"`
	Signature  string   `json:"signature,omitempty"`
}

type locateCandidate struct {
	Product         string          `json:"product"`
	Version         string          `json:"version"`
	Publisher       string          `json:"publisher"`
	InstallLocation string          `json:"install_location"`
	Score           int             `json:"score"`
	Evidence        []string        `json:"evidence"`
	Services        []hostService   `json:"services,omitempty"`
	Processes       []hostProcess   `json:"processes,omitempty"`
	Listeners       []hostListener  `json:"listeners,omitempty"`
	TopBinaries     []hostPEInfo    `json:"top_binaries,omitempty"`
}

// Platform hooks implemented in ics_host_windows.go / ics_host_other.go.
var (
	hostListSoftwareFn     func(context.Context) ([]hostSoftware, error)
	hostListServicesFn     func(context.Context) ([]hostService, error)
	hostListProcessesFn    func(context.Context) ([]hostProcess, error)
	hostListListenersFn    func(context.Context) ([]hostListener, error)
	hostListNamedPipesFn   func(context.Context) ([]string, error)
	hostFileVersionInfoFn  func(context.Context, string) (version, product, company, description, signature string, err error)
	hostIsWindows          bool
)

func (t *ToolSet) icsReady() bool { return t != nil && t.ics != nil && t.taskID > 0 }

func icsUnavailable() (actool.Result, error) {
	return actool.Errorf("ICS tools are unavailable: this run has no ICS task context"), nil
}

// ICSHostTools returns the read-only discovery tool set. It is bound to the
// resolver and the ICS recon role; the network roles never receive it.
func (t *ToolSet) ICSHostTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.hostListSoftware(), t.hostLocateSoftware(), t.hostInspectPath(), t.hostPEInfo(),
		t.hostHashFile(), t.hostStrings(), t.hostListServices(), t.hostListProcesses(),
		t.hostListListeners(), t.hostListNamedPipes(), t.hostIndexAttachments(),
		t.setTargetProfile(),
	}
}

// ICSHostAndDebugTools is the resolver/recon set plus the debugger backend.
func (t *ToolSet) ICSHostAndDebugTools() []actool.CoreTool {
	return append(t.ICSHostTools(), t.ICSDebugTools()...)
}

func (t *ToolSet) hostListSoftware() actool.CoreTool {
	return readTool("host_list_software",
		"List software installed on this Windows host from the registry uninstall keys (machine + user). Read-only. Use this first when the operator gave only a product name.",
		obj(map[string]any{
			"query": str("optional case-insensitive substring filter over name/publisher/location"),
		}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(in, &a)
			if hostListSoftwareFn == nil {
				return actool.Errorf("host software discovery is not supported on this platform"), nil
			}
			items, err := hostListSoftwareFn(ctx)
			if err != nil {
				return actool.Errorf("list software: " + err.Error()), nil
			}
			if q := strings.ToLower(strings.TrimSpace(a.Query)); q != "" {
				filtered := items[:0]
				for _, it := range items {
					if strings.Contains(strings.ToLower(it.DisplayName+" "+it.Publisher+" "+it.InstallLocation), q) {
						filtered = append(filtered, it)
					}
				}
				items = filtered
			}
			return jsonResult(map[string]any{"count": len(items), "software": items})
		})
}

func (t *ToolSet) hostLocateSoftware() actool.CoreTool {
	return readTool("host_locate_software",
		"Locate candidate installations of a product on this host by combining registry uninstall entries, Windows services, running processes, listening ports and an optional operator-supplied path. Read-only. Returns scored candidates with evidence; the resolver must then inspect the chosen path and call set_target_profile.",
		obj(map[string]any{
			"name":         str("software/product name, e.g. 'CODESYS Control Win V3' or 'ICSLab'"),
			"install_path": str("optional operator-supplied install path to verify first"),
		}, "name"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name        string `json:"name"`
				InstallPath string `json:"install_path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Name) == "" {
				return actool.Errorf("name is required"), nil
			}
			candidates, err := hostLocate(ctx, strings.TrimSpace(a.Name), strings.TrimSpace(a.InstallPath))
			if err != nil {
				return actool.Errorf("locate software: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(candidates), "candidates": candidates})
		})
}

func hostLocate(ctx context.Context, name, installPath string) ([]locateCandidate, error) {
	if hostListSoftwareFn == nil {
		return nil, errors.New("host discovery is not supported on this platform")
	}
	software, err := hostListSoftwareFn(ctx)
	if err != nil {
		return nil, err
	}
	services, _ := hostListServicesFn(ctx)
	processes, _ := hostListProcessesFn(ctx)
	listeners, _ := hostListListenersFn(ctx)
	tokens := nameTokens(name)
	var out []locateCandidate

	if installPath != "" {
		c := locateCandidate{Product: filepath.Base(installPath), InstallLocation: installPath, Score: 100}
		if st, err := os.Stat(installPath); err == nil && st.IsDir() {
			c.Evidence = append(c.Evidence, "operator-supplied install path exists")
		} else {
			c.Evidence = append(c.Evidence, "operator-supplied install path does not exist or is not a directory")
			c.Score = -100
		}
		out = append(out, c)
	}

	for _, sw := range software {
		score := scoreText(sw.DisplayName+" "+sw.Publisher, tokens)
		if score == 0 {
			continue
		}
		if sw.InstallLocation != "" {
			if st, err := os.Stat(sw.InstallLocation); err == nil && st.IsDir() {
				score += 20
			}
		}
		c := locateCandidate{Product: sw.DisplayName, Version: sw.DisplayVersion, Publisher: sw.Publisher,
			InstallLocation: sw.InstallLocation, Score: score,
			Evidence: []string{"registry uninstall entry: " + sw.DisplayName + " " + sw.DisplayVersion}}
		for _, svc := range services {
			if pathsOverlap(svc.PathName, sw.InstallLocation) || scoreText(svc.DisplayName, tokens) > 0 {
				c.Services = append(c.Services, svc)
			}
		}
		for _, p := range processes {
			if pathsOverlap(p.ExecutablePath, sw.InstallLocation) || scoreText(p.Name, tokens) > 0 {
				c.Processes = append(c.Processes, p)
			}
		}
		for _, l := range listeners {
			for _, p := range c.Processes {
				if l.OwningProcess == p.ProcessID {
					c.Listeners = append(c.Listeners, l)
				}
			}
		}
		if c.InstallLocation != "" {
			c.TopBinaries = topBinaries(c.InstallLocation, 8)
		}
		out = append(out, c)
	}

	// Services without a matching uninstall entry (e.g. a runtime installed by
	// an OEM package) are still candidates.
	for _, svc := range services {
		if scoreText(svc.DisplayName+" "+svc.Name, tokens) == 0 {
			continue
		}
		if alreadyHasService(out, svc.Name) {
			continue
		}
		c := locateCandidate{Product: svc.DisplayName, InstallLocation: serviceDir(svc.PathName), Score: 40,
			Evidence: []string{"service match: " + svc.Name + " (" + svc.State + ")"}, Services: []hostService{svc}}
		for _, p := range processes {
			if pathsOverlap(p.ExecutablePath, c.InstallLocation) {
				c.Processes = append(c.Processes, p)
				for _, l := range listeners {
					if l.OwningProcess == p.ProcessID {
						c.Listeners = append(c.Listeners, l)
					}
				}
			}
		}
		out = append(out, c)
	}

	// Last resort: a bounded scan of Program Files for a directory whose name
	// matches a token. This is deliberately shallow and capped.
	if len(out) == 0 {
		for _, root := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
			if root == "" {
				continue
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				if scoreText(e.Name(), tokens) > 0 {
					p := filepath.Join(root, e.Name())
					out = append(out, locateCandidate{Product: e.Name(), InstallLocation: p, Score: 15,
						Evidence: []string{"Program Files directory name match"}, TopBinaries: topBinaries(p, 5)})
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	if len(out) > 12 {
		out = out[:12]
	}
	return out, nil
}

func nameTokens(name string) []string {
	repl := strings.NewReplacer("(", " ", ")", " ", "-", " ", "_", " ", ".", " ", ",", " ")
	var out []string
	seen := map[string]bool{}
	for _, t := range strings.Fields(strings.ToLower(repl.Replace(name))) {
		if len(t) >= 3 && !seen[t] && t != "the" && t != "and" && t != "for" {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func scoreText(s string, tokens []string) int {
	low := strings.ToLower(s)
	score := 0
	for _, tok := range tokens {
		if strings.Contains(low, tok) {
			score += 10
		}
	}
	return score
}

func pathsOverlap(pathValue, dir string) bool {
	if pathValue == "" || dir == "" {
		return false
	}
	p := strings.ToLower(strings.Trim(pathValue, `"`))
	d := strings.ToLower(filepath.Clean(dir))
	return strings.HasPrefix(p, d+`\`) || p == d
}

func serviceDir(imagePath string) string {
	p := strings.TrimSpace(strings.Trim(imagePath, `"`))
	if i := strings.Index(strings.ToLower(p), ".exe"); i >= 0 {
		return filepath.Dir(p[:i+4])
	}
	return filepath.Dir(p)
}

func alreadyHasService(cs []locateCandidate, name string) bool {
	for _, c := range cs {
		for _, s := range c.Services {
			if s.Name == name {
				return true
			}
		}
	}
	return false
}

func topBinaries(dir string, limit int) []hostPEInfo {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []hostPEInfo
	for _, e := range entries {
		if e.IsDir() || len(out) >= limit {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".exe" && ext != ".dll" && ext != ".sys" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if info, err := readPEInfo(p, false); err == nil {
			out = append(out, *info)
		}
	}
	return out
}

func (t *ToolSet) hostInspectPath() actool.CoreTool {
	return readTool("host_inspect_path",
		"Inspect a directory or file: bounded recursive listing, PE metadata for executables, optional SHA-256 and version/signature. Read-only. Use it on an install root to identify main binaries, services, configs, samples and drivers.",
		obj(map[string]any{
			"path":        str("absolute path to inspect"),
			"depth":       intp("recursion depth (default 2, max 4)"),
			"max_entries": intp("maximum entries to return (default 500, max 2000)"),
			"hash":        map[string]any{"type": "boolean", "description": "compute SHA-256 for files (default true for files <= 100MB)"},
		}, "path"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path       string `json:"path"`
				Depth      int    `json:"depth"`
				MaxEntries int    `json:"max_entries"`
				Hash       *bool  `json:"hash"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Path) == "" {
				return actool.Errorf("path is required"), nil
			}
			if a.Depth <= 0 {
				a.Depth = 2
			}
			if a.Depth > 4 {
				a.Depth = 4
			}
			if a.MaxEntries <= 0 {
				a.MaxEntries = 500
			}
			if a.MaxEntries > 2000 {
				a.MaxEntries = 2000
			}
			doHash := a.Hash == nil || *a.Hash
			entry, err := inspectPath(ctx, a.Path, a.Depth, a.MaxEntries, doHash)
			if err != nil {
				return actool.Errorf("inspect path: " + err.Error()), nil
			}
			return jsonResult(entry)
		})
}

func inspectPath(ctx context.Context, path string, depth, maxEntries int, doHash bool) (*hostFileEntry, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	root := &hostFileEntry{Path: abs, Name: filepath.Base(abs), IsDir: st.IsDir(), Size: st.Size(),
		ModTime: st.ModTime().Format(time.RFC3339)}
	if !st.IsDir() {
		fillFileEntry(ctx, root, doHash)
		return root, nil
	}
	count := 0
	var walk func(dir string, level int) ([]hostFileEntry, error)
	walk = func(dir string, level int) ([]hostFileEntry, error) {
		if level > depth || count >= maxEntries {
			return nil, nil
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, nil
		}
		var out []hostFileEntry
		for _, e := range entries {
			if count >= maxEntries {
				break
			}
			if isNoisyDir(e.Name()) {
				continue
			}
			p := filepath.Join(dir, e.Name())
			info, err := e.Info()
			if err != nil {
				continue
			}
			entry := hostFileEntry{Path: p, Name: e.Name(), IsDir: e.IsDir(), Size: info.Size(),
				Ext: strings.ToLower(filepath.Ext(e.Name())), ModTime: info.ModTime().Format(time.RFC3339)}
			count++
			if e.IsDir() {
				children, _ := walk(p, level+1)
				entry.Children = children
			} else {
				fillFileEntry(ctx, &entry, doHash)
			}
			out = append(out, entry)
			if ctx.Err() != nil {
				break
			}
		}
		return out, nil
	}
	root.Children, _ = walk(abs, 1)
	return root, nil
}

func isNoisyDir(name string) bool {
	switch strings.ToLower(name) {
	case "$recycle.bin", "system volume information", "winsxs", "temp", "tmp", "cache", "logs?":
		return true
	}
	return false
}

func fillFileEntry(ctx context.Context, e *hostFileEntry, doHash bool) {
	ext := strings.ToLower(e.Ext)
	isPE := ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".ocx" || ext == ".cpl"
	if isPE {
		if info, err := readPEInfo(e.Path, doHash); err == nil {
			e.PE = info
			if e.SHA256 == "" {
				e.SHA256 = info.SHA256
			}
			e.Version = info.Version
			e.Signature = info.Signature
		}
	}
	if doHash && e.SHA256 == "" && e.Size > 0 && e.Size <= 100*1024*1024 {
		if h, _, err := db.HashFile(e.Path); err == nil {
			e.SHA256 = h
		}
	}
}

func readPEInfo(path string, doHash bool) (*hostPEInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	f, err := pe.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info := &hostPEInfo{Path: path, Size: st.Size()}
	switch f.Machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		info.Machine, info.Is64 = "amd64", true
	case pe.IMAGE_FILE_MACHINE_I386:
		info.Machine = "386"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		info.Machine, info.Is64 = "arm64", true
	default:
		info.Machine = fmt.Sprintf("0x%x", f.Machine)
	}
	if oh, ok := f.OptionalHeader.(*pe.OptionalHeader64); ok {
		info.Subsystem = subsystemName(oh.Subsystem)
	} else if oh, ok := f.OptionalHeader.(*pe.OptionalHeader32); ok {
		info.Subsystem = subsystemName(oh.Subsystem)
	}
	for _, s := range f.Sections {
		info.Sections = append(info.Sections, s.Name)
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		info.Imports = append(info.Imports, libs...)
	}
	if doHash {
		if h, _, err := db.HashFile(path); err == nil {
			info.SHA256 = h
		}
	}
	if hostFileVersionInfoFn != nil {
		if v, prod, company, desc, sig, err := hostFileVersionInfoFn(context.Background(), path); err == nil {
			info.Version, info.Product, info.Company, info.Desc, info.Signature = v, prod, company, desc, sig
		}
	}
	return info, nil
}

func subsystemName(v uint16) string {
	switch v {
	case pe.IMAGE_SUBSYSTEM_WINDOWS_GUI:
		return "windows-gui"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_CUI:
		return "windows-console"
	case pe.IMAGE_SUBSYSTEM_NATIVE:
		return "native"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func (t *ToolSet) hostPEInfo() actool.CoreTool {
	return readTool("host_pe_info",
		"Read PE metadata (architecture, subsystem, sections, imports, exports, version resources, signature, SHA-256). Read-only.",
		obj(map[string]any{"path": str("absolute path to a PE file")}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			info, err := readPEInfo(a.Path, true)
			if err != nil {
				return actool.Errorf("pe info: " + err.Error()), nil
			}
			return jsonResult(info)
		})
}

func (t *ToolSet) hostHashFile() actool.CoreTool {
	return readTool("host_hash_file",
		"Compute SHA-256 and size for one or more files. Read-only.",
		obj(map[string]any{
			"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "absolute file paths"},
		}, "paths"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Paths []string `json:"paths"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			type row struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256,omitempty"`
				Size   int64  `json:"size"`
				Error  string `json:"error,omitempty"`
			}
			out := make([]row, 0, len(a.Paths))
			for _, p := range a.Paths {
				h, n, err := db.HashFile(p)
				r := row{Path: p, SHA256: h, Size: n}
				if err != nil {
					r.Error = err.Error()
				}
				out = append(out, r)
			}
			return jsonResult(map[string]any{"files": out})
		})
}

func (t *ToolSet) hostStrings() actool.CoreTool {
	return readTool("host_strings",
		"Extract printable ASCII and UTF-16LE strings from a file, bounded by count and bytes. Read-only. Useful for protocol names, paths, URLs, commands, error messages and default credentials in a binary.",
		obj(map[string]any{
			"path":       str("absolute file path"),
			"min_length": intp("minimum string length (default 4, max 32)"),
			"limit":      intp("maximum strings to return (default 200, max 2000)"),
			"utf16":      map[string]any{"type": "boolean", "description": "also extract UTF-16LE strings (default true)"},
			"max_bytes":  intp("maximum bytes to read (default 20MB, max 100MB)"),
		}, "path"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path      string `json:"path"`
				MinLength int    `json:"min_length"`
				Limit     int    `json:"limit"`
				UTF16     *bool  `json:"utf16"`
				MaxBytes  int    `json:"max_bytes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.MinLength <= 0 {
				a.MinLength = 4
			}
			if a.MinLength > 32 {
				a.MinLength = 32
			}
			if a.Limit <= 0 {
				a.Limit = 200
			}
			if a.Limit > 2000 {
				a.Limit = 2000
			}
			if a.MaxBytes <= 0 {
				a.MaxBytes = 20 * 1024 * 1024
			}
			if a.MaxBytes > 100*1024*1024 {
				a.MaxBytes = 100 * 1024 * 1024
			}
			utf16 := a.UTF16 == nil || *a.UTF16
			strs, err := extractStrings(a.Path, a.MinLength, a.Limit, utf16, a.MaxBytes)
			if err != nil {
				return actool.Errorf("strings: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(strs), "strings": strs})
		})
}

func extractStrings(path string, minLen, limit int, utf16 bool, maxBytes int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) bool {
		if len(s) >= minLen && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
		return len(out) >= limit
	}
	cur := make([]byte, 0, 128)
	flush := func() bool {
		if len(cur) >= minLen {
			if add(string(cur)) {
				return true
			}
		}
		cur = cur[:0]
		return false
	}
	for _, b := range data {
		if b >= 0x20 && b < 0x7f || b == '\t' {
			cur = append(cur, b)
		} else if flush() {
			return out, nil
		}
	}
	if flush() {
		return out, nil
	}
	if utf16 {
		cur = cur[:0]
		for i := 0; i+1 < len(data); i += 2 {
			lo, hi := data[i], data[i+1]
			if hi == 0 && lo >= 0x20 && lo < 0x7f {
				cur = append(cur, lo)
			} else {
				if len(cur) >= minLen {
					if add(string(cur)) {
						return out, nil
					}
				}
				cur = cur[:0]
			}
		}
		flush()
	}
	return out, nil
}

func (t *ToolSet) hostListServices() actool.CoreTool {
	return readTool("host_list_services",
		"List Windows services with name, display name, state, start mode, ImagePath, account and PID. Read-only. Use it to map a product to its runtime/gateway service and account.",
		obj(map[string]any{"filter": str("optional substring over name/display name/path")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Filter string `json:"filter"`
			}
			_ = json.Unmarshal(in, &a)
			if hostListServicesFn == nil {
				return actool.Errorf("service discovery is not supported on this platform"), nil
			}
			items, err := hostListServicesFn(ctx)
			if err != nil {
				return actool.Errorf("list services: " + err.Error()), nil
			}
			if q := strings.ToLower(strings.TrimSpace(a.Filter)); q != "" {
				filtered := items[:0]
				for _, it := range items {
					if strings.Contains(strings.ToLower(it.Name+" "+it.DisplayName+" "+it.PathName), q) {
						filtered = append(filtered, it)
					}
				}
				items = filtered
			}
			return jsonResult(map[string]any{"count": len(items), "services": items})
		})
}

func (t *ToolSet) hostListProcesses() actool.CoreTool {
	return readTool("host_list_processes",
		"List running processes with PID, executable path, command line and parent PID. Read-only.",
		obj(map[string]any{"filter": str("optional substring over name/path/command line")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Filter string `json:"filter"`
			}
			_ = json.Unmarshal(in, &a)
			if hostListProcessesFn == nil {
				return actool.Errorf("process discovery is not supported on this platform"), nil
			}
			items, err := hostListProcessesFn(ctx)
			if err != nil {
				return actool.Errorf("list processes: " + err.Error()), nil
			}
			if q := strings.ToLower(strings.TrimSpace(a.Filter)); q != "" {
				filtered := items[:0]
				for _, it := range items {
					if strings.Contains(strings.ToLower(it.Name+" "+it.ExecutablePath+" "+it.CommandLine), q) {
						filtered = append(filtered, it)
					}
				}
				items = filtered
			}
			return jsonResult(map[string]any{"count": len(items), "processes": items})
		})
}

func (t *ToolSet) hostListListeners() actool.CoreTool {
	return readTool("host_list_listeners",
		"List TCP/UDP listening endpoints with the owning PID, process name and path. Read-only. Use it to map network attack surface to components.",
		obj(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if hostListListenersFn == nil {
				return actool.Errorf("listener discovery is not supported on this platform"), nil
			}
			items, err := hostListListenersFn(ctx)
			if err != nil {
				return actool.Errorf("list listeners: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "listeners": items})
		})
}

func (t *ToolSet) hostListNamedPipes() actool.CoreTool {
	return readTool("host_list_named_pipes",
		"List named pipes exposed on this host. Read-only. Use it to find local IPC attack surface.",
		obj(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if hostListNamedPipesFn == nil {
				return actool.Errorf("named-pipe discovery is not supported on this platform"), nil
			}
			items, err := hostListNamedPipesFn(ctx)
			if err != nil {
				return actool.Errorf("list named pipes: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "pipes": items})
		})
}

func (t *ToolSet) hostIndexAttachments() actool.CoreTool {
	return readTool("host_index_attachments",
		"Index an operator-supplied attachments directory: files, sizes, SHA-256 and a coarse kind (pcap/project/binary/doc/archive/other). Read-only; nothing in it is executed.",
		obj(map[string]any{
			"dir":         str("absolute attachments directory"),
			"max_entries": intp("maximum files (default 500, max 2000)"),
		}, "dir"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dir        string `json:"dir"`
				MaxEntries int    `json:"max_entries"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.MaxEntries <= 0 {
				a.MaxEntries = 500
			}
			if a.MaxEntries > 2000 {
				a.MaxEntries = 2000
			}
			items, err := indexAttachments(ctx, a.Dir, a.MaxEntries)
			if err != nil {
				return actool.Errorf("index attachments: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "attachments": items})
		})
}

func indexAttachments(ctx context.Context, dir string, max int) ([]db.AttachmentInput, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("attachments path is not a directory")
	}
	var out []db.AttachmentInput
	walkErr := filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(out) >= max {
			return fs.SkipAll
		}
		if d.IsDir() {
			if isNoisyDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		kind := attachmentKind(p)
		hash := ""
		if info.Size() <= 200*1024*1024 {
			if h, _, err := db.HashFile(p); err == nil {
				hash = h
			}
		}
		out = append(out, db.AttachmentInput{Path: p, SHA256: hash, Size: info.Size(), Kind: kind,
			Description: "indexed from operator attachments directory"})
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		return nil, walkErr
	}
	return out, nil
}

func attachmentKind(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".pcap", ".pcapng", ".cap":
		return "pcap"
	case ".project", ".pro", ".app", ".icsp", ".plcopen", ".xml", ".csv", ".recipe":
		return "project"
	case ".exe", ".dll", ".sys", ".bin", ".elf":
		return "binary"
	case ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz":
		return "archive"
	case ".md", ".txt", ".pdf", ".doc", ".docx", ".html":
		return "doc"
	case ".lic", ".license", ".pkg", ".upd", ".cab", ".msi":
		return "update_or_license"
	default:
		return "other"
	}
}

func (t *ToolSet) setTargetProfile() actool.CoreTool {
	schema := obj(map[string]any{
		"product":          str("product name"),
		"vendor":           str("vendor/publisher"),
		"version":          str("version"),
		"install_root":     str("absolute install root"),
		"platform":         str("windows (default)"),
		"arch":             str("x64/x86/arm64"),
		"signature_status": str("signature status text"),
		"confidence":       map[string]any{"type": "number", "description": "0..1 resolver confidence"},
		"resolution":       map[string]any{"type": "object", "description": "free-form evidence (registry keys, service names, listeners, scoring)"},
		"components": map[string]any{"type": "array", "description": "executables/services/configs/samples/drivers", "items": obj(map[string]any{
			"kind": str("executable|dll|driver|service|plugin|config|project_sample|certificate|license|updater|data|other"),
			"role": str("runtime|gateway|ide|web|licensing|updater|driver|plugin|data|other"),
			"name": str("component name"), "path": str("absolute path"), "sha256": str("sha256"),
			"version": str("version"), "arch": str("arch"), "service_name": str("Windows service name"),
			"process_name": str("process image name"), "account": str("service account"),
			"ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"protocols": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		})},
		"entrypoints": map[string]any{"type": "array", "description": "attack surfaces (surface only, no vulnerability claims)", "items": obj(map[string]any{
			"component_index": intp("index into components"), "kind": str("network|file|ipc|web|cli|registry|plugin|update|other"),
			"address": str("host:port / path glob / pipe / route / arg"), "protocol": str("protocol or format"),
			"input_format": str("input format"), "auth_required": map[string]any{"type": "boolean"},
			"trust_boundary": str("boundary description"), "sample_path": str("sample file path"),
		})},
		"local_scope": map[string]any{"type": "array", "description": "host scope entries", "items": obj(map[string]any{
			"kind": str("install_root|data_dir|attachment_dir|work_dir|file|dir|process|service|registry_key|host"),
			"value": str("path/process/service"), "source": str("resolver|user|system"), "reason": str("why"),
		})},
		"attachments": map[string]any{"type": "array", "items": obj(map[string]any{
			"path": str("absolute path"), "sha256": str("sha256"), "size": intp("bytes"), "kind": str("kind"), "description": str("description"),
		})},
	}, "product", "install_root", "components")
	return writeRawTool("set_target_profile",
		"Persist the resolved target: product, install root, components, attack surfaces (surface only), local scope and attachments. Call exactly once after inspecting the host. Paths must exist; the tool validates scope and rejects empty/ambiguous profiles.",
		schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var p db.TargetProfileInput
			if err := json.Unmarshal(in, &p); err != nil {
				return actool.Errorf("invalid target profile: " + err.Error()), nil
			}
			if strings.TrimSpace(p.Product) == "" || strings.TrimSpace(p.InstallRoot) == "" {
				return actool.Errorf("product and install_root are required"), nil
			}
			if len(p.Components) == 0 {
				return actool.Errorf("at least one component is required (identify the main executable/service)"), nil
			}
			if err := validateTargetProfile(&p); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			targetID, compIDs, epIDs, err := t.ics.SaveTargetProfile(ctx, t.taskID, p)
			if err != nil {
				return actool.Errorf("save target profile: " + err.Error()), nil
			}
			// A compact fact keeps the planner's graph lineage and gives it a
			// human-readable target anchor. It is not used for goal proof.
			if t.ts != nil {
				summary := fmt.Sprintf("Target resolved: %s %s at %s (%d components, %d entrypoints)",
					p.Product, p.Version, p.InstallRoot, len(compIDs), len(epIDs))
				payload := map[string]any{"summary": summary, "source": "tool_output", "provenance": "verified",
					"detail": fmt.Sprintf("target_id=%d components=%v entrypoints=%v confidence=%.2f", targetID, compIDs, epIDs, p.Confidence)}
				_, _ = t.ts.AddNode(db.KindFact, payload, 6, "confirmed", t.worker, nil)
			}
			return jsonResult(map[string]any{
				"target_id": targetID, "component_ids": compIDs, "entrypoint_ids": epIDs,
				"components": len(compIDs), "entrypoints": len(epIDs),
				"note": "target profile saved; the planner now sees the inventory and scope",
			})
		})
}

func validateTargetProfile(p *db.TargetProfileInput) error {
	root, err := filepath.Abs(p.InstallRoot)
	if err != nil {
		return err
	}
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("install_root %q does not exist or is not a directory", p.InstallRoot)
	}
	p.InstallRoot = root
	for i := range p.Components {
		c := &p.Components[i]
		if c.Path != "" {
			abs, err := filepath.Abs(c.Path)
			if err != nil {
				return fmt.Errorf("component %q path: %w", c.Name, err)
			}
			if _, err := os.Stat(abs); err != nil {
				return fmt.Errorf("component %q path %q does not exist", c.Name, c.Path)
			}
			c.Path = abs
		}
		if c.SHA256 == "" && c.Path != "" {
			if h, _, err := db.HashFile(c.Path); err == nil {
				c.SHA256 = h
			}
		}
		if c.Kind == "" {
			c.Kind = "other"
		}
	}
	for i := range p.Entrypoints {
		e := &p.Entrypoints[i]
		if e.ComponentIndex < 0 || e.ComponentIndex >= len(p.Components) {
			return fmt.Errorf("entrypoint %q has component_index %d out of range (0..%d)", e.Address, e.ComponentIndex, len(p.Components)-1)
		}
	}
	// The install root is always in scope; attachments are added by the resolver
	// through local_scope when supplied.
	hasRoot := false
	for _, sc := range p.LocalScope {
		if sc.Kind == "install_root" && strings.EqualFold(filepath.Clean(sc.Value), filepath.Clean(root)) {
			hasRoot = true
		}
		if sc.Kind == "attachment_dir" && sc.Value != "" {
			if _, err := os.Stat(sc.Value); err != nil {
				return fmt.Errorf("attachment_dir %q does not exist", sc.Value)
			}
		}
	}
	if !hasRoot {
		p.LocalScope = append(p.LocalScope, db.LocalScopeInput{Kind: "install_root", Value: root, Source: "resolver", Reason: "resolved install root"})
	}
	// Deduplicate attachments by path.
	seen := map[string]bool{}
	var att []db.AttachmentInput
	for _, a := range p.Attachments {
		if a.Path == "" || seen[a.Path] {
			continue
		}
		seen[a.Path] = true
		att = append(att, a)
	}
	p.Attachments = att
	return nil
}

func (t *ToolSet) hostLookupSoftwareByPath(ctx context.Context, path string) ([]hostSoftware, error) {
	if hostListSoftwareFn == nil {
		return nil, errors.New("host discovery is not supported on this platform")
	}
	items, err := hostListSoftwareFn(ctx)
	if err != nil {
		return nil, err
	}
	var out []hostSoftware
	for _, it := range items {
		if it.InstallLocation != "" && (pathsOverlap(path, it.InstallLocation) || pathsOverlap(it.InstallLocation, path)) {
			out = append(out, it)
		}
	}
	return out, nil
}

