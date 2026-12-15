package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// This file is the persistence layer for the ICS analysis workflow. It is
// deliberately additive: the network-pentest path never reads these tables.
// The agent layer owns path/scope validation; this layer owns durable state
// and the small set of invariants the workflow gates rely on.

// ICSTask is the raw target request plus resolution/workflow state.
type ICSTask struct {
	TaskID int64 `json:"task_id"`
	// Target and Goals are the operator's free-form input. They are the primary
	// request; SoftwareName/Notes are the legacy columns kept in sync for older
	// rows and tooling.
	Target           string    `json:"target"`
	Goals            string    `json:"goals"`
	SoftwareName     string    `json:"software_name"`
	InstallPath      string    `json:"install_path"`
	AttachmentsDir   string    `json:"attachments_dir"`
	Notes            string    `json:"notes"`
	Stage            string    `json:"stage"`
	ResolutionStatus string    `json:"resolution_status"`
	LastError        string    `json:"last_error"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// ICSTaskRequest is the user-supplied target description for an ICS task.
// Target may be an exact path (C:\apps\1.exe), a product name ("CODESYS
// runtime"), or a natural-language description; the resolver turns it into a
// concrete on-host inventory. Goals is the free-form vulnerability objective.
type ICSTaskRequest struct {
	Target         string `json:"target"`
	Goals          string `json:"goals"`
	InstallPath    string `json:"install_path,omitempty"`
	AttachmentsDir string `json:"attachments_dir,omitempty"`
	Notes          string `json:"notes,omitempty"`
	// SoftwareName is the legacy field: older API callers and the resolver
	// template still read it. It mirrors Target when Target is empty.
	SoftwareName string `json:"software_name,omitempty"`
}

// SoftwareTarget is the product a resolver located on the host.
type SoftwareTarget struct {
	ID              int64           `json:"id"`
	TaskID          int64           `json:"task_id"`
	Product         string          `json:"product"`
	Vendor          string          `json:"vendor"`
	Version         string          `json:"version"`
	InstallRoot     string          `json:"install_root"`
	Platform        string          `json:"platform"`
	Arch            string          `json:"arch"`
	SignatureStatus string          `json:"signature_status"`
	Confidence      float64         `json:"confidence"`
	Resolution      json.RawMessage `json:"resolution,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// SoftwareComponent is one executable/service/config/etc. of the target.
type SoftwareComponent struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	TargetID    int64           `json:"target_id"`
	Kind        string          `json:"kind"`
	Role        string          `json:"role"`
	Name        string          `json:"name"`
	Path        string          `json:"path"`
	SHA256      string          `json:"sha256"`
	Version     string          `json:"version"`
	Arch        string          `json:"arch"`
	ServiceName string          `json:"service_name"`
	ProcessName string          `json:"process_name"`
	Account     string          `json:"account"`
	Ports       []int           `json:"ports"`
	Protocols   []string        `json:"protocols"`
	Status      string          `json:"status"`
	Extra       json.RawMessage `json:"extra,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// SoftwareEntrypoint is one attacker-reachable surface of a component.
type SoftwareEntrypoint struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	ComponentID   int64           `json:"component_id"`
	Kind          string          `json:"kind"`
	Address       string          `json:"address"`
	Protocol      string          `json:"protocol"`
	InputFormat   string          `json:"input_format"`
	AuthRequired  *bool           `json:"auth_required,omitempty"`
	TrustBoundary string          `json:"trust_boundary"`
	SamplePath    string          `json:"sample_path"`
	Status        string          `json:"status"`
	Extra         json.RawMessage `json:"extra,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// SoftwareFunction is a code-level analysis asset: a function, handler, basic
// block or other code unit identified inside a component.
type SoftwareFunction struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	ComponentID int64           `json:"component_id"`
	Name        string          `json:"name"`
	RVA         string          `json:"rva"`
	Address     string          `json:"address"`
	Size        int64           `json:"size"`
	Signature   string          `json:"signature"`
	Purpose     string          `json:"purpose"`
	Origin      string          `json:"origin"`
	Status      string          `json:"status"`
	Extra       json.RawMessage `json:"extra,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// FuzzCampaign records a long-running fuzz activity and its outcome.
type FuzzCampaign struct {
	ID          int64      `json:"id"`
	TaskID      int64      `json:"task_id"`
	ComponentID *int64     `json:"component_id,omitempty"`
	FunctionID  *int64     `json:"function_id,omitempty"`
	Name        string     `json:"name"`
	TargetPath  string     `json:"target_path"`
	HarnessPath string     `json:"harness_path"`
	CorpusDir   string     `json:"corpus_dir"`
	RunArgs     string     `json:"run_args"`
	Status      string     `json:"status"`
	Crashes     int        `json:"crashes"`
	ArtifactID  *int64     `json:"artifact_id,omitempty"`
	Detail      string     `json:"detail"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// AnalysisHypothesis is a static candidate awaiting dynamic validation.
type AnalysisHypothesis struct {
	ID               int64           `json:"id"`
	TaskID           int64           `json:"task_id"`
	ExplorationID    int64           `json:"exploration_id"`
	NodeID           *int64          `json:"node_id,omitempty"`
	ComponentID      *int64          `json:"component_id,omitempty"`
	EntrypointID     *int64          `json:"entrypoint_id,omitempty"`
	FunctionID       *int64          `json:"function_id,omitempty"`
	Origin           string          `json:"origin"`
	Title            string          `json:"title"`
	VulnClass        string          `json:"vulnclass"`
	CWE              string          `json:"cwe"`
	FunctionName     string          `json:"function_name"`
	FunctionRVA      string          `json:"function_rva"`
	Sink             string          `json:"sink"`
	SourcePath       string          `json:"source_path"`
	Precondition     string          `json:"precondition"`
	ImpactHypothesis string          `json:"impact_hypothesis"`
	Status           string          `json:"status"`
	Confidence       string          `json:"confidence"`
	StaticEvidence   string          `json:"static_evidence"`
	DynamicEvidence  string          `json:"dynamic_evidence"`
	ProposedTest     string          `json:"proposed_test"`
	Extra            json.RawMessage `json:"extra,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// EvidenceArtifact is a verified (or pending) file that backs a hypothesis or finding.
type EvidenceArtifact struct {
	ID            int64      `json:"id"`
	TaskID        int64      `json:"task_id"`
	FindingNodeID *int64     `json:"finding_node_id,omitempty"`
	HypothesisID  *int64     `json:"hypothesis_id,omitempty"`
	Kind          string     `json:"kind"`
	Path          string     `json:"path"`
	SHA256        string     `json:"sha256"`
	Size          int64      `json:"size"`
	Description   string     `json:"description"`
	CreatedBy     string     `json:"created_by"`
	Verified      bool       `json:"verified"`
	VerifiedAt    *time.Time `json:"verified_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// LocalScope is the host-side equivalent of a network scope entry.
type LocalScope struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	Source    string    `json:"source"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

// TaskAttachment is an indexed operator attachment.
type TaskAttachment struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	Path        string    `json:"path"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	Kind        string    `json:"kind"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// AnalysisToolStatus is the latest observed state of one capability.
type AnalysisToolStatus struct {
	ToolKey     string    `json:"tool_key"`
	Status      string    `json:"status"`
	Version     string    `json:"version"`
	Path        string    `json:"path"`
	Detail      string    `json:"detail"`
	Source      string    `json:"source"`
	LastProbeAt time.Time `json:"last_probe_at"`
}

// ComponentInput / EntrypointInput / LocalScopeInput / AttachmentInput are the
// resolver's write payload. ComponentIndex ties an entrypoint to its component.
type ComponentInput struct {
	Kind        string          `json:"kind"`
	Role        string          `json:"role"`
	Name        string          `json:"name"`
	Path        string          `json:"path"`
	SHA256      string          `json:"sha256"`
	Version     string          `json:"version"`
	Arch        string          `json:"arch"`
	ServiceName string          `json:"service_name"`
	ProcessName string          `json:"process_name"`
	Account     string          `json:"account"`
	Ports       []int           `json:"ports"`
	Protocols   []string        `json:"protocols"`
	Extra       json.RawMessage `json:"extra,omitempty"`
}

type EntrypointInput struct {
	ComponentIndex int             `json:"component_index"`
	Kind           string          `json:"kind"`
	Address        string          `json:"address"`
	Protocol       string          `json:"protocol"`
	InputFormat    string          `json:"input_format"`
	AuthRequired   *bool           `json:"auth_required,omitempty"`
	TrustBoundary  string          `json:"trust_boundary"`
	SamplePath     string          `json:"sample_path"`
	Extra          json.RawMessage `json:"extra,omitempty"`
}

type LocalScopeInput struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Source string `json:"source,omitempty"`
	Reason string `json:"reason"`
}

type AttachmentInput struct {
	Path        string `json:"path"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// TargetProfileInput is the full set_target_profile payload.
type TargetProfileInput struct {
	Product         string            `json:"product"`
	Vendor          string            `json:"vendor"`
	Version         string            `json:"version"`
	InstallRoot     string            `json:"install_root"`
	Platform        string            `json:"platform"`
	Arch            string            `json:"arch"`
	SignatureStatus string            `json:"signature_status"`
	Confidence      float64           `json:"confidence"`
	Resolution      json.RawMessage   `json:"resolution,omitempty"`
	Components      []ComponentInput  `json:"components"`
	Entrypoints     []EntrypointInput `json:"entrypoints"`
	LocalScope      []LocalScopeInput `json:"local_scope"`
	Attachments     []AttachmentInput `json:"attachments"`
}

// WorkflowStatus is the compact situation block the planner reads.
type WorkflowStatus struct {
	TaskID      int64            `json:"task_id"`
	Stage       string           `json:"stage"`
	Target      *SoftwareTarget  `json:"target,omitempty"`
	Components  ComponentCounts  `json:"components"`
	Entrypoints EntrypointCounts `json:"entrypoints"`
	Functions   FunctionCounts   `json:"functions"`
	Fuzz        FuzzCounts       `json:"fuzz"`
	Hypotheses  HypothesisCounts `json:"hypotheses"`
	Findings    FindingCounts    `json:"findings"`
	Artifacts   ArtifactCounts   `json:"artifacts"`
	Blockers    []string         `json:"blockers,omitempty"`
}

type FunctionCounts struct {
	Total      int `json:"total"`
	Analyzed   int `json:"analyzed"`
	FuzzTarget int `json:"fuzz_target"`
	FuzzDone   int `json:"fuzz_done"`
}

type FuzzCounts struct {
	Total   int `json:"total"`
	Running int `json:"running"`
	Crashed int `json:"crashed"`
}

type ComponentCounts struct {
	Total       int `json:"total"`
	Mapped      int `json:"mapped"`
	StaticDone  int `json:"static_done"`
	DynamicDone int `json:"dynamic_done"`
	Untested    int `json:"untested"`
}

type EntrypointCounts struct {
	Total       int `json:"total"`
	Open        int `json:"open"`
	StaticDone  int `json:"static_done"`
	DynamicDone int `json:"dynamic_done"`
}

type HypothesisCounts struct {
	Total            int `json:"total"`
	Proposed         int `json:"proposed"`
	StaticSupported  int `json:"static_supported"`
	DynamicConfirmed int `json:"dynamic_confirmed"`
	DynamicRefuted   int `json:"dynamic_refuted"`
	Refuted          int `json:"refuted"`
	NeedsInfo        int `json:"needs_info"`
}

type FindingCounts struct {
	Total      int `json:"total"`
	Executed   int `json:"executed"`
	StaticOnly int `json:"static_only"`
}

type ArtifactCounts struct {
	Total    int `json:"total"`
	Verified int `json:"verified"`
}

// ICS returns the ICS persistence facade.
func (d *DB) ICS() *ICSStore { return &ICSStore{db: d} }

// ICSStore is the persistence facade for ICS tables.
type ICSStore struct{ db *DB }

func (s *ICSStore) DB() *DB { return s.db }

func jsonOrEmpty(raw json.RawMessage, def string) string {
	if len(raw) == 0 {
		return def
	}
	return string(raw)
}

func decodeInts(raw []byte) []int {
	var out []int
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = []int{}
	}
	return out
}

func decodeStrings(raw []byte) []string {
	var out []string
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = []string{}
	}
	return out
}

// CreateICSTaskTx writes the raw target request. Called from CreateTaskWithOptions
// in the same transaction as the task row.
func (s *ICSStore) CreateICSTaskTx(tx *sql.Tx, taskID int64, in ICSTaskRequest) error {
	target := strings.TrimSpace(in.Target)
	if target == "" {
		target = strings.TrimSpace(in.SoftwareName)
	}
	_, err := tx.Exec(`
INSERT INTO task_ics(task_id, software_name, install_path, attachments_dir, notes, target_text, goals_text)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (task_id) DO UPDATE SET
  software_name=EXCLUDED.software_name,
  install_path=EXCLUDED.install_path,
  attachments_dir=EXCLUDED.attachments_dir,
  notes=EXCLUDED.notes,
  target_text=EXCLUDED.target_text,
  goals_text=EXCLUDED.goals_text,
  updated_at=now()`,
		taskID, target, strings.TrimSpace(in.InstallPath),
		strings.TrimSpace(in.AttachmentsDir), strings.TrimSpace(in.Notes),
		target, strings.TrimSpace(in.Goals))
	return err
}

func scanICSTask(sc interface{ Scan(...any) error }) (*ICSTask, error) {
	var t ICSTask
	if err := sc.Scan(&t.TaskID, &t.Target, &t.Goals, &t.SoftwareName, &t.InstallPath, &t.AttachmentsDir, &t.Notes,
		&t.Stage, &t.ResolutionStatus, &t.LastError, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	if strings.TrimSpace(t.Target) == "" {
		t.Target = t.SoftwareName
	}
	return &t, nil
}

const icsTaskCols = `task_id, COALESCE(target_text,''), COALESCE(goals_text,''), COALESCE(software_name,''), COALESCE(install_path,''), COALESCE(attachments_dir,''),
COALESCE(notes,''), COALESCE(stage,'resolve'), COALESCE(resolution_status,'pending'), COALESCE(last_error,''),
created_at, updated_at`

// GetICSTask returns the ICS task record (nil when the task is not ICS).
func (s *ICSStore) GetICSTask(taskID int64) (*ICSTask, error) {
	t, err := scanICSTask(s.db.QueryRow(`SELECT `+icsTaskCols+` FROM task_ics WHERE task_id=$1`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// SetResolutionStatus updates the resolver outcome.
func (s *ICSStore) SetResolutionStatus(taskID int64, status, lastErr string) error {
	_, err := s.db.Exec(`UPDATE task_ics SET resolution_status=$2, last_error=NULLIF($3,''), updated_at=now() WHERE task_id=$1`,
		taskID, status, lastErr)
	return err
}

// SetStage updates the advisory workflow stage.
func (s *ICSStore) SetStage(taskID int64, stage string) error {
	_, err := s.db.Exec(`UPDATE task_ics SET stage=$2, updated_at=now() WHERE task_id=$1`, taskID, stage)
	return err
}

// SaveTargetProfile writes the resolved profile idempotently. It returns the
// target id, component ids in input order, and entrypoint ids in input order.
func (s *ICSStore) SaveTargetProfile(ctx context.Context, taskID int64, in TargetProfileInput) (int64, []int64, []int64, error) {
	if strings.TrimSpace(in.Product) == "" {
		return 0, nil, nil, errors.New("target product is required")
	}
	if in.Platform == "" {
		in.Platform = "windows"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	defer tx.Rollback()

	var targetID int64
	resolution := jsonOrEmpty(in.Resolution, "{}")
	err = tx.QueryRow(`
INSERT INTO software_targets(task_id, product, vendor, version, install_root, platform, arch, signature_status, confidence, resolution)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (task_id, product, install_root) DO UPDATE SET
  vendor=EXCLUDED.vendor, version=EXCLUDED.version, platform=EXCLUDED.platform,
  arch=EXCLUDED.arch, signature_status=EXCLUDED.signature_status,
  confidence=EXCLUDED.confidence, resolution=EXCLUDED.resolution, updated_at=now()
RETURNING id`,
		taskID, strings.TrimSpace(in.Product), strings.TrimSpace(in.Vendor), strings.TrimSpace(in.Version),
		strings.TrimSpace(in.InstallRoot), in.Platform, strings.TrimSpace(in.Arch),
		strings.TrimSpace(in.SignatureStatus), in.Confidence, resolution).Scan(&targetID)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("save target: %w", err)
	}

	componentIDs := make([]int64, 0, len(in.Components))
	for _, c := range in.Components {
		if strings.TrimSpace(c.Name) == "" && strings.TrimSpace(c.Path) == "" {
			return 0, nil, nil, errors.New("component requires a name or path")
		}
		ports, _ := json.Marshal(c.Ports)
		if c.Ports == nil {
			ports = []byte("[]")
		}
		protocols, _ := json.Marshal(c.Protocols)
		if c.Protocols == nil {
			protocols = []byte("[]")
		}
		var id int64
		err := tx.QueryRow(`
INSERT INTO software_components(task_id, target_id, kind, role, name, path, sha256, version, arch, service_name, process_name, account, ports, protocols, extra)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT (task_id, kind, path, sha256) DO UPDATE SET
  target_id=EXCLUDED.target_id, role=EXCLUDED.role, version=EXCLUDED.version,
  arch=EXCLUDED.arch, service_name=EXCLUDED.service_name, process_name=EXCLUDED.process_name,
  account=EXCLUDED.account, ports=EXCLUDED.ports, protocols=EXCLUDED.protocols,
  extra=EXCLUDED.extra, updated_at=now()
RETURNING id`,
			taskID, targetID, defStr(c.Kind, "other"), defStr(c.Role, ""), defStr(c.Name, filepath.Base(c.Path)),
			c.Path, c.SHA256, c.Version, c.Arch, c.ServiceName, c.ProcessName, c.Account,
			string(ports), string(protocols), jsonOrEmpty(c.Extra, "{}")).Scan(&id)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("save component %q: %w", c.Name, err)
		}
		componentIDs = append(componentIDs, id)
	}

	entrypointIDs := make([]int64, 0, len(in.Entrypoints))
	for _, e := range in.Entrypoints {
		if e.ComponentIndex < 0 || e.ComponentIndex >= len(componentIDs) {
			return 0, nil, nil, fmt.Errorf("entrypoint %q references component index %d out of range", e.Address, e.ComponentIndex)
		}
		var id int64
		err := tx.QueryRow(`
INSERT INTO software_entrypoints(task_id, component_id, kind, address, protocol, input_format, auth_required, trust_boundary, sample_path, extra)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (task_id, component_id, kind, address, protocol) DO UPDATE SET
  input_format=EXCLUDED.input_format, auth_required=EXCLUDED.auth_required,
  trust_boundary=EXCLUDED.trust_boundary, sample_path=EXCLUDED.sample_path,
  extra=EXCLUDED.extra, updated_at=now()
RETURNING id`,
			taskID, componentIDs[e.ComponentIndex], defStr(e.Kind, "other"), e.Address, e.Protocol,
			e.InputFormat, e.AuthRequired, e.TrustBoundary, e.SamplePath, jsonOrEmpty(e.Extra, "{}")).Scan(&id)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("save entrypoint %q: %w", e.Address, err)
		}
		entrypointIDs = append(entrypointIDs, id)
	}

	for _, sc := range in.LocalScope {
		if strings.TrimSpace(sc.Value) == "" {
			continue
		}
		source := defStr(sc.Source, "resolver")
		if source != "resolver" && source != "user" && source != "agent" && source != "system" {
			source = "resolver"
		}
		if _, err := tx.Exec(`
INSERT INTO task_local_scope(task_id, kind, value, source, reason)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (task_id, kind, value) DO UPDATE SET source=EXCLUDED.source, reason=EXCLUDED.reason`,
			taskID, defStr(sc.Kind, "dir"), sc.Value, source, sc.Reason); err != nil {
			return 0, nil, nil, fmt.Errorf("save local scope: %w", err)
		}
	}
	for _, a := range in.Attachments {
		if strings.TrimSpace(a.Path) == "" {
			continue
		}
		if _, err := tx.Exec(`
INSERT INTO task_attachments(task_id, path, sha256, size, kind, description)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (task_id, path) DO UPDATE SET sha256=EXCLUDED.sha256, size=EXCLUDED.size,
  kind=EXCLUDED.kind, description=EXCLUDED.description`,
			taskID, a.Path, a.SHA256, a.Size, defStr(a.Kind, "other"), a.Description); err != nil {
			return 0, nil, nil, fmt.Errorf("save attachment: %w", err)
		}
	}
	if _, err := tx.Exec(`UPDATE task_ics SET resolution_status='resolved', last_error='', updated_at=now() WHERE task_id=$1`, taskID); err != nil {
		return 0, nil, nil, err
	}
	return targetID, componentIDs, entrypointIDs, tx.Commit()
}

func defStr(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// GetTarget returns the task's resolved target (nil if none).
func (s *ICSStore) GetTarget(taskID int64) (*SoftwareTarget, error) {
	var t SoftwareTarget
	var resolution []byte
	err := s.db.QueryRow(`
SELECT id, task_id, product, vendor, version, install_root, platform, arch, signature_status, confidence, resolution, created_at, updated_at
FROM software_targets WHERE task_id=$1 ORDER BY id LIMIT 1`, taskID).Scan(
		&t.ID, &t.TaskID, &t.Product, &t.Vendor, &t.Version, &t.InstallRoot, &t.Platform,
		&t.Arch, &t.SignatureStatus, &t.Confidence, &resolution, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.Resolution = resolution
	return &t, nil
}

// ListComponents returns all components of a task.
func (s *ICSStore) ListComponents(taskID int64) ([]*SoftwareComponent, error) {
	rows, err := s.db.Query(`
SELECT id, task_id, target_id, kind, role, name, path, sha256, version, arch, service_name, process_name,
       account, ports, protocols, status, extra, created_at, updated_at
FROM software_components WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SoftwareComponent
	for rows.Next() {
		var c SoftwareComponent
		var ports, protocols, extra []byte
		if err := rows.Scan(&c.ID, &c.TaskID, &c.TargetID, &c.Kind, &c.Role, &c.Name, &c.Path, &c.SHA256,
			&c.Version, &c.Arch, &c.ServiceName, &c.ProcessName, &c.Account, &ports, &protocols,
			&c.Status, &extra, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Ports = decodeInts(ports)
		c.Protocols = decodeStrings(protocols)
		c.Extra = extra
		out = append(out, &c)
	}
	return out, rows.Err()
}

// GetComponent returns one component.
func (s *ICSStore) GetComponent(id int64) (*SoftwareComponent, error) {
	var c SoftwareComponent
	var ports, protocols, extra []byte
	err := s.db.QueryRow(`
SELECT id, task_id, target_id, kind, role, name, path, sha256, version, arch, service_name, process_name,
       account, ports, protocols, status, extra, created_at, updated_at
FROM software_components WHERE id=$1`, id).Scan(&c.ID, &c.TaskID, &c.TargetID, &c.Kind, &c.Role,
		&c.Name, &c.Path, &c.SHA256, &c.Version, &c.Arch, &c.ServiceName, &c.ProcessName, &c.Account,
		&ports, &protocols, &c.Status, &extra, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.Ports = decodeInts(ports)
	c.Protocols = decodeStrings(protocols)
	c.Extra = extra
	return &c, nil
}

// UpdateComponentStatus sets the component's analysis status.
func (s *ICSStore) UpdateComponentStatus(id int64, status string) error {
	_, err := s.db.Exec(`UPDATE software_components SET status=$2, updated_at=now() WHERE id=$1`, id, status)
	return err
}

// ListEntrypoints returns all entrypoints of a task (optionally one component).
func (s *ICSStore) ListEntrypoints(taskID, componentID int64) ([]*SoftwareEntrypoint, error) {
	q := `SELECT id, task_id, component_id, kind, address, protocol, input_format, auth_required,
       trust_boundary, sample_path, status, extra, created_at, updated_at
FROM software_entrypoints WHERE task_id=$1`
	args := []any{taskID}
	if componentID > 0 {
		q += ` AND component_id=$2`
		args = append(args, componentID)
	}
	q += ` ORDER BY id`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SoftwareEntrypoint
	for rows.Next() {
		var e SoftwareEntrypoint
		var auth sql.NullBool
		var extra []byte
		if err := rows.Scan(&e.ID, &e.TaskID, &e.ComponentID, &e.Kind, &e.Address, &e.Protocol, &e.InputFormat,
			&auth, &e.TrustBoundary, &e.SamplePath, &e.Status, &extra, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		if auth.Valid {
			v := auth.Bool
			e.AuthRequired = &v
		}
		e.Extra = extra
		out = append(out, &e)
	}
	return out, rows.Err()
}

// UpdateEntrypointStatus sets the entrypoint's analysis status.
func (s *ICSStore) UpdateEntrypointStatus(id int64, status string) error {
	_, err := s.db.Exec(`UPDATE software_entrypoints SET status=$2, updated_at=now() WHERE id=$1`, id, status)
	return err
}

// --- code-level assets (functions) and fuzz campaigns ---

// FunctionInput is the upsert payload for a code-level asset.
type FunctionInput struct {
	TaskID      int64
	ComponentID int64
	Name        string
	RVA         string
	Address     string
	Size        int64
	Signature   string
	Purpose     string
	Origin      string
	Status      string
	Extra       json.RawMessage
}

// UpsertFunction records a function/handler/code block under a component.
func (s *ICSStore) UpsertFunction(ctx context.Context, in FunctionInput) (*SoftwareFunction, error) {
	if in.TaskID <= 0 || in.ComponentID <= 0 || strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("task_id, component_id and function name are required")
	}
	origin := strings.ToLower(strings.TrimSpace(in.Origin))
	switch origin {
	case "resolver", "recon", "static", "fuzz", "dynamic", "manual":
	default:
		origin = "static"
	}
	status := strings.ToLower(strings.TrimSpace(in.Status))
	switch status {
	case "identified", "analyzed", "fuzz_target", "fuzz_done", "excluded":
	default:
		status = "identified"
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO software_functions(task_id, component_id, name, rva, address, size, signature, purpose, origin, status, extra)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (task_id, component_id, name, rva) DO UPDATE SET
  address=EXCLUDED.address, size=EXCLUDED.size, signature=EXCLUDED.signature,
  purpose=EXCLUDED.purpose, origin=EXCLUDED.origin, status=EXCLUDED.status,
  extra=EXCLUDED.extra, updated_at=now()
RETURNING id`,
		in.TaskID, in.ComponentID, strings.TrimSpace(in.Name), strings.TrimSpace(in.RVA),
		strings.TrimSpace(in.Address), in.Size, in.Signature, in.Purpose, origin, status,
		jsonOrEmpty(in.Extra, "{}")).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetFunction(id)
}

// GetFunction returns one code-level asset.
func (s *ICSStore) GetFunction(id int64) (*SoftwareFunction, error) {
	var f SoftwareFunction
	var extra []byte
	err := s.db.QueryRow(`
SELECT id, task_id, component_id, name, COALESCE(rva,''), COALESCE(address,''), size, COALESCE(signature,''),
       COALESCE(purpose,''), origin, status, extra, created_at, updated_at
FROM software_functions WHERE id=$1`, id).Scan(&f.ID, &f.TaskID, &f.ComponentID, &f.Name, &f.RVA, &f.Address,
		&f.Size, &f.Signature, &f.Purpose, &f.Origin, &f.Status, &extra, &f.CreatedAt, &f.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f.Extra = extra
	return &f, nil
}

// ListFunctions lists a task's code-level assets, optionally limited to one component.
func (s *ICSStore) ListFunctions(taskID, componentID int64) ([]*SoftwareFunction, error) {
	q := `SELECT id FROM software_functions WHERE task_id=$1`
	args := []any{taskID}
	if componentID > 0 {
		q += ` AND component_id=$2`
		args = append(args, componentID)
	}
	q += ` ORDER BY id`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*SoftwareFunction, 0, len(ids))
	for _, id := range ids {
		f, err := s.GetFunction(id)
		if err != nil {
			return nil, err
		}
		if f != nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// FuzzCampaignInput is the upsert payload for a fuzz campaign.
type FuzzCampaignInput struct {
	TaskID      int64
	ComponentID *int64
	FunctionID  *int64
	Name        string
	TargetPath  string
	HarnessPath string
	CorpusDir   string
	RunArgs     string
	Status      string
	Crashes     int
	ArtifactID  *int64
	Detail      string
	StartedAt   *time.Time
	EndedAt     *time.Time
}

// UpsertFuzzCampaign records or updates a fuzz campaign by (task, name).
func (s *ICSStore) UpsertFuzzCampaign(ctx context.Context, in FuzzCampaignInput) (*FuzzCampaign, error) {
	if in.TaskID <= 0 || strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("task_id and campaign name are required")
	}
	status := strings.ToLower(strings.TrimSpace(in.Status))
	switch status {
	case "planned", "running", "stopped", "crashed", "failed", "done":
	default:
		status = "planned"
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO fuzz_campaigns(task_id, component_id, function_id, name, target_path, harness_path, corpus_dir,
  run_args, status, crashes, artifact_id, detail, started_at, ended_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
ON CONFLICT (task_id, name) DO UPDATE SET
  component_id=EXCLUDED.component_id, function_id=EXCLUDED.function_id,
  target_path=EXCLUDED.target_path, harness_path=EXCLUDED.harness_path,
  corpus_dir=EXCLUDED.corpus_dir, run_args=EXCLUDED.run_args, status=EXCLUDED.status,
  crashes=EXCLUDED.crashes, artifact_id=EXCLUDED.artifact_id, detail=EXCLUDED.detail,
  started_at=COALESCE(EXCLUDED.started_at, fuzz_campaigns.started_at),
  ended_at=COALESCE(EXCLUDED.ended_at, fuzz_campaigns.ended_at), updated_at=now()
RETURNING id`,
		in.TaskID, in.ComponentID, in.FunctionID, strings.TrimSpace(in.Name), in.TargetPath,
		in.HarnessPath, in.CorpusDir, in.RunArgs, status, in.Crashes, in.ArtifactID,
		in.Detail, in.StartedAt, in.EndedAt).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetFuzzCampaign(id)
}

// GetFuzzCampaign returns one campaign.
func (s *ICSStore) GetFuzzCampaign(id int64) (*FuzzCampaign, error) {
	var c FuzzCampaign
	var compID, fnID, artID sql.NullInt64
	var started, ended sql.NullTime
	err := s.db.QueryRow(`
SELECT id, task_id, component_id, function_id, name, COALESCE(target_path,''), COALESCE(harness_path,''),
       COALESCE(corpus_dir,''), COALESCE(run_args,''), status, crashes, artifact_id, COALESCE(detail,''),
       started_at, ended_at, created_at, updated_at
FROM fuzz_campaigns WHERE id=$1`, id).Scan(&c.ID, &c.TaskID, &compID, &fnID, &c.Name, &c.TargetPath,
		&c.HarnessPath, &c.CorpusDir, &c.RunArgs, &c.Status, &c.Crashes, &artID, &c.Detail,
		&started, &ended, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if compID.Valid {
		v := compID.Int64
		c.ComponentID = &v
	}
	if fnID.Valid {
		v := fnID.Int64
		c.FunctionID = &v
	}
	if artID.Valid {
		v := artID.Int64
		c.ArtifactID = &v
	}
	if started.Valid {
		v := started.Time
		c.StartedAt = &v
	}
	if ended.Valid {
		v := ended.Time
		c.EndedAt = &v
	}
	return &c, nil
}

// ListFuzzCampaigns lists a task's fuzz campaigns.
func (s *ICSStore) ListFuzzCampaigns(taskID int64) ([]*FuzzCampaign, error) {
	rows, err := s.db.Query(`SELECT id FROM fuzz_campaigns WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*FuzzCampaign, 0, len(ids))
	for _, id := range ids {
		c, err := s.GetFuzzCampaign(id)
		if err != nil {
			return nil, err
		}
		if c != nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// AnalysisAssetSummary is the aggregated ICS asset view for one task: the
// abstract target, its software components, code-level functions, entry points
// and the current hypothesis count. It powers the ICS asset page.
type AnalysisAssetSummary struct {
	TaskID          int64                 `json:"task_id"`
	TaskName        string                `json:"task_name"`
	TaskDescription string                `json:"task_description"`
	Target          *SoftwareTarget       `json:"target,omitempty"`
	Components      []*SoftwareComponent  `json:"components"`
	Functions       []*SoftwareFunction   `json:"functions"`
	Entrypoints     []*SoftwareEntrypoint `json:"entrypoints"`
	Hypotheses      int                   `json:"hypotheses"`
}

// ListAnalysisAssets returns the ICS asset inventory. taskID=0 returns every
// task that has a resolved target (newest first).
func (s *ICSStore) ListAnalysisAssets(ctx context.Context, taskID int64) ([]*AnalysisAssetSummary, error) {
	q := `SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,'')
FROM tasks t JOIN software_targets st ON st.task_id=t.id`
	var args []any
	if taskID > 0 {
		q += ` WHERE t.id=$1`
		args = append(args, taskID)
	}
	q += ` GROUP BY t.id ORDER BY t.id DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type row struct {
		id         int64
		name, desc string
	}
	var tasks []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name, &r.desc); err != nil {
			return nil, err
		}
		tasks = append(tasks, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*AnalysisAssetSummary, 0, len(tasks))
	for _, tr := range tasks {
		target, err := s.GetTarget(tr.id)
		if err != nil {
			return nil, err
		}
		comps, err := s.ListComponents(tr.id)
		if err != nil {
			return nil, err
		}
		fns, err := s.ListFunctions(tr.id, 0)
		if err != nil {
			return nil, err
		}
		eps, err := s.ListEntrypoints(tr.id, 0)
		if err != nil {
			return nil, err
		}
		hyps, err := s.ListHypotheses(tr.id, "")
		if err != nil {
			return nil, err
		}
		out = append(out, &AnalysisAssetSummary{
			TaskID: tr.id, TaskName: tr.name, TaskDescription: tr.desc,
			Target: target, Components: comps, Functions: fns, Entrypoints: eps,
			Hypotheses: len(hyps),
		})
	}
	return out, nil
}

// HypothesisInput is the record_hypothesis payload.
type HypothesisInput struct {
	TaskID           int64
	ExplorationID    int64
	NodeID           *int64
	ComponentID      *int64
	EntrypointID     *int64
	FunctionID       *int64
	Origin           string
	Title            string
	VulnClass        string
	CWE              string
	FunctionName     string
	FunctionRVA      string
	Sink             string
	SourcePath       string
	Precondition     string
	ImpactHypothesis string
	Status           string
	Confidence       string
	StaticEvidence   string
	ProposedTest     string
	Extra            json.RawMessage
}

// RecordHypothesis inserts a hypothesis row.
func (s *ICSStore) RecordHypothesis(ctx context.Context, in HypothesisInput) (*AnalysisHypothesis, error) {
	if strings.TrimSpace(in.Title) == "" {
		return nil, errors.New("hypothesis title is required")
	}
	if in.Status == "" {
		in.Status = "proposed"
	}
	in.Origin = strings.ToLower(strings.TrimSpace(in.Origin))
	switch in.Origin {
	case "static", "fuzz", "dynamic", "manual", "recon":
	default:
		in.Origin = "static"
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO analysis_hypotheses(task_id, exploration_id, node_id, component_id, entrypoint_id, function_id, origin, title, vulnclass, cwe,
  function_name, function_rva, sink, source_path, precondition, impact_hypothesis, status, confidence,
  static_evidence, proposed_test, extra)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21) RETURNING id`,
		in.TaskID, in.ExplorationID, in.NodeID, in.ComponentID, in.EntrypointID, in.FunctionID, in.Origin,
		in.Title, in.VulnClass, in.CWE,
		in.FunctionName, in.FunctionRVA, in.Sink, in.SourcePath, in.Precondition, in.ImpactHypothesis,
		in.Status, in.Confidence, in.StaticEvidence, in.ProposedTest, jsonOrEmpty(in.Extra, "{}")).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetHypothesis(id)
}

// GetHypothesis returns one hypothesis.
func (s *ICSStore) GetHypothesis(id int64) (*AnalysisHypothesis, error) {
	var h AnalysisHypothesis
	var nodeID, compID, epID, fnID sql.NullInt64
	var extra []byte
	err := s.db.QueryRow(`
SELECT id, task_id, exploration_id, node_id, component_id, entrypoint_id, function_id, origin, title, vulnclass, cwe,
       function_name, function_rva, sink, source_path, precondition, impact_hypothesis, status,
       confidence, static_evidence, dynamic_evidence, proposed_test, extra, created_at, updated_at
FROM analysis_hypotheses WHERE id=$1`, id).Scan(&h.ID, &h.TaskID, &h.ExplorationID, &nodeID, &compID, &epID, &fnID,
		&h.Origin, &h.Title, &h.VulnClass, &h.CWE, &h.FunctionName, &h.FunctionRVA, &h.Sink, &h.SourcePath,
		&h.Precondition, &h.ImpactHypothesis, &h.Status, &h.Confidence, &h.StaticEvidence,
		&h.DynamicEvidence, &h.ProposedTest, &extra, &h.CreatedAt, &h.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if nodeID.Valid {
		v := nodeID.Int64
		h.NodeID = &v
	}
	if compID.Valid {
		v := compID.Int64
		h.ComponentID = &v
	}
	if epID.Valid {
		v := epID.Int64
		h.EntrypointID = &v
	}
	if fnID.Valid {
		v := fnID.Int64
		h.FunctionID = &v
	}
	h.Extra = extra
	return &h, nil
}

// ListHypotheses lists a task's hypotheses, optionally filtered by status.
func (s *ICSStore) ListHypotheses(taskID int64, status string) ([]*AnalysisHypothesis, error) {
	q := `SELECT id FROM analysis_hypotheses WHERE task_id=$1`
	args := []any{taskID}
	if strings.TrimSpace(status) != "" {
		q += ` AND status=$2`
		args = append(args, status)
	}
	q += ` ORDER BY id`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*AnalysisHypothesis, 0, len(ids))
	for _, id := range ids {
		h, err := s.GetHypothesis(id)
		if err != nil {
			return nil, err
		}
		if h != nil {
			out = append(out, h)
		}
	}
	return out, nil
}

// UpdateHypothesisPatch is the mutable part of a hypothesis.
type UpdateHypothesisPatch struct {
	Status           *string
	DynamicEvidence  *string
	Sink             *string
	SourcePath       *string
	Precondition     *string
	ImpactHypothesis *string
	Confidence       *string
	StaticEvidence   *string
	ProposedTest     *string
	Extra            json.RawMessage
}

// UpdateHypothesis applies a patch and returns the new row.
func (s *ICSStore) UpdateHypothesis(ctx context.Context, id int64, p UpdateHypothesisPatch) (*AnalysisHypothesis, error) {
	sets := []string{}
	args := []any{id}
	add := func(col string, v any) {
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s=$%d", col, len(args)))
	}
	if p.Status != nil {
		add("status", *p.Status)
	}
	if p.DynamicEvidence != nil {
		add("dynamic_evidence", *p.DynamicEvidence)
	}
	if p.Sink != nil {
		add("sink", *p.Sink)
	}
	if p.SourcePath != nil {
		add("source_path", *p.SourcePath)
	}
	if p.Precondition != nil {
		add("precondition", *p.Precondition)
	}
	if p.ImpactHypothesis != nil {
		add("impact_hypothesis", *p.ImpactHypothesis)
	}
	if p.Confidence != nil {
		add("confidence", *p.Confidence)
	}
	if p.StaticEvidence != nil {
		add("static_evidence", *p.StaticEvidence)
	}
	if p.ProposedTest != nil {
		add("proposed_test", *p.ProposedTest)
	}
	if len(p.Extra) > 0 {
		add("extra", string(p.Extra))
	}
	if len(sets) == 0 {
		return s.GetHypothesis(id)
	}
	sets = append(sets, "updated_at=now()")
	q := "UPDATE analysis_hypotheses SET " + strings.Join(sets, ", ") + " WHERE id=$1"
	if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
		return nil, err
	}
	return s.GetHypothesis(id)
}

// ArtifactInput is the attach_artifact payload.
type ArtifactInput struct {
	TaskID        int64
	FindingNodeID *int64
	HypothesisID  *int64
	Kind          string
	Path          string
	SHA256        string
	Size          int64
	Description   string
	CreatedBy     string
	Verified      bool
}

// AttachArtifact inserts an artifact row.
func (s *ICSStore) AttachArtifact(ctx context.Context, in ArtifactInput) (*EvidenceArtifact, error) {
	if strings.TrimSpace(in.Kind) == "" || strings.TrimSpace(in.Path) == "" {
		return nil, errors.New("artifact kind and path are required")
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO evidence_artifacts(task_id, finding_node_id, hypothesis_id, kind, path, sha256, size, description, created_by, verified, verified_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,CASE WHEN $10 THEN now() ELSE NULL END) RETURNING id`,
		in.TaskID, in.FindingNodeID, in.HypothesisID, in.Kind, in.Path, in.SHA256, in.Size,
		in.Description, in.CreatedBy, in.Verified).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetArtifact(id)
}

// GetArtifact returns one artifact.
func (s *ICSStore) GetArtifact(id int64) (*EvidenceArtifact, error) {
	var a EvidenceArtifact
	var finding, hyp sql.NullInt64
	var verifiedAt sql.NullTime
	err := s.db.QueryRow(`
SELECT id, task_id, finding_node_id, hypothesis_id, kind, path, sha256, size, description, created_by,
       verified, verified_at, created_at
FROM evidence_artifacts WHERE id=$1`, id).Scan(&a.ID, &a.TaskID, &finding, &hyp, &a.Kind, &a.Path,
		&a.SHA256, &a.Size, &a.Description, &a.CreatedBy, &a.Verified, &verifiedAt, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if finding.Valid {
		v := finding.Int64
		a.FindingNodeID = &v
	}
	if hyp.Valid {
		v := hyp.Int64
		a.HypothesisID = &v
	}
	if verifiedAt.Valid {
		v := verifiedAt.Time
		a.VerifiedAt = &v
	}
	return &a, nil
}

// ListArtifacts lists artifacts for a task, optionally filtered by finding node
// or hypothesis.
func (s *ICSStore) ListArtifacts(taskID int64, findingNodeID, hypothesisID int64) ([]*EvidenceArtifact, error) {
	q := `SELECT id FROM evidence_artifacts WHERE task_id=$1`
	args := []any{taskID}
	if findingNodeID > 0 {
		q += ` AND finding_node_id=$2`
		args = append(args, findingNodeID)
	}
	if hypothesisID > 0 {
		q += fmt.Sprintf(` AND hypothesis_id=$%d`, len(args)+1)
		args = append(args, hypothesisID)
	}
	q += ` ORDER BY id`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*EvidenceArtifact, 0, len(ids))
	for _, id := range ids {
		a, err := s.GetArtifact(id)
		if err != nil {
			return nil, err
		}
		if a != nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// VerifyArtifact marks an artifact verified after the caller checked its hash
// and structure.
func (s *ICSStore) VerifyArtifact(id int64) error {
	_, err := s.db.Exec(`UPDATE evidence_artifacts SET verified=true, verified_at=now() WHERE id=$1`, id)
	return err
}

// LinkArtifactsToHypothesis binds an artifact to a hypothesis.
func (s *ICSStore) LinkArtifactsToHypothesis(artifactID, hypothesisID int64) error {
	_, err := s.db.Exec(`UPDATE evidence_artifacts SET hypothesis_id=$2 WHERE id=$1`, artifactID, hypothesisID)
	return err
}

// LinkArtifactsToFinding attaches verified artifacts to a finding node.
func (s *ICSStore) LinkArtifactsToFinding(taskID, findingNodeID int64, ids []int64) error {
	for _, id := range ids {
		if _, err := s.db.Exec(`UPDATE evidence_artifacts SET finding_node_id=$2 WHERE id=$1 AND task_id=$3`, id, findingNodeID, taskID); err != nil {
			return err
		}
	}
	return nil
}

// VerifiedArtifactCount counts verified artifacts bound to a finding node.
func (s *ICSStore) VerifiedArtifactCount(taskID, findingNodeID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM evidence_artifacts WHERE task_id=$1 AND finding_node_id=$2 AND verified=true`,
		taskID, findingNodeID).Scan(&n)
	return n, err
}

// AddLocalScope upserts a local scope entry.
func (s *ICSStore) AddLocalScope(taskID int64, kind, value, source, reason string) error {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	if source == "" {
		source = "resolver"
	}
	_, err := s.db.Exec(`
INSERT INTO task_local_scope(task_id, kind, value, source, reason)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (task_id, kind, value) DO UPDATE SET source=EXCLUDED.source, reason=EXCLUDED.reason`,
		taskID, kind, value, source, reason)
	return err
}

// ListLocalScope returns all local scope entries for a task.
func (s *ICSStore) ListLocalScope(taskID int64) ([]*LocalScope, error) {
	rows, err := s.db.Query(`SELECT id, task_id, kind, value, source, reason, created_at FROM task_local_scope WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LocalScope
	for rows.Next() {
		var l LocalScope
		if err := rows.Scan(&l.ID, &l.TaskID, &l.Kind, &l.Value, &l.Source, &l.Reason, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &l)
	}
	return out, rows.Err()
}

// ListAttachments returns the task's indexed attachments.
func (s *ICSStore) ListAttachments(taskID int64) ([]*TaskAttachment, error) {
	rows, err := s.db.Query(`SELECT id, task_id, path, sha256, size, kind, description, created_at FROM task_attachments WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TaskAttachment
	for rows.Next() {
		var a TaskAttachment
		if err := rows.Scan(&a.ID, &a.TaskID, &a.Path, &a.SHA256, &a.Size, &a.Kind, &a.Description, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// ListToolStatus returns every recorded capability status.
func (s *ICSStore) ListToolStatus() ([]*AnalysisToolStatus, error) {
	rows, err := s.db.Query(`SELECT tool_key, status, version, path, detail, source, last_probe_at FROM analysis_tool_status ORDER BY tool_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AnalysisToolStatus
	for rows.Next() {
		var t AnalysisToolStatus
		if err := rows.Scan(&t.ToolKey, &t.Status, &t.Version, &t.Path, &t.Detail, &t.Source, &t.LastProbeAt); err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// UpsertToolStatus records a probe result.
func (s *ICSStore) UpsertToolStatus(t AnalysisToolStatus) error {
	if t.Source == "" {
		t.Source = "probe"
	}
	_, err := s.db.Exec(`
INSERT INTO analysis_tool_status(tool_key, status, version, path, detail, source, last_probe_at)
VALUES ($1,$2,$3,$4,$5,$6,now())
ON CONFLICT (tool_key) DO UPDATE SET status=EXCLUDED.status, version=EXCLUDED.version,
  path=EXCLUDED.path, detail=EXCLUDED.detail, source=EXCLUDED.source, last_probe_at=now()`,
		t.ToolKey, t.Status, t.Version, t.Path, t.Detail, t.Source)
	return err
}

// SetManualToolStatus lets an operator override the probe state.
func (s *ICSStore) SetManualToolStatus(toolKey, status, detail string) error {
	_, err := s.db.Exec(`
INSERT INTO analysis_tool_status(tool_key, status, detail, source, last_probe_at)
VALUES ($1,$2,$3,'manual',now())
ON CONFLICT (tool_key) DO UPDATE SET status=EXCLUDED.status, detail=EXCLUDED.detail,
  source='manual', last_probe_at=now()`, toolKey, status, detail)
	return err
}

// WorkflowStatus computes the compact situation block. It is intentionally a
// set of small queries; the table sizes are per-task and bounded.
func (s *ICSStore) WorkflowStatus(taskID int64) (*WorkflowStatus, error) {
	w := &WorkflowStatus{TaskID: taskID, Stage: "resolve"}
	if ics, err := s.GetICSTask(taskID); err != nil {
		return nil, err
	} else if ics != nil {
		w.Stage = ics.Stage
	}
	target, err := s.GetTarget(taskID)
	if err != nil {
		return nil, err
	}
	w.Target = target
	if target == nil {
		w.Stage = "resolve"
		return w, nil
	}
	count := func(q string, args ...any) (int, error) {
		var n int
		err := s.db.QueryRow(q, args...).Scan(&n)
		return n, err
	}
	if w.Components.Total, err = count(`SELECT count(*) FROM software_components WHERE task_id=$1`, taskID); err != nil {
		return nil, err
	}
	statusCounts := map[string]int{}
	rows, err := s.db.Query(`SELECT status, count(*) FROM software_components WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		statusCounts[st] = n
	}
	rows.Close()
	w.Components.Mapped = statusCounts["mapped"]
	w.Components.StaticDone = statusCounts["static_done"]
	w.Components.DynamicDone = statusCounts["dynamic_done"]
	w.Components.Untested = statusCounts["untested"]
	if w.Entrypoints.Total, err = count(`SELECT count(*) FROM software_entrypoints WHERE task_id=$1`, taskID); err != nil {
		return nil, err
	}
	epCounts := map[string]int{}
	rows, err = s.db.Query(`SELECT status, count(*) FROM software_entrypoints WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		epCounts[st] = n
	}
	rows.Close()
	w.Entrypoints.Open = epCounts["open"]
	w.Entrypoints.StaticDone = epCounts["static_done"]
	w.Entrypoints.DynamicDone = epCounts["dynamic_done"]
	if w.Functions.Total, err = count(`SELECT count(*) FROM software_functions WHERE task_id=$1`, taskID); err != nil {
		return nil, err
	}
	fnCounts := map[string]int{}
	rows, err = s.db.Query(`SELECT status, count(*) FROM software_functions WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		fnCounts[st] = n
	}
	rows.Close()
	w.Functions.Analyzed = fnCounts["analyzed"]
	w.Functions.FuzzTarget = fnCounts["fuzz_target"]
	w.Functions.FuzzDone = fnCounts["fuzz_done"]
	if w.Fuzz.Total, err = count(`SELECT count(*) FROM fuzz_campaigns WHERE task_id=$1`, taskID); err != nil {
		return nil, err
	}
	fuzzCounts := map[string]int{}
	rows, err = s.db.Query(`SELECT status, count(*) FROM fuzz_campaigns WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		fuzzCounts[st] = n
	}
	rows.Close()
	w.Fuzz.Running = fuzzCounts["running"]
	w.Fuzz.Crashed = fuzzCounts["crashed"]
	if w.Hypotheses.Total, err = count(`SELECT count(*) FROM analysis_hypotheses WHERE task_id=$1`, taskID); err != nil {
		return nil, err
	}
	hypCounts := map[string]int{}
	rows, err = s.db.Query(`SELECT status, count(*) FROM analysis_hypotheses WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		hypCounts[st] = n
	}
	rows.Close()
	w.Hypotheses.Proposed = hypCounts["proposed"]
	w.Hypotheses.StaticSupported = hypCounts["static_supported"]
	w.Hypotheses.DynamicConfirmed = hypCounts["dynamic_confirmed"]
	w.Hypotheses.DynamicRefuted = hypCounts["dynamic_refuted"]
	w.Hypotheses.Refuted = hypCounts["refuted"]
	w.Hypotheses.NeedsInfo = hypCounts["needs_info"]
	if w.Findings.Total, err = count(`SELECT count(*) FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
JOIN tasks t ON t.exploration_id=n.exploration_id WHERE t.id=$1`, taskID); err != nil {
		return nil, err
	}
	if w.Findings.Executed, err = count(`SELECT count(*) FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
JOIN tasks t ON t.exploration_id=n.exploration_id WHERE t.id=$1 AND f.proof_basis LIKE 'executed-%'`, taskID); err != nil {
		return nil, err
	}
	w.Findings.StaticOnly = w.Findings.Total - w.Findings.Executed
	if w.Artifacts.Total, err = count(`SELECT count(*) FROM evidence_artifacts WHERE task_id=$1`, taskID); err != nil {
		return nil, err
	}
	if w.Artifacts.Verified, err = count(`SELECT count(*) FROM evidence_artifacts WHERE task_id=$1 AND verified=true`, taskID); err != nil {
		return nil, err
	}

	// Advisory stage derivation. The planner still decides what to dispatch.
	switch {
	case w.Hypotheses.StaticSupported > 0:
		w.Stage = "dynamic"
	case w.Functions.FuzzTarget > w.Functions.FuzzDone || w.Fuzz.Running > 0:
		w.Stage = "fuzz"
	case w.Entrypoints.Total > w.Entrypoints.StaticDone+w.Entrypoints.DynamicDone && w.Components.Total > 0:
		w.Stage = "static"
	case w.Components.Total > 0:
		w.Stage = "surface"
	}
	if w.Hypotheses.DynamicConfirmed > 0 || w.Findings.Total > 0 {
		w.Stage = "impact"
	}
	if w.Findings.Total > 0 && w.Findings.Executed > 0 {
		w.Stage = "verify"
	}
	if w.Stage == "" {
		w.Stage = "surface"
	}
	if w.Components.Total == 0 {
		w.Blockers = append(w.Blockers, "no components discovered")
	}
	if w.Entrypoints.Total == 0 && w.Components.Total > 0 {
		w.Blockers = append(w.Blockers, "no entrypoints mapped")
	}
	if w.Hypotheses.StaticSupported > 0 && w.Artifacts.Verified == 0 {
		w.Blockers = append(w.Blockers, "static hypotheses await dynamic validation")
	}
	return w, nil
}

// VerifyICSFindingProof is the ICS proof gate: a finding proves a goal only
// when it was obtained by execution and has at least one server-verified
// artifact. Static-only findings stay recorded but cannot prove a confirmed
// vulnerability goal.
func (s *ICSStore) VerifyICSFindingProof(ctx context.Context, taskID, nodeID int64) (*FindingProofCheck, error) {
	var findingID int64
	var compID sql.NullInt64
	var proofBasis string
	err := s.db.QueryRowContext(ctx, `SELECT id, component_id, COALESCE(proof_basis,'') FROM findings WHERE node_id=$1`, nodeID).
		Scan(&findingID, &compID, &proofBasis)
	if errors.Is(err, sql.ErrNoRows) {
		return &FindingProofCheck{Proven: false, Reason: "no ICS finding record for this node"}, nil
	}
	if err != nil {
		return nil, err
	}
	if !compID.Valid {
		return &FindingProofCheck{Proven: false, FindingID: findingID, Reason: "ICS finding has no linked software component"}, nil
	}
	if !strings.HasPrefix(strings.ToLower(proofBasis), "executed-") {
		return &FindingProofCheck{Proven: false, FindingID: findingID, Reason: "finding proof basis is " + proofBasis + "; only executed-lab/executed-live can prove a confirmed-vulnerability goal"}, nil
	}
	n, err := s.VerifiedArtifactCount(taskID, nodeID)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return &FindingProofCheck{Proven: false, FindingID: findingID, Reason: "finding has no verified evidence artifact"}, nil
	}
	return &FindingProofCheck{Proven: true, FindingID: findingID, Reason: fmt.Sprintf("%d verified artifact(s), proof basis %s", n, proofBasis)}, nil
}

// HashFile returns the SHA-256 and size of a file.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// SortedUnique returns sorted unique non-empty strings (small helper for
// deterministic output).
func SortedUnique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
