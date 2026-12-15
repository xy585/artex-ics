package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// ICS API: target inventory, workflow situation, hypotheses/artifacts, and the
// analysis-tool capability page. All routes are authenticated by the normal mux
// middleware; the handlers only read/operate on the caller's task.

func (s *Server) registerICSRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/analysis-tools", s.icsAnalysisTools)
	mux.HandleFunc("POST /api/analysis-tools/recheck", s.icsRecheckTools)
	mux.HandleFunc("GET /api/tasks/{id}/target", s.icsTaskTarget)
	mux.HandleFunc("POST /api/tasks/{id}/resolve-target", s.icsResolveTarget)
	mux.HandleFunc("GET /api/tasks/{id}/workflow", s.icsTaskWorkflow)
	mux.HandleFunc("GET /api/tasks/{id}/hypotheses", s.icsTaskHypotheses)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts", s.icsTaskArtifacts)
	mux.HandleFunc("GET /api/tasks/{id}/components", s.icsTaskComponents)
	mux.HandleFunc("GET /api/tasks/{id}/entrypoints", s.icsTaskEntrypoints)
	mux.HandleFunc("GET /api/tasks/{id}/functions", s.icsTaskFunctions)
	mux.HandleFunc("GET /api/tasks/{id}/fuzz-campaigns", s.icsTaskFuzzCampaigns)
	mux.HandleFunc("GET /api/analysis-assets", s.icsAnalysisAssets)
}

func (s *Server) icsDB() *db.DB {
	if s == nil || s.m == nil {
		return nil
	}
	return s.m.PG()
}

func (s *Server) icsAnalysisTools(w http.ResponseWriter, r *http.Request) {
	pg := s.icsDB()
	if pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if strings.EqualFold(r.URL.Query().Get("recheck"), "1") || strings.EqualFold(r.URL.Query().Get("recheck"), "true") {
		if _, err := agent.ProbeAnalysisTools(r.Context(), pg); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	statuses, err := pg.ICS().ListToolStatus()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defs := map[string]agent.AnalysisToolDef{}
	for _, d := range agent.DefaultAnalysisTools() {
		defs[d.Key] = d
	}
	out := make([]map[string]any, 0, len(statuses))
	for _, st := range statuses {
		d := defs[st.ToolKey]
		out = append(out, map[string]any{
			"key": st.ToolKey, "name": d.Name, "category": d.Category, "status": st.Status,
			"version": st.Version, "path": st.Path, "detail": st.Detail, "source": st.Source,
			"last_probe_at": st.LastProbeAt, "required_for": d.RequiredFor,
			"description": d.Description, "install_hint": d.InstallHint, "install_url": d.InstallURL,
			"configure_hint": d.ConfigureHint, "tools_hint": d.ToolsHint,
		})
	}
	writeJSON(w, 200, map[string]any{"tools": out})
}

func (s *Server) icsRecheckTools(w http.ResponseWriter, r *http.Request) {
	pg := s.icsDB()
	if pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if _, err := agent.ProbeAnalysisTools(ctx, pg); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.icsAnalysisTools(w, r)
}

func (s *Server) icsTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return 0, false
	}
	t, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return 0, false
	}
	if t.TaskKind != "ics" {
		writeErr(w, 400, "not an ICS task")
		return 0, false
	}
	return id, true
}

func (s *Server) icsTaskTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	ics := s.icsDB().ICS()
	icsTask, err := ics.GetICSTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	target, err := ics.GetTarget(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	components, _ := ics.ListComponents(id)
	entrypoints, _ := ics.ListEntrypoints(id, 0)
	functions, _ := ics.ListFunctions(id, 0)
	fuzzCampaigns, _ := ics.ListFuzzCampaigns(id)
	scope, _ := ics.ListLocalScope(id)
	attachments, _ := ics.ListAttachments(id)
	writeJSON(w, 200, map[string]any{
		"task": icsTask, "target": target, "components": components,
		"entrypoints": entrypoints, "functions": functions, "fuzz_campaigns": fuzzCampaigns,
		"local_scope": scope, "attachments": attachments,
	})
}

func (s *Server) icsTaskWorkflow(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	st, err := s.icsDB().ICS().WorkflowStatus(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) icsTaskHypotheses(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	items, err := s.icsDB().ICS().ListHypotheses(id, strings.TrimSpace(r.URL.Query().Get("status")))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hypotheses": items})
}

func (s *Server) icsTaskArtifacts(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	items, err := s.icsDB().ICS().ListArtifacts(id, 0, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"artifacts": items})
}

func (s *Server) icsTaskComponents(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	items, err := s.icsDB().ICS().ListComponents(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"components": items})
}

func (s *Server) icsTaskEntrypoints(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	var compID int64
	_, _ = fmt.Sscan(r.URL.Query().Get("component_id"), &compID)
	items, err := s.icsDB().ICS().ListEntrypoints(id, compID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"entrypoints": items})
}

func (s *Server) icsTaskFuzzCampaigns(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	items, err := s.icsDB().ICS().ListFuzzCampaigns(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"fuzz_campaigns": items})
}

func (s *Server) icsTaskFunctions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	var compID int64
	_, _ = fmt.Sscan(r.URL.Query().Get("component_id"), &compID)
	items, err := s.icsDB().ICS().ListFunctions(id, compID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"functions": items})
}

// icsAnalysisAssets returns the aggregated target → component → function /
// entrypoint inventory used by the ICS asset page. task_id=0 lists every task.
func (s *Server) icsAnalysisAssets(w http.ResponseWriter, r *http.Request) {
	pg := s.icsDB()
	if pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var taskID int64
	_, _ = fmt.Sscan(r.URL.Query().Get("task_id"), &taskID)
	items, err := pg.ICS().ListAnalysisAssets(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"tasks": items})
}

// icsResolveTarget re-runs the read-only resolver for a task whose first
// resolution failed or was ambiguous. On success it restarts the engine so the
// normal planning loop can proceed.
func (s *Server) icsResolveTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := s.icsTaskID(w, r)
	if !ok {
		return
	}
	t, _ := s.m.Task(strconv.FormatInt(id, 10))
	icsTask, err := s.icsDB().ICS().GetICSTask(id)
	if err != nil || icsTask == nil {
		writeErr(w, 500, "read ICS task failed")
		return
	}
	// Allow the operator to override the target request in the retry.
	var body struct {
		Target         string `json:"target"`
		Goals          string `json:"goals"`
		SoftwareName   string `json:"software_name"`
		InstallPath    string `json:"install_path"`
		AttachmentsDir string `json:"attachments_dir"`
		Notes          string `json:"notes"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	target := strings.TrimSpace(body.Target)
	if target == "" {
		target = strings.TrimSpace(body.SoftwareName)
	}
	if target == "" {
		target = icsTask.Target
	}
	goals := strings.TrimSpace(body.Goals)
	if goals == "" {
		goals = icsTask.Goals
	}
	if strings.TrimSpace(body.InstallPath) == "" {
		body.InstallPath = icsTask.InstallPath
	}
	if strings.TrimSpace(body.AttachmentsDir) == "" {
		body.AttachmentsDir = icsTask.AttachmentsDir
	}
	if strings.TrimSpace(body.Notes) == "" {
		body.Notes = icsTask.Notes
	}
	// Update the stored request (plain statements; the task row already exists).
	if _, err := s.icsDB().Exec(`UPDATE task_ics SET software_name=$2, target_text=$2, goals_text=$3, install_path=$4, attachments_dir=$5, notes=$6,
		resolution_status='pending', last_error='', stage='resolve', updated_at=now() WHERE task_id=$1`,
		id, strings.TrimSpace(target), strings.TrimSpace(goals), strings.TrimSpace(body.InstallPath),
		strings.TrimSpace(body.AttachmentsDir), strings.TrimSpace(body.Notes)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	res, err := s.resolveICSTask(ctx, t, func(a db.Activity) { s.engine.emitActivity(t, a) })
	if err != nil {
		_ = s.icsDB().ICS().SetResolutionStatus(id, "needs_operator", err.Error())
		writeErr(w, 422, err.Error())
		return
	}
	_ = s.icsDB().ICS().SetStage(id, "surface")
	// Revive the task and run the normal bootstrap (goals + engine). The resolver
	// is skipped on the second start because resolution_status is now resolved.
	_ = s.m.SetTaskStatus(t.ID, "running")
	go s.startTaskEngine(t)
	writeJSON(w, 200, map[string]any{
		"target": res.Target, "components": res.Components, "entrypoints": res.Entrypoints,
		"local_scope": res.LocalScope, "attachments": res.Attachments,
	})
}
