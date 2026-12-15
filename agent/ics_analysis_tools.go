package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ICS analysis tools: hypotheses, evidence artifacts, the workflow situation
// block, and compact inventory queries. All writes go through the ICS store;
// the workflow gates live here so the model cannot skip the evidence ladder.

func (t *ToolSet) ICSAnalysisTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.recordHypothesis(), t.updateHypothesis(), t.listHypotheses(), t.getHypothesis(),
		t.attachArtifact(), t.verifyArtifact(), t.listArtifacts(),
		t.workflowStatusTool(), t.listSoftwareComponents(), t.listEntrypointsTool(),
		t.upsertFunctionTool(), t.listFunctionsTool(),
		t.recordFuzzCampaignTool(), t.listFuzzCampaignsTool(), t.recordFuzzCrashTool(),
	}
}

func (t *ToolSet) recordHypothesis() actool.CoreTool {
	return writeRawTool("record_hypothesis",
		"Record a static-analysis hypothesis: an attacker-controlled input traced to an unsafe sink. This is NOT a confirmed vulnerability. Requires a component and static evidence (function/RVA, source→sink, decompiled evidence). The workflow only allows dynamic validation for static_supported hypotheses.",
		obj(map[string]any{
			"title":             str("one-line hypothesis title"),
			"vulnclass":         str("vulnerability class, e.g. stack-buffer-overflow"),
			"cwe":               str("CWE id, e.g. CWE-121"),
			"component_id":      intp("software component id"),
			"entrypoint_id":     intp("optional software entrypoint id"),
			"function_id":       intp("optional software_functions id"),
			"origin":            str("where the clue came from: static|fuzz|dynamic|recon|manual (default static)"),
			"function_name":     str("function name"),
			"function_rva":      str("function RVA/address"),
			"sink":              str("unsafe sink expression/call"),
			"source_path":       str("input source → sink path"),
			"precondition":      str("reachability/auth/precondition"),
			"impact_hypothesis": str("expected impact"),
			"confidence":        str("observed|inferred (default inferred)"),
			"static_evidence":   str("decompiled snippet, xrefs and file hash evidence"),
			"proposed_test":     str("minimal dynamic test: input, trigger, breakpoint"),
			"intent_id":         intp("optional current intent id"),
		}, "title", "component_id", "sink", "source_path", "static_evidence"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				Title            string `json:"title"`
				VulnClass        string `json:"vulnclass"`
				CWE              string `json:"cwe"`
				ComponentID      int64  `json:"component_id"`
				EntrypointID     int64  `json:"entrypoint_id"`
				FunctionID       int64  `json:"function_id"`
				Origin           string `json:"origin"`
				FunctionName     string `json:"function_name"`
				FunctionRVA      string `json:"function_rva"`
				Sink             string `json:"sink"`
				SourcePath       string `json:"source_path"`
				Precondition     string `json:"precondition"`
				ImpactHypothesis string `json:"impact_hypothesis"`
				Confidence       string `json:"confidence"`
				StaticEvidence   string `json:"static_evidence"`
				ProposedTest     string `json:"proposed_test"`
				IntentID         int64  `json:"intent_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Title) == "" || a.ComponentID <= 0 {
				return actool.Errorf("title and component_id are required"), nil
			}
			comp, err := t.ics.GetComponent(a.ComponentID)
			if err != nil || comp == nil || comp.TaskID != t.taskID {
				return actool.Errorf("component_id must be a component of this task"), nil
			}
			if a.EntrypointID > 0 {
				eps, err := t.ics.ListEntrypoints(t.taskID, comp.ID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				found := false
				for _, e := range eps {
					if e.ID == a.EntrypointID {
						found = true
						break
					}
				}
				if !found {
					return actool.Errorf(fmt.Sprintf("entrypoint_id must be an entrypoint of component %d", comp.ID)), nil
				}
			}
			if a.FunctionID > 0 {
				fn, err := t.ics.GetFunction(a.FunctionID)
				if err != nil || fn == nil || fn.TaskID != t.taskID || fn.ComponentID != comp.ID {
					return actool.Errorf("function_id must be a function of this component"), nil
				}
			}
			if strings.TrimSpace(a.Sink) == "" || strings.TrimSpace(a.SourcePath) == "" || strings.TrimSpace(a.StaticEvidence) == "" {
				return actool.Errorf("sink, source_path and static_evidence are required: a hypothesis without a data-flow and static evidence is not actionable"), nil
			}
			status := "proposed"
			if strings.TrimSpace(a.FunctionName) != "" || strings.TrimSpace(a.FunctionRVA) != "" {
				status = "static_supported"
			}
			conf := strings.ToLower(strings.TrimSpace(a.Confidence))
			if conf != "observed" && conf != "inferred" {
				conf = "inferred"
			}
			// Write a fact node first so the planner's graph lineage has the
			// hypothesis; then the typed row references it.
			var nodeID *int64
			if t.ts != nil {
				payload := map[string]any{
					"summary":    "Hypothesis: " + a.Title,
					"source":     factSourceInference,
					"provenance": factProvenanceUnverified,
					"confidence": conf,
					"detail": fmt.Sprintf("component=%d entrypoint=%d function=%s %s sink=%s status=%s static_evidence=%s",
						comp.ID, a.EntrypointID, a.FunctionName, a.FunctionRVA, a.Sink, status, a.StaticEvidence),
				}
				id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, nil)
				if err != nil {
					return actool.Errorf("write hypothesis fact: " + err.Error()), nil
				}
				nodeID = &id
				if a.IntentID > 0 {
					_ = t.ts.Link(a.IntentID, db.RelYields, id)
				}
				t.writes.Facts++
			}
			h, err := t.ics.RecordHypothesis(ctx, db.HypothesisInput{
				TaskID: t.taskID, ExplorationID: t.ts.ID(), NodeID: nodeID,
				ComponentID: &comp.ID, EntrypointID: optionalID(a.EntrypointID), FunctionID: optionalID(a.FunctionID),
				Origin: a.Origin,
				Title:  a.Title, VulnClass: a.VulnClass, CWE: a.CWE, FunctionName: a.FunctionName,
				FunctionRVA: a.FunctionRVA, Sink: a.Sink, SourcePath: a.SourcePath,
				Precondition: a.Precondition, ImpactHypothesis: a.ImpactHypothesis, Status: status,
				Confidence: conf, StaticEvidence: a.StaticEvidence, ProposedTest: a.ProposedTest,
			})
			if err != nil {
				return actool.Errorf("record hypothesis: " + err.Error()), nil
			}
			_ = t.ics.UpdateComponentStatus(comp.ID, "static_done")
			if a.EntrypointID > 0 {
				_ = t.ics.UpdateEntrypointStatus(a.EntrypointID, "static_done")
			}
			return jsonResult(map[string]any{
				"hypothesis_id": h.ID, "node_id": h.NodeID, "status": h.Status,
				"note": "hypothesis recorded; it is NOT a finding. Dynamic validation is required before report_finding.",
			})
		})
}

func optionalID(id int64) *int64 {
	if id <= 0 {
		return nil
	}
	return &id
}

func (t *ToolSet) updateHypothesis() actool.CoreTool {
	return writeRawTool("update_hypothesis",
		"Update a hypothesis after dynamic validation. dynamic_confirmed requires at least one verified evidence artifact. Transitions are validated: proposed → static_supported/refuted, static_supported → dynamic_confirmed/dynamic_refuted/needs_info/refuted, needs_info → static_supported. Terminal states cannot be changed.",
		obj(map[string]any{
			"hypothesis_id":     intp("hypothesis id"),
			"status":            str("static_supported|dynamic_confirmed|dynamic_refuted|needs_info|refuted|duplicate"),
			"dynamic_evidence":  str("what was executed and observed"),
			"sink":              str("optional corrected sink"),
			"source_path":       str("optional corrected source→sink path"),
			"precondition":      str("optional corrected precondition"),
			"impact_hypothesis": str("optional corrected impact"),
			"confidence":        str("observed|inferred"),
			"proposed_test":     str("optional corrected test plan"),
			"artifact_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "verified artifacts backing a dynamic result"},
		}, "hypothesis_id", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				HypothesisID     int64   `json:"hypothesis_id"`
				Status           string  `json:"status"`
				DynamicEvidence  string  `json:"dynamic_evidence"`
				Sink             string  `json:"sink"`
				SourcePath       string  `json:"source_path"`
				Precondition     string  `json:"precondition"`
				ImpactHypothesis string  `json:"impact_hypothesis"`
				Confidence       string  `json:"confidence"`
				ProposedTest     string  `json:"proposed_test"`
				ArtifactIDs      []int64 `json:"artifact_ids"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.HypothesisID <= 0 || strings.TrimSpace(a.Status) == "" {
				return actool.Errorf("hypothesis_id and status are required"), nil
			}
			h, err := t.ics.GetHypothesis(a.HypothesisID)
			if err != nil || h == nil || h.TaskID != t.taskID {
				return actool.Errorf("hypothesis not found in this task"), nil
			}
			newStatus := strings.ToLower(strings.TrimSpace(a.Status))
			if !validHypothesisTransition(h.Status, newStatus) {
				return actool.Errorf(fmt.Sprintf("invalid hypothesis transition %q → %q", h.Status, newStatus)), nil
			}
			if newStatus == "dynamic_confirmed" {
				verified := 0
				for _, id := range a.ArtifactIDs {
					art, err := t.ics.GetArtifact(id)
					if err != nil || art == nil || art.TaskID != t.taskID {
						return actool.Errorf(fmt.Sprintf("artifact %d does not belong to this task", id)), nil
					}
					if !art.Verified {
						return actool.Errorf(fmt.Sprintf("artifact %d is not verified; call verify_artifact first", id)), nil
					}
					_ = t.ics.LinkArtifactsToHypothesis(id, h.ID)
					verified++
				}
				if verified == 0 {
					existing, _ := t.ics.ListArtifacts(t.taskID, 0, h.ID)
					for _, art := range existing {
						if art.Verified {
							verified++
						}
					}
				}
				if verified == 0 {
					return actool.Errorf("dynamic_confirmed requires at least one verified evidence artifact; attach and verify the PoC/log/dump/pcap first"), nil
				}
			}
			if newStatus == "dynamic_refuted" && strings.TrimSpace(a.DynamicEvidence) == "" {
				return actool.Errorf("dynamic_refuted requires dynamic_evidence (what was tested and why it did not trigger)"), nil
			}
			patch := db.UpdateHypothesisPatch{Status: &newStatus}
			if a.DynamicEvidence != "" {
				patch.DynamicEvidence = &a.DynamicEvidence
			}
			if a.Sink != "" {
				patch.Sink = &a.Sink
			}
			if a.SourcePath != "" {
				patch.SourcePath = &a.SourcePath
			}
			if a.Precondition != "" {
				patch.Precondition = &a.Precondition
			}
			if a.ImpactHypothesis != "" {
				patch.ImpactHypothesis = &a.ImpactHypothesis
			}
			if a.Confidence != "" {
				patch.Confidence = &a.Confidence
			}
			if a.ProposedTest != "" {
				patch.ProposedTest = &a.ProposedTest
			}
			updated, err := t.ics.UpdateHypothesis(ctx, h.ID, patch)
			if err != nil {
				return actool.Errorf("update hypothesis: " + err.Error()), nil
			}
			if h.ComponentID != nil {
				switch newStatus {
				case "dynamic_confirmed":
					_ = t.ics.UpdateComponentStatus(*h.ComponentID, "dynamic_done")
				}
			}
			if h.EntrypointID != nil && newStatus == "dynamic_confirmed" {
				_ = t.ics.UpdateEntrypointStatus(*h.EntrypointID, "dynamic_done")
			}
			return jsonResult(map[string]any{"hypothesis_id": updated.ID, "status": updated.Status,
				"note": statusNote(newStatus)})
		})
}

func validHypothesisTransition(from, to string) bool {
	if from == to {
		return true
	}
	switch from {
	case "proposed":
		return to == "static_supported" || to == "refuted" || to == "duplicate"
	case "static_supported":
		return to == "dynamic_confirmed" || to == "dynamic_refuted" || to == "needs_info" || to == "refuted" || to == "duplicate"
	case "needs_info":
		return to == "static_supported" || to == "refuted" || to == "duplicate"
	default:
		return false
	}
}

func statusNote(status string) string {
	switch status {
	case "dynamic_confirmed":
		return "hypothesis confirmed dynamically. Now assess impact, then report_finding with proof_basis=executed-lab and the verified artifacts."
	case "dynamic_refuted":
		return "hypothesis refuted. Record the negative result; do not report it as a finding."
	case "needs_info":
		return "hypothesis needs more information (sample/tool/operator). The planner will decide whether to retry."
	case "static_supported":
		return "hypothesis is statically supported; dynamic validation is the next step."
	default:
		return "hypothesis updated."
	}
}

func (t *ToolSet) listHypotheses() actool.CoreTool {
	return readTool("list_hypotheses",
		"List this task's hypotheses, optionally filtered by status (proposed|static_supported|dynamic_confirmed|dynamic_refuted|refuted|needs_info|duplicate).",
		obj(map[string]any{"status": str("optional status filter")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(in, &a)
			items, err := t.ics.ListHypotheses(t.taskID, a.Status)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "hypotheses": items})
		})
}

func (t *ToolSet) getHypothesis() actool.CoreTool {
	return readTool("get_hypothesis",
		"Read one hypothesis with its full static/dynamic evidence.",
		obj(map[string]any{"hypothesis_id": intp("hypothesis id")}, "hypothesis_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				HypothesisID int64 `json:"hypothesis_id"`
			}
			_ = json.Unmarshal(in, &a)
			h, err := t.ics.GetHypothesis(a.HypothesisID)
			if err != nil || h == nil || h.TaskID != t.taskID {
				return actool.Errorf("hypothesis not found in this task"), nil
			}
			return jsonResult(h)
		})
}

func (t *ToolSet) attachArtifact() actool.CoreTool {
	return writeRawTool("attach_artifact",
		"Attach a verifiable evidence file to a hypothesis or finding: computes SHA-256, copies it into the task evidence store, checks its structure, and records it. Paths must be inside the task's local scope/workdir. This is how a dynamic result becomes auditable.",
		obj(map[string]any{
			"path":            str("absolute path to the evidence file"),
			"kind":            str("poc|debugger_log|crash_dump|pcap|idb|decompilation|screenshot|command_log|hash|report|other"),
			"description":     str("what this artifact proves"),
			"hypothesis_id":   intp("optional hypothesis id"),
			"finding_node_id": intp("optional finding exploration-node id"),
		}, "path", "kind", "description"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				Path          string `json:"path"`
				Kind          string `json:"kind"`
				Description   string `json:"description"`
				HypothesisID  int64  `json:"hypothesis_id"`
				FindingNodeID int64  `json:"finding_node_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Path) == "" || strings.TrimSpace(a.Kind) == "" {
				return actool.Errorf("path and kind are required"), nil
			}
			if a.HypothesisID <= 0 && a.FindingNodeID <= 0 {
				return actool.Errorf("attach the artifact to a hypothesis_id or finding_node_id"), nil
			}
			if a.HypothesisID > 0 {
				h, err := t.ics.GetHypothesis(a.HypothesisID)
				if err != nil || h == nil || h.TaskID != t.taskID {
					return actool.Errorf("hypothesis not found in this task"), nil
				}
			}
			if t.workBase == "" {
				return actool.Errorf("evidence store is unavailable (work dir not configured)"), nil
			}
			if err := t.assertLocalPath(a.Path, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			st, err := os.Stat(a.Path)
			if err != nil || st.IsDir() {
				return actool.Errorf("artifact path must be an existing file"), nil
			}
			const maxArtifact = 512 * 1024 * 1024
			if st.Size() > maxArtifact {
				return actool.Errorf(fmt.Sprintf("artifact is %d bytes; the limit is %d bytes. Archive it manually and attach a smaller proof.", st.Size(), maxArtifact)), nil
			}
			hash, size, err := db.HashFile(a.Path)
			if err != nil {
				return actool.Errorf("hash artifact: " + err.Error()), nil
			}
			dir := filepath.Join(t.workBase, "ics", fmt.Sprintf("task-%d", t.taskID), "artifacts")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return actool.Errorf("create evidence dir: " + err.Error()), nil
			}
			dst := filepath.Join(dir, fmt.Sprintf("%s_%s", hash[:16], filepath.Base(a.Path)))
			if err := copyFile(a.Path, dst); err != nil {
				return actool.Errorf("copy artifact: " + err.Error()), nil
			}
			verified, verifyNote := verifyArtifactFile(a.Kind, dst)
			art, err := t.ics.AttachArtifact(ctx, db.ArtifactInput{
				TaskID: t.taskID, FindingNodeID: optionalID(a.FindingNodeID), HypothesisID: optionalID(a.HypothesisID),
				Kind: a.Kind, Path: dst, SHA256: hash, Size: size, Description: a.Description,
				CreatedBy: t.worker, Verified: verified,
			})
			if err != nil {
				return actool.Errorf("record artifact: " + err.Error()), nil
			}
			out := map[string]any{"artifact_id": art.ID, "sha256": hash, "size": size, "verified": verified, "path": dst}
			if verifyNote != "" {
				out["verification_note"] = verifyNote
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) verifyArtifact() actool.CoreTool {
	return writeRawTool("verify_artifact",
		"Re-check an artifact: hash must still match and the file must pass the structural check for its kind. Sets verified=true on success.",
		obj(map[string]any{"artifact_id": intp("artifact id")}, "artifact_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				ArtifactID int64 `json:"artifact_id"`
			}
			_ = json.Unmarshal(in, &a)
			art, err := t.ics.GetArtifact(a.ArtifactID)
			if err != nil || art == nil || art.TaskID != t.taskID {
				return actool.Errorf("artifact not found in this task"), nil
			}
			hash, size, err := db.HashFile(art.Path)
			if err != nil {
				return actool.Errorf("artifact file is missing or unreadable: " + err.Error()), nil
			}
			if hash != art.SHA256 || size != art.Size {
				return actool.Errorf(fmt.Sprintf("artifact integrity mismatch (recorded %s/%d, file %s/%d)", art.SHA256, art.Size, hash, size)), nil
			}
			ok, note := verifyArtifactFile(art.Kind, art.Path)
			if !ok {
				return actool.Errorf(fmt.Sprintf("artifact failed structural check: %s", note)), nil
			}
			if err := t.ics.VerifyArtifact(art.ID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"artifact_id": art.ID, "verified": true, "note": note})
		})
}

func (t *ToolSet) listArtifacts() actool.CoreTool {
	return readTool("list_artifacts",
		"List evidence artifacts for this task, optionally filtered by finding node or hypothesis.",
		obj(map[string]any{
			"finding_node_id": intp("optional finding exploration-node id"),
			"hypothesis_id":   intp("optional hypothesis id"),
		}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				FindingNodeID int64 `json:"finding_node_id"`
				HypothesisID  int64 `json:"hypothesis_id"`
			}
			_ = json.Unmarshal(in, &a)
			items, err := t.ics.ListArtifacts(t.taskID, a.FindingNodeID, a.HypothesisID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "artifacts": items})
		})
}

func (t *ToolSet) workflowStatusTool() actool.CoreTool {
	return readTool("workflow_status",
		"Return the ICS workflow situation: stage, target, component/entrypoint/hypothesis/finding/artifact counts and blockers. The planner uses it to decide which stage to dispatch next.",
		obj(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			w, err := t.ics.WorkflowStatus(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(w)
		})
}

func (t *ToolSet) listSoftwareComponents() actool.CoreTool {
	return readTool("list_software_components",
		"List the resolved software components with role, path, hash, service/process, ports and analysis status.",
		obj(map[string]any{"status": str("optional status filter")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal(in, &a)
			items, err := t.ics.ListComponents(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if q := strings.TrimSpace(a.Status); q != "" {
				filtered := items[:0]
				for _, c := range items {
					if c.Status == q {
						filtered = append(filtered, c)
					}
				}
				items = filtered
			}
			return jsonResult(map[string]any{"count": len(items), "components": items})
		})
}

func (t *ToolSet) listEntrypointsTool() actool.CoreTool {
	return readTool("list_entrypoints",
		"List attack-surface entrypoints, optionally filtered by component.",
		obj(map[string]any{"component_id": intp("optional component id")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				ComponentID int64 `json:"component_id"`
			}
			_ = json.Unmarshal(in, &a)
			items, err := t.ics.ListEntrypoints(t.taskID, a.ComponentID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "entrypoints": items})
		})
}

// --- code-level assets and fuzzing ---------------------------------------

func (t *ToolSet) upsertFunctionTool() actool.CoreTool {
	return writeRawTool("upsert_function",
		"Record a code-level asset (function, handler, basic block, parser routine) inside a component. Functions make the analysis inventory hierarchical (target → component → function) and give the planner concrete targets for static analysis or fuzzing. Upserts by (component, name, rva).",
		obj(map[string]any{
			"component_id": intp("software component id"),
			"name":         str("function/block name"),
			"rva":          str("RVA or relative address (optional)"),
			"address":      str("absolute address (optional)"),
			"size":         intp("size in bytes (optional)"),
			"signature":    str("signature/type summary (optional)"),
			"purpose":      str("what the function does, why it matters (optional)"),
			"origin":       str("recon|static|fuzz|dynamic|manual (default static)"),
			"status":       str("identified|analyzed|fuzz_target|fuzz_done|excluded (default identified)"),
		}, "component_id", "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				ComponentID int64  `json:"component_id"`
				Name        string `json:"name"`
				RVA         string `json:"rva"`
				Address     string `json:"address"`
				Size        int64  `json:"size"`
				Signature   string `json:"signature"`
				Purpose     string `json:"purpose"`
				Origin      string `json:"origin"`
				Status      string `json:"status"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			comp, err := t.ics.GetComponent(a.ComponentID)
			if err != nil || comp == nil || comp.TaskID != t.taskID {
				return actool.Errorf("component_id must be a component of this task"), nil
			}
			fn, err := t.ics.UpsertFunction(ctx, db.FunctionInput{
				TaskID: t.taskID, ComponentID: a.ComponentID, Name: a.Name, RVA: a.RVA,
				Address: a.Address, Size: a.Size, Signature: a.Signature, Purpose: a.Purpose,
				Origin: a.Origin, Status: a.Status,
			})
			if err != nil {
				return actool.Errorf("upsert function: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"function_id": fn.ID, "name": fn.Name, "status": fn.Status})
		})
}

func (t *ToolSet) listFunctionsTool() actool.CoreTool {
	return readTool("list_functions",
		"List code-level assets (functions/handlers/blocks), optionally filtered by component. Use it to choose static-analysis and fuzzing targets and to avoid re-discovering the same function.",
		obj(map[string]any{"component_id": intp("optional component id")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				ComponentID int64 `json:"component_id"`
			}
			_ = json.Unmarshal(in, &a)
			items, err := t.ics.ListFunctions(t.taskID, a.ComponentID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "functions": items})
		})
}

func (t *ToolSet) recordFuzzCampaignTool() actool.CoreTool {
	return writeRawTool("record_fuzz_campaign",
		"Record or update a long-running fuzz campaign: target, harness, corpus, arguments, status and crash count. This makes fuzz activity visible to the planner and keeps a heavy fuzz job from disappearing into a worker transcript.",
		obj(map[string]any{
			"name":         str("unique campaign name"),
			"component_id": intp("optional component id"),
			"function_id":  intp("optional function id"),
			"target_path":  str("fuzzed binary/target path"),
			"harness_path": str("harness/driver path"),
			"corpus_dir":   str("seed corpus directory"),
			"run_args":     str("fuzzer arguments/command"),
			"status":       str("planned|running|stopped|crashed|failed|done"),
			"crashes":      intp("number of unique crashes found"),
			"detail":       str("progress/notes"),
		}, "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				Name        string `json:"name"`
				ComponentID int64  `json:"component_id"`
				FunctionID  int64  `json:"function_id"`
				TargetPath  string `json:"target_path"`
				HarnessPath string `json:"harness_path"`
				CorpusDir   string `json:"corpus_dir"`
				RunArgs     string `json:"run_args"`
				Status      string `json:"status"`
				Crashes     int    `json:"crashes"`
				Detail      string `json:"detail"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Name) == "" {
				return actool.Errorf("campaign name is required"), nil
			}
			c, err := t.ics.UpsertFuzzCampaign(ctx, db.FuzzCampaignInput{
				TaskID: t.taskID, ComponentID: optionalID(a.ComponentID), FunctionID: optionalID(a.FunctionID),
				Name: a.Name, TargetPath: a.TargetPath, HarnessPath: a.HarnessPath, CorpusDir: a.CorpusDir,
				RunArgs: a.RunArgs, Status: a.Status, Crashes: a.Crashes, Detail: a.Detail,
			})
			if err != nil {
				return actool.Errorf("record fuzz campaign: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"campaign_id": c.ID, "status": c.Status, "crashes": c.Crashes})
		})
}

func (t *ToolSet) listFuzzCampaignsTool() actool.CoreTool {
	return readTool("list_fuzz_campaigns",
		"List this task's fuzz campaigns (status, target, crash count). Check before launching another fuzz run on the same target.",
		obj(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			items, err := t.ics.ListFuzzCampaigns(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(items), "campaigns": items})
		})
}

func (t *ToolSet) recordFuzzCrashTool() actool.CoreTool {
	return writeRawTool("record_fuzz_crash",
		"Turn a reproducible fuzz crash into a fuzz-origin hypothesis and attach the crashing input as a verified artifact. A crash is a clue, not a confirmed vulnerability: static/dynamic triage must establish reachability and impact before report_finding.",
		obj(map[string]any{
			"component_id":  intp("software component id"),
			"function_id":   intp("optional function id the crash belongs to"),
			"entrypoint_id": intp("optional entrypoint id"),
			"title":         str("one-line crash/hypothesis title"),
			"crash_type":    str("e.g. EXCEPTION_ACCESS_VIOLATION write / heap corruption"),
			"artifact_path": str("crashing input/PoC path inside the task scope or work dir"),
			"stack":         str("crash stack/registers/fault address"),
			"reproduce":     str("how to reproduce the crash"),
		}, "component_id", "title", "artifact_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if !t.icsReady() {
				return icsUnavailable()
			}
			var a struct {
				ComponentID  int64  `json:"component_id"`
				FunctionID   int64  `json:"function_id"`
				EntrypointID int64  `json:"entrypoint_id"`
				Title        string `json:"title"`
				CrashType    string `json:"crash_type"`
				ArtifactPath string `json:"artifact_path"`
				Stack        string `json:"stack"`
				Reproduce    string `json:"reproduce"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			comp, err := t.ics.GetComponent(a.ComponentID)
			if err != nil || comp == nil || comp.TaskID != t.taskID {
				return actool.Errorf("component_id must be a component of this task"), nil
			}
			if a.FunctionID > 0 {
				fn, err := t.ics.GetFunction(a.FunctionID)
				if err != nil || fn == nil || fn.TaskID != t.taskID || fn.ComponentID != comp.ID {
					return actool.Errorf("function_id must be a function of this component"), nil
				}
			}
			if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.ArtifactPath) == "" {
				return actool.Errorf("title and artifact_path are required"), nil
			}
			if err := t.assertLocalPath(a.ArtifactPath, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			abs, _ := filepath.Abs(a.ArtifactPath)
			hash, size, err := db.HashFile(abs)
			if err != nil {
				return actool.Errorf("hash crash input: " + err.Error()), nil
			}
			evidence := strings.TrimSpace("fuzz crash: " + a.CrashType + "\n" + a.Stack)
			var nodeID *int64
			if t.ts != nil {
				payload := map[string]any{
					"summary":    "Fuzz crash: " + a.Title,
					"source":     factSourceToolOutput,
					"provenance": factProvenanceRecorded,
					"detail":     evidence + "\nreproduce: " + a.Reproduce,
				}
				id, err := t.ts.AddNode(db.KindFact, payload, 6, "confirmed", t.worker, nil)
				if err != nil {
					return actool.Errorf("write fuzz crash fact: " + err.Error()), nil
				}
				nodeID = &id
				t.writes.Facts++
			}
			h, err := t.ics.RecordHypothesis(ctx, db.HypothesisInput{
				TaskID: t.taskID, ExplorationID: t.ts.ID(), NodeID: nodeID,
				ComponentID: &comp.ID, EntrypointID: optionalID(a.EntrypointID), FunctionID: optionalID(a.FunctionID),
				Origin: "fuzz", Title: a.Title, VulnClass: "fuzz-crash", FunctionName: "",
				Sink: a.CrashType, SourcePath: "fuzzed input → crash", Precondition: "fuzzing harness / target input",
				ImpactHypothesis: "crash (type: " + a.CrashType + "); impact and exploitability still need triage",
				Status:           "static_supported", Confidence: "observed", StaticEvidence: evidence,
				ProposedTest: a.Reproduce,
			})
			if err != nil {
				return actool.Errorf("record fuzz hypothesis: " + err.Error()), nil
			}
			art, err := t.ics.AttachArtifact(ctx, db.ArtifactInput{
				TaskID: t.taskID, HypothesisID: &h.ID, Kind: "poc", Path: abs, SHA256: hash, Size: size,
				Description: "fuzz crashing input for hypothesis #" + fmt.Sprintf("%d", h.ID),
				CreatedBy:   t.worker, Verified: true,
			})
			if err != nil {
				return actool.Errorf("attach crash input: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"hypothesis_id": h.ID, "artifact_id": art.ID, "status": h.Status,
				"note": "crash recorded as a fuzz clue with a verified input; static/dynamic triage must establish the vulnerability before report_finding.",
			})
		})
}

// --- helpers -------------------------------------------------------------

func (t *ToolSet) assertLocalPath(path string, mustExist bool) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if mustExist {
		if _, err := os.Stat(abs); err != nil {
			return fmt.Errorf("path does not exist: %s", abs)
		}
	}
	// The work base and every scoped root are allowed. Scope roots come from
	// task_local_scope; resolver/worker writes are deliberately constrained to
	// those roots plus the work dir.
	roots := []string{t.workBase}
	if t.ics != nil && t.taskID > 0 {
		if scopes, err := t.ics.ListLocalScope(t.taskID); err == nil {
			for _, s := range scopes {
				switch s.Kind {
				case "install_root", "data_dir", "attachment_dir", "work_dir", "dir", "file":
					if s.Value != "" {
						// Never treat a whole drive/filesystem root as a scope root:
						// a single-file target in C:\ must be allowed through its
						// explicit kind=file entry, not by permitting all of C:\.
						if s.Kind == "install_root" && isFilesystemRoot(s.Value) {
							continue
						}
						roots = append(roots, s.Value)
					}
				}
			}
		}
	}
	clean := filepath.Clean(abs)
	for _, root := range roots {
		if root == "" {
			continue
		}
		r, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		r = filepath.Clean(r)
		if clean == r || strings.HasPrefix(strings.ToLower(clean), strings.ToLower(r)+string(filepath.Separator)) {
			return nil
		}
	}
	return fmt.Errorf("path %s is outside the task's local scope; add an explicit scope entry or move the file into the work dir", abs)
}

func isFilesystemRoot(p string) bool {
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))
	return rest == ""
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func verifyArtifactFile(kind, path string) (bool, string) {
	f, err := os.Open(path)
	if err != nil {
		return false, "cannot open: " + err.Error()
	}
	defer f.Close()
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	st, _ := f.Stat()
	switch strings.ToLower(kind) {
	case "pcap":
		if n >= 4 && (string(head[:4]) == "\xd4\xc3\xb2\xa1" || string(head[:4]) == "\xa1\xb2\xc3\xd4" || string(head[:4]) == "\x0a\x0d\x0d\x0a") {
			return true, "pcap/pcapng magic present"
		}
		return false, "not a pcap/pcapng file (magic mismatch)"
	case "crash_dump":
		if n >= 4 && (string(head[:4]) == "MDMP" || string(head[:4]) == "PAGE") {
			return true, "Windows minidump/header present"
		}
		return false, "not a recognized Windows crash dump (expected MDMP/PAGE header)"
	case "screenshot":
		if n >= 8 && (string(head[:8]) == "\x89PNG\r\n\x1a\n" || (head[0] == 0xff && head[1] == 0xd8)) {
			return true, "image header present"
		}
		return false, "not a PNG/JPEG image"
	case "poc", "debugger_log", "command_log", "decompilation", "idb", "hash", "report", "other":
		if st != nil && st.Size() == 0 {
			return false, "file is empty"
		}
		return true, "non-empty file"
	default:
		if st != nil && st.Size() == 0 {
			return false, "file is empty"
		}
		return true, "non-empty file"
	}
}
