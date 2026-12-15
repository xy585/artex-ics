package db

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestICSStoreTargetProfileAndWorkflow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	dir := t.TempDir()
	exe := filepath.Join(dir, "target.exe")
	if err := os.WriteFile(exe, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("ICS test", "find a bug [targetless]", TaskCreateOptions{
		TaskKind: "ics",
		ICSTask:  &ICSTaskRequest{SoftwareName: "Target", InstallPath: dir},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })

	ics := d.ICS()
	targetID, comps, eps, err := ics.SaveTargetProfile(context.Background(), task.ID, TargetProfileInput{
		Product: "Target", InstallRoot: dir, Platform: "windows", Confidence: 0.9,
		Components: []ComponentInput{{
			Kind: "executable", Role: "runtime", Name: "target.exe", Path: exe, SHA256: "abc",
			Ports: []int{9555}, Protocols: []string{"tcp"},
		}},
		Entrypoints: []EntrypointInput{{
			ComponentIndex: 0, Kind: "network", Address: "127.0.0.1:9555", Protocol: "tcp",
			TrustBoundary: "network→service",
		}},
		LocalScope: []LocalScopeInput{{Kind: "install_root", Value: dir, Reason: "test"}},
		Attachments: []AttachmentInput{{Path: exe, SHA256: "abc", Kind: "binary"}},
	})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	if targetID == 0 || len(comps) != 1 || len(eps) != 1 {
		t.Fatalf("unexpected ids target=%d comps=%v eps=%v", targetID, comps, eps)
	}
	got, err := ics.GetTarget(task.ID)
	if err != nil || got == nil || got.Product != "Target" {
		t.Fatalf("get target: %v %+v", err, got)
	}
	list, err := ics.ListComponents(task.ID)
	if err != nil || len(list) != 1 || len(list[0].Ports) != 1 || list[0].Ports[0] != 9555 {
		t.Fatalf("components: %v %+v", err, list)
	}
	scope, err := ics.ListLocalScope(task.ID)
	if err != nil || len(scope) == 0 {
		t.Fatalf("scope: %v %+v", err, scope)
	}
	w, err := ics.WorkflowStatus(task.ID)
	if err != nil {
		t.Fatalf("workflow: %v", err)
	}
	if w.Components.Total != 1 || w.Entrypoints.Total != 1 {
		t.Fatalf("workflow counts: %+v", w)
	}
}

func TestICSHypothesisArtifactAndFindingProof(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	dir := t.TempDir()
	exe := filepath.Join(dir, "target.exe")
	artifactPath := filepath.Join(dir, "poc.bin")
	if err := os.WriteFile(exe, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artifactPath, []byte("A"), 0o644); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("ICS proof test", "find a bug [targetless]", TaskCreateOptions{
		TaskKind: "ics",
		ICSTask:  &ICSTaskRequest{SoftwareName: "Target", InstallPath: dir},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	ics := d.ICS()
	_, comps, _, err := ics.SaveTargetProfile(context.Background(), task.ID, TargetProfileInput{
		Product: "Target", InstallRoot: dir, Platform: "windows",
		Components: []ComponentInput{{Kind: "executable", Name: "target.exe", Path: exe}},
	})
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	compID := comps[0]
	h, err := ics.RecordHypothesis(context.Background(), HypothesisInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, ComponentID: &compID,
		Title: "stack overflow", VulnClass: "stack-buffer-overflow", CWE: "CWE-121",
		FunctionName: "handle_import", FunctionRVA: "0x77a0", Sink: "memcpy",
		SourcePath: "recv → handle_import → memcpy", Precondition: "network",
		Status: "static_supported", Confidence: "observed", StaticEvidence: "decompiled",
	})
	if err != nil || h == nil {
		t.Fatalf("hypothesis: %v %+v", err, h)
	}
	hash, size, err := HashFile(artifactPath)
	if err != nil {
		t.Fatal(err)
	}
	art, err := ics.AttachArtifact(context.Background(), ArtifactInput{
		TaskID: task.ID, HypothesisID: &h.ID, Kind: "poc", Path: artifactPath,
		SHA256: hash, Size: size, Description: "trigger", CreatedBy: "test", Verified: true,
	})
	if err != nil || art == nil {
		t.Fatalf("artifact: %v %+v", err, art)
	}
	if _, err := ics.UpdateHypothesis(context.Background(), h.ID, UpdateHypothesisPatch{
		Status: strPtr("dynamic_confirmed"), DynamicEvidence: strPtr("breakpoint hit, 720 'A' bytes"),
	}); err != nil {
		t.Fatalf("update hypothesis: %v", err)
	}
	// A finding without a linked artifact is not proven.
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "stack-buffer-overflow",
		Name: "overflow", Severity: "high", Summary: "s", Evidence: "e", Worker: "test",
		ComponentID: compID, HypothesisID: h.ID, ProofBasis: "executed-lab",
	})
	if err != nil || rec == nil {
		t.Fatalf("finding: %v %+v", err, rec)
	}
	check, err := ics.VerifyICSFindingProof(context.Background(), task.ID, rec.NodeID)
	if err != nil || check == nil || check.Proven {
		t.Fatalf("unproven finding must not prove: %v %+v", err, check)
	}
	if err := ics.LinkArtifactsToFinding(task.ID, rec.NodeID, []int64{art.ID}); err != nil {
		t.Fatalf("link artifact: %v", err)
	}
	check, err = ics.VerifyICSFindingProof(context.Background(), task.ID, rec.NodeID)
	if err != nil || check == nil || !check.Proven {
		t.Fatalf("proven finding: %v %+v", err, check)
	}
}

func strPtr(s string) *string { return &s }
