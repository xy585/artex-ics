package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
)

// The resolver is a one-shot agent that runs before goal decomposition for an
// ICS task. It turns the operator's description of a product into a concrete,
// auditable inventory on this host: install root, components, initial attack
// surfaces, local scope and attachments. It is READ-ONLY: it never starts or
// stops the target, never executes it, and never writes outside the database.

var (
	ErrTargetResolutionNoProvider = errors.New("target resolution failed: no LLM provider configured")
	ErrTargetResolutionEmptyInput = errors.New("target resolution requires a software name")
	ErrTargetResolutionContract   = errors.New("target resolution did not produce a structured set_target_profile call")
)

const resolverDefaultTmpl = `You are the **target resolver** of a Windows industrial-control software vulnerability analysis platform. Your only job is to locate the software the operator named on THIS host and turn it into a concrete, auditable analysis target. You are not a vulnerability analyst: do not look for vulnerabilities, do not judge security, do not run exploits.

Task: {{.SoftwareName}}
Operator install path (may be empty): {{.InstallPath}}
Attachments directory (may be empty): {{.AttachmentsDir}}
Operator notes: {{.Notes}}

**Hard rules**
- READ-ONLY. Never start/stop a service or process, never execute the target, never write to the target directory, never install anything.
- Minimal scope. Only inspect the install root you can justify from the operator input, registry, services or Program Files. Do not scan a whole drive or the whole Program Files tree.
- Do not invent paths. If you cannot find the product, return a short list of what you found and what you need; do not call set_target_profile.
- No vulnerability claims. Entrypoints are surfaces (ports, files, pipes, web routes, CLIs), not findings.

**Workflow**
1. If the operator gave install_path, verify it first (host_inspect_path). If it does not exist, say so.
2. Otherwise call host_list_software with a short product token, then host_locate_software with the full name. Score candidates by product name, publisher, version, install path, service/process/listener mapping.
3. Pick the best candidate. Inspect the install root (depth 2, bounded). Use host_pe_info on the main executables/DLLs/services. Use host_list_services, host_list_processes, host_list_listeners, host_list_named_pipes to map who listens and which service account runs it.
4. Index the attachments directory with host_index_attachments (do not execute anything in it).
5. Build the profile:
   - components: executables, DLLs, services, drivers, configs, project samples, updaters, plugins. Record path/hash/version/arch/service/process/account/ports.
   - entrypoints: network listeners; file formats (with sample paths from attachments if any); named pipes; web routes if a web server is found; CLI; registry; update packages. Mark auth_required only when you have evidence; otherwise leave it absent (unknown).
   - local_scope: install_root, data_dir, attachment_dir, target services/processes, work_dir. Every path must exist.
6. Call set_target_profile **exactly once** with the complete profile. Then stop.

**Ambiguity**
If there are multiple plausible installations, the score is close, or the operator path conflicts with what you found: do NOT call set_target_profile. Return a concise final message listing the candidates (product, version, path, service, ports, score) and what the operator should choose. The platform will pause the task for the operator.

**Output**
On success: one set_target_profile call, then a one-sentence summary. On ambiguity: a plain-text candidate list.`

// ResolveTargetInput is the one-shot resolver request.
type ResolveTargetInput struct {
	TaskID        int64
	ExplorationID int64
	DataDir       string
	Request       db.ICSTaskRequest
}

// ResolveTargetResult is what the server records after the one-shot run.
type ResolveTargetResult struct {
	Target     *db.SoftwareTarget
	Components []*db.SoftwareComponent
	Entrypoints []*db.SoftwareEntrypoint
	LocalScope []*db.LocalScope
	Attachments []*db.TaskAttachment
	FinalText  string
}

// ResolveTarget runs the resolver one-shot. A returned error means the resolver
// could not produce a profile; the server marks the task needs_operator and
// keeps the model's final text for the UI.
func ResolveTarget(ctx context.Context, prov llm.Provider, d *db.DB, ts *db.ExplorationStore, in ResolveTargetInput, emit func(db.Activity)) (*ResolveTargetResult, error) {
	if prov == nil {
		return nil, ErrTargetResolutionNoProvider
	}
	if d == nil || ts == nil {
		return nil, errors.New("target resolution requires database and exploration stores")
	}
	name := strings.TrimSpace(in.Request.SoftwareName)
	if name == "" {
		return nil, ErrTargetResolutionEmptyInput
	}
	ics := d.ICS()
	tsx := &ToolSet{ics: ics, ts: ts, taskID: in.TaskID, worker: "resolver", workBase: in.DataDir}
	tools := append(tsx.ICSHostTools(), tsx.AnalysisToolsTool())
	// The resolver sees the host tools and the capability catalog, but not the
	// analysis tools: it must not record hypotheses or findings.

	vars := struct {
		SoftwareName, InstallPath, AttachmentsDir, Notes string
	}{name, in.Request.InstallPath, in.Request.AttachmentsDir, in.Request.Notes}
	sys := renderSystem("resolver", resolverDefaultTmpl, vars)
	userMsg := "Resolve the target on this host now. Follow the read-only workflow and call set_target_profile once when the profile is unambiguous."
	captureEmit := func(r db.Activity) {
		r.Worker = "resolver"
		if emit != nil {
			emit(r)
		}
	}
	// Gateways that route/cache by session id (the opencode zen endpoint returns
	// 400 MissingSessionID) need a stable id on one-shot runs too. Decomposition
	// uses "expN-goals"; the resolver gets its own key so the prompts don't collide.
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-resolver", in.ExplorationID))
	opts := agentcore.Options{
		Provider: prov, SystemPrompt: []string{sys}, Tools: tools,
		PermissionMode: acperm.ModeBypass, DisableBackgroundTasks: true, MaxTurns: 40,
	}
	session := agentcore.NewSession(opts)
	defer session.Close()
	finalText, _, runErr := captureRunSession(ctx, session, userMsg, captureEmit)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runErr != nil {
		return nil, fmt.Errorf("target resolution run failed: %w", runErr)
	}
	target, err := ics.GetTarget(in.TaskID)
	if err != nil {
		return nil, fmt.Errorf("read resolved target: %w", err)
	}
	if target == nil {
		return nil, fmt.Errorf("%w (model final text: %s)", ErrTargetResolutionContract, truncateText(finalText, 1200))
	}
	comps, _ := ics.ListComponents(in.TaskID)
	entrypoints, _ := ics.ListEntrypoints(in.TaskID, 0)
	scope, _ := ics.ListLocalScope(in.TaskID)
	attachments, _ := ics.ListAttachments(in.TaskID)
	log.Printf("[resolver] task %d resolved %q (%d components, %d entrypoints)", in.TaskID, target.Product, len(comps), len(entrypoints))
	return &ResolveTargetResult{
		Target: target, Components: comps, Entrypoints: entrypoints,
		LocalScope: scope, Attachments: attachments, FinalText: finalText,
	}, nil
}

func truncateText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
