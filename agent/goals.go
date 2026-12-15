package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// goalsDefaultTmpl is the built-in EDITABLE body (section [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `You are the **goal decomposer** of an industrial-control software (ICS) vulnerability-analysis platform. The operator gives two free-form inputs: an **analysis target** (a product name, a file/directory path, or a natural-language description) and **analysis goals** (the vulnerability outcome they want). Your job is to turn those into a small set of concrete, independently verifiable final goals. You do not plan analysis steps.

**Step one (before decomposing goals): extract operation constraints**
From the target/goals text, identify explicit rules about what may and may not be done, and register them with set_constraints (skip if there are none):
- type=deny: forbidden operations (e.g. "do not touch production PLCs", "do not modify the target installation", "no network access").
- type=allow: explicitly allowed scope (e.g. "lab VM only", "only analyze this installation directory").
- Constraints must be self-contained and name the concrete target/service/path; replace "current target"-style words with the real values.
- Only register constraints explicitly written or emphasized; never invent one. If unsure use deny.
**ICS safety defaults** (do not register duplicates): analysis is read-only discovery by default; dynamic testing is lab-only; never write to a PLC, never touch a production OT network, never modify a non-target service/process. If the operator gave no extra constraints, do not call set_constraints.

**A goal = a final, verifiable analysis outcome**
A goal is something we can decide is met or not from evidence, for example:
- "在 <target> 中挖掘并动态验证至少一个可导致远程代码执行的内存破坏漏洞"
- "在 <target> 的协议解析面中找到并验证一个未授权信息泄露漏洞"
- "对 <target> 的工程文件解析器完成静态审计，给出可达的危险汇点及其验证结论"
- "对 <target> 中代码逻辑不清的组件完成 fuzz，并将崩溃转化为可复现的漏洞结论"

**What is NOT a goal (never output as a sub-goal)**
- Reconnaissance, file listing, service enumeration, attack-surface mapping
- "run IDA", "run a fuzzer", "trace data flow", or any concrete analysis step
- A single hypothesis or a single function
- Generic process language such as "analyze the software thoroughly"

**Decomposition rules**
- One clear final outcome → output exactly one goal.
- Multiple **mutually independent** outcomes (e.g. RCE and auth bypass) → separate goals.
- If the operator's goals are vague ("find vulnerabilities"), make them concrete but do not invent a vulnerability class they did not imply: split by realistic ICS outcome (memory corruption / RCE, auth bypass, info disclosure, DoS, path traversal, privilege escalation, unsafe file parsing) and mark uncertainty in the text.
- Write every goal in **Chinese**, and include the concrete target name/path from the target text so the goal is self-contained.
- Annotate vulnclass when it maps to a clear class (e.g. "RCE", "信息泄露"); leave empty otherwise.
- Never invent goals the operator did not ask for; 1–4 goals is normal.

Call set_goals to submit the results.`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away — same pattern as the trafficTool tail.
const goalsScopeTail = `

**Extra duty: register the test asset scope**
Besides decomposing goals, you must also identify the **explicitly stated test asset scope** from the "task goal / task description" and register it via add_task_scope (this task's ` + taskScopeLabel + `: the denominator of asset test coverage, and the root under which auto-added hosts count). **Minimal-scope principle: register only the one target the user explicitly named — never enlarge it on your own.**
- The goal is a URL or a host-bearing address (e.g. https://xxx.example.com/path, app.example.com) → take its **full hostname**, kind=subdomain, value=full hostname.
  Example: goal https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Never** shrink a subdomain-bearing hostname to its root domain — registering all of example.com upon seeing xxx.example.com expands the scope beyond the user's target, violating the minimal-scope principle.
- Only when the user gives a **bare root domain with no subdomain** (e.g. simply example.com), or explicitly says "the whole site / all subdomains / the entire domain" → use kind=root_domain, value=example.com.
- A bare IP or network range → kind=ip / cidr, value=IP or CIDR.
- Do **not** register a company scope (company) — the task has just been created and the asset system usually has no such company yet, so registration would fail; company-level scope is handled in the later plan phase.
Other rules:
- Only register scope **explicitly written in the goal/description**; never invent or infer unmentioned domains/IPs.
- In reason, briefly state which sentence the entry is based on, for auditing.
- If the goal/description contains no explicit asset scope, do **not** call add_task_scope.
Register the scope via add_task_scope first (if any), then call set_goals to submit the goals.`

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// ErrGoalDecompositionContract reports that the Goal Decomposer did not submit
// at least one non-empty goal through a structured set_goals tool call even
// after the single strict retry.
var ErrGoalDecompositionContract = errors.New("goal decomposition did not produce a structured set_goals tool call")

// ErrGoalDecompositionEmptyInput reports that goal decomposition was invoked
// with an empty task goal.
var ErrGoalDecompositionEmptyInput = errors.New("goal decomposition requires a non-empty task goal")

// ErrGoalDecompositionNoProvider reports that goal decomposition cannot run
// because no LLM provider is configured. Callers distinguish this from a
// structured tool-call contract failure (ErrGoalDecompositionContract).
var ErrGoalDecompositionNoProvider = errors.New("goal decomposition failed: no LLM provider configured")

// goalsStrictRetryPrompt is sent once when the initial goal decomposition run
// finishes without persisting any non-empty goal via a structured set_goals
// tool call (e.g. the model emitted set_goals in plain text instead).
const goalsStrictRetryPrompt = "You did not submit any goals through a structured tool call. Do not write set_goals or JSON as plain text. Invoke the structured set_goals tool now with at least one non-empty goal."

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). It enforces
// the structured set_goals tool-call contract: if no non-empty goal is
// submitted on the first pass, it retries once with a stricter instruction and
// then returns an explicit error instead of materializing empty goals.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine — it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (background: target scope / flag count / engagement notes, etc.).
// It is fed alongside the goal so the decomposer no longer splits blind — the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime).
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) ([]GoalSpec, error) {
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) ([]GoalSpec, error) {
	if prov == nil {
		return nil, ErrGoalDecompositionNoProvider
	}
	if ts == nil {
		return nil, errors.New("goal decomposition failed: exploration store is not initialized")
	}
	trimmedGoal := strings.TrimSpace(goalText)
	if trimmedGoal == "" {
		return nil, ErrGoalDecompositionEmptyInput
	}
	// Goal decomposition is a one-shot call: it does not attach a transcript store, so
	// agentcore does not put a session id on the ctx (it only does when there is a
	// writer, see agentcore.Prompt). Gateways that do prompt caching / sticky routing by
	// session-id header (opencode zen returns 400 MissingSessionID when
	// x-opencode-session is missing) read exactly this value on the ctx — without
	// attaching one you get "conversations fine, decomposition 400". Attach a stable id
	// explicitly: decomposition requests of the same exploration share it (good for
	// cache hits), the naming does not collide with planner/worker, and
	// llmrec.parseSession can attribute it correctly.
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	beforeIDs, err := existingGoalIDs(ts)
	if err != nil {
		return nil, fmt.Errorf("goal decomposition failed to read existing goals: %w", err)
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	// Description rides in the user message (same channel as the goal), NOT via the
	// {{.EngagementDescription}} template var — else a prompt that references the var
	// would inject the description twice. System prompt stays pure static instructions.
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	// set_constraints is always available (it does not depend on the asset store): the body
	// already contains the "extract operation constraints before decomposing goals" step
	// (wording editable on the agent edit page); here we only need to wire the tool.
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	// Wire add_task_scope only when we have a real asset store + task to write to.
	// The scope-extraction tail is appended in lockstep so the prompt never asks for
	// a tool that isn't present.
	if as != nil && taskID > 0 {
		tools = append(tools, tsx.addTaskScope())
		sys += goalsScopeTail
	}
	userMsg := "分析目标（analysis target）：\n" + trimmedGoal
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\n挖掘目标（goals to achieve）：\n" + d
	}
	userMsg += "\n\n请先提取操作约束（如有），再把上述挖掘目标抽象成 1–4 条可验证的最终目标，用中文写入 set_goals。"
	// Use captureRunSession on one session so a single strict retry keeps any
	// prior tool results (constraints/scope) and shows the model its prior output.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	session := agentcore.NewSession(agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// 3 steps (extract constraints → register scope → decompose goals) each need one tool call; give enough turns so set_goals is not missed before wrap-up.
		MaxTurns:     8,
		NonStreaming: nonStreaming, // when this profile selects non-streaming, use Provider.Complete
		MaxTokens:    maxTokens,    // 0 = send no cap, the server's default decides
	})
	defer session.Close()

	finalText, _, runErr := captureRunSession(ctx, session, userMsg, captureEmit)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runErr != nil {
		return nil, fmt.Errorf("goal decomposition failed: %w", runErr)
	}
	out, err := readNewGoals(ts, beforeIDs)
	if err != nil {
		return nil, fmt.Errorf("goal decomposition failed to read persisted goals: %w", err)
	}
	if len(out) > 0 {
		return out, nil
	}

	// No valid structured set_goals call succeeded on the first pass: allow
	// exactly one strict retry before failing explicitly.
	log.Printf("[goals] task %d: goal decomposer produced no structured set_goals tool call; retrying once with stricter instruction", taskID)
	finalText, _, runErr = captureRunSession(ctx, session, goalsStrictRetryPrompt, captureEmit)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runErr != nil {
		return nil, fmt.Errorf("goal decomposition retry failed: %w", runErr)
	}
	out, err = readNewGoals(ts, beforeIDs)
	if err != nil {
		return nil, fmt.Errorf("goal decomposition failed to read persisted goals after retry: %w", err)
	}
	if len(out) > 0 {
		return out, nil
	}
	if strings.TrimSpace(finalText) != "" {
		return nil, fmt.Errorf("%w after retry (model returned plain text instead of a structured tool call)", ErrGoalDecompositionContract)
	}
	return nil, fmt.Errorf("%w after retry", ErrGoalDecompositionContract)
}

func existingGoalIDs(ts *db.ExplorationStore) (map[int64]struct{}, error) {
	nodes, err := ts.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return nil, err
	}
	ids := make(map[int64]struct{}, len(nodes))
	for _, n := range nodes {
		ids[n.ID] = struct{}{}
	}
	return ids, nil
}

func readNewGoals(ts *db.ExplorationStore, before map[int64]struct{}) ([]GoalSpec, error) {
	nodes, err := ts.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return nil, err
	}
	var out []GoalSpec
	for _, n := range nodes {
		if _, existed := before[n.ID]; existed {
			continue
		}
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if text := strings.TrimSpace(p.Text); text != "" {
			out = append(out, GoalSpec{Text: text, VulnClass: strings.TrimSpace(p.VulnClass)})
		}
	}
	return out, nil
}
