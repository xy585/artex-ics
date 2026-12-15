package server

import (
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// seedICSBindings gives the ICS roles the same graph-write tools as their
// network counterparts on EXISTING databases. SeedTool is first-insert-only, so
// a database created before the ICS roles existed would otherwise leave
// ics-planner/ics-* without record_fact/report_finding. The update is additive:
// it never removes a binding the operator changed.
func seedICSBindings(pg *db.DB) {
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting("ics_tool_bindings_v4"); v == "true" {
		return
	}
	roles := []string{"ics_worker", "ics_recon", "ics_static", "ics_fuzzer", "ics_dynamic"}
	for _, sd := range agent.BuiltinToolSeeds() {
		hasPlanner, hasWorker := false, false
		for _, a := range sd.Agents {
			switch a {
			case "planner":
				hasPlanner = true
			case "worker":
				hasWorker = true
			}
		}
		if hasPlanner {
			if err := pg.AddAgentToToolBinding("ics_planner", []string{sd.Key}); err != nil {
				log.Printf("[ics] bind ics-planner -> %s: %v", sd.Key, err)
			}
		}
		if hasWorker {
			for _, role := range roles {
				if err := pg.AddAgentToToolBinding(role, []string{sd.Key}); err != nil {
					log.Printf("[ics] bind %s -> %s: %v", role, sd.Key, err)
				}
			}
		}
	}
	// The operator-handoff and MCP-health tools are seeded only for the network
	// worker/pentest; the ICS roles need them at least as much (missing debugger,
	// IDA MCP health, sample requests).
	for _, role := range roles {
		if err := pg.AddAgentToToolBinding(role, []string{"ask_operator", "mcp_status"}); err != nil {
			log.Printf("[ics] bind %s -> operator tools: %v", role, err)
		}
	}
	// Remove network-pentest-only tools from ICS roles on existing databases.
	// The ICS planner/worker prompts never use companies/domains/IPs, asset
	// coverage, scan/bbot ingestion or test credentials; keeping those bindings
	// would let the model wander into the abandoned network workflow.
	networkOnly := []string{
		"insert_assets", "list_assets", "add_company_scope", "add_task_scope",
		"list_untested_assets", "record_coverage", "ingest_bbot", "ingest_scan_output",
		"save_task_credential", "list_task_credentials", "list_companies",
	}
	for _, role := range append([]string{"ics_planner"}, roles...) {
		for _, key := range networkOnly {
			if err := pg.RemoveAgentFromTool(role, key); err != nil {
				log.Printf("[ics] unbind %s -> %s: %v", role, key, err)
			}
		}
	}
	_ = pg.SetSetting("ics_tool_bindings_v4", "true")
}
