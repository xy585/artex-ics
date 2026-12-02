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
	if v, _, _ := pg.GetSetting("ics_tool_bindings_v2"); v == "true" {
		return
	}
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
			for _, role := range []string{"ics_worker", "ics_recon", "ics_static", "ics_dynamic"} {
				if err := pg.AddAgentToToolBinding(role, []string{sd.Key}); err != nil {
					log.Printf("[ics] bind %s -> %s: %v", role, sd.Key, err)
				}
			}
		}
	}
	// The operator-handoff and MCP-health tools are seeded only for the network
	// worker/pentest; the ICS roles need them at least as much (missing debugger,
	// IDA MCP health, sample requests).
	for _, role := range []string{"ics_worker", "ics_recon", "ics_static", "ics_dynamic"} {
		if err := pg.AddAgentToToolBinding(role, []string{"ask_operator", "mcp_status"}); err != nil {
			log.Printf("[ics] bind %s -> operator tools: %v", role, err)
		}
	}
	_ = pg.SetSetting("ics_tool_bindings_v2", "true")
}
