package server

import (
	"context"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// icsHostTools injects the ICS host/analysis tools into an ICS task's agent runs.
// The network-pentest path returns nil, so nothing changes for network tasks.
//
// The tools are constructed per run from the RunInfo on ctx, which gives them the
// correct task id and exploration store even though the same hostTools provider is
// shared by planner/worker roles.
func (s *Server) icsHostTools(ctx context.Context) []actool.CoreTool {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || s.m == nil || s.m.PG() == nil {
		return nil
	}
	task, err := s.m.PG().GetTask(ri.TaskID)
	if err != nil || task == nil || task.TaskKind != "ics" {
		return nil
	}
	explID := ri.ExplorationID
	if explID <= 0 {
		explID = task.ExplorationID
	}
	tsx := agent.NewToolSet(s.m.PG().Exploration(explID), "ics")
	tsx.SetICSStore(s.m.PG().ICS())
	tsx.SetTaskID(ri.TaskID)
	tsx.SetWorkBase(s.m.dir)
	tools := tsx.ICSHostAndDebugTools()
	tools = append(tools, tsx.ICSExecTools()...)
	tools = append(tools, tsx.ICSAnalysisTools()...)
	tools = append(tools, tsx.AnalysisToolsTool())
	return tools
}
