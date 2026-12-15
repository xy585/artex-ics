package server

import (
	"context"
	"fmt"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// resolveICSTask runs the read-only resolver one-shot for an ICS task using the
// same provider chain as the rest of the task. It is called from
// startTaskEngine before goal decomposition.
func (s *Server) resolveICSTask(ctx context.Context, t *Task, emit func(db.Activity)) (*agent.ResolveTargetResult, error) {
	if t == nil || s.m == nil || s.m.PG() == nil {
		return nil, fmt.Errorf("server is not ready for target resolution")
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return nil, fmt.Errorf("invalid task id %q", t.ID)
	}
	icsTask, err := s.m.PG().ICS().GetICSTask(taskID)
	if err != nil {
		return nil, fmt.Errorf("read ICS task: %w", err)
	}
	if icsTask == nil {
		return nil, fmt.Errorf("task %s is not an ICS task", t.ID)
	}
	rt := s.agentsForTask(t).runtime
	s.engine.BeginLLMCall(t.ID)
	defer s.engine.EndLLMCall(t.ID)
	return agent.ResolveTarget(ctx, rt, s.m.PG(), t.Store, agent.ResolveTargetInput{
		TaskID: taskID, ExplorationID: t.ExpID, DataDir: s.m.dir,
		Request: db.ICSTaskRequest{
			Target: icsTask.Target, Goals: icsTask.Goals,
			InstallPath:    icsTask.InstallPath,
			AttachmentsDir: icsTask.AttachmentsDir, Notes: icsTask.Notes,
		},
	}, emit)
}
