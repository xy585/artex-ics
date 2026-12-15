package server

import "time"

// resourceLoad is a lightweight host-load sample used to size the worker pool.
// CPU is a delta since the previous sample; the first sample reports 0.
type resourceLoad struct {
	MemUsedPct float64   `json:"mem_used_pct"`
	CPUPct     float64   `json:"cpu_pct"`
	SampledAt  time.Time `json:"sampled_at"`
}

// currentResourceLoad returns a cached host-load sample (max 5s old).
func currentResourceLoad() resourceLoad { return sampleResourceLoad() }
