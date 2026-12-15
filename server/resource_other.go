//go:build !windows

package server

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Portable host-resource sampler for non-Windows builds. Linux reads /proc;
// other platforms report an unknown (0) load, which keeps the worker cap at its
// configured range without blocking work.

var (
	resourceSampleMu   sync.Mutex
	resourceLastSample time.Time
	resourceLastLoad   resourceLoad
	resourceLastCPU    [2]uint64 // idle, total
)

func sampleResourceLoad() resourceLoad {
	resourceSampleMu.Lock()
	defer resourceSampleMu.Unlock()
	now := time.Now()
	if !resourceLastSample.IsZero() && now.Sub(resourceLastSample) < 5*time.Second {
		return resourceLastLoad
	}
	load := resourceLoad{SampledAt: now}
	if runtime.GOOS == "linux" {
		load.MemUsedPct = linuxMemUsedPct()
		load.CPUPct = linuxCPUPct()
	}
	resourceLastLoad = load
	resourceLastSample = now
	return load
}

func linuxMemUsedPct() float64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var total, avail float64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
		}
	}
	if total <= 0 {
		return 0
	}
	return 100 * (total - avail) / total
}

func linuxCPUPct() float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var vals [10]uint64
	for i := 1; i < len(fields) && i-1 < len(vals); i++ {
		vals[i-1], _ = strconv.ParseUint(fields[i], 10, 64)
	}
	// user nice system idle iowait irq softirq steal
	idle := vals[3] + vals[4]
	var total uint64
	for _, v := range vals {
		total += v
	}
	defer func() { resourceLastCPU = [2]uint64{idle, total} }()
	if resourceLastCPU[1] == 0 || total <= resourceLastCPU[1] {
		return 0
	}
	dIdle := idle - resourceLastCPU[0]
	dTotal := total - resourceLastCPU[1]
	if dTotal == 0 {
		return 0
	}
	return 100 * float64(dTotal-dIdle) / float64(dTotal)
}
