//go:build windows

package server

import (
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Windows host-resource sampler. Uses GlobalMemoryStatusEx for memory and
// GetSystemTimes for a CPU delta (kernel time includes idle time, so busy =
// kernel+user-idle). No external command is spawned.

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procMemoryStatusEx    = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes    = kernel32.NewProc("GetSystemTimes")
	resourceSampleMu      sync.Mutex
	resourceLastSample    time.Time
	resourceLastLoad      resourceLoad
	resourceLastIdle      uint64
	resourceLastKernel    uint64
	resourceLastUser      uint64
	resourceHaveLastTimes bool
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type winFiletime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

func filetimeToU64(ft winFiletime) uint64 {
	return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
}

func sampleResourceLoad() resourceLoad {
	resourceSampleMu.Lock()
	defer resourceSampleMu.Unlock()

	now := time.Now()
	if !resourceLastSample.IsZero() && now.Sub(resourceLastSample) < 5*time.Second {
		return resourceLastLoad
	}

	load := resourceLoad{SampledAt: now}

	var mem memoryStatusEx
	mem.Length = uint32(unsafe.Sizeof(mem))
	if r, _, _ := procMemoryStatusEx.Call(uintptr(unsafe.Pointer(&mem))); r != 0 {
		load.MemUsedPct = float64(mem.MemoryLoad)
	}

	var idle, kernel, user winFiletime
	if r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); r != 0 {
		idleT, kernelT, userT := filetimeToU64(idle), filetimeToU64(kernel), filetimeToU64(user)
		if resourceHaveLastTimes {
			dIdle := idleT - resourceLastIdle
			dTotal := (kernelT - resourceLastKernel) + (userT - resourceLastUser)
			if dTotal > 0 && dIdle <= dTotal {
				load.CPUPct = 100 * float64(dTotal-dIdle) / float64(dTotal)
			}
		}
		resourceLastIdle, resourceLastKernel, resourceLastUser = idleT, kernelT, userT
		resourceHaveLastTimes = true
	}

	resourceLastLoad = load
	resourceLastSample = now
	return load
}
