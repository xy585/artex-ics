//go:build !windows

package agent

import "context"

// Host discovery is Windows-only in phase 1. The Linux adapter will replace
// these stubs with /proc, systemd and ELF equivalents; the tool surface and
// the workflow do not change.

func init() { hostIsWindows = false }

func hostUnsupported(context.Context) error {
	return errHostUnsupported
}

var errHostUnsupported = &hostUnsupportedError{}

type hostUnsupportedError struct{}

func (*hostUnsupportedError) Error() string {
	return "host discovery is not implemented on this platform yet (phase 1 targets Windows)"
}
