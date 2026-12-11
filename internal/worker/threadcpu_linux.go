//go:build linux

package worker

import (
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// why: CLOCK_THREAD_CPUTIME_ID counts the OS thread, so the goroutine stays locked to it until stop; a door open's wall
// time on the enclave's few processors mixes its work with its wait behind other goroutines, and only this splits them.
func CPUClock() (stop func() time.Duration) {
	runtime.LockOSThread()
	began, ok := threadCPU()
	return func() time.Duration {
		ended, endedOK := threadCPU()
		runtime.UnlockOSThread()
		if !ok || !endedOK || ended < began {
			return 0
		}
		return ended - began
	}
}

func threadCPU() (time.Duration, bool) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts); err != nil {
		return 0, false
	}
	return time.Duration(ts.Nano()), true
}
