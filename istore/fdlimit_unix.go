//go:build unix

package istore

import "syscall"

// fdSoftLimit returns the process's current soft RLIMIT_NOFILE (the max number of
// open file descriptors the process may hold), or 0 if it cannot be determined.
// openFilesCap uses it to size goleveldb's table-fd cache to the host rather than
// to a hardcoded guess.
//
// "Unlimited" (RLIM_INFINITY) and any absurdly large value are clamped to a sane
// finite ceiling so the caller sees a usable number instead of a wrapped/negative
// int; the caller clamps again to its own maximum, so the exact ceiling here only
// needs to be "large".
func fdSoftLimit() int {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0
	}
	// rl.Cur is uint64 on Linux and int64 on some BSDs; untyped comparisons and
	// the int() conversion below work for either without a platform-specific type.
	const sane = 1 << 20 // 1,048,576 — treat anything above as effectively unlimited
	switch {
	case rl.Cur == 0:
		return 0
	case rl.Cur > sane:
		return sane
	default:
		return int(rl.Cur)
	}
}
