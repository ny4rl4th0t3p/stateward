//go:build !unix

package istore

// fdSoftLimit has no portable implementation off unix (there is no getrlimit),
// so it reports "unknown" (0) and openFilesCap falls back to its default. Cosmos
// snapshots are read on linux/darwin in practice; this stub only keeps the
// package building on other platforms.
func fdSoftLimit() int { return 0 }
