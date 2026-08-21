// Package istore is stateward's reader core: read-only access to a Cosmos SDK
// node's `application.db`, and decoding of the structures stored inside it.
//
// This package does READING ONLY. It opens the on-disk key/value store, decodes
// the rootmulti bookkeeping (CommitInfo, latest-version pointer), and decodes
// individual IAVL tree nodes. It deliberately does NOT recompute or compare any
// hashes — that is the job of the `verify` package layered on top. Keeping the
// reader free of verification logic is what makes stateward's open-core boundary
// a clean import boundary: the open verifier and any closed extractor both sit
// on top of this same reader.
//
// Backends and build tags:
//
// goleveldb support is always compiled in — it is the ecosystem default and the
// only backend real provider snapshots have been observed to use. pebbledb
// support is compiled ONLY under the `pebble` build tag (`go build -tags
// pebble`), because the pebble library drags in a large transitive dependency
// set (sentry, prometheus, cockroachdb/errors, zstd) that would otherwise burden
// every importer of this reader for a code path that snapshots rarely take. A
// pebbledb store opened by a build without the tag returns a clear error telling
// the user to rebuild with `-tags pebble`.
//
// Build tags propagate to the whole build, not just this package: a downstream
// importer who needs pebbledb must build THEIR OWN binary with `-tags pebble`
// (e.g. `go build -tags pebble ./cmd/mybin`). Without it their build still
// compiles — pebble and its heavy deps are simply not linked — and Open returns
// the rebuild-with-the-tag error at runtime if it meets a pebbledb store.
package istore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Backend identifies which embedded key/value engine wrote an application.db.
type Backend string

const (
	GoLevelDB Backend = "goleveldb"
	PebbleDB  Backend = "pebbledb"
	RocksDB   Backend = "rocksdb" // cgo; detected and refused
	Unknown   Backend = "unknown"
)

// KV is the minimal read-only surface the rest of stateward needs from whatever
// embedded database backs the snapshot. Modeling it as an interface keeps the
// reader and its consumers backend-agnostic and lets tests supply an in-memory
// implementation instead of a real on-disk DB.
type KV interface {
	// Get returns the value for key, or (nil, nil) when the key is absent.
	// The returned slice is a copy the caller owns.
	Get(key []byte) ([]byte, error)
	// Iter calls fn for every key/value in the half-open range [start, end),
	// in ascending key order. Returning stop=true from fn ends iteration early.
	// Keys and values passed to fn are copies the callback may retain.
	Iter(start, end []byte, fn func(k, v []byte) (stop bool, err error)) error
	Close() error
}

// ResolveDBPath turns the two user-facing ways of pointing at a snapshot into
// the concrete application.db directory: an explicit --db path, or a node --home
// (whose DB is conventionally at <home>/data/application.db).
func ResolveDBPath(db, home string) (string, error) {
	switch {
	case db != "":
		return db, nil
	case home != "":
		return filepath.Join(home, "data", "application.db"), nil
	}
	return "", errors.New("pass --db <application.db dir> or --home <node home>")
}

// DetectBackend infers the embedded-DB engine from the directory's file names
// alone — no user configuration, and without opening the DB with the wrong
// engine. Fingerprints, in priority order:
//
//   - rocksdb writes an IDENTITY file that neither goleveldb nor pebble create.
//   - pebble writes OPTIONS-* manifest files and *.sst tables; goleveldb never
//     writes OPTIONS-*.
//   - goleveldb writes a CURRENT file and *.ldb tables.
//
// Detection is independent of which backends this build can OPEN: a pebbledb
// store is detected even in a build without the pebble tag, so Open can give the
// precise "rebuild with -tags pebble" message rather than a vague failure.
func DetectBackend(dir string) (Backend, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Unknown, err
	}
	var current, options, identity, sst, ldb bool
	for _, e := range entries {
		n := e.Name()
		switch {
		case n == "CURRENT":
			current = true
		case n == "IDENTITY":
			identity = true
		case strings.HasPrefix(n, "OPTIONS-"):
			options = true
		case strings.HasSuffix(n, ".sst"):
			sst = true
		case strings.HasSuffix(n, ".ldb"):
			ldb = true
		}
	}
	switch {
	case identity:
		return RocksDB, nil
	case options && !ldb:
		return PebbleDB, nil
	case current && ldb:
		return GoLevelDB, nil
	case current && sst:
		return PebbleDB, nil
	case current:
		return GoLevelDB, nil // fresh DB, no tables yet; historical default
	}
	return Unknown, fmt.Errorf("no known DB fingerprint in %s", dir)
}

// OpenOptions tunes how a backend is opened. The zero value is the default
// (adaptive fd-cache sizing). Fields are additive — new options will not break
// callers.
type OpenOptions struct {
	// MaxOpenFiles caps how many table-file descriptors the backend keeps open at
	// once (goleveldb's OpenFilesCacheCapacity; pebble's MaxOpenFiles). 0 sizes it
	// adaptively from the process's RLIMIT_NOFILE (see openFilesCap). Set it low on
	// shared or network filesystems that cannot sustain many concurrent open
	// handles (where the adaptive value, tuned to the fd limit rather than the
	// filesystem, can be too high and opens fail with EPERM/EMFILE).
	MaxOpenFiles int
}

// openers maps a backend to its read-only open function. Backends register here
// from build-tagged files via registerOpener in an init(): goleveldb always,
// pebble only under `-tags pebble`. A backend with no registered opener (because
// this build excludes it, or because it is unsupported like rocksdb) makes Open
// return a helpful error.
var openers = map[Backend]func(dir string, opts OpenOptions) (KV, error){}

func registerOpener(b Backend, open func(dir string, opts OpenOptions) (KV, error)) {
	openers[b] = open
}

// Open opens the application.db strictly read-only with default options. Use
// OpenWith to pass OpenOptions (e.g. a MaxOpenFiles cap for shared filesystems).
func Open(dir string) (KV, Backend, error) {
	return OpenWith(dir, OpenOptions{})
}

// OpenWith opens the application.db strictly read-only with explicit options and
// returns a KV over it.
//
// Read-only is a hard requirement: stateward inspects a snapshot without
// mutating it, and read-only open also fails cleanly (rather than racing) if a
// live node holds the DB lock. Unsupported or not-compiled-in backends return an
// actionable error, never a partial read.
func OpenWith(dir string, opts OpenOptions) (KV, Backend, error) {
	backend, err := DetectBackend(dir)
	if err != nil {
		return nil, backend, err
	}
	open, ok := openers[backend]
	if !ok {
		switch backend {
		case PebbleDB:
			return nil, backend, fmt.Errorf(
				"pebbledb store detected, but this build was compiled without pebble support; rebuild with: go build -tags pebble")
		case RocksDB:
			return nil, backend, fmt.Errorf("rocksdb stores are not supported")
		default:
			return nil, backend, fmt.Errorf("backend %q is not supported by this build", backend)
		}
	}
	kv, err := open(dir, opts)
	return kv, backend, err
}

// PrefixEnd returns the smallest key strictly greater than every key that has
// prefix p — i.e. the exclusive upper bound for a prefix scan of p. It works by
// incrementing the last byte that is not 0xff and truncating there. If p is
// entirely 0xff (no greater-prefix bound exists), it returns nil, meaning
// "iterate to the very end".
func PrefixEnd(p []byte) []byte {
	e := append([]byte(nil), p...)
	for i := len(e) - 1; i >= 0; i-- {
		if e[i] < 0xff {
			e[i]++
			return e[:i+1]
		}
	}
	return nil
}
