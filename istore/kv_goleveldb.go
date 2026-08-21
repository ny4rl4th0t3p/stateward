package istore

// goleveldb backend. No build tag: goleveldb is always compiled in — it is the
// Cosmos default and the only backend observed on real provider snapshots.

import (
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
)

func init() { registerOpener(GoLevelDB, openGoLevelDB) }

func openGoLevelDB(dir string, opts OpenOptions) (KV, error) {
	// A large block cache matters a lot here: a full-store verification walk
	// re-reads the hot upper tree nodes constantly, and the goleveldb default
	// (8 MiB) would re-decompress them endlessly. 256 MiB is a big win on the
	// long walks and trivial on modern RAM.
	//
	// OpenFilesCacheCapacity caps how many .ldb table file descriptors goleveldb
	// keeps open at once. A big store has thousands of table files, so this cache
	// competes for the process's file-descriptor budget; sized too close to
	// RLIMIT_NOFILE it starves the descriptors the DB itself needs (manifest, log,
	// lock) and every other fd in the process. By default we size it adaptively
	// from the soft fd limit (see openFilesCap); a caller can override via
	// OpenOptions.MaxOpenFiles — set it low on shared/network filesystems where the
	// adaptive value (tuned to the fd limit, not the filesystem) can be too high
	// and opens fail with EPERM/EMFILE.
	maxOpen := opts.MaxOpenFiles
	if maxOpen <= 0 {
		maxOpen = openFilesCap()
	}
	db, err := leveldb.OpenFile(dir, &opt.Options{
		ReadOnly:               true,
		ErrorIfMissing:         true,
		BlockCacheCapacity:     256 * opt.MiB,
		OpenFilesCacheCapacity: maxOpen,
	})
	if err != nil {
		return nil, fmt.Errorf("goleveldb open (locked by a live node?): %w", err)
	}
	return goKV{db}, nil
}

// openFilesCap chooses goleveldb's OpenFilesCacheCapacity from the process's soft
// RLIMIT_NOFILE, reported by fdSoftLimit (0 when the limit is unknown, e.g. on a
// platform without getrlimit). The policy: use at most HALF the fd budget for the
// table cache, always leave fixed headroom for the DB's own descriptors and the
// block cache, and clamp the result to a sane [min, max] range. Half-the-limit is
// deliberately conservative — the walk is IO-bound and the block cache already
// keeps the hot upper tree resident, so the marginal value of more cached table
// fds is small, while running the process out of descriptors is fatal.
func openFilesCap() int { return capFromLimit(fdSoftLimit()) }

// capFromLimit is the pure policy openFilesCap applies to a soft fd limit (0 =
// unknown). Split out from the getrlimit call so the clamping is unit-testable.
func capFromLimit(soft int) int {
	const (
		fallback = 512  // used when the soft limit cannot be determined
		minCap   = 64   // floor: enough for goleveldb to function on tiny limits
		maxCap   = 1024 // ceiling: conservative so the default is safe on shared/network fs (raise with --max-open-files on fast local disks)
		headroom = 128  // fds reserved for manifest/log/lock, the block cache, stdio, and margin
	)
	if soft <= 0 {
		return fallback
	}
	capacity := soft / 2
	if capacity > soft-headroom { // on a very small limit, half may still crowd the headroom
		capacity = soft - headroom
	}
	if capacity > maxCap {
		capacity = maxCap
	}
	if capacity < minCap {
		capacity = minCap
	}
	return capacity
}

type goKV struct{ db *leveldb.DB }

func (g goKV) Get(key []byte) ([]byte, error) {
	v, err := g.db.Get(key, nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil // absent is not an error here; nil value signals missing
	}
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (g goKV) Iter(start, end []byte, fn func(k, v []byte) (bool, error)) error {
	it := g.db.NewIterator(&util.Range{Start: start, Limit: end}, nil)
	defer it.Release()
	for it.Next() {
		// Copy key and value: the iterator reuses its buffers on each Next().
		k := append([]byte(nil), it.Key()...)
		v := append([]byte(nil), it.Value()...)
		stop, err := fn(k, v)
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
	}
	return it.Error()
}

func (g goKV) Close() error { return g.db.Close() }
