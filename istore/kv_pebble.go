//go:build pebble

package istore

// pebbledb backend. Compiled ONLY under `-tags pebble`. The pebble library pulls
// in a heavy transitive set (sentry, prometheus, cockroachdb/errors, zstd); this
// tag keeps that out of the default build and out of importers' builds, at the
// cost of requiring `go build -tags pebble` to read a pebbledb snapshot. Real
// provider snapshots are goleveldb; pebble is the opt-in cold path.

import (
	"errors"
	"fmt"

	"github.com/cockroachdb/pebble"
)

func init() { registerOpener(PebbleDB, openPebble) }

func openPebble(dir string, opts OpenOptions) (KV, error) {
	// Same reasoning as goleveldb: a 256 MiB block cache for the long walk.
	cache := pebble.NewCache(256 << 20)
	popts := &pebble.Options{ReadOnly: true, Cache: cache}
	if opts.MaxOpenFiles > 0 { // cap open handles on shared/network filesystems; 0 = pebble default
		popts.MaxOpenFiles = opts.MaxOpenFiles
	}
	db, err := pebble.Open(dir, popts)
	if err != nil {
		cache.Unref()
		return nil, fmt.Errorf("pebble open (locked by a live node?): %w", err)
	}
	return pebKV{db: db, cache: cache}, nil
}

type pebKV struct {
	db    *pebble.DB
	cache *pebble.Cache // held so we can Unref it on Close (pebble refcounts caches)
}

func (p pebKV) Get(key []byte) ([]byte, error) {
	v, closer, err := p.db.Get(key)
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(v))
	copy(out, v)
	closer.Close()
	return out, nil
}

func (p pebKV) Iter(start, end []byte, fn func(k, v []byte) (bool, error)) error {
	it, err := p.db.NewIter(&pebble.IterOptions{LowerBound: start, UpperBound: end})
	if err != nil {
		return err
	}
	defer it.Close()
	for it.First(); it.Valid(); it.Next() {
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

func (p pebKV) Close() error {
	err := p.db.Close()
	if p.cache != nil {
		p.cache.Unref()
	}
	return err
}
