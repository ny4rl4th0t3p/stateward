// Package memkv is an in-memory istore.KV for tests. It mirrors the real
// backends' copy-on-read semantics (returned slices are copies the caller owns)
// and provides sorted range iteration, so verify/istore tests can build tiny
// trees and CommitInfo records in memory without an on-disk database.
package memkv

import (
	"bytes"
	"sort"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

// KV is a sorted in-memory key/value store implementing istore.KV.
type KV struct {
	m map[string][]byte
}

func New() *KV { return &KV{m: map[string][]byte{}} }

// Put stores a copy of val under a copy of key.
func (k *KV) Put(key, val []byte) {
	k.m[string(key)] = append([]byte(nil), val...)
}

func (k *KV) Get(key []byte) ([]byte, error) {
	v, ok := k.m[string(key)]
	if !ok {
		return nil, nil // absent → (nil, nil), like the real backends
	}
	// make+copy (not append to nil) so a present key with an empty value returns
	// a non-nil empty slice, matching the real backends: callers use nil-ness to
	// tell "absent" from "present but empty".
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

// Iter calls fn for every key in [start, end) in ascending order. A nil/empty
// bound is open on that side.
func (k *KV) Iter(start, end []byte, fn func(kk, vv []byte) (bool, error)) error {
	keys := make([]string, 0, len(k.m))
	for kk := range k.m {
		bk := []byte(kk)
		if len(start) > 0 && bytes.Compare(bk, start) < 0 {
			continue
		}
		if len(end) > 0 && bytes.Compare(bk, end) >= 0 {
			continue
		}
		keys = append(keys, kk)
	}
	sort.Strings(keys)
	for _, kk := range keys {
		stop, err := fn([]byte(kk), append([]byte(nil), k.m[kk]...))
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
	}
	return nil
}

func (*KV) Close() error { return nil }

// compile-time check that *KV satisfies the interface the reader expects.
var _ istore.KV = (*KV)(nil)
