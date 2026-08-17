package istore

import (
	"encoding/binary"
	"fmt"
)

// This file is the store-level reader: given an open KV and a store name, it
// locates and fetches that store's IAVL nodes. It is READING ONLY — it hands
// back decoded nodes and resolves child references but never recomputes or
// compares hashes. Walking the tree to verify or to extract is done by the
// verify package on top of these primitives.
//
// Key layout recap (see node.go for the per-record byte forms): every store's
// data lives under the prefix  s/k:<store>/  ; rootmulti bookkeeping lives under
// bare  s/  keys (s/latest, s/<version>).

// StorePrefix returns the key prefix under which store's IAVL data is stored:
//
//	s/k:<store>/
func StorePrefix(store string) []byte { return []byte("s/k:" + store + "/") }

// StoreReader fetches and decodes the nodes of a single store.
type StoreReader struct {
	kv     KV
	store  string
	prefix []byte
}

func NewStoreReader(kv KV, store string) *StoreReader {
	return &StoreReader{kv: kv, store: store, prefix: StorePrefix(store)}
}

// Store returns the store name this reader is bound to.
func (s *StoreReader) Store() string { return s.store }

// key builds a full DB key by concatenating the store prefix with the given
// parts (e.g. the record-kind byte and a hash or nodeKey).
func (s *StoreReader) key(parts ...[]byte) []byte {
	k := append([]byte(nil), s.prefix...)
	for _, p := range parts {
		k = append(k, p...)
	}
	return k
}

// GetLegacyNode fetches and decodes a legacy node by its 32-byte hash
// (DB key: s/k:<store>/n<hash>).
func (s *StoreReader) GetLegacyNode(hash []byte) (*Node, error) {
	raw, err := s.kv.Get(s.key([]byte{'n'}, hash))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("store %s: legacy node n/%x missing", s.store, hash)
	}
	return DecodeLegacyNode(hash, raw)
}

// GetV1Node fetches and decodes a v1 node by its (version, nonce)
// (DB key: s/k:<store>/s<8B version><4B nonce>).
func (s *StoreReader) GetV1Node(version int64, nonce int32) (*Node, error) {
	raw, err := s.kv.Get(s.key([]byte{'s'}, NodeKeyV1(version, nonce)))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("store %s: v1 node (%d,%d) missing", s.store, version, nonce)
	}
	return DecodeV1Node(version, raw)
}

// getV1Root fetches a v1 ROOT node, tolerating the pruning "reformat" case:
// when pruning removes the original root at (version, nonce), iavl can leave the
// root re-addressed at (version, 0). So if the requested (version, nonce) is
// gone, we retry at nonce 0 before giving up (mirrors iavl v1.3.6
// nodedb.GetRoot).
func (s *StoreReader) getV1Root(version int64, nonce int32) (*Node, error) {
	raw, err := s.kv.Get(s.key([]byte{'s'}, NodeKeyV1(version, nonce)))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		raw, err = s.kv.Get(s.key([]byte{'s'}, NodeKeyV1(version, 0)))
		if err != nil {
			return nil, err
		}
		if raw == nil {
			return nil, fmt.Errorf("store %s: referenced root (%d,%d) missing and no reformatted (%d,0) root", s.store, version, nonce, version)
		}
		return DecodeV1Node(version, raw)
	}
	return DecodeV1Node(version, raw)
}

// Resolve fetches the node a child reference points at, in whichever addressing
// the reference used. This is how a tree walk descends from a parent to a child
// across a possibly-hybrid boundary: a v1 parent's RefLegacyHash child is
// fetched as a legacy node, its RefNodeKey child as a v1 node.
func (s *StoreReader) Resolve(ref NodeRef) (*Node, error) {
	switch ref.Kind {
	case RefLegacyHash:
		return s.GetLegacyNode(ref.Hash)
	case RefNodeKey:
		return s.GetV1Node(ref.Version, ref.Nonce)
	default:
		return nil, fmt.Errorf("store %s: empty node ref", s.store)
	}
}

// FindRoot locates the root node of the store at the given commit version and
// returns it, a short human description of which lookup path hit (useful in
// output), and an error. A nil node with nil error means the store is empty at
// that version (a legitimate state — some stores have no entries).
//
// Root resolution is the fiddliest part of reading IAVL, because a "root" entry
// can be several things. We try the v1 root first, then fall back to legacy:
//
//	v1 root key = s/k:<store>/s<version><nonce=1>. Its value is one of:
//	  - empty                : the tree is empty at this version.
//	  - a real v1 node       : the normal case; decode it.
//	  - 's' + 12 bytes (len 13): a REFERENCE root. When a version does not change
//	                           a store, iavl stores a pointer to the previous
//	                           version's root DB key instead of duplicating the
//	                           node. The 12 bytes are that (version, nonce).
//	  - 's' + 8 bytes (len 9): the older pre-"lazy pruning" reference form, which
//	                           carries only the target version (nonce implied 1).
//	If there is no v1 root at all, we try the legacy root pointer:
//	  legacy root key = s/k:<store>/r<8B version>. Its value is:
//	  - empty                : empty tree.
//	  - a 32-byte hash       : fetch that legacy node as the root.
func (s *StoreReader) FindRoot(version int64) (*Node, string, error) {
	verBE := make([]byte, 8)
	binary.BigEndian.PutUint64(verBE, uint64(version))

	if raw, err := s.kv.Get(s.key([]byte{'s'}, NodeKeyV1(version, 1))); err != nil {
		return nil, "", err
	} else if raw != nil {
		switch {
		case len(raw) == 0:
			return nil, fmt.Sprintf("v1 empty root at (%d,1)", version), nil
		case raw[0] == 's' && len(raw) == 13:
			// reference root → previous root's full (version, nonce) DB key body
			rv, rn := SplitNodeKey(raw[1:13])
			n, err := s.getV1Root(rv, rn)
			return n, fmt.Sprintf("v1 reference root (%d,1) -> (%d,%d)", version, rv, rn), err
		case raw[0] == 's' && len(raw) == 9:
			// pre-lazy-pruning reference form: target version only, nonce = 1
			rv := int64(binary.BigEndian.Uint64(raw[1:9]))
			n, err := s.getV1Root(rv, 1)
			return n, fmt.Sprintf("v1 reference root (%d,1) -> (%d,1) [short form]", version, rv), err
		}
		n, err := DecodeV1Node(version, raw)
		return n, fmt.Sprintf("v1 root nodeKey (%d,1)", version), err
	}

	raw, err := s.kv.Get(s.key([]byte{'r'}, verBE))
	if err != nil {
		return nil, "", err
	}
	if raw == nil {
		return nil, "", fmt.Errorf("store %s: no v1 root (%d,1) and no legacy root r/%d — wrong version or pruned", s.store, version, version)
	}
	if len(raw) == 0 {
		return nil, fmt.Sprintf("legacy root r/%d: empty tree", version), nil
	}
	n, err := s.GetLegacyNode(raw)
	return n, fmt.Sprintf("legacy root r/%d -> n/%x…", version, raw[:4]), err
}

// LatestVersion reads the "s/latest" pointer: the most recently committed
// version number. Returns (version, rawValue, err); rawValue is returned too so
// callers can report it verbatim when the value is present but fails to decode
// (a useful diagnostic if the rootmulti layout ever differs from expectations).
func LatestVersion(kv KV) (int64, []byte, error) {
	raw, err := kv.Get([]byte("s/latest"))
	if err != nil || raw == nil {
		return 0, raw, err
	}
	v, err := DecodeInt64Value(raw)
	return v, raw, err
}

// GetCommitInfo reads and decodes the CommitInfo record for a version, stored at
// the key "s/<decimal version>" (ASCII decimal, not binary — e.g. "s/32417377").
func GetCommitInfo(kv KV, version int64) (*CommitInfo, error) {
	raw, err := kv.Get([]byte(fmt.Sprintf("s/%d", version)))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("no CommitInfo at s/%d", version)
	}
	return DecodeCommitInfo(raw)
}
