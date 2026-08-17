package istore

import (
	"encoding/binary"
	"fmt"
)

// This file decodes individual IAVL tree nodes from their on-disk byte form.
// It is the most format-specific code in stateward, so it is documented in full.
//
// IAVL is Cosmos's versioned Merkle AVL tree. Over the years it has used two
// different on-disk NODE-KEY layouts, and a long-lived chain's database can
// contain BOTH at once ("hybrid"), because iavl v1 migrates lazily — it reads
// legacy nodes but writes v1 nodes, so nodes touched after an upgrade are v1
// while untouched subtrees stay legacy until pruning removes them. stateward
// therefore detects the layout PER NODE (from the key's first byte), never
// per-database, and never asks the user.
//
// All node data for one store lives under the key prefix  s/k:<store>/  (see
// tree.go). Within that prefix the first byte after it selects the record kind:
//
//	'n' + <32-byte hash>                     legacy node   (key IS the node's hash)
//	'r' + <8-byte big-endian version>        legacy root pointer (value = root hash)
//	'o' + ...                                legacy orphan bookkeeping (ignored)
//	's' + <8-byte BE version><4-byte BE nonce>  v1 node ("nodeKey"); root at nonce 1
//	'f' + ...                                fast-node cache (NOT tree data; ignored)
//	'm' + ...                                metadata (NOT tree data; ignored)
//
// Note 'f' and 'm' exist in BOTH layouts (fast storage arrived in iavl v0.19),
// so their presence says nothing about the node-key format — only 'n' vs 's'
// distinguishes legacy from v1 nodes.
//
// The encodings below are validated by recomputation matches (see the verify
// package) against real mainnet data (Cosmos Hub, Sentinel) and manufactured
// legacy/v1/hybrid devnet fixtures, and were cross-checked against the iavl
// source (v1.3.6 node.go: MakeNode / writeBytes).

// HashSize is the width of every stored IAVL hash: SHA-256, 32 bytes.
const HashSize = 32

// RefKind tags how an inner node points at a child. A v1 inner node can point
// either at another v1 node (by its structural (version, nonce) key) or — this
// is the "hybrid edge" — directly at a legacy node by its 32-byte hash, when the
// child subtree has not been migrated to v1.
type RefKind int

const (
	RefNone       RefKind = iota
	RefLegacyHash         // child addressed by 32-byte legacy hash
	RefNodeKey            // child addressed by v1 (version, nonce)
)

// NodeRef is a reference to a child node, in whichever addressing the parent
// used. Exactly one of {Hash} or {Version,Nonce} is meaningful, per Kind.
type NodeRef struct {
	Kind    RefKind
	Hash    []byte // RefLegacyHash: the child's 32-byte hash
	Version int64  // RefNodeKey: the child's version
	Nonce   int32  // RefNodeKey: the child's nonce
}

func (r NodeRef) String() string {
	switch r.Kind {
	case RefLegacyHash:
		return fmt.Sprintf("legacy:%x", r.Hash[:4])
	case RefNodeKey:
		return fmt.Sprintf("v1:(%d,%d)", r.Version, r.Nonce)
	default:
		return "none"
	}
}

// Node is a decoded IAVL node, from either layout. Fields common to both:
//
//	Height  0 for a leaf; >0 for an inner node (AVL subtree height).
//	Size    number of leaves under this node (the subtree's leaf count).
//	Version the version at which this node was written.
//	Key     for a leaf, the stored key; for an inner node, the smallest key of
//	        its right subtree (the AVL split key).
//	Value   leaf only: the stored value bytes.
//	StoredHash  the node's own hash AS STORED ON DISK — for a legacy node this
//	        is the DB key itself; for a v1 inner node it is a field inside the
//	        value; for a v1 LEAF it is empty, because v1 does not persist leaf
//	        hashes (iavl recomputes them at load). The verify package recomputes
//	        the hash from scratch and compares against StoredHash where present.
//	Left/Right  inner node only: references to the two children.
type Node struct {
	Layout     string // "legacy" | "v1" — which on-disk form this came from
	Height     int8
	Size       int64
	Version    int64
	Key        []byte
	Value      []byte
	StoredHash []byte
	Left       NodeRef
	Right      NodeRef
}

// IsLeaf reports whether this is a leaf node (height 0).
func (n *Node) IsLeaf() bool { return n.Height == 0 }

// readSVarint reads one ZIGZAG-encoded signed varint (protobuf "sint64" style,
// which is what iavl uses for height/size/version) from the front of b, and
// returns the value and the remaining bytes. Zigzag maps small-magnitude signed
// values to small unsigned varints. binary.Varint implements exactly this.
func readSVarint(b []byte) (int64, []byte, error) {
	v, n := binary.Varint(b)
	if n <= 0 {
		return 0, nil, fmt.Errorf("bad signed varint")
	}
	return v, b[n:], nil
}

// readBytes reads a length-prefixed byte slice: an unsigned varint length,
// then that many bytes. It bounds-checks the length against what remains, so a
// corrupt/hostile length can never cause an out-of-range slice — it errors.
func readBytes(b []byte) ([]byte, []byte, error) {
	l, rest, err := uvarint(b)
	if err != nil {
		return nil, nil, err
	}
	if uint64(len(rest)) < l {
		return nil, nil, fmt.Errorf("short byteslice: want %d, have %d", l, len(rest))
	}
	return rest[:l], rest[l:], nil
}

// DecodeLegacyNode decodes a legacy (iavl v0.x) node. The node's hash is not in
// the value — it IS the DB key (the caller passes it in as `hash`). Value bytes:
//
//	svarint height
//	svarint size
//	svarint version
//	bytes   key
//	if leaf  (height == 0):  bytes value
//	else:                    bytes leftHash(32) , bytes rightHash(32)
//
// Children are always addressed by 32-byte hash in the legacy layout.
func DecodeLegacyNode(hash, raw []byte) (*Node, error) {
	n := &Node{Layout: "legacy", StoredHash: append([]byte(nil), hash...)}
	var v int64
	var err error
	if v, raw, err = readSVarint(raw); err != nil {
		return nil, fmt.Errorf("legacy height: %w", err)
	}
	n.Height = int8(v)
	if n.Size, raw, err = readSVarint(raw); err != nil {
		return nil, fmt.Errorf("legacy size: %w", err)
	}
	if n.Version, raw, err = readSVarint(raw); err != nil {
		return nil, fmt.Errorf("legacy version: %w", err)
	}
	if n.Key, raw, err = readBytes(raw); err != nil {
		return nil, fmt.Errorf("legacy key: %w", err)
	}
	if n.IsLeaf() {
		if n.Value, raw, err = readBytes(raw); err != nil {
			return nil, fmt.Errorf("legacy value: %w", err)
		}
	} else {
		var lh, rh []byte
		if lh, raw, err = readBytes(raw); err != nil {
			return nil, fmt.Errorf("legacy left hash: %w", err)
		}
		if rh, raw, err = readBytes(raw); err != nil {
			return nil, fmt.Errorf("legacy right hash: %w", err)
		}
		if len(lh) != HashSize || len(rh) != HashSize {
			return nil, fmt.Errorf("legacy child hash sizes %d/%d != 32", len(lh), len(rh))
		}
		n.Left = NodeRef{Kind: RefLegacyHash, Hash: append([]byte(nil), lh...)}
		n.Right = NodeRef{Kind: RefLegacyHash, Hash: append([]byte(nil), rh...)}
	}
	// A well-formed node consumes its value exactly. Leftover bytes mean our
	// decoding is out of step with the real format — fail loudly rather than
	// silently misread.
	if len(raw) > 0 {
		return nil, fmt.Errorf("legacy node: %d leftover bytes", len(raw))
	}
	return n, nil
}

// SplitNodeKey splits a 12-byte v1 nodeKey body into (version, nonce). The body
// is an 8-byte big-endian version followed by a 4-byte big-endian nonce. Big-endian
// is deliberate on iavl's part: it makes the raw keys sort in (version, nonce)
// order, so a version's nodes cluster contiguously on disk.
func SplitNodeKey(b []byte) (int64, int32) {
	return int64(binary.BigEndian.Uint64(b[:8])), int32(binary.BigEndian.Uint32(b[8:12]))
}

// NodeKeyV1 builds the 12-byte v1 nodeKey body for (version, nonce): the inverse
// of SplitNodeKey. Used to construct the DB key when fetching a v1 node.
func NodeKeyV1(version int64, nonce int32) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[:8], uint64(version))
	binary.BigEndian.PutUint32(b[8:], uint32(nonce))
	return b
}

// readV1Ref reads one child reference from a v1 inner node's value. The parent's
// "mode" byte says whether THIS child is a legacy child (a raw 32-byte hash — the
// hybrid edge) or a normal v1 child (a (version, nonce) pair). See DecodeV1Node.
func readV1Ref(raw []byte, legacy bool) (NodeRef, []byte, error) {
	if legacy {
		h, rest, err := readBytes(raw)
		if err != nil {
			return NodeRef{}, nil, err
		}
		if len(h) != HashSize {
			return NodeRef{}, nil, fmt.Errorf("legacy child hash size %d != 32", len(h))
		}
		return NodeRef{Kind: RefLegacyHash, Hash: append([]byte(nil), h...)}, rest, nil
	}
	v, rest, err := readSVarint(raw)
	if err != nil {
		return NodeRef{}, nil, fmt.Errorf("ref version: %w", err)
	}
	nn, rest, err := readSVarint(rest)
	if err != nil {
		return NodeRef{}, nil, fmt.Errorf("ref nonce: %w", err)
	}
	if nn < 0 || nn > int64(^uint32(0)>>1) {
		return NodeRef{}, nil, fmt.Errorf("ref nonce %d out of int32 range", nn)
	}
	return NodeRef{Kind: RefNodeKey, Version: v, Nonce: int32(nn)}, rest, nil
}

// DecodeV1Node decodes a v1 (iavl v1.x) node. The version comes from the DB key
// (the caller passes it), not the value; the key's nonce is not needed to decode
// the value, so it is not a parameter. Value bytes (per iavl v1.3.6
// node.go MakeNode):
//
//	svarint height
//	svarint size
//	bytes   key
//	if leaf  (height == 0):
//	    bytes value                      // NB: NO hash is stored for leaves
//	else:
//	    bytes   hash(32)                 // the node's own stored hash
//	    svarint mode                     // 0..3; bit0 = left child is legacy,
//	                                     //        bit1 = right child is legacy
//	    <left ref>                       // per readV1Ref, using mode bit 0
//	    <right ref>                      // per readV1Ref, using mode bit 1
//
// The mode byte is how the hybrid state is represented inline: a v1 inner node
// created during lazy migration can still point at not-yet-migrated legacy
// children, encoded here as raw 32-byte hashes instead of (version, nonce).
func DecodeV1Node(version int64, raw []byte) (*Node, error) {
	n := &Node{Layout: "v1", Version: version}
	var v int64
	var err error
	if v, raw, err = readSVarint(raw); err != nil {
		return nil, fmt.Errorf("v1 height: %w", err)
	}
	n.Height = int8(v)
	if n.Size, raw, err = readSVarint(raw); err != nil {
		return nil, fmt.Errorf("v1 size: %w", err)
	}
	if n.Key, raw, err = readBytes(raw); err != nil {
		return nil, fmt.Errorf("v1 key: %w", err)
	}
	if n.IsLeaf() {
		if n.Value, raw, err = readBytes(raw); err != nil {
			return nil, fmt.Errorf("v1 value: %w", err)
		}
	} else {
		if n.StoredHash, raw, err = readBytes(raw); err != nil {
			return nil, fmt.Errorf("v1 hash: %w", err)
		}
		if len(n.StoredHash) != HashSize {
			return nil, fmt.Errorf("v1 stored hash size %d != 32", len(n.StoredHash))
		}
		var mode int64
		if mode, raw, err = readSVarint(raw); err != nil {
			return nil, fmt.Errorf("v1 mode: %w", err)
		}
		if mode < 0 || mode > 3 {
			return nil, fmt.Errorf("v1 mode %d out of range 0..3", mode)
		}
		if n.Left, raw, err = readV1Ref(raw, mode&1 != 0); err != nil {
			return nil, fmt.Errorf("v1 left ref: %w", err)
		}
		if n.Right, raw, err = readV1Ref(raw, mode&2 != 0); err != nil {
			return nil, fmt.Errorf("v1 right ref: %w", err)
		}
	}
	if len(raw) > 0 {
		return nil, fmt.Errorf("v1 node: %d leftover bytes", len(raw))
	}
	return n, nil
}
