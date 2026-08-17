// Package verify is stateward's trust primitive: it recomputes IAVL hashes from
// the raw bytes the reader (package istore) returns and checks them against what
// the chain committed. Nothing here is trusted from the database; everything is
// recomputed and compared.
//
// This package is designed to be IMPORTED, not just driven by stateward's CLI.
// The closed extractors (and third-party tools) sit on top of it: they ride the
// verified tree walk to obtain leaves whose hashes have been recomputed and
// checked against the store's committed root — and, when the caller supplies a
// signed header that matches the recomputed app hash, that root is provably the
// state the validators committed. Accordingly, this package returns data and
// verdicts and never prints, logs to a fixed sink, or calls os.Exit — all
// such policy lives in the caller (cmd/).
//
// Two levels of verification live here:
//
//   - Per-store: recompute every IAVL node hash of a store's tree bottom-up,
//     compare each against the stored hash, and compare the recomputed store
//     root against the store's CommitInfo entry. (walk.go)
//   - Whole-app: recompute the app hash from the CommitInfo (the Merkle root
//     over all stores' hashes) so it can be checked against a block header's
//     AppHash — proving the snapshot IS the chain's committed state at a height,
//     by the validators' signature. (this file)
package verify

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"sort"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

// AppHash recomputes the Cosmos SDK multistore app hash from a CommitInfo. When
// this equals a block's Header.AppHash (remembering the off-by-one: state at
// version V is committed in the header of block V+1), the snapshot's state at V
// is exactly what the validator set signed — the strongest provenance stateward
// can offer, independent of who served the snapshot.
//
// The construction mirrors cosmossdk.io/store (store/types/commit_info.go Hash →
// internal/maps ProofsFromMap → internal/tree HashFromByteSlices), verified byte
// for byte against real headers (Cosmos Hub, Juno) on multiple public LCDs:
//
//  1. Build a map: store name → store hash (the CommitID.Hash from CommitInfo).
//  2. Each map entry becomes a leaf whose VALUE is HASHED: leafValue =
//     sha256(storeHash). (This is the easy-to-miss double hash — the store hash
//     is itself hashed before going into the tree.)
//  3. Sort entries by key (store name); names are unique.
//  4. Encode each (key, hashedValue) pair as:
//     uvarint(len(key)) ‖ key ‖ uvarint(len(hashedValue)) ‖ hashedValue
//  5. Merkle-hash the encoded pairs with CometBFT's RFC-6962 simple tree
//     (leaf = sha256(0x00 ‖ bytes), inner = sha256(0x01 ‖ L ‖ R)).
//
// The empty-store-set case returns sha256("") to match the SDK's special-case.
func AppHash(ci *istore.CommitInfo) []byte {
	if len(ci.StoreInfos) == 0 {
		h := sha256.Sum256(nil)
		return h[:]
	}

	type pair struct{ key, hashedValue []byte }
	pairs := make([]pair, 0, len(ci.StoreInfos))
	for _, si := range ci.StoreInfos {
		// step 2: the store's root hash is itself hashed to form the leaf value.
		vh := sha256.Sum256(si.CommitID.Hash)
		pairs = append(pairs, pair{key: []byte(si.Name), hashedValue: vh[:]})
	}

	// step 3: sort by store name.
	sort.Slice(pairs, func(i, j int) bool {
		return string(pairs[i].key) < string(pairs[j].key)
	})

	// step 4: length-prefix and concatenate each pair into one leaf byte slice.
	leaves := make([][]byte, len(pairs))
	for i, p := range pairs {
		buf := make([]byte, 0, 2+len(p.key)+2+len(p.hashedValue))
		buf = binary.AppendUvarint(buf, uint64(len(p.key)))
		buf = append(buf, p.key...)
		buf = binary.AppendUvarint(buf, uint64(len(p.hashedValue)))
		buf = append(buf, p.hashedValue...)
		leaves[i] = buf
	}

	// step 5: RFC-6962 Merkle root over the encoded pairs.
	return merkleRoot(leaves)
}

// merkleRoot computes the CometBFT/RFC-6962 "simple Merkle" root of a list of
// byte slices. Domain separation prefixes distinguish leaves from inner nodes
// (preventing second-preimage attacks): a leaf hashes 0x00‖bytes, an inner node
// hashes 0x01‖left‖right. The tree is split at the largest power of two strictly
// less than the item count (see splitPoint), which is the RFC-6962 shape.
func merkleRoot(items [][]byte) []byte {
	switch len(items) {
	case 0:
		h := sha256.Sum256(nil)
		return h[:]
	case 1:
		h := sha256.Sum256(append([]byte{0x00}, items[0]...))
		return h[:]
	default:
		k := splitPoint(len(items))
		left := merkleRoot(items[:k])
		right := merkleRoot(items[k:])
		b := make([]byte, 0, 1+len(left)+len(right))
		b = append(b, 0x01)
		b = append(b, left...)
		b = append(b, right...)
		h := sha256.Sum256(b)
		return h[:]
	}
}

// splitPoint returns the largest power of two strictly less than n (n >= 2).
// e.g. 5 → 4, 8 → 4, 9 → 8. This is the RFC-6962 split rule; it makes the tree
// left-full, which is what CometBFT's HashFromByteSlices produces.
func splitPoint(n int) int {
	k := 1 << (bits.Len(uint(n)) - 1) // highest power of two <= n
	if k == n {
		k >>= 1 // strictly less than n
	}
	return k
}
