package verify_test

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ny4rl4th0t3p/stateward/internal/memkv"
	"github.com/ny4rl4th0t3p/stateward/istore"
	"github.com/ny4rl4th0t3p/stateward/verify"
)

// These tests build tiny IAVL v1 trees in an in-memory KV using test-only
// encoders (istore only decodes; encoding is a test concern), with each node's
// stored hash produced by the real verify.ComputeHash — so the tree is
// self-consistent with the hashing rules and the walk should verify it as
// ANCHORED. That exercises the traversal, mismatch detection, the leaf visitor,
// and the parallel==sequential property. Consensus-correctness of the hashing
// itself is covered separately (AppHash golden/property tests, plus the
// real-mainnet HEADER MATCH runs).

// --- test-only encoders (mirror istore's decoders) ---

func appendSVarint(b []byte, v int64) []byte { return binary.AppendVarint(b, v) }

func appendLenBytes(b, p []byte) []byte {
	b = binary.AppendUvarint(b, uint64(len(p)))
	return append(b, p...)
}

// encV1Leaf encodes a v1 leaf value: svarint height(0), svarint size(1),
// bytes key, bytes value. (No stored hash — v1 leaves carry none.)
func encV1Leaf(key, val []byte) []byte {
	b := appendSVarint(nil, 0)
	b = appendSVarint(b, 1)
	b = appendLenBytes(b, key)
	b = appendLenBytes(b, val)
	return b
}

// encV1Inner encodes a v1 inner value with both children referenced by
// (version, nonce): svarint height, size, bytes key, bytes hash(32),
// svarint mode(0), then version+nonce for left and right.
func encV1Inner(height int8, size int64, key, hash []byte, lv int64, ln int32, rv int64, rn int32) []byte {
	b := appendSVarint(nil, int64(height))
	b = appendSVarint(b, size)
	b = appendLenBytes(b, key)
	b = appendLenBytes(b, hash)
	b = appendSVarint(b, 0) // mode 0: both children are v1 (version,nonce) refs
	b = appendSVarint(b, lv)
	b = appendSVarint(b, int64(ln))
	b = appendSVarint(b, rv)
	b = appendSVarint(b, int64(rn))
	return b
}

// encInt64Value encodes gogoproto Int64Value{1: value} (stored at s/latest):
// tag for field 1 wire 0 (0x08), then the value as a plain uvarint.
func encInt64Value(v int64) []byte {
	return binary.AppendUvarint([]byte{0x08}, uint64(v))
}

// encCommitInfo encodes a CommitInfo with a single store's (name, rootHash).
func encCommitInfo(version int64, store string, rootHash []byte) []byte {
	// CommitID{1: version, 2: hash}
	cid := binary.AppendUvarint([]byte{0x08}, uint64(version))
	cid = append(cid, 0x12)
	cid = binary.AppendUvarint(cid, uint64(len(rootHash)))
	cid = append(cid, rootHash...)
	// StoreInfo{1: name, 2: CommitID}
	si := append([]byte{0x0a}, byte(len(store)))
	si = append(si, store...)
	si = append(si, 0x12)
	si = binary.AppendUvarint(si, uint64(len(cid)))
	si = append(si, cid...)
	// CommitInfo{1: version, 2: StoreInfo}
	ci := binary.AppendUvarint([]byte{0x08}, uint64(version))
	ci = append(ci, 0x12)
	ci = binary.AppendUvarint(ci, uint64(len(si)))
	ci = append(ci, si...)
	return ci
}

func v1Key(store string, v int64, nonce int32) []byte {
	k := append([]byte(nil), istore.StorePrefix(store)...)
	k = append(k, 's')
	return append(k, istore.NodeKeyV1(v, nonce)...)
}

type leaf struct{ key, val []byte }

// buildV1Tree manufactures a balanced v1 tree over the given leaves (which must
// be sorted by key), writes it plus CommitInfo and s/latest into a fresh memkv,
// and returns the KV and the root hash. The root is stored at nonce 1 (where
// FindRoot looks); other nodes get nonces from 2 upward.
func buildV1Tree(store string, version int64, leaves []leaf) (*memkv.KV, []byte) {
	kv := memkv.New()
	var nonce int32 = 1 // pre-incremented for non-root nodes → first is 2

	if len(leaves) == 1 {
		kv.Put(v1Key(store, version, 1), encV1Leaf(leaves[0].key, leaves[0].val))
		n := &istore.Node{Height: 0, Size: 1, Version: version, Key: leaves[0].key, Value: leaves[0].val}
		root := verify.ComputeHash(n, nil, nil)
		kv.Put([]byte("s/latest"), encInt64Value(version))
		kv.Put([]byte(sfmt(version)), encCommitInfo(version, store, root))
		return kv, root
	}

	mid := len(leaves) / 2
	lref, lh, lht, lsz := buildV1Sub(kv, store, version, &nonce, leaves[:mid])
	rref, rh, rht, rsz := buildV1Sub(kv, store, version, &nonce, leaves[mid:])
	height := int8(1 + maxInt(int(lht), int(rht)))
	size := lsz + rsz
	key := leaves[mid].key // AVL split key = smallest key of the right subtree
	n := &istore.Node{Height: height, Size: size, Version: version, Key: key, Left: lref, Right: rref}
	root := verify.ComputeHash(n, lh, rh)
	kv.Put(v1Key(store, version, 1), encV1Inner(height, size, key, root, lref.Version, lref.Nonce, rref.Version, rref.Nonce))
	kv.Put([]byte("s/latest"), encInt64Value(version))
	kv.Put([]byte(sfmt(version)), encCommitInfo(version, store, root))
	return kv, root
}

// buildV1Sub builds a subtree (non-root), assigning nonces from the counter, and
// returns a reference to its root node plus that node's hash/height/size.
func buildV1Sub(kv *memkv.KV, store string, version int64, nonce *int32, leaves []leaf) (istore.NodeRef, []byte, int8, int64) {
	if len(leaves) == 1 {
		*nonce++
		nn := *nonce
		kv.Put(v1Key(store, version, nn), encV1Leaf(leaves[0].key, leaves[0].val))
		n := &istore.Node{Height: 0, Size: 1, Version: version, Key: leaves[0].key, Value: leaves[0].val}
		return istore.NodeRef{Kind: istore.RefNodeKey, Version: version, Nonce: nn}, verify.ComputeHash(n, nil, nil), 0, 1
	}
	mid := len(leaves) / 2
	lref, lh, lht, lsz := buildV1Sub(kv, store, version, nonce, leaves[:mid])
	rref, rh, rht, rsz := buildV1Sub(kv, store, version, nonce, leaves[mid:])
	height := int8(1 + maxInt(int(lht), int(rht)))
	size := lsz + rsz
	key := leaves[mid].key
	n := &istore.Node{Height: height, Size: size, Version: version, Key: key, Left: lref, Right: rref}
	h := verify.ComputeHash(n, lh, rh)
	*nonce++
	nn := *nonce
	kv.Put(v1Key(store, version, nn), encV1Inner(height, size, key, h, lref.Version, lref.Nonce, rref.Version, rref.Nonce))
	return istore.NodeRef{Kind: istore.RefNodeKey, Version: version, Nonce: nn}, h, height, size
}

func sfmt(v int64) string { return "s/" + strconv.FormatInt(v, 10) }

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func sampleLeaves(n int) []leaf {
	ls := make([]leaf, n)
	for i := range n {
		// keys ascending, zero-padded so byte order == numeric order
		k := []byte(pad(i))
		ls[i] = leaf{key: k, val: []byte("val-" + pad(i))}
	}
	return ls
}

func pad(i int) string {
	return fmt.Sprintf("k%04d", i) // zero-padded so byte order == numeric order
}

// --- tests ---

func TestVerifyStoreAnchored(t *testing.T) {
	const store, version = "bank", int64(100)
	kv, root := buildV1Tree(store, version, sampleLeaves(8))

	res, err := verify.VerifyStore(kv, store, version, nil, verify.Options{})
	require.NoError(t, err)
	assert.True(t, res.RootMatch, "recomputed root should equal committed root")
	assert.Equal(t, root, res.RecomputedRoot)
	assert.Equal(t, root, res.CommittedRoot)
	assert.EqualValues(t, 8, res.Stats.Leaves)
}

func TestVerifyStoreMismatch(t *testing.T) {
	const store, version = "bank", int64(100)
	kv, _ := buildV1Tree(store, version, sampleLeaves(4))

	// Corrupt one leaf's value without updating its parent's stored hash: the
	// recomputed parent hash then diverges from the stored one → MismatchError.
	// (A v1 leaf has no stored hash, so the mismatch surfaces at the parent.)
	kv.Put(v1Key(store, version, 2), encV1Leaf([]byte("k0000"), []byte("TAMPERED")))

	_, err := verify.VerifyStore(kv, store, version, nil, verify.Options{})
	require.Error(t, err)
	var mm *verify.MismatchError
	require.ErrorAs(t, err, &mm, "a corrupted value must produce a MismatchError (FAIL), not a generic error")
	assert.Equal(t, store, mm.Store)
}

func TestParallelMatchesSequential(t *testing.T) {
	const store, version = "bank", int64(100)
	kv, root := buildV1Tree(store, version, sampleLeaves(16))

	// Collect the leaf key set under each mode; they must be identical, and both
	// must reproduce the same root. Workers>1 exercises the frontier split + fold.
	collect := func(workers int) ([]byte, []string) {
		var mu = &sync.Mutex{}
		var keys []string
		vf := func(int) verify.LeafFunc {
			return func(n *istore.Node) error {
				mu.Lock()
				keys = append(keys, string(n.Key))
				mu.Unlock()
				return nil
			}
		}
		res, err := verify.VerifyStore(kv, store, version, vf, verify.Options{Workers: workers})
		require.NoError(t, err)
		sort.Strings(keys)
		return res.RecomputedRoot, keys
	}
	seqRoot, seqKeys := collect(1)
	parRoot, parKeys := collect(4)

	assert.Equal(t, root, seqRoot)
	assert.Equal(t, seqRoot, parRoot, "parallel root must equal sequential root")
	assert.Equal(t, seqKeys, parKeys, "parallel must visit exactly the same leaves")
	assert.Len(t, seqKeys, 16)
}

func TestLeafOrderSequential(t *testing.T) {
	const store, version = "bank", int64(100)
	kv, _ := buildV1Tree(store, version, sampleLeaves(8))

	var keys []string
	vf := verify.SingleVisitor(func(n *istore.Node) error {
		keys = append(keys, string(n.Key))
		return nil
	})
	_, err := verify.VerifyStore(kv, store, version, vf, verify.Options{Workers: 1})
	require.NoError(t, err)
	assert.True(t, sort.StringsAreSorted(keys), "sequential walk must deliver leaves in ascending key order")
	assert.Len(t, keys, 8)
}

func TestEmptyStore(t *testing.T) {
	const store, version = "bank", int64(100)
	kv := memkv.New()
	kv.Put(v1Key(store, version, 1), nil) // empty v1 root value == empty tree
	kv.Put([]byte("s/latest"), encInt64Value(version))
	kv.Put([]byte(sfmt(version)), encCommitInfo(version, store, nil)) // empty committed hash

	res, err := verify.VerifyStore(kv, store, version, nil, verify.Options{})
	require.NoError(t, err)
	assert.True(t, res.RootMatch, "empty store with empty committed hash should match")
	assert.Nil(t, res.RecomputedRoot)
}
