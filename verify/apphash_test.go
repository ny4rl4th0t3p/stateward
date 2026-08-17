package verify

// Internal test (package verify) so it can reach the unexported splitPoint and
// merkleRoot helpers alongside the exported AppHash.

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

func ci(stores ...istore.StoreInfo) *istore.CommitInfo {
	return &istore.CommitInfo{Version: 1, StoreInfos: stores}
}

func store(name string, fill byte) istore.StoreInfo {
	h := make([]byte, 32)
	for i := range h {
		h[i] = fill
	}
	return istore.StoreInfo{Name: name, CommitID: istore.CommitID{Version: 1, Hash: h}}
}

func TestAppHashDeterministicAnd32Bytes(t *testing.T) {
	c := ci(store("acc", 1), store("bank", 2), store("wasm", 3))
	h1 := AppHash(c)
	h2 := AppHash(c)
	assert.Equal(t, h1, h2, "AppHash must be deterministic")
	assert.Len(t, h1, 32)
}

func TestAppHashOrderIndependent(t *testing.T) {
	// AppHash sorts stores by name internally, so input order must not matter.
	a := AppHash(ci(store("acc", 1), store("bank", 2), store("wasm", 3)))
	b := AppHash(ci(store("wasm", 3), store("acc", 1), store("bank", 2)))
	assert.Equal(t, a, b)
}

func TestAppHashSensitiveToStoreHash(t *testing.T) {
	base := AppHash(ci(store("acc", 1), store("bank", 2)))
	changed := AppHash(ci(store("acc", 1), store("bank", 0xff))) // one store hash differs
	assert.NotEqual(t, base, changed, "changing any store's hash must change the app hash")
}

func TestAppHashEmpty(t *testing.T) {
	want := sha256.Sum256(nil)
	assert.Equal(t, want[:], AppHash(ci()), "empty store set is sha256(\"\") per the SDK special case")
}

func TestSplitPoint(t *testing.T) {
	// Largest power of two strictly less than n (the RFC-6962 split rule).
	cases := map[int]int{2: 1, 3: 2, 4: 2, 5: 4, 8: 4, 9: 8, 16: 8, 17: 16}
	for n, want := range cases {
		assert.Equalf(t, want, splitPoint(n), "splitPoint(%d)", n)
	}
}

func TestMerkleRootSingleAndPair(t *testing.T) {
	// One leaf: sha256(0x00 || leaf). Two leaves: sha256(0x01 || L || R) where
	// L,R are the single-leaf hashes. This locks the domain-separation prefixes.
	leafA, leafB := []byte("A"), []byte("B")
	hA := sha256.Sum256(append([]byte{0x00}, leafA...))
	require.Equal(t, hA[:], merkleRoot([][]byte{leafA}))

	hB := sha256.Sum256(append([]byte{0x00}, leafB...))
	inner := sha256.Sum256(append(append([]byte{0x01}, hA[:]...), hB[:]...))
	assert.Equal(t, inner[:], merkleRoot([][]byte{leafA, leafB}))
}
