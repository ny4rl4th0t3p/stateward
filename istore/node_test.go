package istore_test

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

// Test-only node encoders mirroring the decoders in node.go.
func sv(b []byte, v int64) []byte { return binary.AppendVarint(b, v) }
func lb(b, p []byte) []byte {
	b = binary.AppendUvarint(b, uint64(len(p)))
	return append(b, p...)
}

func encLegacyLeaf(version int64, key, val []byte) []byte {
	b := sv(nil, 0) // height
	b = sv(b, 1)    // size
	b = sv(b, version)
	b = lb(b, key)
	return lb(b, val)
}

func encLegacyInner(height int8, size, version int64, key, lh, rh []byte) []byte {
	b := sv(nil, int64(height))
	b = sv(b, size)
	b = sv(b, version)
	b = lb(b, key)
	b = lb(b, lh)
	return lb(b, rh)
}

func encV1LeafVal(key, val []byte) []byte {
	b := sv(nil, 0)
	b = sv(b, 1)
	b = lb(b, key)
	return lb(b, val)
}

func encV1InnerVal(height int8, size int64, key, hash []byte, mode int64, refs ...int64) []byte {
	b := sv(nil, int64(height))
	b = sv(b, size)
	b = lb(b, key)
	b = lb(b, hash)
	b = sv(b, mode)
	for _, r := range refs {
		b = sv(b, r)
	}
	return b
}

func hash32(fill byte) []byte {
	h := make([]byte, 32)
	for i := range h {
		h[i] = fill
	}
	return h
}

func TestDecodeLegacyNode(t *testing.T) {
	t.Run("leaf", func(t *testing.T) {
		key, val := []byte("acct"), []byte("value")
		n, err := istore.DecodeLegacyNode(hash32(0xaa), encLegacyLeaf(7, key, val))
		require.NoError(t, err)
		assert.True(t, n.IsLeaf())
		assert.EqualValues(t, 7, n.Version)
		assert.Equal(t, key, n.Key)
		assert.Equal(t, val, n.Value)
		assert.Equal(t, hash32(0xaa), n.StoredHash) // legacy: the key IS the hash
	})
	t.Run("inner", func(t *testing.T) {
		lh, rh := hash32(0x01), hash32(0x02)
		n, err := istore.DecodeLegacyNode(hash32(0xbb), encLegacyInner(3, 9, 7, []byte("split"), lh, rh))
		require.NoError(t, err)
		assert.False(t, n.IsLeaf())
		assert.EqualValues(t, 3, n.Height)
		assert.EqualValues(t, 9, n.Size)
		assert.Equal(t, istore.RefLegacyHash, n.Left.Kind)
		assert.Equal(t, lh, n.Left.Hash)
		assert.Equal(t, rh, n.Right.Hash)
	})
	t.Run("inner with non-32 child hash errors", func(t *testing.T) {
		_, err := istore.DecodeLegacyNode(hash32(0xcc), encLegacyInner(1, 2, 1, []byte("k"), []byte("short"), hash32(1)))
		require.Error(t, err)
	})
}

func TestDecodeV1Node(t *testing.T) {
	t.Run("leaf has no stored hash", func(t *testing.T) {
		n, err := istore.DecodeV1Node(50, encV1LeafVal([]byte("acct"), []byte("100")))
		require.NoError(t, err)
		assert.True(t, n.IsLeaf())
		assert.EqualValues(t, 50, n.Version) // from the nodeKey, not the value
		assert.Empty(t, n.StoredHash)        // v1 leaves persist no hash
		assert.Equal(t, []byte("100"), n.Value)
	})
	t.Run("inner with v1 children", func(t *testing.T) {
		// mode 0: both children are (version, nonce) refs
		n, err := istore.DecodeV1Node(50, encV1InnerVal(2, 4, []byte("split"), hash32(0x09), 0, 50, 2, 50, 3))
		require.NoError(t, err)
		assert.Equal(t, hash32(0x09), n.StoredHash)
		assert.Equal(t, istore.RefNodeKey, n.Left.Kind)
		assert.EqualValues(t, 2, n.Left.Nonce)
		assert.EqualValues(t, 3, n.Right.Nonce)
	})
	t.Run("hybrid edge: left child is a legacy hash", func(t *testing.T) {
		// mode bit 0 set → left ref is a raw 32-byte legacy hash; right is v1.
		b := sv(nil, 2)
		b = sv(b, 4)
		b = lb(b, []byte("split"))
		b = lb(b, hash32(0x09)) // this node's hash
		b = sv(b, 1)            // mode: left legacy
		b = lb(b, hash32(0x77)) // left legacy hash (bytes)
		b = sv(b, 50)           // right version
		b = sv(b, 3)            // right nonce
		n, err := istore.DecodeV1Node(50, b)
		require.NoError(t, err)
		assert.Equal(t, istore.RefLegacyHash, n.Left.Kind)
		assert.Equal(t, hash32(0x77), n.Left.Hash)
		assert.Equal(t, istore.RefNodeKey, n.Right.Kind)
	})
	t.Run("mode out of range errors", func(t *testing.T) {
		_, err := istore.DecodeV1Node(1, encV1InnerVal(1, 2, []byte("k"), hash32(1), 4, 1, 2, 1, 3))
		require.Error(t, err)
	})
}

// TestDecodersNeverPanic is the hostile-input invariant: no decode path may
// panic on malformed/truncated bytes — it must return an error. Feeds a range
// of garbage to every decoder and asserts NotPanics.
func TestDecodersNeverPanic(t *testing.T) {
	bad := [][]byte{
		nil,
		{},
		{0x00},
		{0xff, 0xff, 0xff},
		{0x08},                                // dangling varint tag
		{0x02, 0x01},                          // looks like a length prefix with no body
		make([]byte, 3),                       // zeros
		append([]byte{0x0a}, hash32(0x01)...), // partial
	}
	for _, b := range bad {
		assert.NotPanics(t, func() { _, _ = istore.DecodeLegacyNode(hash32(0), b) })
		assert.NotPanics(t, func() { _, _ = istore.DecodeV1Node(1, b) })
		assert.NotPanics(t, func() { _, _ = istore.DecodeCommitInfo(b) })
		assert.NotPanics(t, func() { _, _ = istore.DecodeInt64Value(b) })
	}
}
