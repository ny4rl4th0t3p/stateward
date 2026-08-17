package istore_test

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

// tag builds a protobuf field tag byte(s) for field number f and wire type w.
func tag(f, w int) []byte { return binary.AppendUvarint(nil, uint64(f<<3|w)) }

func varintField(f int, v uint64) []byte { return binary.AppendUvarint(tag(f, 0), v) }

func bytesField(f int, p []byte) []byte {
	b := tag(f, 2)
	b = binary.AppendUvarint(b, uint64(len(p)))
	return append(b, p...)
}

func TestDecodeInt64Value(t *testing.T) {
	// Int64Value{1: 32417377}
	b := varintField(1, 32417377)
	v, err := istore.DecodeInt64Value(b)
	require.NoError(t, err)
	assert.EqualValues(t, 32417377, v)
}

func TestDecodeCommitInfo(t *testing.T) {
	// Build CommitInfo{1: version, 2: StoreInfo{1: name, 2: CommitID{1: v, 2: hash}}, 3: timestamp}
	hashA := make([]byte, 32)
	hashA[0] = 0xab
	commitID := append(varintField(1, 100), bytesField(2, hashA)...)
	storeInfo := append(bytesField(1, []byte("bank")), bytesField(2, commitID)...)
	ci := varintField(1, 100)
	ci = append(ci, bytesField(2, storeInfo)...)
	// field 3: a google.protobuf.Timestamp sub-message (present in all eras) —
	// must be captured as unknown, not break decoding.
	ci = append(ci, bytesField(3, varintField(1, 1700000000))...)

	got, err := istore.DecodeCommitInfo(ci)
	require.NoError(t, err)
	assert.EqualValues(t, 100, got.Version)
	require.Len(t, got.StoreInfos, 1)
	assert.Equal(t, "bank", got.StoreInfos[0].Name)
	assert.EqualValues(t, 100, got.StoreInfos[0].CommitID.Version)
	assert.Equal(t, hashA, got.StoreInfos[0].CommitID.Hash)
	assert.NotEmpty(t, got.Unknown, "the timestamp field should be recorded as unknown, not dropped silently")
}

func TestDecodeCommitInfoMultipleStores(t *testing.T) {
	mk := func(name string, fill byte) []byte {
		h := make([]byte, 32)
		h[0] = fill
		cid := append(varintField(1, 5), bytesField(2, h)...)
		return append(bytesField(1, []byte(name)), bytesField(2, cid)...)
	}
	ci := varintField(1, 5)
	ci = append(ci, bytesField(2, mk("acc", 0x01))...)
	ci = append(ci, bytesField(2, mk("bank", 0x02))...)
	ci = append(ci, bytesField(2, mk("wasm", 0x03))...)

	got, err := istore.DecodeCommitInfo(ci)
	require.NoError(t, err)
	require.Len(t, got.StoreInfos, 3)
	names := []string{got.StoreInfos[0].Name, got.StoreInfos[1].Name, got.StoreInfos[2].Name}
	assert.Equal(t, []string{"acc", "bank", "wasm"}, names) // preserved in wire order
}
