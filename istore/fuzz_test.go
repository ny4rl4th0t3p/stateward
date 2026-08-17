package istore_test

import (
	"testing"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

// Fuzz targets for the decoders. These enforce the hostile-input invariant from
// M0: a snapshot is untrusted, so no decode path may panic on malformed bytes —
// it must return an error. Go's fuzzer detects panics automatically, so a target
// need only exercise the code; a returned error is the expected, valid outcome
// for bad input.
//
// On a SUCCESSFUL decode the node/commit-info targets also exercise the result
// the way downstream code would use it (exerciseNode below). That extends the
// invariant from "decode does not panic" to "a node that decoded from odd-but-
// accepted bytes is also safe to use" — catching a panic in field/ref access that
// a decode-and-discard body would miss.
//
// The seed corpus (f.Add) also runs under plain `go test` as regression cases, so
// CI exercises these inputs even without a dedicated fuzzing run. Run a real
// fuzzing session with, e.g.:
//
//	go test -run=x -fuzz=FuzzDecodeV1Node -fuzztime=30s ./istore/

// exerciseNode touches a successfully decoded node the way a walk/consumer would,
// so a panic in using the node (not just in decoding it) also fails the fuzzer.
func exerciseNode(n *istore.Node) {
	_ = n.IsLeaf()
	_ = n.Left.String()
	_ = n.Right.String()
	_ = len(n.Key) + len(n.Value) + len(n.StoredHash)
}

func seedCommitInfo(f *testing.F) {
	// a valid CommitInfo (version, one StoreInfo, a timestamp) + malformed cases
	hash := make([]byte, 32)
	commitID := append(varintField(1, 100), bytesField(2, hash)...)
	storeInfo := append(bytesField(1, []byte("bank")), bytesField(2, commitID)...)
	ci := varintField(1, 100)
	ci = append(ci, bytesField(2, storeInfo)...)
	f.Add(ci)
}

func FuzzDecodeCommitInfo(f *testing.F) {
	seedCommitInfo(f)
	f.Add([]byte(nil))
	f.Add([]byte{0x08})       // dangling varint
	f.Add([]byte{0x12, 0xff}) // length-delimited claiming more than exists
	f.Fuzz(func(_ *testing.T, data []byte) {
		ci, err := istore.DecodeCommitInfo(data)
		if err != nil {
			return
		}
		// Exercise the decoded CommitInfo as a caller would (e.g. looking up a
		// store's committed root), so a bad-but-accepted record can't hide a panic.
		_ = ci.Version
		_ = len(ci.Unknown)
		for i := range ci.StoreInfos {
			si := ci.StoreInfos[i]
			_ = si.Name
			_ = si.CommitID.Version
			_ = len(si.CommitID.Hash)
		}
	})
}

func FuzzDecodeInt64Value(f *testing.F) {
	f.Add(varintField(1, 42))
	f.Add([]byte(nil))
	f.Add([]byte{0x08, 0xff, 0xff})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = istore.DecodeInt64Value(data)
	})
}

func FuzzDecodeLegacyNode(f *testing.F) {
	f.Add(encLegacyLeaf(7, []byte("acct"), []byte("value")))
	f.Add(encLegacyInner(3, 9, 7, []byte("split"), hash32(1), hash32(2)))
	f.Add([]byte(nil))
	f.Add([]byte{0x00})
	f.Fuzz(func(_ *testing.T, data []byte) {
		// The 32-byte hash arg is the DB key; a fixed one is fine — we are fuzzing
		// the value encoding.
		n, err := istore.DecodeLegacyNode(hash32(0xaa), data)
		if err == nil {
			exerciseNode(n)
		}
	})
}

func FuzzDecodeV1Node(f *testing.F) {
	f.Add(encV1LeafVal([]byte("acct"), []byte("100")))
	f.Add(encV1InnerVal(2, 4, []byte("split"), hash32(0x09), 0, 50, 2, 50, 3))
	f.Add([]byte(nil))
	f.Add([]byte{0x00, 0x02})
	f.Fuzz(func(_ *testing.T, data []byte) {
		n, err := istore.DecodeV1Node(50, data)
		if err == nil {
			exerciseNode(n)
		}
	})
}
