package census_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ny4rl4th0t3p/stateward/internal/census"
	"github.com/ny4rl4th0t3p/stateward/istore"
)

// balanceKey builds a bank balance key: 0x02 || len(addr) || addr || denom.
func balanceKey(addr []byte, denom string) []byte {
	k := append([]byte{0x02, byte(len(addr))}, addr...)
	return append(k, denom...)
}

// coinProto encodes a legacy Coin{1: denom, 2: amount} value.
func coinProto(denom, amount string) []byte {
	b := append([]byte{0x0a, byte(len(denom))}, denom...)
	b = append(b, 0x12, byte(len(amount)))
	return append(b, amount...)
}

func addr20(fill byte) []byte {
	a := make([]byte, 20)
	for i := range a {
		a[i] = fill
	}
	return a
}

func TestClassify(t *testing.T) {
	t.Run("modern balance (amount-string)", func(t *testing.T) {
		e := census.Classify(balanceKey(addr20(1), "uatom"), []byte("1000"), 42)
		assert.Equal(t, census.KindBalance, e.Kind)
		assert.Equal(t, "amount-string", e.Shape)
		assert.Equal(t, "uatom", e.Denom)
		assert.Equal(t, "1000", e.Amount)
		assert.EqualValues(t, 42, e.Height)
	})
	t.Run("legacy balance (coin-proto)", func(t *testing.T) {
		e := census.Classify(balanceKey(addr20(2), "uatom"), coinProto("uatom", "500"), 7)
		assert.Equal(t, "coin-proto", e.Shape)
		assert.Equal(t, "500", e.Amount)
	})
	t.Run("coin-proto with mismatched denom is not accepted as legacy", func(t *testing.T) {
		// A proto whose embedded denom != key denom must NOT classify as legacy —
		// guards against arbitrary bytes accidentally parsing as a Coin.
		e := census.Classify(balanceKey(addr20(3), "uatom"), coinProto("ujuno", "500"), 1)
		assert.Equal(t, "raw", e.Shape)
	})
	t.Run("reverse index", func(t *testing.T) {
		e := census.Classify([]byte{0x03, 0x01, 0x02}, []byte{0x00}, 1)
		assert.Equal(t, census.KindReverseIndex, e.Kind)
	})
	t.Run("other (supply/params)", func(t *testing.T) {
		assert.Equal(t, census.KindOther, census.Classify([]byte{0x00, 'u'}, []byte("9"), 1).Kind)
		assert.Equal(t, census.KindOther, census.Classify([]byte{0x05}, nil, 1).Kind)
	})
}

// feed runs a slice of leaves through fresh accumulators split across `workers`
// (round-robin) and merges — mimicking how the parallel walk fans leaves out.
func feed(workers int, leaves []*istore.Node) *census.Report {
	accs := make([]*census.Accumulator, workers)
	for i := range accs {
		accs[i] = census.New(census.Config{})
	}
	for i, n := range leaves {
		_ = accs[i%workers].Leaf(n)
	}
	return census.Merge(accs)
}

func node(key, val []byte, version int64) *istore.Node {
	return &istore.Node{Key: key, Value: val, Version: version}
}

func TestCensusIdentityAndSplit(t *testing.T) {
	// Construct: denom "gone" fully fossil (2 legacy, 0 modern) → all-fossil;
	// denom "mix" partial (1 legacy, 1 modern) → mixed; plus matching reverse
	// index entries only for the MODERN balances (the skipped-migration shape).
	leaves := []*istore.Node{
		// modern balances (indexed)
		node(balanceKey(addr20(1), "mix"), []byte("100"), 30),
		// legacy balances (NOT indexed) — the fossils
		node(balanceKey(addr20(2), "mix"), coinProto("mix", "50"), 10),
		node(balanceKey(addr20(3), "gone"), coinProto("gone", "1"), 8),
		node(balanceKey(addr20(4), "gone"), coinProto("gone", "2"), 12),
		// one reverse-index entry per MODERN balance (here: 1)
		node([]byte{0x03, 0xaa}, []byte{0x00}, 30),
	}

	r := feed(3, leaves) // 3 workers to exercise merge
	assert.EqualValues(t, 4, r.Balances)
	assert.EqualValues(t, 1, r.ReverseIndex)
	assert.EqualValues(t, 3, r.Missing) // 4 balances - 1 index
	assert.EqualValues(t, 3, r.Legacy)  // 3 coin-proto balances
	assert.EqualValues(t, 1, r.Modern)
	assert.EqualValues(t, 3, r.Missing) // and Missing == Legacy:
	assert.True(t, r.IdentityHolds(), "missing (%d) should equal legacy (%d)", r.Missing, r.Legacy)
	assert.EqualValues(t, 8, r.LegacyMinHeight)
	assert.EqualValues(t, 12, r.LegacyMaxHeight)

	allFossil, mixed := r.AllFossilAndMixed(10)
	require.Len(t, allFossil, 1)
	assert.Equal(t, "gone", allFossil[0].Denom)
	assert.EqualValues(t, 2, allFossil[0].Legacy)
	require.Len(t, mixed, 1)
	assert.Equal(t, "mix", mixed[0].Denom)
	assert.EqualValues(t, 2, mixed[0].Total)
	assert.EqualValues(t, 1, mixed[0].Legacy)
}

func TestOnEntryHook(t *testing.T) {
	var seen int
	acc := census.New(census.Config{OnEntry: func(_ census.Entry) error { seen++; return nil }})
	_ = acc.Leaf(node(balanceKey(addr20(1), "uatom"), []byte("1"), 1))
	_ = acc.Leaf(node([]byte{0x03, 0x01}, []byte{0x00}, 1))
	assert.Equal(t, 2, seen, "OnEntry fires once per classified leaf")
}
