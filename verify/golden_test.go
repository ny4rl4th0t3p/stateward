package verify_test

// TestAppHashGolden is a snapshot-free REGRESSION GUARD for the app-hash
// construction (verify.AppHash), run in CI (no build tag). Each committed fixture
// entry (testdata/apphash_golden.json, ~1 KB) holds two INDEPENDENTLY-sourced real
// values: a chain's raw CommitInfo bytes (the per-store roots, read from the DB at
// key s/<version>) and that height's validator-signed Header.AppHash (from a block
// explorer/LCD, supplied at capture time). The test runs
//
//	AppHash(DecodeCommitInfo(commitinfo_hex)) == app_hash_hex
//
// so it genuinely executes the decoder and the app-hash math against real data —
// it is NOT circular (the two fields come from different sources; the fixture
// stores the SUPPLIED signed hash, never our computed one).
//
// What it uniquely covers: apphash_test.go checks only PROPERTIES of AppHash
// (determinism, order-independence, sensitivity, splitPoint/merkleRoot) — a
// deterministic-but-WRONG construction (dropped the store-hash double-hash, wrong
// RFC-6962 split/sort/length-prefix) passes all of those and fails ONLY here. This
// is therefore the sole CI check that AppHash reproduces a real consensus value.
//
// What it does NOT do: it is not a fresh correctness proof and does not touch the
// IAVL node walk. Correctness was proven once by the integration test recomputing
// AppHash from the live chain; this fixture freezes that proof's inputs+output for
// cheap CI replay. The tree recompute / RootMatch (which needs node data absent
// from the fixture) is covered by the integration test and the synthetic walk tests.
//
// Capture/refresh the fixture with the (build-tagged) integration test, run from
// the module root (so $PWD is the module root):
//
//	STATEWARD_TEST_DB=$(realpath /path/to/node/data/application.db) \
//	STATEWARD_TEST_APPHASH=<header app hash hex> \
//	STATEWARD_WRITE_GOLDEN=$PWD/verify/testdata/apphash_golden.json \
//	go test -tags integration -run Integration ./verify/
//
// (STATEWARD_WRITE_GOLDEN is an absolute path built with $PWD rather than
// realpath, since the file may not exist yet on the first capture.)
// Then commit testdata/apphash_golden.json.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ny4rl4th0t3p/stateward/istore"
	"github.com/ny4rl4th0t3p/stateward/verify"
)

// goldenEntry is one committed real-chain app-hash fixture. Shared with the
// integration test's capture code (defined here, in the untagged file, so it is
// available in both the CI build and the integration build).
type goldenEntry struct {
	Name          string `json:"name"`
	Height        int64  `json:"height"`
	CommitInfoHex string `json:"commitinfo_hex"`
	AppHashHex    string `json:"app_hash_hex"` // Header.AppHash of Height+1
}

func TestAppHashGolden(t *testing.T) {
	b, err := os.ReadFile("testdata/apphash_golden.json")
	if os.IsNotExist(err) {
		t.Skip("no testdata/apphash_golden.json — capture one with the integration test (see file comment)")
	}
	require.NoError(t, err)

	var entries []goldenEntry
	require.NoError(t, json.Unmarshal(b, &entries))
	require.NotEmpty(t, entries, "golden fixture is empty")

	for _, e := range entries {
		t.Run(e.Name, func(t *testing.T) {
			ciBytes, err := hex.DecodeString(e.CommitInfoHex)
			require.NoError(t, err)
			ci, err := istore.DecodeCommitInfo(ciBytes)
			require.NoError(t, err)
			want, err := hex.DecodeString(e.AppHashHex)
			require.NoError(t, err)
			assert.Equal(t, want, verify.AppHash(ci),
				"recomputed app hash must equal the real validator-signed value for %s@%d", e.Name, e.Height)
		})
	}
}
