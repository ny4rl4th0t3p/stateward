//go:build integration

// This file is compiled ONLY under `-tags integration`, so the normal
// `go test ./...` never builds or runs it (no skip-line noise, no accidental
// runs against a multi-GB store). Run it explicitly against a real snapshot:
//
//	STATEWARD_TEST_DB=$(realpath /path/to/node/data/application.db) \
//	STATEWARD_TEST_APPHASH=<Header.AppHash of block storeVersion+1, hex> \
//	go test -tags integration -run Integration ./verify/
//
// IMPORTANT: STATEWARD_TEST_DB must be an ABSOLUTE path — `go test` runs each
// package's tests with the working directory set to that package's directory
// (here verify/), so a relative path will not resolve as you expect.
// `realpath`/`$PWD` make it absolute.
//
// The app hash to compare against is Header.AppHash of block storeVersion+1
// (the consensus off-by-one): state committed at version V lands in block V+1.

package verify_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ny4rl4th0t3p/stateward/istore"
	"github.com/ny4rl4th0t3p/stateward/verify"
)

// TestIntegrationRealChain verifies a real on-disk store end to end and (when
// STATEWARD_TEST_APPHASH is given) checks the recomputed app hash against a known
// validator-signed value — the strongest regression test, using real consensus
// data. Skips (rather than fails) if STATEWARD_TEST_DB is unset so that a bare
// `-tags integration` run is still harmless.
func TestIntegrationRealChain(t *testing.T) {
	dir := os.Getenv("STATEWARD_TEST_DB")
	if dir == "" {
		t.Skip("set STATEWARD_TEST_DB to an ABSOLUTE application.db path to run")
	}
	store := os.Getenv("STATEWARD_TEST_STORE")
	if store == "" {
		store = "bank"
	}

	kv, backend, err := istore.Open(dir)
	require.NoError(t, err)
	defer kv.Close()
	t.Logf("opened %s (%s)", dir, backend)

	res, err := verify.VerifyStore(kv, store, 0, nil, verify.Options{Workers: runtime.NumCPU()})
	require.NoError(t, err)
	assert.True(t, res.RootMatch, "recomputed store root must match CommitInfo")
	t.Logf("store %s @ %d: %d leaves, recomputed root %x", store, res.CommitVersion, res.Stats.Leaves, res.RecomputedRoot)

	appHashHex := os.Getenv("STATEWARD_TEST_APPHASH")
	if appHashHex != "" {
		wb, err := hex.DecodeString(appHashHex)
		require.NoError(t, err)
		assert.Equal(t, wb, res.AppHash, "recomputed app hash must equal the supplied header value")
	}

	// Optional: capture a tiny committed golden for CI (the raw CommitInfo bytes
	// + the real header app hash), so CI can regression-check the app-hash
	// construction against real consensus data without any snapshot.
	if gf := os.Getenv("STATEWARD_WRITE_GOLDEN"); gf != "" {
		require.NotEmpty(t, appHashHex, "STATEWARD_WRITE_GOLDEN requires STATEWARD_TEST_APPHASH (the real header value)")
		raw, err := kv.Get([]byte(fmt.Sprintf("s/%d", res.CommitVersion)))
		require.NoError(t, err)
		require.NotNil(t, raw, "no CommitInfo at s/%d", res.CommitVersion)
		writeGolden(t, gf, goldenEntry{
			Name:          filepath.Base(filepath.Dir(filepath.Dir(dir))), // <chain>-home/data/application.db → <chain>-home
			Height:        res.CommitVersion,
			CommitInfoHex: hex.EncodeToString(raw),
			AppHashHex:    appHashHex,
		})
		t.Logf("wrote golden entry to %s", gf)
	}
}

// writeGolden upserts an entry (keyed by Name) into the golden JSON file,
// creating it if absent. Only used by the capture path above.
func writeGolden(t *testing.T, path string, e goldenEntry) {
	t.Helper()
	var entries []goldenEntry
	if b, err := os.ReadFile(path); err == nil {
		require.NoError(t, json.Unmarshal(b, &entries))
	}
	replaced := false
	for i := range entries {
		if entries[i].Name == e.Name {
			entries[i] = e
			replaced = true
			break
		}
	}
	if !replaced {
		entries = append(entries, e)
	}
	b, err := json.MarshalIndent(entries, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, append(b, '\n'), 0o644))
}
