// Command stateward reads a Cosmos SDK application.db snapshot offline and
// verifies it: it recomputes the store roots and app hash and checks them against
// the snapshot's own CommitInfo — and, with --expect-app-hash, against a
// validator-signed block header. It is the CLI over the stateward library
// (packages istore + verify); ALL printing, flag parsing, exit-code policy and
// file I/O live here, so the library packages stay import-clean.
//
// Subcommands:
//
//	verify   Recompute a store's IAVL root and check it against CommitInfo (and,
//	         with --expect-app-hash, against a signed block header).
//	census   Verify the bank store and report its balance / reverse-index /
//	         value-encoding census (per-denom holder counts, encoding split, and
//	         reverse-index completeness).
//	raw      Emit the verified (key,value) entries of a store (optionally a key
//	         prefix) — the anchored raw slice that makes downstream decoded
//	         outputs auditable at the input boundary.
//
// Exit codes are the tri-state contract used throughout stateward:
//
//	0  verified / anchored / pass
//	1  FAIL  — data does not match its commitments (hash/root or app-hash mismatch)
//	2  ERROR — operational failure (bad flags, unreadable DB, decode error, …)
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

const (
	exitOK    = 0
	exitFail  = 1
	exitError = 2
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(exitError)
	}
	switch os.Args[1] {
	case "verify":
		os.Exit(runVerify(os.Args[2:]))
	case "census":
		os.Exit(runCensus(os.Args[2:]))
	case "raw":
		os.Exit(runRaw(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
		os.Exit(exitOK)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
		os.Exit(exitError)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `stateward — offline, verified reading of Cosmos SDK application.db snapshots

usage:
  stateward verify  --home <dir> [--store bank] [--expect-app-hash <hex|base64>]
  stateward census  --home <dir> [--denom <ibc/...>] [--cache-dir <dir>] [--check-supply]
  stateward raw     --home <dir> --store <name> [--prefix <hex>] [--with-version]

common flags:
  --db <dir>            path to application.db (or use --home)
  --home <dir>          node home; uses <home>/data/application.db
  --version <V>         commit version to read (default: latest)
  --workers <N>         concurrent verify workers (default: NumCPU)
  --max-open-files <N>  cap open table-file descriptors (0 = adaptive); lower on shared/network FS
  --expect-app-hash <h> verify the app hash against a block header value (hex or base64)

exit codes: 0 verified · 1 FAIL (mismatch) · 2 ERROR
`)
}

// dief prints an ERROR-tier message to stderr and exits 2. Used for operational
// failures (bad input, unreadable DB) — never for a verification verdict.
func dief(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(exitError)
}

// openKV resolves the DB path from --db/--home and opens it read-only, or dies.
// Returns the KV, the detected backend, and the resolved path (for reporting).
func openKV(db, home string, maxOpenFiles int) (istore.KV, istore.Backend, string) {
	path, err := istore.ResolveDBPath(db, home)
	if err != nil {
		dief("%v", err)
	}
	kv, backend, err := istore.OpenWith(path, istore.OpenOptions{MaxOpenFiles: maxOpenFiles})
	if err != nil {
		dief("%v", err)
	}
	return kv, backend, path
}

// parseHash accepts a hash as hex or standard base64 (Cosmos LCDs serve
// Header.AppHash as base64; block explorers and our own output use hex).
func parseHash(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// headerSeal prints the recomputed app hash and, when expect is non-empty,
// compares it to the value the USER supplied via --expect-app-hash (stateward
// does not fetch anything — expect is whatever the caller passed, ideally the
// Header.AppHash of block commitVersion+1 from a source they trust). Returns
// true on a mismatch. Both hashes are labeled unambiguously, so it is always
// clear which is the recomputed value and which is the supplied one (the latter
// shown in hex even if supplied as base64).
func headerSeal(appHash []byte, commitVersion int64, expect string) (mismatch bool) {
	fmt.Printf("recomputed app hash:  %x\n", appHash)
	fmt.Printf("  (compare against Header.AppHash of block %d — /cosmos/base/tendermint/v1beta1/blocks/%d)\n",
		commitVersion+1, commitVersion+1)
	if expect == "" {
		return false
	}
	want, err := parseHash(expect)
	if err != nil {
		dief("--expect-app-hash: %v", err)
	}
	fmt.Printf("you supplied:         %x\n", want)
	if hexEqual(want, appHash) {
		fmt.Println("  HEADER MATCH — this snapshot IS the committed state whose app hash you supplied " +
			"(validator-signed, if that value came from a signed header)")
		return false
	}
	fmt.Println("  HEADER MISMATCH — the recomputed hash differs from the one you supplied; this snapshot is NOT that state")
	return true
}

func hexEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
