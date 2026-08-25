package main

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"

	"github.com/ny4rl4th0t3p/stateward/istore"
	"github.com/ny4rl4th0t3p/stateward/verify"
)

// rawConfig holds the parsed flags for `stateward raw`.
type rawConfig struct {
	db, home, store string
	prefix          []byte
	version         int64
	workers         int
	expect          string
	quiet           bool
	maxOpenFiles    int
	withVersion     bool
}

func parseRawArgs(args []string) rawConfig {
	fs := flag.NewFlagSet("raw", flag.ExitOnError)
	db := fs.String("db", "", "path to application.db directory")
	home := fs.String("home", "", "node home; uses <home>/data/application.db")
	store := fs.String("store", "", "store name (required)")
	prefixHex := fs.String("prefix", "", "only emit leaf keys with this hex prefix (default: all)")
	version := fs.Int64("version", 0, "commit version (default: latest)")
	workers := fs.Int("workers", runtime.NumCPU(), "concurrent verify workers")
	maxOpen := fs.Int("max-open-files", 0, "cap open table-file descriptors (0 = adaptive); lower on shared/network filesystems")
	expect := fs.String("expect-app-hash", "", "block Header.AppHash to seal against (hex or base64)")
	quiet := fs.Bool("quiet", false, "suppress progress output on stderr")
	withVersion := fs.Bool("with-version", false, "add a third column: the IAVL version (block height) at which each leaf was last written")
	_ = fs.Parse(args)
	if *store == "" {
		dief("--store is required")
	}
	var prefix []byte
	if *prefixHex != "" {
		p, err := hex.DecodeString(*prefixHex)
		if err != nil {
			dief("--prefix: not valid hex: %v", err)
		}
		prefix = p
	}
	return rawConfig{
		db: *db, home: *home, store: *store, prefix: prefix,
		version: *version, workers: *workers, expect: *expect, quiet: *quiet,
		maxOpenFiles: *maxOpen, withVersion: *withVersion,
	}
}

// runRaw implements `stateward raw`: emit the verified (key,value) entries of a
// store — optionally restricted to a key prefix — as CSV on stdout, with the
// anchor verdict on stderr. This is the "anchored raw slice": the audit
// substrate that lets someone check a downstream decoded product against the
// exact on-chain bytes it should derive from.
//
// It is also the cleanest demonstration of the verify visitor seam: the emitter
// is just verify.LeafFunc. The whole store is walked and verified (so the
// emitted subset is genuinely anchored to the store's committed root — and to a
// signed header when --expect-app-hash is given); the --prefix filter selects
// which verified leaves to print. NOTE: because anchoring requires
// recomputing the whole store root, a prefix slice still walks the entire store
// — fine for correctness and for the audit story; a future version can emit
// per-entry Merkle proofs to avoid the full walk.
//
// With --with-version each row also carries the leaf's IAVL version: the commit
// version (block height) at which that key was last written. IAVL creates a new
// leaf node on every update, so this dates each entry's most recent write — a
// fact of the committed tree, not served by any node API.
func runRaw(args []string) int {
	cfg := parseRawArgs(args)

	kv, backend, path := openKV(cfg.db, cfg.home, cfg.maxOpenFiles)
	defer kv.Close()

	// CSV to stdout; header first. Emission is serialized by a mutex so it is
	// safe when Workers > 1 (the emitter is the same writer across workers).
	w := csv.NewWriter(os.Stdout)
	header := []string{"key_hex", "value_hex"}
	if cfg.withVersion {
		header = append(header, "version")
	}
	_ = w.Write(header)
	var mu sync.Mutex
	var emitted int64

	emit := func(n *istore.Node) error {
		if cfg.prefix != nil && !bytes.HasPrefix(n.Key, cfg.prefix) {
			return nil
		}
		row := []string{hex.EncodeToString(n.Key), hex.EncodeToString(n.Value)}
		if cfg.withVersion {
			row = append(row, strconv.FormatInt(n.Version, 10))
		}
		mu.Lock()
		defer mu.Unlock()
		emitted++
		return w.Write(row)
	}

	opts := verify.Options{Workers: cfg.workers}
	var ui *progressUI
	if !cfg.quiet {
		startupLine(os.Stderr, "verifying", cfg.store, cfg.version, cfg.workers)
		ui = newProgressUI(os.Stderr)
		opts.Progress = ui.update
	}

	res, err := verify.VerifyStore(kv, cfg.store, cfg.version, verify.SingleVisitor(emit), opts)
	if ui != nil {
		ui.finish()
	}
	w.Flush()
	if err != nil {
		var mm *verify.MismatchError
		if errors.As(err, &mm) {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return exitFail
		}
		dief("%v", err)
	}
	if werr := w.Error(); werr != nil {
		dief("writing csv: %v", werr)
	}
	return rawVerdict(res, path, backend, emitted, cfg.prefix, cfg.expect)
}

// rawVerdict prints the provenance and anchor verdict to stderr (stdout stays the
// CSV rows) and returns the tri-state exit code.
func rawVerdict(res *verify.Result, path string, backend istore.Backend, emitted int64, prefix []byte, expect string) int {
	fmt.Fprintf(os.Stderr, "\ndb: %s (%s)\nstore: %s  version: %d\nemitted %d verified entries",
		path, backend, res.Store, res.CommitVersion, emitted)
	if prefix != nil {
		fmt.Fprintf(os.Stderr, " (prefix %x)", prefix)
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "recomputed root: %x\ncommitted root:  %x\n", res.RecomputedRoot, res.CommittedRoot)
	headerMismatch := headerSealStderr(res.AppHash, res.CommitVersion, expect)

	switch {
	case !res.RootMatch:
		fmt.Fprintln(os.Stderr, "RESULT: ROOT MISMATCH — emitted rows are NOT anchored")
		return exitFail
	case headerMismatch:
		fmt.Fprintln(os.Stderr, "RESULT: HEADER MISMATCH — rows verified against CommitInfo, but not the app hash you supplied")
		return exitFail
	default:
		fmt.Fprintln(os.Stderr, "RESULT: ANCHORED — emitted rows are verified against the committed root")
		return exitOK
	}
}

// headerSealStderr is headerSeal but writing to stderr (raw keeps stdout clean
// for the CSV rows). Kept small rather than parameterizing the writer.
func headerSealStderr(appHash []byte, commitVersion int64, expect string) (mismatch bool) {
	fmt.Fprintf(os.Stderr, "recomputed app hash:  %x\n", appHash)
	fmt.Fprintf(os.Stderr, "  (compare against Header.AppHash of block %d)\n", commitVersion+1)
	if expect == "" {
		return false
	}
	want, err := parseHash(expect)
	if err != nil {
		dief("--expect-app-hash: %v", err)
	}
	fmt.Fprintf(os.Stderr, "you supplied:         %x\n", want)
	if hexEqual(want, appHash) {
		fmt.Fprintln(os.Stderr, "  HEADER MATCH — rows are the committed state whose app hash you supplied")
		return false
	}
	fmt.Fprintln(os.Stderr, "  HEADER MISMATCH — the recomputed hash differs from the one you supplied")
	return true
}
