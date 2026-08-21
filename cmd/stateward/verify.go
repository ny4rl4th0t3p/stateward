package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"

	"github.com/ny4rl4th0t3p/stateward/verify"
)

// runVerify implements `stateward verify`: recompute one store's IAVL root and
// check it against CommitInfo, optionally sealing the whole-app hash against a
// block header. This is the trust primitive with no extraction — the smallest
// demonstration of what stateward proves.
func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	db := fs.String("db", "", "path to application.db directory")
	home := fs.String("home", "", "node home; uses <home>/data/application.db")
	store := fs.String("store", "bank", "store name to verify")
	version := fs.Int64("version", 0, "commit version (default: latest)")
	workers := fs.Int("workers", runtime.NumCPU(), "concurrent verify workers")
	maxOpen := fs.Int("max-open-files", 0, "cap open table-file descriptors (0 = adaptive); lower on shared/network filesystems")
	expect := fs.String("expect-app-hash", "", "block Header.AppHash to seal against (hex or base64)")
	quiet := fs.Bool("quiet", false, "suppress progress output on stderr")
	_ = fs.Parse(args)

	kv, backend, path := openKV(*db, *home, *maxOpen)
	defer kv.Close()

	opts := verify.Options{Workers: *workers}
	var ui *progressUI
	if !*quiet {
		// Progress goes to stderr so stdout stays clean/pipeable.
		startupLine(os.Stderr, "verifying", *store, *version, *workers)
		ui = newProgressUI(os.Stderr)
		opts.Progress = ui.update
	}

	res, err := verify.VerifyStore(kv, *store, *version, nil, opts)
	if ui != nil {
		ui.finish()
	}
	if err != nil {
		// Classify the error into the tri-state: a hash MismatchError is a FAIL
		// (the data does not match its own commitments); anything else is an
		// operational ERROR.
		var mm *verify.MismatchError
		if errors.As(err, &mm) {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return exitFail
		}
		dief("%v", err)
	}

	fmt.Printf("db:       %s (%s)\n", path, backend)
	fmt.Printf("store:    %s\n", res.Store)
	fmt.Printf("version:  %d (store version %d)\n", res.CommitVersion, res.StoreVersion)
	fmt.Printf("root:     %s\n", res.RootDesc)
	fmt.Printf("recomputed root: %x\n", res.RecomputedRoot)
	fmt.Printf("committed root:  %x\n", res.CommittedRoot)
	fmt.Printf("nodes=%d leaves=%d maxDepth=%d\n", res.Stats.Nodes, res.Stats.Leaves, res.Stats.MaxDepth)

	headerMismatch := headerSeal(res.AppHash, res.CommitVersion, *expect)

	switch {
	case !res.RootMatch:
		fmt.Println("RESULT: ROOT MISMATCH — recomputed root does not equal the committed root")
		return exitFail
	case headerMismatch:
		fmt.Println("RESULT: HEADER MISMATCH — verified against CommitInfo, but not the app hash you supplied")
		return exitFail
	default:
		fmt.Println("RESULT: ANCHORED — the recomputed root equals the store's committed root at this version")
		return exitOK
	}
}
