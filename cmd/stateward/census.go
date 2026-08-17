package main

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/ny4rl4th0t3p/stateward/internal/census"
	"github.com/ny4rl4th0t3p/stateward/istore"
	"github.com/ny4rl4th0t3p/stateward/verify"
)

// censusConfig holds the parsed flags for `stateward census`.
type censusConfig struct {
	db, home  string
	version   int64
	workers   int
	expect    string
	denom     string
	hrp       string
	cacheDir  string
	recompute bool
	top       int
	quiet     bool
}

func parseCensusArgs(args []string) censusConfig {
	fs := flag.NewFlagSet("census", flag.ExitOnError)
	db := fs.String("db", "", "path to application.db directory")
	home := fs.String("home", "", "node home; uses <home>/data/application.db")
	version := fs.Int64("version", 0, "commit version (default: latest)")
	workers := fs.Int("workers", runtime.NumCPU(), "concurrent verify workers")
	expect := fs.String("expect-app-hash", "", "block Header.AppHash to seal against (hex or base64)")
	denom := fs.String("denom", "", "list holders of this denom (e.g. an ibc/... hash)")
	hrp := fs.String("bech32-prefix", "cosmos", "bech32 prefix for address display (hex always shown too)")
	cacheDir := fs.String("cache-dir", "", "persist/reuse the walk result here")
	recompute := fs.Bool("recompute", false, "ignore any cached result and walk again")
	top := fs.Int("top", 10, "show up to N denoms in each of the all-fossil / mixed lists")
	quiet := fs.Bool("quiet", false, "suppress progress output on stderr")
	_ = fs.Parse(args)
	return censusConfig{
		db: *db, home: *home, version: *version, workers: *workers, expect: *expect,
		denom: *denom, hrp: *hrp, cacheDir: *cacheDir, recompute: *recompute, top: *top, quiet: *quiet,
	}
}

// runCensus implements `stateward census`: verify the bank store, then report its
// census — the balance / reverse-index / encoding counts, the per-denom holder
// breakdown, and the all-fossil / mixed denom lists. See the package doc for how
// to read those.
//
// With --cache-dir the (expensive) verified walk runs once and its result is
// cached, keyed to the snapshot's height and committed bank root; later runs on
// the same snapshot reprint instantly and serve --denom fossil listings from the
// cached fossils.csv without re-walking.
func runCensus(args []string) int {
	cfg := parseCensusArgs(args)

	kv, backend, path := openKV(cfg.db, cfg.home)
	defer kv.Close()

	// Resolve version + bank CommitInfo up front (cheap: a few key lookups, no
	// walk); this yields the cache key and the app hash.
	v, ci, bank := resolveBankCommit(kv, cfg.version)
	committedHex := hex.EncodeToString(bank.CommitID.Hash)
	appHash := verify.AppHash(ci)

	// Cache hit: same height AND same committed bank root → reprint without a walk.
	if code, hit := tryCachedCensus(cfg, v, committedHex, appHash, path, backend); hit {
		return code
	}

	// Cache miss / --recompute: run the verified walk, accumulating the census.
	n := cfg.workers
	if n < 1 {
		n = 1
	}
	accs := make([]*census.Accumulator, n)
	holders := make([][]holderRow, n) // per-worker target-denom holders (lock-free)

	fossilsW, fossilsF := openFossilsSink(cfg.cacheDir)
	if fossilsF != nil {
		defer fossilsF.Close()
	}
	var fossilMu sync.Mutex
	newVisitor := newCensusVisitorFactory(accs, holders, fossilsW, &fossilMu, cfg.denom)

	opts := verify.Options{Workers: cfg.workers}
	var ui *progressUI
	if !cfg.quiet {
		startupLine(os.Stderr, "census: verifying", "bank", v, cfg.workers)
		ui = newProgressUI(os.Stderr)
		opts.Progress = ui.update
	}

	start := time.Now()
	res, err := verify.VerifyStore(kv, "bank", v, newVisitor, opts)
	elapsed := time.Since(start)
	if ui != nil {
		ui.finish()
	}
	if fossilsW != nil {
		fossilsW.Flush()
	}
	if err != nil {
		var mm *verify.MismatchError
		if errors.As(err, &mm) {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return exitFail
		}
		dief("%v", err)
	}
	if fossilsW != nil {
		if ferr := fossilsW.Error(); ferr != nil {
			dief("fossils.csv: %v", ferr)
		}
	}

	report := census.Merge(accs)

	fmt.Printf("db: %s (%s)\nstore: bank  version: %d  (%d nodes, %d leaves, %s)\n\n",
		path, backend, res.CommitVersion, res.Stats.Nodes, res.Stats.Leaves, elapsed.Round(time.Millisecond))
	printReport(report, cfg.top)
	printFreshHolders(cfg.denom, holders, cfg.hrp)
	maybeWriteCensusCache(cfg, v, committedHex, elapsed, report)

	return finishCensus(appHash, v, cfg.expect, report.Missing == report.Legacy && res.RootMatch, res.RootMatch)
}

// printFreshHolders prints the target-denom holders collected during a fresh walk
// (both legacy and modern shapes, unlike the cached path which has legacy only).
// No-op when no --denom was requested.
func printFreshHolders(denom string, holders [][]holderRow, hrp string) {
	if denom == "" {
		return
	}
	var all []holderRow
	for _, h := range holders {
		all = append(all, h...)
	}
	printHolders(denom, all, hrp, "")
}

// maybeWriteCensusCache persists the walk result (census.json + the already-written
// fossils.csv) under cfg.cacheDir so future runs on this snapshot are instant.
// No-op without --cache-dir.
func maybeWriteCensusCache(cfg censusConfig, v int64, committedHex string, elapsed time.Duration, report *census.Report) {
	if cfg.cacheDir == "" {
		return
	}
	writeCache(cfg.cacheDir, cacheFile{
		Height:        v,
		CommittedRoot: committedHex,
		ElapsedSec:    elapsed.Seconds(),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		Report:        *report,
	})
	fmt.Printf("\ncached to %s (census.json + fossils.csv) — future runs on this snapshot are instant\n", cfg.cacheDir)
}

// resolveBankCommit resolves the commit version (0 = latest), reads its CommitInfo,
// and locates the bank store. It dies (ERROR) on any failure, so callers get a
// non-nil bank.
func resolveBankCommit(kv istore.KV, version int64) (int64, *istore.CommitInfo, *istore.StoreInfo) {
	v := version
	if v == 0 {
		lv, raw, err := istore.LatestVersion(kv)
		if err != nil || raw == nil {
			dief("reading s/latest: %v", err)
		}
		v = lv
	}
	ci, err := istore.GetCommitInfo(kv, v)
	if err != nil {
		dief("%v", err)
	}
	for i := range ci.StoreInfos {
		if ci.StoreInfos[i].Name == "bank" {
			return v, ci, &ci.StoreInfos[i]
		}
	}
	dief("no bank store in CommitInfo s/%d", v)
	return 0, nil, nil // unreachable: dief exits
}

// tryCachedCensus serves a cache hit (matching height AND committed bank root):
// it reprints the cached report without a walk and returns (exitCode, true). On a
// miss (or no cache / --recompute) it returns (0, false) and the caller walks.
func tryCachedCensus(cfg censusConfig, v int64, committedHex string, appHash []byte, path string, backend istore.Backend) (int, bool) {
	if cfg.cacheDir == "" || cfg.recompute {
		return 0, false
	}
	c := loadCache(cfg.cacheDir)
	if c == nil || c.Height != v || c.CommittedRoot != committedHex {
		return 0, false
	}
	fmt.Printf("db: %s (%s)\ncached: walked %s (%.0fs) — use --recompute to redo\n\n", path, backend, c.CreatedAt, c.ElapsedSec)
	printReport(&c.Report, cfg.top)
	if cfg.denom != "" {
		printCachedHolders(cfg.cacheDir, cfg.denom, &c.Report, cfg.hrp)
	}
	return finishCensus(appHash, v, cfg.expect, c.Report.Missing == c.Report.Legacy, true), true
}

// openFossilsSink creates the fossils.csv writer under cacheDir (empty cacheDir →
// nil, no sink). Every legacy-encoded balance is streamed here for later --denom
// listing. The caller must Flush the writer and Close the returned file.
func openFossilsSink(cacheDir string) (*csv.Writer, *os.File) {
	if cacheDir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		dief("cache dir: %v", err)
	}
	f, err := os.Create(filepath.Join(cacheDir, "fossils.csv"))
	if err != nil {
		dief("fossils.csv: %v", err)
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"denom", "addr_hex", "amount", "height"})
	return w, f
}

// newCensusVisitorFactory builds the per-worker verify.VisitorFactory: each worker
// gets its own Accumulator (stored into accs, lock-free), streams legacy balances
// to fossilsW (guarded by fossilMu, the one shared writer), and collects holders
// of the target denom into its own holders[worker] slice.
func newCensusVisitorFactory(
	accs []*census.Accumulator, holders [][]holderRow,
	fossilsW *csv.Writer, fossilMu *sync.Mutex, denom string,
) verify.VisitorFactory {
	return func(w int) verify.LeafFunc {
		wi := w // capture worker index
		cfg := census.Config{OnEntry: func(e census.Entry) error {
			if e.Kind != census.KindBalance {
				return nil
			}
			if fossilsW != nil && e.Shape == census.ShapeCoinProto {
				fossilMu.Lock()
				werr := fossilsW.Write([]string{e.Denom, hex.EncodeToString(e.Addr), e.Amount, fmt.Sprint(e.Height)})
				fossilMu.Unlock()
				if werr != nil {
					return werr
				}
			}
			if denom != "" && e.Denom == denom {
				holders[wi] = append(holders[wi], holderRow{
					addr:   append([]byte(nil), e.Addr...),
					amount: e.Amount,
					shape:  e.Shape,
				})
			}
			return nil
		}}
		accs[wi] = census.New(cfg)
		return accs[wi].Leaf
	}
}

// holderRow is one holder of a --denom query: raw address, amount, and the value
// shape it was stored in.
type holderRow struct {
	addr   []byte
	amount string
	shape  string
}

// cacheFile is the on-disk census cache (census.json). It is keyed on Height +
// CommittedRoot so a different snapshot in the same directory invalidates it.
type cacheFile struct {
	Height        int64         `json:"height"`
	CommittedRoot string        `json:"committed_root_hex"`
	ElapsedSec    float64       `json:"elapsed_seconds"`
	CreatedAt     string        `json:"created_at_utc"`
	Report        census.Report `json:"report"`
}

func loadCache(dir string) *cacheFile {
	b, err := os.ReadFile(filepath.Join(dir, "census.json"))
	if err != nil {
		return nil
	}
	var c cacheFile
	if json.Unmarshal(b, &c) != nil {
		return nil
	}
	if c.Report.Denoms == nil {
		c.Report.Denoms = map[string]*census.DenomStat{}
	}
	return &c
}

func writeCache(dir string, c cacheFile) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		dief("marshal census.json: %v", err)
	}
	fp := filepath.Join(dir, "census.json")
	if err := os.WriteFile(fp, append(b, '\n'), 0o644); err != nil { //nolint:gosec // 0644: census.json is public shareable output
		dief("write census.json: %v", err)
	}
}

// printReport prints the census counts, the identity check, the legacy height
// range, and the two failure-mode denom lists.
func printReport(r *census.Report, top int) {
	fmt.Printf("balance entries (0x02):              %12d\n", r.Balances)
	fmt.Printf("reverse-index entries (0x03):        %12d\n", r.ReverseIndex)
	fmt.Printf("missing from reverse index:          %12d\n", r.Missing)
	fmt.Printf("legacy-encoded balances (Coin proto):%12d\n", r.Legacy)
	fmt.Printf("modern balances (Int string):        %12d\n", r.Modern)
	fmt.Printf("unclassified value shapes:           %12d\n", r.RawShape)
	fmt.Printf("other leaf kinds (supply/metadata/…):%12d\n\n", r.Other)

	if r.IdentityHolds() {
		fmt.Println("IDENTITY CHECK: (balances − index entries) == legacy-encoded balances — EXACT MATCH")
		fmt.Println("  every modern balance is indexed; every legacy balance is missing from the index.")
	} else {
		fmt.Printf("IDENTITY CHECK: missing (%d) != legacy (%d) — the unindexed balances are not exactly the legacy-encoded set here.\n",
			r.Missing, r.Legacy)
	}
	if r.LegacyMaxHeight > 0 {
		fmt.Printf("legacy entries' last-write heights: %d … %d\n", r.LegacyMinHeight, r.LegacyMaxHeight)
	}

	allFossil, mixed := r.AllFossilAndMixed(top)
	if len(allFossil) > 0 {
		fmt.Printf("\nALL-FOSSIL denoms — an index-based owners query returns an empty list (legacy/total):\n")
		for _, d := range allFossil {
			fmt.Printf("  %s\n", d)
		}
	}
	if len(mixed) > 0 {
		fmt.Printf("\nMIXED denoms — an index-based owners query returns only the modern holders (legacy/total):\n")
		for _, d := range mixed {
			fmt.Printf("  %s\n", d)
		}
	}
}

// printHolders prints a --denom holder listing; which shapes appear depends on the
// caller (fresh walk = all shapes; cached = legacy only), as reflected in note.
func printHolders(denom string, hs []holderRow, hrp, note string) {
	sort.Slice(hs, func(i, j int) bool { return hex.EncodeToString(hs[i].addr) < hex.EncodeToString(hs[j].addr) })
	fmt.Printf("\nholders of %s (%d%s):\n", denom, len(hs), note)
	for _, h := range hs {
		fmt.Printf("  %-70s %-18s %s\n", toBech32(hrp, h.addr), h.amount, h.shape)
	}
}

// printCachedHolders serves a --denom listing from the cached fossils.csv, which
// contains only legacy-encoded holders. If the denom also has modern holders,
// they are not in the cache; say so and point to --recompute.
func printCachedHolders(dir, denom string, r *census.Report, hrp string) {
	f, err := os.Open(filepath.Join(dir, "fossils.csv"))
	if err != nil {
		fmt.Printf("\n(fossils.csv unavailable: %v — rerun with --recompute for holder listings)\n", err)
		return
	}
	defer f.Close()
	cr := csv.NewReader(f)
	var hs []holderRow
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			dief("reading fossils.csv: %v", err)
		}
		if len(rec) >= 3 && rec[0] == denom {
			addr, herr := hex.DecodeString(rec[1])
			if herr != nil {
				continue
			}
			hs = append(hs, holderRow{addr: addr, amount: rec[2], shape: census.ShapeCoinProto})
		}
	}
	note := " legacy-encoded only (from cache)"
	if ds := r.Denoms[denom]; ds != nil && ds.Total > ds.Legacy {
		note += fmt.Sprintf("; %d modern holders not cached — use --recompute for all", ds.Total-ds.Legacy)
	}
	printHolders(denom, hs, hrp, note)
}

// finishCensus prints the app-hash seal and the final RESULT line, and returns
// the tri-state exit code. rootMatch is whether the recomputed bank root equaled
// the committed root; anchored additionally means the missing == legacy identity
// holds over that verified state (on the cached path, the cache was written only
// after a verified walk).
func finishCensus(appHash []byte, commitVersion int64, expect string, anchored, rootMatch bool) int {
	fmt.Println()
	headerMismatch := headerSeal(appHash, commitVersion, expect)
	switch {
	case !rootMatch:
		fmt.Println("RESULT: ROOT MISMATCH — counts are NOT verified (recomputed root != committed root)")
		return exitFail
	case headerMismatch:
		fmt.Println("RESULT: HEADER MISMATCH — verified against CommitInfo, but not the app hash you supplied")
		return exitFail
	case anchored:
		fmt.Println("RESULT: ANCHORED — counts verified against the committed bank root; missing == legacy holds exactly")
		return exitOK
	default:
		fmt.Println("RESULT: ANCHORED (root verified); note the identity check above")
		return exitOK
	}
}
