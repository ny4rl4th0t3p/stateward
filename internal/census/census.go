// Package census is stateward's reference consumer of the verified walk: it rides
// the verified leaves of a bank store and produces a census of bank state.
//
// For each leaf it classifies the record — an account balance (0x02), a
// denom→owner reverse-index entry (0x03), or other (supply/metadata/params) — and
// for a balance detects the value encoding per value: modern (a bare Int decimal
// string) or legacy (a Coin proto). It accumulates totals, per-denom holder counts
// split by encoding, and the last-write height range of legacy entries, and
// returns a Report the cmd layer formats.
//
// It is `internal/` on purpose: the stable, importable public API of stateward is
// `istore` (reader) + `verify` (trust primitive); census is one worked example
// over that API, not part of the contract an importer depends on. Nothing here
// does I/O: it accumulates data and returns a Report; the cmd layer owns printing,
// CSV, and the result cache.
//
// Bank store key layout (x/bank), the part this package reads:
//
//	0x02 ‖ len(addr) ‖ addr ‖ denom   →  an account's balance of one denom
//	0x03 ‖ denom ‖ len(addr) ‖ addr   →  the denom→address reverse index entry
//	0x00 ‖ denom                      →  the denom's total supply
//	0x01 ‖ denom                      →  metadata   (counted as "other")
//	0x04 / 0x05 / …                   →  send-enabled / params / … ("other")
//
// Balance VALUE encoding is era-dependent and detected per value (never assumed
// from a chain/version — a single store can hold both, so detection is per value):
//
//	modern (≥ the v0.46-era bank migration): a bare ASCII decimal amount string.
//	legacy  (pre-migration):                 a Coin proto {1: denom, 2: amount}.
//
// One relationship the census exposes: comparing balances (0x02) against
// reverse-index entries (0x03) measures whether the denom→owner index is complete.
// Where a store carries legacy balances that were never added to the index,
// balances − indexEntries equals the legacy-encoded balance count, and a
// DenomOwners query (which reads that index) under-reports holders for the
// affected denoms.
//
// A second relationship, optional (see CheckSupply): comparing each denom's stored
// supply (0x00) against the sum of its account balances (0x02) re-runs x/bank's own
// TotalSupply invariant — a check production chains disable — offline over the
// verified walk, so any mismatch is a real consensus-state discrepancy.
package census

import (
	"fmt"
	"math/big"
	"sort"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

// Kind is the classification of a bank-store leaf.
type Kind int

const (
	KindBalance      Kind = iota // 0x02
	KindReverseIndex             // 0x03
	KindSupply                   // 0x00
	KindOther                    // metadata / params / send-enabled / unknown
)

// Value-encoding shapes recorded in Entry.Shape. Consumers compare against these
// constants rather than string literals.
const (
	ShapeAmountString = "amount-string" // modern: a bare ASCII decimal amount
	ShapeCoinProto    = "coin-proto"    // legacy: a Coin proto {denom, amount}
	ShapeRaw          = "raw"           // value bytes matched neither shape
)

// Entry is one classified bank leaf. Only the fields relevant to its Kind are
// set. Shape records how a balance value was encoded (ShapeAmountString,
// ShapeCoinProto, or ShapeRaw when neither matched — counted honestly, never guessed).
type Entry struct {
	Kind   Kind
	Shape  string // balances only
	Addr   []byte // balances only
	Denom  string // balances only
	Amount string // balances only (decimal string; chain amounts exceed uint64)
	Height int64  // the leaf's last-write height (IAVL node version) — for dating
}

// DenomStat is per-denom counts: total holders, and how many of them are
// legacy-encoded. The legacy holders are the ones absent from the reverse index,
// so Legacy == Total means an index-based owners query returns nothing for the
// denom, and 0 < Legacy < Total means it returns only the modern holders.
type DenomStat struct {
	Total  int64
	Legacy int64

	// Sum and Supply back the supply-invariant check (Σ balances vs stored supply).
	// In-memory only (json:"-"): the per-denom big.Ints are transient accumulation;
	// only the SupplyReport summary is reported and cached.
	Sum    *big.Int `json:"-"` // Σ of this denom's balance amounts (nil until first add)
	Supply *big.Int `json:"-"` // stored supply from the 0x00 entry (nil if none/undecodable)
}

// Config configures an Accumulator. OnEntry, if set, is invoked for every
// classified entry — the cmd layer uses it to stream fossil rows to a file or
// collect a target denom's holders, without this package doing any I/O. When the
// walk runs with multiple workers, each worker has its own Accumulator (and thus
// its own OnEntry), so a per-worker OnEntry needs no locking; a shared one must
// be concurrency-safe.
type Config struct {
	OnEntry func(Entry) error
}

// Accumulator collects the census over the leaves of one worker. Create one per
// worker via New (from a verify.VisitorFactory), feed leaves to Leaf, then Merge
// the per-worker accumulators into a single Report.
type Accumulator struct {
	cfg Config

	Balances     int64
	ReverseIndex int64
	Legacy       int64
	Modern       int64
	RawShape     int64
	Other        int64
	SupplyCount  int64 // 0x00 supply entries seen
	SupplyRaw    int64 // 0x00 entries whose value could not be decoded

	Denoms map[string]*DenomStat

	// Range of last-write heights among legacy entries — if the max sits well
	// below chain tip, the legacy entries all predate some upgrade (dating when
	// they were last written).
	LegacyMinHeight int64
	LegacyMaxHeight int64
}

// New returns an empty Accumulator. Intended to be called once per worker.
func New(cfg Config) *Accumulator {
	return &Accumulator{cfg: cfg, Denoms: map[string]*DenomStat{}}
}

// Leaf classifies one verified leaf and folds it into the accumulator. It is a
// verify.LeafFunc: pass New(cfg).Leaf into a verify.VisitorFactory. It performs
// exactly one classification per leaf and forwards the Entry to cfg.OnEntry.
func (a *Accumulator) Leaf(n *istore.Node) error {
	e := Classify(n.Key, n.Value, n.Version)
	switch e.Kind {
	case KindBalance:
		a.Balances++
		ds := a.denom(e.Denom)
		ds.Total++
		if amt, ok := parseAmount(e.Amount); ok {
			if ds.Sum == nil {
				ds.Sum = new(big.Int)
			}
			ds.Sum.Add(ds.Sum, amt)
		}
		switch e.Shape {
		case ShapeAmountString:
			a.Modern++
		case ShapeCoinProto:
			a.Legacy++
			ds.Legacy++
			if a.LegacyMinHeight == 0 || e.Height < a.LegacyMinHeight {
				a.LegacyMinHeight = e.Height
			}
			if e.Height > a.LegacyMaxHeight {
				a.LegacyMaxHeight = e.Height
			}
		default:
			a.RawShape++
		}
	case KindReverseIndex:
		a.ReverseIndex++
	case KindSupply:
		a.SupplyCount++
		if amt, ok := parseAmount(e.Amount); ok {
			a.denom(e.Denom).Supply = amt
		} else {
			a.SupplyRaw++
		}
	default:
		a.Other++
	}
	if a.cfg.OnEntry != nil {
		return a.cfg.OnEntry(e)
	}
	return nil
}

// denom returns the DenomStat for d, creating it on first use. A supply-only denom
// (a 0x00 entry with no 0x02 balances) gets a DenomStat with Total == 0.
func (a *Accumulator) denom(d string) *DenomStat {
	ds := a.Denoms[d]
	if ds == nil {
		ds = &DenomStat{}
		a.Denoms[d] = ds
	}
	return ds
}

// parseAmount parses a base-10 amount (empty/invalid → ok=false). Chain amounts
// exceed uint64, so it returns a *big.Int.
func parseAmount(s string) (*big.Int, bool) {
	if s == "" {
		return nil, false
	}
	return new(big.Int).SetString(s, 10)
}

// Classify inspects a bank leaf's key and value and returns a typed Entry. It
// never errors and never panics on malformed input — an unrecognized value shape
// becomes Shape ShapeRaw, counted honestly rather than guessed.
func Classify(key, value []byte, height int64) Entry {
	if len(key) == 0 {
		return Entry{Kind: KindOther, Height: height}
	}
	switch key[0] {
	case 0x02: // balance: 0x02 ‖ len(addr) ‖ addr ‖ denom
		rest := key[1:]
		if len(rest) < 2 || len(rest) < 1+int(rest[0]) {
			return Entry{Kind: KindBalance, Shape: ShapeRaw, Height: height}
		}
		al := int(rest[0])
		addr := rest[1 : 1+al]
		denom := string(rest[1+al:])
		e := Entry{Kind: KindBalance, Addr: addr, Denom: denom, Height: height}
		switch {
		case isASCIIDigits(value):
			// modern: the value is the amount as a decimal string.
			e.Shape = ShapeAmountString
			e.Amount = string(value)
		default:
			// legacy: the value is a Coin proto; accept only if its embedded
			// denom matches the key's denom (guards against a random byte string
			// happening to parse as a proto).
			if cd, ca, ok := decodeCoin(value); ok && cd == denom {
				e.Shape = ShapeCoinProto
				e.Amount = ca
			} else {
				e.Shape = ShapeRaw
			}
		}
		return e
	case 0x03: // denom→address reverse index entry (we only count these)
		return Entry{Kind: KindReverseIndex, Height: height}
	case 0x00: // supply: 0x00 ‖ denom → amount (Int decimal string, like a modern balance value)
		e := Entry{Kind: KindSupply, Denom: string(key[1:]), Height: height}
		if isASCIIDigits(value) {
			e.Shape = ShapeAmountString
			e.Amount = string(value)
		} else {
			e.Shape = ShapeRaw
		}
		return e
	default: // metadata / params / send-enabled / unknown
		return Entry{Kind: KindOther, Height: height}
	}
}

// isASCIIDigits reports whether b is a non-empty run of ASCII digits — the
// modern bank amount encoding (an Int serialized as its decimal string).
func isASCIIDigits(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// decodeCoin decodes a legacy Coin proto {1: string denom, 2: string amount}.
// Returns ok=false if the bytes are not a well-formed Coin (denom empty or
// amount not decimal) — used to distinguish legacy Coin values from modern
// amount strings and from unrelated bytes.
func decodeCoin(b []byte) (denom, amount string, ok bool) {
	err := istore.WalkFields(b, func(field, wire int, _ uint64, payload []byte) error {
		switch {
		case field == 1 && wire == 2:
			denom = string(payload)
		case field == 2 && wire == 2:
			amount = string(payload)
		}
		return nil
	})
	if err != nil || denom == "" || !isASCIIDigits([]byte(amount)) {
		return "", "", false
	}
	return denom, amount, true
}

// Report is the merged census across all workers — the final result the cmd
// layer formats. Missing = Balances − ReverseIndex is the count of balances
// absent from the reverse index; it equals Legacy exactly when every unindexed
// balance is a legacy-encoded one.
type Report struct {
	Balances     int64
	ReverseIndex int64
	Missing      int64 // Balances - ReverseIndex
	Legacy       int64
	Modern       int64
	RawShape     int64
	Other        int64
	SupplyCount  int64
	SupplyRaw    int64

	Denoms map[string]*DenomStat

	LegacyMinHeight int64
	LegacyMaxHeight int64

	// Supply is the supply-invariant reconciliation, populated only when the caller
	// runs CheckSupply (i.e. `census --check-supply`); nil otherwise.
	Supply *SupplyReport `json:",omitempty"`
}

// IdentityHolds reports whether (Balances − ReverseIndex) == Legacy — the exact
// "every modern balance is indexed; every legacy balance is not" relationship.
// This reads cleanly when RawShape == 0 (the expected case); raw-shape balances
// count toward Balances but not Legacy, so any would perturb the equality.
func (r *Report) IdentityHolds() bool { return r.Missing == r.Legacy }

// Merge combines per-worker accumulators into one Report. Denom stats are summed
// across workers; height range takes the global extremes.
func Merge(accs []*Accumulator) *Report {
	r := &Report{Denoms: map[string]*DenomStat{}}
	for _, a := range accs {
		if a == nil {
			continue
		}
		r.Balances += a.Balances
		r.ReverseIndex += a.ReverseIndex
		r.Legacy += a.Legacy
		r.Modern += a.Modern
		r.RawShape += a.RawShape
		r.Other += a.Other
		r.SupplyCount += a.SupplyCount
		r.SupplyRaw += a.SupplyRaw
		for d, s := range a.Denoms {
			ds := r.Denoms[d]
			if ds == nil {
				ds = &DenomStat{}
				r.Denoms[d] = ds
			}
			ds.Total += s.Total
			ds.Legacy += s.Legacy
			if s.Sum != nil {
				if ds.Sum == nil {
					ds.Sum = new(big.Int)
				}
				ds.Sum.Add(ds.Sum, s.Sum)
			}
			if s.Supply != nil {
				ds.Supply = s.Supply // one 0x00 leaf per denom → set by the single worker that saw it
			}
		}
		if a.LegacyMinHeight > 0 && (r.LegacyMinHeight == 0 || a.LegacyMinHeight < r.LegacyMinHeight) {
			r.LegacyMinHeight = a.LegacyMinHeight
		}
		if a.LegacyMaxHeight > r.LegacyMaxHeight {
			r.LegacyMaxHeight = a.LegacyMaxHeight
		}
	}
	r.Missing = r.Balances - r.ReverseIndex
	return r
}

// AllFossilAndMixed splits the denoms that have any legacy-encoded holders by how
// many: ALL-FOSSIL (Legacy == Total — every holder legacy) vs MIXED
// (0 < Legacy < Total — some legacy, some modern), each sorted by legacy count
// (desc). The split is meaningful because the legacy holders are the unindexed
// ones: an owners query served from the reverse index returns nothing for an
// all-fossil denom and only the modern holders for a mixed one. topN limits each
// list (<=0 means no limit). Kept here (not cmd) because it is census
// interpretation, not formatting.
func (r *Report) AllFossilAndMixed(topN int) (allFossil, mixed []DenomCount) {
	for d, s := range r.Denoms {
		switch {
		case s.Legacy > 0 && s.Legacy == s.Total:
			allFossil = append(allFossil, DenomCount{d, s.Total, s.Legacy})
		case s.Legacy > 0:
			mixed = append(mixed, DenomCount{d, s.Total, s.Legacy})
		}
	}
	sortByLegacyDesc(allFossil)
	sortByLegacyDesc(mixed)
	if topN > 0 {
		if len(allFossil) > topN {
			allFossil = allFossil[:topN]
		}
		if len(mixed) > topN {
			mixed = mixed[:topN]
		}
	}
	return allFossil, mixed
}

// DenomCount is a denom with its total and legacy holder counts, for reporting.
type DenomCount struct {
	Denom  string
	Total  int64
	Legacy int64
}

func (d DenomCount) String() string {
	return fmt.Sprintf("%d/%d %s", d.Legacy, d.Total, d.Denom)
}

// sortByLegacyDesc orders denoms by legacy holder count descending, with denom
// name as a stable tie-break so output is deterministic across runs and workers.
func sortByLegacyDesc(ds []DenomCount) {
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].Legacy != ds[j].Legacy {
			return ds[i].Legacy > ds[j].Legacy
		}
		return ds[i].Denom < ds[j].Denom
	})
}

// SupplyReport is the bank supply-invariant reconciliation: per denom, the stored
// supply (0x00) versus the summed account balances (0x02). It re-runs x/bank's own
// TotalSupply invariant offline over the verified walk — a check production chains
// disable — so a mismatch is a real consensus-state discrepancy, not a read artifact.
type SupplyReport struct {
	Compared      int              // denoms with both a decoded supply and balances
	Match         int              // supply == Σ balances
	Mismatch      int              // supply != Σ balances
	SupplyMissing int              // has balances, but no decoded 0x00 supply entry
	OrphanSupply  int              // has a 0x00 supply entry, but no balances
	RawSupply     int              // 0x00 entries whose value could not be decoded (store-wide)
	Mismatches    []SupplyMismatch // the mismatching denoms, largest |delta| first
}

// SupplyMismatch is one denom whose stored supply disagrees with the summed
// balances. Amounts are decimal strings (exact — chain amounts exceed uint64).
type SupplyMismatch struct {
	Denom  string
	Supply string
	Sum    string
	Delta  string // Supply − Σ balances, signed
}

// Holds reports the affirmative proof: the supply invariant held for every denom —
// no mismatches, and nothing left uncomparable (no supply-missing, orphan, or raw).
// True means Σ balances == stored supply for all denoms, over state whose root was
// recomputed and (optionally) sealed to a signed header.
func (s *SupplyReport) Holds() bool {
	return s.Mismatch == 0 && s.SupplyMissing == 0 && s.OrphanSupply == 0 && s.RawSupply == 0
}

// CheckSupply reconciles stored supply against summed balances for every denom and
// returns the SupplyReport. topN limits the retained mismatch list (<= 0 = no limit).
// A denom with a raw-shape balance would leave its Sum understated; RawShape is
// reported by the caller alongside, and is 0 on the datasets observed so far.
func (r *Report) CheckSupply(topN int) *SupplyReport {
	sr := &SupplyReport{RawSupply: int(r.SupplyRaw)}
	for d, s := range r.Denoms {
		switch {
		case s.Total > 0 && s.Supply == nil:
			sr.SupplyMissing++
		case s.Total == 0 && s.Supply != nil:
			sr.OrphanSupply++
		case s.Total > 0 && s.Supply != nil:
			sr.Compared++
			sum := s.Sum
			if sum == nil {
				sum = new(big.Int)
			}
			if sum.Cmp(s.Supply) == 0 {
				sr.Match++
			} else {
				sr.Mismatch++
				sr.Mismatches = append(sr.Mismatches, SupplyMismatch{
					Denom:  d,
					Supply: s.Supply.String(),
					Sum:    sum.String(),
					Delta:  new(big.Int).Sub(s.Supply, sum).String(),
				})
			}
		}
	}
	sort.Slice(sr.Mismatches, func(i, j int) bool {
		ai, aj := absInt(sr.Mismatches[i].Delta), absInt(sr.Mismatches[j].Delta)
		if c := ai.Cmp(aj); c != 0 {
			return c > 0
		}
		return sr.Mismatches[i].Denom < sr.Mismatches[j].Denom
	})
	if topN > 0 && len(sr.Mismatches) > topN {
		sr.Mismatches = sr.Mismatches[:topN]
	}
	return sr
}

// absInt parses a signed decimal string and returns its absolute value; an
// unparseable string yields 0 (only used to order the mismatch list).
func absInt(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return new(big.Int)
	}
	return n.Abs(n)
}
