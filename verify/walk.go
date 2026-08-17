package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ny4rl4th0t3p/stateward/istore"
)

// ctxCheckEvery bounds how often the hot walk loop polls for cancellation
// (every this-many loop iterations). Cheap, and cancellation latency is at most
// this many nodes. Internal.
const ctxCheckEvery = 8192

// defaultProgressInterval is used when Options.Progress is set but
// Options.ProgressInterval is zero. Time-based (not node-count-based) so the
// caller sees regular "still alive" output even during slow phases of a long
// walk (e.g. the initial cold-cache descent into a huge store).
const defaultProgressInterval = 3 * time.Second

// Stats accumulates over a verification walk. Exported so importers can report
// or gate on it (e.g. show progress, sanity-check node counts).
type Stats struct {
	Nodes    int64 // total nodes hashed (inner + leaves)
	Leaves   int64
	MaxDepth int // the deepest point of the traversal stack (O(depth) memory proof)
	// Total is the expected total node count for progress display, derived from
	// the root's leaf count (IAVL inner nodes always have two children, so
	// total = 2*leaves - 1). Set on the Stats passed to Progress; 0 if unknown.
	// Not populated on the final returned Stats.
	Total int64
}

// LeafFunc handles one verified leaf as the walk visits it. Returning an error
// aborts the walk with that error (an ERROR-tier failure, distinct from a hash
// MismatchError). This is the seam importers use to extract: decode the leaf's
// key/value, knowing the walk has already verified its hash.
type LeafFunc func(n *istore.Node) error

// Options configures a walk. The zero value is valid (sequential, no progress,
// no cancellation). Fields are additive: new options will not break callers.
type Options struct {
	// Workers sets the number of concurrent subtree walkers. 0 or 1 = sequential
	// (leaves arrive in ascending key order). >1 splits the tree at a shallow
	// frontier and verifies subtrees concurrently — faster on IO-latency-bound
	// stores, but leaves are then visited concurrently and out of global order.
	Workers int
	// Progress, if non-nil, is called on a TIME interval (see ProgressInterval)
	// with cumulative, global, monotonic stats — from a single goroutine, so it
	// need not be concurrency-safe even when Workers > 1. Time-based rather than
	// node-count-based, so the output stays regular regardless of tree shape. The
	// Stats passed carry Nodes and Leaves (live counters); MaxDepth is reported
	// only in the final returned Stats.
	Progress func(Stats)
	// ProgressInterval is how often Progress fires; 0 uses defaultProgressInterval.
	ProgressInterval time.Duration
	// Ctx allows canceling a long walk; nil means context.Background(). The walk
	// checks it periodically and returns ctx.Err() promptly on cancellation.
	Ctx context.Context
}

func (o Options) ctx() context.Context {
	if o.Ctx != nil {
		return o.Ctx
	}
	return context.Background()
}

// VisitorFactory produces the LeafFunc for a given worker index. In sequential
// mode it is called once (worker 0). In parallel mode it is called once per
// worker, so each worker can accumulate into its OWN state with no locking; the
// caller merges the per-worker state after the walk returns. May be nil (verify
// only, no extraction). Use SingleVisitor for the simple one-handler case.
type VisitorFactory func(worker int) LeafFunc

// SingleVisitor adapts a single LeafFunc into a VisitorFactory. Convenient for
// sequential walks and simple callers. NOTE: in parallel mode it hands the SAME
// fn to every worker, so fn must then be safe for concurrent use — prefer a real
// VisitorFactory (per-worker state) for lock-free parallel accumulation.
func SingleVisitor(fn LeafFunc) VisitorFactory {
	if fn == nil {
		return nil
	}
	return func(int) LeafFunc { return fn }
}

// MismatchError is returned when a node's recomputed hash does not equal its
// stored hash — i.e. the data does not match its own Merkle commitments (a FAIL,
// as opposed to an operational ERROR). It pinpoints the first divergence so a
// caller can report exactly which node/key is wrong. Callers distinguish FAIL
// from ERROR with: var mm *verify.MismatchError; errors.As(err, &mm).
type MismatchError struct {
	Store    string
	Node     *istore.Node
	Stored   []byte
	Computed []byte
	Depth    int
	Visited  int64
}

func (e *MismatchError) Error() string {
	key := e.Node.Key
	if len(key) > 32 {
		key = key[:32]
	}
	return fmt.Sprintf(
		"hash mismatch in store %s: %s node height=%d size=%d version=%d key=%x depth=%d visited=%d\n  stored:   %x\n  computed: %x",
		e.Store, e.Node.Layout, e.Node.Height, e.Node.Size, e.Node.Version, key, e.Depth, e.Visited, e.Stored, e.Computed)
}

// newMismatch builds a *MismatchError for a node whose recomputed hash does not
// match its stored hash. depth is the walk-stack depth (0 when unknown, as in the
// parallel fragment fold).
func newMismatch(sr *istore.StoreReader, n *istore.Node, computed []byte, depth int, visited int64) *MismatchError {
	return &MismatchError{Store: sr.Store(), Node: n, Stored: n.StoredHash, Computed: computed, Depth: depth, Visited: visited}
}

// ComputeHash recomputes a node's IAVL hash from first principles — the heart of
// verification. (Recomputed bottom-up, these node hashes yield the store root,
// which is folded into the chain's app hash; the node hash on its own carries no
// consensus meaning.) The preimage is identical across the legacy and v1 on-disk
// layouts (that is why the same root results regardless of storage format), and
// mirrors iavl's writeHashBytes:
//
//	preimage = svarint(height) ‖ svarint(size) ‖ svarint(version)
//	           ‖  (leaf)  bytes(key) ‖ bytes(sha256(value))
//	           ‖  (inner) bytes(leftChildHash) ‖ bytes(rightChildHash)
//	hash     = sha256(preimage)
//
// where svarint is a zigzag-encoded signed varint and bytes(x) is
// uvarint(len(x)) ‖ x. For a leaf the VALUE is hashed before inclusion (so the
// preimage size is bounded regardless of value size); for an inner node the
// caller supplies the already-recomputed child hashes (bottom-up), which is how
// a tamper anywhere below propagates up to a root mismatch.
func ComputeHash(n *istore.Node, leftHash, rightHash []byte) []byte {
	buf := make([]byte, 0, 160)
	buf = binary.AppendVarint(buf, int64(n.Height))
	buf = binary.AppendVarint(buf, n.Size)
	buf = binary.AppendVarint(buf, n.Version)
	if n.IsLeaf() {
		buf = appendLenPrefixed(buf, n.Key)
		vh := sha256.Sum256(n.Value)
		buf = appendLenPrefixed(buf, vh[:])
	} else {
		buf = appendLenPrefixed(buf, leftHash)
		buf = appendLenPrefixed(buf, rightHash)
	}
	h := sha256.Sum256(buf)
	return h[:]
}

// appendLenPrefixed appends uvarint(len(p)) ‖ p — the bytes(x) encoding used in
// the node hash preimage.
func appendLenPrefixed(b, p []byte) []byte {
	b = binary.AppendUvarint(b, uint64(len(p)))
	return append(b, p...)
}

// RecomputeRoot verifies the subtree rooted at root: it recomputes every node
// hash bottom-up and compares each against the node's stored hash, returning the
// recomputed root hash. It dispatches to a sequential or parallel implementation
// based on opts.Workers; both produce identical results (same root, same set of
// leaves visited). newVisitor may be nil (verify only).
//
// Errors: a *MismatchError means the data failed its own hashes (FAIL); any
// other error (a decode failure, a missing node, a canceled context, or an
// error returned by a LeafFunc) is operational (ERROR). v1 leaves carry no
// stored hash (iavl does not persist them), so their hashes are recomputed for
// their parent but not compared — the parent inner node's stored hash is the
// first checkpoint above a leaf.
func RecomputeRoot(sr *istore.StoreReader, root *istore.Node, newVisitor VisitorFactory, opts Options) ([]byte, Stats, error) {
	if root == nil {
		return nil, Stats{}, fmt.Errorf("nil root (empty tree) — caller should handle empty stores")
	}
	// live holds shared counters both the sequential and parallel walkers bump;
	// a single heartbeat goroutine reads them and calls opts.Progress on a timer,
	// giving regular "still alive" output decoupled from tree shape.
	live := &liveCounters{}
	// Total node estimate for progress: IAVL leaves = root.Size, and every inner
	// node has exactly two children, so total nodes = 2*leaves - 1.
	var total int64
	if root.Size > 0 {
		total = 2*root.Size - 1
	}
	stop := startHeartbeat(opts, live, total)
	defer stop()

	if opts.Workers > 1 && !root.IsLeaf() {
		return recomputeParallel(sr, root, newVisitor, opts, live)
	}
	var leaf LeafFunc
	if newVisitor != nil {
		leaf = newVisitor(0)
	}
	return recomputeSequential(sr, root, leaf, opts.ctx(), live)
}

// liveCounters are cumulative, global, monotonic counters bumped by the
// walker(s) and read by the heartbeat. Atomics because parallel workers share
// one instance; the per-node atomic adds are negligible against IO-bound walk
// rates.
type liveCounters struct {
	nodes  atomic.Int64
	leaves atomic.Int64
}

// startHeartbeat launches a goroutine that calls opts.Progress every interval
// with the live counters, until the returned stop() is called (deferred by the
// caller when the walk finishes). No-op if opts.Progress is nil.
func startHeartbeat(opts Options, live *liveCounters, total int64) (stop func()) {
	if opts.Progress == nil {
		return func() {}
	}
	interval := opts.ProgressInterval
	if interval <= 0 {
		interval = defaultProgressInterval
	}
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				opts.Progress(Stats{Nodes: live.nodes.Load(), Leaves: live.leaves.Load(), Total: total})
			}
		}
	}()
	return func() { close(done) }
}

// recomputeSequential walks the subtree in iterative post-order with an explicit
// stack, so memory is O(tree depth), not O(node count) — this is what lets a
// 30-deep, 59M-node mainnet store verify in tens of MB of RAM. Each frame tracks
// which of its children have been folded; a node is hashed only once both child
// hashes are known (post-order), then its hash is delivered up to its parent.
func recomputeSequential(
	sr *istore.StoreReader, root *istore.Node, onLeaf LeafFunc,
	ctx context.Context, live *liveCounters,
) ([]byte, Stats, error) {
	type frame struct {
		node  *istore.Node
		phase int       // 0: need left child, 1: need right child, 2: ready to hash
		child [2][]byte // recomputed child hashes, filled as children fold up
	}
	var stats Stats
	var result []byte
	var sinceCtxCheck int
	stack := []*frame{{node: root}}

	// deliver hands a folded-up child hash to the parent frame (or sets the final
	// result when the stack is empty, i.e. the root just folded).
	deliver := func(h []byte) {
		if len(stack) == 0 {
			result = h
			return
		}
		p := stack[len(stack)-1]
		p.child[p.phase] = h
		p.phase++
	}

	for len(stack) > 0 {
		if len(stack) > stats.MaxDepth {
			stats.MaxDepth = len(stack)
		}
		f := stack[len(stack)-1]

		if f.node.IsLeaf() {
			h := ComputeHash(f.node, nil, nil)
			stats.Nodes++
			stats.Leaves++
			if live != nil {
				live.nodes.Add(1)
				live.leaves.Add(1)
			}
			// v1 leaves have no stored hash; only compare when one is present.
			if len(f.node.StoredHash) > 0 && !bytes.Equal(h, f.node.StoredHash) {
				return nil, stats, newMismatch(sr, f.node, h, len(stack), stats.Nodes)
			}
			if onLeaf != nil {
				if err := onLeaf(f.node); err != nil {
					return nil, stats, fmt.Errorf("leaf callback at key %x: %w", f.node.Key, err)
				}
			}
			stack = stack[:len(stack)-1]
			deliver(h)
		} else {
			switch f.phase {
			case 0, 1: // descend into the not-yet-visited child
				ref := f.node.Left
				if f.phase == 1 {
					ref = f.node.Right
				}
				child, err := sr.Resolve(ref)
				if err != nil {
					return nil, stats, fmt.Errorf("resolving %s child of %s node (h=%d v=%d): %w", ref, f.node.Layout, f.node.Height, f.node.Version, err)
				}
				stack = append(stack, &frame{node: child})
			case 2: // both children folded; hash this node and fold it up
				h := ComputeHash(f.node, f.child[0], f.child[1])
				stats.Nodes++
				if live != nil {
					live.nodes.Add(1)
				}
				if len(f.node.StoredHash) > 0 && !bytes.Equal(h, f.node.StoredHash) {
					return nil, stats, newMismatch(sr, f.node, h, len(stack), stats.Nodes)
				}
				stack = stack[:len(stack)-1]
				deliver(h)
			}
		}

		// Poll for cancellation on an interval — cheap, bounded latency.
		sinceCtxCheck++
		if sinceCtxCheck >= ctxCheckEvery {
			sinceCtxCheck = 0
			if err := ctx.Err(); err != nil {
				return nil, stats, err
			}
		}
	}
	return result, stats, nil
}

// --- parallel walk ---

// fragNode is an interior node of the "fragment": the part of the tree ABOVE the
// frontier where subtrees are handed to workers. After the workers verify their
// frontier subtrees, the fragment is folded from their roots to produce the
// overall root. leftIdx/rightIdx index into the frontier results when the
// corresponding child is a frontier subtree (left/right == nil).
type fragNode struct {
	node              *istore.Node
	left, right       *fragNode
	leftIdx, rightIdx int
}

// recomputeParallel verifies with opts.Workers concurrent subtree walkers. The
// tree is split at a shallow frontier (~4×workers subtrees, capped at 64; AVL
// balance keeps their sizes within a small factor), each worker verifies whole
// frontier subtrees sequentially (reusing recomputeSequential), and the interior
// fragment above the frontier is folded last from the workers' verified subtree
// hashes.
// Verification is identical to sequential — every node is still hashed and
// compared — so the recomputed root must still match; the win is purely that
// concurrent workers multiply effective disk queue depth on an IO-bound walk.
func recomputeParallel(
	sr *istore.StoreReader, root *istore.Node, newVisitor VisitorFactory,
	opts Options, live *liveCounters,
) ([]byte, Stats, error) {
	fragRoot, rootIdx, frontier, err := buildFrontier(sr, root, opts.Workers)
	if err != nil {
		return nil, Stats{}, fmt.Errorf("building parallel frontier: %w", err)
	}
	results, stats, err := runFrontierWorkers(sr, frontier, newVisitor, opts, live)
	if err != nil {
		return nil, Stats{}, err
	}
	if fragRoot == nil {
		// The whole tree fit under the frontier as a single subtree.
		return results[rootIdx], stats, nil
	}
	h, err := foldFragment(sr, fragRoot, results, &stats)
	if err != nil {
		return nil, stats, err
	}
	return h, stats, nil
}

// buildFrontier descends the tree to a shallow depth, collecting the subtree
// roots to hand to workers (the returned frontier) and the interior fragment
// above them. It reads only the shallow upper nodes, so it is cheap. When the
// whole tree fits under the frontier as a single subtree, fragRoot is nil and the
// returned index is that subtree's slot in the frontier.
func buildFrontier(sr *istore.StoreReader, root *istore.Node, workers int) (*fragNode, int, []*istore.Node, error) {
	target := 4 * workers
	if target > 64 {
		target = 64
	}
	var frontier []*istore.Node
	var build func(n *istore.Node, depth int) (*fragNode, int, error)
	build = func(n *istore.Node, depth int) (*fragNode, int, error) {
		if n.IsLeaf() || (1<<depth) >= target {
			frontier = append(frontier, n)
			return nil, len(frontier) - 1, nil // a frontier leaf-of-the-fragment
		}
		l, err := sr.Resolve(n.Left)
		if err != nil {
			return nil, 0, err
		}
		r, err := sr.Resolve(n.Right)
		if err != nil {
			return nil, 0, err
		}
		lf, li, err := build(l, depth+1)
		if err != nil {
			return nil, 0, err
		}
		rf, ri, err := build(r, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return &fragNode{node: n, left: lf, right: rf, leftIdx: li, rightIdx: ri}, 0, nil
	}
	fragRoot, rootIdx, err := build(root, 0)
	return fragRoot, rootIdx, frontier, err
}

// runFrontierWorkers verifies the frontier subtrees concurrently with opts.Workers
// goroutines, each reusing recomputeSequential and sharing the live counters (so
// the single heartbeat sees global progress). It returns the per-frontier
// recomputed hashes and the merged stats, or the first error/cancellation seen.
func runFrontierWorkers(
	sr *istore.StoreReader, frontier []*istore.Node, newVisitor VisitorFactory,
	opts Options, live *liveCounters,
) ([][]byte, Stats, error) {
	ctx := opts.ctx()
	results := make([][]byte, len(frontier))
	workerStats := make([]Stats, opts.Workers)
	jobs := make(chan int)
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	setErr := func(e error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
	}
	failed := func() bool {
		errMu.Lock()
		defer errMu.Unlock()
		return firstErr != nil
	}
	for w := range opts.Workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			var leaf LeafFunc
			if newVisitor != nil {
				leaf = newVisitor(w)
			}
			for idx := range jobs {
				if failed() || ctx.Err() != nil {
					continue // drain remaining jobs quickly on failure/cancel
				}
				h, st, err := recomputeSequential(sr, frontier[idx], leaf, ctx, live)
				if err != nil {
					setErr(err)
					continue
				}
				results[idx] = h
				ws := &workerStats[w]
				ws.Nodes += st.Nodes
				ws.Leaves += st.Leaves
				if st.MaxDepth > ws.MaxDepth {
					ws.MaxDepth = st.MaxDepth
				}
			}
		}(w)
	}
	for i := range frontier {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return nil, Stats{}, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, Stats{}, err
	}
	var stats Stats
	for i := range workerStats {
		stats.Nodes += workerStats[i].Nodes
		stats.Leaves += workerStats[i].Leaves
		if workerStats[i].MaxDepth > stats.MaxDepth {
			stats.MaxDepth = workerStats[i].MaxDepth
		}
	}
	return results, stats, nil
}

// foldFragment folds the interior fragment from the workers' verified subtree
// hashes (results), hashing and checking each fragment node bottom-up. It adds
// the fragment nodes it hashes to stats.
func foldFragment(sr *istore.StoreReader, f *fragNode, results [][]byte, stats *Stats) ([]byte, error) {
	var lh, rh []byte
	var err error
	if f.left != nil {
		lh, err = foldFragment(sr, f.left, results, stats)
	} else {
		lh = results[f.leftIdx]
	}
	if err != nil {
		return nil, err
	}
	if f.right != nil {
		rh, err = foldFragment(sr, f.right, results, stats)
	} else {
		rh = results[f.rightIdx]
	}
	if err != nil {
		return nil, err
	}
	h := ComputeHash(f.node, lh, rh)
	stats.Nodes++
	if len(f.node.StoredHash) > 0 && !bytes.Equal(h, f.node.StoredHash) {
		return nil, newMismatch(sr, f.node, h, 0, stats.Nodes)
	}
	return h, nil
}

// Result is the outcome of verifying one store at one version — the structured
// value importers consume instead of juggling several return values.
type Result struct {
	Store          string
	CommitVersion  int64  // the multistore commit version verified
	StoreVersion   int64  // this store's own version at that commit
	RootDesc       string // how the root was located (diagnostic)
	RecomputedRoot []byte // nil for an empty store
	CommittedRoot  []byte // the store's hash from CommitInfo
	RootMatch      bool   // RecomputedRoot == CommittedRoot
	AppHash        []byte // recomputed multistore app hash (compare to header)
	Stats          Stats
}

// VerifyStore is the high-level entry point: verify one store at a version end to
// end. It reads CommitInfo, computes the app hash, locates and recomputes the
// store's root, and compares it against the committed root — returning a Result.
//
// It deliberately does NOT fetch or compare a block header: that needs network
// and a trust choice the library should not make. Compare Result.AppHash against
// Header.AppHash of block (CommitVersion+1) yourself (see AppHash's doc).
//
// version == 0 means "latest" (read from s/latest). newVisitor rides the verified
// walk for extraction; pass nil to verify only. A *MismatchError return is a FAIL
// (data does not match its hashes); other errors are operational (ERROR).
func VerifyStore(kv istore.KV, store string, version int64, newVisitor VisitorFactory, opts Options) (*Result, error) {
	if version == 0 {
		v, raw, err := istore.LatestVersion(kv)
		if err != nil || raw == nil {
			return nil, fmt.Errorf("reading s/latest: %w", err)
		}
		version = v
	}
	ci, err := istore.GetCommitInfo(kv, version)
	if err != nil {
		return nil, err
	}
	var si *istore.StoreInfo
	for i := range ci.StoreInfos {
		if ci.StoreInfos[i].Name == store {
			si = &ci.StoreInfos[i]
			break
		}
	}
	if si == nil {
		return nil, fmt.Errorf("store %q not present in CommitInfo s/%d", store, version)
	}

	res := &Result{
		Store:         store,
		CommitVersion: version,
		StoreVersion:  si.CommitID.Version,
		CommittedRoot: si.CommitID.Hash,
		AppHash:       AppHash(ci),
	}

	sr := istore.NewStoreReader(kv, store)
	root, how, err := sr.FindRoot(si.CommitID.Version)
	if err != nil {
		return nil, err
	}
	res.RootDesc = how
	if root == nil {
		// Empty store: nothing to recompute. Treat as matching iff the committed
		// hash is also empty (best-effort; empty stores are rare in practice).
		res.RootMatch = len(res.CommittedRoot) == 0
		return res, nil
	}

	hash, stats, err := RecomputeRoot(sr, root, newVisitor, opts)
	if err != nil {
		return nil, err // MismatchError (FAIL) or operational (ERROR); caller classifies
	}
	res.RecomputedRoot = hash
	res.Stats = stats
	res.RootMatch = bytes.Equal(hash, res.CommittedRoot)
	return res, nil
}
