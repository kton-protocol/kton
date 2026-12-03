package registry

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"kton.dev/plankton/core"
)

// Refreshing an open registry (kton-coordination 03.12., the cost of an open per record; design
// reviewed by kton-review, step 3).
//
// A store is append-only: a line, once written, does not change. Open reads, admits and settles every
// line, so a process that keeps one registry and opens it again to see what is new pays for the whole
// history each time. Refresh reads only what was appended to each store file since this registry last
// read it, and settles those lines on top of what it already holds - the way Add settles one line on a
// live registry - so a long-lived reader pays per new line.
//
// Whether the old bytes are still the bytes this registry read is decided by the bytes, never assumed:
// for every file the registry keeps a mark (how far it read, the sha256 of those bytes). Refresh
// re-hashes each file up to its mark; a file that is shorter, missing, or whose prefix hashes
// differently (a rewrite, a git checkout or merge, a repair) means the held state may describe bytes
// that are gone, and Refresh refuses with ErrNeedsReopen rather than guess. A new file is read whole.
//
// The property: after Refresh, the registry answers exactly as a fresh Open of the same bytes would -
// the same records and positions (Records, Seq, MaxSeq, Epoch), the same counters (Len, Deferred,
// Dropped, Unreadable) and the same lookups. refresh_test.go checks it with every store cut at every
// line boundary.

// ErrNeedsReopen says the store's bytes changed somewhere this registry had already read, so its state
// can no longer be brought up to date by reading what was appended: open the store again.
var ErrNeedsReopen = errors.New("the store changed before the point this registry read it to; open it again")

// fileMark is how far a registry has read one store file.
type fileMark struct {
	size       int64    // bytes read and applied
	sum        [32]byte // sha256 of those bytes
	unreadable int      // lines within them that did not parse as a record
	// fragment: the file ended without a newline and its last, unterminated piece parsed as a record,
	// so it was applied, as Open applies it. size then ends inside a line, and the next bytes must be
	// the newline a writer puts before its own line (appendSubnekton isolates a torn tail); anything
	// else has turned the applied piece into a different line.
	fragment bool
}

// splitMarked parses the bytes of one store file the way readSubnekton does and says how far they
// can be marked as read. Lines up to the last newline are complete. An unterminated last piece is
// parsed too, exactly as Open parses it: if it is a record it is returned and the mark covers it; if
// not, it is counted as torn (unreadable now, as Open counts it) but left outside the mark, so the
// writer's next append - which completes it into a line of its own - is read again then.
func splitMarked(path string, b []byte) (recs []objectFile, unreadable, torn int, size int64, fragment bool) {
	cut := bytes.LastIndexByte(b, '\n') + 1
	recs, unreadable = parseLines(path, string(b[:cut]))
	size = int64(cut)
	if frag := strings.TrimSpace(string(b[cut:])); frag != "" {
		var of objectFile
		if err := parseRecordLine(frag, &of); err != nil {
			fmt.Fprintf(os.Stderr, "warning: skipping unreadable record in %s: %v (`nekton verify --store` lists it)\n", path, err)
			torn = 1
		} else {
			recs = append(recs, of)
			size, fragment = int64(len(b)), true
		}
	}
	return recs, unreadable, torn, size, fragment
}

// parseLines is readSubnekton's loop over complete lines.
func parseLines(path, data string) (out []objectFile, unreadable int) {
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var of objectFile
		if err := parseRecordLine(line, &of); err != nil {
			fmt.Fprintf(os.Stderr, "warning: skipping unreadable record in %s: %v (`nekton verify --store` lists it)\n", path, err)
			unreadable++
			continue
		}
		out = append(out, of)
	}
	return out, unreadable
}

// recordFiles lists a store's record files in store order, and refuses the legacy layout as Open does.
func recordFiles(objectsDir string) ([]string, error) {
	var nektons, legacy []string
	if err := filepath.WalkDir(objectsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		switch {
		case d.IsDir():
		case strings.HasSuffix(p, ".nekton.jsonl"):
			nektons = append(nektons, p)
		case legacyLayout.MatchString(filepath.ToSlash(p)):
			legacy = append(legacy, p)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(legacy) > 0 {
		return nil, legacyLayoutError(objectsDir, len(legacy), legacy[0])
	}
	sort.Strings(nektons)
	return nektons, nil
}

// readStoreMarked is readStoreExcept without exclusions, also returning a mark per file and the torn
// count per file. Open uses it, so a registry it returns can be refreshed.
func readStoreMarked(objectsDir string) (recs []Record, unreadable int, marks map[string]fileMark, torn map[string]int, err error) {
	files, err := recordFiles(objectsDir)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	marks, torn = map[string]fileMark{}, map[string]int{}
	for _, p := range files {
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			continue // as readSubnekton: a file that cannot be read contributes nothing
		}
		ofs, bad, t, size, frag := splitMarked(p, b)
		marks[p] = fileMark{size: size, sum: sha256.Sum256(b[:size]), unreadable: bad, fragment: frag}
		if t > 0 {
			torn[p] = t
		}
		unreadable += bad + t
		for _, of := range ofs {
			recs = append(recs, Record{ClaimID: of.ClaimID, Envelope: of.Envelope, fileScope: scopeOfFile(p), filed: true})
		}
	}
	return recs, unreadable, marks, torn, nil
}

// Refresh brings the registry up to date with what was appended to its store since it last read it,
// and reports how many record lines it applied. Lines this registry wrote itself (Add, Write) were
// applied when it wrote them and are not applied twice. It returns ErrNeedsReopen if the store changed
// before any point already read, and refuses a registry that is not a whole-store Open: a write
// registry (OpenForWrite), a union, or a read that left scopes out.
func (r *Registry) Refresh() (int, error) {
	if r.marks == nil {
		return 0, fmt.Errorf("Refresh: this registry was not opened whole with Open (a union, an exclusion or a write registry); open the store again instead")
	}
	files, err := recordFiles(r.objectsDir)
	if err != nil {
		return 0, err
	}
	present := map[string]bool{}
	type tail struct {
		path string
		mark fileMark
		recs []objectFile
		torn int
	}
	var tails []tail
	for _, p := range files {
		present[p] = true
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return 0, fmt.Errorf("%w: %s cannot be read: %v", ErrNeedsReopen, p, rerr)
		}
		m, known := r.marks[p]
		from := int64(0)
		if known {
			if int64(len(b)) < m.size || sha256.Sum256(b[:m.size]) != m.sum {
				return 0, fmt.Errorf("%w: %s", ErrNeedsReopen, p)
			}
			from = m.size
			if m.fragment && from < int64(len(b)) && b[from] != '\n' {
				return 0, fmt.Errorf("%w: %s: bytes were appended directly onto a line already read", ErrNeedsReopen, p)
			}
		}
		ofs, bad, t, size, frag := splitMarked(p, b[from:])
		nm := fileMark{size: from + size, sum: sha256.Sum256(b[:from+size]), unreadable: m.unreadable + bad, fragment: frag}
		if size == 0 && !frag {
			nm.fragment = m.fragment && from == int64(len(b))
		}
		tails = append(tails, tail{path: p, mark: nm, recs: ofs, torn: t})
	}
	for p := range r.marks {
		if !present[p] {
			return 0, fmt.Errorf("%w: %s is gone", ErrNeedsReopen, p)
		}
	}

	// Positions belong to one numbering. If .seq was lost or replaced since this registry read it, a
	// fresh Open numbers every line again under a new epoch, and positions held here mean nothing in
	// it. A registry holding nothing numbered yet (an empty store) has nothing to renumber.
	epoch := r.epoch
	numbered := len(r.feed) > 0 || len(r.deferred) > 0
	if numbered && core.ReadSeqMap(filepath.Join(r.dir, seqFileName)).Epoch != epoch {
		return 0, fmt.Errorf("%w: the store's numbering (%s) was replaced", ErrNeedsReopen, seqFileName)
	}

	// Everything that can fail comes first - collecting the new lines, issuing their positions (which
	// writes .seq under the store's lock when lines arrived without one), reading the root - and the
	// registry is changed only after all of it succeeded. A Refresh that fails changes nothing, so the
	// next one reads the same lines again (kton-review F1 on #339: marks moved before a failed position
	// write lost those lines for good).
	own := map[string]map[string]int{}
	for p, m := range r.own {
		own[p] = map[string]int{}
		for k, n := range m {
			own[p][k] = n
		}
	}
	var pending []Record
	unreadable := 0
	torn := map[string]int{}
	for _, t := range tails {
		for _, of := range t.recs {
			if k := ownKey(of); own[t.path][k] > 0 {
				own[t.path][k]--
				continue
			}
			pending = append(pending, Record{ClaimID: of.ClaimID, Envelope: of.Envelope, fileScope: scopeOfFile(t.path), filed: true})
		}
		if t.torn > 0 {
			torn[t.path] = t.torn
		}
		unreadable += t.mark.unreadable + t.torn
	}
	if len(pending) > 0 {
		keys := make([]string, 0, len(pending))
		for _, rec := range pending {
			keys = append(keys, core.EnvelopeKey(rec.Envelope))
		}
		seqs, err := r.resolveSeqs(keys, r.persistSeqs)
		if err != nil {
			r.epoch = epoch
			return 0, err
		}
		if numbered && r.epoch != epoch { // replaced between the check above and the read under the lock
			r.epoch = epoch
			return 0, fmt.Errorf("%w: the store's numbering (%s) was replaced", ErrNeedsReopen, seqFileName)
		}
		for i := range pending {
			pending[i].Seq = seqs[core.EnvelopeKey(pending[i].Envelope)]
		}
	}
	root, err := readRoot(r.objectsDir)
	if err != nil {
		return 0, err
	}

	// From here on nothing fails.
	for _, t := range tails {
		r.marks[t.path] = t.mark
	}
	r.torn, r.unreadable, r.own = torn, unreadable, nil
	if len(pending) > 0 {
		// ALL files' new lines in ONE settle (kton-review: a new claim in one scope can name as its
		// seed or prev a claim that is new in another file). Then the old deferred state: whatever
		// waited for a record that has just been indexed is retried, and so on down the chain.
		before := len(r.records)
		r.settle(pending)
		for _, rec := range append([]Record(nil), r.records[before:]...) {
			r.settleDeferred(rec.ClaimID)
		}
		r.dropped = r.refusedLines + r.deferredLineCount()
	}
	// Read whole, as Open reads them after settling: small, and never feeding into a record's validity.
	r.material = readAllMaterialExcept(r.objectsDir, nil)
	r.root = root
	return len(pending), nil
}

// noteOwnLine records a line this registry appended itself, so Refresh does not apply it again.
func (r *Registry) noteOwnLine(path string, of objectFile) {
	if r.marks == nil {
		return
	}
	if r.own == nil {
		r.own = map[string]map[string]int{}
	}
	if r.own[path] == nil {
		r.own[path] = map[string]int{}
	}
	r.own[path][ownKey(of)]++
}

func ownKey(of objectFile) string { return of.ClaimID + "\x00" + core.EnvelopeKey(of.Envelope) }

// countDeferredLine counts one store line of a claim that is deferred: Open counts every such line
// in Dropped, so a refreshed registry must too.
func (r *Registry) countDeferredLine(id string) {
	if r.deferredLines == nil {
		r.deferredLines = map[string]int{}
	}
	r.deferredLines[id]++
}

func (r *Registry) deferredLineCount() int {
	n := 0
	for _, c := range r.deferredLines {
		n += c
	}
	return n
}
