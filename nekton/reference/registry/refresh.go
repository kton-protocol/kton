package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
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

// span is where a line sits in its store file: the bytes between two newlines (or the file's start,
// or the end of an unterminated last piece), untrimmed. The snapshot (snapshot.go) records it.
type span struct{ off, n int64 }

// srcLine is one record line as read: its file, where it sits there, and what it parsed to.
type srcLine struct {
	path string
	at   span
	of   objectFile
}

// splitMarked parses the bytes of one store file the way readSubnekton does and says how far they
// can be marked as read. Lines up to the last newline are complete. An unterminated last piece is
// parsed too, exactly as Open parses it: if it is a record it is returned and the mark covers it; if
// not, it is counted as torn (unreadable now, as Open counts it) but left outside the mark, so the
// writer's next append - which completes it into a line of its own - is read again then. base is the
// offset of b in its file; the spans returned are offsets in the file.
func splitMarked(path string, b []byte, base int64) (recs []objectFile, at []span, unreadable, torn int, size int64, fragment bool) {
	cut := bytes.LastIndexByte(b, '\n') + 1
	recs, at, unreadable = parseLines(path, b[:cut], base)
	size = int64(cut)
	if frag := strings.TrimSpace(string(b[cut:])); frag != "" {
		var of objectFile
		if err := parseRecordLine(frag, &of); err != nil {
			fmt.Fprintf(os.Stderr, "warning: skipping unreadable record in %s: %v (`nekton verify --store` lists it)\n", path, err)
			torn = 1
		} else {
			recs = append(recs, of)
			at = append(at, span{base + int64(cut), int64(len(b) - cut)})
			size, fragment = int64(len(b)), true
		}
	}
	return recs, at, unreadable, torn, size, fragment
}

// parseLines is readSubnekton's loop over complete lines, also saying where each record line sits.
func parseLines(path string, b []byte, base int64) (out []objectFile, at []span, unreadable int) {
	for start := 0; start < len(b); {
		end := bytes.IndexByte(b[start:], '\n')
		if end < 0 {
			end = len(b)
		} else {
			end += start
		}
		if line := strings.TrimSpace(string(b[start:end])); line != "" {
			var of objectFile
			if err := parseRecordLine(line, &of); err != nil {
				fmt.Fprintf(os.Stderr, "warning: skipping unreadable record in %s: %v (`nekton verify --store` lists it)\n", path, err)
				unreadable++
			} else {
				out = append(out, of)
				at = append(at, span{base + int64(start), int64(end - start)})
			}
		}
		start = end + 1
	}
	return out, at, unreadable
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

// readStoreMarked is readStoreExcept without exclusions, also returning a mark per file, the torn
// count per file, and every record line as read (for the snapshot). Open uses it, so a registry it
// returns can be refreshed.
func readStoreMarked(objectsDir string) (recs []Record, unreadable int, marks map[string]fileMark, torn map[string]int, src []srcLine, err error) {
	files, err := recordFiles(objectsDir)
	if err != nil {
		return nil, 0, nil, nil, nil, err
	}
	marks, torn = map[string]fileMark{}, map[string]int{}
	for _, p := range files {
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			continue // as readSubnekton: a file that cannot be read contributes nothing
		}
		ofs, at, bad, t, size, frag := splitMarked(p, b, 0)
		marks[p] = fileMark{size: size, sum: sha256.Sum256(b[:size]), unreadable: bad, fragment: frag}
		if t > 0 {
			torn[p] = t
		}
		unreadable += bad + t
		for i, of := range ofs {
			recs = append(recs, Record{ClaimID: of.ClaimID, Envelope: of.Envelope, fileScope: scopeOfFile(p), filed: true})
			src = append(src, srcLine{path: p, at: at[i], of: of})
		}
	}
	return recs, unreadable, marks, torn, src, nil
}

// Refresh brings the registry up to date with what was appended to its store, or to its sources for
// a union, since it last read them, and reports how many record lines it applied. Lines this registry
// wrote itself (Add, Write) were applied when it wrote them and are not applied twice. It returns
// ErrNeedsReopen, with the registry unchanged, if a store or source changed before any point already
// read (rewritten, shortened, gone) or its numbering changed. It refuses a write registry
// (OpenForWrite), a read that left scopes out (OpenExcluding), and a union that names one source twice.
//
// Positions after a Refresh, by how the registry was opened:
//   - Open, or OpenUnion of one source whose .seq a writer persisted: the store's own positions and
//     epoch, as a fresh open reports them. If that numbering was replaced since, ErrNeedsReopen.
//   - OpenUnion of one source without a persisted .seq (a fresh clone, as kton-cockpit reads
//     federated sources): the registry numbers in memory and Refresh continues that numbering; nothing
//     is written into the source.
//   - OpenUnion of several sources, or OpenUnionKeep: the union numbers records as it indexes them,
//     and Refresh numbers new ones above everything it holds.
//
// In the last two cases a fresh open numbers again under a new epoch, while Refresh keeps the epoch:
// every record delivered before keeps its position, and a cursor taken before a Refresh, passed to
// Records(since) after it, yields exactly what the Refresh added. A union's source list is fixed when
// it is opened; to add a source, open a new union.
func (r *Registry) Refresh() (int, error) {
	if r.marks == nil {
		return 0, fmt.Errorf("Refresh: this registry is not a whole read of one store (a union of several, an exclusion or a write registry); open the store again instead")
	}
	files, contents, err := readContents(r.storeDirs()...)
	if err != nil {
		return 0, err
	}
	tails, err := r.scanTails(files, contents)
	if err != nil {
		return 0, err
	}
	if err := r.checkNumbering(); err != nil {
		return 0, err
	}
	return r.applyTails(tails)
}

// readContents reads every record file of a store. A file that cannot be read means reopen: Open
// skips it, so what it holds is not known.
func readContents(objectsDirs ...string) ([]string, map[string][]byte, error) {
	var files []string
	for _, d := range objectsDirs {
		fs, err := recordFiles(d)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, fs...)
	}
	contents := make(map[string][]byte, len(files))
	for _, p := range files {
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil, nil, fmt.Errorf("%w: %s cannot be read: %v", ErrNeedsReopen, p, rerr)
		}
		contents[p] = b
	}
	return files, contents, nil
}

// tail is what follows one file's mark: its new lines and the mark after them.
type tail struct {
	path string
	mark fileMark
	recs []objectFile
	at   []span
	torn int
}

// scanTails checks every mark against the store's bytes and returns what follows each one, one tail
// per file. A file shorter than its mark, gone, or whose bytes before the mark hash differently means
// ErrNeedsReopen. Each file's bytes are hashed once: up to the old mark for the check, then on to the
// new one. It changes nothing.
func (r *Registry) scanTails(files []string, contents map[string][]byte) ([]tail, error) {
	present := map[string]bool{}
	var tails []tail
	for _, p := range files {
		present[p] = true
		b := contents[p]
		m, known := r.marks[p]
		from := int64(0)
		h := sha256.New()
		if known {
			if int64(len(b)) < m.size {
				return nil, fmt.Errorf("%w: %s is shorter than what was read", ErrNeedsReopen, p)
			}
			h.Write(b[:m.size])
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			if sum != m.sum {
				return nil, fmt.Errorf("%w: %s changed before the point read", ErrNeedsReopen, p)
			}
			from = m.size
			if m.fragment && from < int64(len(b)) && b[from] != '\n' {
				return nil, fmt.Errorf("%w: %s: bytes were appended directly onto a line already read", ErrNeedsReopen, p)
			}
		}
		ofs, at, bad, t, size, frag := splitMarked(p, b[from:], from)
		h.Write(b[from : from+size])
		nm := fileMark{size: from + size, unreadable: m.unreadable + bad, fragment: frag}
		copy(nm.sum[:], h.Sum(nil))
		if size == 0 && !frag {
			nm.fragment = m.fragment && from == int64(len(b))
		}
		tails = append(tails, tail{path: p, mark: nm, recs: ofs, at: at, torn: t})
	}
	for p := range r.marks {
		if !present[p] {
			return nil, fmt.Errorf("%w: %s is gone", ErrNeedsReopen, p)
		}
	}
	return tails, nil
}

// storeDirs are the objects directories this registry reads: its sources for a union, else its own.
func (r *Registry) storeDirs() []string {
	if r.sources != nil {
		return r.sources
	}
	return []string{r.objectsDir}
}

// numbered says whether the registry holds positions from the store's numbering. One holding nothing
// numbered yet (an empty store) has nothing to renumber.
func (r *Registry) numbered() bool { return len(r.feed) > 0 || len(r.deferred) > 0 }

// checkNumbering: positions belong to one numbering. If .seq was lost or replaced since this registry
// read it, a fresh Open numbers every line again under a new epoch, and positions held here mean
// nothing in it.
func (r *Registry) checkNumbering() error {
	if r.union || r.memSeq != nil {
		return nil // numbered by this registry itself, not by a store
	}
	if r.numbered() && core.ReadSeqMap(filepath.Join(r.dir, seqFileName)).Epoch != r.epoch {
		return r.numberingChanged()
	}
	return nil
}

// numberingChanged says which way the numbering differs (kton-review nit on #340): a .seq with another
// epoch was replaced; a missing or unreadable one, or one without an epoch, reads as a new random
// numbering on every read, so the store has no persisted numbering to refresh against.
func (r *Registry) numberingChanged() error {
	p := filepath.Join(r.dir, seqFileName)
	if !seqPersisted(p) {
		return fmt.Errorf("%w: the store has no persisted numbering (no readable %s with an epoch), and only a numbering a writer persisted can be refreshed", ErrNeedsReopen, seqFileName)
	}
	return fmt.Errorf("%w: the store's numbering (%s) was replaced", ErrNeedsReopen, seqFileName)
}

// seqPersisted says whether a store has a numbering a writer persisted: a readable .seq with an epoch.
// ReadSeqMap reads anything else as a new, random numbering.
func seqPersisted(p string) bool {
	var on struct {
		Epoch string         `json:"epoch"`
		Seq   map[string]int `json:"seq"`
	}
	b, err := os.ReadFile(p)
	return err == nil && json.Unmarshal(b, &on) == nil && on.Seq != nil && on.Epoch != ""
}

// applyTails applies what scanTails found. Everything that can fail comes first - collecting the new
// lines, issuing their positions (which writes .seq under the store's lock when lines arrived without
// one), reading the root - and the registry is changed only after all of it succeeded. A Refresh that
// fails changes nothing, so the next one reads the same lines again (kton-review F1 on #339: marks
// moved before a failed position write lost those lines for good).
func (r *Registry) applyTails(tails []tail) (int, error) {
	epoch := r.epoch
	numbered := r.numbered()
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
	if len(pending) > 0 && !r.union { // a union's new records get positions as settle indexes them
		keys := make([]string, 0, len(pending))
		for _, rec := range pending {
			keys = append(keys, core.EnvelopeKey(rec.Envelope))
		}
		var seqs map[string]int
		var err error
		if r.memSeq != nil {
			// The registry's own numbering, continued. Positions it issues before a later step fails
			// are the ones the next Refresh issues to the same lines again.
			r.memSeq.Assign(keys)
			seqs = r.memSeq.Seq
		} else {
			seqs, err = r.resolveSeqs(keys, r.persistSeqs)
		}
		if err != nil {
			r.epoch = epoch
			return 0, err
		}
		if numbered && r.epoch != epoch { // replaced between the check and the read under the lock
			r.epoch = epoch
			return 0, r.numberingChanged()
		}
		for i := range pending {
			pending[i].Seq = seqs[core.EnvelopeKey(pending[i].Envelope)]
		}
	}
	root := r.root
	if !r.union { // a union has no root of its own
		var err error
		if root, err = readRoot(r.objectsDir); err != nil {
			return 0, err
		}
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
		r.keep = r.unionKeep // OpenUnionKeep's filter holds for the tail as it held on open
		r.settle(pending)
		for _, rec := range append([]Record(nil), r.records[before:]...) {
			r.settleDeferred(rec.ClaimID)
		}
		r.keep = nil
		r.dropped = r.refusedLines + r.deferredLineCount()
	}
	// Read whole, as Open reads them after settling: small, and never feeding into a record's validity.
	if r.union {
		r.material = map[string][]VerificationMaterial{}
		for _, d := range r.sources {
			mergeMaterial(r.material, readAllMaterial(d))
		}
	} else {
		r.material = readAllMaterialExcept(r.objectsDir, nil)
	}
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
