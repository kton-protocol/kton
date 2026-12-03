package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"

	"kton.dev/plankton/core"
)

// Persisted open snapshots (kton-coordination 03.12., the cost of an open per record, step 3b; format
// picked by kton-review).
//
// Open reads, admits and settles every line of a store, so each new process pays for the whole
// history. A store is append-only, so most of that work was already done by the last Open. After a
// whole-store Open, the settled state is kept in the user's cache directory, with the same per-file
// marks Refresh uses. The next Open of the same store restores that state and settles only the lines
// after the marks, as Refresh does.
//
// The snapshot holds DERIVED data only: positions, ids, the index maps, the deferred state, counters,
// and, for every record, where in the store its bytes are (file, offset, length). It holds no signed
// bytes. Every envelope a restored registry serves is parsed from the store's own bytes, the same
// bytes the marks' sha256 has just covered, so there is one source of signed bytes.
//
// What decides that a snapshot may be used is the store, never the snapshot's say-so:
//   - every file's bytes up to its mark must hash to the recorded digest, now (else a full Open);
//   - the store's numbering (.seq) must still have the snapshot's epoch;
//   - every line the snapshot points at must start after a newline (or at the file's start), end at a
//     newline (or at the mark's applied fragment), parse, and carry the claimId the snapshot says;
//     a stale or buggy mapping (a wrong offset, a shifted entry) is then a full Open, never a record
//     served under another id (kton-review);
//   - the snapshot file's own sha256 must match (a torn or damaged cache file is a full Open).
// Any failure, of any kind, falls back to a full Open, which then writes a fresh snapshot. A snapshot
// can make an Open slower, never different: refresh_test.go and snapshot_test.go check that an Open
// from a snapshot answers exactly as a full Open, with stores cut at every line.
//
// Where: os.UserCacheDir()/kton/nekton-open/<store>.<rules>.snap - not in the store, which is
// committed and copied between machines; a snapshot is the reader's own state. <store> is a hash of
// the store's absolute path, <rules> identifies snapshotRules and this build's kton.dev/nekton code
// (rulesID says exactly how), so a snapshot written by another build is never read. Disabled on wasm, by
// KTON_NO_CACHE=1, and for stores under snapshotMinBytes, which open fast without one. Audit paths
// (verify --store, RefusedLines, ReadPosition) never read a snapshot.

// snapshotRules is bumped whenever admission, settle or the snapshot layout changes what an Open
// yields, so a snapshot written under other rules is never read.
const snapshotRules = "1"

// snapshotMinBytes: a store smaller than this opens fast without a snapshot, and none is written.
// A variable so tests can snapshot every store.
var snapshotMinBytes int64 = 1 << 20

// snapshotDir is where snapshots live; a variable so tests keep theirs out of the user's cache.
var snapshotDir = func() (string, error) {
	if runtime.GOOS == "js" || os.Getenv("KTON_NO_CACHE") != "" {
		return "", errors.New("snapshots disabled")
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "kton", "nekton-open"), nil
}

const snapshotMagic = "nekton open snapshot\n"

// rulesID names the rules and the build a snapshot was written under, or "" when the build cannot
// be told apart from others, and then no snapshot is read or written. It hashes snapshotRules and the
// kton.dev/nekton code this binary holds: its module path, version and checksum, and those of a
// replacement. Code without a module checksum - nekton replaced by a local tree or a go.work (how
// kton-cockpit builds against a kton checkout), a development build, a test binary - is not pinned by
// its version: two such builds of different code report the same one (kton-review F1 on #341). For
// those the executable's own size and modification time are hashed too, so a rebuilt binary never
// reads its predecessor's snapshot.
func rulesID() string {
	bi, _ := debug.ReadBuildInfo()
	return rulesFor(bi, func() (string, os.FileInfo, error) {
		exe, err := os.Executable()
		if err != nil {
			return "", nil, err
		}
		fi, err := os.Stat(exe)
		return exe, fi, err
	})
}

// rulesFor is rulesID for a given build and executable, apart for tests.
func rulesFor(bi *debug.BuildInfo, executable func() (string, os.FileInfo, error)) string {
	h := sha256.New()
	h.Write([]byte(snapshotRules))
	pinned := false
	if bi != nil {
		mod := &bi.Main
		for _, d := range bi.Deps {
			if d.Path == "kton.dev/nekton" {
				mod = d
			}
		}
		h.Write([]byte("\x00" + mod.Path + "\x00" + mod.Version + "\x00" + mod.Sum))
		pinned = mod.Sum != ""
		if rep := mod.Replace; rep != nil {
			h.Write([]byte("\x00=>" + rep.Path + "\x00" + rep.Version + "\x00" + rep.Sum))
			pinned = rep.Sum != ""
		}
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" || s.Key == "vcs.modified" {
				h.Write([]byte("\x00" + s.Key + "=" + s.Value))
			}
		}
	}
	if !pinned {
		exe, fi, err := executable()
		if err != nil {
			return ""
		}
		h.Write([]byte(fmt.Sprintf("\x00exe=%s\x00%d\x00%d", exe, fi.Size(), fi.ModTime().UnixNano())))
	}
	return hex.EncodeToString(h.Sum(nil)[:6])
}

// snapshotPath is where the snapshot of the store at dir lives, the store's absolute path, and the
// prefix every snapshot of that store shares; ok is false when snapshots are off.
func snapshotPath(dir string) (path, abs, prefix string, ok bool) {
	sd, err := snapshotDir()
	if err != nil {
		return "", "", "", false
	}
	rules := rulesID()
	if rules == "" {
		return "", "", "", false
	}
	abs, err = filepath.Abs(dir)
	if err != nil {
		return "", "", "", false
	}
	sum := sha256.Sum256([]byte(abs))
	prefix = filepath.Join(sd, hex.EncodeToString(sum[:16]))
	return prefix + "." + rules + ".snap", abs, prefix, true
}

type snapFile struct {
	Path       string // relative to objects/, slash-separated
	Size       int64
	Sum        [32]byte
	Unreadable int
	Torn       int
	Fragment   bool
}

type snapLine struct {
	File    int
	Off, N  int64
	ClaimID string // the line's own claimId, checked when it is read back
}

// snapEnv is an envelope as references into the store: payload and type from one line, each
// signature from a line holding it (a co-signed record's signatures come from several lines).
type snapEnv struct {
	Payload int
	Sigs    [][2]int // (line, index of the signature in that line)
}

type snapRecord struct {
	Seq       int
	ClaimID   string
	Env       snapEnv
	FileScope string
	Filed     bool
}

type snapState struct {
	Dir   string
	Epoch string
	Files []snapFile
	Lines []snapLine

	Records, Feed, Deferred []snapRecord

	Seen, Seeds                                  map[string]bool
	BySubject, ByPredicate, BySigner, ByObject   map[string][]int
	InScope                                      map[string]map[string]bool
	Unresolved, DeferredLines                    map[string]int
	Waiting                                      map[string][]string
	DeferredCount, RefusedLines, Dropped, MaxSeq int
}

// lineSet maps envelopes held in memory back onto the store lines they came from.
type lineSet struct {
	src   []srcLine
	byID  map[string][]int
	files map[string]int
	used  map[int]int
	lines []snapLine
}

func (ls *lineSet) ref(i int) int {
	if j, ok := ls.used[i]; ok {
		return j
	}
	l := ls.src[i]
	ls.used[i] = len(ls.lines)
	ls.lines = append(ls.lines, snapLine{File: ls.files[l.path], Off: l.at.off, N: l.at.n, ClaimID: l.of.ClaimID})
	return ls.used[i]
}

func (ls *lineSet) env(id string, env core.Envelope) (snapEnv, bool) {
	cands := ls.byID[id]
	e := snapEnv{Payload: -1}
	for _, i := range cands {
		if le := ls.src[i].of.Envelope; le.PayloadType == env.PayloadType && le.Payload == env.Payload {
			e.Payload = ls.ref(i)
			break
		}
	}
	if e.Payload < 0 {
		return e, false
	}
	for _, s := range env.Signatures {
		found := false
		for _, i := range cands {
			for j, ls2 := range ls.src[i].of.Envelope.Signatures {
				if ls2 == s {
					e.Sigs = append(e.Sigs, [2]int{ls.ref(i), j})
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return e, false
		}
	}
	return e, true
}

func (ls *lineSet) record(rec Record) (snapRecord, bool) {
	e, ok := ls.env(rec.ClaimID, rec.Envelope)
	return snapRecord{Seq: rec.Seq, ClaimID: rec.ClaimID, Env: e, FileScope: rec.fileScope, Filed: rec.filed}, ok
}

// saveSnapshot keeps the state of a whole-store Open for the next one. src is every record line the
// registry's state was built from. Nothing here can fail the Open: a snapshot that cannot be built or
// written is simply not there next time.
func (r *Registry) saveSnapshot(src []srcLine) {
	if r.marks == nil {
		return
	}
	var total int64
	for _, m := range r.marks {
		total += m.size
	}
	if total < snapshotMinBytes {
		return
	}
	path, abs, prefix, ok := snapshotPath(r.dir)
	if !ok {
		return
	}
	st, ok := r.snapshotState(src, abs)
	if !ok {
		return
	}
	var body bytes.Buffer
	if gob.NewEncoder(&body).Encode(st) != nil {
		return
	}
	sum := sha256.Sum256(body.Bytes())
	dir := filepath.Dir(path)
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	f, err := os.CreateTemp(dir, ".snap-*")
	if err != nil {
		return
	}
	_, werr := f.Write(append(append([]byte(snapshotMagic), sum[:]...), body.Bytes()...))
	if cerr := f.Close(); werr != nil || cerr != nil || os.Rename(f.Name(), path) != nil {
		os.Remove(f.Name())
		return
	}
	// Snapshots of this store written under other rules are never read again.
	if old, _ := filepath.Glob(prefix + ".*.snap"); len(old) > 0 {
		for _, p := range old {
			if p != path {
				os.Remove(p)
			}
		}
	}
}

func (r *Registry) snapshotState(src []srcLine, abs string) (*snapState, bool) {
	st := &snapState{
		Dir: abs, Epoch: r.epoch,
		Seen: r.seen, Seeds: r.seeds,
		BySubject: r.bySubject, ByPredicate: r.byPredicate, BySigner: r.bySigner, ByObject: r.byObject,
		InScope: r.inScope, Unresolved: r.unresolved, DeferredLines: r.deferredLines, Waiting: r.waiting,
		DeferredCount: r.deferredCount, RefusedLines: r.refusedLines, Dropped: r.dropped, MaxSeq: r.maxSeq,
	}
	paths := make([]string, 0, len(r.marks))
	for p := range r.marks {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	ls := &lineSet{src: src, byID: map[string][]int{}, files: map[string]int{}, used: map[int]int{}}
	for i, p := range paths {
		rel, err := filepath.Rel(r.objectsDir, p)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, false
		}
		m := r.marks[p]
		st.Files = append(st.Files, snapFile{Path: filepath.ToSlash(rel), Size: m.size, Sum: m.sum, Unreadable: m.unreadable, Torn: r.torn[p], Fragment: m.fragment})
		ls.files[p] = i
	}
	for i, l := range src {
		if _, ok := ls.files[l.path]; !ok {
			return nil, false
		}
		ls.byID[l.of.ClaimID] = append(ls.byID[l.of.ClaimID], i)
	}
	// claimByID is rebuilt from the records on restore; it must be exactly that.
	if len(r.claimByID) != len(r.records) {
		return nil, false
	}
	for _, rec := range r.records {
		c, ok := r.claimByID[rec.ClaimID]
		if !ok || !sameEnvelope(c.Envelope, rec.Envelope) || c.Seq != rec.Seq {
			return nil, false
		}
		sr, ok := ls.record(rec)
		if !ok {
			return nil, false
		}
		st.Records = append(st.Records, sr)
	}
	for _, rec := range r.feed {
		sr, ok := ls.record(rec)
		if !ok {
			return nil, false
		}
		st.Feed = append(st.Feed, sr)
	}
	ids := make([]string, 0, len(r.deferred))
	for id := range r.deferred {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rec := r.deferred[id]
		if rec.ClaimID != id {
			return nil, false
		}
		sr, ok := ls.record(rec)
		if !ok {
			return nil, false
		}
		st.Deferred = append(st.Deferred, sr)
	}
	st.Lines = ls.lines
	return st, true
}

func sameEnvelope(a, b core.Envelope) bool {
	if a.PayloadType != b.PayloadType || a.Payload != b.Payload || len(a.Signatures) != len(b.Signatures) {
		return false
	}
	for i := range a.Signatures {
		if a.Signatures[i] != b.Signatures[i] {
			return false
		}
	}
	return true
}

func readSnapshot(path, abs string) (*snapState, bool) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) < len(snapshotMagic)+32 || string(b[:len(snapshotMagic)]) != snapshotMagic {
		return nil, false
	}
	b = b[len(snapshotMagic):]
	var sum [32]byte
	copy(sum[:], b[:32])
	body := b[32:]
	if sha256.Sum256(body) != sum {
		return nil, false
	}
	var st snapState
	if gob.NewDecoder(bytes.NewReader(body)).Decode(&st) != nil || st.Dir != abs {
		return nil, false
	}
	return &st, true
}

// openFromSnapshot opens the store at dir from its snapshot plus what was appended since, or returns
// nil, and the caller does a full Open. It does what a full Open does first (the objects directory,
// the format check), and nothing else outside the cache unless the snapshot is used.
func openFromSnapshot(dir string) *Registry {
	path, abs, _, ok := snapshotPath(dir)
	if !ok {
		return nil
	}
	st, ok := readSnapshot(path, abs)
	if !ok {
		return nil
	}
	r := newRegistry(dir)
	if os.MkdirAll(r.objectsDir, 0o755) != nil || checkStoreFormat(dir, r.objectsDir) != nil || writeStoreFormat(r.objectsDir) != nil {
		return nil
	}
	files, contents, err := readContents(r.objectsDir)
	if err != nil {
		return nil
	}
	r.marks, r.torn = map[string]fileMark{}, map[string]int{}
	for _, f := range st.Files {
		p := filepath.Join(r.objectsDir, filepath.FromSlash(f.Path))
		r.marks[p] = fileMark{size: f.Size, sum: f.Sum, unreadable: f.Unreadable, fragment: f.Fragment}
		if f.Torn > 0 {
			r.torn[p] = f.Torn
		}
	}
	tails, err := r.scanTails(files, contents) // the marks against the store's bytes, now
	if err != nil {
		return nil
	}
	lines, ok := r.restore(st, contents)
	if !ok {
		return nil
	}
	r.persistSeqs = true
	if r.checkNumbering() != nil {
		return nil
	}
	applied, err := r.applyTails(tails)
	if err != nil {
		return nil
	}
	if b, err := os.ReadFile(r.peersPath); err == nil {
		_ = json.Unmarshal(b, &r.peers)
	}
	r.fromSnapshot = true
	if applied > 0 || len(tails) != len(st.Files) {
		for _, t := range tails {
			for i, of := range t.recs {
				lines = append(lines, srcLine{path: t.path, at: t.at[i], of: of})
			}
		}
		r.saveSnapshot(lines)
	}
	return r
}

// restore rebuilds the registry's state from a snapshot, parsing every line it points at from the
// store's bytes (already checked against the marks) and checking each against the snapshot's mapping.
// It returns the lines it read, for the next snapshot.
func (r *Registry) restore(st *snapState, contents map[string][]byte) ([]srcLine, bool) {
	paths := make([]string, len(st.Files))
	for i, f := range st.Files {
		paths[i] = filepath.Join(r.objectsDir, filepath.FromSlash(f.Path))
	}
	lines := make([]srcLine, len(st.Lines))
	for i, l := range st.Lines {
		if l.File < 0 || l.File >= len(st.Files) {
			return nil, false
		}
		f := st.Files[l.File]
		b := contents[paths[l.File]]
		end := l.Off + l.N
		if l.Off < 0 || l.N <= 0 || end > f.Size || int64(len(b)) < f.Size {
			return nil, false
		}
		if l.Off > 0 && b[l.Off-1] != '\n' {
			return nil, false
		}
		if !(end < int64(len(b)) && b[end] == '\n') && !(end == f.Size && f.Fragment) {
			return nil, false
		}
		var of objectFile
		if parseRecordLine(strings.TrimSpace(string(b[l.Off:end])), &of) != nil || of.ClaimID != l.ClaimID {
			return nil, false
		}
		lines[i] = srcLine{path: paths[l.File], at: span{l.Off, l.N}, of: of}
	}
	rec := func(sr snapRecord) (Record, bool) {
		e := sr.Env
		if e.Payload < 0 || e.Payload >= len(lines) || st.Lines[e.Payload].ClaimID != sr.ClaimID {
			return Record{}, false
		}
		pl := lines[e.Payload].of.Envelope
		env := core.Envelope{PayloadType: pl.PayloadType, Payload: pl.Payload}
		env.Signatures = pl.Signatures[:0:0]
		for _, s := range e.Sigs {
			if s[0] < 0 || s[0] >= len(lines) || st.Lines[s[0]].ClaimID != sr.ClaimID {
				return Record{}, false
			}
			sigs := lines[s[0]].of.Envelope.Signatures
			if s[1] < 0 || s[1] >= len(sigs) {
				return Record{}, false
			}
			env.Signatures = append(env.Signatures, sigs[s[1]])
		}
		return Record{Seq: sr.Seq, ClaimID: sr.ClaimID, Envelope: env, fileScope: sr.FileScope, filed: sr.Filed}, true
	}
	for _, sr := range st.Records {
		x, ok := rec(sr)
		if !ok {
			return nil, false
		}
		r.records = append(r.records, x)
		r.claimByID[x.ClaimID] = x
	}
	for _, sr := range st.Feed {
		x, ok := rec(sr)
		if !ok {
			return nil, false
		}
		r.feed = append(r.feed, x)
	}
	for _, sr := range st.Deferred {
		x, ok := rec(sr)
		if !ok {
			return nil, false
		}
		r.deferred[x.ClaimID] = x
	}
	r.epoch, r.maxSeq, r.dropped = st.Epoch, st.MaxSeq, st.Dropped
	r.deferredCount, r.refusedLines = st.DeferredCount, st.RefusedLines
	r.deferredLines, r.waiting = st.DeferredLines, st.Waiting
	// gob leaves an empty map nil; the registry writes into these.
	nonNil := func(dst *map[string]bool, src map[string]bool) {
		if src != nil {
			*dst = src
		}
	}
	nonNil(&r.seen, st.Seen)
	nonNil(&r.seeds, st.Seeds)
	for dst, src := range map[*map[string][]int]map[string][]int{&r.bySubject: st.BySubject, &r.byPredicate: st.ByPredicate, &r.bySigner: st.BySigner, &r.byObject: st.ByObject} {
		if src != nil {
			*dst = src
		}
	}
	if st.InScope != nil {
		r.inScope = st.InScope
	}
	for id := range r.seeds { // a seed's member set exists even while empty
		if r.inScope[id] == nil {
			r.inScope[id] = map[string]bool{}
		}
	}
	if st.Unresolved != nil {
		r.unresolved = st.Unresolved
	}
	return lines, true
}
