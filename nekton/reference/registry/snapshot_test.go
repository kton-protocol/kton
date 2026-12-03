package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	"kton.dev/plankton/core"
)

// Tests keep snapshots out of the user's cache. KTON_SNAPSHOT_ALL=1 snapshots every store the
// package's tests open, so the whole suite can be run with every second Open coming from a snapshot.
func TestMain(m *testing.M) {
	d, err := os.MkdirTemp("", "nekton-snapshots-")
	if err != nil {
		panic(err)
	}
	snapshotDir = func() (string, error) { return d, nil }
	if os.Getenv("KTON_SNAPSHOT_ALL") != "" {
		snapshotMinBytes = 0
	}
	code := m.Run()
	os.RemoveAll(d)
	os.Exit(code)
}

// withSnapshots snapshots every store for the test, in a directory of its own.
func withSnapshots(t *testing.T) string {
	t.Helper()
	oldMin, oldDir := snapshotMinBytes, snapshotDir
	d := t.TempDir()
	snapshotMinBytes = 0
	snapshotDir = func() (string, error) { return d, nil }
	t.Cleanup(func() { snapshotMinBytes, snapshotDir = oldMin, oldDir })
	return d
}

// fullState is a full Open's answers, with no snapshot read or written.
func fullState(t *testing.T, dir string) string {
	t.Helper()
	old := snapshotDir
	snapshotDir = func() (string, error) { return "", errors.New("off") }
	defer func() { snapshotDir = old }()
	return openState(t, dir)
}

func openSnap(t *testing.T, dir string, fromSnapshot bool) *Registry {
	t.Helper()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.fromSnapshot != fromSnapshot {
		t.Fatalf("Open: fromSnapshot = %v, want %v", r.fromSnapshot, fromSnapshot)
	}
	return r
}

func TestSnapshotOpenEqualsAFullOpenAtEveryCut(t *testing.T) {
	withSnapshots(t)
	sched := refreshSchedule(t)
	for cut := 0; cut <= len(sched); cut++ {
		dir := t.TempDir()
		for _, l := range sched[:cut] {
			appendText(t, l.path(dir), l.text+"\n")
		}
		openSnap(t, dir, false) // writes the snapshot
		for _, l := range sched[cut:] {
			appendText(t, l.path(dir), l.text+"\n")
		}
		r := openSnap(t, dir, true)
		if got, want := registryState(t, r), fullState(t, dir); got != want {
			t.Fatalf("cut %d: Open from the snapshot differs from a full Open:\n%s", cut, diffLines(got, want))
		}
		snapshotCoversTheStore(t, dir)
		// The snapshot written by that Open, with nothing new.
		r = openSnap(t, dir, true)
		if got, want := registryState(t, r), fullState(t, dir); got != want {
			t.Fatalf("cut %d, again: Open from the snapshot differs from a full Open:\n%s", cut, diffLines(got, want))
		}
	}
}

func TestSnapshotOpenLineByLine(t *testing.T) {
	withSnapshots(t)
	sched := refreshSchedule(t)
	dir := t.TempDir()
	openSnap(t, dir, false)
	for i, l := range sched {
		appendText(t, l.path(dir), l.text+"\n")
		r := openSnap(t, dir, true)
		if got, want := registryState(t, r), fullState(t, dir); got != want {
			t.Fatalf("after line %d: Open from the snapshot differs from a full Open:\n%s", i, diffLines(got, want))
		}
	}
}

func TestSnapshotOpenAcrossATornLine(t *testing.T) {
	withSnapshots(t)
	sched := refreshSchedule(t)
	for _, tc := range []struct{ name, piece, rest string }{
		{"a whole record without its newline", sched[1].text, "\n" + sched[14].text + "\n"},
		{"half a record", sched[1].text[:20], sched[1].text[20:] + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			appendText(t, sched[0].path(dir), sched[0].text+"\n")
			appendText(t, sched[1].path(dir), tc.piece)
			openSnap(t, dir, false)
			appendText(t, sched[1].path(dir), tc.rest)
			r := openSnap(t, dir, true)
			if got, want := registryState(t, r), fullState(t, dir); got != want {
				t.Fatalf("Open from the snapshot differs from a full Open:\n%s", diffLines(got, want))
			}
		})
	}
}

// padded is the snapshot line that starts with two spaces.
func padded(t *testing.T, dir string, st *snapState) int {
	t.Helper()
	for i, l := range st.Lines {
		b, _ := os.ReadFile(filepath.Join(dir, "objects", filepath.FromSlash(st.Files[l.File].Path)))
		if bytes.HasPrefix(b[l.Off:], []byte("  ")) {
			return i
		}
	}
	t.Fatal("no padded line in the snapshot")
	return -1
}

// snapshotCoversTheStore: an Open that applied new lines kept a snapshot reaching to the end of every
// file, so the next Open settles nothing again.
func snapshotCoversTheStore(t *testing.T, dir string) {
	t.Helper()
	path, abs, _, _ := snapshotPath(dir)
	st, ok := readSnapshot(path, abs)
	if !ok {
		t.Fatal("no snapshot")
	}
	files, contents, err := readContents(filepath.Join(dir, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Files) != len(files) {
		t.Fatalf("the snapshot holds %d files, the store %d", len(st.Files), len(files))
	}
	for _, f := range st.Files {
		if n := int64(len(contents[filepath.Join(dir, "objects", filepath.FromSlash(f.Path))])); f.Size != n {
			t.Errorf("%s: the snapshot reaches %d of %d bytes", f.Path, f.Size, n)
		}
	}
}

// rewriteSnapshot changes the snapshot of dir and writes it back with a valid checksum, as a buggy
// writer would.
func rewriteSnapshot(t *testing.T, dir string, change func(st *snapState)) {
	t.Helper()
	path, abs, _, ok := snapshotPath(dir)
	if !ok {
		t.Fatal("snapshots are off")
	}
	st, ok := readSnapshot(path, abs)
	if !ok {
		t.Fatal("no snapshot to change")
	}
	change(st)
	var body bytes.Buffer
	if err := gob.NewEncoder(&body).Encode(st); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body.Bytes())
	if err := os.WriteFile(path, append(append([]byte(snapshotMagic), sum[:]...), body.Bytes()...), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A snapshot that does not fit the store, for any reason, is a full Open: never a different registry.
func TestSnapshotFallsBackToAFullOpen(t *testing.T) {
	sched := refreshSchedule(t)
	lineOf := func(st *snapState, id string) int {
		for i, l := range st.Lines {
			if l.ClaimID == id && l.Off > 0 {
				return i
			}
		}
		t.Fatal("no line for", id)
		return -1
	}
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, dir string)
		same   bool // nothing appended after the snapshot
	}{
		{"an offset moved by one byte", func(t *testing.T, dir string) {
			rewriteSnapshot(t, dir, func(st *snapState) { st.Lines[lineOf(st, st.Records[1].ClaimID)].Off++ })
		}, false},
		{"an offset moved onto another line", func(t *testing.T, dir string) {
			rewriteSnapshot(t, dir, func(st *snapState) {
				// two lines of one file, swapped: each still a whole line, but under the other's id
				for i := range st.Lines {
					for j := i + 1; j < len(st.Lines); j++ {
						a, b := &st.Lines[i], &st.Lines[j]
						if a.File == b.File && a.ClaimID != b.ClaimID {
							a.Off, a.N, b.Off, b.N = b.Off, b.N, a.Off, a.N
							return
						}
					}
				}
				t.Fatal("no two lines of one file")
			})
		}, false},
		{"a record pointing at another record's line", func(t *testing.T, dir string) {
			rewriteSnapshot(t, dir, func(st *snapState) { st.Records[0].Env.Payload = st.Records[1].Env.Payload })
		}, false},
		{"a line index out of range", func(t *testing.T, dir string) {
			rewriteSnapshot(t, dir, func(st *snapState) { st.Feed[0].Env.Sigs[0][0] = len(st.Lines) })
		}, false},
		{"a damaged snapshot file", func(t *testing.T, dir string) {
			path, _, _, _ := snapshotPath(dir)
			b, _ := os.ReadFile(path)
			b[len(b)/2] ^= 1
			os.WriteFile(path, b, 0o600)
		}, false},
		{"a store byte changed before the mark", func(t *testing.T, dir string) {
			p := sched[0].path(dir)
			b, _ := os.ReadFile(p)
			b[10] ^= 1
			os.WriteFile(p, b, 0o644)
		}, false},
		{"a signature's keyid changed, the line still whole and of the same claim", func(t *testing.T, dir string) {
			// kton-review on #341: only the prefix hash sees this; the line still parses under its id
			p := sched[0].path(dir)
			b, _ := os.ReadFile(p)
			i := bytes.Index(b, []byte(`"keyid":"`)) + len(`"keyid":"`)
			if b[i] == '0' {
				b[i] = '1'
			} else {
				b[i] = '0'
			}
			os.WriteFile(p, b, 0o644)
		}, false},
		{"a snapshot damaged where it still decodes", func(t *testing.T, dir string) {
			// a signer's keyid, a map key in the snapshot: only the snapshot's own checksum sees it
			var of objectFile
			b, _ := os.ReadFile(sched[0].path(dir))
			if err := parseRecordLine(string(bytes.SplitN(b, []byte("\n"), 2)[0]), &of); err != nil {
				t.Fatal(err)
			}
			path, _, _, _ := snapshotPath(dir)
			sb, _ := os.ReadFile(path)
			i := bytes.Index(sb, []byte(of.Envelope.Signatures[0].KeyID))
			if i < 0 {
				t.Fatal("no keyid in the snapshot")
			}
			sb[i] ^= 1
			os.WriteFile(path, sb, 0o600)
		}, false},
		{"a store file removed", func(t *testing.T, dir string) { os.Remove(sched[0].path(dir)) }, false},
		{"the numbering replaced", func(t *testing.T, dir string) {
			p := filepath.Join(dir, seqFileName)
			m := core.ReadSeqMap(p)
			m.Epoch = core.NewEpoch()
			core.WriteSeqMap(p, m)
		}, false},
		{"the numbering replaced, nothing appended", func(t *testing.T, dir string) {
			p := filepath.Join(dir, seqFileName)
			m := core.ReadSeqMap(p)
			m.Epoch = core.NewEpoch()
			core.WriteSeqMap(p, m)
		}, true},
		{"a span that starts inside its line", func(t *testing.T, dir string) {
			// the padded line (see below) still parses from two bytes in, under its own id: the
			// mapping is wrong all the same
			rewriteSnapshot(t, dir, func(st *snapState) {
				i := padded(t, dir, st)
				st.Lines[i].Off += 2
				st.Lines[i].N -= 2
			})
		}, false},
		{"a span that ends inside its line", func(t *testing.T, dir string) {
			rewriteSnapshot(t, dir, func(st *snapState) { st.Lines[padded(t, dir, st)].N -= 2 })
		}, false},
		{"another store's snapshot copied in", func(t *testing.T, dir string) {
			other := t.TempDir()
			for _, l := range sched {
				appendText(t, l.path(other), l.text+"\n")
			}
			openSnap(t, other, false)
			from, _, _, _ := snapshotPath(other)
			to, _, _, _ := snapshotPath(dir)
			b, _ := os.ReadFile(from)
			os.WriteFile(to, b, 0o600)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withSnapshots(t)
			dir := t.TempDir()
			for _, l := range sched[:10] {
				appendText(t, l.path(dir), l.text+"\n")
			}
			appendText(t, sched[14].path(dir), "  "+sched[14].text+"  \n") // padded; read as Open reads it
			openSnap(t, dir, false)
			if !tc.same {
				for _, l := range sched[10:14] {
					appendText(t, l.path(dir), l.text+"\n")
				}
			}
			tc.damage(t, dir)
			r := openSnap(t, dir, false)
			if got, want := registryState(t, r), fullState(t, dir); got != want {
				t.Fatalf("Open differs from a full Open:\n%s", diffLines(got, want))
			}
			openSnap(t, dir, true) // and the full Open wrote a snapshot that fits again
		})
	}
}

func TestSnapshotOnlyForStoresWorthIt(t *testing.T) {
	d := withSnapshots(t)
	snapshotMinBytes = 1 << 20
	dir := t.TempDir()
	for _, l := range refreshSchedule(t) {
		appendText(t, l.path(dir), l.text+"\n")
	}
	openSnap(t, dir, false)
	openSnap(t, dir, false)
	if es, _ := os.ReadDir(d); len(es) != 0 {
		t.Errorf("a snapshot was written for a store under snapshotMinBytes: %v", es)
	}
}

// A Refresh of a registry restored from a snapshot answers as a fresh Open too.
func TestRefreshAfterASnapshotOpen(t *testing.T) {
	withSnapshots(t)
	sched := refreshSchedule(t)
	dir := t.TempDir()
	for _, l := range sched[:5] {
		appendText(t, l.path(dir), l.text+"\n")
	}
	openSnap(t, dir, false)
	for _, l := range sched[5:10] {
		appendText(t, l.path(dir), l.text+"\n")
	}
	r := openSnap(t, dir, true)
	for _, l := range sched[10:] {
		appendText(t, l.path(dir), l.text+"\n")
	}
	if _, err := r.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got, want := registryState(t, r), fullState(t, dir); got != want {
		t.Fatalf("Refresh after an Open from the snapshot differs from a full Open:\n%s", diffLines(got, want))
	}
}

type fakeExe struct {
	os.FileInfo
	size int64
	mod  time.Time
}

func (f fakeExe) Size() int64        { return f.size }
func (f fakeExe) ModTime() time.Time { return f.mod }

// kton-review F1 on #341: a build that replaces nekton with a local tree reports nekton's required
// version and no checksum, whatever code the tree holds. Such builds must not share a rules id.
func TestRulesIDTellsBuildsApart(t *testing.T) {
	exe := func(size int64, mod time.Time) func() (string, os.FileInfo, error) {
		return func() (string, os.FileInfo, error) { return "/bin/kc", fakeExe{size: size, mod: mod}, nil }
	}
	noExe := func() (string, os.FileInfo, error) { return "", nil, errors.New("no executable") }
	t0 := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	replaced := func(path string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: "kton.dev/cockpit"}, Deps: []*debug.Module{{
			Path: "kton.dev/nekton", Version: "v0.5.3", Replace: &debug.Module{Path: path, Version: "(devel)"},
		}}}
	}
	pinned := func(version, sum string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: "kton.dev/cockpit"}, Deps: []*debug.Module{{
			Path: "kton.dev/nekton", Version: version, Sum: sum,
		}}}
	}
	if rulesFor(replaced("../kton/nekton/reference"), exe(1, t0)) == rulesFor(replaced("../kton/nekton/reference"), exe(1, t0.Add(time.Second))) {
		t.Error("two builds against a local nekton tree, rebuilt in between, share a rules id")
	}
	if rulesFor(replaced("../a"), exe(1, t0)) == rulesFor(replaced("../b"), exe(1, t0)) {
		t.Error("builds against two different replacements share a rules id")
	}
	if rulesFor(replaced("../a"), noExe) != "" {
		t.Error("a build that cannot be told apart reads snapshots")
	}
	if rulesFor(pinned("v0.5.3", "h1:a"), noExe) == "" || rulesFor(pinned("v0.5.3", "h1:a"), exe(1, t0)) != rulesFor(pinned("v0.5.3", "h1:a"), exe(2, t0.Add(time.Hour))) {
		t.Error("a build pinned by nekton's module checksum depends on its executable")
	}
	if rulesFor(pinned("v0.5.3", "h1:a"), noExe) == rulesFor(pinned("v0.5.4", "h1:b"), noExe) {
		t.Error("two nekton versions share a rules id")
	}
}
