package registry

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"kton.dev/plankton/core"
)

// unionState is registryState without positions: a union numbers its records itself, in settle
// order, and a fresh union open numbers again under a new epoch (kton-review Q3 on the step 3c design).
func unionState(t *testing.T, r *Registry) string {
	t.Helper()
	lines := strings.Split(registryState(t, r), "\n")
	var head, feed, rest []string
	for i, l := range lines {
		switch {
		case i == 0:
			head = append(head, l[:strings.Index(l, " maxseq=")])
		case strings.HasPrefix(l, "feed "):
			f := strings.SplitN(l, " ", 3)
			feed = append(feed, "feed "+f[2])
		default:
			rest = append(rest, l)
		}
	}
	sort.Strings(feed)
	return strings.Join(append(append(head, feed...), rest...), "\n")
}

// feedKeys is the multiset of (claim, envelope) a reader gets from Records(since).
func feedKeys(recs []Record) map[string]int {
	out := map[string]int{}
	for _, rec := range recs {
		out[rec.ClaimID+"/"+core.EnvelopeKey(rec.Envelope)]++
	}
	return out
}

// checkCursor asserts what a refreshing reader relies on (kton-review on the step 3c design): every
// record delivered before keeps its position, positions stay unique, the epoch is kept, and a cursor
// taken before the Refresh yields exactly the records the Refresh added - a held deferred record the
// tail resolves is not delivered again.
func checkCursor(t *testing.T, where string, before []Record, epoch string, r *Registry) {
	t.Helper()
	cursor := 0
	pos := map[string]int{}
	for _, rec := range before {
		pos[fmt.Sprint(rec.Seq)+" "+rec.ClaimID+"/"+core.EnvelopeKey(rec.Envelope)]++
		if rec.Seq > cursor {
			cursor = rec.Seq
		}
	}
	if r.Epoch() != epoch {
		t.Errorf("%s: Refresh changed the epoch", where)
	}
	after := r.Records(0)
	seen := map[int]bool{}
	for _, rec := range after {
		if seen[rec.Seq] {
			t.Errorf("%s: position %d given twice", where, rec.Seq)
		}
		seen[rec.Seq] = true
		k := fmt.Sprint(rec.Seq) + " " + rec.ClaimID + "/" + core.EnvelopeKey(rec.Envelope)
		if pos[k] > 0 {
			pos[k]--
		}
	}
	for k, n := range pos {
		if n > 0 {
			t.Errorf("%s: a record delivered before lost its position: %s", where, k)
		}
	}
	want := feedKeys(after)
	for k, n := range feedKeys(before) {
		want[k] -= n
	}
	got := feedKeys(r.Records(cursor))
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: Records(cursor %d) gives %s %d times, want %d", where, cursor, k[:30], got[k], n)
		}
	}
	for k, n := range got {
		if want[k] == 0 && n > 0 {
			t.Errorf("%s: Records(cursor %d) gives %s, which was delivered before", where, cursor, k[:30])
		}
	}
}

// unionSources spreads the schedule over n sources, round robin, and repeats every fourth line in
// the next source too: the same line held twice, a seed in one source and its child in another.
type placed struct {
	src int
	l   rline
}

func spread(sched []rline, n int) []placed {
	var out []placed
	for i, l := range sched {
		out = append(out, placed{i % n, l})
		if i%4 == 3 {
			out = append(out, placed{(i + 1) % n, l})
		}
	}
	return out
}

func newSources(t *testing.T, n int) []string {
	t.Helper()
	srcs := make([]string, n)
	for i := range srcs {
		srcs[i] = t.TempDir()
		if _, err := Open(srcs[i]); err != nil { // an empty store: the format file, no .seq
			t.Fatal(err)
		}
	}
	return srcs
}

func TestUnionRefreshEqualsAFreshUnionAtEveryCut(t *testing.T) {
	sched := refreshSchedule(t)
	for _, n := range []int{2, 3} {
		lines := spread(sched, n)
		for cut := 0; cut <= len(lines); cut++ {
			srcs := newSources(t, n)
			for _, p := range lines[:cut] {
				appendText(t, p.l.path(srcs[p.src]), p.l.text+"\n")
			}
			u, err := OpenUnion(srcs...)
			if err != nil {
				t.Fatal(err)
			}
			before, epoch := u.Records(0), u.Epoch()
			for _, p := range lines[cut:] {
				appendText(t, p.l.path(srcs[p.src]), p.l.text+"\n")
			}
			if _, err := u.Refresh(); err != nil {
				t.Fatalf("%d sources, cut %d: %v", n, cut, err)
			}
			fresh, err := OpenUnion(srcs...)
			if err != nil {
				t.Fatal(err)
			}
			where := fmt.Sprintf("%d sources, cut %d", n, cut)
			if got, want := unionState(t, u), unionState(t, fresh); got != want {
				t.Fatalf("%s: Refresh differs from a fresh union:\n%s", where, diffLines(got, want))
			}
			checkCursor(t, where, before, epoch, u)
		}
	}
}

func TestUnionRefreshLineByLine(t *testing.T) {
	srcs := newSources(t, 3)
	u, err := OpenUnion(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range spread(refreshSchedule(t), 3) {
		before, epoch := u.Records(0), u.Epoch()
		appendText(t, p.l.path(srcs[p.src]), p.l.text+"\n")
		if _, err := u.Refresh(); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		fresh, _ := OpenUnion(srcs...)
		if got, want := unionState(t, u), unionState(t, fresh); got != want {
			t.Fatalf("after line %d: Refresh differs from a fresh union:\n%s", i, diffLines(got, want))
		}
		checkCursor(t, fmt.Sprint("line ", i), before, epoch, u)
	}
}

// OpenUnionKeep's filter holds for the lines a Refresh reads, as it held on open.
func TestUnionKeepRefreshEqualsAFreshUnionKeep(t *testing.T) {
	sched := refreshSchedule(t)
	keepIDs := map[string]bool{}
	for i, l := range sched {
		var of objectFile
		if i%2 == 0 && parseRecordLine(l.text, &of) == nil {
			keepIDs[of.ClaimID] = true
		}
	}
	keep := func(id string) bool { return keepIDs[id] }
	lines := spread(sched, 2)
	for cut := 0; cut <= len(lines); cut++ {
		srcs := newSources(t, 2)
		for _, p := range lines[:cut] {
			appendText(t, p.l.path(srcs[p.src]), p.l.text+"\n")
		}
		u, err := OpenUnionKeep(keep, srcs...)
		if err != nil {
			t.Fatal(err)
		}
		before, epoch := u.Records(0), u.Epoch()
		for _, p := range lines[cut:] {
			appendText(t, p.l.path(srcs[p.src]), p.l.text+"\n")
		}
		if _, err := u.Refresh(); err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		fresh, _ := OpenUnionKeep(keep, srcs...)
		if got, want := unionState(t, u), unionState(t, fresh); got != want {
			t.Fatalf("cut %d: Refresh differs from a fresh OpenUnionKeep:\n%s", cut, diffLines(got, want))
		}
		checkCursor(t, fmt.Sprint("cut ", cut), before, epoch, u)
	}
}

// One source, no persisted numbering (a fresh clone): the registry numbers in memory and a Refresh
// continues that numbering, where it used to refuse every time (kton-review Q1 on the design).
func TestOneSourceUnionWithoutSeqRefreshes(t *testing.T) {
	sched := refreshSchedule(t)
	for cut := 0; cut <= len(sched); cut++ {
		src := newSources(t, 1)[0]
		for _, l := range sched[:cut] {
			appendText(t, l.path(src), l.text+"\n")
		}
		u, err := OpenUnion(src)
		if err != nil {
			t.Fatal(err)
		}
		before, epoch := u.Records(0), u.Epoch()
		for _, l := range sched[cut:] {
			appendText(t, l.path(src), l.text+"\n")
		}
		if _, err := u.Refresh(); err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if _, err := os.Stat(filepath.Join(src, seqFileName)); err == nil {
			t.Fatalf("cut %d: a read-only Refresh wrote a numbering into the source", cut)
		}
		fresh, _ := OpenUnion(src)
		if got, want := unionState(t, u), unionState(t, fresh); got != want {
			t.Fatalf("cut %d: Refresh differs from a fresh OpenUnion:\n%s", cut, diffLines(got, want))
		}
		checkCursor(t, fmt.Sprint("cut ", cut), before, epoch, u)
	}
}

// One source WITH a persisted numbering keeps the store's own positions and epoch (kton-review Q1:
// nekton mirror, plankton show and kton-cockpit's per-source feed rely on them): a Refresh answers
// exactly as a fresh OpenUnion, positions included.
func TestOneSourceUnionWithSeqKeepsStorePositions(t *testing.T) {
	sched := refreshSchedule(t)
	for cut := 0; cut <= len(sched); cut++ {
		src := t.TempDir()
		for _, l := range sched {
			appendText(t, l.path(src), l.text+"\n")
		}
		if _, err := Open(src); err != nil { // numbers every line and persists .seq
			t.Fatal(err)
		}
		// Start again from the first cut lines: truncate each file back, keeping .seq.
		full := map[string][]byte{}
		for _, l := range sched {
			p := l.path(src)
			if _, ok := full[p]; !ok {
				full[p], _ = os.ReadFile(p)
				os.WriteFile(p, nil, 0o644)
			}
		}
		for _, l := range sched[:cut] {
			appendText(t, l.path(src), l.text+"\n")
		}
		u, err := OpenUnion(src)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range sched[cut:] {
			appendText(t, l.path(src), l.text+"\n")
		}
		if _, err := u.Refresh(); err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		fresh, _ := OpenUnion(src)
		if got, want := registryState(t, u), registryState(t, fresh); got != want {
			t.Fatalf("cut %d: Refresh differs from a fresh OpenUnion:\n%s", cut, diffLines(got, want))
		}
	}
}

// The source list is fixed when the union is opened. A source that is gone, or whose bytes changed
// before what was read, means reopen; a source to add needs a new union.
func TestUnionRefreshRefusesAChangedSource(t *testing.T) {
	sched := refreshSchedule(t)
	for _, tc := range []struct {
		name   string
		change func(srcs []string)
	}{
		{"a source removed", func(srcs []string) { os.RemoveAll(filepath.Join(srcs[1], "objects")) }},
		{"a source rewritten", func(srcs []string) {
			p := sched[1].path(srcs[1])
			b, _ := os.ReadFile(p)
			b[10] ^= 1
			os.WriteFile(p, b, 0o644)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srcs := newSources(t, 2)
			for _, p := range spread(sched, 2) {
				appendText(t, p.l.path(srcs[p.src]), p.l.text+"\n")
			}
			u, err := OpenUnion(srcs...)
			if err != nil {
				t.Fatal(err)
			}
			before := unionState(t, u)
			tc.change(srcs)
			if _, err := u.Refresh(); !errors.Is(err, ErrNeedsReopen) {
				t.Fatalf("Refresh = %v, want ErrNeedsReopen", err)
			}
			if got := unionState(t, u); got != before {
				t.Errorf("a refused Refresh changed the union:\n%s", diffLines(got, before))
			}
		})
	}
}

// Material is merged from every source after the tail, and a union has no root of its own, even when
// its first source has one: both as a fresh union open.
func TestUnionRefreshMaterialAndRoot(t *testing.T) {
	sched := refreshSchedule(t)
	srcs := newSources(t, 2)
	for _, p := range spread(sched, 2) {
		appendText(t, p.l.path(srcs[p.src]), p.l.text+"\n")
	}
	u, err := OpenUnion(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	// A root in the first source, material in the second, both after the union was opened.
	if err := os.WriteFile(filepath.Join(srcs[0], "objects", rootMarker), []byte(`{"root":"sha256:`+strings.Repeat("a", 64)+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := Open(srcs[1])
	if err != nil {
		t.Fatal(err)
	}
	var subjects []string
	for _, rec := range w.Records(0) {
		vm := VerificationMaterial{Subject: rec.ClaimID, Scheme: "test-scheme", Material: "eA=="}
		if err := w.AttachMaterial(vm); err == nil {
			subjects = append(subjects, rec.ClaimID)
		}
	}
	if len(subjects) == 0 {
		t.Fatal("no material attached")
	}
	if _, err := u.Refresh(); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenUnion(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	if u.Root() != fresh.Root() || u.Root() != "" {
		t.Errorf("union root after Refresh = %q, fresh union %q", u.Root(), fresh.Root())
	}
	for _, s := range subjects {
		if got, want := len(u.Material(s)), len(fresh.Material(s)); got != want || got == 0 {
			t.Errorf("material for %s after Refresh: %d, fresh union %d", s[:16], got, want)
		}
	}
}
