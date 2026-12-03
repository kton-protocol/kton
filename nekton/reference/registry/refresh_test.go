package registry

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/plankton/core"
)

// rline is one line of a store file, as a schedule writes it.
type rline struct {
	file string // "" = unscoped nekton, else the scope id
	text string
}

func (l rline) path(dir string) string {
	if l.file == "" {
		return filepath.Join(dir, "objects", "unscoped.nekton.jsonl")
	}
	return filepath.Join(dir, "objects", "scope", bare(l.file)+".nekton.jsonl")
}

func lineOf(t *testing.T, id string, env core.Envelope) string {
	t.Helper()
	b, err := marshalRecord(objectFile{ClaimID: id, Envelope: env})
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(b), "\n")
}

func appendText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// refreshSchedule is a store written in an order a full Open has to work for: children before their
// seed and prev, a chain whose seed arrives after its child, a co-signature line, a fork, a claim
// that never resolves and a co-signature of it, a planted line, an unsigned line, a line misfiled in
// another scope's file, and a line that is not JSON.
func refreshSchedule(t *testing.T) []rline {
	k1, k2 := testKey(t, 11), testKey(t, 12)
	sEnv, s := sign(t, seedSpec("lab/s"), k1)
	tEnv, tt := sign(t, seedSpec("lab/t"), k1)
	c1Env, c1 := sign(t, chained("urn:s:1", s, s), k1)
	c1Co, _ := sign(t, chained("urn:s:1", s, s), k2) // same payload, another signer
	c2Env, c2 := sign(t, chained("urn:s:2", s, c1), k1)
	fEnv, f := sign(t, chained("urn:s:fork", s, s), k2)
	d1Env, d1 := sign(t, chained("urn:t:1", tt, tt), k1)
	missing := "sha256:" + strings.Repeat("9", 64)
	xEnv, x := sign(t, chained("urn:t:waits", tt, missing), k1)
	xCo, _ := sign(t, chained("urn:t:waits", tt, missing), k2)
	unscoped := func(subj string, k byte) (core.Envelope, string) {
		return sign(t, claim.Spec{Subject: []claim.SubjectSpec{{URI: subj}}, Predicate: "https://example.org/v/noted",
			By: "key:test", When: "2026-12-03T00:00:00Z"}, testKey(t, k))
	}
	u1Env, u1 := unscoped("urn:u:1", 11)
	u2Env, u2 := unscoped("urn:u:2", 12)
	u3Env, u3 := unscoped("urn:u:3", 11)
	u3Env.Signatures = nil
	mEnv, m := sign(t, chained("urn:s:misfiled", s, c2), k1)
	return []rline{
		{s, lineOf(t, c2, c2Env)},
		{"", lineOf(t, u1, u1Env)},
		{s, lineOf(t, c1, c1Env)},
		{tt, lineOf(t, x, xEnv)},
		{"", lineOf(t, u1, u2Env)}, // planted: u1's id, u2's envelope
		{tt, lineOf(t, d1, d1Env)},
		{s, lineOf(t, s, sEnv)},
		{"", `{"claimId": "not a record"`},
		{tt, lineOf(t, tt, tEnv)},
		{s, lineOf(t, c1, c1Co)},
		{s, lineOf(t, f, fEnv)},
		{"", lineOf(t, u3, u3Env)}, // unsigned
		{"", lineOf(t, m, mEnv)},   // misfiled: a claim of scope s in the unscoped file
		{tt, lineOf(t, x, xCo)},
		{"", lineOf(t, u2, u2Env)},
	}
}

// registryState is everything a reader can ask a registry, in one comparable text.
func registryState(t *testing.T, r *Registry) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "len=%d deferred=%d dropped=%d unreadable=%d maxseq=%d epoch=%s\n",
		r.Len(), r.Deferred(), r.Dropped(), r.Unreadable(), r.MaxSeq(), r.Epoch())
	ids := map[string]bool{}
	for _, rec := range r.Records(0) {
		fmt.Fprintf(&b, "feed %d %s %s\n", rec.Seq, rec.ClaimID, core.EnvelopeKey(rec.Envelope))
		ids[rec.ClaimID] = true
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	keys := func(recs []Record) string {
		var out []string
		for _, rec := range recs {
			out = append(out, rec.ClaimID+"/"+core.EnvelopeKey(rec.Envelope))
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	for _, id := range sorted {
		if rec, ok := r.Claim(id); ok {
			fmt.Fprintf(&b, "claim %s %s seed=%v\n", id, core.EnvelopeKey(rec.Envelope), r.IsSeed(id))
		}
		if rec, scope, ok := r.DeferredClaim(id); ok {
			fmt.Fprintf(&b, "deferred %s %s %s\n", id, core.EnvelopeKey(rec.Envelope), scope)
		}
		heads, n, ok := r.Heads(id)
		fmt.Fprintf(&b, "scope %s heads=%v len=%d ok=%v unresolved=%d forks=%v\n", id, heads, n, ok, r.Unresolved(id), r.Forks(id))
	}
	for _, s := range []string{"urn:s:1", "urn:s:2", "urn:s:fork", "urn:t:1", "urn:t:waits", "urn:u:1", "urn:u:2", "urn:u:3"} {
		fmt.Fprintf(&b, "about %s %s\n", s, keys(r.About(s)))
	}
	for _, k := range []byte{11, 12} {
		kid := core.KeyIDHex(testKey(t, k).Public().(ed25519.PublicKey))
		fmt.Fprintf(&b, "by %d %s\n", k, keys(r.BySigner(kid)))
	}
	pos, err := r.ChainPositions()
	fmt.Fprintf(&b, "positions %v %v\n", pos, err)
	fmt.Fprintf(&b, "root %s registered %v\n", r.Root(), r.Registered())
	return b.String()
}

func openState(t *testing.T, dir string) string {
	t.Helper()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return registryState(t, r)
}

// Open, append, Refresh answers exactly as a fresh Open of the same store, wherever the cut falls -
// including where the new lines resolve a record the registry held as deferred, add a co-signature
// to one, or fork a head it already had (kton-review on the design: the tail meets the old deferred
// state).
func TestRefreshEqualsAFreshOpenAtEveryCut(t *testing.T) {
	sched := refreshSchedule(t)
	for cut := 0; cut <= len(sched); cut++ {
		dir := t.TempDir()
		if _, err := Open(dir); err != nil {
			t.Fatal(err)
		}
		for _, l := range sched[:cut] {
			appendText(t, l.path(dir), l.text+"\n")
		}
		r, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range sched[cut:] {
			appendText(t, l.path(dir), l.text+"\n")
		}
		if _, err := r.Refresh(); err != nil {
			t.Fatalf("cut %d: Refresh: %v", cut, err)
		}
		got, want := registryState(t, r), openState(t, dir)
		if got != want {
			t.Errorf("cut %d: Refresh differs from a fresh Open:\n%s", cut, diffLines(got, want))
		}
	}
}

// One Refresh per appended line, compared after each.
func TestRefreshLineByLine(t *testing.T) {
	sched := refreshSchedule(t)
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range sched {
		appendText(t, l.path(dir), l.text+"\n")
		n, err := r.Refresh()
		if err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if n > 1 {
			t.Errorf("line %d: Refresh applied %d lines, want at most 1", i, n)
		}
		if got, want := registryState(t, r), openState(t, dir); got != want {
			t.Fatalf("after line %d: Refresh differs from a fresh Open:\n%s", i, diffLines(got, want))
		}
	}
}

// A torn last piece is counted as Open counts it and read again once the writer completes it; a
// piece that already parses is applied once, not again when its newline arrives.
func TestRefreshAcrossATornLine(t *testing.T) {
	sched := refreshSchedule(t)
	for _, tc := range []struct {
		name string
		torn string // what is on disk without its newline
	}{
		{"unparseable piece", sched[1].text[:len(sched[1].text)/2]},
		{"a whole record without its newline", sched[1].text},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := Open(dir); err != nil {
				t.Fatal(err)
			}
			appendText(t, sched[0].path(dir), sched[0].text+"\n")
			appendText(t, sched[1].path(dir), tc.torn)
			r, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := registryState(t, r), openState(t, dir); got != want {
				t.Fatalf("open over a torn line:\n%s", diffLines(got, want))
			}
			// The writer isolates the torn piece with a newline and appends its own line.
			appendText(t, sched[1].path(dir), "\n"+sched[14].text+"\n")
			if _, err := r.Refresh(); err != nil {
				t.Fatal(err)
			}
			if got, want := registryState(t, r), openState(t, dir); got != want {
				t.Errorf("after the torn line was completed:\n%s", diffLines(got, want))
			}
		})
	}
}

// What this registry wrote itself is applied once: Add and Write already applied it, and Refresh
// skips those lines and applies only the other writers'.
func TestRefreshAfterOwnWrites(t *testing.T) {
	sched := refreshSchedule(t)
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	k := testKey(t, 13)
	for i, l := range sched {
		appendText(t, l.path(dir), l.text+"\n") // another writer
		if _, err := r.Write(claim.Spec{Subject: []claim.SubjectSpec{{URI: fmt.Sprint("urn:own:", i)}},
			Predicate: "https://example.org/v/own", By: "key:own", When: "2026-12-03T00:00:00Z"}, k); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Refresh(); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if got, want := registryState(t, r), openState(t, dir); got != want {
			t.Fatalf("after line %d and an own write: Refresh differs from a fresh Open:\n%s", i, diffLines(got, want))
		}
	}
}

// A store that changed before the point already read is never patched over: Refresh says to open it
// again and leaves the registry as it was.
func TestRefreshRefusesAChangedPrefix(t *testing.T) {
	sched := refreshSchedule(t)
	setup := func(t *testing.T) (string, *Registry, string) {
		dir := t.TempDir()
		if _, err := Open(dir); err != nil {
			t.Fatal(err)
		}
		for _, l := range sched[:10] {
			appendText(t, l.path(dir), l.text+"\n")
		}
		r, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		return dir, r, registryState(t, r)
	}
	scopeFile := sched[0].path
	for name, change := range map[string]func(t *testing.T, dir string){
		"a byte changed": func(t *testing.T, dir string) {
			p := scopeFile(dir)
			b, _ := os.ReadFile(p)
			b[10] ^= 1
			os.WriteFile(p, b, 0o644)
		},
		"truncated": func(t *testing.T, dir string) {
			p := scopeFile(dir)
			b, _ := os.ReadFile(p)
			os.WriteFile(p, b[:len(b)/2], 0o644)
		},
		"rewritten in another order, same length": func(t *testing.T, dir string) {
			p := scopeFile(dir)
			b, _ := os.ReadFile(p)
			ls := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			ls[0], ls[1] = ls[1], ls[0]
			os.WriteFile(p, []byte(strings.Join(ls, "\n")+"\n"), 0o644)
		},
		"removed": func(t *testing.T, dir string) { os.Remove(scopeFile(dir)) },
	} {
		t.Run(name, func(t *testing.T) {
			dir, r, before := setup(t)
			change(t, dir)
			if _, err := r.Refresh(); !errors.Is(err, ErrNeedsReopen) {
				t.Fatalf("Refresh = %v, want ErrNeedsReopen", err)
			}
			if after := registryState(t, r); after != before {
				t.Errorf("a refused Refresh changed the registry:\n%s", diffLines(after, before))
			}
		})
	}
}

// Only a whole-store Open can be refreshed.
func TestRefreshRefusesPartialRegistries(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if _, err := Open(other); err != nil {
		t.Fatal(err)
	}
	l := refreshSchedule(t)[1]
	appendText(t, l.path(dir), l.text+"\n")
	opens := map[string]func() (*Registry, error){
		"OpenForWrite": func() (*Registry, error) { return OpenForWrite(dir) },
		"OpenExcluding": func() (*Registry, error) {
			return OpenExcluding(dir, "sha256:"+strings.Repeat("a", 64))
		},
		// A union is refreshable (union_refresh_test.go), but not one that names a source twice: a
		// Refresh would read that source's files twice.
		"OpenUnion of one source twice": func() (*Registry, error) { return OpenUnion(dir, other, dir) },
	}
	for name, open := range opens {
		r, err := open()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := r.Refresh(); err == nil {
			t.Errorf("%s: Refresh succeeded on a registry that is not a whole-store Open", name)
		}
	}
}

func diffLines(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	var b strings.Builder
	for i := 0; i < len(g) || i < len(w); i++ {
		var gl, wl string
		if i < len(g) {
			gl = g[i]
		}
		if i < len(w) {
			wl = w[i]
		}
		if gl != wl {
			fmt.Fprintf(&b, "  refresh: %s\n  open:    %s\n", gl, wl)
		}
	}
	return b.String()
}

// A Refresh that fails changes nothing: kton-review F1 on #339. Positions for lines that arrived
// without one are written to .seq under the store's lock; when that write failed, the marks had
// already moved past the lines, so the next Refresh applied nothing and the registry never held
// what a fresh Open holds.
func TestAFailedRefreshChangesNothing(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	sched := refreshSchedule(t)
	dir := t.TempDir()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	half := len(sched) / 2
	for _, l := range sched[:half] {
		appendText(t, l.path(dir), l.text+"\n")
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := registryState(t, r)
	for _, l := range sched[half:] {
		appendText(t, l.path(dir), l.text+"\n")
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	_, ferr := r.Refresh()
	os.Chmod(dir, 0o755)
	if ferr == nil {
		t.Skip("the store directory stayed writable here; the position write did not fail")
	}
	if got := registryState(t, r); got != before {
		t.Fatalf("a failed Refresh changed the registry:\n%s", diffLines(got, before))
	}
	if _, err := r.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got, want := registryState(t, r), openState(t, dir); got != want {
		t.Errorf("after a failed Refresh and a good one, the registry differs from a fresh Open:\n%s", diffLines(got, want))
	}
}

// Bytes appended directly onto an unterminated piece Refresh already applied turn it into another
// line; that is a changed store, not new lines (kton-review nit on #339).
func TestRefreshRefusesBytesAppendedOntoAnAppliedPiece(t *testing.T) {
	sched := refreshSchedule(t)
	dir := t.TempDir()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	appendText(t, sched[1].path(dir), sched[1].text) // a whole record without its newline
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := registryState(t, r)
	appendText(t, sched[1].path(dir), sched[14].text+"\n") // no isolating newline
	if _, err := r.Refresh(); !errors.Is(err, ErrNeedsReopen) {
		t.Fatalf("Refresh = %v, want ErrNeedsReopen", err)
	}
	if got := registryState(t, r); got != before {
		t.Errorf("a refused Refresh changed the registry:\n%s", diffLines(got, before))
	}
}

// Positions belong to one numbering (.seq, its epoch). If the numbering is lost or replaced - a
// deleted or unreadable .seq, a restored backup - a fresh Open numbers every line again under a new
// epoch. Refresh used to keep the positions it held and number only the new lines from the new map,
// starting again at 1, so a new line could share a position with an old one; with nothing new it kept
// the old epoch. Either way it no longer answered as a fresh Open: a replaced numbering means reopen.
func TestRefreshRefusesAReplacedNumbering(t *testing.T) {
	sched := refreshSchedule(t)
	for _, tc := range []struct {
		name    string
		replace func(t *testing.T, seq string)
		more    bool
	}{
		{"removed, lines appended", func(t *testing.T, seq string) { os.Remove(seq) }, true},
		{"removed, nothing appended", func(t *testing.T, seq string) { os.Remove(seq) }, false},
		{"unreadable, lines appended", func(t *testing.T, seq string) { os.WriteFile(seq, []byte("{"), 0o644) }, true},
		{"another epoch, nothing appended", func(t *testing.T, seq string) {
			m := core.ReadSeqMap(seq)
			m.Epoch = core.NewEpoch()
			if err := core.WriteSeqMap(seq, m); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			half := len(sched) / 2
			for _, l := range sched[:half] {
				appendText(t, l.path(dir), l.text+"\n")
			}
			r, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			before := registryState(t, r)
			tc.replace(t, filepath.Join(dir, seqFileName))
			if tc.more {
				for _, l := range sched[half:] {
					appendText(t, l.path(dir), l.text+"\n")
				}
			}
			if _, err := r.Refresh(); !errors.Is(err, ErrNeedsReopen) {
				t.Fatalf("Refresh = %v, want ErrNeedsReopen", err)
			}
			if got := registryState(t, r); got != before {
				t.Errorf("a refused Refresh changed the registry:\n%s", diffLines(got, before))
			}
		})
	}
}
