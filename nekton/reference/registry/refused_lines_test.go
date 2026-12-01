package registry_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kton.dev/nekton/registry"
	"kton.dev/plankton/core"
)

func appendRaw(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
}

func lineCount(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

// #287 rest (kton-review V1 on #297): a line that is JSON but no valid record, and every other line
// Open refuses on its own, is named with its file, line and reason; and those are exactly what
// Dropped() counts when nothing in the store is deferred.
func TestRefusedLinesNameWhatOpenDropsOnItsOwn(t *testing.T) {
	k := testKey(t)
	d := t.TempDir()
	r, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	seed, other := namedSeed(t, k, "s"), namedSeed(t, k, "o")
	scope, otherScope := envID(t, seed), envID(t, other)
	good := scopedClaim(t, k, "good", scope, scope)
	for _, env := range []core.Envelope{seed, other, good} {
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
	}
	file := scopeFile(d, scope)
	rel := func(p string) string { r, _ := filepath.Rel(d, p); return filepath.ToSlash(r) }

	type want struct {
		file   string
		line   int
		reason string
	}
	var wants []want
	raw := func(line, reason string) {
		appendRaw(t, file, line)
		wants = append(wants, want{rel(file), lineCount(t, file), reason})
	}
	env := func(path string, e core.Envelope, id, reason string) {
		appendLine(t, path, e, id)
		wants = append(wants, want{rel(path), lineCount(t, path), reason})
	}
	raw(`null`, "no claim")
	raw(`{}`, "no claim")
	raw(`{"claimId":"sha256:`+strings.Repeat("a", 64)+`"}`, "no claim")
	env(file, signedRaw(k, []byte(`{"not":"a statement"}`)), "", "claim sha256:")
	env(file, good, envID(t, seed), "planted claim")
	unsigned := scopedClaim(t, k, "unsigned", scope, envID(t, good))
	unsigned.Signatures = nil
	env(file, unsigned, envID(t, unsigned), "no signature")
	noprev := scopedClaim(t, k, "noprev", scope, "")
	env(file, noprev, envID(t, noprev), "prev")
	misfiled := scopedClaim(t, k, "misfiled", scope, envID(t, good))
	env(scopeFile(d, otherScope), misfiled, envID(t, misfiled), "filed in "+otherScope)

	got, err := registry.RefusedLines(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(wants) {
		t.Fatalf("%d refused lines named, want %d: %+v", len(got), len(wants), got)
	}
	byPlace := map[string]registry.RefusedLine{}
	for _, l := range got {
		byPlace[fmt.Sprintf("%s:%d", l.File, l.Line)] = l
	}
	for _, w := range wants {
		l, ok := byPlace[fmt.Sprintf("%s:%d", w.file, w.line)]
		if !ok {
			t.Errorf("%s:%d (%s) not named", w.file, w.line, w.reason)
			continue
		}
		if !strings.Contains(l.Reason, w.reason) {
			t.Errorf("%s:%d: reason %q, want it to mention %q", w.file, w.line, l.Reason, w.reason)
		}
	}
	o, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if o.Dropped() != len(got) || o.Unresolved(scope) != 0 {
		t.Errorf("Dropped()=%d, Unresolved=%d; the store refuses exactly the %d named lines", o.Dropped(), o.Unresolved(scope), len(got))
	}
	if bad, _ := registry.UnreadableLines(d); len(bad) != 0 {
		t.Errorf("a refused line is listed as unreadable too: %+v", bad)
	}
}

// What Open admits is never named: a store of valid records only, co-signatures and an unscoped
// claim included, lists nothing.
func TestRefusedLinesListsNothingInAValidStore(t *testing.T) {
	k, k2 := testKey(t), testKey(t)
	d := t.TempDir()
	r, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	seed := namedSeed(t, k, "s")
	scope := envID(t, seed)
	c := scopedClaim(t, k, "c", scope, scope)
	for _, env := range []core.Envelope{seed, c, scopedClaim(t, k2, "c", scope, scope), sign(t, statement(claimBody("unscoped")), k)} {
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := registry.RefusedLines(d); err != nil || len(got) != 0 {
		t.Errorf("RefusedLines = %+v, %v; want none", got, err)
	}
}
