package registry_test

import (
	"strings"
	"testing"

	"kton.dev/plankton/registry"
)

// kton-cockpit kernel ask 2, plankton side: a union holding only what keep names, without a copy;
// a single source is filtered too; the stamp moves when a source changes and not with source order.
func TestOpenUnionKeepAndStamp(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	ra, _ := registry.Open(a)
	rb, _ := registry.Open(b)
	e1, id1 := signFoton(t, strings.Repeat("1", 64), nil)
	e2, id2 := signFoton(t, strings.Repeat("2", 64), nil)
	e3, id3 := signFoton(t, strings.Repeat("3", 64), nil)
	if _, _, err := ra.Add(e1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rb.Add(e2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rb.Add(e3); err != nil {
		t.Fatal(err)
	}
	keep := func(id string) bool { return id == id1 || id == id3 }
	u, err := registry.OpenUnionKeep(keep, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := u.Foton(id1); !ok {
		t.Error("kept foton from source a missing")
	}
	if _, ok := u.Foton(id3); !ok {
		t.Error("kept foton from source b missing")
	}
	if _, ok := u.Foton(id2); ok || u.Len() != 2 {
		t.Errorf("the kept union holds %d fotons (id2 held: %v); want exactly the 2 kept", u.Len(), ok)
	}
	single, err := registry.OpenUnionKeep(func(id string) bool { return id == id2 }, b)
	if err != nil {
		t.Fatal(err)
	}
	if single.Len() != 1 {
		t.Errorf("a single filtered source holds %d fotons, want 1", single.Len())
	}
	if _, err := registry.OpenUnionKeep(nil, a); err == nil {
		t.Error("a nil keep was accepted")
	}

	s1, pos, err := registry.UnionStamp(a, b)
	if err != nil || len(pos) != 2 {
		t.Fatalf("UnionStamp: %v, %d positions", err, len(pos))
	}
	if s2, _, _ := registry.UnionStamp(b, a); s2 != s1 {
		t.Error("the stamp depends on the order of the sources")
	}
	e4, _ := signFoton(t, strings.Repeat("4", 64), nil)
	if _, _, err := ra.Add(e4); err != nil {
		t.Fatal(err)
	}
	if s3, _, _ := registry.UnionStamp(a, b); s3 == s1 {
		t.Error("a record added to a source did not move the stamp")
	}
	if _, _, err := registry.UnionStamp(a, t.TempDir()+"/absent"); err == nil {
		t.Error("an absent source was stamped")
	}
}
