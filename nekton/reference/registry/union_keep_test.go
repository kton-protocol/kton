package registry_test

import (
	"fmt"
	"sort"
	"testing"

	"kton.dev/nekton/registry"
)

func feedIDs(r *registry.Registry) []string {
	var ids []string
	for _, rec := range r.Records(0) {
		ids = append(ids, rec.ClaimID)
	}
	sort.Strings(ids)
	return ids
}

// kton-cockpit kernel ask 2: a union over sources, holding only what keep names, without a copy. It
// equals the full union restricted to the kept ids (when keep keeps whole chains), a single source is
// filtered too, a claim whose seed is not kept is not resolved, and the stamp moves when a source
// changes and not when the order of sources does.
func TestOpenUnionKeepAndStamp(t *testing.T) {
	k := testKey(t)
	a, b := t.TempDir(), t.TempDir()
	ra, _ := registry.Open(a)
	rb, _ := registry.Open(b)
	var keepIDs, dropIDs []string
	for i := 0; i < 3; i++ {
		seed := namedSeed(t, k, fmt.Sprintf("s%d", i))
		id := envID(t, seed)
		c := scopedClaim(t, k, fmt.Sprintf("c%d", i), id, id)
		// the seed in one source, its claim in the other: the union settles across them
		if _, _, err := ra.Add(seed); err != nil {
			t.Fatal(err)
		}
		if _, _, err := rb.Add(c); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			keepIDs = append(keepIDs, id, envID(t, c))
		} else {
			dropIDs = append(dropIDs, id, envID(t, c))
		}
	}
	keepSet := map[string]bool{}
	for _, id := range keepIDs {
		keepSet[id] = true
	}
	keep := func(id string) bool { return keepSet[id] }

	u, err := registry.OpenUnionKeep(keep, a, b)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(keepIDs)
	if got := feedIDs(u); fmt.Sprint(got) != fmt.Sprint(keepIDs) {
		t.Errorf("kept union delivers %v, want %v", got, keepIDs)
	}
	full, _ := registry.OpenUnion(b, a)
	for _, id := range dropIDs {
		if _, ok := full.Claim(id); !ok {
			t.Fatalf("the full union lacks %s", id)
		}
		if _, ok := u.Claim(id); ok {
			t.Errorf("the kept union holds %s, which keep does not name", id)
		}
	}

	// A single source is filtered too; a claim whose seed is not kept does not resolve.
	single, err := registry.OpenUnionKeep(func(id string) bool { return id == dropIDs[1] }, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := single.Claim(dropIDs[1]); ok || single.Dropped() != 1 {
		t.Errorf("a claim without its seed: held %v, dropped %d; want deferred, not held", ok, single.Dropped())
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
	if _, _, err := rb.Add(scopedClaim(t, k, "late", dropIDs[0], dropIDs[1])); err != nil {
		t.Fatal(err)
	}
	if s3, _, _ := registry.UnionStamp(a, b); s3 == s1 {
		t.Error("a record added to a source did not move the stamp")
	}
	if _, _, err := registry.UnionStamp(a, t.TempDir()+"/absent"); err == nil {
		t.Error("an absent source was stamped")
	}
}

// kton-review C1 on #333: a line that stores no claimId is admitted under the id it derives, so
// OpenUnion holds it, and OpenUnionKeep must hold it too when keep names that derived id.
func TestOpenUnionKeepFiltersOnTheDerivedID(t *testing.T) {
	k := testKey(t)
	a, b := t.TempDir(), t.TempDir()
	ra, _ := registry.Open(a)
	if _, err := registry.Open(b); err != nil {
		t.Fatal(err)
	}
	seed := namedSeed(t, k, "s")
	s := envID(t, seed)
	if _, _, err := ra.Add(seed); err != nil {
		t.Fatal(err)
	}
	c := scopedClaim(t, k, "no stored id", s, s)
	cid := envID(t, c)
	appendLine(t, scopeFile(b, s), c, "") // the line carries no claimId
	full, err := registry.OpenUnion(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := full.Claim(cid); !ok {
		t.Fatal("setup: OpenUnion does not hold the line without a stored claimId")
	}
	u, err := registry.OpenUnionKeep(func(id string) bool { return id == s || id == cid }, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := u.Claim(cid); !ok {
		t.Error("OpenUnionKeep drops a line whose derived id keep names")
	}
	if u.Dropped() != 0 {
		t.Errorf("Dropped() = %d; an unkept line is neither held nor refused", u.Dropped())
	}
}
