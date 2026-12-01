package registry_test

import (
	"fmt"
	mrand "math/rand"
	"strings"
	"testing"

	"kton.dev/nekton/registry"
	"kton.dev/plankton/core"
)

// kton-cockpit kernel ask 3: a claim's place in its chain, from the chain the registry settled. A
// seed is 0, each claim one more than its prev, a fork shares a position, and a deferred or unscoped
// claim has none.
func TestChainPositions(t *testing.T) {
	k := testKey(t)
	r, err := registry.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seed := namedSeed(t, k, "s")
	s := envID(t, seed)
	c1 := scopedClaim(t, k, "c1", s, s)
	c2 := scopedClaim(t, k, "c2", s, envID(t, c1))
	fork := scopedClaim(t, k, "fork", s, envID(t, c1))
	c3 := scopedClaim(t, k, "c3", s, envID(t, c2))
	waiting := scopedClaim(t, k, "waiting", s, "sha256:"+strings.Repeat("e", 64))
	unscoped := sign(t, statement(claimBody("unscoped")), k)
	// c3 before c2: positions come from the settled chain, not from arrival order.
	for _, env := range []core.Envelope{seed, c1, c3, c2, fork, waiting, unscoped} {
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
	}
	pos, err := r.ChainPositions()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{s: 0, envID(t, c1): 1, envID(t, c2): 2, envID(t, fork): 2, envID(t, c3): 3}
	for id, w := range want {
		if got, ok := pos[id]; !ok || got != w {
			t.Errorf("%s: position %d (held %v), want %d", id[:15], got, ok, w)
		}
	}
	for name, id := range map[string]string{"deferred": envID(t, waiting), "unscoped": envID(t, unscoped)} {
		if p, ok := pos[id]; ok {
			t.Errorf("the %s claim has position %d; want none", name, p)
		}
	}
	if len(pos) != len(want) {
		t.Errorf("%d positions, want %d", len(pos), len(want))
	}
}

// Over random chains with forks, the positions equal a plain recursive count over prev.
func TestChainPositionsEqualARecursiveCount(t *testing.T) {
	k := testKey(t)
	for sc := 0; sc < 20; sc++ {
		rng := mrand.New(mrand.NewSource(int64(sc)))
		r, err := registry.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]int{}
		for i := 0; i < 1+rng.Intn(3); i++ {
			seed := namedSeed(t, k, fmt.Sprintf("s%d-%d", sc, i))
			s := envID(t, seed)
			if _, _, err := r.Add(seed); err != nil {
				t.Fatal(err)
			}
			want[s] = 0
			ids := []string{s}
			for j := 0; j < rng.Intn(12); j++ {
				prev := ids[rng.Intn(len(ids))]
				c := scopedClaim(t, k, fmt.Sprintf("c%d-%d-%d", sc, i, j), s, prev)
				if _, _, err := r.Add(c); err != nil {
					t.Fatal(err)
				}
				id := envID(t, c)
				want[id] = want[prev] + 1
				ids = append(ids, id)
			}
		}
		got, err := r.ChainPositions()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) {
			t.Fatalf("scenario %d: %d positions, want %d", sc, len(got), len(want))
		}
		for id, w := range want {
			if got[id] != w {
				t.Errorf("scenario %d: %s at %d, want %d", sc, id[:15], got[id], w)
			}
		}
	}
}

// kton-review C1 on #334: a registry from OpenForWrite holds only the scopes a write loaded, so a
// whole-store answer from it would be silently partial. ChainPositions refuses it; Open answers.
func TestChainPositionsRefusesALazyRegistry(t *testing.T) {
	k := testKey(t)
	d := t.TempDir()
	r, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	seed := namedSeed(t, k, "s")
	s := envID(t, seed)
	for _, env := range []core.Envelope{seed, scopedClaim(t, k, "c", s, s)} {
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
	}
	w, err := registry.OpenForWrite(d)
	if err != nil {
		t.Fatal(err)
	}
	if pos, err := w.ChainPositions(); err == nil {
		t.Errorf("OpenForWrite answered %d positions; want a refusal", len(pos))
	}
	full, _ := registry.Open(d)
	if pos, err := full.ChainPositions(); err != nil || len(pos) != 2 {
		t.Errorf("Open: %d positions, %v; want 2", len(pos), err)
	}
}
