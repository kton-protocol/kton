package registry_test

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/nekton/registry"
	"kton.dev/plankton/core"
)

func namedSeed(t *testing.T, k ed25519.PrivateKey, name string) core.Envelope {
	t.Helper()
	return sign(t, map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": claim.ScopePredicateType,
		"predicate":     map[string]any{"genesis": true, "scope": name},
	}, k)
}

func scopeFile(dir, scope string) string {
	return filepath.Join(dir, "objects", "scope", strings.TrimPrefix(scope, "sha256:")+".nekton.jsonl")
}

// appendLine writes a raw record line to a subnekton file, as a planted or mis-merged line would be.
func appendLine(t *testing.T, path string, env core.Envelope, id string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"claimId": id, "envelope": env})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

// kton-cockpit 30.11.: ScopeHeads reads one scope's files and must give exactly what a union open
// gives for that scope - heads, chain length, unresolved. Random scenarios over three stores: a scope
// with branches, claims spread over any subset of the stores (some held nowhere, so chains stay
// unresolved), co-signatures, a second scope as noise, misfiled and unreadable lines.
func TestScopeHeadsEqualsTheUnion(t *testing.T) {
	keys := []ed25519.PrivateKey{testKey(t), testKey(t)}
	for sc := 0; sc < 300; sc++ {
		rng := mrand.New(mrand.NewSource(int64(sc)))
		dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
		regs := make([]*registry.Registry, len(dirs))
		for i, d := range dirs {
			r, err := registry.Open(d)
			if err != nil {
				t.Fatal(err)
			}
			regs[i] = r
		}
		put := func(env core.Envelope) {
			for i := range regs {
				if rng.Intn(3) == 0 {
					if _, _, err := regs[i].Add(env); err != nil {
						t.Fatalf("scenario %d: add: %v", sc, err)
					}
				}
			}
		}
		k := keys[rng.Intn(2)]
		seed := namedSeed(t, k, fmt.Sprintf("s-%d", sc))
		scope := envID(t, seed)
		noiseSeed := namedSeed(t, k, fmt.Sprintf("noise-%d", sc))
		noise := envID(t, noiseSeed)
		put(seed)
		put(noiseSeed)
		members := []string{scope}
		var envs []core.Envelope
		for i := 0; i < 1+rng.Intn(8); i++ {
			prev := members[rng.Intn(len(members))] // any earlier member: branches happen
			env := scopedClaim(t, keys[rng.Intn(2)], fmt.Sprintf("c%d-%d", sc, i), scope, prev)
			members = append(members, envID(t, env))
			envs = append(envs, env)
			put(env)
			if rng.Intn(4) == 0 { // a co-signature of the same claim, elsewhere
				twin := scopedClaim(t, keys[0], fmt.Sprintf("c%d-%d", sc, i), scope, prev)
				if envID(t, twin) == envID(t, env) {
					put(twin)
				}
			}
			put(scopedClaim(t, k, fmt.Sprintf("n%d-%d", sc, i), noise, noise))
		}
		if rng.Intn(3) == 0 && len(envs) > 0 { // a planted line: a claim of this scope in the noise file
			env := envs[rng.Intn(len(envs))]
			appendLine(t, scopeFile(dirs[rng.Intn(3)], noise), env, envID(t, env))
		}
		if rng.Intn(5) == 0 { // a line that does not parse, in this scope's file
			p := scopeFile(dirs[rng.Intn(3)], scope)
			os.MkdirAll(filepath.Dir(p), 0o755)
			f, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			f.WriteString("{half a line\n")
			f.Close()
		}

		u, err := registry.OpenUnion(dirs...)
		if err != nil {
			t.Fatal(err)
		}
		wantHeads, wantLen, wantOK := u.Heads(scope)
		got, err := registry.ScopeHeads(scope, dirs...)
		if err != nil {
			t.Fatalf("scenario %d: %v", sc, err)
		}
		if !reflect.DeepEqual(got.Heads, wantHeads) || got.ChainLen != wantLen || got.Known != wantOK ||
			got.Unresolved != u.Unresolved(scope) {
			t.Fatalf("scenario %d: ScopeHeads = %+v; union: heads %v len %d known %v unresolved %d",
				sc, got, wantHeads, wantLen, wantOK, u.Unresolved(scope))
		}
		// The heads' records, as the union holds them: who signed a head (kton-cockpit 15a15e9b).
		if len(got.Records) != len(got.Heads) {
			t.Fatalf("scenario %d: %d records for %d heads", sc, len(got.Records), len(got.Heads))
		}
		for _, h := range got.Heads {
			want, found := u.Claim(h)
			if !found || !reflect.DeepEqual(got.Records[h].Envelope, want.Envelope) || got.Records[h].ClaimID != h {
				t.Fatalf("scenario %d: head %s's record differs from the union's", sc, h)
			}
		}
	}
}

// A line filed under another scope's file is refused by every read, so it cannot change a scope's
// heads behind ScopeHeads' back - and a full Open no longer takes it either.
func TestMisfiledLineIsRefused(t *testing.T) {
	k := testKey(t)
	d := t.TempDir()
	r, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	a, b := namedSeed(t, k, "a"), namedSeed(t, k, "b")
	aID, bID := envID(t, a), envID(t, b)
	for _, env := range []core.Envelope{a, b} {
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
	}
	// A claim of scope a, written only into b's file.
	planted := scopedClaim(t, k, "planted", aID, aID)
	appendLine(t, scopeFile(d, bID), planted, envID(t, planted))

	full, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if heads, _, _ := full.Heads(aID); !reflect.DeepEqual(heads, []string{aID}) {
		t.Errorf("Open took the misfiled line: heads of a = %v", heads)
	}
	if full.Dropped() == 0 {
		t.Error("the misfiled line was not counted as dropped")
	}
	got, err := registry.ScopeHeads(aID, d)
	if err != nil || !reflect.DeepEqual(got.Heads, []string{aID}) {
		t.Errorf("ScopeHeads = %+v, %v", got, err)
	}
	// Filed where it belongs, the same claim is taken by both.
	appendLine(t, scopeFile(d, aID), planted, envID(t, planted))
	full, _ = registry.Open(d)
	if heads, _, _ := full.Heads(aID); !reflect.DeepEqual(heads, []string{envID(t, planted)}) {
		t.Errorf("a correctly filed claim: heads %v", heads)
	}
	if got, _ := registry.ScopeHeads(aID, d); !reflect.DeepEqual(got.Heads, []string{envID(t, planted)}) {
		t.Errorf("ScopeHeads on a correctly filed claim: %+v", got)
	}
}

func TestScopeHeadsRefusesWhatOpenRefuses(t *testing.T) {
	if _, err := registry.ScopeHeads("sha256:" + strings.Repeat("a", 64)); err == nil {
		t.Error("no sources accepted")
	}
	if _, err := registry.ScopeHeads("sha256:"+strings.Repeat("a", 64), filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("an absent source accepted")
	}
	if _, err := registry.ScopeHeads("sha256:../../etc", t.TempDir()); err == nil {
		t.Error("a scope that is no content hash named a file")
	}
	got, err := registry.ScopeHeads("sha256:"+strings.Repeat("b", 64), t.TempDir())
	if err != nil || got.Known || len(got.Heads) != 0 {
		t.Errorf("an unknown scope: %+v, %v", got, err)
	}
}
