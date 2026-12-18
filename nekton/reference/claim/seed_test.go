package claim

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// SeedSpec is the one builder of a seed (SPEC §7.4): its spec must be a seed by the same test the
// reader applies, and its parent must be a Ref, never the subject shape.
func TestSeedSpec_Shape(t *testing.T) {
	h := "sha256:" + strings.Repeat("ab", 32)
	cases := []struct {
		parent string
		want   map[string]any // the parent member, nil when absent
	}{
		{"", nil},
		{h, map[string]any{"hash": h}},
		{strings.Repeat("ab", 32), map[string]any{"hash": h}}, // a bare hex id is the same hash
		{"urn:nekton:scope:team", map[string]any{"uri": "urn:nekton:scope:team"}},
	}
	for _, c := range cases {
		spec, err := SeedSpec("lab/run", "alice", "2026-12-18T00:00:00Z", c.parent)
		if err != nil {
			t.Fatalf("parent %q: %v", c.parent, err)
		}
		if spec.PredicateType != ScopePredicateType {
			t.Fatalf("predicate type %q", spec.PredicateType)
		}
		if len(spec.Subject) != 1 || spec.Subject[0].URI != "urn:nekton:scope:lab/run" {
			t.Fatalf("subject %+v", spec.Subject)
		}
		b := spec.PredicateBody
		if b["scope"] != "lab/run" || b["genesis"] != true || b["by"] != "alice" || b["when"] != "2026-12-18T00:00:00Z" {
			t.Fatalf("body %v", b)
		}
		got, has := b["parent"]
		if c.want == nil {
			if has {
				t.Fatalf("no parent given, body has %v", got)
			}
			continue
		}
		g, _ := got.(map[string]any)
		if len(g) != len(c.want) || g["hash"] != c.want["hash"] || g["uri"] != c.want["uri"] {
			t.Fatalf("parent %q: got %v, want %v", c.parent, got, c.want)
		}
	}
}

// A seed it builds signs and reads back as a seed; the same inputs give the same claim id.
func TestSeedSpec_SignsAsSeed(t *testing.T) {
	var seed [32]byte
	seed[0] = 7
	priv := ed25519.NewKeyFromSeed(seed[:])
	spec, err := SeedSpec("lab", "alice", "2026-12-18T00:00:00Z", "")
	if err != nil {
		t.Fatal(err)
	}
	env, id, err := SignWith(spec, priv)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := ParseEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	if !st.IsSeed() {
		t.Fatal("SeedSpec's claim does not read back as a seed")
	}
	spec2, _ := SeedSpec("lab", "alice", "2026-12-18T00:00:00Z", "")
	if _, id2, _ := SignWith(spec2, priv); id2 != id {
		t.Fatalf("same seed, two ids: %s %s", id, id2)
	}
}

func TestSeedSpec_Refuses(t *testing.T) {
	for _, c := range []struct{ name, parent string }{
		{"", ""},           // no name
		{"lab", "sha256:"}, // a hash prefix without a hash
		{"lab", "nothing"}, // neither hash nor URI
	} {
		if _, err := SeedSpec(c.name, "alice", "2026-12-18T00:00:00Z", c.parent); err == nil {
			t.Fatalf("SeedSpec(%q, parent %q) accepted", c.name, c.parent)
		}
	}
}
