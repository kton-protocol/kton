package spectrum

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"kton.dev/plankton/core"
	"kton.dev/plankton/registry"
)

func h(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// record adds a signed foton in -> out under protocol ref to r.
func record(t *testing.T, r *registry.Registry, priv ed25519.PrivateKey, in, out, ref string) {
	t.Helper()
	digest := func(x string) map[string]any { return map[string]any{"sha256": strings.TrimPrefix(x, "sha256:")} }
	st := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "out", "digest": digest(out)}},
		"predicateType": core.PredicateFoton,
		"predicate": map[string]any{
			"inputs":   []any{map[string]any{"name": "in", "digest": digest(in)}},
			"protocol": map[string]any{"kind": "run", "ref": ref},
		},
	}
	payload, err := core.CanonValue(st)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, core.PAE(core.PayloadType, payload))
	env := core.Envelope{PayloadType: core.PayloadType, Payload: base64.StdEncoding.EncodeToString(payload)}
	env.Signatures = append(env.Signatures, struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}{core.KeyIDHex(priv.Public().(ed25519.PublicKey)), base64.StdEncoding.EncodeToString(sig)})
	if _, _, err := r.Add(env); err != nil {
		t.Fatal(err)
	}
}

// fixture: references a, b and c are recorded outputs; a candidate run produced a (identical), b2 (a
// different raw output of b that the normalizer maps to the same canonical form) and x (wrong).
func fixture(t *testing.T) (*registry.Registry, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := registry.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gold, cand, norm := h("gold-tool"), h("candidate-tool"), h("normalizer")
	for _, o := range []string{"a", "b", "c"} {
		record(t, r, priv, h("data-"+o), h(o), gold)
	}
	for _, o := range []string{"a", "b2", "x"} {
		record(t, r, priv, h("data-"+o), h(o), cand)
	}
	record(t, r, priv, h("b"), h("b-canonical"), norm)
	record(t, r, priv, h("b2"), h("b-canonical"), norm)
	return r, norm
}

func spec(norm string, members ...string) Spectrum {
	s := Spectrum{Spectrum: "tool", Normalizer: norm}
	for _, m := range members {
		s.Members = append(s.Members, Member{Name: m, Output: h(m)})
	}
	return s
}

func TestCheckReportsEachMember(t *testing.T) {
	r, norm := fixture(t)
	res, err := Check(r, spec(norm, "a", "b", "c"), map[string]string{"a": h("a"), "b": h("b2"), "c": h("x")})
	if err != nil {
		t.Fatal(err)
	}
	want := []Status{Identical, Via, NotFulfilled}
	for i, m := range res.Members {
		if m.Status != want[i] {
			t.Errorf("member %s: got %s, want %s", m.Name, m.Status, want[i])
		}
	}
	if res.Fulfilled != 2 || res.Outcome() != OutcomeFailed {
		t.Errorf("got %d fulfilled, outcome %s; want 2, failed", res.Fulfilled, res.Outcome())
	}
}

// Spec-test Scenario 7 (the half-passing candidate): reproducing some members is not fulfilment.
func TestPartialFulfilmentIsNotFulfilment(t *testing.T) {
	r, _ := fixture(t)
	res, err := Check(r, spec("", "a", "c"), map[string]string{"a": h("a"), "c": h("x")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Fulfilled != 1 || res.Outcome() != OutcomeFailed {
		t.Errorf("got %d fulfilled, outcome %s; want 1, failed", res.Fulfilled, res.Outcome())
	}
}

func TestNoCandidateIsIncompleteNotFailed(t *testing.T) {
	r, _ := fixture(t)
	res, err := Check(r, spec("", "a", "b"), map[string]string{"a": h("a")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Members[1].Status != NoCandidate || res.Missing != 1 || res.Outcome() != OutcomeIncomplete {
		t.Errorf("got %+v, outcome %s; want b no-candidate, incomplete", res, res.Outcome())
	}
	if res, _ := Check(r, spec("", "a", "b"), map[string]string{"a": h("a"), "b": h("b")}); res.Outcome() != OutcomeFulfilled {
		t.Errorf("every member fulfilled: got outcome %s", res.Outcome())
	}
}

// Hashes that back no recorded computation must not score as identical: equal strings are not a
// reproduction unless both are outputs of fotons in the registry.
func TestInventedHashesFulfilNothing(t *testing.T) {
	r, _ := fixture(t)
	ghost := h("never-computed")
	res, err := Check(r, Spectrum{Spectrum: "tool", Members: []Member{{Name: "g", Output: ghost}}}, map[string]string{"g": ghost})
	if err != nil {
		t.Fatal(err)
	}
	if res.Members[0].Status != ReferenceNotRecorded || res.Outcome() != OutcomeFailed {
		t.Errorf("fabricated reference: got %s, outcome %s", res.Members[0].Status, res.Outcome())
	}
	res, err = Check(r, spec("", "a"), map[string]string{"a": ghost})
	if err != nil {
		t.Fatal(err)
	}
	if res.Members[0].Status != CandidateNotRecorded {
		t.Errorf("fabricated candidate: got %s", res.Members[0].Status)
	}
}

func TestCheckRefuses(t *testing.T) {
	r, _ := fixture(t)
	for name, tc := range map[string]struct {
		s    Spectrum
		cand map[string]string
		want string
	}{
		"no members":       {Spectrum{Spectrum: "tool"}, nil, "defines no members"},
		"unknown member":   {spec("", "a"), map[string]string{"a": h("a"), "typo": h("a")}, "names no member"},
		"not a hash":       {spec("", "a"), map[string]string{"a": "sha256:abc"}, "content hash"},
		"uppercase digest": {spec("", "a"), map[string]string{"a": strings.ToUpper(h("a"))}, "content hash"},
	} {
		if _, err := Check(r, tc.s, tc.cand); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}

// cockpit-verticleformat 01.12. (nonmem@7.5.0, three 0-byte vendor references): a member whose
// reference is the empty content is reproduced by any run that writes nothing, so the spectrum is
// refused - in any spelling of that hash - rather than counted as fulfilled.
func TestEmptyReferenceIsRefused(t *testing.T) {
	r, _ := fixture(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if EmptyContent != h("") {
		t.Fatalf("EmptyContent %s is not the hash of zero bytes %s", EmptyContent, h(""))
	}
	record(t, r, priv, h("vendor-data"), EmptyContent, h("gold-tool"))
	record(t, r, priv, h("cand-data"), EmptyContent, h("candidate-tool"))
	for _, ref := range []string{EmptyContent, strings.ToUpper(EmptyContent[:7]) + EmptyContent[7:]} {
		s := spec("", "a")
		s.Members = append(s.Members, Member{Name: "vendor-sim", Output: ref})
		_, err := Check(r, s, map[string]string{"a": h("a"), "vendor-sim": EmptyContent})
		if err == nil || !strings.Contains(err.Error(), "vendor-sim") || !strings.Contains(err.Error(), "empty content") {
			t.Errorf("reference %s: got %v, want the spectrum refused naming vendor-sim", ref, err)
		}
	}
}

// The same hole one step further: a normalizer that maps both outputs to the empty content makes
// them meet, and that match compares nothing.
func TestNormalizerToEmptyIsNotFulfilment(t *testing.T) {
	r, _ := fixture(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	strip := h("strip-everything")
	record(t, r, priv, h("c"), EmptyContent, strip)
	record(t, r, priv, h("x"), EmptyContent, strip)
	res, err := Check(r, spec(strip, "a", "c"), map[string]string{"a": h("a"), "c": h("x")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Members[1].Status != NormalizedEmpty || res.Fulfilled != 1 || res.Outcome() != OutcomeFailed {
		t.Errorf("got %+v, outcome %s; want c normalized-empty, 1 fulfilled, failed", res.Members, res.Outcome())
	}
}

// A candidate names its member, so two members of one name cannot both be checked. kton-review
// 18.12. reproduced both shapes on main: t:A,t:B reported 1/2 (one member checked against the other's
// candidate), and t:A,t:A reported 2/2 - one result counted twice. Check refuses both.
func TestCheckRefusesARepeatedMemberName(t *testing.T) {
	r, _ := fixture(t)
	for name, outs := range map[string][]string{
		"t:A,t:B": {"a", "b"},
		"t:A,t:A": {"a", "a"},
	} {
		s := Spectrum{Spectrum: "tool"}
		for _, o := range outs {
			s.Members = append(s.Members, Member{Name: "t", Output: h(o)})
		}
		res, err := Check(r, s, map[string]string{"t": h("a")})
		if err == nil || !strings.Contains(err.Error(), `names member "t" twice`) {
			t.Errorf("%s: want a refusal naming the repeated member, got %v (result %d/%d)", name, err, res.Fulfilled, len(res.Members))
		}
	}
}

func TestDuplicateMember(t *testing.T) {
	m := func(names ...string) []Member {
		var ms []Member
		for _, n := range names {
			ms = append(ms, Member{Name: n, Output: h(n)})
		}
		return ms
	}
	for _, c := range []struct {
		ms   []Member
		want string
	}{
		{nil, ""}, {m("a"), ""}, {m("a", "b"), ""}, {m("a", "b", "a"), "a"}, {m("a", "b", "b", "a"), "b"},
	} {
		if got := DuplicateMember(c.ms); got != c.want {
			t.Errorf("DuplicateMember(%v) = %q, want %q", c.ms, got, c.want)
		}
	}
}
