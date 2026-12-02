package rdf

import (
	"crypto/ed25519"
	"crypto/sha256"
	"regexp"
	"slices"
	"strings"
	"testing"

	"kton.dev/plankton/core"
	"kton.dev/plankton/foton"
	"kton.dev/plankton/registry"
	"kton.dev/plankton/vocab"
)

var (
	nkCurie = regexp.MustCompile(`(?:^|[\s;\[(])nk:([A-Za-z][A-Za-z0-9_-]*)`)
	nkIRI   = regexp.MustCompile(`<` + regexp.QuoteMeta(vocab.NS) + `([^>/]+)>`)
)

// nkTerms is every kton.dev/v/ term in a projection, written as nk:x or as the full IRI.
func nkTerms(out string) map[string]bool {
	seen := map[string]bool{}
	for _, re := range []*regexp.Regexp{nkCurie, nkIRI} {
		for _, m := range re.FindAllStringSubmatch(out, -1) {
			seen[vocab.NS+m[1]] = true
		}
	}
	return seen
}

// The foton projection writes no kton.dev/v/ term that kton.dev/plankton/vocab does not export, and
// every foton and attribution term there is written by it: a new term in a rendering, or a term
// renamed in one place only, fails here (kton-cockpit kernel ask 4a).
func TestFotonProjectionTermsAreExported(t *testing.T) {
	r, err := registry.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte("vocab"))
	k := ed25519.NewKeyFromSeed(s[:])
	o := sha256.Sum256([]byte("other"))
	other := ed25519.NewKeyFromSeed(o[:]).Public().(ed25519.PublicKey)
	env, id, err := foton.SignWith(foton.Spec{Statement: "v1",
		Inputs:  []foton.FileSpec{{Path: "in.csv", Hash: core.HashBytes([]byte("i"))}},
		Outputs: []foton.FileSpec{{Path: "out.csv", Hash: core.HashBytes([]byte("o"))}},
		Protocol: &foton.ProtocolSpec{Kind: "run",
			Descriptor: map[string]any{"cmd": "x", "declared": "hand", "environment": core.HashBytes([]byte("env"))},
			Conditions: []core.Condition{{Kind: "network", Ref: "https://example.org/api"}}}}, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(env); err != nil {
		t.Fatal(err)
	}

	var outs []string
	for _, keys := range [][]ed25519.PublicKey{{k.Public().(ed25519.PublicKey)}, {other}, nil} {
		ttl, err := Turtle(r, "", keys)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, ttl)
	}
	own, err := Record(r, id)
	if err != nil {
		t.Fatal(err)
	}
	outs = append(outs, string(own))
	att, err := Attribution(r, id, []ed25519.PublicKey{k.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range att {
		outs = append(outs, string(q))
	}

	emitted := nkTerms(strings.Join(outs, "\n"))
	exported := vocab.Terms()
	for term := range emitted {
		if !slices.Contains(exported, term) {
			t.Errorf("the foton projection writes %s, which kton.dev/plankton/vocab does not export", term)
		}
	}
	for _, want := range []string{
		vocab.ProtocolKind, vocab.ProtocolRef, vocab.ProtocolDescriptor, vocab.Environment, vocab.Declared,
		vocab.Conditional, vocab.Condition, vocab.ConditionKind, vocab.ConditionRef,
		vocab.SignerVerified, vocab.ClaimedSigner,
	} {
		if !emitted[want] {
			t.Errorf("vocab exports %s as a foton term, and no foton projection writes it", want)
		}
	}
}
