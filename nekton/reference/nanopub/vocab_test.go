package nanopub

import (
	"crypto/ed25519"
	"regexp"
	"slices"
	"strings"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/nekton/registry"
	"kton.dev/nekton/template"
	"kton.dev/plankton/core"
	"kton.dev/plankton/vocab"
)

var (
	nkCurie = regexp.MustCompile(`(?:^|[\s;\[(])nk:([A-Za-z][A-Za-z0-9_-]*)`)
	nkIRI   = regexp.MustCompile(`<` + regexp.QuoteMeta(vocab.NS) + `([^>/]+)>`)
)

func nkTerms(out string) map[string]bool {
	seen := map[string]bool{}
	for _, re := range []*regexp.Regexp{nkCurie, nkIRI} {
		for _, m := range re.FindAllStringSubmatch(out, -1) {
			seen[vocab.NS+m[1]] = true
		}
	}
	return seen
}

// The claim projection writes no kton.dev/v/ term that kton.dev/plankton/vocab does not export, and
// every claim and attribution term there is written by it, in the TriG, the per-record quads or the
// root's registration (kton-cockpit kernel ask 4a). The claims' own predicate is outside the
// namespace, so only kernel terms are counted.
func TestClaimProjectionTermsAreExported(t *testing.T) {
	signer := seedKey("reviewer")
	seed := signSeed(t, "study-1", map[string]any{"hash": "sha256:" + strings.Repeat("ab", 32)})
	_, _, seedID, err := parseRecord(seed)
	if err != nil {
		t.Fatal(err)
	}
	scoped, _, err := claim.SignWith(claim.Spec{
		Subject:   []claim.SubjectSpec{{Hash: "sha256:" + strings.Repeat("cd", 32)}},
		Predicate: "https://example.org/reviewed", By: "reviewer", When: "2026-12-02T00:00:00Z",
		Object:   map[string]any{"verdict": "ok", "replaces": "sha256:" + strings.Repeat("ef", 32)},
		Evidence: []any{map[string]any{"hash": "sha256:" + strings.Repeat("12", 32), "mediaType": "text/plain"}},
		Scope:    "sha256:" + seedID, Prev: "sha256:" + seedID,
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	registers, _, err := claim.SignWith(claim.Spec{
		Subject:   []claim.SubjectSpec{{Hash: "sha256:" + seedID}},
		Predicate: registry.RegistersPredicate, By: "store", When: "2026-12-02T00:00:00Z",
	}, signer)
	if err != nil {
		t.Fatal(err)
	}

	pub := signer.Public().(ed25519.PublicKey)
	stranger := seedKey("stranger").Public().(ed25519.PublicKey)
	var outs []string
	for _, env := range []core.Envelope{seed, scoped, registers} {
		st, body, id, err := parseRecord(env)
		if err != nil {
			t.Fatal(err)
		}
		for _, keys := range [][]ed25519.PublicKey{{pub}, {stranger}, nil} {
			outs = append(outs, RenderTrig(NewContext(template.Set{}, keys), st, body, env, id, "", "", ""))
		}
		own, err := Record(NewRecordContext(template.Set{}), env)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, string(own))
		att, err := Attribution(NewRecordContext(template.Set{}), env, []ed25519.PublicKey{pub})
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range att {
			outs = append(outs, string(q))
		}
	}

	emitted := nkTerms(strings.Join(outs, "\n"))
	exported := vocab.Terms()
	for term := range emitted {
		if !slices.Contains(exported, term) {
			t.Errorf("the claim projection writes %s, which kton.dev/plankton/vocab does not export", term)
		}
	}
	for _, want := range []string{
		vocab.ScopeClass, vocab.Scope, vocab.Parent, vocab.Genesis, vocab.Prev, vocab.Evidence,
		vocab.Replaces, vocab.Registers, vocab.SignedAs, vocab.SignatureAlgorithm, vocab.KeyID,
		vocab.DSSESignature, vocab.SignerVerified, vocab.ClaimedSigner,
	} {
		if !emitted[want] {
			t.Errorf("vocab exports %s as a claim term, and no claim projection writes it", want)
		}
	}
}
