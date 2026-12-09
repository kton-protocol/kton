package template_test

import (
	"strings"
	"testing"

	"kton.dev/nekton/template"
)

// A ref field names a thing: a whole content hash or an IRI. A short id, bare hex or a word names
// nothing and used to be signed as a literal (kton-cockpit 9fcde94e: cites=4d9d5aad).
func TestARefFieldTakesOnlyWhatNamesSomething(t *testing.T) {
	dir, ap := setup(t)
	s, err := template.Load(dir, ap)
	if err != nil {
		t.Fatal(err)
	}
	subject := "sha256:" + strings.Repeat("a", 64)
	hex := strings.Repeat("4d9d5aad", 8)
	signs := func(v string) (any, error) {
		spec, err := s.Spec("qa/review", subject, map[string]string{"outcome": "pass", "basedOn": v}, nil)
		if err != nil {
			return nil, err
		}
		return spec.Object["basedOn"], nil
	}
	for _, v := range []string{
		"4d9d5aad",                 // a short id
		hex,                        // bare hex without sha256:
		"sha256:4d9d5aad",          // a short id with the prefix
		"sha256:" + hex + "0",      // one digit too many
		"sha256:" + hex[:63] + "g", // not hex
		"the base model",           // a word
		"nope:thing",               // an undeclared prefix
		"://x",                     // no scheme
	} {
		if got, err := signs(v); err == nil {
			t.Errorf("%q was accepted and signed as %v", v, got)
		}
	}
	for v, want := range map[string]string{
		"sha256:" + hex:                  "sha256:" + hex,
		"SHA256:" + strings.ToUpper(hex): "sha256:" + hex, // normalised, as replaces
		"https://example.org/model/run7": "https://example.org/model/run7",
		"urn:kton:example:run7":          "urn:kton:example:run7",
		"did:web:example.org":            "did:web:example.org",
		"qa:baseline":                    "https://kton.dev/v/qa/baseline", // a CURIE the alias file resolves
	} {
		got, err := signs(v)
		if err != nil {
			t.Errorf("%q refused: %v", v, err)
		} else if got != want {
			t.Errorf("%q signed as %v, want %s", v, got, want)
		}
	}
}
