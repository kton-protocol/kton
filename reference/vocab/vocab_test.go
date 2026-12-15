package vocab

import (
	"strings"
	"testing"
)

// Every term is in the namespace, has a local name and is listed once.
func TestTermsAreDistinctAndInTheNamespace(t *testing.T) {
	seen := map[string]bool{}
	for _, term := range Terms() {
		local := strings.TrimPrefix(term, NS)
		if local == term || local == "" || strings.ContainsAny(local, "/#") {
			t.Errorf("%q is not a term in %s", term, NS)
		}
		if seen[term] {
			t.Errorf("%s is listed twice", term)
		}
		seen[term] = true
	}
	// Terms is exactly the kinds plus Position: a term listed outside them is a term no test checks
	// a rendering for (kton-review nit on #336).
	if n := len(FotonTerms()) + len(AttributionTerms()) + len(ClaimTerms()) + 1; len(seen) != n || !seen[Position] {
		t.Errorf("Terms has %d distinct terms, want %d: the kinds plus Position", len(seen), n)
	}
	if seen[FieldNS] {
		t.Error("the field namespace is listed as a term")
	}
}

// The scope conventions are terms in the namespace, distinct from each other and from every kernel
// term: a rendering test that checks Terms must not find them there.
func TestScopeTermsAreNotKernelTerms(t *testing.T) {
	kernel := map[string]bool{}
	for _, term := range Terms() {
		kernel[term] = true
	}
	seen := map[string]bool{}
	for _, term := range ScopeTerms() {
		local := strings.TrimPrefix(term, NS)
		if local == term || local == "" || strings.ContainsAny(local, "/#") {
			t.Errorf("%q is not a term in %s", term, NS)
		}
		if kernel[term] {
			t.Errorf("%s is listed in Terms as well", term)
		}
		if seen[term] {
			t.Errorf("%s is listed twice", term)
		}
		seen[term] = true
	}
	if len(seen) != 3 {
		t.Errorf("ScopeTerms has %d distinct terms, want 3", len(seen))
	}
}

// The reproduction and qualification conventions are terms in the namespace, distinct from each
// other, from the scope conventions and from every kernel term (SPEC §9, vocabulary.md §2).
func TestConventionTermsAreNotKernelTerms(t *testing.T) {
	other := map[string]bool{}
	for _, term := range append(Terms(), ScopeTerms()...) {
		other[term] = true
	}
	seen := map[string]bool{}
	for _, term := range ConventionTerms() {
		local := strings.TrimPrefix(term, NS)
		if local == term || local == "" || strings.ContainsAny(local, "/#") {
			t.Errorf("%q is not a term in %s", term, NS)
		}
		if other[term] {
			t.Errorf("%s is listed in Terms or ScopeTerms as well", term)
		}
		if seen[term] {
			t.Errorf("%s is listed twice", term)
		}
		seen[term] = true
	}
	if !seen[NS+"reproduces"] || !seen[NS+"qualifies-as"] || len(seen) != 2 {
		t.Errorf("ConventionTerms = %v, want reproduces and qualifies-as", ConventionTerms())
	}
}
