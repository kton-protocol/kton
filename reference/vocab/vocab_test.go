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
