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
	if seen[FieldNS] {
		t.Error("the field namespace is listed as a term")
	}
}
