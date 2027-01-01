package claim

import (
	"fmt"
	"strings"

	"kton.dev/plankton/core"
)

// SeedSpec builds the claim spec of a scope seed (SPEC §7.4): subject urn:nekton:scope:<name>,
// predicate type scope/v0, body {scope, genesis: true, by, when, parent?}. It is the one place that
// decides a seed's shape, so `nekton seed`, the registry's root seed and any other author - a cockpit
// among them - sign the same bytes for the same seed. Sign the result with SignWith.
//
// parent, when given, names the parent scope: its scope id (a content hash) or a URI. It is written
// as a Ref, {hash} or {uri} - never the subject shape {digest: {sha256}}: the two look interchangeable
// and are not, claim.Ref does not read `digest`, and a parent written that way can never be resolved.
func SeedSpec(name, by, when, parent string) (Spec, error) {
	if name == "" {
		return Spec{}, fmt.Errorf("a seed needs a scope name")
	}
	body := map[string]any{
		"scope":   name,
		"genesis": true,
		"by":      by,
		"when":    when,
	}
	if parent != "" {
		if h, ok := core.NormalizeContentHash(parent); ok {
			body["parent"] = map[string]any{"hash": h}
		} else if strings.Contains(parent, ":") && !strings.HasPrefix(parent, "sha256:") {
			body["parent"] = map[string]any{"uri": parent}
		} else {
			return Spec{}, fmt.Errorf("--parent %q is neither a content hash nor a URI - a parent scope is named\n"+
				"  by its scope id (sha256:<64 hex>) or by a URI", parent)
		}
	}
	return Spec{
		Subject:       []SubjectSpec{{URI: "urn:nekton:scope:" + name}},
		PredicateType: ScopePredicateType,
		PredicateBody: body,
	}, nil
}
