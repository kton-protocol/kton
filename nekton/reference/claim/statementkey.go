package claim

import (
	"bytes"
	"encoding/json"
	"fmt"

	"kton.dev/plankton/core"
)

// The statement key (SPEC §7.5): what makes two claims the same statement said again.
//
// A claim id covers the whole payload, and the payload carries fields that differ every time
// something is said: when it was said, where the scope's chain stood (prev), who says they said it
// (by, which the signature attests instead) and which claim it replaces. So saying an identical batch
// again makes new ids every time. The statement key is the hash of the payload without those fields.
// It is no identity: nothing signs it, nothing resolves it, and it is never written. Two claims with
// one key are both valid (§11); what a reader does with a repeat is the reader's rule.

// StatementKeyDomain prefixes the hashed bytes, so a statement key never equals a claim id or any
// other content address.
const StatementKeyDomain = "kton:statement-key/v0\x00"

// PerSayingFields are the predicate fields the statement key leaves out. ObjectPerSayingFields are
// the object fields it leaves out: replaces, the reserved template field naming the claim this one
// replaces (#257). Everything else in the payload is in the key, including fields the kernel does not
// know. A field the kernel adds later must be classified in statementkey_test.go, which fails on one
// that is not.
var (
	PerSayingFields       = []string{"when", "prev", "by"}
	ObjectPerSayingFields = []string{"replaces"}
)

// StatementKey returns the statement key of a claim payload: "sha256:" + hex of sha256 over
// StatementKeyDomain followed by the canonical JSON (RFC 8785) of the payload with
// predicate.when, predicate.prev, predicate.by and predicate.object.replaces removed. A seed
// (predicateType scope/v0) has no key, and a payload that is not canonicalizable has none.
func StatementKey(payload []byte) (string, error) {
	c, err := core.CanonJSON(payload)
	if err != nil {
		return "", fmt.Errorf("statement key: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(c))
	dec.UseNumber() // keep every number's exact literal through the round trip
	var st map[string]any
	if err := dec.Decode(&st); err != nil {
		return "", fmt.Errorf("statement key: %w", err)
	}
	if st == nil {
		return "", fmt.Errorf("statement key: the payload is not a JSON object")
	}
	if pt, _ := st["predicateType"].(string); pt == ScopePredicateType {
		return "", fmt.Errorf("statement key: a seed has none (its scope is its identity)")
	}
	pred, ok := st["predicate"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("statement key: the payload has no predicate object")
	}
	for _, f := range PerSayingFields {
		delete(pred, f)
	}
	if obj, ok := pred["object"].(map[string]any); ok {
		for _, f := range ObjectPerSayingFields {
			delete(obj, f)
		}
	}
	kc, err := core.CanonValue(st)
	if err != nil {
		return "", fmt.Errorf("statement key: %w", err)
	}
	return core.HashBytes(append([]byte(StatementKeyDomain), kc...)), nil
}
