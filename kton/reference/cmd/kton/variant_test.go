package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"kton.dev/plankton/core"
)

// variant is a signed foton whose output carries the given locators (carried, so the id is the same
// for every variant): what the mirror tests feed a peer store.
func variant(t *testing.T, uris []string) core.Envelope {
	t.Helper()
	desc := map[string]any{"cmd": "cp in.csv out.csv"}
	ref, err := core.ComputeProtocolRef(desc)
	if err != nil {
		t.Fatal(err)
	}
	subj := map[string]any{
		"name": "out.csv", "digest": map[string]any{"sha256": strings.Repeat("c", 64)},
	}
	if len(uris) > 0 {
		subj["uri"] = uris
	}
	stmt := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": core.PredicateFoton,
		"subject":       []any{subj},
		"predicate": map[string]any{
			"inputs": []any{map[string]any{
				"name": "in.csv", "digest": map[string]any{"sha256": strings.Repeat("a", 64)},
			}},
			"protocol": map[string]any{"kind": "script", "ref": ref, "descriptor": desc},
		},
	}
	b, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := core.CanonJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := core.Envelope{
		PayloadType: core.PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
	}
	env.Signatures = append(env.Signatures, struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}{
		KeyID: core.KeyIDHex(priv.Public().(ed25519.PublicKey)),
		Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, core.PAE(env.PayloadType, payload))),
	})
	return env
}
