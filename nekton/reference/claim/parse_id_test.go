package claim_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/plankton/core"
)

// ParseEnvelopeID accepts exactly what ParseEnvelope accepts and returns ClaimID of the payload: the
// open path now derives every stored claim's id through it, so a payload it handled differently would
// change which claims a store admits, or under which id.
func TestParseEnvelopeIDIsParseEnvelopeAndClaimID(t *testing.T) {
	s := sha256.Sum256([]byte("parse-id"))
	signed, _, err := claim.SignWith(claim.Spec{
		Subject: []claim.SubjectSpec{{URI: "urn:demo:a"}}, Predicate: "https://example.org/v/noted",
		By: "k", When: "2026-12-03T00:00:00Z", Object: map[string]any{"n": "1"},
	}, ed25519.NewKeyFromSeed(s[:]))
	if err != nil {
		t.Fatal(err)
	}
	raw := func(payload string) core.Envelope {
		return core.Envelope{PayloadType: core.PayloadType, Payload: base64.StdEncoding.EncodeToString([]byte(payload))}
	}
	for name, env := range map[string]core.Envelope{
		"signed claim":        signed,
		"non-canonical order": raw(`{"subject":[],"_type":"https://in-toto.io/Statement/v1","predicateType":"x","predicate":{}}`),
		"duplicate key":       raw(`{"_type":"a","_type":"b"}`),
		"imprecise integer":   raw(`{"_type":"a","n":9007199254740993}`),
		"not JSON":            raw(`{`),
		"not base64":          {PayloadType: core.PayloadType, Payload: "%%%"},
		"wrong field type":    raw(`{"_type":1}`),
	} {
		st, pb, err := claim.ParseEnvelope(env)
		st2, pb2, id, err2 := claim.ParseEnvelopeID(env)
		if (err == nil) != (err2 == nil) {
			t.Errorf("%s: ParseEnvelope err=%v, ParseEnvelopeID err=%v", name, err, err2)
			continue
		}
		if err != nil {
			continue
		}
		if string(pb) != string(pb2) || st.PredicateType != st2.PredicateType {
			t.Errorf("%s: the two parse differently", name)
		}
		if want := claim.ClaimID(pb); id != want {
			t.Errorf("%s: id %s, ClaimID %s", name, id, want)
		}
	}
}
