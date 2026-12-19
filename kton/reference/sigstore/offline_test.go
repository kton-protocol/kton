package sigstore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"kton.dev/plankton/core"
)

// The offline half (#103): the request body a cockpit sends and the answers it hands back are built
// and read here, with no socket.

func TestProposedEntryCarriesEnvelopeAndVerifier(t *testing.T) {
	env := core.Envelope{PayloadType: core.PayloadType, Payload: base64.StdEncoding.EncodeToString([]byte(`{"a":1}`))}
	pem := []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
	body, err := ProposedEntry(env, pem)
	if err != nil {
		t.Fatal(err)
	}
	var pe dsseProposed
	if err := json.Unmarshal(body, &pe); err != nil {
		t.Fatal(err)
	}
	if pe.Kind != "dsse" || pe.APIVersion != "0.0.1" {
		t.Fatalf("kind/apiVersion = %q/%q, want dsse/0.0.1", pe.Kind, pe.APIVersion)
	}
	var got core.Envelope
	if err := json.Unmarshal([]byte(pe.Spec.ProposedContent.Envelope), &got); err != nil {
		t.Fatal(err)
	}
	if got.Payload != env.Payload {
		t.Fatal("the proposed entry must carry this envelope")
	}
	if len(pe.Spec.ProposedContent.Verifiers) != 1 || pe.Spec.ProposedContent.Verifiers[0] != base64.StdEncoding.EncodeToString(pem) {
		t.Fatal("the proposed entry must carry exactly the given verifier")
	}
}

func TestParseEntries(t *testing.T) {
	raw := []byte(`{"abc123":{"body":"Ym9keQ==","logID":"L","logIndex":7,"integratedTime":1700000000,"verification":{"signedEntryTimestamp":"U0VU"}}}`)
	e, err := ParseEntries(raw)
	if err != nil {
		t.Fatal(err)
	}
	if e.UUID != "abc123" || e.LogIndex != 7 || e.IntegratedTime != 1700000000 || e.SET != "U0VU" || e.Body != "Ym9keQ==" {
		t.Fatalf("decoded %+v", e)
	}
	if _, err := ParseEntries([]byte(`{}`)); err == nil {
		t.Fatal("an answer with no entry must be refused")
	}
	if _, err := ParseEntries([]byte(`not json`)); err == nil {
		t.Fatal("an answer that is not JSON must be refused")
	}
}

func TestParseRekorPublicKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseRekorPublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(&k.PublicKey) {
		t.Fatal("parsed key differs")
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDer, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRekorPublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDer})); err == nil {
		t.Fatal("a key that is not ECDSA must be refused (Rekor signs SETs with ECDSA)")
	}
	if _, err := ParseRekorPublicKey([]byte("not pem")); err == nil {
		t.Fatal("bytes that are not PEM must be refused")
	}
}
