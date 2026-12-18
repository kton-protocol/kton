package foton

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"kton.dev/plankton/core"
)

func testSpec() Spec {
	return Spec{
		Inputs:   []FileSpec{{Path: "raw/data.csv", Hash: "sha256:" + hex64('a')}},
		Outputs:  []FileSpec{{Path: "out/fit.rds", Hash: "sha256:" + hex64('b')}},
		Protocol: &ProtocolSpec{Kind: "script", Descriptor: map[string]any{"cmd": "Rscript fit.R"}},
	}
}

func hex64(c byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

func key(t *testing.T, label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := sha256.Sum256([]byte(label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

// TestPayloadIsTheCanonicalV1Form: what authoring signs is foton/v1 (SPEC §6.6.1), field for field,
// spelled out here rather than taken from the code under test, so a drift in the wire form fails here -
// a drift would silently give the same work two ids across versions. No specVersion, no uri.
func TestPayloadIsTheCanonicalV1Form(t *testing.T) {
	spec := testSpec()
	got, err := StatementPayload(spec)
	if err != nil {
		t.Fatalf("StatementPayload: %v", err)
	}
	refBytes, err := core.CanonValue(spec.Protocol.Descriptor)
	if err != nil {
		t.Fatalf("canon descriptor: %v", err)
	}
	want, err := core.CanonValue(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "out/fit.rds", "digest": map[string]any{"sha256": hex64('b')}}},
		"predicateType": core.PredicateFotonV1,
		"predicate": map[string]any{
			"inputs": []any{map[string]any{"name": "raw/data.csv", "digest": map[string]any{"sha256": hex64('a')}}},
			"protocol": map[string]any{
				"kind":       "script",
				"ref":        core.HashBytes(refBytes),
				"descriptor": spec.Protocol.Descriptor,
			},
		},
	})
	if err != nil {
		t.Fatalf("canon expected: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("payload drifted from the canonical v1 form:\n got: %s\nwant: %s", got, want)
	}
}

// TestSealRefusesAMismatchedKey: a caller that signed with one key and sealed against another must
// learn here, not when a registry rejects the record much later.
func TestSealRefusesAMismatchedKey(t *testing.T) {
	_, priv := key(t, "signer")
	otherPub, _ := key(t, "someone-else")
	payload, toSign, err := SigningInput(testSpec())
	if err != nil {
		t.Fatalf("SigningInput: %v", err)
	}
	if _, _, err := Seal(payload, ed25519.Sign(priv, toSign), otherPub); err == nil {
		t.Error("Seal accepted a signature that does not verify against the supplied key")
	}
}

// TestSealReportsTheIdOfWhatWasSigned: the id Seal returns is recovered from the signed bytes and
// must equal the id computed from the spec - otherwise a caller could be told one identity while
// the registry indexes another.
func TestSealReportsTheIdOfWhatWasSigned(t *testing.T) {
	pub, priv := key(t, "signer")
	spec := testSpec()
	env, id, err := SignWith(spec, priv)
	if err != nil {
		t.Fatalf("SignWith: %v", err)
	}
	want, err := FotonID(spec)
	if err != nil {
		t.Fatalf("FotonID: %v", err)
	}
	if id != want {
		t.Errorf("Seal returned %s, FotonID says %s", id, want)
	}
	if env.Signatures[0].KeyID != core.KeyIDHex(pub) {
		t.Errorf("keyid %s, want %s", env.Signatures[0].KeyID, core.KeyIDHex(pub))
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("payload not base64: %v", err)
	}
	var st core.Statement
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("payload not a statement: %v", err)
	}
	f, err := st.ToFoton()
	if err != nil {
		t.Fatalf("ToFoton: %v", err)
	}
	if got, _ := f.FotonID(); got != id {
		t.Errorf("the envelope's own bytes yield %s, Seal said %s", got, id)
	}
}

// TestURIIsNotInTheRecord: a fetch hint locates a file, it does not say what the file IS (SPEC §6.1).
// In foton/v1 it is not in the signed record at all: it travels beside it as locator material
// (SignLocators), so recording where bytes live can never fork the record. A spec that carries one
// is refused, with where it belongs, rather than silently dropped.
func TestURIIsNotInTheRecord(t *testing.T) {
	located := testSpec()
	located.Inputs[0].URI = []string{"https://example.org/raw/data.csv"}
	if _, err := FotonID(located); err == nil || !strings.Contains(err.Error(), "SignLocators") {
		t.Errorf("a uri in the record was not refused with where it belongs: %v", err)
	}
	if _, err := StatementPayload(located); err == nil {
		t.Error("a uri was signed into the record")
	}
}

// TestV0IsNeverWritten: foton/v1 is the one form written; a v0 spec is refused with the reason, and
// "" means v1 (SPEC Annex D).
func TestV0IsNeverWritten(t *testing.T) {
	v0 := testSpec()
	v0.Statement = "v0"
	if _, err := StatementPayload(v0); err == nil || !strings.Contains(err.Error(), "never written") {
		t.Errorf("a v0 spec was written: %v", err)
	}
	unset, v1 := testSpec(), testSpec()
	v1.Statement = "v1"
	a, errA := FotonID(unset)
	b, errB := FotonID(v1)
	if errA != nil || errB != nil || a != b {
		t.Errorf("an unset statement must be v1: %s %s (%v %v)", a, b, errA, errB)
	}
}

// TestProtocolRefIsDerived: `ref` is never accepted from a caller - it is sha256(canon(descriptor)).
// Two different descriptors must not be able to present the same ref.
func TestProtocolRefIsDerived(t *testing.T) {
	one := testSpec()
	two := testSpec()
	two.Protocol.Descriptor = map[string]any{"cmd": "Rscript fit.R", "env": "oci://img@sha256:" + hex64('c')}

	p1, err := StatementPayload(one)
	if err != nil {
		t.Fatalf("one: %v", err)
	}
	p2, err := StatementPayload(two)
	if err != nil {
		t.Fatalf("two: %v", err)
	}
	if string(p1) == string(p2) {
		t.Error("two different protocols produced the same payload")
	}
	id1, _ := FotonID(one)
	id2, _ := FotonID(two)
	if id1 == id2 {
		t.Error("pinning an environment did not change the foton id - the ref is not covering the descriptor")
	}
}

// TestRefusesAnAttestation: plankton records reproducible results; a verdict belongs to nekton.
func TestRefusesAnAttestation(t *testing.T) {
	spec := testSpec()
	spec.Predicate = "reviewed"
	if _, err := StatementPayload(spec); err == nil {
		t.Error("accepted an attestation predicate")
	}
}
