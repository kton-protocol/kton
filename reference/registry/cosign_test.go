package registry_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"kton.dev/plankton/core"
	"kton.dev/plankton/registry"
)

// kton-cockpit kernel ask 1: the registry holds a foton recorded elsewhere (other carried locators,
// so other payload bytes, same id). CoSign signs the stored payload: the signature is on the record
// afterwards, the stored carried fields are kept, the first signer stays, a second call adds nothing,
// and it survives a reopen.
func TestCoSignSignsTheStoredPayload(t *testing.T) {
	dir := t.TempDir()
	r, err := registry.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	theirs, id := signFoton(t, strings.Repeat("a", 64), []string{"git+https://example.org/pkg@c1#out.csv"})
	if _, _, err := r.Add(theirs); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}

	env, added, err := r.CoSign(id, priv)
	if err != nil || !added {
		t.Fatalf("CoSign = added %v, %v", added, err)
	}
	if core.VerifiedSignerKeyID(env, keys) == "" || len(env.Signatures) != 2 {
		t.Errorf("after CoSign: %d signatures, ours verifies %v", len(env.Signatures), core.VerifiedSignerKeyID(env, keys) != "")
	}
	if env.Payload != theirs.Payload {
		t.Error("CoSign changed the stored payload (the carried locators must be kept)")
	}
	if _, again, err := r.CoSign(id, priv); err != nil || again {
		t.Errorf("a second CoSign: added %v, %v; want nothing added", again, err)
	}
	re, err := registry.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if stored, ok := re.Envelope(id); !ok || core.VerifiedSignerKeyID(stored, keys) == "" || len(stored.Signatures) != 2 {
		t.Error("the co-signature does not survive a reopen")
	}
}

// What CoSign answers instead of signing: an id the registry does not hold, and a key that is no
// Ed25519 private key.
func TestCoSignRefuses(t *testing.T) {
	r, err := registry.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := r.CoSign("sha256:"+strings.Repeat("d", 64), priv); err == nil || !strings.Contains(err.Error(), "holds no such foton") {
		t.Errorf("unknown id: %v", err)
	}
	env, id := signFoton(t, strings.Repeat("b", 64), nil)
	if _, _, err := r.Add(env); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.CoSign(id, ed25519.PrivateKey(priv[:10])); err == nil {
		t.Error("a truncated key was accepted")
	}
}
