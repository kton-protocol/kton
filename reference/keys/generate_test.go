package keys_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kton.dev/plankton/keys"
)

// kton-cockpit kernel ask 4b: keys.Generate writes the keypair every kton signer reads. The .key
// loads back to the returned public key (plain and encrypted), a seed reproduces the key, and an
// existing identity is refused without Force and replaced with it.
func TestGenerate(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "alice")
	pub, kw, err := keys.Generate(name, keys.GenerateOptions{})
	if err != nil || !kw.Created {
		t.Fatalf("Generate: %v (created %v)", err, kw.Created)
	}
	priv, err := keys.Load(name+".key", nil)
	if err != nil || !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatalf("the .key does not load back to the returned public key: %v", err)
	}
	if b, _ := os.ReadFile(name + ".pub"); strings.TrimSpace(string(b)) != hex.EncodeToString(pub) {
		t.Errorf(".pub = %q", b)
	}
	if _, _, err := keys.Generate(name, keys.GenerateOptions{}); err == nil {
		t.Error("an existing identity was overwritten without Force")
	}
	if again, _ := keys.Load(name+".key", nil); !bytes.Equal(again, priv) {
		t.Error("a refused Generate changed the existing key")
	}
	pub2, _, err := keys.Generate(name, keys.GenerateOptions{Force: true})
	if err != nil || bytes.Equal(pub2, pub) {
		t.Errorf("Force: %v, same key %v", err, bytes.Equal(pub2, pub))
	}

	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	a, _, err := keys.Generate(filepath.Join(dir, "fx1"), keys.GenerateOptions{Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := keys.Generate(filepath.Join(dir, "fx2"), keys.GenerateOptions{Seed: seed})
	if !bytes.Equal(a, b) || !bytes.Equal(a, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) {
		t.Error("a seed does not reproduce the key")
	}

	pass := []byte("correct horse")
	ep, _, err := keys.Generate(filepath.Join(dir, "enc"), keys.GenerateOptions{Encrypt: true, Passphrase: pass})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "enc.key")); !strings.Contains(string(raw), "OPENSSH PRIVATE KEY") {
		t.Error("an encrypted key is not in the OpenSSH form")
	}
	ek, err := keys.Load(filepath.Join(dir, "enc.key"), func(string) ([]byte, error) { return []byte("correct horse"), nil })
	if err != nil || !bytes.Equal(ek.Public().(ed25519.PublicKey), ep) {
		t.Errorf("the encrypted key does not load with its passphrase: %v", err)
	}
}

func TestGenerateRefuses(t *testing.T) {
	dir := t.TempDir()
	for name, opts := range map[string]keys.GenerateOptions{
		"encrypt and seed":         {Encrypt: true, Passphrase: []byte("p"), Seed: make([]byte, ed25519.SeedSize)},
		"encrypt, no passphrase":   {Encrypt: true},
		"a seed of the wrong size": {Seed: []byte{1, 2, 3}},
	} {
		if _, _, err := keys.Generate(filepath.Join(dir, "k"), opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "k.key")); err == nil {
		t.Error("a refused Generate wrote a key file")
	}
	if _, _, err := keys.Generate("", keys.GenerateOptions{}); err == nil {
		t.Error("an empty name was accepted")
	}
}
