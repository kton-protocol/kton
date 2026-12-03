package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"kton.dev/plankton/core"
)

// GenerateOptions says how Generate writes a keypair.
type GenerateOptions struct {
	// Encrypt writes the private key in the encrypted OpenSSH form (MarshalEncrypted) under Passphrase,
	// which must then be non-empty. The caller asks for it (NewPassphrase on a terminal) and clears
	// it afterwards.
	Encrypt    bool
	Passphrase []byte
	// Seed, when given (32 bytes), makes the key reproducible: for fixtures and corpora, not for an
	// identity anyone must trust. It cannot be combined with Encrypt: a key anyone can rebuild from its
	// seed is not protected by encrypting its file.
	Seed []byte
	// Force replaces existing key files (core.WriteKeyFile keeps a backup); without it an existing
	// identity is refused.
	Force bool
}

// Generate writes a new Ed25519 keypair as name.key (mode 0600: the hex seed, or the encrypted
// OpenSSH form) and name.pub (the hex public key), the layout plankton and nekton keygen write and
// every signer reads (kton-cockpit kernel ask 4b). The public half is written second; if that fails,
// what this call did to name.key is undone, so no private key is left without its public key and no
// existing one is lost.
//
// It returns the public key and how name.key was written: a caller that tells its user the key is
// protected by file permissions MUST check KeyWrite.ModeUnenforced (Windows, FAT/exFAT, some network
// mounts do not enforce 0600).
func Generate(name string, opts GenerateOptions) (ed25519.PublicKey, core.KeyWrite, error) {
	if name == "" {
		return nil, core.KeyWrite{}, fmt.Errorf("keys.Generate: no key name given")
	}
	if opts.Encrypt && opts.Seed != nil {
		return nil, core.KeyWrite{}, fmt.Errorf("encrypt and seed together: a seeded key is a fixture, rebuilt from its seed;\n" +
			"  encrypting its file protects nothing")
	}
	if opts.Encrypt && len(opts.Passphrase) == 0 {
		return nil, core.KeyWrite{}, fmt.Errorf("encrypt needs a non-empty passphrase")
	}
	var priv ed25519.PrivateKey
	if opts.Seed == nil {
		var err error
		if _, priv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, core.KeyWrite{}, err
		}
	} else {
		if len(opts.Seed) != ed25519.SeedSize {
			return nil, core.KeyWrite{}, fmt.Errorf("a seed must be %d bytes, got %d", ed25519.SeedSize, len(opts.Seed))
		}
		priv = ed25519.NewKeyFromSeed(opts.Seed)
	}
	pub := priv.Public().(ed25519.PublicKey)

	content := []byte(hex.EncodeToString(priv.Seed()))
	if opts.Encrypt {
		var err error
		if content, err = MarshalEncrypted(priv, opts.Passphrase); err != nil {
			return nil, core.KeyWrite{}, err
		}
	}
	// core.WriteKeyFile refuses to overwrite an identity and creates with the mode it asks for -
	// os.WriteFile's mode applies only to a NEW file, so an existing 0644 key file kept 0644 and took
	// the new private seed.
	kw, err := core.WriteKeyFile(name+".key", content, 0o600, opts.Force)
	if err != nil {
		return nil, core.KeyWrite{}, err
	}
	if _, err := core.WriteKeyFile(name+".pub", []byte(hex.EncodeToString(pub)), 0o644, opts.Force); err != nil {
		// Undo only what THIS call did. Removing name+".key" unconditionally would destroy a private
		// key that was already there - the exact loss the refusal above exists to prevent.
		kw.Undo(name + ".key")
		if kw.Created || kw.Backup != "" {
			return nil, core.KeyWrite{}, fmt.Errorf("wrote %s.key but could not write %s.pub, so the private half was rolled back\n"+
				"  rather than left without its public key: %w", name, name, err)
		}
		return nil, core.KeyWrite{}, fmt.Errorf("could not write %s.pub; the existing %s.key was already this key and is UNTOUCHED: %w",
			name, name, err)
	}
	return pub, kw, nil
}
