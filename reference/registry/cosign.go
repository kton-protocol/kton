package registry

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"

	"kton.dev/plankton/core"
)

// CoSign adds priv's signature to the foton this registry holds under id, signing the STORED payload
// (kton-cockpit kernel ask 1).
//
// Why the stored payload: a foton's id covers its covered projection, not every byte of its payload -
// carried fields such as locators (SPEC §6.1) may differ between two authors of the same work. Add
// merges signatures only over identical payload bytes, because a signature must stand over the bytes
// it signed, so an envelope of one's own with other carried fields is answered "already there" and
// the signature is not recorded. Signing the stored bytes is a true statement - their covered
// projection is the same work, which is why the ids agree - and the only form a co-signature can take.
// The stored record's carried fields are kept.
//
// It refuses an id the registry does not hold, and stored bytes that derive another id. It returns
// the envelope as stored afterwards, and whether a signature was added: false when priv's key already
// signs it. The result is checked on what the store holds, not on what Add answered.
func (r *Registry) CoSign(id string, priv ed25519.PrivateKey) (core.Envelope, bool, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return core.Envelope{}, false, fmt.Errorf("co-sign %s: not an Ed25519 private key", id)
	}
	pub := priv.Public().(ed25519.PublicKey)
	keys := []ed25519.PublicKey{pub}
	stored, ok := r.Envelope(id)
	if !ok {
		return core.Envelope{}, false, fmt.Errorf("co-sign %s: this registry holds no such foton", id)
	}
	if core.VerifiedSignerKeyID(stored, keys) != "" {
		return stored, false, nil
	}
	payload, err := stored.PayloadBytes()
	if err != nil {
		return core.Envelope{}, false, fmt.Errorf("co-sign %s: the stored payload is unreadable: %w", id, err)
	}
	env := core.Envelope{PayloadType: stored.PayloadType, Payload: base64.StdEncoding.EncodeToString(payload)}
	env.Signatures = append(env.Signatures, struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}{core.KeyIDHex(pub), base64.StdEncoding.EncodeToString(ed25519.Sign(priv, core.PAE(stored.PayloadType, payload)))})
	if _, derived, err := parseEnv(env); err != nil || derived != id {
		return core.Envelope{}, false, fmt.Errorf("co-sign %s: the stored bytes derive %q, not this id (%v); refusing to sign them", id, derived, err)
	}
	if _, _, err := r.Add(env); err != nil {
		return core.Envelope{}, false, fmt.Errorf("co-sign %s: %w", id, err)
	}
	after, ok := r.Envelope(id)
	if !ok || core.VerifiedSignerKeyID(after, keys) == "" {
		return core.Envelope{}, false, fmt.Errorf("co-sign %s: the registry does not hold the signature after adding it", id)
	}
	return after, true, nil
}
