package registry_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	mrand "math/rand"
	"strings"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/nekton/registry"
	"kton.dev/plankton/core"
)

// heldOfDelivered is the Held a consumer computes: the XOR over the distinct keys Records delivers.
func heldOfDelivered(t *testing.T, dir string) string {
	t.Helper()
	r, err := registry.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	held := ""
	for _, rec := range r.Records(0) {
		k := registry.HeldKey(rec)
		if !seen[k] {
			seen[k] = true
			held = core.HeldWith(held, k)
		}
	}
	if held == "" {
		held = strings.Repeat("0", 64)
	}
	return held
}

// signedRaw signs any payload bytes, as a planted line would carry: a real signature over a payload
// that need not be a claim.
func signedRaw(k ed25519.PrivateKey, payload []byte) core.Envelope {
	env := core.Envelope{PayloadType: core.PayloadType, Payload: base64.StdEncoding.EncodeToString(payload)}
	env.Signatures = append(env.Signatures, struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}{core.KeyIDHex(k.Public().(ed25519.PublicKey)), base64.StdEncoding.EncodeToString(ed25519.Sign(k, core.PAE(core.PayloadType, payload)))})
	return env
}

// kton-review 30.11.: Position.Held must count exactly the keys Records can deliver. If a key were
// counted and never delivered, a store writer could choose such keys to XOR to a record it removed,
// and a consumer that keeps Held from what Records brings would not see the loss. So: for stores
// holding real claims and every kind of line settle refuses, Held equals the XOR of the delivered
// keys.
func TestHeldCountsExactlyWhatRecordsDelivers(t *testing.T) {
	k := testKey(t)
	for sc := 0; sc < 60; sc++ {
		rng := mrand.New(mrand.NewSource(int64(sc)))
		d := t.TempDir()
		r, err := registry.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		seed := namedSeed(t, k, fmt.Sprintf("s%d", sc))
		scope := envID(t, seed)
		other := namedSeed(t, k, fmt.Sprintf("o%d", sc))
		otherScope := envID(t, other)
		for _, env := range []core.Envelope{seed, other} {
			if _, _, err := r.Add(env); err != nil {
				t.Fatal(err)
			}
		}
		prev := scope
		for i := 0; i < 1+rng.Intn(5); i++ {
			env := scopedClaim(t, k, fmt.Sprintf("c%d-%d", sc, i), scope, prev)
			if _, _, err := r.Add(env); err != nil {
				t.Fatal(err)
			}
			prev = envID(t, env)
		}
		// A claim deferred for ever (its prev is nowhere): delivered, so counted.
		if _, _, err := r.Add(scopedClaim(t, k, "waiting", scope, "sha256:"+strings.Repeat("e", 64))); err != nil {
			t.Fatal(err)
		}

		// Lines Records never delivers, each a key core's old rule counted (payload hashes to the
		// claimId, a signature is present).
		junk := []core.Envelope{
			signedRaw(k, []byte(fmt.Sprintf(`{"not":"a statement %d"}`, sc))),                           // no claim statement
			signedRaw(k, []byte(fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","x":%d}`, sc))), // no predicate
			scopedClaim(t, k, fmt.Sprintf("noprev%d", sc), scope, ""),                                   // scoped, no prev
		}
		for _, env := range junk {
			appendLine(t, scopeFile(d, scope), env, envID(t, env))
		}
		// A real claim of this scope, filed under the other scope's file.
		misfiled := scopedClaim(t, k, fmt.Sprintf("misfiled%d", sc), scope, scope)
		appendLine(t, scopeFile(d, otherScope), misfiled, envID(t, misfiled))

		pos, err := registry.ReadPosition(d)
		if err != nil {
			t.Fatal(err)
		}
		if want := heldOfDelivered(t, d); pos.Held != want {
			t.Fatalf("scenario %d: Position.Held %s, XOR of what Records delivers %s", sc, pos.Held, want)
		}
	}
}

// The scoped-claim-without-prev rule is context-free now: refused whether or not its seed is held,
// so whether its line is delivered no longer depends on other records.
func TestScopedClaimWithoutPrevIsStructural(t *testing.T) {
	k := testKey(t)
	env := scopedClaim(t, k, "noprev", "sha256:"+strings.Repeat("c", 64), "")
	st, _, err := claim.ParseEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.ParsePredicate()
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.ValidateChainStructure(st, p); err == nil || !strings.Contains(err.Error(), "prev") {
		t.Errorf("ValidateChainStructure = %v", err)
	}
	r, err := registry.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(env); err == nil {
		t.Error("a scoped claim without prev was taken (deferred) while its seed is absent")
	}
}
