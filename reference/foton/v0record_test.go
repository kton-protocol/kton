package foton_test

import (
	"crypto/ed25519"
	"testing"

	"kton.dev/plankton/core"
	"kton.dev/plankton/foton"
)

// v0Record builds and signs a foton/v0 record the way plankton wrote one before foton/v1 became the
// only form written. The kernel no longer writes v0, but it reads and verifies every v0 record that
// exists (SPEC Annex D), so the reader tests need real ones: inputs and outputs in the order given,
// any uri inside the signed bytes, specVersion carried.
func v0Record(t *testing.T, spec foton.Spec, k ed25519.PrivateKey) (core.Envelope, string) {
	t.Helper()
	ref, err := core.ComputeProtocolRef(spec.Protocol.Descriptor)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := core.CanonValue(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       foton.SubjectsOf(spec.Outputs),
		"predicateType": core.PredicateFoton,
		"predicate": map[string]any{
			"inputs":      foton.SubjectsOf(spec.Inputs),
			"protocol":    map[string]any{"kind": spec.Protocol.Kind, "ref": ref, "descriptor": spec.Protocol.Descriptor},
			"specVersion": core.SpecVersion,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	env, id, err := foton.Seal(payload, ed25519.Sign(k, core.PAE(core.PayloadType, payload)), k.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return env, id
}
