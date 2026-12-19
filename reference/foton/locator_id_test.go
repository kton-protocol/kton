package foton_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"kton.dev/plankton/core"
	"kton.dev/plankton/foton"
)

// #220: a file's persistent identity (FileRef.id, SPEC §6.1) travels as locator material
// (kton-locator/v1, §8.1), beside or instead of a uri. It is carried, never covered: no record id
// moves, and the foton/v1 wire refuses it.

// thisFoton is the record the locator tests read against: work("v1") with one output.
func thisFoton(t *testing.T, k ed25519.PrivateKey) (string, core.Foton) {
	t.Helper()
	spec := work("v1", "b.txt", "c.txt", "zusammen.R")
	_, id, err := foton.SignWith(spec, k)
	if err != nil {
		t.Fatal(err)
	}
	f := core.Foton{Statement: "v1", Protocol: core.Protocol{Kind: "script", Descriptor: spec.Protocol.Descriptor}}
	f.Protocol.Ref, _ = core.ComputeProtocolRef(spec.Protocol.Descriptor)
	for _, in := range spec.Inputs {
		f.Inputs = append(f.Inputs, core.FileRef{Path: in.Path, Hash: in.Hash})
	}
	f.Outputs = []core.FileRef{{Path: "ergebnis.txt", Hash: h("ergebnis")}}
	core.SortRefs(f.Inputs)
	return id, f
}

func TestLocatorID_RoundTripsBesideAndInsteadOfURI(t *testing.T) {
	k := key("k")
	id, f := thisFoton(t, k)
	for name, file := range map[string]foton.FileSpec{
		"id only":    {Path: "ergebnis.txt", Hash: h("ergebnis"), ID: "doi:10.1234/ergebnis.v2"},
		"uri and id": {Path: "ergebnis.txt", Hash: h("ergebnis"), URI: []string{"https://x.example/e.txt"}, ID: "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"},
	} {
		m, err := foton.SignLocators(id, []foton.FileSpec{file}, k)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ls, err := foton.ReadLocators(m.Scheme, m.Material, f, []ed25519.PublicKey{pub(k)})
		if err != nil || len(ls) != 1 {
			t.Fatalf("%s: read %v %v", name, ls, err)
		}
		if ls[0].ID != file.ID || strings.Join(ls[0].URI, ",") != strings.Join(file.URI, ",") {
			t.Errorf("%s: read back %+v, want id %q uri %v", name, ls[0], file.ID, file.URI)
		}
	}
}

func TestLocatorID_TheIDIsSignedNotAHint(t *testing.T) {
	k := key("k")
	id, f := thisFoton(t, k)
	m, err := foton.SignLocators(id, []foton.FileSpec{{Path: "ergebnis.txt", Hash: h("ergebnis"), ID: "doi:10.1234/a"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(m.Material)
	var env core.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	edited := strings.Replace(string(payload), "doi:10.1234/a", "doi:10.1234/b", 1)
	if edited == string(payload) {
		t.Fatal("precondition: the id is in the signed payload")
	}
	env.Payload = base64.StdEncoding.EncodeToString([]byte(edited))
	raw, _ = json.Marshal(env)
	if _, err := foton.ReadLocators(m.Scheme, base64.StdEncoding.EncodeToString(raw), f, []ed25519.PublicKey{pub(k)}); err == nil {
		t.Error("a locator whose id was changed after signing was read")
	}
}

func TestLocatorID_FormIsSchemeColonValue(t *testing.T) {
	for _, ok := range []string{"doi:10.1234/x", "swh:1:cnt:abc", "hdl:20.500.1/2", "urn:uuid:1", "x-entity:42@v3"} {
		if !foton.ValidID(ok) {
			t.Errorf("%q should be a valid id", ok)
		}
	}
	for _, bad := range []string{"", "10.1234/x", ":x", "doi:", "doi: 10.1234", "1doi:x", "doi:a b"} {
		if foton.ValidID(bad) {
			t.Errorf("%q should not be a valid id", bad)
		}
	}
	k := key("k")
	id, _ := thisFoton(t, k)
	if _, err := foton.SignLocators(id, []foton.FileSpec{{Path: "ergebnis.txt", Hash: h("ergebnis"), ID: "no scheme"}}, k); err == nil {
		t.Error("a locator with a malformed id was signed")
	}
	if _, err := foton.SignLocators(id, []foton.FileSpec{{Path: "ergebnis.txt", Hash: h("ergebnis")}}, k); err == nil {
		t.Error("a locator with neither uri nor id was signed")
	}
}

func TestLocatorID_ChangesNoRecordID(t *testing.T) {
	k := key("k")
	spec := work("v1", "b.txt", "c.txt", "zusammen.R")
	_, plain, err := foton.SignWith(spec, k)
	if err != nil {
		t.Fatal(err)
	}
	withID := spec
	withID.Outputs = append([]foton.FileSpec{}, spec.Outputs...)
	withID.Outputs[0].ID = "doi:10.1234/x"
	env, id2, err := foton.SignWith(withID, k)
	if err != nil {
		t.Fatal(err)
	}
	if id2 != plain {
		t.Fatalf("an id on a file moved the foton id: %s vs %s", plain, id2)
	}
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	if strings.Contains(string(payload), "doi:10.1234/x") {
		t.Error("an id reached the signed foton/v1 record; it travels only as locator material")
	}
	v0 := work("v0", "b.txt", "c.txt", "zusammen.R")
	_, v0plain, _ := foton.SignWith(v0, k)
	v0.Outputs = append([]foton.FileSpec{}, v0.Outputs...)
	v0.Outputs[0].ID = "doi:10.1234/x"
	env0, v0id, _ := foton.SignWith(v0, k)
	p0, _ := base64.StdEncoding.DecodeString(env0.Payload)
	if v0id != v0plain || strings.Contains(string(p0), "doi:") {
		t.Error("foton/v0 changed: it carries no id (SPEC §6.1)")
	}
}

func TestLocatorID_V1WireRefusesID(t *testing.T) {
	st := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://kton.dev/foton/v1",` +
		`"subject":[{"digest":{"sha256":"` + strings.Repeat("a", 64) + `"},"id":"doi:10.1234/x","name":"out.txt"}],` +
		`"predicate":{"inputs":[],"protocol":{"kind":"script","ref":"sha256:` + strings.Repeat("b", 64) + `"}}}`
	var s core.Statement
	if err := json.Unmarshal([]byte(st), &s); err != nil {
		t.Fatal(err)
	}
	if s.Subject[0].ID != "doi:10.1234/x" {
		t.Fatal("precondition: the subject's id is read")
	}
	if err := s.CheckCanonicalForm(); err == nil || !strings.Contains(err.Error(), "carries id") {
		t.Fatalf("the foton/v1 wire must refuse a subject id, got %v", err)
	}
}

// signedLocator signs an arbitrary locator statement as material, for the reader cases that
// LocatorStatement itself refuses to build (a malformed id, a subject with neither uri nor id).
func signedLocator(t *testing.T, fotonID string, subject map[string]any, k ed25519.PrivateKey) string {
	t.Helper()
	payload, err := core.CanonValue(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{subject},
		"predicateType": foton.PredicateLocator,
		"predicate":     map[string]any{"foton": fotonID},
	})
	if err != nil {
		t.Fatal(err)
	}
	env := core.Envelope{PayloadType: core.PayloadType, Payload: base64.StdEncoding.EncodeToString(payload)}
	env.Signatures = append(env.Signatures, struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}{core.KeyIDHex(pub(k)), base64.StdEncoding.EncodeToString(ed25519.Sign(k, core.PAE(core.PayloadType, payload)))})
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// SPEC §8.1: a reader accepts a locator only with an id of the §6.1 form, and only for a subject
// that has at least one of uri and id - even when it is signed by a trusted key and names a file the
// record has.
func TestLocatorID_ReaderRefusesMalformedIDAndEmptySubject(t *testing.T) {
	k := key("k")
	id, f := thisFoton(t, k)
	file := func(extra map[string]any) map[string]any {
		m := map[string]any{"name": "ergebnis.txt", "digest": map[string]any{"sha256": foton.BareHash(h("ergebnis"))}}
		for key, v := range extra {
			m[key] = v
		}
		return m
	}
	good := signedLocator(t, id, file(map[string]any{"id": "doi:10.1234/x"}), k)
	if ls, err := foton.ReadLocators(foton.LocatorScheme, good, f, []ed25519.PublicKey{pub(k)}); err != nil || len(ls) != 1 {
		t.Fatalf("precondition: a well-formed hand-signed locator is read, got %v %v", ls, err)
	}
	for name, subject := range map[string]map[string]any{
		"an id not of the form": file(map[string]any{"id": "not an id"}),
		"neither uri nor id":    file(nil),
	} {
		m := signedLocator(t, id, subject, k)
		if ls, err := foton.ReadLocators(foton.LocatorScheme, m, f, []ed25519.PublicKey{pub(k)}); err == nil {
			t.Errorf("%s: a signed locator was read: %v", name, ls)
		}
	}
}
