package claim_test

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/nekton/template"
)

var updateVectors = flag.Bool("update", false, "rewrite the frozen statement keys in testdata")

type skVector struct {
	Name      string          `json:"name"`
	Payload   json.RawMessage `json:"payload"`
	Key       string          `json:"key,omitempty"`
	SameKeyAs string          `json:"sameKeyAs,omitempty"`
	NoKey     bool            `json:"noKey,omitempty"`
}

type skFile struct {
	Comment string     `json:"comment"`
	Vectors []skVector `json:"vectors"`
}

// The frozen statement key vectors (SPEC §7.5): every implementation must compute the same keys. A
// vector marked sameKeyAs differs from that one only in a per-saying field; every other pair differs
// in something the key keeps (why, evidence, scope, subject order, the object, an unknown member).
func TestStatementKeyVectors(t *testing.T) {
	path := filepath.Join(td, "statement-key-vectors.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f skFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for i, v := range f.Vectors {
		k, err := claim.StatementKey(v.Payload)
		if v.NoKey {
			if err == nil {
				t.Errorf("%s: got key %s, want none", v.Name, k)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		keys[v.Name] = k
		if *updateVectors {
			f.Vectors[i].Key = k
		} else if k != v.Key {
			t.Errorf("%s: key %s, frozen %s", v.Name, k, v.Key)
		}
	}
	for _, v := range f.Vectors {
		if v.NoKey {
			continue
		}
		for _, w := range f.Vectors {
			if w.NoKey || w.Name == v.Name {
				continue
			}
			same := v.SameKeyAs == w.Name || w.SameKeyAs == v.Name || (v.SameKeyAs != "" && v.SameKeyAs == w.SameKeyAs)
			if same != (keys[v.Name] == keys[w.Name]) {
				t.Errorf("%q and %q: equal keys %v, want %v", v.Name, w.Name, keys[v.Name] == keys[w.Name], same)
			}
		}
	}
	if *updateVectors {
		out, err := json.MarshalIndent(f, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A key is no claim id: the same payload has a different statement key and claim id.
func TestStatementKeyIsNoClaimID(t *testing.T) {
	p := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"uri":"urn:a"}],"predicateType":"https://kton.dev/claim/v0","predicate":{"predicate":{"uri":"https://kton.dev/v/x"}}}`)
	k, err := claim.StatementKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if k == claim.ClaimID(p) {
		t.Error("a payload without per-saying fields has a statement key equal to its claim id")
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `[1]`, `{"predicate":"x"}`, `null`} {
		if k, err := claim.StatementKey([]byte(bad)); err == nil {
			t.Errorf("%s: got key %s, want none", bad, k)
		}
	}
}

// Every payload field the kernel defines is classified: in the key, or per saying (SPEC §7.5). A field
// added to Statement, Predicate or ObjOrLit fails here until it is put in one of the two lists; a
// field put on the per-saying list wrongly makes a skipping writer drop statements, so the decision
// has to be made where it is visible (kton-review P3).
func TestEveryPayloadFieldIsClassified(t *testing.T) {
	inKey := map[string]bool{
		"_type": true, "subject": true, "predicateType": true, "predicate": true, "genesis": true, // Statement
		"object": true, "context": true, "why": true, "evidence": true, "scope": true, // Predicate
		"parent": true, "responsible": true, // Predicate, seed only (a seed has no key)
		"hash": true, "uri": true, "id": true, "value": true, "datatype": true, // ObjOrLit
	}
	perSaying := map[string]bool{}
	for _, f := range claim.PerSayingFields {
		perSaying[f] = true
	}
	for _, f := range claim.ObjectPerSayingFields {
		perSaying["object."+f] = true
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(claim.Statement{}), reflect.TypeOf(claim.Predicate{})} {
		for _, name := range jsonNames(typ) {
			if inKey[name] == perSaying[name] {
				t.Errorf("%s.%s: classify it as in the key or per saying, exactly one", typ.Name(), name)
			}
		}
	}
	for _, name := range jsonNames(reflect.TypeOf(claim.ObjOrLit{})) {
		if inKey[name] == perSaying["object."+name] {
			t.Errorf("ObjOrLit.%s: classify it as in the key or per saying, exactly one", name)
		}
	}
	// The object's per-saying field is the template's reserved replaces field.
	if !perSaying["object."+template.ReplacesField] {
		t.Errorf("the reserved template field %q is not per saying", template.ReplacesField)
	}
	var got []string
	for f := range perSaying {
		got = append(got, f)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "by,object.replaces,prev,when" {
		t.Errorf("per-saying fields %v changed: update SPEC §7.5 and the vectors with them", got)
	}
}

func jsonNames(typ reflect.Type) []string {
	var out []string
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		if name, _, _ := strings.Cut(tag, ","); name != "" && name != "-" {
			out = append(out, name)
		}
	}
	return out
}
