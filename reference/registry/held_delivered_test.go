package registry_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kton.dev/plankton/core"
	. "kton.dev/plankton/registry"
)

// kton-review 30.11.: Position.Held must count exactly the keys Records can deliver; a key counted and
// never delivered can cancel a lost record in a consumer's XOR. So for a store with real fotons and
// every kind of file the read path skips or keeps, Held equals the XOR of the delivered keys.
func TestHeldCountsExactlyWhatRecordsDelivers(t *testing.T) {
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var good core.Envelope
	for i := 0; i < 4; i++ {
		env, _ := signFoton(t, strings.Repeat(fmt.Sprintf("%x", i+1), 64), nil)
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
		good = env
	}
	sha := filepath.Join(dir, "objects", "sha256")
	write := func(name string, v any) {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(sha, name+".json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Not delivered: a stray JSON with no signature (read as an empty record before this fix).
	write(strings.Repeat("9", 64), map[string]any{"note": "not a record"})
	// Not delivered: a foton file whose stored id is not what its envelope derives.
	write(strings.Repeat("8", 64), map[string]any{"fotonId": "sha256:" + strings.Repeat("8", 64), "envelope": good})
	// Delivered (and so counted): a record with a malformed signature, which Unsigned() reports.
	write(strings.Repeat("f", 64), map[string]any{"envelope": map[string]any{"payloadType": core.PayloadType,
		"payload": "e30=", "signatures": []map[string]string{{"keyid": "", "sig": ""}}}})

	pos, err := ReadPosition(dir)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	want := ""
	for _, rec := range r2.Records(0) {
		if k := HeldKey(rec); !seen[k] {
			seen[k] = true
			want = core.HeldWith(want, k)
		}
	}
	if pos.Held != want {
		t.Fatalf("Position.Held %s, XOR of what Records delivers %s (%d keys)", pos.Held, want, len(seen))
	}
	if len(seen) != 5 {
		t.Errorf("Records delivered %d keys, want the 4 fotons and the malformed-signature record", len(seen))
	}
}
