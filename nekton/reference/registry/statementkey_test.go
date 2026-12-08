package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"sync"
	"testing"

	"kton.dev/nekton/claim"
)

func skKey(s string) ed25519.PrivateKey {
	h := sha256.Sum256([]byte("statement-key/" + s))
	return ed25519.NewKeyFromSeed(h[:])
}

func keyOfWritten(t *testing.T, w Written) string {
	t.Helper()
	pb, err := w.Envelope.PayloadBytes()
	if err != nil {
		t.Fatal(err)
	}
	k, err := claim.StatementKey(pb)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func scopeOfWritten(t *testing.T, w Written) string {
	t.Helper()
	st, _, err := claim.ParseEnvelope(w.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.ParsePredicate()
	if err != nil {
		t.Fatal(err)
	}
	return p.Scope
}

// The same statement said again, later and further down the chain, has a new claim id and the same
// statement key; Said finds both, SaidBy the later, and the index catches up with a write made after
// the first lookup (kton-review P4).
func TestSaidFindsTheSameStatementSaidAgain(t *testing.T) {
	alice, bob := skKey("alice"), skKey("bob")
	defer func(f func() string) { now = f }(now)
	when := "2026-12-08T09:00:00Z"
	now = func() string { return when }
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.CreateRoot(alice, "alice", when, "root/sk"); err != nil {
		t.Fatal(err)
	}
	note := func(v string) claim.Spec {
		return claim.Spec{Subject: []claim.SubjectSpec{{URI: "urn:spec:line7"}}, Predicate: "https://kton.dev/v/x",
			Object: map[string]any{"value": v}, By: "alice", When: when}
	}
	w1, err := r.Write(note("mg"), alice)
	if err != nil {
		t.Fatal(err)
	}
	key := keyOfWritten(t, w1)
	kid := w1.Envelope.Signatures[0].KeyID
	if got := r.Said(key); len(got) != 1 || got[0].ClaimID != w1.ID {
		t.Fatalf("after one say: Said = %d records", len(got))
	}

	when = "2026-12-08T10:00:00Z"
	w2, err := r.Write(note("mg"), alice)
	if err != nil {
		t.Fatal(err)
	}
	if w2.ID == w1.ID {
		t.Fatal("saying again made the same claim id; the test needs a different when/prev")
	}
	if k := keyOfWritten(t, w2); k != key {
		t.Fatalf("the same statement said again has key %s, the first %s", k, key)
	}
	got := r.Said(key)
	if len(got) != 2 || got[0].ClaimID != w1.ID || got[1].ClaimID != w2.ID {
		t.Fatalf("Said after a second say: %d records, want both in position order", len(got))
	}
	if rec, ok := r.SaidBy(key, kid); !ok || rec.ClaimID != w2.ID {
		t.Errorf("SaidBy: %v %v, want the later claim", rec.ClaimID, ok)
	}

	// Another signer saying it is found by Said, not by SaidBy under the first signer's key.
	w3, err := r.Write(note("mg"), bob)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Said(key)) != 3 {
		t.Errorf("Said does not find the other signer's claim")
	}
	if rec, ok := r.SaidBy(key, w3.Envelope.Signatures[0].KeyID); !ok || rec.ClaimID != w3.ID {
		t.Errorf("SaidBy(bob) = %v %v", rec.ClaimID, ok)
	}
	if rec, _ := r.SaidBy(key, kid); rec.ClaimID != w2.ID {
		t.Errorf("SaidBy(alice) moved to %s", rec.ClaimID)
	}

	// A different statement is not a repeat.
	w4, err := r.Write(note("g"), alice)
	if err != nil {
		t.Fatal(err)
	}
	if k := keyOfWritten(t, w4); k == key || len(r.Said(k)) != 1 {
		t.Errorf("a different object is counted as the same statement")
	}
	if _, ok := r.SaidBy(key, "no-such-key"); ok {
		t.Error("SaidBy found a claim under an unknown keyid")
	}

	// A fresh open finds the same.
	r2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rec, ok := r2.SaidBy(key, kid); !ok || rec.ClaimID != w2.ID {
		t.Errorf("after reopening: SaidBy = %v %v", rec.ClaimID, ok)
	}

	// A write registry sees a scope only after it is loaded.
	wr, err := OpenForWrite(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := wr.SaidBy(key, kid); ok {
		t.Error("a write registry found a claim in a scope it has not loaded")
	}
	if err := wr.LoadScope(scopeOfWritten(t, w1)); err != nil {
		t.Fatal(err)
	}
	if rec, ok := wr.SaidBy(key, kid); !ok || rec.ClaimID != w2.ID {
		t.Errorf("a write registry after LoadScope: SaidBy = %v %v", rec.ClaimID, ok)
	}
	if err := r2.LoadScope(scopeOfWritten(t, w1)); err != nil {
		t.Errorf("LoadScope on a registry opened whole: %v", err)
	}

	// Concurrent first lookups on a fresh registry build the index once (run with -race); seeds have
	// no key and are in no lookup.
	r3, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if len(r3.Said(key)) != 3 {
				t.Error("a concurrent lookup saw a partial index")
			}
		}()
	}
	wg.Wait()
	seeds := 0
	for _, rec := range r3.records {
		if st, _, err := claim.ParseEnvelope(rec.Envelope); err == nil && st.IsSeed() {
			seeds++
		}
	}
	if seeds == 0 {
		t.Fatal("the store holds no seed; the seed check checks nothing")
	}
	for k, idx := range r3.stmt.by {
		for _, i := range idx {
			if st, _, err := claim.ParseEnvelope(r3.records[i].Envelope); err == nil && st.IsSeed() {
				t.Errorf("seed %s indexed under %s", r3.records[i].ClaimID, k)
			}
		}
	}
}
