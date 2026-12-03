package registry

import (
	"testing"

	"kton.dev/nekton/claim"
)

// Records(since) answers §12's sync in sequence order, as its doc and plankton's Records say. It
// returned the feed in held order instead - after a reopen, each scope file's claims together and the
// unscoped nekton after them - so a follower that pages and keeps the last record's Seq as its cursor
// skipped every record of a later file numbered below that Seq (kton-cockpit, 03.12., found testing
// its listener). Claims are added interleaved across a scope and the unscoped nekton, so the held
// order and the sequence order differ.
func TestRecordsAreInSequenceOrder(t *testing.T) {
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv := testKey(t, 7)
	unscoped := func(subj string) claim.Spec {
		return claim.Spec{Subject: []claim.SubjectSpec{{URI: subj}}, Predicate: "https://example.org/v/noted",
			By: "key:test", When: "2026-12-03T00:00:00Z"}
	}
	add := func(spec claim.Spec) string {
		env, id := sign(t, spec, priv)
		if _, _, err := r.Add(env); err != nil {
			t.Fatalf("Add: %v", err)
		}
		return id
	}
	add(unscoped("urn:demo:u1"))
	scope := add(seedSpec("lab/order"))
	prev := add(chained("urn:demo:s1", scope, scope))
	add(unscoped("urn:demo:u2"))
	prev = add(chained("urn:demo:s2", scope, prev))
	add(unscoped("urn:demo:u3"))
	add(chained("urn:demo:s3", scope, prev))

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, reg := range map[string]*Registry{"live": r, "reopened": reopened} {
		all := reg.Records(0)
		if len(all) != 7 {
			t.Fatalf("%s: Records(0) holds %d records, want 7", name, len(all))
		}
		for i := 1; i < len(all); i++ {
			if all[i].Seq <= all[i-1].Seq {
				t.Errorf("%s: Records(0) is not in sequence order: seq %d after %d", name, all[i].Seq, all[i-1].Seq)
			}
		}
		// The follower's view: page by the last Seq delivered, and every record arrives once.
		got := map[string]bool{}
		for since := 0; ; {
			page := reg.Records(since)
			if len(page) == 0 {
				break
			}
			if len(page) > 2 {
				page = page[:2]
			}
			for _, rec := range page {
				got[rec.ClaimID] = true
			}
			since = page[len(page)-1].Seq
		}
		if len(got) != len(all) {
			t.Errorf("%s: paging by the last Seq delivered %d of %d records", name, len(got), len(all))
		}
	}
}
