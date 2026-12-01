package registry_test

import (
	"fmt"
	mrand "math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/nekton/registry"
	"kton.dev/plankton/core"
)

// scopeOfRecord is the scope a delivered record belongs to: a seed's own id, a scoped claim's scope,
// "" for an unscoped claim.
func scopeOfRecord(t *testing.T, rec registry.Record) string {
	t.Helper()
	st, _, err := claim.ParseEnvelope(rec.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if st.IsSeed() {
		return rec.ClaimID
	}
	p, err := st.ParsePredicate()
	if err != nil {
		t.Fatal(err)
	}
	return p.Scope
}

func heldOf(keys []string) string {
	seen := map[string]bool{}
	h := ""
	for _, k := range keys {
		if !seen[k] {
			seen[k] = true
			h = core.HeldWith(h, k)
		}
	}
	if h == "" {
		h = strings.Repeat("0", 64)
	}
	return h
}

type seqID struct {
	Seq int
	ID  string
}

func feed(recs []registry.Record) []seqID {
	out := make([]seqID, 0, len(recs))
	for _, r := range recs {
		out = append(out, seqID{r.Seq, r.ClaimID})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Seq < out[j].Seq || out[i].Seq == out[j].Seq && out[i].ID < out[j].ID
	})
	return out
}

// kton-cockpit ADR-023: a read without some scopes gives every other scope - and the unscoped nekton,
// and the feed - exactly as a full read does, and the positions split accordingly: the store's Held is
// what OpenExcluding delivers, each left-out scope's Held is what the full read delivers for it.
func TestExcludingEqualsTheFullReadMinusThoseScopes(t *testing.T) {
	k := testKey(t)
	for sc := 0; sc < 40; sc++ {
		rng := mrand.New(mrand.NewSource(int64(sc)))
		d := t.TempDir()
		r, err := registry.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		var scopes []string
		for i := 0; i < 2+rng.Intn(4); i++ {
			seed := namedSeed(t, k, fmt.Sprintf("s%d-%d", sc, i))
			if _, _, err := r.Add(seed); err != nil {
				t.Fatal(err)
			}
			id := envID(t, seed)
			scopes = append(scopes, id)
			prev := id
			for j := 0; j < rng.Intn(5); j++ {
				env := scopedClaim(t, k, fmt.Sprintf("c%d-%d-%d", sc, i, j), id, prev)
				if _, _, err := r.Add(env); err != nil {
					t.Fatal(err)
				}
				prev = envID(t, env)
			}
		}
		if _, _, err := r.Add(sign(t, statement(claimBody(fmt.Sprintf("unscoped %d", sc))), k)); err != nil {
			t.Fatal(err)
		}
		var excl []string
		for _, s := range scopes {
			if rng.Intn(2) == 0 {
				excl = append(excl, s)
			}
		}
		set := map[string]bool{}
		for _, s := range excl {
			set[s] = true
		}

		full, err := registry.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		var want []registry.Record
		groupKeys := map[string][]string{}
		for _, rec := range full.Records(0) {
			if sc := scopeOfRecord(t, rec); set[sc] {
				groupKeys[sc] = append(groupKeys[sc], registry.HeldKey(rec))
				continue
			}
			want = append(want, rec)
		}
		part, err := registry.OpenExcluding(d, excl...)
		if err != nil {
			t.Fatal(err)
		}
		if got := feed(part.Records(0)); !reflect.DeepEqual(got, feed(want)) {
			t.Fatalf("scenario %d: feed\n got %v\nwant %v", sc, got, feed(want))
		}
		for _, s := range scopes {
			fh, fl, fok := full.Heads(s)
			ph, pl, pok := part.Heads(s)
			if set[s] {
				if pok {
					t.Errorf("scenario %d: a left-out scope is still known", sc)
				}
				continue
			}
			if !reflect.DeepEqual(fh, ph) || fl != pl || fok != pok {
				t.Errorf("scenario %d: heads of %s differ: %v/%d vs %v/%d", sc, s, fh, fl, ph, pl)
			}
		}

		pos, groups, err := registry.ReadPositionExcluding(d, excl)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, rec := range part.Records(0) {
			keys = append(keys, registry.HeldKey(rec))
		}
		if pos.Held != heldOf(keys) {
			t.Errorf("scenario %d: the store's Held is not what OpenExcluding delivers", sc)
		}
		if len(groups) != len(excl) {
			t.Errorf("scenario %d: %d groups for %d left-out scopes", sc, len(groups), len(excl))
		}
		for _, s := range excl {
			if groups[s].Held != heldOf(groupKeys[s]) {
				t.Errorf("scenario %d: scope %s's Held is not what the full read delivers for it", sc, s)
			}
		}
		whole, _ := registry.ReadPosition(d)
		if pos.Epoch != whole.Epoch || pos.MaxSeq != whole.MaxSeq {
			t.Errorf("scenario %d: epoch/maxSeq differ from the store's", sc)
		}
	}
}

// kton-review C2 on ADR-023: a record added to a left-out scope after its close changes that scope's
// signal and not the store's, so the reader re-checks the scope instead of missing it; a record added
// anywhere else changes the store's and not the scope's.
func TestALeftOutScopeSignalsItsOwnChange(t *testing.T) {
	k := testKey(t)
	d := t.TempDir()
	r, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	closed, open := namedSeed(t, k, "closed"), namedSeed(t, k, "open")
	closedID, openID := envID(t, closed), envID(t, open)
	for _, env := range []core.Envelope{closed, open} {
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
	}
	p0, g0, err := registry.ReadPositionExcluding(d, []string{closedID})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(scopedClaim(t, k, "late", closedID, closedID)); err != nil {
		t.Fatal(err)
	}
	p1, g1, _ := registry.ReadPositionExcluding(d, []string{closedID})
	if g1[closedID].Held == g0[closedID].Held || g1[closedID].Objects == g0[closedID].Objects {
		t.Error("a record added to the left-out scope did not change its signal")
	}
	if p1.Held != p0.Held || p1.Objects != p0.Objects {
		t.Error("a record added to the left-out scope changed the store's position")
	}
	if _, _, err := r.Add(scopedClaim(t, k, "other", openID, openID)); err != nil {
		t.Fatal(err)
	}
	p2, g2, _ := registry.ReadPositionExcluding(d, []string{closedID})
	if p2.Held == p1.Held {
		t.Error("a record added elsewhere did not change the store's Held")
	}
	if g2[closedID] != g1[closedID] {
		t.Error("a record added elsewhere changed the left-out scope's signal")
	}
}

func TestExcludingRefusesWhatIsNoScope(t *testing.T) {
	d := t.TempDir()
	if _, err := registry.Open(d); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "sha256:../../etc", "kton video"} {
		if _, err := registry.OpenExcluding(d, bad); err == nil {
			t.Errorf("OpenExcluding(%q) accepted", bad)
		}
		if _, _, err := registry.ReadPositionExcluding(d, []string{bad}); err == nil {
			t.Errorf("ReadPositionExcluding(%q) accepted", bad)
		}
	}
	if _, err := registry.OpenExcluding(t.TempDir() + "/absent"); err == nil {
		t.Error("an absent store accepted")
	}
}

// kton-review on #328: the premise that a scope's chain needs nothing outside its own file, attacked.
// A valid late claim of the left-out scope X, chained onto X's head but filed in the open scope Y's
// file, would be hidden by a close if the full read admitted it while X's signal stayed put. The full
// read refuses it as misfiled, so the excluding read, X's signal and ScopeHeads all agree. Control: the
// same line in X's own file is delivered, moves X's signal and becomes X's head.
func TestALateRecordMisfiledInAnOpenScopeIsRefusedEverywhere(t *testing.T) {
	k := testKey(t)
	d := t.TempDir()
	r, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	x, y := namedSeed(t, k, "x"), namedSeed(t, k, "y")
	xID, yID := envID(t, x), envID(t, y)
	for _, env := range []core.Envelope{x, y} {
		if _, _, err := r.Add(env); err != nil {
			t.Fatal(err)
		}
	}
	_, g0, err := registry.ReadPositionExcluding(d, []string{xID})
	if err != nil {
		t.Fatal(err)
	}
	late := scopedClaim(t, k, "late", xID, xID)
	lateID := envID(t, late)

	appendLine(t, scopeFile(d, yID), late, lateID)
	full, err := registry.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range full.Records(0) {
		if rec.ClaimID == lateID {
			t.Fatal("the full read delivers a claim of X filed in Y's file")
		}
	}
	part, err := registry.OpenExcluding(d, xID)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range part.Records(0) {
		if rec.ClaimID == lateID {
			t.Fatal("the excluding read delivers a claim of the left-out scope")
		}
	}
	_, g1, _ := registry.ReadPositionExcluding(d, []string{xID})
	if g1[xID] != g0[xID] {
		t.Error("X's signal moved for a line X's full read refuses")
	}
	if h, err := registry.ScopeHeads(xID, d); err != nil || len(h.Heads) != 1 || h.Heads[0] != xID {
		t.Errorf("ScopeHeads(X) = %+v, %v; want the seed alone", h, err)
	}

	appendLine(t, scopeFile(d, xID), late, lateID)
	_, g2, _ := registry.ReadPositionExcluding(d, []string{xID})
	if g2[xID].Held == g1[xID].Held {
		t.Error("the late claim in X's own file did not move X's signal")
	}
	if h, err := registry.ScopeHeads(xID, d); err != nil || len(h.Heads) != 1 || h.Heads[0] != lateID {
		t.Errorf("ScopeHeads(X) = %+v, %v; want the late claim as head", h, err)
	}
}
