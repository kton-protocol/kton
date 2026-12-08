package registry

import (
	"sort"
	"sync"

	"kton.dev/nekton/claim"
)

// Lookup by statement key (SPEC §7.5): the same statement said again (kton-cockpit 6a88ee40).
//
// The index is built on the first lookup, not on open: a reader that never asks pays nothing. It
// covers the records this registry indexes (the claims About and BySigner answer from; a deferred
// claim joins when its chain resolves), and it catches up with records added since the last lookup,
// by Add, a Refresh or a scope a write registry loaded. So a second say in one process sees the first.
// Concurrent lookups are safe; a lookup concurrent with a write is not, as for every other method.

type statementIndex struct {
	mu sync.Mutex
	n  int              // r.records[:n] are indexed
	by map[string][]int // statement key -> record indices
}

// said returns the indices of the records with this statement key, catching the index up first.
func (r *Registry) said(key string) []int {
	r.stmt.mu.Lock()
	defer r.stmt.mu.Unlock()
	if r.stmt.by == nil {
		r.stmt.by = map[string][]int{}
	}
	for ; r.stmt.n < len(r.records); r.stmt.n++ {
		pb, err := r.records[r.stmt.n].Envelope.PayloadBytes()
		if err != nil {
			continue
		}
		k, err := claim.StatementKey(pb) // a seed has none
		if err != nil {
			continue
		}
		r.stmt.by[k] = append(r.stmt.by[k], r.stmt.n)
	}
	return append([]int(nil), r.stmt.by[key]...)
}

// Said returns every claim this registry holds whose statement key (claim.StatementKey) is key, in
// position order. In a union that includes every source's claims: who else said the same thing.
func (r *Registry) Said(key string) []Record {
	recs := r.at(r.said(key))
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Seq < recs[j].Seq })
	return recs
}

// SaidBy returns the latest claim (by position) with statement key key whose envelope names keyid on one
// of its DSSE signatures - any of a co-signed claim's signatures, as BySigner; never the self-declared
// by. The keyid is the envelope's label, not a verified signature: a claim relabelled with keyid
// matches too. A writer that acts on the result verifies it first (core.VerifiedSignerKeyID against
// its own public key), since the registry holds no trusted keys. In a union
// it may be a source's claim: a writer deciding whether to skip a repeat asks the registry it writes
// to, and skips only when the claim found is still in force by its own replacement rule (SPEC §7.5).
//
// A write registry (OpenForWrite) holds only the scopes it loaded: call LoadScope with the claim's
// scope first.
func (r *Registry) SaidBy(key, keyid string) (Record, bool) {
	recs := r.Said(key)
	for i := len(recs) - 1; i >= 0; i-- {
		for _, s := range recs[i].Envelope.Signatures {
			if s.KeyID == keyid {
				return recs[i], true
			}
		}
	}
	return Record{}, false
}

// LoadScope loads one scope's file into a write registry (OpenForWrite), so its lookups see that
// scope; "" is the unscoped nekton. A registry opened whole holds every scope already, and this does
// nothing.
func (r *Registry) LoadScope(scope string) error {
	if !r.lazy {
		return nil
	}
	return r.loadScope(scope)
}
