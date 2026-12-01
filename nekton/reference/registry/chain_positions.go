package registry

import (
	"fmt"

	"kton.dev/nekton/claim"
)

// ChainPositions gives each claim's place in its scope's chain, from the chain this registry settled
// (kton-cockpit kernel ask 3): a seed is 0, and a scoped claim is one more than the claim its prev
// names. Only what the registry holds resolved is counted: a deferred claim (its prev or seed not
// held) and an unscoped claim have no entry. Two claims on the same prev (a fork) share a position.
//
// Settling guarantees every held scoped claim's prev is its scope's seed or another held claim of that
// scope, and content addressing rules out a cycle, so every entry is well defined.
//
// It is an answer about the whole store, so it refuses a registry from OpenForWrite, which holds only
// the scopes a write loaded: a partial map would read as "no position" for every scope not loaded
// (kton-review C1 on #334). Open or OpenUnion the store to ask it.
func (r *Registry) ChainPositions() (map[string]int, error) {
	if r.lazy {
		return nil, fmt.Errorf("ChainPositions: this registry was opened for writing and holds only the scopes a write loaded; Open the store to read every chain")
	}
	pos := make(map[string]int, len(r.claimByID))
	prev := map[string]string{}
	for scope := range r.seeds {
		pos[scope] = 0
		for id := range r.inScope[scope] {
			rec, ok := r.claimByID[id]
			if !ok {
				continue
			}
			st, _, err := claim.ParseEnvelope(rec.Envelope)
			if err != nil {
				continue
			}
			p, err := st.ParsePredicate()
			if err != nil || p.Prev == "" {
				continue
			}
			prev[id] = p.Prev
		}
	}
	var walk []string
	for id := range prev {
		// Walk back to a claim whose position is known, then number the way forward.
		walk = walk[:0]
		cur := id
		for {
			if _, known := pos[cur]; known {
				break
			}
			p, ok := prev[cur]
			if !ok || len(walk) > len(prev) {
				walk = nil // not anchored at a held seed: leave the whole walk unnumbered
				break
			}
			walk = append(walk, cur)
			cur = p
		}
		if walk == nil {
			continue
		}
		n := pos[cur]
		for i := len(walk) - 1; i >= 0; i-- {
			n++
			pos[walk[i]] = n
		}
	}
	return pos, nil
}
