package registry

import (
	"fmt"
	"os"
	"path/filepath"
)

// ScopeHead is one scope's chain state over the union of several stores, as ScopeHeads reads it.
type ScopeHead struct {
	// Heads are the scope's tips (Registry.Heads). Known is false when no store holds the scope's
	// seed; Heads is then empty.
	Heads []string
	// Records are the heads' records by claim id, as the union holds them: who signed a head is in its
	// envelope (kton-cockpit 15a15e9b). A head that is the scope's seed (an empty chain) is in it too.
	Records  map[string]Record
	ChainLen int
	Known    bool
	// Unresolved counts claims that name the scope and do not resolve (Registry.Unresolved): a
	// non-zero value means the chain may be truncated and Heads is provisional.
	Unresolved int
	// Unreadable counts lines in the scope's files that did not parse. Non-zero means this answer is
	// not over the whole scope; a caller that needs it whole should refuse it.
	Unreadable int
}

// ScopeHeads answers OpenUnion(dirs...).Heads(scope) and .Unresolved(scope) while reading only that
// scope's subnekton file in each store, so its cost grows with the scope, not with the stores
// (kton-cockpit 30.11.: a union open of a federation took 4-18 s to check one head).
//
// It gives the union's answer because everything a scope's chain needs is in that scope's own file:
// the seed (a seed's file is its own scope's), every claim naming the scope, and their prevs (same
// scope). A seed is admitted without its parent (§7.4's seed rules are context-free), and settle
// refuses a line filed under another scope's file, so no other file can add to or take from this
// scope's chain. Positions play no part in heads, so an unnumbered record does not matter here.
//
// Like OpenUnion it reads and never writes: a source is not created, not numbered, not changed.
func ScopeHeads(scope string, dirs ...string) (ScopeHead, error) {
	if len(dirs) == 0 {
		return ScopeHead{}, fmt.Errorf("ScopeHeads: no sources given")
	}
	u := newRegistry(dirs[0])
	var pending []Record
	for _, d := range dirs {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			return ScopeHead{}, fmt.Errorf("source %q is not an accessible registry (does the directory exist?)", d)
		}
		objects := filepath.Join(d, "objects")
		if err := checkStoreFormat(d, objects); err != nil {
			return ScopeHead{}, err
		}
		// A pre-0.3 store is refused as Open refuses it, rather than read as one without this scope.
		if err := refuseLegacyLayout(objects); err != nil {
			return ScopeHead{}, err
		}
		path, err := subnektonPath(objects, scope)
		if err != nil {
			return ScopeHead{}, err
		}
		ofs, bad := readSubnekton(path)
		u.unreadable += bad
		for _, of := range ofs {
			pending = append(pending, Record{ClaimID: of.ClaimID, Envelope: of.Envelope, fileScope: scope, filed: true})
		}
	}
	u.settle(pending)
	heads, n, ok := u.Heads(scope)
	recs := make(map[string]Record, len(heads))
	for _, h := range heads {
		if rec, found := u.Claim(h); found {
			recs[h] = rec
		}
	}
	return ScopeHead{Heads: heads, Records: recs, ChainLen: n, Known: ok, Unresolved: u.unresolved[scope],
		Unreadable: u.unreadable}, nil
}
