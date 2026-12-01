package registry

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kton.dev/plankton/core"
)

// Reading a store without some of its scopes (kton-cockpit ADR-023, closed scopes).
//
// A closed scope is finished: its chain no longer grows, and a reader that keeps the whole store in
// view parses it on every read for nothing. Because a scope's chain needs nothing outside its own
// subnekton file (the seed, every claim naming the scope and their prevs are filed there, and a seed is
// admitted without its parent), a store can be read without those files and every other scope comes
// out exactly as in a full read. What the reader must not lose is the moment a "closed" scope changes
// anyway - a record added after its close (kton-review C2) - so ReadPositionExcluding returns a change
// signal per left-out scope.

// scopeOfStorePath is the scope a subnekton or material file under objects/ belongs to, or "" for a
// file that belongs to no single scope (the unscoped nekton, the root, markers).
func scopeOfStorePath(rel string) string {
	rel = filepath.ToSlash(rel)
	if !strings.HasPrefix(rel, "scope/") {
		return ""
	}
	base := strings.TrimPrefix(rel, "scope/")
	for _, suf := range []string{".nekton.jsonl", ".material.jsonl"} {
		if h, ok := strings.CutSuffix(base, suf); ok && !strings.Contains(h, "/") {
			return "sha256:" + h
		}
	}
	return ""
}

func excludeSet(objectsDir string, scopes []string) (map[string]bool, error) {
	set := map[string]bool{}
	for _, sc := range scopes {
		// The same validation as every scope that names a file: a canonical content hash.
		if _, err := subnektonPath(objectsDir, sc); err != nil {
			return nil, err
		}
		if sc == "" {
			return nil, fmt.Errorf("the unscoped nekton is no scope and cannot be left out")
		}
		set[sc] = true
	}
	return set, nil
}

// OpenExcluding opens the store at dir READ-ONLY (as OpenUnion opens one source: nothing is created,
// numbered or written) without the subnekton and material files of the given scopes. Every other scope,
// the unscoped nekton and Records(since) come out as in a full read, minus the records of those
// scopes. Positions are the store's own (.seq); a record not numbered yet gets an in-memory position,
// as in any read-only open, and a cursor cannot be kept against it.
func OpenExcluding(dir string, scopes ...string) (*Registry, error) {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("source %q is not an accessible registry (does the directory exist?)", dir)
	}
	objects := filepath.Join(dir, "objects")
	set, err := excludeSet(objects, scopes)
	if err != nil {
		return nil, err
	}
	skip := func(path string) bool {
		rel, err := filepath.Rel(objects, path)
		return err == nil && set[scopeOfStorePath(rel)]
	}
	return openAtExcept(dir, false, skip)
}

// ReadPositionExcluding is ReadPosition for a reader that leaves the given scopes out: the store's
// position without their files (what OpenExcluding reads), and for each of those scopes that has files,
// a Position of its own (Objects and Held, by the same rule as Held) as its change signal. A record
// added to a left-out scope changes that scope's Position and not the store's (kton-review C2), so the
// reader re-checks the scope (ScopeHeads) rather than missing it.
//
// A scope with no file has no entry. So a reader that saw an entry for a scope before and sees none now
// must treat that as a change (its records are gone), never as "unchanged". Like Objects in any
// Position, the signal also moves when a file is only touched (mtime); that costs a re-check, nothing
// more.
func ReadPositionExcluding(dir string, scopes []string) (core.Position, map[string]core.Position, error) {
	set, err := excludeSet(filepath.Join(dir, "objects"), scopes)
	if err != nil {
		return core.Position{}, nil, err
	}
	group := func(rel string) string {
		if sc := scopeOfStorePath(rel); set[sc] {
			return sc
		}
		return ""
	}
	return core.ReadPositionSplit(dir, heldKeys, group)
}
