package registry

import (
	"fmt"
	"os"
	"path/filepath"

	"kton.dev/plankton/core"
)

// OpenUnionKeep is OpenUnion holding only the records whose id keep names: the dataset a pinned query
// run read (kton-cockpit ADR-020), over the sources as they are, without copying them into a union
// directory (kton-cockpit kernel ask 2). Registries only grow, so the kept ids are the state they were
// in when pinned, whatever was added since. Like OpenUnion it is read-only, carries every source's
// unreadable/skipped count (a caller that needs whole sources refuses a non-zero one), and gives a
// fresh epoch each open. Even a single source is read through the union, so the filter applies.
func OpenUnionKeep(keep func(id string) bool, dirs ...string) (*Registry, error) {
	if keep == nil {
		return nil, fmt.Errorf("OpenUnionKeep: no keep filter given (use OpenUnion)")
	}
	return openUnion(keep, dirs)
}

// UnionStamp is the stamp of a union over dirs: each source's ReadPosition, keyed by its absolute
// path, and one digest over them (core.StampOf). An unchanged stamp means no source changed since, so
// a cache keyed on it still holds; it does not depend on the order dirs are given in.
func UnionStamp(dirs ...string) (string, map[string]core.Position, error) {
	if len(dirs) == 0 {
		return "", nil, fmt.Errorf("UnionStamp: no sources given")
	}
	pos := make(map[string]core.Position, len(dirs))
	for _, d := range dirs {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			return "", nil, fmt.Errorf("source %q is not an accessible registry (does the directory exist?)", d)
		}
		abs, err := filepath.Abs(d)
		if err != nil {
			return "", nil, err
		}
		p, err := ReadPosition(d)
		if err != nil {
			return "", nil, fmt.Errorf("source %q: %w", d, err)
		}
		pos[abs] = p
	}
	return core.StampOf(pos), pos, nil
}
