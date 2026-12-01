package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"kton.dev/nekton/registry"
)

// storeLinesReport is `nekton verify --store` (#287): it names each store line that Open skips and
// Unreadable() counts, and each line that parses but Open refuses on its own and counts in Dropped()
// (JSON that is no claim, a planted id, no signature, a misfiled or structurally invalid claim). The
// store is read, never changed: repairing it is the person's decision. It returns how many lines it
// named; the caller exits 5 when there are any, a code of its own, because verify's 1-4 describe one
// record and this is about lines of the store.
func storeLinesReport(w io.Writer, regDir string, asJSON bool) (int, error) {
	bad, err := registry.UnreadableLines(regDir)
	if err != nil {
		return 0, err
	}
	refused, err := registry.RefusedLines(regDir)
	if err != nil {
		return 0, err
	}
	switch {
	case asJSON:
		if bad == nil {
			bad = []registry.UnreadableLine{}
		}
		if refused == nil {
			refused = []registry.RefusedLine{}
		}
		enc := json.NewEncoder(w) // no HTML escaping: a "<<<<<<<" marker reads as itself
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"unreadable": bad, "refused": refused}); err != nil {
			return 0, err
		}
	case len(bad) == 0 && len(refused) == 0:
		fmt.Fprintln(w, "store:       every line parses as a record, and none is refused on its own")
	default:
		if len(bad) > 0 {
			fmt.Fprintf(w, "store:       %d line(s) do not parse as a record and are skipped on open\n", len(bad))
			for _, l := range bad {
				fmt.Fprintf(w, "  %s:%d (byte %d): %s\n      starts %q\n", l.File, l.Line, l.Offset, l.Err, l.Head)
			}
		}
		if len(refused) > 0 {
			fmt.Fprintf(w, "store:       %d line(s) parse but are refused on open (counted in Dropped)\n", len(refused))
			for _, l := range refused {
				fmt.Fprintf(w, "  %s:%d (byte %d): %s\n      starts %q\n", l.File, l.Line, l.Offset, l.Reason, l.Head)
			}
		}
	}
	return len(bad) + len(refused), nil
}

// exitStore is os.Exit for `verify --store`, a variable so a test can hold the exit code without a
// subprocess (the architecture guard keeps os/exec out of this module, tests included).
var exitStore = os.Exit
