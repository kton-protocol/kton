package registry

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// UnreadableLine is one store line that does not parse as a record: one of the lines that
// Unreadable() counts (#287). It says where the line is, so a person can repair the store by hand,
// for example by removing a torn tail or a merge-conflict marker, and bring the count back to 0.
type UnreadableLine struct {
	File   string `json:"file"`   // the subnekton file, relative to the registry directory, with "/"
	Line   int    `json:"line"`   // 1-based line number in that file
	Offset int64  `json:"offset"` // byte offset in that file of Head's first byte
	Head   string `json:"head"`   // the line's first bytes, as stored (at most unreadableHeadBytes)
	Err    string `json:"error"`  // why it does not parse
}

const unreadableHeadBytes = 80

// UnreadableLines lists the store lines in dir that do not parse as a record, in file order and
// line order. It reads the files directly, without opening the registry, so it also works on a
// store that Open would refuse because of what it lists. It applies the same rule as Open: a blank
// line is skipped, and any other line that is not one JSON record is unreadable. A store with no
// objects directory has no unreadable lines.
func UnreadableLines(dir string) ([]UnreadableLine, error) {
	var out []UnreadableLine
	err := eachStoreLine(dir, func(path, rel string, n int, off int64, line string) {
		if err := parseRecordLine(line, &objectFile{}); err != nil {
			out = append(out, UnreadableLine{File: rel, Line: n, Offset: off, Head: lineHead(line), Err: err.Error()})
		}
	})
	return out, err
}

// RefusedLine is one store line that parses as a record and is refused on its own, whatever else the
// store holds: JSON that is no claim (`null`, `{}`, a claim id without an envelope), a stored id its
// envelope does not derive, no signature, an invalid predicate, a claim filed in another scope's file,
// an invalid chain structure (#287, kton-review V1 on #297). Open drops such a line and counts it in
// Dropped(); this says where it is and why.
type RefusedLine struct {
	File    string `json:"file"`    // the subnekton file, relative to the registry directory, with "/"
	Line    int    `json:"line"`    // 1-based line number in that file
	Offset  int64  `json:"offset"`  // byte offset in that file of the line's first byte
	ClaimID string `json:"claimId"` // the claim id the line stores ("" when it stores none)
	Head    string `json:"head"`    // the line's first bytes, as stored (at most unreadableHeadBytes)
	Reason  string `json:"reason"`  // why it is refused
}

// RefusedLines lists the store lines in dir that parse as a record but are refused on their own, by
// the rule Open admits rows with (admission), in file order and line order. Like UnreadableLines it
// reads the files directly and changes nothing. What it does not list is what Dropped() also counts
// because of the rest of the store: a claim whose chain does not resolve (deferred) or conflicts with
// another claim.
func RefusedLines(dir string) ([]RefusedLine, error) {
	var out []RefusedLine
	err := eachStoreLine(dir, func(path, rel string, n int, off int64, line string) {
		var of objectFile
		if parseRecordLine(line, &of) != nil {
			return // unreadable, UnreadableLines' to name
		}
		rec := Record{ClaimID: of.ClaimID, Envelope: of.Envelope, fileScope: scopeOfFile(path), filed: true}
		if _, _, _, why, _ := admission(rec); why != "" {
			out = append(out, RefusedLine{File: rel, Line: n, Offset: off, ClaimID: of.ClaimID, Head: lineHead(line), Reason: why})
		}
	})
	return out, err
}

func lineHead(line string) string {
	if len(line) > unreadableHeadBytes {
		return line[:unreadableHeadBytes]
	}
	return line
}

// eachStoreLine calls fn for every non-blank line of every subnekton file in dir, in file order and
// line order, with the file's path, its path relative to dir (with "/"), the 1-based line number, the
// byte offset of the trimmed line's first byte, and the trimmed line. A store of a newer format and
// a pre-0.3 layout are refused as Open refuses them; a store with no objects directory has no lines.
func eachStoreLine(dir string, fn func(path, rel string, n int, off int64, line string)) error {
	objectsDir := filepath.Join(dir, "objects")
	// A store of a newer format is refused, as Open refuses it, rather than having every line of a
	// layout this build does not know listed (kton-review V2). Read-only: the marker is read, never
	// written.
	if err := checkStoreFormat(dir, objectsDir); err != nil {
		return err
	}
	var files, legacy []string
	if err := filepath.WalkDir(objectsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		switch {
		case d.IsDir():
		case strings.HasSuffix(p, ".nekton.jsonl"):
			files = append(files, p)
		case legacyLayout.MatchString(filepath.ToSlash(p)):
			legacy = append(legacy, p)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(legacy) > 0 {
		return legacyLayoutError(objectsDir, len(legacy), legacy[0])
	}
	sort.Strings(files)
	for _, p := range files {
		b, err := readFileShared(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			rel = p
		}
		var off int64
		for i, raw := range strings.Split(string(b), "\n") {
			start := off
			off += int64(len(raw)) + 1
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			// The offset and the head describe the same bytes: the trimmed line's first one.
			start += int64(strings.Index(raw, line))
			fn(p, filepath.ToSlash(rel), i+1, start, line)
		}
	}
	return nil
}

// parseRecordLine is the one rule for whether a store line is a record. readSubnektonFor and
// UnreadableLines both use it, so the count and the list cannot drift apart.
//
// It decides only whether a line is one JSON record. A line that parses but is no valid record
// (`null`, `{}`, a claim without an envelope) is dropped later, on load, and counted in Dropped(),
// with the records refused on their merits; RefusedLines names those (kton-review V1 on #297, #287).
func parseRecordLine(line string, of *objectFile) error {
	return json.Unmarshal([]byte(line), of)
}
