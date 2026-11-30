package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"kton.dev/plankton/core"
)

// ReadPosition reads the store's position without opening it (#233): equal positions mean nothing
// changed; any difference means Open it and apply Records(since). See core.Position.
//
// Held counts plankton's keys by plankton's own read rule (heldKeys): exactly the records Open
// indexes, so exactly the keys Records can deliver.
func ReadPosition(dir string) (core.Position, error) { return core.ReadPositionWith(dir, heldKeys) }

// heldKeys returns the key a plankton object file contributes to Held: the HeldKey of the record Open
// would index from it, and nothing for a file Open skips. The same file selection as openAt
// (isRecordFile) and the same per-record checks as apply (checkRecord), quietly.
//
// core's generic rule counted a foton file whose record derives its name and carries a signature, so
// it also counted fotons apply refuses (a forged protocol.ref, an invalid structure, an unresolvable
// action key) - keys Records never delivers, which a store writer could choose to cancel a removed
// record in a consumer's copy (kton-review 30.11.).
func heldKeys(path, rel string) []string {
	if !strings.HasSuffix(rel, ".json") {
		return nil
	}
	objectsDir := strings.TrimSuffix(path, string(filepath.Separator)+filepath.FromSlash(rel))
	if !isRecordFile(objectsDir, path) {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var of objectFile
	if json.Unmarshal(b, &of) != nil {
		return nil
	}
	rec := Record{FotonID: of.FotonID, Envelope: of.Envelope}
	if _, reason := checkRecord(rec); reason != "" {
		return nil
	}
	return []string{HeldKey(rec)}
}
