package registry

import (
	"io"
	"strings"

	"kton.dev/plankton/core"
)

// ReadPosition reads the store's position without opening it (#233): equal positions mean nothing
// changed; any difference means Open it and apply Records(since). See core.Position.
//
// Held counts nekton's keys by nekton's own rule (heldKeys): exactly the lines Records can deliver.
func ReadPosition(dir string) (core.Position, error) { return core.ReadPositionWith(dir, heldKeys) }

// heldKeys returns the claim ids of the lines in one subnekton file that Records can deliver: the
// lines settle admits (admit). Nothing else holds a nekton record.
//
// It used to be core's generic rule - a line whose payload hashes to its claimId and that carries a
// signature - which also counted lines settle refuses and Records therefore never delivers: a payload
// that is no claim statement, an invalid predicate, a line filed under another scope's file. A store
// writer could plant about 120 such lines whose keys XOR to a record it removed, and a consumer that
// keeps Held current from what Records delivers would see no loss (kton-review 30.11., against
// kton-cockpit #274). Counted only when delivered, a planted key is delivered as well and toggled into
// the consumer's copy, so it cannot cancel anything there.
func heldKeys(path, rel string) []string {
	if !strings.HasSuffix(rel, ".nekton.jsonl") {
		return nil
	}
	// Quietly: a position is read often, and what it skips is reported by the reads that open the
	// store (an unreadable line by Unreadable, a refused one by Dropped).
	b, err := readFileShared(path)
	if err != nil {
		return nil
	}
	scope := scopeOfFile(path)
	var keys []string
	for _, line := range strings.Split(string(b), "\n") {
		var of objectFile
		if strings.TrimSpace(line) == "" || parseRecordLine(strings.TrimSpace(line), &of) != nil {
			continue
		}
		rec := Record{ClaimID: of.ClaimID, Envelope: of.Envelope, fileScope: scope, filed: true}
		if _, id, _, ok := admitTo(rec, io.Discard); ok {
			keys = append(keys, id)
		}
	}
	return keys
}
