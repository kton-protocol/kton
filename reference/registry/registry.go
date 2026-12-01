// Package registry is the plankton metadata plane: an append-only log of signed foton
// envelopes, indexed by hash so lineage, discovery, and reuse are O(1) lookups, and
// replicated by set-reconciliation (spec §11, §12). No bytes are stored.
//
// Storage is a content-addressed object store (objects/<algo>/<hash>.json), one file per
// record; indexes are rebuilt on Open; `sync` is "records with seq > cursor". Because each
// object is named by and contains only content-addressed data (no local seq), two registries
// merge conflict-free under git - git itself becomes a federation transport.
package registry

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"kton.dev/plankton/core"
)

// ErrNotFoton is returned by Add for a statement that is not a foton. plankton records only
// reproducible results; attestations belong in nekton. Federation Mirror treats this as a
// skip (not an abort), so a foreign/legacy non-foton record cannot wedge a whole sync.
var ErrNotFoton = errors.New("plankton records only fotons; this is an attestation - ingest it with nekton")

// ErrPersist wraps a LOCAL persistence failure (mkdir / marshal / atomic-write) - a TRANSIENT/environmental
// error, as opposed to a record rejected on its merits (bad signature, protocol.ref mismatch, non-canonical
// payload). A federation mirror MUST NOT advance its peer cursor past a record it merely failed to persist
// (that silently, permanently drops a VALID record); it may skip only records that can never become valid.
// See federation.Mirror (round-2 H-e).
var ErrPersist = errors.New("failed to persist record locally")

// Record is one append-only entry: a signed envelope with a local sequence number.
type Record struct {
	Seq      int           `json:"seq"`
	FotonID  string        `json:"fotonId,omitempty"`
	Envelope core.Envelope `json:"envelope"`
}

// Registry indexes an append-log of envelopes rooted at a directory.
type Registry struct {
	dir        string
	objectsDir string
	peersPath  string

	records  []Record        // append order (for sync)
	seen     map[string]bool // recordKey -> present (idempotency)
	keyIdx   map[string]int  // recordKey -> index in records (for twin resolution)
	maxSeq   int
	epoch    string // the numbering this store's cursors belong to (core.SeqMap.Epoch)
	degraded int    // records skipped on load (corrupt or planted-id): a read over this store is INCOMPLETE

	fotonByID map[string]Record // fotonID -> record
	foton     map[string]*core.Foton
	// Verification material (SPEC §8.1), indexed by the subject it is about. Deliberately NOT part
	// of a Record: presence, absence or invalidity must not touch validity or resolvability (§11).
	material map[string][]VerificationMaterial
	byOutput map[string][]string // output hash -> []fotonID
	byInput  map[string][]string // input hash  -> []fotonID
	byAction map[string][]string // action key  -> []fotonID
	peers    map[string]int      // peer url -> last remote seq pulled
}

// Open loads (or creates) a registry rooted at dir, replaying its log.
func Open(dir string) (*Registry, error) { return openAt(dir, true) }

// openAt loads a registry. create=false is the READ path (a --source peer): it never MkdirAll's the
// store - a read must not MUTATE the source it reads (and a read-only peer would fail the mkdir with
// "permission denied"). A missing objects dir then simply reads as an empty registry.
func openAt(dir string, create bool) (*Registry, error) {
	r := &Registry{
		dir:        dir,
		objectsDir: filepath.Join(dir, "objects"),
		peersPath:  filepath.Join(dir, "peers.json"),
		seen:       map[string]bool{},
		keyIdx:     map[string]int{},
		fotonByID:  map[string]Record{},
		foton:      map[string]*core.Foton{},
		material:   map[string][]VerificationMaterial{},
		byOutput:   map[string][]string{},
		byInput:    map[string][]string{},
		byAction:   map[string][]string{},
		peers:      map[string]int{},
	}
	if create {
		if err := os.MkdirAll(r.objectsDir, 0o755); err != nil {
			return nil, err
		}
	}
	// Replay content-addressed object files in deterministic (sorted) order, so the local
	// sync sequence is stable across clones. One file per record, named by content hash:
	// two registries therefore merge in git conflict-free (disjoint, or byte-identical).
	var paths []string
	if err := filepath.WalkDir(r.objectsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil // no objects dir on a read-only source: an empty registry, not an error
			}
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".json") && isRecordFile(r.objectsDir, p) {
			paths = append(paths, p)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	sort.Strings(paths)
	loaded := make([]objectFile, 0, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			// The same rule as a corrupt object, for a file named like a record that cannot be read at
			// all - a dangling symlink a checkout brought, a permission it lacks (#236). It failed the
			// whole Open, so one planted link disabled reads over every good record; nekton already
			// skipped it. Skipped, named and counted: --strict still refuses a degraded read.
			fmt.Fprintf(os.Stderr, "warning: skipping unreadable record %s: %v\n", p, err)
			r.degraded++
			continue
		}
		var of objectFile
		if err := json.Unmarshal(b, &of); err != nil {
			// A single corrupt/truncated object MUST NOT disable reads over every other (good)
			// record - that would turn one bad byte into a registry-wide DoS. Skip it, name it on
			// stderr, and keep going (the same resilience the viewer already had).
			fmt.Fprintf(os.Stderr, "warning: skipping unreadable record %s: %v\n", p, err)
			r.degraded++
			continue
		}
		loaded = append(loaded, of)
	}
	// Number the records from <dir>/.seq, offering the ids in the stable sorted-path order above
	// rather than in apply order. The positions come off disk, so one already handed to a peer can
	// never move - which is what stops a planted record whose hash sorts EARLY from shifting every
	// later record down and pushing it back under a peer's cursor.
	ids := make([]string, 0, len(loaded))
	for _, of := range loaded {
		ids = append(ids, core.EnvelopeKey(of.Envelope))
	}
	seqs, err := r.resolveSeqs(ids, create)
	if err != nil {
		return nil, err
	}
	for i, of := range loaded {
		r.apply(Record{Seq: seqs[ids[i]], FotonID: of.FotonID, Envelope: of.Envelope})
	}
	// Verification material is read AFTER the records and never feeds into them: §8.1 requires that
	// its presence, absence or invalidity leave validity and resolvability untouched.
	r.material = readMaterial(r.objectsDir)
	if b, err := os.ReadFile(r.peersPath); err == nil {
		_ = json.Unmarshal(b, &r.peers)
	}
	return r, nil
}

// OpenUnion opens several registries and returns one read-only registry over their UNION, deduped by
// content (a record present in more than one source is applied once, via apply's content key). This is
// pull/union federation: point a reader at N sources and resolve over the union at query time, with no
// copy - the realization of SPEC Clause 11's "union of accessible registries" (and the honest form of
// federation: two strangers meet at a shared hash by both being named as sources, no mirror). The
// union has no backing directory and is read-only.
func OpenUnion(dirs ...string) (*Registry, error) { return openUnion(nil, dirs) }

// openUnion is OpenUnion, holding only the records whose foton id keep names when keep is given.
func openUnion(keep func(id string) bool, dirs []string) (*Registry, error) {
	// A named --source that does not exist MUST be an error, not a silently-created empty registry:
	// a closed-world (federated) read that quietly drops an unreachable source asserts coverage it
	// never had - a real join can vanish with no signal. Fail loudly instead (Open would MkdirAll a
	// missing dir and fold in an empty store, counting a phantom source).
	for _, d := range dirs {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("--source %q is not an accessible registry (does the directory exist?)", d)
		}
	}
	if len(dirs) == 1 && keep == nil {
		return openAt(dirs[0], false) // a single --source is a READ; never mkdir the source
	}
	u := &Registry{
		seen:      map[string]bool{},
		keyIdx:    map[string]int{},
		fotonByID: map[string]Record{},
		foton:     map[string]*core.Foton{},
		material:  map[string][]VerificationMaterial{},
		byOutput:  map[string][]string{},
		byInput:   map[string][]string{},
		byAction:  map[string][]string{},
		peers:     map[string]int{},
	}
	for _, d := range dirs {
		r, err := openAt(d, false) // read-only source open: never mutate a peer we only read
		if err != nil {
			return nil, err
		}
		for _, rec := range r.records {
			if keep != nil && !keep(rec.FotonID) {
				continue
			}
			u.apply(Record{Seq: u.maxSeq + 1, FotonID: rec.FotonID, Envelope: rec.Envelope})
		}
		// Material is merged from EVERY source. The union used to allocate an empty map and never
		// fill it, so one foton with one attachment had one item read alone and ZERO as soon as any
		// second source was added - even an empty one. §8.1 says a record's validity never
		// depends on its material; the converse has to hold too, or an advertised union API silently
		// drops evidence its named sources hold.
		mergeMaterial(u.material, r.material)
		u.degraded += r.degraded // a skip in ANY source makes the union read incomplete
	}
	// A union's positions are SYNTHETIC: assigned per open, over whatever sources were named, and
	// belonging to no store. So it gets a FRESH epoch each time - not a shortcut but the honest
	// answer, since the epoch's contract is "if this changed, your cursor means nothing" and a cursor
	// against a union means nothing on the next open anyway. An EMPTY epoch would have been neither
	// "same" nor a usable "different" (SPEC §12).
	u.epoch = core.NewEpoch()
	return u, nil
}

// mergeMaterial folds src into dst, skipping an attachment dst already carries. Two sources holding
// the same evidence must not double it, and an UNKNOWN scheme is carried rather than filtered - the
// kernel evaluates no material (§8.1) and so cannot judge which schemes matter.
func mergeMaterial(dst, src map[string][]VerificationMaterial) {
	for subject, ms := range src {
		have := map[VerificationMaterial]bool{}
		for _, m := range dst[subject] {
			have[m] = true
		}
		for _, m := range ms {
			if have[m] {
				continue
			}
			have[m] = true
			dst[subject] = append(dst[subject], m)
		}
	}
}

// Degraded reports how many records were skipped on load (corrupt, or a planted/mismatched id). A
// non-zero count means a read over this registry is INCOMPLETE - a scripted gate should treat it as
// such (see `--strict`), rather than trusting a partial answer.
func (r *Registry) Degraded() int { return r.degraded }

// checkRecord is every per-record check apply runs before it indexes a record, with the reason a record
// is skipped ("" when it is indexed). A record it skips is never in Records, and Position.Held counts
// exactly the records it passes (heldKeys): a key counted but never delivered could cancel a lost
// record in a consumer's copy (kton-review 30.11.).
func checkRecord(rec Record) (f *core.Foton, reason string) {
	f, derivedID, perr := parseEnv(rec.Envelope)
	if rec.FotonID != "" {
		if perr != nil || f == nil {
			return nil, fmt.Sprintf("skipping record claiming id %s: its envelope is not a parseable foton", rec.FotonID)
		}
		if derivedID != rec.FotonID {
			return nil, fmt.Sprintf("skipping planted record: claims id %s but its envelope derives %s", rec.FotonID, derivedID)
		}
		// The rest of what Add enforces, applied HERE too. The read path re-derived the id
		// and stopped, so a record that Add refuses was fully indexed if it arrived by any other
		// route - and both packages document git merge as a supported federation transport, which
		// bypasses Add entirely. Every ingest-gate finding was therefore re-openable through a path
		// the design endorses: a forged protocol.ref made `show` print `command: EVIL` and
		// `records --json` re-serve it to peers.
		//
		// Skipped and counted, not fatal: one planted file must not disable reads over every good
		// record (the corrupt-poisons-read lesson), and `--strict` already refuses to answer over a
		// degraded read for callers who need the loud form.
		if !rec.Envelope.HasSignature() {
			return nil, fmt.Sprintf("skipping record %s: it carries no signature (SPEC §8; Add refuses these at ingest)", rec.FotonID)
		}
		if err := f.CheckProtocolRef(); err != nil {
			return nil, fmt.Sprintf("skipping record %s: %v", rec.FotonID, err)
		}
		// Structure, on the read path too - same rule, same definition. Skipped and counted rather
		// than fatal: one planted file must not disable reads over every good record, and --strict
		// already refuses to answer over a degraded read.
		if err := f.ValidateStructure(); err != nil {
			return nil, fmt.Sprintf("skipping structurally invalid record %s: %v", rec.FotonID, err)
		}
		// Same rule as Add's, on the read path: an unresolvable action key is structural, and both
		// packages document a git merge as a supported federation transport, which bypasses Add
		// entirely. Skipped and counted rather than fatal - one planted file must not disable reads
		// over every good record, and --strict already refuses to answer over a degraded read.
		if _, err := f.ActionKey(); err != nil {
			return nil, fmt.Sprintf("skipping structurally invalid record %s: %v", rec.FotonID, err)
		}
	} else {
		// A record without a foton id is filed under its payload hash. The read path took any JSON here,
		// so a stray object file ({"note":"..."}) was indexed as an empty record under sha256("") and
		// served by Records to every peer (found with the Held alignment, kton-review 30.11.). It must
		// at least LOOK like a record: a signature entry and a payload. A malformed signature is still
		// indexed on purpose - Unsigned() counts it and --strict refuses over it.
		if len(rec.Envelope.Signatures) == 0 {
			return nil, "skipping object file without a foton id and without any signature: not a record"
		}
		if pb, err := rec.Envelope.PayloadBytes(); err != nil || len(pb) == 0 {
			return nil, "skipping object file without a foton id whose payload is empty or undecodable: not a record"
		}
	}
	return f, ""
}

// apply indexes a record already assigned a seq (used during replay).
func (r *Registry) apply(rec Record) {
	// SECURITY: never trust the on-disk fotonId (or the filename) - RE-DERIVE the identity from the
	// envelope. Otherwise a planted file whose stored fotonId equals a target's, but whose envelope is a
	// different (or unsigned) foton, would be indexed under the target's id and silently SHADOW the real
	// record in byOutput/byInput (a `producer` query then answers "(none)"). This is the same check
	// `Add` runs at ingest, just missing on the read path. A foton whose envelope does not hash to its
	// claimed id is skipped and named, reusing the corrupt-record path. (Non-foton records have an empty
	// FotonID and a payload-hash recordKey, which is already self-derived.)
	f, reason := checkRecord(rec)
	if reason != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", reason)
		r.degraded++
		return
	}
	key, _ := recordKey(rec.Envelope, rec.FotonID)
	if i, ok := r.keyIdx[key]; ok {
		// The identity is already present. A same-id TWIN (same covered payload, different signatures - two
		// independent producers, or a corrupt copy planted first) does NOT let first-seen win: UNION the two
		// envelopes' well-formed signatures into one record (red-team round 10, RED-2). The result is
		// order-independent FOR IDENTICAL BYTES - a later mirror of a good source heals a corrupt twin
		// and a second genuine producer's signature is retained, so `producer`/`reproductions` see
		// every signer. `verify` still adjudicates each signature cryptographically.
		//
		// It is NOT order-independent when two records share an id but carry different payloads
		// (different `uri`, say - carried, not covered). unionSignatures refuses those, so which
		// carried variant is stored depends on ingest order. That is a known limitation, stated
		// rather than papered over: the alternative was attaching a signature to bytes its owner
		// never signed, which is what this used to do (#93).
		old := r.records[i].Envelope
		if merged, changed := unionSignatures(old, rec.Envelope); changed {
			r.records[i].Envelope = merged
			if rec.Seq > r.records[i].Seq {
				r.records[i].Seq = rec.Seq // the stored bytes changed: it is newer than it was
				if rec.Seq > r.maxSeq {
					r.maxSeq = rec.Seq
				}
			}
			if rec.FotonID != "" {
				r.fotonByID[rec.FotonID] = r.records[i]
				if f != nil {
					r.foton[rec.FotonID] = f // same covered id -> inputs/outputs/edges unchanged
				}
			}
		}
		return
	}
	r.keyIdx[key] = len(r.records)
	r.seen[key] = true
	r.records = append(r.records, rec)
	if rec.Seq > r.maxSeq {
		r.maxSeq = rec.Seq
	}
	if rec.FotonID == "" {
		// Not a foton. plankton records only reproducible results; attestations belong in
		// nekton. Older/foreign non-foton records are tolerated on replay but never indexed.
		return
	}
	// f was validated at the top: this record's envelope hashes to rec.FotonID.
	r.fotonByID[rec.FotonID] = rec
	r.foton[rec.FotonID] = f
	for _, o := range f.Outputs {
		r.byOutput[o.Hash] = append(r.byOutput[o.Hash], rec.FotonID)
	}
	for _, in := range f.Inputs {
		r.byInput[in.Hash] = append(r.byInput[in.Hash], rec.FotonID)
	}
	if ak, err := f.ActionKey(); err == nil {
		r.byAction[ak] = append(r.byAction[ak], rec.FotonID)
	}
}

// Add ingests a signed envelope, assigning it a local seq, persisting and indexing it.
// Idempotent: a record already present (by content) returns isNew=false.
// CheckAdmissible runs every CONTEXT-FREE gate Add runs, and nothing else - no store lookup, no
// duplicate detection, no write. It exists so `plankton verify` can answer "would `add` take this?"
// by asking the admission rules themselves rather than keeping a second, shorter list of them.
//
// `verify` used to keep that second list: it checked canonical JSON and the §6.2 protocol binding,
// and for a non-foton predicate returned success immediately. So a genuinely signed in-toto
// Statement that is not a foton, and a foton whose action key is ambiguous, both printed
//
//	structure:       VALID - the record is one this store would accept
//
// while `Add` refused them with ErrNotFoton and a structural error. Anyone who verified a file and
// did not then add it believed it was good.
//
// Two lists of admission rules are two opinions about admission, which is the same reasoning that
// put the §5.1/§6.1/§6.3 rules in core.Foton.ValidateStructure beside the type they validate. The
// signature is deliberately NOT checked here: authenticity is `verify`'s own business, and ingest
// only requires that a signature be PRESENT (SPEC §8).
func CheckAdmissible(env core.Envelope) error {
	if !env.HasSignature() {
		return fmt.Errorf("foton has no signature (SPEC §8: ingest admits only signed records; use `plankton verify` to check authenticity)")
	}
	f, fotonID, err := parseEnv(env)
	if err != nil {
		return err
	}
	if fotonID == "" {
		return ErrNotFoton
	}
	// Enforce the §6.2 binding at the trust boundary: a carried descriptor MUST hash to protocol.ref.
	// Without this a forged/stale ref decouples the action key from the real protocol and poisons the
	// reuse cache (cold-session finding).
	if err := f.CheckProtocolRef(); err != nil {
		return err
	}
	// The same context-free structure authoring enforces (§5.1 hash grammar, §6.1 relative paths,
	// §6.3 unambiguous slots). Ingest used to check only the protocol binding and the action key, so
	// a foton with input digest `sha256:not-a-digest` or path `/outside.csv` - signed elsewhere and
	// arriving by mirror or by a git merge, which this package documents as a supported transport -
	// was accepted and indexed, and lineage then exposed references that resolve to nothing.
	if err := f.ValidateStructure(); err != nil {
		return fmt.Errorf("foton is structurally invalid: %w", err)
	}
	// A foton whose §6.3 ACTION KEY cannot be computed is structurally ambiguous - two inputs at one
	// relative path with different hashes, so the {path -> hash} map could hold only one and an input
	// would silently vanish from the computation's identity. Such a record used to be accepted and
	// indexed EVERYWHERE EXCEPT byAction: the action-key error was swallowed on the way in, leaving
	// the record fully queryable while missing from the reuse index, with nobody told. A
	// structural violation is refused here instead of becoming an invisible gap.
	if _, err := f.ActionKey(); err != nil {
		return fmt.Errorf("foton is structurally invalid: %w", err)
	}
	return nil
}

func (r *Registry) Add(env core.Envelope) (id string, isNew bool, err error) {
	// Ingest admits only SIGNED records (SPEC §8 / §15): ingest does not VERIFY the signature
	// (that is `plankton verify`), but a record carrying no signature at all is structurally
	// invalid and is rejected - matching nekton, so the shared trust layer behaves the same on
	// both kernels (cold-session finding: plankton used to admit unsigned fotons).
	//
	// Every context-free gate lives in CheckAdmissible, which `plankton verify` calls too - so the
	// two can no longer disagree about what this store accepts.
	if err := CheckAdmissible(env); err != nil {
		return "", false, err
	}
	_, fotonID, err := parseEnv(env)
	if err != nil {
		return "", false, err
	}
	key, err := recordKey(env, fotonID)
	if err != nil {
		return "", false, err
	}
	if r.seen[key] {
		// A record with this identity is already stored. A same-payload / different-signature TWIN is
		// MERGED: persist the UNION of the two envelopes' well-formed signatures on disk (both producers
		// survive, order-independent - red-team round 10, RED-2), then let apply() union it in memory.
		// Subsumes the old heal-a-corrupt-twin case (union keeps only well-formed signatures).
		if i, ok := r.keyIdx[key]; ok {
			merged, err := r.persistRecord(key, fotonID, env)
			if err != nil {
				return "", false, fmt.Errorf("%w: %v", ErrPersist, err)
			}
			// The stored bytes changed, so this is a new stored thing and takes a NEW position.
			// A plankton store keeps one file per record and fotons are an unordered set of
			// content-addressed facts - there is no order here to preserve, which is why the record
			// simply moves up rather than (as in nekton) leaving its old entry in place. Without
			// this, a co-signature was invisible to every peer past the record's cursor.
			seq := r.records[i].Seq
			ek := core.EnvelopeKey(merged)
			if ek != core.EnvelopeKey(r.records[i].Envelope) {
				seqs, serr := r.resolveSeqs([]string{ek}, true)
				if serr != nil {
					return "", false, fmt.Errorf("%w: %v", ErrPersist, serr)
				}
				seq = seqs[ek]
			}
			r.apply(Record{Seq: seq, FotonID: fotonID, Envelope: merged})
		}
		return fotonID, false, nil
	}
	merged, err := r.persistRecord(key, fotonID, env)
	if err != nil {
		return "", false, fmt.Errorf("%w: %v", ErrPersist, err)
	}
	ek := core.EnvelopeKey(merged)
	seqs, serr := r.resolveSeqs([]string{ek}, true)
	if serr != nil {
		return "", false, fmt.Errorf("%w: %v", ErrPersist, serr)
	}
	rec := Record{Seq: seqs[ek], FotonID: fotonID, Envelope: merged}
	r.apply(rec)
	return fotonID, true, nil
}

// objectFile is the on-disk form of a record: NO local seq (that is derived on load), so the
// same logical record is byte-identical on every peer - the property that makes a git merge
// of two registries conflict-free.
type objectFile struct {
	FotonID  string        `json:"fotonId,omitempty"`
	Envelope core.Envelope `json:"envelope"`
}

// objectPath maps a record key ("sha256:<hex>") to objects/<algo>/<hex>.json - colon-free
// (Windows-safe) and git-object-like.
func objectPath(objectsDir, recordKey string) string {
	algo, h := "sha256", recordKey
	if i := strings.IndexByte(recordKey, ':'); i >= 0 {
		algo, h = recordKey[:i], recordKey[i+1:]
	}
	return filepath.Join(objectsDir, algo, h+".json")
}

// atomicWrite writes b to path via a temp file + rename, so a concurrent reader (or a crash mid-write)
// never sees a torn/partial object file - rename is atomic on POSIX, and the temp is in the same dir so
// the rename stays on one filesystem. Replaces a bare os.WriteFile, which a second writer could
// interleave into a corrupt file (cold-session concurrency finding).
func atomicWrite(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op once renamed
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (r *Registry) writeObject(recordKey string, rec Record) error {
	p := objectPath(r.objectsDir, recordKey)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(objectFile{FotonID: rec.FotonID, Envelope: rec.Envelope}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(p, b)
}

// Records returns records with seq > since, in append order (the sync feed, spec §12).
func (r *Registry) Records(since int) []Record {
	var out []Record
	for _, rec := range r.records {
		if rec.Seq > since {
			out = append(out, rec)
		}
	}
	// SORTED BY SEQ, because that is what §12 answers: "records with a local sequence above `since`,
	// in append order". r.records is whatever order the store was walked in - after a reopen that is
	// object-filename order, which has nothing to do with when anything was appended, and a
	// co-signature can renumber a record in place. A consumer that checkpoints incrementally reads
	// this batch in order and keeps the last seq it saw; handed a descending batch it either
	// mis-checkpoints or has to re-sort a promise it was already given.
	//
	// A copy, so the store's own slice is never reordered underneath a concurrent reader.
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

// MaxSeq is the current local cursor.
func (r *Registry) MaxSeq() int { return r.maxSeq }

// Epoch identifies the numbering a cursor belongs to. A peer whose stored epoch differs from the one
// in an answer MUST discard its cursor and resync from zero: the positions it holds were issued by a
// numbering that no longer exists, and it would otherwise sit silently above everything it is
// offered and receive nothing, forever. See core.SeqMap.
func (r *Registry) Epoch() string { return r.epoch }

// Producer returns foton ids whose output is hash (the lineage join, spec §11).
func (r *Registry) Producer(hash string) []string { return r.byOutput[hash] }

// Uses returns foton ids that consume hash (discovery / alternative scenarios, spec §11).
func (r *Registry) Uses(hash string) []string { return r.byInput[hash] }

// Reuse returns foton ids matching an action key (cache hit, spec §11.3/§11).
func (r *Registry) Reuse(actionKey string) []string { return r.byAction[actionKey] }

// Foton returns the indexed foton for an id.
func (r *Registry) Foton(id string) (*core.Foton, bool) {
	f, ok := r.foton[id]
	return f, ok
}

// Envelope returns the stored envelope for a foton id.
func (r *Registry) Envelope(id string) (core.Envelope, bool) {
	rec, ok := r.fotonByID[id]
	return rec.Envelope, ok
}

// NormalizedOutput returns the output of a foton that consumes `hash` via the normalizer POTENTIAL
// `potential` - i.e. the canonical form THAT normalizer produced from `hash`. Empty if none. The
// potential is identified by its protocol ref (its content-address, the same for every realization
// of one normalizer); for convenience `potential` may also be a normalizer foton id, resolved to its
// ref. This is what makes L1 reproduction-identity a pure graph/hash query: two raw outputs are
// L1-equivalent when the SAME potential normalizes both to a shared hash. Matching the potential
// (not merely the protocol KIND) is required by SPEC §9 - two different normalizers of the same kind
// are different comparisons and must not both satisfy one L1 assertion (cold-session over-claim).
//
// Both sides of the comparison are in one spelling: the query and each application's effective ref
// go through canonRef. Only the query used to, so a v0 normalizer without a descriptor whose ref was
// upper case or bare (v0 admits it) matched no query at all, while a padded or bare query matched.
func (r *Registry) NormalizedOutput(hash, potential string) string {
	hash, potential = canonRef(hash), canonRef(potential)
	want := potential
	if f, ok := r.foton[potential]; ok { // a foton id -> resolve to its potential ref
		// A potential that is itself marked conditional names a normalization that need not give the
		// same bytes twice. Its applications may carry no mark (a v0 tool cannot), but the potential
		// does, so the kernel can tell and MUST NOT follow it (SPEC §9).
		if f.Conditional() {
			return ""
		}
		if ref, err := f.Protocol.EffectiveRef(); err == nil {
			want = canonRef(ref)
		}
	} else if r.ConditionalPotential(want) {
		// Named by its ref - the potential's primary name - the potential is the same, and so is its mark.
		return ""
	}
	for _, id := range r.byInput[hash] {
		f := r.foton[id]
		// A conditional normalization is no normalization: its re-run need not give the same bytes,
		// so it cannot be L0-qualified, and an L1 match through it would rest on what a database or
		// the network said once (SPEC §9).
		if f == nil || len(f.Outputs) == 0 || f.Conditional() {
			continue
		}
		if ref, err := f.Protocol.EffectiveRef(); err == nil && canonRef(ref) == want {
			return f.Outputs[0].Hash
		}
	}
	return ""
}

// ConditionalPotential reports whether ref names a potential that is recorded only as conditional: some
// potential (a foton with an unbound slot, SPEC §6.4) with that effective ref carries conditions, and
// none without them is recorded. A normalizer is named by its ref as often as by a foton id, and the
// ref does not cover the conditions (they are not part of the descriptor), so the mark has to be looked
// up on the potentials that share it (SPEC §9).
func (r *Registry) ConditionalPotential(ref string) bool {
	ref = canonRef(ref)
	conditional := false
	for _, f := range r.foton {
		if !isPotential(f) {
			continue
		}
		if er, err := f.Protocol.EffectiveRef(); err != nil || canonRef(er) != ref {
			continue
		}
		if !f.Conditional() {
			return false
		}
		conditional = true
	}
	return conditional
}

func isPotential(f *core.Foton) bool {
	for _, x := range append(append([]core.FileRef{}, f.Inputs...), f.Outputs...) {
		if x.Hash == "" {
			return true
		}
	}
	return false
}

// canonRef is s in canonical content-hash form when it is one (SPEC §5.1), else s unchanged: a
// potential may also be named by something that is not a hash, which then simply matches nothing.
func canonRef(s string) string {
	if n, ok := core.NormalizeContentHash(s); ok {
		return n
	}
	return s
}

// ConditionalIn returns the conditional fotons among ids, in order. Every face that makes a
// reproducibility statement over a lineage shows them: downstream fotons are ordinary (their inputs
// are pinned by hash), but what they rest on was reproducible only under conditions (SPEC §11).
func (r *Registry) ConditionalIn(ids []string) []string {
	var out []string
	for _, id := range ids {
		if f, ok := r.foton[id]; ok && f.Conditional() {
			out = append(out, id)
		}
	}
	return out
}

// HasUnconditionalProducer reports whether some foton that is not conditional produced hash.
func (r *Registry) HasUnconditionalProducer(hash string) bool {
	for _, id := range r.byOutput[hash] {
		if f, ok := r.foton[id]; ok && !f.Conditional() {
			return true
		}
	}
	return false
}

// Lineage walks producers of hash backwards, returning visited foton ids (spec §11).
func (r *Registry) Lineage(hash string) []string {
	var order []string
	seen := map[string]bool{}
	var walk func(h string)
	walk = func(h string) {
		for _, id := range r.byOutput[h] {
			if seen[id] {
				continue
			}
			seen[id] = true
			order = append(order, id)
			if f, ok := r.foton[id]; ok {
				for _, in := range f.Inputs {
					walk(in.Hash)
				}
			}
		}
	}
	walk(hash)
	return order
}

// PeerCursor returns the last remote seq pulled from a peer (0 if never).
func (r *Registry) PeerCursor(url string) int { return r.peers[url] }

// SetPeerCursor records the last remote seq pulled from a peer and persists it.
func (r *Registry) SetPeerCursor(url string, seq int) error {
	r.peers[url] = seq
	// peers.json is ONE file every mirror mutates, so two concurrent mirrors would otherwise lose one
	// another's cursor - and a lost cursor is a silently re-fetched or silently skipped range.
	return r.withLock(".peers.lock", func() error {
		on := map[string]int{}
		if b, err := os.ReadFile(r.peersPath); err == nil {
			_ = json.Unmarshal(b, &on)
		}
		for k, v := range r.peers {
			if v > on[k] {
				on[k] = v
			}
		}
		b, err := json.MarshalIndent(on, "", "  ")
		if err != nil {
			return err
		}
		return atomicWrite(r.peersPath, b)
	})
}

// persistRecord is the ONE write path for an object, and the only place a signature union is
// decided. It takes a per-object lock, RE-READS what is on disk, unions against THAT, and writes.
//
// Re-reading under the lock is the whole point. The union used to merge against this process's
// in-memory copy, so two processes co-signing one record each merged their own signature into a
// stale view and the second atomic rename discarded the first's. Atomic rename makes each write
// indivisible; it does nothing for a read-modify-write spanning two of them
// (`concurrency-races`, red-team, VULNERABLE on every run until now).
//
// The lock is per object file, not store-wide: two writers only contend when they touch the same
// record, and a bulk ingest of distinct records has no conflict to serialize.
// resolveSeqs returns the durable federation position of every record key, issuing one to any key
// that does not have one yet (SPEC §12; see core.SeqMap for why the numbering lives beside the
// records rather than inside them - the on-disk record must stay byte-identical across peers or a
// git merge of two registries stops being conflict-free). persist=false is the read-only source
// path: it numbers in memory and writes nothing, because a read MUST NOT mutate what it reads.
func (r *Registry) resolveSeqs(keys []string, persist bool) (map[string]int, error) {
	p := filepath.Join(r.dir, seqFileName)
	m := core.ReadSeqMap(p)
	r.epoch = m.Epoch
	need := false
	for _, k := range keys {
		if _, ok := m.Seq[k]; !ok && k != "" {
			need = true
			break
		}
	}
	if !need || !persist {
		m.Assign(keys) // in-memory only: nothing new to record, or a read-only source
		return m.Seq, nil
	}
	var out map[string]int
	err := r.withLock(".seq.lock", func() error {
		m := core.ReadSeqMap(p) // re-read under the lock: another process may have issued positions
		r.epoch = m.Epoch
		if m.Assign(keys) {
			if err := core.WriteSeqMap(p, m); err != nil {
				return err
			}
		}
		out = m.Seq
		return nil
	})
	return out, err
}

// seqFileName is the store-local federation numbering (SPEC §12). It sits NEXT TO peers.json, not
// inside objects/: it has exactly peers.json's character - local bookkeeping about federation, not
// content - and keeping it out of objects/ means the record tree a git federation ships stays
// records only, with nothing in it that two stores would legitimately disagree about.
const seqFileName = ".seq"

func (r *Registry) persistRecord(key, fotonID string, env core.Envelope) (core.Envelope, error) {
	merged := env
	err := r.withLock(".obj-"+strings.NewReplacer("/", "_", ":", "_").Replace(key)+".lock", func() error {
		p := objectPath(r.objectsDir, key)
		var existing []byte
		if b, rerr := os.ReadFile(p); rerr == nil {
			existing = b
			var of objectFile
			if json.Unmarshal(b, &of) == nil && of.Envelope.Payload != "" {
				// The existing object is preserved only if it IS this record. It used to be merged on
				// the strength of being there: an object whose stored fotonId named this foton while
				// its signed envelope described a DIFFERENT one kept its own envelope (the payloads
				// differ, so unionSignatures keeps the first), `Add` reported new=true err=nil, and
				// `apply` then rejected the retained envelope again - Len()=0, degraded 1 -> 2. A
				// successful repair that repaired nothing, and re-ingesting the authentic foton could
				// never fix it.
				//
				// Identity, not bytes, is the test - and that is what keeps the legitimate case
				// working. A co-signed TWIN has the same COVERED projection and therefore the same
				// foton id while its payload bytes may differ (`uri` is carried, §6.1), so it still
				// merges. What cannot merge is an envelope that is not this foton at all.
				//
				// A stored object that no longer parses is in the same position: its signatures
				// stand over bytes we cannot identify, so they are not evidence about this record.
				// IDENTITY was not enough. An envelope can derive the right foton id and still be
				// one this store would never admit - the reported case is a signature ARRAY whose
				// single entry has an empty `sig`. `HasSignature` correctly calls that unsigned, but
				// the union's `len(m.Signatures) > 0` counted the entry, so the stored envelope won
				// (payloads differ, union keeps the first) and re-ingesting the authentic foton left:
				//
				//     Add(A): new=true err=<nil>     Len()=0 before, after, and after a reopen
				//
				// which is precisely the repair #145 exists to make possible, defeated.
				//
				// CheckAdmissible is the gate `Add` itself runs - extracted two changes earlier so
				// `verify` could stop keeping a shorter copy of it - and not using it here was the
				// same omission in a third place. A stored object is preserved only if this store
				// would accept it as a record in its own right.
				if _, storedID, perr := parseEnv(of.Envelope); perr == nil && storedID == fotonID &&
					CheckAdmissible(of.Envelope) == nil {
					if m, _ := unionSignatures(of.Envelope, merged); len(m.Signatures) > 0 {
						merged = m
					}
				}
				// else: the incoming envelope REPLACES it. Nothing is lost that belonged here - the
				// object was already refused by the read path and counted as degraded.
			}
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		b, err := json.MarshalIndent(objectFile{FotonID: fotonID, Envelope: merged}, "", "  ")
		if err != nil {
			return err
		}
		// Re-adding a record that is already stored, byte for byte, writes nothing. A rewrite of the
		// same bytes still moved the file's modification time, so an index following the store's
		// position (#233) saw "changed" on every cycle of a puller that re-adds its whole set.
		if bytes.Equal(existing, b) {
			return nil
		}
		return atomicWrite(p, b)
	})
	return merged, err
}

// Len reports the number of indexed fotons.
func (r *Registry) Len() int { return len(r.foton) }

// FotonIDs returns every indexed foton id, sorted (deterministic output for RDF/JSON export).
func (r *Registry) FotonIDs() []string {
	ids := make([]string, 0, len(r.foton))
	for id := range r.foton {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// ParseFotonEnvelope decodes a signed foton envelope as ingest does - canonical payload, canonical v1
// form - and returns the foton and its id. f is nil for an envelope that is not a foton. The signature
// is not checked.
func ParseFotonEnvelope(env core.Envelope) (f *core.Foton, id string, err error) {
	return parseEnv(env)
}

// HeldKey is the key a record contributes to core.Position.Held (#260): the foton id, or for a record
// that has none, the hash of its payload - the name its object file has on disk.
func HeldKey(rec Record) string {
	k, _ := recordKey(rec.Envelope, rec.FotonID)
	return k
}

// --- helpers ---

func parseEnv(env core.Envelope) (*core.Foton, string, error) {
	// CLASS BOUNDARY: the whole payload MUST be valid canonical JSON. FotonID only re-canonicalizes the
	// COVERED projection (inputs/outputs/protocol), so a duplicate key or a >2^53 integer elsewhere in
	// the payload would pass the id check yet mean different things to a first-wins reader. Reject the
	// raw payload here so ingest and read both refuse it (cold-session canonicalization sibling path).
	if pb, err := env.PayloadBytes(); err != nil {
		return nil, "", err
	} else if _, err := core.CanonJSON(pb); err != nil {
		return nil, "", fmt.Errorf("foton payload is not valid canonical JSON: %w", err)
	}
	st, err := env.Statement()
	if err != nil {
		return nil, "", err
	}
	if !core.IsFotonPredicate(st.PredicateType) {
		return nil, "", nil
	}
	// foton/v1 is admitted only in its canonical form (SPEC §6.6.1): a v1 payload that varies what
	// v1 fixes would split one record into byte-different twins again, which is what v1 exists to end.
	if err := st.CheckCanonicalForm(); err != nil {
		return nil, "", err
	}
	f, err := st.ToFoton()
	if err != nil {
		return nil, "", err
	}
	if f.Statement == "v1" {
		pb, _ := env.PayloadBytes() // decoded above
		if err := core.CheckV1Payload(pb, f); err != nil {
			return nil, "", err
		}
	}
	id, err := f.FotonID()
	if err != nil {
		return nil, "", err
	}
	return f, id, nil
}

// recordKey is the idempotency key: foton id for fotons, else the payload content hash.
func recordKey(env core.Envelope, fotonID string) (string, error) {
	if fotonID != "" {
		return fotonID, nil
	}
	pb, err := env.PayloadBytes()
	if err != nil {
		return "", err
	}
	return core.HashBytes(pb), nil
}

// envSigOf returns the first signature's bytes (base64) - the field that distinguishes two twins that
// share a payload (hence a recordKey). Empty when unsigned.
func envSigOf(env core.Envelope) string {
	if len(env.Signatures) == 0 {
		return ""
	}
	return env.Signatures[0].Sig
}

// sigWellFormed reports whether the envelope carries a structurally valid Ed25519 signature - a
// non-empty keyid and a signature that base64-decodes to exactly ed25519.SignatureSize bytes. This is
// the only "validity" the kernel can judge WITHOUT the signer's pubkey; it distinguishes a corrupt or
// truncated signature from an intact one, but not an intact-but-wrong one (that needs `verify`).
func sigWellFormed(env core.Envelope) bool {
	if len(env.Signatures) == 0 || env.Signatures[0].KeyID == "" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	return err == nil && len(sig) == ed25519.SignatureSize
}

// sigEntryWellFormed is the per-signature form of sigWellFormed (a non-empty keyid + a signature that
// base64-decodes to ed25519.SignatureSize bytes), so unionSignatures admits only intact signatures.
func sigEntryWellFormed(keyid, sig string) bool {
	if keyid == "" {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(sig)
	return err == nil && len(b) == ed25519.SignatureSize
}

// unionSignatures merges two twins that share a foton id (a covered-payload hash) but differ in
// signatures into ONE envelope carrying the UNION of their well-formed signatures. A DSSE envelope may
// legitimately hold several signatures over the same PAE (multi-party sign-off, SPEC §8), and the foton
// id covers only the covered projection - so two independent PRODUCERS of an identical computation are
// ONE foton with TWO signatures, not two rival records where ingest/source order decides which signer
// survives (red-team round 10, RED-2). The union is deterministic (dedup by keyid+sig, sorted), hence
// order-independent for identical bytes (SPEC §12 conflict-free union; differing payloads are refused
// above and are order-DEPENDENT in which variant is kept), and it subsumes prefer-valid-twin: only well-formed
// signatures enter the set, so a corrupt twin ingested first is healed by a later good one. Returns the
// merged envelope and whether it differs from `old` (whether a rewrite/reindex is needed).
func unionSignatures(old, incoming core.Envelope) (core.Envelope, bool) {
	// A signature stands over PAE(payloadType, payload). Unioning across DIFFERENT payloads therefore
	// attaches a signature to bytes it never signed - and the identity of a record does not cover
	// everything the payload carries, so two honest producers can collide here: same foton id,
	// different `uri` (carried, not covered, §6.1), different signed bytes.
	//
	// The old code kept the FIRST payload and unioned both signature sets. Demonstrated result: the
	// stored record carried the attacker's locator, the signature list held BOTH keyids, and
	// `plankton verify` with the honest producer's key answered WRONG KEY. The honest producer
	// appeared as an endorser of someone else's payload, and `records --json` republished it.
	//
	// So: never merge across differing bytes. The stored record stays as it is and the caller says
	// so. One of the two carried-field variants wins, which is a real limitation and an honest one -
	// what is NOT acceptable is a keyid attached to bytes its owner did not sign.
	if old.PayloadType != incoming.PayloadType || old.Payload != incoming.Payload {
		return old, false
	}
	type sk struct{ k, s string }
	seen := map[sk]bool{}
	cur := old.Signatures[:0:0]
	add := func(src core.Envelope) {
		for _, s := range src.Signatures {
			if !sigEntryWellFormed(s.KeyID, s.Sig) {
				continue
			}
			key := sk{s.KeyID, s.Sig}
			if seen[key] {
				continue
			}
			seen[key] = true
			cur = append(cur, s)
		}
	}
	add(old)
	add(incoming)
	if len(cur) == 0 {
		return old, false // nothing well-formed to keep; leave the stored record as-is
	}
	sort.Slice(cur, func(i, j int) bool {
		if cur[i].KeyID != cur[j].KeyID {
			return cur[i].KeyID < cur[j].KeyID
		}
		return cur[i].Sig < cur[j].Sig
	})
	changed := len(cur) != len(old.Signatures)
	if !changed {
		for i := range cur {
			if cur[i].KeyID != old.Signatures[i].KeyID || cur[i].Sig != old.Signatures[i].Sig {
				changed = true
				break
			}
		}
	}
	merged := old
	merged.Signatures = cur
	return merged, changed
}

// Unsigned reports how many indexed records lack a well-formed signature. `Add` rejects such records
// at ingest (SPEC §8), but the read path (Open) indexes whatever is on disk without that gate, so a
// record planted directly into objects/ can carry a missing/malformed signature. A --strict caller
// refuses over them. This is a KEYLESS structural check: it catches an absent or corrupt signature,
// NOT an intact-but-wrong one (cryptographic authenticity is `plankton verify` with the signer's key).
func (r *Registry) Unsigned() int {
	n := 0
	for _, rec := range r.records {
		if !sigWellFormed(rec.Envelope) {
			n++
		}
	}
	return n
}

// isRecordFile reports whether p is a canonical object-store record path: objects/<algo>/<hex>.json.
// Only such files are candidate records - a foreign *.json a user dropped under objects/ (a README, a
// config, an export) is NOT a corrupt record and must not count toward the degraded/incomplete tally
// that --strict refuses over (else any stray file false-alarms a strict read).
func isRecordFile(objectsDir, p string) bool {
	rel, err := filepath.Rel(objectsDir, p)
	if err != nil {
		return false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) != 2 { // must be exactly <algo>/<name>.json
		return false
	}
	name := strings.TrimSuffix(parts[1], ".json")
	if name == "" || name == parts[1] {
		return false
	}
	for _, c := range name {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false // a record filename is lowercase-hex content hash
		}
	}
	return true
}
