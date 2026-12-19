// Command plankton is the Phase 0 reference CLI for the plankton kernel:
// verify DSSE attestations, ingest fotons, and query the metadata graph by hash.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kton.dev/plankton/blobstore"
	"kton.dev/plankton/core"
	"kton.dev/plankton/keys"
	"kton.dev/plankton/registry"
)

const usage = `plankton - content-addressed lineage substrate (reference)

usage:
  plankton keygen <name> [--encrypt] [--seed <64-hex>] [--force]  generate a signing identity (<name>.key/.pub)
      An existing key file is NEVER overwritten: replacing an identity destroys the only copy of
      its private seed. --force moves the old file to <name>.key.old rather than deleting it.
      An identical --seed is a no-op, so a reproducible snapshot can re-run.
      --seed <64-hex>                                 derive it from a seed, not the entropy pool, so a corpus or
                                                      snapshot rebuilds to the same record ids (fixtures only:
                                                      the key is only as strong as its seed)
      --encrypt          write <name>.key in the OpenSSH form, encrypted with a passphrase from
                         $KTON_KEY_PASSPHRASE or asked twice on the terminal. Same seed, same keyid.
      Every --sign reads either form, and keys made by ssh-keygen -t ed25519; an encrypted key's
      passphrase comes from $KTON_KEY_PASSPHRASE or the terminal, never from an argument.
  plankton pubkey <key.key|hex>                       print the public key hex (what verify/--trust-keys read)
  plankton keyid <key.pub|key.key|hex>                print the keyid shown in signatures (map key -> identity)
  plankton author --in F ... --out F ... --cmd "…" [--located PATH=URL] [--sign key.key] [-o out] [--add]
        author + sign a foton over EXISTING files (hashes them + RECORDS --cmd as a label; never runs it).
        --in EVERY input, INCLUDING the script/code that produced the output — not just the data files.
        --located PATH=URL records where a file's bytes live (file:///abs, https://…) for any --in/--out path,
          so a viewer can fetch + re-hash it. CARRIED: it does NOT change the foton id (add locators freely).
          --located-auto defaults a file://<abs> locator for every --in/--out (skip the per-path repetition).
        --identified PATH=<scheme>:<value> (foton/v1) names a file by a persistent identity - a DOI, a
          Software Heritage id, an entity and version in a versioned store - beside or instead of a URL.
          CARRIED like --located: it travels in the signed locator material, never in the record.
        --print-id prints ONLY the bare foton id on stdout (human lines to stderr): ID=$(plankton author … --print-id).
        The foton id is the hash of the DESCRIPTOR (in/out names+hashes + --cmd), NOT the signature — so a
          byte-identical descriptor yields the SAME foton id: a second producer of an identical run is the SAME
          foton, and its signature is UNIONED onto the record (both signers survive, order-independent). Count
          independent producers with 'plankton reproductions --trust-keys' (verified), or attest a reproduction
          with a nekton 'reproduces' claim — do NOT tweak --cmd to force a new id.
        --add ingests it directly (one step, no file); --registry D picks the store.
        It writes foton/v1, the one form written (foton/v0 records are read and verified, never written).
        --condition KIND[=REF] (repeatable) marks a step that read what no input pins - a
          database, the network, the clock - as a CONDITIONAL foton: its own action key, never counted as a
          reproduction, never a spectrum fulfilment (SPEC §6.2). If you can hash it, make it an --in instead.
  plankton author <spec.json> <key.hex> <out.dsse>    author + sign a foton from a spec file
  plankton verify <envelope.dsse.json|sha256:id> <pubkey.pub|hex>  verify a DSSE signature AND the
                                                      structure ingest requires (envelope FILE or a
                                                      registry id; pubkey: a .pub file or the hex)
                                                      exit 0 genuine+storable, 1 tampered, 2 wrong
                                                      key, 3 genuine but ingest would refuse it
  plankton records [--json] [--since N]                every record WITH its signed envelope: the
                                                      SPEC §12 sync(since) answer, over stdout
  plankton position [--registry D] [--json]           did anything change? epoch, maxSeq and a fingerprint
                                                      of objects/, read WITHOUT opening the store (#233)
  plankton attach <sha256:id> --scheme S --file F [--media M]  bind external evidence to a foton
                                                      (SPEC §8.1). Stored, NEVER evaluated.
  plankton material <sha256:id> [--json]              what evidence is attached to a foton
  plankton add <envelope.dsse.json>... [--print-id] [--registry D]    ingest a signed foton into the registry (D or PLANKTON_DIR)
  plankton show <foton.dsse.json|sha256:id> [--json]  print a foton: command, environment, inputs, outputs
      --trust-keys D     also list what each trusted producer said beside the record: the concrete
                         environment it ran in (kton-env/v1) and where its copies live (kton-locator/v1)
      --json on show/producer/uses/lineage/reproductions: the machine form. A record's id is a
      NAMED field there, so a consumer never has to assume it is the first hash on a line.
  plankton producer [--source D] [--json] <sha256:…>  who produced this file (who OUTPUT it; lineage join)
  plankton reproductions [--trust-keys D] [--json] <sha256:h>  ↻N: distinct VERIFIED independent signers that produced these
                                                      bytes. WITHOUT --trust-keys the count is self-declared and
                                                      FORGEABLE (a relabeled keyid inflates it); over PLANKTON_DIR
                                                      only - the federated ↻N is the aggregator's.
  plankton uses [--source D] [--json] <sha256:…>      what CONSUMED this file (downstream; the shared-input join)
  plankton reuse <foton.statement.json> [--json]               action key + cache-hit check
  plankton lineage [--source D] [--json] <sha256:…>   walk producers backwards (union of --source registries, no copy;
                                                      a missing --source is an error, not a silently-dropped source)
        [--sources-file F] a newline-delimited list of sources (escapes ARG_MAX; empty list is an error, not a fallback);
        [--strict] refuse (exit non-zero) if the read is incomplete (any record skipped) OR any record is unsigned;
                   --strict is COMPLETENESS + signature-PRESENCE, not authenticity - use 'plankton verify' for that
  plankton reproduces <ref-out-hash> <cand-out-hash> [--via <potential>] [--json]
                                                      do two OUTPUTS reproduce? args are OUTPUT content hashes
                                                      ('plankton hash out.csv'), NOT foton ids. --via normalises
                                                      before compare. exit 0 = L0/L1 match, 1 = none
  plankton spectrum define --id <id> [--member n=sha256:..] [--normaliser P] [-o file|-]
                                                      writes the spectrum to <id>.spectrum.json (or stdout with -o - ;
                                                      the status line goes to stderr, so a > redirect never eats it)
  plankton spectrum show  <spectrum.json>             a spectrum defines a TOOL: its reference fotons
  plankton spectrum check <spectrum.json> --candidate n=sha256:.. [--json]
                                                      is the spectrum FULFILLED? (reproducible compare, runs nothing).
                                                      exit 0 = all fulfilled, 1 = a candidate FAILED, 2 = INCOMPLETE
                                                      (a member had no candidate). the L0/L1 judgment is a nekton claim on top
  plankton export [--title T] [--trust-keys D] [out]  serialize the horizon graph as JSON (headless query);
                                                      per foton signerVerified: verified | failed | unchecked
  plankton export --rdf [--lineage <id|hash>] [-o o]  project lineage as RDF/Turtle (PROV; joins nekton RDF)
  plankton pin <file>                                 pin a file's bytes into the OPTIONAL blob store
                                                      (PLANKTON_DIR/blobs) - the registry itself
                                                      stores no bytes (SPEC 6.1, 10)
  plankton blob <sha256:...>                          is this content pinned? re-hashes on read, so
                                                      a bit-rotted blob reports CORRUPT, not PINNED.
                                                      exit 0 pinned, 1 absent or corrupt
  plankton hash <file>                                content address a file
  plankton mirror <local-registry-dir>                overlay a peer registry by hash (local, no network)
  plankton man                                        print the embedded manual page (roff)

transparency-log anchoring, locator dereferencing and byte pinning are NOT kernel
operations - the kernel opens no ports and needs no network. Byte pinning is 'plankton pin'
and 'plankton blob' (no address, only a hash); anchoring and dereferencing are kton-cockpit's
'cockpit anchor' and 'cockpit fetch'. Federation over a NETWORK is in
neither: this repository ships no server and, since #101, no client - the transport is a
cockpit's job. What it ships is the answer, on stdout: records --json --since N is the
SPEC §12 sync document verbatim. Local overlay-by-hash (above) stays here: it is a data
operation, not a transport.

env:
  PLANKTON_DIR   registry directory (default ./plankton-data)
`

func main() {
	// Unset the key passphrase before anything else runs, so no process started later inherits it
	// (#277, kton-review K3). /proc/<pid>/environ still shows the start value on Linux.
	keys.TakeEnvPassphrase()
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func dir() string {
	if d := os.Getenv("PLANKTON_DIR"); d != "" {
		return d
	}
	return "./plankton-data"
}

// readEnvelopeOrID accepts a bare/stored envelope FILE, or a "sha256:<id>" that it resolves from the
// registry object store (so `verify sha256:<id>` works without reaching into objects/sha256/ by hand -
// cold-session finding: verify needed a file path, forcing manual layout knowledge).
func readEnvelopeOrID(arg string) (core.Envelope, error) {
	if strings.HasPrefix(arg, "sha256:") {
		p := filepath.Join(dir(), "objects", "sha256", strings.TrimPrefix(arg, "sha256:")+".json")
		env, err := readEnvelope(p)
		if err != nil {
			return core.Envelope{}, fmt.Errorf("no record %s in the registry (%s)", arg, dir())
		}
		return env, nil
	}
	return readEnvelope(arg)
}

func readEnvelope(path string) (core.Envelope, error) {
	var env core.Envelope
	b, err := os.ReadFile(path)
	if err != nil {
		return env, err
	}
	// Accept a bare DSSE envelope OR a stored registry object {fotonId|claimId, envelope}. The
	// format `add` persists into the registry (objects/sha256/*.json) is the wrapper, not the bare
	// envelope; verifying a stored object should just work, not look like a tamper (round-4 +
	// federation finding, hit repeatedly).
	var wrap struct {
		Envelope *core.Envelope `json:"envelope"`
	}
	if json.Unmarshal(b, &wrap) == nil && wrap.Envelope != nil && wrap.Envelope.Payload != "" {
		return *wrap.Envelope, nil
	}
	return env, json.Unmarshal(b, &env)
}

// loadPubArg accepts a public key as EITHER a path to a .pub file OR the hex string itself.
// (Cycle-1 finding: the "<pubkey.hex>" placeholder led users to paste `$(cat key.pub)`, which
// was then read as a filename.) If the argument names a readable file, its contents are used;
// otherwise the argument is treated as the hex directly.
func loadPubArg(s string) (ed25519.PublicKey, error) {
	txt := s
	if b, err := os.ReadFile(s); err == nil {
		txt = string(b)
	}
	return core.ParsePublicKeyHex(strings.TrimSpace(txt))
}

// loadTrustKeys reads every *.pub (raw hex Ed25519) under dir into a slice of public keys - the
// verifier's trusted key set. Attribution in an export is derived by checking which of THESE keys
// actually signed a record (core.VerifiedSignerKeyID), never the record's self-declared keyid, so a
// relabelled attribution is dropped rather than presented as established.
func loadTrustKeys(dir string) ([]ed25519.PublicKey, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var keys []ed25519.PublicKey
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		pub, err := core.ParsePublicKeyHex(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("trust-keys: %s: %w", e.Name(), err)
		}
		keys = append(keys, pub)
	}
	return keys, nil
}

// readSourcesFile reads a newline-delimited list of --source registry directories (blank lines and
// #comments ignored), so a large federation is not capped by ARG_MAX on repeating --source.
func readSourcesFile(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if s := strings.TrimSpace(line); s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, s)
		}
	}
	return out, nil
}

// verifyStructure answers one question - would `add` take this record? - and it answers it by
// ASKING the admission rules, not by keeping a shorter copy of them.
//
// It kept a copy, and the copy was wrong in two ways at once. It returned success immediately for
// any non-foton predicate, and it never computed the action key. So a genuinely signed in-toto
// Statement that is not a foton, and a foton with two inputs at one path carrying different hashes,
// both printed
//
//	structure:       VALID - the record is one this store would accept
//
// while `Add` refused them with ErrNotFoton and a structural error. Anyone who verified a file and
// did not immediately add it believed it was good. Two lists of admission rules are two opinions
// about admission.
//
// The canonical-JSON check stays here and is NOT in the shared gate on purpose: it is about the
// whole payload, where FotonID covers only the projection, so a duplicate key elsewhere passes the
// id check and still means different things to two readers. It is a property of the bytes a
// verifier was handed, which is this command's subject.
func verifyStructure(env core.Envelope) error {
	pb, err := env.PayloadBytes()
	if err != nil {
		return err
	}
	if _, err := core.CanonJSON(pb); err != nil {
		return fmt.Errorf("payload is not valid canonical JSON: %w", err)
	}
	// Every context-free gate Add runs, from Add's own list.
	return registry.CheckAdmissible(env)
}

func run(cmd string, args []string) error {
	switch cmd { // help/version in COMMAND position (not just as a flag) should not be "unknown command"
	case "--help", "-h", "help":
		fmt.Print(usage)
		return nil
	case "--version", "-v", "version":
		fmt.Println("plankton " + core.Version + " (reference)")
		return nil
	}
	for _, a := range args {
		if a == "--help" || a == "-h" {
			fmt.Print(usage)
			return nil
		}
	}
	switch cmd {
	case "man":
		fmt.Print(manPage)
		return nil
	case "keygen":
		return keygen(args)

	case "pubkey":
		// Recover the .pub hex from a private key. Needed because an identity can be written by hand
		// (a bare 32-byte seed is a valid .key), and verify / --trust-keys / the viewer key dirs all
		// read the public half.
		if len(args) != 1 {
			return fmt.Errorf("usage: plankton pubkey <key.key|hex>")
		}
		return pubkey(args[0])

	case "keyid":
		// Map a key file/hex to the short keyid shown as `by=key:<id>` / in signatures - so you can tell
		// WHICH identity signed a record (cold-session finding: no way to resolve key: back to a session).
		if len(args) != 1 {
			return fmt.Errorf("usage: plankton keyid <key.pub|key.key|hex>  (prints the keyid shown in signatures)")
		}
		id, err := keyidOf(args[0])
		if err != nil {
			return err
		}
		fmt.Println(id)
		return nil

	case "records":
		// The §12 sync(since) query, over stdout rather than HTTP (#85).
		return records(args)

	case "position":
		// A cheap "did anything change?" for an index that follows this store (#233): read without
		// opening it. Equal positions mean nothing changed; anything else means open it and apply
		// `records --since`.
		asJSON, reg := false, ""
		for i := 0; i < len(args); i++ {
			switch {
			case args[i] == "--json":
				asJSON = true
			case args[i] == "--registry" && i+1 < len(args):
				i++
				reg = args[i]
			default:
				return fmt.Errorf("usage: plankton position [--registry D] [--json]")
			}
		}
		p, err := registry.ReadPosition(regOrDefault(reg))
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(p)
		}
		fmt.Printf("epoch:   %s\nmaxSeq:  %d\nobjects: %s\n", p.Epoch, p.MaxSeq, p.Objects)
		return nil

	case "attach":
		// SPEC §8.1: bind external evidence to a record by its CONTENT ADDRESS, never by filename.
		return attachMaterial(args)

	case "material":
		return listMaterial(args)

	case "reproductions":
		// Headless ↻N: how many INDEPENDENT signers produced this exact output? A signer counts only if
		// its signature VERIFIES against a trusted key (--trust-keys). The self-declared keyid is NOT in
		// the DSSE PAE, so counting it is FORGEABLE - a relabeled keyid inflates ↻N and mis-attributes a
		// reproduction to a party who never signed (red-team round 10, RED-1). Without --trust-keys the
		// count is self-declared and is loudly flagged as such. (Reproduces CLAIMS are an additional
		// nekton attestation layer - `nekton about <producer-foton>`.)
		var trusted []ed25519.PublicKey
		var rest []string
		asJSON := false
		for i := 0; i < len(args); i++ {
			if args[i] == "--json" {
				asJSON = true
			} else if args[i] == "--trust-keys" {
				if i+1 >= len(args) {
					return fmt.Errorf("--trust-keys expects a directory of *.pub keys")
				}
				i++
				ks, err := loadTrustKeys(args[i])
				if err != nil {
					return err
				}
				trusted = ks
			} else {
				rest = append(rest, args[i])
			}
		}
		if len(rest) != 1 {
			return fmt.Errorf("usage: plankton reproductions [--trust-keys <dir>] [--json] <sha256:output-hash>\n" +
				"  distinct INDEPENDENT producers of these bytes. With --trust-keys only signers whose signature\n" +
				"  VERIFIES are counted (the trustworthy ↻N); without it the count is self-declared and forgeable.\n" +
				"  Counted over PLANKTON_DIR only; the federated ↻N is the aggregator's.")
		}
		h := rest[0]
		if n, ok := core.NormalizeContentHash(h); ok {
			h = n
		}
		r, err := registry.Open(dir())
		if err != nil {
			return err
		}
		// The join lives on the registry, which holds the indexes it walks. This command is the
		// flag parsing over it - the same shape `author` already has over foton.SignWith.
		rep := r.Reproductions(h, trusted)
		if rep.ProducerFotons == 0 {
			// Still emit a parseable answer before the non-zero exit: a consumer must be able to read
			// "zero producers" as a RESULT, not have to infer it from an exit code and empty stdout.
			if asJSON {
				_ = printJSON(map[string]any{"output": h, "distinctSigners": 0, "producerFotons": 0, "producers": []any{}})
			} else {
				fmt.Printf("reproductions: 0 - no foton in %s produced %s\n", dir(), h)
			}
			os.Exit(1)
		}
		infos := rep.Producers
		excluded := rep.ExcludedUntrusted
		kind := "self-declared"
		if len(trusted) > 0 {
			kind = "verified"
		}
		if asJSON {
			ps := make([]map[string]any, 0, len(infos))
			for _, in := range infos {
				// `verified` per record rather than one word for the whole answer: without --trust-keys
				// the count is forgeable, and a machine reader must see that on the record it acts on,
				// not only in a stderr warning it may never read.
				ps = append(ps, map[string]any{"fotonId": in.FotonID, "keyid": in.KeyID, "verified": in.Verified})
			}
			out := map[string]any{
				"output": h, "distinctSigners": rep.DistinctSigners, "producerFotons": rep.ProducerFotons,
				"trust": kind, "producers": ps,
			}
			if excluded > 0 {
				out["excludedUntrusted"] = excluded
			}
			if rep.ExcludedConditional > 0 {
				out["excludedConditional"] = rep.ExcludedConditional
			}
			if len(rep.DependsOnConditional) > 0 {
				out["dependsOnConditional"] = rep.DependsOnConditional
			}
			if err := printJSON(out); err != nil {
				return err
			}
		} else {
			fmt.Printf("reproductions: %d distinct %s signer(s) produced %s  (↻%d; %d producer foton(s))\n",
				rep.DistinctSigners, kind, h, rep.DistinctSigners, rep.ProducerFotons)
			for _, in := range infos {
				fmt.Printf("  %s  by key:%s (%s)\n", in.FotonID, in.KeyID, kind)
			}
		}
		if len(trusted) == 0 {
			fmt.Fprintln(os.Stderr, "warning: this ↻N is over SELF-DECLARED keyids and is FORGEABLE (a relabeled keyid inflates it and mis-attributes); pass --trust-keys <dir> to count only authenticated signers")
		} else if excluded > 0 {
			fmt.Fprintf(os.Stderr, "note: %d producer foton(s) were signed by no trusted key and were EXCLUDED from ↻N\n", excluded)
		}
		if n := len(rep.DependsOnConditional); n > 0 {
			fmt.Fprintf(os.Stderr, "note: the lineage of %s depends on %d conditional foton(s) - these producers reproduce each other only as far as those conditions held (SPEC §11)\n", h, n)
		}
		if rep.ExcludedConditional > 0 {
			fmt.Fprintf(os.Stderr, "note: %d producer foton(s) are CONDITIONAL and were EXCLUDED from ↻N - capturing the same answer from a database or the network is not reproducing a computation (SPEC §9)\n", rep.ExcludedConditional)
		}
		return nil

	case "author":
		// Two forms: the flag form (--in/--out/--cmd, hashes existing files for you) and the
		// original spec-file form (<spec.json> <key.hex> <out.dsse.json>). Neither runs anything.
		if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return authorConvenience(args)
		}
		if len(args) != 3 {
			return fmt.Errorf("usage: plankton author --in F --out F --cmd \"…\" [--sign key.key] [-o out] [--add] [--registry <dir>]\n" +
				"   or: plankton author <spec.json> <key.hex> <out.dsse.json>")
		}
		return author(args[0], args[1], args[2])

	case "export":
		// plankton export [--title T] [out] - serialize the horizon graph as JSON. A headless
		// query projection (spec F5.3, N1); RENDERING (HTML, audio, UI) is a cockpit's job, not
		// the kernel's (charter: the substrate stores and connects, it does not render).
		//   plankton export --rdf [--lineage <fotonId|outputHash>] [-o out]
		// projects the lineage as RDF/Turtle (PROV-O), reusing the nekton nanopub IRIs so the two
		// graphs merge for cross-layer reasoning. --lineage restricts output to one record's subset.
		if len(args) > 0 && args[0] == "--rdf" {
			sel, out := "", "-"
			var trustKeys []ed25519.PublicKey
			for i := 1; i < len(args); i++ {
				switch args[i] {
				case "--lineage":
					if i+1 >= len(args) {
						return fmt.Errorf("--lineage expects a foton id or output hash")
					}
					i++
					sel = args[i]
				case "-o":
					if i+1 >= len(args) {
						return fmt.Errorf("-o expects a path")
					}
					i++
					out = args[i]
				case "--trust-keys":
					// The verifier's trusted public keys (a dir of *.pub). Attribution is then derived from
					// which of THESE keys actually signed each foton, not the self-declared keyid.
					if i+1 >= len(args) {
						return fmt.Errorf("--trust-keys expects a directory of *.pub keys")
					}
					i++
					ks, err := loadTrustKeys(args[i])
					if err != nil {
						return err
					}
					trustKeys = ks
				default:
					return fmt.Errorf("usage: plankton export --rdf [--lineage <fotonId|outputHash>] [--trust-keys <dir>] [-o out]")
				}
			}
			return exportRDF(dir(), sel, out, trustKeys)
		}
		title, out := "plankton horizon", "-"
		var trustKeys []ed25519.PublicKey
		for i := 0; i < len(args); i++ {
			if args[i] == "--title" && i+1 < len(args) {
				i++
				title = args[i]
			} else if args[i] == "--trust-keys" {
				// Per foton: which of THESE keys actually signed (verified / failed); without the flag
				// every foton is "unchecked", never a verdict.
				if i+1 >= len(args) {
					return fmt.Errorf("--trust-keys expects a directory of *.pub keys")
				}
				i++
				ks, err := loadTrustKeys(args[i])
				if err != nil {
					return err
				}
				trustKeys = ks
			} else if strings.HasPrefix(args[i], "-") {
				// Reject an unknown flag instead of routing it (and its value) into [out]:
				// `plankton export --source x.json` used to treat x.json as the output path and
				// silently OVERWRITE it (data loss). Fail loudly.
				return fmt.Errorf("unknown flag %q for export (usage: plankton export [--title T] [--trust-keys D] [out]; RDF form: export --rdf [--lineage id] [-o out])", args[i])
			} else {
				out = args[i]
			}
		}
		return exportJSON(dir(), title, out, trustKeys)

	case "verify":
		if len(args) != 2 {
			return fmt.Errorf("usage: plankton verify <envelope.dsse.json|sha256:id> <pubkey.pub|hex>")
		}
		env, err := readEnvelopeOrID(args[0])
		if err != nil {
			return err
		}
		pub, err := loadPubArg(args[1])
		if err != nil {
			return err
		}
		if st, serr := env.Statement(); serr == nil {
			fmt.Printf("predicateType:   %s\n", st.PredicateType)
		}
		signerKeyid := ""
		if len(env.Signatures) > 0 {
			signerKeyid = env.Signatures[0].KeyID
		}
		suppliedKeyid := keyidHex(pub)
		fmt.Printf("declared keyid:  %s (unauthenticated envelope field)\n", signerKeyid)
		fmt.Printf("your key keyid:  %s\n", suppliedKeyid)
		ok, verr := env.Verify(pub)
		switch {
		case verr != nil:
			// a corrupt envelope (bad base64, no signature) is not verifiable at all.
			fmt.Println("signature:       INVALID - envelope is corrupt / not a valid DSSE")
			os.Exit(1)
		case ok:
			fmt.Printf("signature:       VALID - verified as keyid %s (the authoritative signer)\n", suppliedKeyid)
			if suppliedKeyid != signerKeyid {
				fmt.Printf("                 NOTE: the envelope declares keyid %s, which differs from the verifying key; the declared field is unauthenticated and must not be trusted.\n", signerKeyid)
			}
			// A valid signature says WHO signed these bytes, not that the record is one `add` will
			// take. Ingest runs structural gates that verify did not, so a record refused by the
			// store printed a clean bill of health here - and anyone who verified a file without
			// then adding it believed it was good. Exit 3 keeps the signature verdict's meaning
			// (1 = invalid/tampered, 2 = wrong key) and 0 = genuine AND storable.
			if serr := verifyStructure(env); serr != nil {
				fmt.Printf("structure:       INVALID - %v\n", serr)
				fmt.Println("                 the signature is genuine; the record is still one `add` refuses.")
				os.Exit(3)
			}
			fmt.Println("structure:       VALID - the record is one this store would accept")
			return nil
		case suppliedKeyid != signerKeyid:
			// The supplied key is simply not the signer's key. This is a KEY MISMATCH, not evidence
			// of tampering - you verified against the wrong identity. Fetch the signer's actual key.
			fmt.Println("signature:       UNVERIFIED - WRONG KEY: this key did not sign the record")
			fmt.Printf("                 (the envelope declares keyid %s - an unauthenticated hint; obtain and verify against the real signer's key)\n", signerKeyid)
			os.Exit(2)
		default:
			// keyid matches the signer, yet the signature does not verify → the bytes were ALTERED
			// after signing. This is a genuine integrity failure, distinct from a wrong-key mismatch.
			fmt.Printf("signature:       INVALID - TAMPERED: content does not match the signature for keyid %s\n", signerKeyid)
			os.Exit(1)
		}
		return nil

	case "add":
		// Accepts MORE THAN ONE path on purpose: registry.Open replays the whole log to rebuild its
		// indexes, so a shell loop over N files costs N replays - quadratic, and measurably unusable
		// on a real corpus (2.2 s per record at 1k already stored). Bulk arrival is the normal case
		// for this substrate, not an edge case: federation hands you a set, an executor publishes a
		// batch of runs, a consumer imports a corpus someone handed over. Open once, then ingest.
		regDir := ""
		addPrintID := false
		var paths []string
		for i := 0; i < len(args); i++ {
			if args[i] == "--print-id" {
				addPrintID = true
			} else if args[i] == "--registry" && i+1 < len(args) {
				i++
				regDir = args[i]
			} else {
				paths = append(paths, args[i])
			}
		}
		if len(paths) == 0 {
			return fmt.Errorf("usage: plankton add <envelope.dsse.json>... [--registry <dir>] [--print-id]")
		}
		r, err := registry.Open(regOrDefault(regDir))
		if err != nil {
			return err
		}
		if addPrintID && len(paths) > 1 {
			// --print-id promises ONE bare id on stdout (author, claim, annotate, seed). A bulk add
			// mints many, and printing several would quietly break `ID=$(plankton add … --print-id)`
			// for the caller who added one file too many. Refuse instead.
			return fmt.Errorf("--print-id takes exactly one envelope (it prints one id); got %d", len(paths))
		}
		if len(paths) > 1 {
			// A record rejected ON ITS MERITS does not wedge the import: it is named, counted, and
			// the rest still lands - the same call federation's Mirror already makes. A LOCAL
			// persistence failure is different (transient, and skipping it would silently drop a
			// valid record), so that aborts. Either way the exit is non-zero when anything was
			// refused: a partial import that reports success is how a corpus quietly loses records.
			added, present := 0, 0
			var refused []string
			for _, p := range paths {
				env, err := readEnvelope(p)
				if err != nil {
					refused = append(refused, fmt.Sprintf("%s: %v", p, err))
					continue
				}
				_, isNew, err := r.Add(env)
				if err != nil {
					if errors.Is(err, registry.ErrPersist) {
						return fmt.Errorf("%s: %w", p, err)
					}
					refused = append(refused, fmt.Sprintf("%s: %v", p, err))
					continue
				}
				if isNew {
					added++
				} else {
					present++
				}
			}
			for _, m := range refused {
				fmt.Fprintln(os.Stderr, "refused: "+m)
			}
			fmt.Printf("indexed %d fotons, %d already present, %d refused  (registry now holds %d)\n",
				added, present, len(refused), r.Len())
			if len(refused) > 0 {
				return fmt.Errorf("%d of %d record(s) refused", len(refused), len(paths))
			}
			return nil
		}
		env, err := readEnvelope(paths[0])
		if err != nil {
			return err
		}
		id, isNew, err := r.Add(env)
		if err != nil {
			return err
		}
		msg := fmt.Printf
		if addPrintID {
			// Same contract as `plankton author --print-id` and the three nekton verbs: the ONLY
			// thing on stdout is the bare id, every human line goes to stderr. `add` minted the same
			// identifier as its siblings and was the one that made a caller parse for it.
			msg = func(format string, a ...any) (int, error) { return fmt.Fprintf(os.Stderr, format, a...) }
		}
		if !isNew {
			_, _ = msg("already present: foton %s\n", id)
		} else {
			_, _ = msg("indexed foton %s  (registry now holds %d fotons)\n", id, r.Len())
		}
		if addPrintID {
			fmt.Println(id)
		}
		// add RECORDS; it does not judge trust. A signature is only checked when you ask
		// (`plankton verify`) - so an unverified or tampered record ingests here without complaint.
		// Say so, so the gap is never silent.
		fmt.Fprintln(os.Stderr, "note: recorded without verifying - run `plankton verify <envelope> <signer-pubkey>` to check authenticity")
		return nil

	case "reproduces":
		// plankton reproduces <refHash> <candHash> [--via <normalizer potential>]
		// Reproduction-identity by hash alone: L0 (raw outputs equal) or L1 (equal after the SAME
		// normalizer potential - its protocol ref, or a normalizer foton id). L2 (tolerance) is a
		// comparator's signed verdict, not a kernel check. --via names a POTENTIAL, not a kind: two
		// different normalizers of the same kind are different comparisons (SPEC §9).
		ref, cand, via, repJSON, perr := parseReproducesArgs(args)
		if perr != nil {
			return perr
		}
		// The comparison lives on the registry, which owns the normalized-output index it walks. A
		// consumer that must not take a level from whoever is asking has to RUN the comparison, so it
		// cannot exist only behind this CLI - the same reason authoring moved to foton.SignWith.
		// Argument validation is the method's too: equality of two malformed strings is not a
		// reproduction, and that rule belongs with the comparison rather than with the flag parsing.
		r, err := registry.Open(dir())
		if err != nil {
			return err
		}
		rep, err := r.Reproduces(ref, cand, via)
		if err != nil {
			return err
		}
		level, via := rep.Level, rep.Via
		if level == "" {
			// Emit a parseable answer BEFORE the non-zero exit: "no match" is a RESULT, and a caller
			// should read it as one rather than infer it from an exit code and an empty stdout.
			if repJSON {
				_ = printJSON(map[string]any{"level": nil, "matched": false, "via": nullableVia(via)})
			} else {
				fmt.Println("reproduction: none (no L0/L1 match - an L2 comparator verdict is required)")
			}
			os.Exit(1)
		}
		if repJSON {
			// The LEVEL is what a signed reproduces claim records, and it was readable only as a word
			// inside a sentence. The exit code separates match from no-match; it cannot separate L0
			// from L1, and that distinction decides admission where a policy requires byte-identity.
			// A consumer previously inferred the level from whether --via was passed, which mislabels
			// a genuine L0 as L1 whenever a default normalizer is configured - which is exactly why
			// the string was being parsed instead of guessed (#89).
			out := map[string]any{"level": level, "matched": true, "via": nullableVia(via)}
			if level == "L1" && via != "" {
				// §9 says the reference "surfaces this obligation on EVERY L1 result". The human line
				// below does; this did not, and --json exists precisely so a consumer stops reading
				// prose (#89). An L1 match holds only if the normalizer is itself L0-qualified, and a
				// machine consumer that never sees that requirement will treat L1 as settled.
				out["consumerObligation"] = map[string]any{
					"clause": "9",
					"requires": "the normalizer must itself be L0-qualified (a byte-exact re-run) before " +
						"this L1 result is relied upon",
					"normalizer":    via,
					"establishWith": "plankton reproductions --trust-keys <dir> <normalizer-output>",
				}
			}
			return printJSON(out)
		}
		if level == "L0" {
			// The expected PASS: two independent runs producing the same bytes hash to the same value, so
			// the args are equal - that is success, not a mistake. Independence is carried by the two
			// SEPARATE producer fotons + the reproduces claim, not by this byte compare.
			fmt.Printf("reproduction: %s - identical output bytes (expected for L0). Independence is attested by the\n"+
				"separate producer fotons + your reproduces claim, not by this byte compare.\n", level)
		} else {
			fmt.Printf("reproduction: %s\n", level)
			if level == "L1" && via != "" {
				// SPEC §9: an L1 result is only as trustworthy as the normalizer behind it. The kernel
				// renders the mechanical match; establishing that the normalizer is itself L0-qualified
				// (byte-exact re-run) is a CONSUMER obligation - surface it rather than trust it silently.
				fmt.Fprintf(os.Stderr, "note: this L1 holds only if the normalizer %q is itself L0-qualified (a byte-exact re-run) - a §9 consumer obligation; qualify it first with `plankton reproductions --trust-keys <dir> <normalizer-output>` (↻>=2) or a spectrum before trusting this result\n", via)
			}
		}
		return nil

	case "producer", "uses", "lineage":
		// Multi-source read (SPEC Clause 11): resolve over the UNION of the named sources at query
		// time, no copy. Repeat --source to add registries; without any, the single PLANKTON_DIR is
		// used. Records are content-addressed, so the union is deduped and conflict-free.
		var sources []string
		q := ""
		strict := false
		asJSON := false
		for i := 0; i < len(args); i++ {
			switch {
			case args[i] == "--json":
				asJSON = true
			case args[i] == "--source" && i+1 < len(args):
				i++
				sources = append(sources, args[i])
			case args[i] == "--sources-file" && i+1 < len(args):
				// A newline-delimited list of source dirs - escapes the ARG_MAX cap on repeating
				// --source for a large federation (blank lines and #comments ignored).
				i++
				more, ferr := readSourcesFile(args[i])
				if ferr != nil {
					return ferr
				}
				if len(more) == 0 {
					// A sources-file that resolves to NO sources must not silently fall back to the
					// default PLANKTON_DIR: the caller explicitly scoped the read to that (empty) set,
					// and answering over their own default registry instead is a wrong, unflagged answer.
					return fmt.Errorf("--sources-file %q lists no sources (blank or all-comments); refusing to fall back to the default registry", args[i])
				}
				sources = append(sources, more...)
			case args[i] == "--strict":
				strict = true
			case args[i] == "--source" || args[i] == "--sources-file":
				// a known flag at the end, without its value: say that, not "unknown flag" (#186)
				return fmt.Errorf("%s needs a value - `plankton %s ... %s <dir>`", args[i], cmd, args[i])
			case strings.HasPrefix(args[i], "-"):
				// Any dash prefix, not just "--": `-x` fell through and became the QUERY.
				return fmt.Errorf("unknown flag %q - `plankton %s` takes --source, --sources-file, "+
					"--strict and --json", args[i], cmd)
			default:
				// One query, and the SECOND one is refused rather than silently answered. `plankton
				// producer <a> <b>` answered about <b>: a question the caller did not ask, with no
				// sign that the first hash had been dropped. The clause quoted just below rules out
				// an empty answer to a malformed question for the same reason - answering the wrong
				// question is not better than answering a wrong one. The nekton equivalents (`about`,
				// `by`, `material`) already refuse this.
				if q != "" {
					return fmt.Errorf("`plankton %s` takes ONE %s, got %q and %q - answering about the "+
						"second would silently drop the first", cmd, "content address", q, args[i])
				}
				q = args[i]
			}
		}
		if q == "" {
			return fmt.Errorf("usage: plankton %s [--source D ...] [--sources-file F] [--strict] [--json] <sha256:...>", cmd)
		}
		// SPEC §12: "An unrecognised or absent query parameter MUST be an error, never an empty
		// result: an empty answer to a malformed question is a successful wrong answer."
		//
		// `plankton producer not-a-hash` used to print "(none) - not-a-hash is a lineage root or
		// unknown in this registry" and exit 0. A script asking who produced a result, with a typo in
		// the hash, was told nobody had - and carried on. The registry cannot hold a record under a
		// key that is not a content address, so the answer is not "none", it is "that is not a
		// question about content".
		norm, ok := core.NormalizeContentHash(q)
		if !ok {
			return fmt.Errorf("%q is not a sha256 content hash, so this is not a question this "+
				"registry can answer.\n  An empty answer to a malformed question would be a "+
				"successful wrong answer (SPEC §12).\n  Expected sha256:<64 hex> - `plankton hash "+
				"<file>` prints one.", q)
		}
		q = norm
		var r *registry.Registry
		var err error
		if len(sources) > 0 {
			r, err = registry.OpenUnion(sources...)
		} else {
			r, err = registry.Open(dir())
		}
		if err != nil {
			return err
		}
		// A degraded read (records skipped as corrupt/planted) is INCOMPLETE - surface it, and with
		// --strict refuse to answer, so a scripted gate/CI never trusts a partial provenance answer.
		if n := r.Degraded(); n > 0 {
			fmt.Fprintf(os.Stderr, "warning: %d record(s) skipped on load - this read is INCOMPLETE\n", n)
			if strict {
				return fmt.Errorf("--strict: refusing to answer over an incomplete read (%d record(s) skipped)", n)
			}
		}
		// --strict also refuses over records that carry no well-formed signature. Add rejects unsigned
		// records at ingest (SPEC §8), but the read path indexes whatever is on disk, so a record planted
		// directly into objects/ can slip in unsigned. This is a KEYLESS structural guard (absent/corrupt
		// signature), NOT cryptographic verification - a strict answer is COMPLETE and SIGNED, but proving
		// WHO signed still needs `plankton verify` with the signer's key.
		if strict {
			if n := r.Unsigned(); n > 0 {
				return fmt.Errorf("--strict: refusing to answer - %d record(s) lack a well-formed signature (use `plankton verify` to check authenticity)", n)
			}
		}
		var ids []string
		switch cmd {
		case "producer":
			ids = r.Producer(q)
		case "uses":
			ids = r.Uses(q)
		case "lineage":
			ids = r.Lineage(q)
		}
		// --json exists to REPLACE line scraping, not to pretty-print it. A consumer that regexes
		// ids out of the prose above has to assume a record's own id is the first hash on its line;
		// that holds today, is guaranteed nowhere, and no test protects it (#57). Here the id is a
		// named field, so a reordered output line cannot silently mislabel a record.
		if asJSON {
			// Each record carries its ENVELOPE, not only a summary. SPEC §12 says the record queries
			// answer `{ "records": [ <envelope> ... ] }`, and the reason is not tidiness: a consumer
			// handed `{fotonId, kind, inputs, outputs}` cannot verify a signature, cannot re-derive the
			// id, and has to come back for the record it was just told about. The summary fields stay
			// alongside it - they are useful and removing them would break readers for nothing.
			// SPEC §12 pins two different wire forms, and this is the second one: `sync` answers
			// records wrapped with their position, and "the record queries answer
			// { "records": [ <envelope> ... ] }" - bare envelopes. They were summary objects with an
			// envelope nested inside, so a consumer decoding the declared shape got an array of
			// things that were not envelopes and could neither verify nor re-ingest them. Only the
			// sync form had a conformance fixture, which is why the other half went unnoticed.
			//
			// The summary is not lost, it moves: keyed by foton id beside the array, so a reader that
			// wants `kind` or the slot counts still has them without another lookup, and the
			// normative array is what the clause says it is.
			recs := make([]any, 0, len(ids))
			summary := map[string]any{}
			for _, id := range ids {
				f, _ := r.Foton(id)
				sm := map[string]any{
					"kind": f.Protocol.Kind, "inputs": len(f.Inputs), "outputs": len(f.Outputs),
				}
				if f.Conditional() {
					sm["conditions"] = f.Protocol.Conditions
				}
				summary[id] = sm
				if env, ok := r.Envelope(id); ok {
					recs = append(recs, env)
				}
			}
			out := map[string]any{"relation": cmd, "query": q, "records": recs, "summary": summary}
			// A lineage that rests on a conditional foton says so on the answer, not only per record:
			// everything downstream is reproducible only as far as those conditions held (SPEC §11).
			if c := r.ConditionalIn(ids); cmd == "lineage" && len(c) > 0 {
				out["dependsOnConditional"] = c
			}
			if len(sources) > 0 {
				out["sources"] = sources
			}
			// A degraded read is INCOMPLETE, and that must survive into the machine form - a consumer
			// that cannot see it would treat a partial provenance answer as a whole one.
			if n := r.Degraded(); n > 0 {
				out["incomplete"] = true
				out["skippedRecords"] = n
			}
			return printJSON(out)
		}
		if len(ids) == 0 {
			where := "this registry"
			if len(sources) > 0 {
				where = fmt.Sprintf("the %d named source(s)", len(sources))
			}
			fmt.Printf("(none) - %s is a lineage root or unknown in %s\n", q, where)
			return nil
		}
		for _, id := range ids {
			f, _ := r.Foton(id)
			mark := ""
			if f.Conditional() {
				mark = "  CONDITIONAL(" + conditionKinds(f.Protocol.Conditions) + ")"
			}
			fmt.Printf("%s  kind=%s  in=%d out=%d%s\n", id, f.Protocol.Kind, len(f.Inputs), len(f.Outputs), mark)
		}
		if c := r.ConditionalIn(ids); cmd == "lineage" && len(c) > 0 {
			fmt.Printf("note: this lineage depends on %d conditional foton(s) - reproducible only as far as their conditions held (SPEC §11)\n", len(c))
		}
		return nil

	case "reuse":
		reuseJSON := false
		var reusePos []string
		for _, a := range args {
			if a == "--json" {
				reuseJSON = true
				continue
			}
			reusePos = append(reusePos, a)
		}
		if len(reusePos) != 1 {
			return fmt.Errorf("usage: plankton reuse <foton.statement.json> [--json]")
		}
		args = reusePos
		b, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		// Accept a DSSE envelope (what a cockpit holds) or a bare statement.
		var st core.Statement
		var env core.Envelope
		if json.Unmarshal(b, &env); env.Payload != "" {
			pb, perr := env.PayloadBytes()
			if perr != nil {
				return perr
			}
			if err := json.Unmarshal(pb, &st); err != nil {
				return err
			}
		} else if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
		f, err := st.ToFoton()
		if err != nil {
			return err
		}
		// A foton whose wire ref disagrees with its descriptor is malformed (SPEC §6.2); reject it
		// rather than compute a cache key from a lie (cold-session cache-poisoning finding). The
		// action key itself now derives the ref from the descriptor, so a HIT reflects the real
		// protocol even for a bare (descriptor-less) reference.
		if err := f.CheckProtocolRef(); err != nil {
			return err
		}
		ak, err := f.ActionKey()
		if err != nil {
			return err
		}
		if !reuseJSON {
			fmt.Printf("action key: %s\n", ak)
		}
		r, err := registry.Open(dir())
		if err != nil {
			return err
		}
		hits := r.ReuseHits(ak)
		if reuseJSON {
			// The hit COUNT is a decision input - "was this computation asked before?" - and it was
			// the last number in this repo a consumer had to read out of prose. kton-examples
			// 16-reuse-cache sed extracts it out of "cache: HIT -> %d prior…", and documents doing so.
			// Each row says declaredSigner and verification:"unchecked" (registry.ReuseHit): a machine
			// reader must see that on the record, not only in a stderr note it may never read.
			return printJSON(map[string]any{"actionKey": ak, "hit": len(hits) > 0, "hits": hits})
		}
		if len(hits) == 0 {
			fmt.Println("cache: MISS (no prior computation with these inputs+protocol)")
		} else {
			// Several hits by different signers with different outputs are possible (registry.ReuseHit).
			// List each hit's declared signer + output so a COMPETING/injected result is visible, and the
			// consumer picks a signer it trusts and verifies (not a bare HIT).
			fmt.Printf("cache: HIT -> %d prior computation(s) with these inputs+protocol:\n", len(hits))
			for _, h := range hits {
				signer := h.DeclaredSigner
				if signer == "" {
					signer = "(unsigned)"
				}
				mark := ""
				if len(h.Conditions) > 0 {
					mark = "  CONDITIONAL(" + conditionKinds(h.Conditions) + ")"
				}
				if h.Qualification == "required" {
					// SPEC §6.5: the hit may come from another image of the class (#225)
					mark += "  QUALIFICATION REQUIRED(class " + h.EnvClass + ": reuse only under a trusted qualifies-as claim for your environment)"
				}
				fmt.Printf("  %s  declared-signer=%s (unverified)  output=%s%s\n", h.FotonID, signer, strings.Join(h.Outputs, ", "), mark)
			}
			fmt.Fprintln(os.Stderr, "note: these are COMPETING cache-key matches, not a trusted result - anyone can author a foton with these inputs, and their OUTPUTS may differ. Pick a hit whose SIGNER you trust and `plankton verify` it.")
		}
		return nil

	case "pin":
		// Pinning is OPTIONAL and deliberately outside the registry: the kernel records fotons and
		// stores no bytes (SPEC §6.1, §10). It is here rather than in the cockpit because it needs no
		// address - a hash says WHAT, and these bytes are already on this machine. Fetching bytes
		// that are NOT here is a different thing and stays a cockpit capability (kton-cockpit's `cockpit fetch`).
		if len(args) != 1 {
			return fmt.Errorf("usage: plankton pin <file>")
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		bs, err := blobstore.OpenFor(dir())
		if err != nil {
			return err
		}
		h, err := bs.Put(b)
		if err != nil {
			return err
		}
		fmt.Printf("pinned %s  (%d bytes)\n", h, len(b))
		return nil

	case "blob":
		if len(args) != 1 {
			return fmt.Errorf("usage: plankton blob <sha256:...>")
		}
		h, ok := core.NormalizeContentHash(args[0])
		if !ok {
			return fmt.Errorf("%q is not a sha256 content hash", args[0])
		}
		bs, err := blobstore.OpenFor(dir())
		if err != nil {
			return err
		}
		if !bs.Has(h) {
			fmt.Printf("absent %s\n", h)
			os.Exit(1)
		}
		// Do not trust the content-addressed FILENAME: read the bytes back (Get re-hashes and errors
		// on a mismatch), so a bit-rotted blob is reported CORRUPT, not PINNED. `Has` alone only
		// checks that the file exists, and a present-and-good status line that never re-hashes is a
		// lie of exactly the kind this substrate exists to prevent.
		b, err := bs.Get(h)
		if err != nil {
			fmt.Printf("CORRUPT %s  (%v)\n", h, err)
			os.Exit(1)
		}
		fmt.Printf("PINNED %s  (%d bytes, re-hashed OK)\n", h, len(b))
		return nil

	case "hash":
		if len(args) != 1 {
			return fmt.Errorf("usage: plankton hash <file>")
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		fmt.Println(core.HashBytes(b))
		return nil

	case "show":
		return show(args)

	case "spectrum":
		return spectrumCmd(args)

	case "mirror":
		// Pure federation: overlay a peer registry that lives on the local filesystem by hash.
		// No net/http - reading a peer's append-only log and re-adding its signed fotons is a
		// data operation, so it stays in the kernel. Network peers (URLs) are a cockpit concern.
		if len(args) != 1 {
			return fmt.Errorf("usage: plankton mirror <local-registry-dir>")
		}
		peer := args[0]
		if strings.HasPrefix(peer, "http://") || strings.HasPrefix(peer, "https://") {
			return fmt.Errorf("network peer %s - this repository carries no network transport.\n"+
				"  Mirror a local registry directory here; reaching a peer across a network is a\n"+
				"  cockpit capability. SPEC §12 leaves the transport unspecified: the queries and\n"+
				"  the wire form are normative, the binding is not, and `plankton records --json --since N`\n"+
				"  answers sync(since) over stdout.", peer)
		}
		if fi, err := os.Stat(peer); err != nil || !fi.IsDir() {
			return fmt.Errorf("peer registry %q does not exist (nothing to mirror)", peer)
		}
		local, err := registry.Open(dir())
		if err != nil {
			return err
		}
		src, err := registry.Open(peer)
		if err != nil {
			return fmt.Errorf("open peer %s: %w", peer, err)
		}
		// Classify, do not swallow. This loop used to drop EVERY Add error, so mirroring into a
		// destination that could not be written reported "0 new; registry holds 0 fotons" and exited
		// 0 - a backup or replication script would read that as success.
		//
		// A LOCAL persistence failure is fatal and says so: nothing after it can be trusted either,
		// and the caller needs a non-zero exit at the moment it matters. A record the kernel REFUSES
		// (unsigned, not a foton, structurally invalid) is the peer's problem, not ours: skip it,
		// count it, and name it, because a silent skip is how an incomplete mirror looks complete.
		added, refused, carried := 0, 0, 0
		var refusedIDs []string
		for _, rec := range src.Records(0) {
			id, isNew, err := local.Add(rec.Envelope)
			if err == nil {
				// the record's verification material travels with it (#225): kton-env/v1,
				// kton-locator/v1 and any other scheme, as held by the peer
				n, cerr := local.CarryMaterial(src, id)
				if cerr != nil {
					return fmt.Errorf("mirror of %s: could not carry the material of %s: %w", peer, id, cerr)
				}
				carried += n
			}
			switch {
			case err == nil && isNew:
				added++
			case err == nil:
				// already held
			case errors.Is(err, registry.ErrPersist):
				return fmt.Errorf("mirror of %s FAILED after %d record(s): could not write locally - "+
					"the local registry is incomplete and this is not a peer problem: %w", peer, added, err)
			default:
				refused++
				if len(refusedIDs) < 5 {
					if id == "" {
						id = "<unparseable>"
					}
					refusedIDs = append(refusedIDs, id)
				}
				fmt.Fprintf(os.Stderr, "warning: peer record refused: %v\n", err)
			}
		}
		msg := fmt.Sprintf("mirrored %s: %d new", peer, added)
		if carried > 0 {
			msg += fmt.Sprintf(", %d material attachment(s) carried", carried)
		}
		if refused > 0 {
			msg += fmt.Sprintf(", %d REFUSED as invalid (%s)", refused, strings.Join(refusedIDs, ", "))
		}
		fmt.Printf("%s; registry holds %d fotons\n", msg, local.Len())
		if refused > 0 {
			return fmt.Errorf("%d peer record(s) were refused - this copy is INCOMPLETE", refused)
		}
		return nil

	default:
		fmt.Print(usage)
		return fmt.Errorf("unknown command: %s", cmd)
	}
}

func boolWord(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}

// parseReproducesArgs is the argument parse for `reproduces`, split out so it can be TESTED.
//
// It is a pure function on purpose. Everything after it reaches a verdict path that ends in
// os.Exit(1) for "not reproduced", so an in-process test of the parse cannot survive a missing
// guard: removing one would kill the test binary and the run would report nothing instead of a
// failure - a check that cannot fail. The obvious alternative, spawning the binary, would import
// os/exec into plankton, and the architecture guard refuses that: plankton documents, never
// executes. It caught exactly that attempt. Splitting the parse satisfies both.
func parseReproducesArgs(args []string) (ref, cand, via string, asJSON bool, err error) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--json":
			asJSON = true
		case args[i] == "--via" && i+1 < len(args):
			i++
			via = args[i]
		case args[i] == "--via":
			return "", "", "", false, fmt.Errorf("--via needs a value - `plankton reproduces <a> <b> --via <sha256:normalizer-ref>`")
		case strings.HasPrefix(args[i], "-"):
			return "", "", "", false, fmt.Errorf("unknown flag %q - `plankton reproduces` takes --via and --json", args[i])
		case ref == "":
			ref = args[i]
		case cand == "":
			cand = args[i]
		default:
			// A THIRD hash overwrote `cand`, so `reproduces <a> <b> <c>` compared <a> against <c>
			// and reported a verdict about a pair nobody asked about.
			return "", "", "", false, fmt.Errorf("`plankton reproduces` compares TWO output hashes, "+
				"got a third (%q) - it used to replace the candidate silently, so the verdict was "+
				"about a different pair than the one asked for", args[i])
		}
	}
	if ref == "" || cand == "" {
		return "", "", "", false, fmt.Errorf("usage: plankton reproduces <ref-output-hash> <cand-output-hash> [--via <normalizer: protocol ref or foton id>] [--json]\n" +
			"  args are OUTPUT content hashes (e.g. `plankton hash out.csv`), NOT foton ids")
	}
	return ref, cand, via, asJSON, nil
}
