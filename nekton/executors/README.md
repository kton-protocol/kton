# nekton executors

## The asymmetry - read first

**plankton has no executor concept.** Its entire interface is: *a signed Statement arrives,
plankton records it.* plankton does not define, discover, invoke, or know about executors. It
never cares *who* produced a foton or *how*. Statements in, lineage out. That is the whole of it.

**nekton needs to run the vote.** A tally is not a signed assertion you can just write down - it
has to be *computed* (resolve delegations, count). So the nekton distribution **ships a concrete
executor for it**: `nekton-vote`. The nekton *kernel* still runs nothing; this companion tool
does the running, and its output is - of course - a plankton Statement.

```
nekton claims (vote/delegate)          nekton-vote  (THIS - a bash executor)
   signed, recorded by nekton    ──▶   resolves + counts, deterministically
                                              │ emits a signed foton Statement (kind=tally)
                                              ▼
                                        plankton record   ──▶  "a Statement arrived. recorded."
                                              ▲
                                        nekton confirm(result foton)   ← signed acceptance
```

So: **nekton signs the inputs · `nekton-vote` reproduces the count · plankton records the
Statement · nekton confirms it.** No layer does another layer's job. plankton's view of the whole
affair is one line: *a foton Statement was recorded.*

## `nekton-vote`

A bash executor. CLI + the liquid-democracy resolution logic are pure bash; claim extraction and
hashing are delegated to the swappable `nekton-codec` helper. The tally's foton is written and signed
by **`plankton author`** (its spec-file form): the record's bytes are the kernel's `foton/v1`, never
this executor's. It runs nothing else and writes to no registry - it only emits a signed record.

```
nekton-vote --motion m.json --roster r.json --ballots DIR \
            --method liquid-democracy@0.1 --sign teller.key -o result.json
```

`--sign` is a plankton key (`plankton keygen`) or an OpenSSH Ed25519 key; `plankton` must be on
`PATH` (or named by `PLANKTON=`).

Inputs (all content-addressed):
- `motion.json` - id, choices, topic, method
- `roster.json` - eligible voters + weights
- `--ballots DIR` - the **sealed ballot box**: signed nekton `vote`/`delegate` claim DSSE files

Outputs:
- `result.json` - the tally + per-voter resolution + the pinned `input_set` hashes
- `tally.foton.statement.json` - the in-toto `kton.dev/foton/v1` Statement (kind=tally), as plankton wrote it
- `tally.foton.dsse.json` - that Statement, **DSSE-signed** → hand to `plankton record --foton -`

### Determinism (so plankton can re-run and get the same output hash)

Sorted voter order · direct vote overrides delegation · topic-scoped delegation · transitive
resolution · cycle/dangling → abstain · multiple claims by one signer = latest `when` then
greatest hash · canonical-JSON output. No wall-clock, no randomness.

### Verified run

Scenario: alice votes approve; bob→alice; carol→bob (transitive); dave votes reject; eve↔frank
(delegation cycle → abstain).

```
nekton-vote: tally        approve=3 reject=1
nekton-vote: winner       "approve"   abstain=eve frank
nekton-vote: result.json  sha256:2ec5043a…
nekton-vote: emitted      tally.foton.dsse.json  (kind=tally, signed)

re-run foton hash:    sha256:009edfe5…   (identical across runs ✓ deterministic)
DSSE signature:       VALID over PAE; keyid 5e9f1490c2ddbd94 ✓
foton predicateType:  https://kton.dev/foton/v1   kind=tally   inputs=8
```

Running the executor produces a `result.json`, the foton Statement, and the signed envelope -
exactly what `plankton record` would ingest.

## Two builds of the executor

| file | dependencies | tested here |
|------|--------------|-------------|
| `nekton-vote` | bash + `nekton-codec` (Python shim) + `plankton` | ✅ fully |
| `nekton-vote.jq` | bash + `sha256sum` + `base64` + `openssl` + **`jq`** + `plankton` (jq parses claim payloads and builds the spec; openssl verifies ballots) - **zero Python** | ✅ logic+crypto verified; the `jq` calls were exercised via a faithful stand-in because jq isn't installable in this offline sandbox |

Both hand the record to `plankton author`, so the foton is the kernel's canonical `foton/v1` and
`protocol.ref` is `sha256(canon(descriptor))` in both. Per the plankton spec, **input files are
hashed as raw bytes** and `result.json` is hashed over its literal bytes - so the `.jq` build needs
no canonical-JSON library: its determinism comes from a **fixed emission layout** (sorted
voters/choices). Verified properties of `nekton-vote.jq` (the signature line is from the build
before plankton signed the record):

```
deterministic:  result.json AND foton bytes identical across runs ✓
signature:      openssl Ed25519 over DSSE PAE, verified independently ✓ (keyid d8bbba16…)
integrity:      signed bytes == statement file bytes; result raw-hash == foton subject digest ✓
```

## `nekton-confirm` (in ../cli/) - closing the loop, zero dependencies

`nekton-confirm` is **not** an executor - it computes nothing, it writes one signed nekton
`confirmed` claim about a subject (typically the tally foton). bash + openssl + sha256sum, **no
Python, no jq**. Its hand-emitted claim JSON is byte-identical to canonical form (verified).

```console
$ nekton-confirm --foton tally.foton.dsse.json --by "CN=Board Chair" \
                 --why "vote outcome ratified" --sign chair.pem -o claim.confirmed.dsse.json
✓ signed nekton claim; subject = sha256(tally foton); predicate = confirmed
```

This is the final step of the loop: **nekton records the votes · `nekton-vote` reproduces the
count · plankton records the foton · `nekton-confirm` signs acceptance.**

## Why the codec is split out (for `nekton-vote`)

`nekton-codec` exists only so the *logic* stays readable bash. It does a few things - extract a
claim's fields, hash, verify a ballot's signature. It builds no record: plankton does. The `.jq`
build inlines those with `jq`/`openssl` instead. The split is a porting seam, not architecture.

## Files

```
executors/
  nekton-vote        # bash executor (logic) + nekton-codec  (Python shim - tested fallback); plankton signs
  nekton-vote.jq     # hardened: jq + openssl + coreutils + plankton, ZERO Python
  nekton-codec       # claim/hash shim used by nekton-vote (builds no record)
cli/
  nekton-confirm     # sign acceptance of a foton - zero dependencies
```
