# Changelog

## Unreleased

- **The specification is a Draft and carries the release version** (MH 16.12.). `spec/SPEC.md` was
  "Version 0.1, Status 0.1 (draft)" and `spec/README.md` called it Pre-draft while the protocol was
  released up to 0.5.7. Now its version is the kton release it belongs to (0.5.8 in development on
  `main`; the text at tag `vX.Y.Z` is X.Y.Z), every release moves it, and its status is **Draft
  Specification** under Community Specification Governance §4.2. `Governance.md` names the
  Maintainer and Editor and records the approval. A test keeps the SPEC header and `core.Version`
  in step.
  Nothing changes in a record: `foton/v1` carries no spec version, and the `foton/v0` records that
  exist keep the `specVersion: "0.1"` they were signed with (v0 is no longer written, Annex D).
  §16 no longer says that all of `0.x` is `/v0`, which `foton/v1` had made false.

- **A spectrum names each member once, and carried env material beside a covered `envRef` is not read.**
  kton-review (18.12.) reproduced two results from a spectrum naming one member twice: `t:A,t:B`
  reported 1/2 and `t:A,t:A` reported 2/2, one result counted twice. `spectrum.Check` now refuses a
  repeated name (new `spectrum.DuplicateMember`). `plankton spectrum define` refuses a name given twice
  in one command and will not extend a manifest that already has one (extending by an existing name
  still replaces that member). `foton.ReadEnv` refuses `kton-env/v1` material on a record whose
  descriptor covers `envRef` (raised by kton-web via kton-cockpit). SPEC §6.5 adds that case to the
  reader rule and says an authoring tool MUST NOT write both (plankton never did). Wording (kton-review
  on #378): Annex D says a store keeps the first payload, §16 that a kernel admits both.

- **A file's persistent identity travels as locator material** (#220, K4; MH 17.12.). SPEC §6.1 no
  longer reserves `FileRef.id`: it names a file version by an identity that is neither a location nor
  its content (a DOI, a Software Heritage id, an entity and version in a versioned store), in the form
  `<scheme>:<value>`, opaque to the kernel, kept and returned, never resolved; bytes are verified against
  the hash, never the id, and `id` never carries how a step is wired. It travels only in `kton-locator/v1`
  material (§8.1): a subject is now `{name, digest, uri?, id?}` with at least one of `uri` and `id`. A
  `foton/v1` record refuses a subject `id` as it refuses `uri` (§6.6.1); `foton/v0` is unchanged. New
  `plankton author --identified PATH=<scheme>:<value>` (with `--add`); `show --trust-keys`
  prints `identified:`. `vocabulary.md` §5 lists known schemes informatively (doi, swh, hdl, ark, urn;
  free-form otherwise) and maps `id` to `dcterms:identifier`. Conformance vector
  `reference/testdata/locator-v1-id.statement.json`. Additive: no foton id or action key changes.
  Decided on the issue's open questions: unbound slots (an id with no hash) are not in this change;
  schemes are free-form with an informative list; `kton-locator/v1` is extended, no separate scheme.

- **SPEC: five decisions from the editorial review** (MH 17.12., on kton's recommendations). §14
  stays informative; its one requirement, that a projection is bound to its record by an explicit
  provenance reference and never by hash, is now stated in §8.1, unchanged in substance. Annex A and
  vocabulary.md: location is a FileRef's `uri` (§6.1) and `kton-locator/v1` material (§8.1), with DCAT
  `dcat:downloadURL` as the standard to project them to (not emitted by the reference export yet); the
  "located-at mechanism, §12" citation pointed to nothing. §3 defines store, registry (the index a
  kernel keeps over a store), participant, source and reader; "consumer" is now "reader" throughout,
  including the conformance wording "conforming reader". Confirmed unchanged: §1's scope list leaves
  out §13 and §16; the vocabulary's examples link moves when the examples repository is public.

- **The protocol repository opens no socket** (#103, #104; MH 17.12.). `kton anchor` (Rekor submit)
  and `kton fetch` (dereference a locator) need an address, and moved to kton-cockpit as `cockpit
  anchor` and `cockpit fetch` (kton-cockpit PR, with their tests and the guards `fetch` had: timeout,
  destination check on the URL and every redirect, size cap, `--trust-keys`, `file://` only with
  `--allow-local`). What needs no address stays: `kton.dev/kton/sigstore` keeps the offline half -
  `VerifyBinds`, `VerifySET`, `VerifyInclusion`, the verifier PEM - and gains `ProposedEntry` (the
  request body), `ParseEntries` (a log's answer) and `ParseRekorPublicKey`, so a cockpit only moves
  bytes; `Anchor`, `GetByUUID`, `PublicKey`, `DefaultRekorURL` and the Fulcio stub went with the
  transport. New `scripts/check-no-network.sh`, in CI: no Go file here imports `net`, `net/*` or
  `crypto/tls`, and a third-party package that does must be on record with its reason (one is: the
  OpenSSH key-format oracle's `golang.org/x/crypto/ssh`, which dials nothing). `--self-test` shows it
  fails on a planted import and passes on the tree; on the previous main it fails on `fetch.go` and
  `rekor.go`. `check-import-direction.sh` drops its list of the cockpit's network files. Docs, man
  pages and help texts point to the cockpit commands; SPEC §13's informative note names the offline
  check. No record, id or verification rule changes.

- **`foton/v1` is the one form written; `foton/v0` is read and verified, never written** (MH 18.12.,
  option B). A v0 statement lets a producer vary what its id does not cover (input order, `uri`,
  `specVersion`, serialization), so two producers of the same work sign different payloads and cannot
  co-sign one record; plankton's default was v0 while other authors wrote v1, so the same run got two
  ids. Now `plankton author` (both forms) and `foton.Spec` write v1 only: `--statement v0`, or a spec
  with `"statement": "v0"`, is refused with a message (`--statement v1` is still accepted). A spec
  carrying `uri` is refused in both forms (locators go beside the record, `--located … --add`).
  Existing v0 records keep their ids and meaning and are admitted, verified and read as before. SPEC
  §6.6 now describes v1 only; v0 moves to a new normative **Annex D** (read, never written); §6.3 and
  §16 follow, and vocabulary.md names `foton/v1`. The two vote executors (`nekton-vote`,
  `nekton-vote.jq`) no longer build and sign a v0 statement themselves: they hand a spec to
  `plankton author`, so the record is the kernel's; `nekton-codec` drops its `foton` and `dsse-sign`
  modes, and `--sign` takes a plankton or OpenSSH key. The two builds now agree on `protocol.ref`.
  Exported for other authors (kton-cockpit's request): `foton.ScriptProtocol` (the descriptor of a
  script step, with `--environment`/`--env-ref` handled as plankton does) and `claim.SeedSpec` (a
  scope seed's spec, used by `nekton seed` and the registry's root seed). Tests that need v0 records
  build them as read vectors; `conditional-merge` and `union-across-payloads` build their v0 records
  outside plankton.

- **SPEC says what the kernels do, where it contradicted itself** (comms-review's owner list,
  17.12.). No behavior changes; each point follows the reference. §7.2: the claim id is
  `sha256(canon(Statement))`, as §8.1, §16 and the code have it (it read `canon(Claim)`); `subject` is a
  list; `object` has a third form `{ id }` and may carry further members (a template's fields), with
  `replaces` defined as a reserved member. §7.4: a seed's `by`/`when` are optional in the grammar, as
  the text already said. §8: the payload is the Statement's bytes, which a kernel emits canonical
  (only `foton/v1` must be); identities are over `canon(payload)`; signatures are never merged across
  differing payload bytes, and a registry keeps the variant it holds (the rule §6.6.1 cited and nothing
  stated). §8.1 follows. §6.5: the reserved
  inline `EnvData` shape is gone (the concrete environment travels as `kton-env/v1` material or covered
  `envRef`). §12: a git merge is an example, not a "supported transport (§11)". Annex C: `/material` is
  an extension beyond §12's minimum. vocabulary.md: foton is "the run, recorded", as SPEC §3.
  §9/§10: "distinct", not "independent", producers, inside the §9 MUST NOT too: what is counted is
  distinct verified signers (`DistinctSigners`), which is checkable; independence is not.

- **SPEC and vocabulary: editorial pass** (comms-review, MH 17.12.: settle editorial noise once, before
  sections are hashed). No change of meaning. One reference style: `§N` throughout SPEC.md (was `§N`,
  `Clause N` and bare `(N.M)` mixed); vocabulary.md writes `SPEC §N`, keeping `§N` for its own
  sections. US spelling throughout (serialization, organization, unrecognized, fulfill/fulfillment,
  judgment). Upper-case words that are not RFC 2119 keywords (REFUSED, ONLY, LOCAL, NOT in prose, ...)
  are lower case. Fixed: two continuation lines that rendered
  as nested bullets; the `ray` definition pointing to §6.2 instead of §10; repo-root `spec/vocabulary.md`
  paths; Annex C's "reference client" (there is none) and its `sync` answer missing `epoch`; Annex B
  missing scenario tags 2 → 7.4 and 8 → 5.6; "a registry is a self-hosted scope" (now "collection",
  since scope is a defined term); the Spectrum grammar's undefined `PotentialId` (now `string`, the
  potential's id) and `output: sha256` (now `ContentHash`); the stale "(0.1 - new)" marker on §8.1;
  "subnekton" in the vocabulary; long source lines rewrapped. Internal notes out of the text (MH
  17.12.): two "this item used to / the clause previously said" asides, the history of the number
  rule and of the removed HTTP client, a date in the vocabulary, and the issue links in §7.4 and the
  vocabulary.

- **"nekton → plankton, never the reverse" now says it holds for code only** (MH 16.12.). SPEC §16
  listed "nekton references plankton by hash only (never the reverse)" as a stable invariant, but a
  foton's inputs are any files by hash, so a claim or a nekton file can be one (a query or verdict
  over a review). The invariant now reads: the plankton kernel depends on nothing of nekton, while
  records reference each other by hash. The same correction in README, docs/decisions.md §2,
  glossary, architecture, attestation and requirements. Wording only.

- **docs/trust.md: seals are made visible by a published parent, not by a transparency log**
  (MH 16.12.). §3 presented anchoring the sealed head in Rekor as the freshness mechanism. Now: the
  kernels use no transparency log; a seal is a claim in the parent scope, and a published parent
  makes the seals of its child scopes public, so others see which head was sealed. `kton anchor`
  stays mentioned as an optional independent timestamp for any signed record. §1, §4 and the
  boundaries follow ("latest sealed head"). Docs only.

- **docs/federation.md names the SPEC §12 queries and what mirror takes** (storytelling, for a
  kton.dev federation page). The API list used old names (`has-producer`, `get-ray`, `attestations`);
  it now lists `producer`, `uses`, `sync`, `blob`, `claims`, `claim` and the CLI equivalents
  (`--source` on plankton's queries; nekton reads one store, so mirror first). Mirroring takes a
  whole store, not a ray or scope of one. Docs only.

- **Glossary and SPEC use MH's definitions of foton, spectrum and asif** (MH 16.12.). A foton is
  the run, recorded (inputs, outputs, and optionally where it ran). A spectrum is a set of rays,
  e.g. package and integration tests (SPEC §10 said "a reference foton set"); which rays, e.g. by
  risk, is practice, not protocol. The glossary gains **asif**, marked outside the kernel: the
  command-line adapter that maps files to the holes of a potential ray. Wording only: the Spectrum
  shape and `spectrum check` are unchanged.

- **SPEC §14 and the nanopublication profile say what is built** (comms 481065a2, for a kton.dev
  page). `nekton nanopublish` already RSA-signs and mints a Trusty URI; SPEC §14 called both external
  steps. The profile doc said a Trusty URI equals the claim id and a scope's id; they are different
  hashes, bound by `prov:wasDerivedFrom`. It now carries a status note: no import, no upload to
  nanopub servers, no calibration against the ecosystem's normalizer yet. Docs only.

- **SPEC §7.2 says what `when` is** (kton-cockpit 143fe1da, for kton.dev readers): the signer's
  clock, checked for its form only; a reader that needs a time no signer chooses uses an anchor
  (§8.1, §13); that it is UTC is not checked. docs/trust.md §4: a superseding verdict-foton takes
  the old verdict as an input, instead of a `supersededBy` link. Docs only.
- **docs/charter.md rewritten: kton was written from scratch** (MH 15.12., via comms). The charter
  said kton was a clean-room implementation derived from another product's requirements; it was not.
  It now states the mission, the independence and the three layers, and that tools adapt to kton.
  The same framing is removed from README, VISION, docs/concepts.md, docs/decisions.md,
  docs/prior-art.md (its "inside the workbench" section) and docs/requirements.md (the
  inherited/new markers and their table). Docs only.

## 0.5.7 — released 2026-12-15

### Upgrading from 0.5.6

- Nothing to do: no record changes validity, the store format is unchanged, and no API is removed.
- `vocab.Reproduces`, `vocab.QualifiesAs` and `vocab.ConventionTerms()` are new. An application that
  wrote `https://kton.dev/v/reproduces` or `.../qualifies-as` itself can use them; the IRIs are the same.
- A reader that applies SPEC §9 rejects a reproduction claim at L1 that names no `normalizer`.
- `nk:confirmed` is no longer a protocol term. Claims that use it stay valid; the kernel never
  interpreted it.

- **SPEC follows practice** (MH 15.12., architecture cleanup). No validity changes: every record
  valid before is valid after, and the kernel checks nothing new.
  - §9: a reproduction is stated as a nekton claim (`nk:reproduces`) about the reproduced foton,
    carrying `reproducedBy`, `level` and, for L1, `normalizer`. The comparison is computed by the
    reader; there is no `compare` foton. The MUST that a reproduction claim carries its level stays,
    as a reader rule.
  - `nk:reproduces` and `nk:qualifies-as` are convention names (vocabulary.md §2), exported as
    `vocab.ConventionTerms()` (`vocab.Reproduces`, `vocab.QualifiesAs`) beside `ScopeTerms`, not in
    `Terms()`.
  - `nk:confirmed` leaves the protocol vocabulary; a confirmation is application vocabulary.
  - §7.4: a seed's `by` and `when` are written by the reference, not checked by the kernel.
  - §5.3: the kernels use the standard library only, with `x/crypto/blowfish` (plus `x/term`,
    `x/sys`) for encrypted OpenSSH keys as the one exception, as README says.
  - §6.3: an input without a path is keyed in the action key by its hash, with a new conformance
    vector (`testdata/foton-pathless.*`, `TestGoldenPathlessInput`).
  - §7.2: a claim `object` may be an identity reference `{ id }`, indexed like a `Ref`.
  - §10: a spectrum member's `model` and `data` are strings (a hash or a URI).
  - §11: retraction and supersession are a later claim naming the replaced claim in `replaces`.
- **docs/federation.md: keeping a store in git, to the branch model** (MH 15.12.). Replaces the
  advice of #360 to union-merge nekton stores. One writer per store, on its own branch. Others' stores
  are read in place as sources (`OpenUnion`, `ScopeHeads`), never merged. A common scope several
  writers share is one chain, serialised by the push (fetch, sign on the head, push, sign again when
  rejected). plankton records merge, with two limits: co-signatures and `material.jsonl`. Docs only.

## 0.5.6 — released 2026-12-09

- **nekton `ScopeHeads` returns the heads' records** (kton-cockpit 15a15e9b, for kton-cockpit #558).
  `ScopeHead.Records` maps each head's claim id to its record as the union holds it, so a caller sees
  who signed a scope's head without reading the store's files itself. Heads, chain length and counts
  are unchanged.
- **A `ref` field takes only what names something** (kton-cockpit 9fcde94e). nekton `template.Spec`
  checked a `ref` value only when it mentioned `sha256`. So `cites=4d9d5aad`, a short id, was signed as
  a literal that links to no claim. A `ref` value must now be one of:
  - a whole `sha256:<64-hex>` id, signed lowercase as `replaces` already was;
  - an IRI by the rule of an `iri` field: a `scheme://` IRI, a `urn:`, `tag:`, `did:` or `mailto:` IRI,
    or a CURIE or term the alias file resolves, signed resolved.

  A short id, bare hex or a word is refused, for every writer that authors through templates. A
  claim that was authored with an upper-case hash or a CURIE in a `ref` field now signs the normalised
  id or the resolved IRI, so its claim id differs from before.
- **`SaidBy` and `BySigner` match a keyid label, not a verified signature** (kton-cockpit, observation
  on 0.5.5). The docs and SPEC §7.5 now say so. A writer that skips a repeat it found under its own key
  verifies its signature on that claim first, with `core.VerifiedSignerKeyID`, because a relabelled
  envelope carries any keyid. Behaviour is unchanged.

### Upgrading from 0.5.5

- nekton `template.Spec` refuses a `ref` value that is neither a whole `sha256:<64-hex>` id nor an IRI
  (an `iri` field's rule, including a CURIE the alias file resolves). A writer that passed short ids or
  bare words gets an error instead of a claim. An upper-case hash or a CURIE in a `ref` field now signs
  the normalised id or the resolved IRI, so its claim id differs from one authored with 0.5.5.
- `registry.ScopeHead` has a new field, `Records`. A caller that read a head's signer from the store's
  files can take it from there.
- A writer that skips a repeat found by `SaidBy` verifies its own signature on that claim first
  (`core.VerifiedSignerKeyID`): the keyid it matched is a label.

## 0.5.5 — released 2026-12-08

- **Scope seal, close and reopen terms** (kton-cockpit ADR-023, closed scopes; MH 07.12.).
  `nk:sealedAt`, `nk:closedAt` and `nk:reopenedAt` are in the vocabulary (spec/vocabulary.md §2). Each
  is a claim chained into the parent scope, with a scope's seed as subject and its head as object. They
  are exported as `vocab.SealedAt`, `vocab.ClosedAt` and `vocab.ReopenedAt` (`vocab.ScopeTerms()`).
  These terms are conventions: the kernel never interprets them, no rendering writes them, and they are
  not in `vocab.Terms()`. Which seal or close counts is the reader's rule (Clause 7.4). kton-cockpit
  already writes `sealedAt` (`cockpit scope seal`); this names it in the vocabulary.
- **The statement key: the same statement said again** (kton-cockpit 6a88ee40; design reviewed by
  kton-review). A claim id covers `when`, `prev`, `by` and the reserved `replaces` field. So saying an
  identical batch again made new claims, and nothing could tell it was a repeat: spec_lines said 21,254
  claims three times. SPEC §7.5 (new, normative) defines `statement_key`: sha256 over
  `kton:statement-key/v0` + NUL + the canonical payload without those four fields. Everything else stays
  in, including `why`, `evidence`, `scope` and the subjects in their signed order. Seeds have no key.
  The key is no identity: it is never signed, written or resolved, and acceptance is unchanged.
  - `claim.StatementKey(payload)` computes it. Frozen vectors are in
    `nekton/reference/testdata/statement-key-vectors.json`.
  - `Registry.Said(key)` returns every claim with that key, in position order (in a union, every
    source's).
  - `Registry.SaidBy(key, keyid)` returns the latest one with a DSSE signature by keyid.
  - `Registry.LoadScope(scope)` lets a write registry see a scope before it looks one up.
  - The index is built on the first lookup and catches up with later writes, so opening costs nothing
    more.
  - A writer that skips a repeat must skip only when the claim found is still in force by its own
    replacement rule (§7.5). Saying something again after it was replaced is a revert, and its key
    equals the replaced claim's.

### Upgrading from 0.5.4

- Nothing changes for existing code. Every addition is new API, and no output or acceptance changes.
- An application that writes seals, closes or reopens should use `vocab.SealedAt`, `vocab.ClosedAt` and
  `vocab.ReopenedAt` instead of its own literals; the IRIs are unchanged.
- A writer that detects repeats with `Registry.SaidBy` on a write registry (`OpenForWrite`) calls
  `LoadScope` with the claim's scope first. It skips a repeat only while the claim found is still in
  force (SPEC §7.5).

## 0.5.4 — released 2026-12-04

- **nekton `Registry.Refresh()` for unions** (open cost, step 3c; design reviewed by kton-review).
  `OpenUnion` and `OpenUnionKeep` now keep a mark per source file and their source list, so a held
  union reads only what was appended to its sources. A union numbers its records itself: a Refresh
  keeps the epoch, every record delivered before keeps its position, new ones are numbered above, and
  a cursor taken before a Refresh yields exactly what it added. A keep filter holds for the new lines,
  material is merged from every source again, and nothing is written into a source. `OpenUnion` of one
  source keeps the store's own positions and epoch when a writer persisted its `.seq` (as before; nekton
  mirror, plankton show and per-source feeds rely on them); without one (a fresh clone) it now keeps
  its in-memory numbering, so it can be refreshed where every Refresh used to reopen. A source that is
  gone or rewritten means `ErrNeedsReopen`; a union naming one source twice can't be refreshed. On a
  union over 10,000 claims: open ~0.66 s, Refresh with nothing new ~0.016 s, with 100 new lines ~0.027 s.
  This serves long-lived holders (kton-cockpit's MCP index, listener, watcher); a CLI command is its
  own process and still opens its union in full. Tests compare a refreshed union with a fresh union
  open at every cut of the adversarial schedule spread over two and three sources (the same line in two
  sources, a seed in one and its child in another), line by line, with a keep filter, and for one
  source with and without `.seq`; positions are checked against the cursor rules above.
- **nekton `Open`: a persisted snapshot, so a new process does not settle the whole history again**
  (kton-coordination 03.12., open cost step 3b; format picked by kton-review). After a whole-store
  `Open` of a store of at least 1 MiB, the settled state is kept in the user's cache directory
  (`kton/nekton-open/`), with the same per-file marks `Refresh` uses. The next `Open` of that store
  restores it and settles only the lines after the marks. The snapshot holds derived data only
  (positions, ids, the index maps, the deferred state, counters) and, per record, where its bytes are
  in the store; every envelope is parsed from the store's own bytes, which the marks' sha256 has just
  covered. A snapshot is used only if every file still hashes to its mark, the numbering (`.seq`) has
  the same epoch, every line it points at is a whole line carrying the claimId the snapshot says, the
  snapshot file's own sha256 matches, and it was written by the same build under the same rules;
  anything else is a full `Open`, which writes a fresh snapshot. A build is identified by
  kton.dev/nekton's module version and checksum (and a replacement's); where the code has no module
  checksum (nekton replaced by a local tree or a go.work, a development build) the executable's size
  and modification time are added, and a build that cannot be identified reads no snapshot. On 10,000 claims: a full `Open` ~0.8
  s, an `Open` from the snapshot ~0.15-0.2 s; the bulk is parsing the store's lines. Off on wasm, with
  `KTON_NO_CACHE=1`, and for smaller stores. Tests compare an `Open` from a snapshot with a full `Open`
  at every cut of an adversarial store, line by line, across torn lines and after a `Refresh`, and
  check that a wrong offset, a line swapped with another, a span inside a line, a damaged snapshot, a
  changed store, a replaced numbering or another store's snapshot each end in a full `Open`; the whole
  registry suite also passes with every store snapshotted (`KTON_SNAPSHOT_ALL=1`). `Refresh` now
  hashes each file once instead of twice, and says "the store has no persisted numbering" when `.seq`
  is missing or unreadable: `Refresh` needs a numbering a writer persisted, so a read-only registry
  over a store without one (`OpenUnion` of a fresh clone) always reopens (kton-review on #340).
- **nekton `Registry.Refresh()`: a replaced numbering means reopen.** Positions come from the store's
  numbering (`.seq` and its epoch). If that was lost or replaced after the registry read it (deleted,
  unreadable, restored from a backup), a fresh Open numbers every line again under a new epoch, but
  Refresh kept the positions it held and numbered only the new lines from the new map, starting at 1,
  so a new line could share a position with an old one; with nothing new it kept the old epoch.
  Refresh now returns `ErrNeedsReopen` with the registry unchanged when the epoch differs. A registry
  that holds nothing numbered yet (an empty store) takes the new numbering as it is. Costs one read of
  `.seq` per Refresh: on 10,000 claims, a Refresh with nothing new takes ~26 ms instead of ~22 ms.
- **nekton `Registry.Refresh()`: read only what was appended** (kton-coordination 03.12., open cost
  step 3; design reviewed by kton-review). A registry from `Open` keeps, per store file, how far it read
  and the sha256 of those bytes. `Refresh` re-hashes each file up to that mark and settles only the
  lines after it, all files' new lines in one pass, then retries what was deferred; lines the registry
  wrote itself are not applied twice. If any file changed before its mark (shorter, gone, or other
  bytes) it returns `ErrNeedsReopen` and leaves the registry as it was. On 10,000 claims: Open ~0.7 s,
  Refresh with nothing new ~0.02 s, with 100 new lines ~0.05 s. A refreshed registry answers exactly as
  a fresh Open of the same store; a test cuts an adversarial store at every line and compares
  everything a reader can ask. That test also found that settle, run on top of held state, indexed a
  co-signature of a deferred claim on its own and lost the deferred line's signature; settle now unions
  such a line into the deferred record, as Add does. Only a whole-store `Open` can be refreshed:
  `OpenUnion`, `OpenUnionKeep`, `OpenExcluding` and `OpenForWrite` refuse, so kton-cockpit, which reads
  through the unions, gains from this only once unions are covered.
- **A nekton open canonicalizes each stored claim once** (kton-coordination 03.12., the cost of an
  open per record). Reading a claim checked its payload with `CanonJSON` and then derived its id with
  `CanonJSON` again, and parsed its predicate twice. `claim.ParseEnvelopeID` returns the statement and
  the id from one canonicalization; the registry's admission uses it and parses the predicate once.
  Admission is unchanged (a test holds `ParseEnvelopeID` to `ParseEnvelope` + `ClaimID`, refusals
  included); an open of 10,000 claims went from about 1.0 s to 0.66 s here.
- **`spectrum check` refuses an empty reference** (cockpit-verticleformat, nonmem@7.5.0 qualification
  T41). A member whose reference output is the empty content (zero bytes, `sha256:e3b0c442…`) was
  "identical" to any run that writes nothing, so it counted as fulfilled with nothing compared. SPEC
  §10 now says a conforming check MUST refuse such a spectrum, and `spectrum.Check` does, naming the
  members (`spectrum.EmptyContent`). The same hole one step further: a match that holds only because the
  normalizer maps the reference to the empty content gets the new status `normalized-empty`, which is
  not fulfilment.
- **`registry.(*Registry).CoSign(id, priv)`** (plankton; kton-cockpit kernel ask 1). Adds a signature
  over the STORED payload of a foton the registry holds. Two authors of the same work can hold
  different carried fields (a foton/v0 output `uri`: another repo, another commit), so the same id with
  other payload bytes; `Add` merges signatures only over identical bytes and answered such an envelope
  "already there" without recording its signature. CoSign refuses an id the registry does not hold and
  stored bytes that derive another id, keeps the stored carried fields, checks the result on what the
  store holds, and reports whether a signature was added (false when the key already signs it).
  `plankton author --statement v1 --add` uses it, so "your signature was added" is now true when it
  says so. kton-cockpit can delete its copy of this logic.
- **A union reader with a keep filter, and a stamp for it** (both kernels; kton-cockpit kernel ask 2).
  `registry.OpenUnionKeep(keep, dirs...)` is `OpenUnion` holding only the records whose id `keep` names
  (a pinned query run's dataset, kton-cockpit ADR-020), over the sources as they are, with no copy;
  a single source is filtered too; nekton filters on the id admission derives (a line may store none);
  a nekton claim whose seed is not kept stays unresolved, as it
  would in a store holding only the kept records. `registry.UnionStamp(dirs...)` returns each source's
  `ReadPosition` keyed by absolute path and one digest over them (`core.StampOf`): unchanged stamp,
  unchanged union, independent of source order. kton-cockpit can drop its `union-<stamp>` copies and
  their sweeping.
- **`registry.(*Registry).ChainPositions()`** (nekton; kton-cockpit kernel ask 3). Each claim's place in
  its scope's chain, from the chain the registry settled: a seed is 0, a scoped claim one more than its
  prev, a fork shares a position; a deferred or unscoped claim has none; a registry from OpenForWrite
  (only the loaded scopes) is refused. kton-cockpit's index can store
  what the kernel says instead of counting chains itself. Which claim *replaces* or retires another
  stays the application's rule (it depends on trusted signers and templates, which the kernel does not
  hold).
- **`keys.Generate(name, opts)`** (plankton `keys`; kton-cockpit kernel ask 4b). Writes a new Ed25519
  keypair as `name.key` (0600: hex seed, or the encrypted OpenSSH form) and `name.pub`, refuses an
  existing identity without `Force`, and rolls back its own write to `name.key` if `name.pub` fails.
  Options: `Encrypt` with `Passphrase`, `Seed` for fixtures (not with `Encrypt`), `Force`. It returns
  the public key and the `core.KeyWrite` of the private half (check `ModeUnenforced`). `plankton
  keygen` and `nekton keygen` now use it; kton-cockpit can drop its copy.
- **The kernel's RDF terms are exported** (kton-cockpit kernel ask 4a; MH 02.12.: kernel terms in
  the kernel, application terms stay the application's). `kton.dev/plankton/vocab` names every
  `https://kton.dev/v/` term the kernel writes - the foton projection's protocol, environment and
  condition terms, the claim projection's scope grammar, evidence, `replaces`, `registers` and DSSE
  terms, and the attribution terms of both - plus `position`, a claim's place in its scope's chain,
  which no rendering writes. An application reading the projections uses these names instead of
  minting the same IRIs. A test in each kernel renders its fixtures and fails on a term the
  renderings write that the list lacks, and on a listed term no rendering writes. Output is
  unchanged.
- **nekton `Registry.Records(since)` is in sequence order** (kton-cockpit, 03.12.). Its doc and §12
  promise sequence order, and plankton's `Records` sorts, but nekton returned the feed in held order:
  after a reopen, each scope file's claims together, then the unscoped nekton. A follower that paged
  and kept the last record's `Seq` as its cursor skipped every record of a later file numbered below
  it - in the test, 3 of 7. `Records` now returns a copy sorted by `Seq`; `nekton records` and every
  other caller see the same order.
- **Reading a nekton store without some of its scopes** (kton-cockpit ADR-023, closed scopes; MH
  01.12.). `registry.OpenExcluding(dir, scopes...)` opens a store read-only without the subnekton and
  material files of the given scopes; every other scope, the unscoped nekton and `Records(since)` come
  out exactly as in a full read, minus those scopes' records. `registry.ReadPositionExcluding(dir,
  scopes)` returns the store's position without those files and, per left-out scope, a position of its
  own (Objects and Held by the same rule) as its change signal: a record added to a closed scope after
  its close moves that scope's signal and not the store's (kton-review C2). `core.ReadPositionSplit`
  is the generic form. A scope's chain needs nothing outside its own file, which is why leaving files
  out cannot change the others.
- **`nekton verify --store` names the lines a store refuses on their own** (#287, kton-review V1 on
  #297). A line that is JSON but no valid record (`null`, `{}`, a claim id without an envelope) passed
  the line parse and was then dropped on load, counted in `Dropped()` with nothing naming it. Now
  `registry.RefusedLines(dir)` lists every line refused whatever else the store holds - no claim, a
  planted id, no signature, an invalid predicate, a claim in another scope's file, an invalid chain
  structure - with its file, line, byte offset and reason, by the same rule Open admits rows with.
  `verify --store` prints them under their own heading (`"refused"` in `--json`) and counts them
  toward exit 5. Deferred or conflicting claims, which depend on the rest of the store, are not listed.

### Upgrading from 0.5.3

- nekton `Records(since)` now answers in sequence order, as plankton's does. A follower that kept the
  last record's position as its cursor no longer skips records of a later file numbered below it.
- nekton `Open` keeps a snapshot of a store of at least 1 MiB in the user's cache directory
  (`kton/nekton-open/`) and opens from it next time. Set `KTON_NO_CACHE=1` to turn that off. A snapshot
  never changes an answer: any mismatch is a full open.
- nekton registries from `Open`, `OpenUnion` and `OpenUnionKeep` can be brought up to date with
  `Refresh()`; `errors.Is(err, registry.ErrNeedsReopen)` means open again. A held reader that reopened
  on every change can refresh instead.

## 0.5.3 — released 2026-11-30

- **`Position.Held` counts exactly what `Records` delivers** (kton-review, 30.11., reproduced against
  kton-cockpit #274). Held was computed by one generic rule in `core` that counted every line or
  object whose content hashes to its key and carries a signature - including ones the registry
  refuses and `Records` therefore never delivers. A store writer could drop a record and plant about
  120 such lines whose keys XOR to it, and a consumer keeping Held current from `Records` saw no loss.
  Now each kernel's `registry.ReadPosition` counts by its own read rule (`core.ReadPositionWith`):
  nekton by the admission `settle` uses (`admit`), plankton by the checks `apply` runs
  (`checkRecord`). A planted key is then either delivered too, and toggled into the consumer's copy,
  or not counted, so it cancels nothing.

- **A scoped claim without `prev` is structurally invalid** in `claim.ValidateChainStructure`, so
  `verify` and every read refuse it. It was checked only once its scope's seed was held, so the same
  line was deferred (and delivered) before and refused after.
- **plankton no longer reads a stray JSON file as a record.** An object file without a foton id and
  without any signature entry, or with an empty payload, was indexed as an empty record under
  `sha256("")` and delivered by `Records`. A record with a malformed signature is still indexed, as
  before, so `Unsigned()` and `--strict` see it.

- **`registry.ScopeHeads(scope, dirs...)`: a scope's heads across several stores, reading only that
  scope's files** (kton-cockpit, 30.11., for kton-review's security round 11 on their `say`). It
  returns what `OpenUnion(dirs...).Heads(scope)` and `.Unresolved(scope)` return, plus the unreadable
  line count of those files, but reads one subnekton file per store instead of settling every scope
  of every store (4-18 s on a federation). A scope's chain needs nothing outside its own file: the
  seed is filed there, every claim naming the scope is, and a seed is admitted without its parent.
- **A line filed under another scope's file is refused on load.** nekton files a claim by its signed
  scope and never anywhere else, so such a line was planted or mis-merged. Every read used to index
  it anyway, which made one scope's heads depend on every other file of the store. It is now
  counted in `Dropped()`, like any other row the store will not answer for.

### Upgrading from 0.5.2

- **Loss detection reads the kernel's position.** A consumer that uses Held to detect loss must read
  the position through the store's kernel (`registry.ReadPosition` of plankton or nekton), not
  `core.ReadPosition`, whose Held stays a change signal only.
- **Fewer rows are taken on load.** A line filed under another scope's file, a scoped claim without
  `prev` (now also before its seed arrives), and in plankton a stray JSON object without a signature
  entry or payload are refused and counted, where they were read before. Nothing nekton or plankton
  writes is affected.

## 0.5.2 — released 2026-11-25

- **A `%` that starts no `%XX` escape is refused in an IRI** (#314, kton-cockpit, found on their
  v0.5.1 bump). 0.5.1 signed a claim with the predicate `https://example.test/v/has%zz` and
  projected it unchanged; an RFC 3987 store (oxigraph) refused the whole N-Quads document for it.
  One rule, `claim.PercentEncodingValid`, is now applied when a template loads (predicate, context,
  roles), when an `iri` field value is filled in, when a claim is signed, and in the per-record
  projection. It is not rewritten as `%25`: that names a different, valid IRI another claim may use
  (#268 T1). Write `%25` for a literal `%`.
- **Every IRI a claim carries must be one as written** (#315, kton-review N1/N2 on #314). Signing
  refuses a predicate or context, and a subject `uri` that starts with a scheme, if it has a space,
  a control character, one of `<>"{}|^`\` or a lone `%` (`claim.IRIText`). A subject that does not
  claim to be an IRI (`kton video`) still signs, as SPEC §7.1 allows. "Starts with a scheme" is
  syntax only: text whose first word parses as one, such as `Note: kton video`, counts as an IRI
  and is refused; name such a subject by a URN or a hash. The per-record projection refuses such an
  IRI instead of percent-encoding it, which turned `…/a b` into `…/a%20b`, the IRI another claim may
  name genuinely (#268 T1). An object string that is no valid IRI is a literal and no longer takes
  its claim out of the projection.

### Upgrading from 0.5.1

- **Fewer claims can be signed.** A predicate, context or IRI-shaped subject with a space, a
  control character or a lone `%` is refused at signing, as is a template carrying one.
- **Some old claims leave the per-record projection.** A claim signed before with such an IRI was
  projected with the IRI encoded (or, for a lone `%`, unchanged and unloadable). `nanopub.Record`
  now refuses it and `RegistryReport` skips it by name. Its id and signature are unchanged, it
  still verifies, and it stays in its scope's chain. The published TriG and `nanopublish` keep
  their encoding, since it feeds the Trusty URI.

## 0.5.1 — released 2026-11-25

- **SPEC §12 says what happens when a deferred record settles** (kton-cockpit's question,
  25.11.). It is offered once, at its position, while unresolved; settling it later is not a
  change to the record, so `sync` does not offer it again, and a peer settles it on its own union
  or asks `claim(id)`. A participant may renumber it, but a peer must not rely on that. This
  states what the reference registry already does; no code changes.

- **A template role with a control character is refused** (kton-review, found on kton-cockpit
  #262). 0.5.0 accepted a `signerRoles` entry that resolved to an absolute IRI even when it held an
  ESC sequence, DEL, a C1 control or a line separator, and the duplicate-role refusal printed the
  role unquoted, so a caller printing `Set.Refused()` wrote the bytes to its terminal. A role must
  now be valid UTF-8 of graphic, non-space characters, and every refusal reason quotes the value.
- **The same for the rest of a template** (kton-review follow-up on #306). A predicate or context
  that resolves to text with a space, a control character or `<>"{}|^`\` refuses the template; a
  field name or enum value with a control character too (spaces stay allowed in enum values). A
  template whose name has one is skipped, not refused, so `Set.Refused()` never carries it. An
  `iri` field value with a control character is refused at signing. And `://` alone no longer
  makes an absolute IRI: the part before it must be a scheme (kton-review N2 on #301), so
  `zz:lead://x` or `://x` is not a role.

### Upgrading from 0.5.0

- **A template 0.5.0 loaded may now be refused** (#306, #307): one whose predicate or context
  resolves to text with a space, a control character or `<>"{}|^`\`, whose role is not a clean
  absolute IRI, or whose field names or enum values carry a control character. `nekton templates`
  names each refused template and why; the rest of the set keeps working. One whose name carries a
  control character is skipped. Claims already signed are unchanged and still verify: this only
  decides what can be written from now on.
- **A CURIE whose local part contains `://` now resolves** (#307, N2). 0.5.0 took any text with
  `://` as an absolute IRI, so with a declared prefix `ex`, a predicate `ex:a://b` was signed as
  written; 0.5.1 resolves it through the prefix, so a template using one signs a different
  predicate from now on. A predicate that is a real IRI (`https://…`, `urn:…`) is unaffected.

## 0.5.0 — released 2026-11-25

### Added

- **Passphrase-protected signing keys** (#277, kton-cockpit for the QM Workbench, MH 19.11.).
  `plankton keygen --encrypt` and `nekton keygen --encrypt` write `<name>.key` in the OpenSSH
  private-key form, encrypted with a passphrase (bcrypt_pbkdf at 24 rounds, AES-256-CTR): the format
  `ssh-keygen -t ed25519` writes, and `ssh-keygen -p` changes the passphrase. Only Ed25519 keys,
  the ciphers `none` and `aes256-ctr` and the KDF `bcrypt` (at most 1024 rounds) are read; anything
  else, and any other PEM, is refused by name. Every `--sign` reads
  the plain hex seed as before and the OpenSSH form, encrypted or not, including keys made by
  `ssh-keygen`. The passphrase comes from `KTON_KEY_PASSPHRASE`, which is read at start and unset so
  that processes started later do not inherit it (on Linux `/proc/<pid>/environ` still shows the
  start value, to the same user and root), else the controlling terminal (no echo; `/dev/tty`, not stdin);
  never from an argument or a file. `pubkey` and `keyid` name an encrypted key without its passphrase. The
  seed, and so the keyid, is the same in both forms. `--encrypt` with `--seed` is refused (a fixture
  key is rebuilt from its seed). For a library caller, `kton.dev/plankton/keys` has `Load(path,
  pass)` with a passphrase callback, `PublicKey`, `IsEncrypted`, `MarshalEncrypted`, and
  `TakeEnvPassphrase`/`ForgetEnvPassphrase` for a program that reads the variable. Nothing in
  the protocol, the SPEC or verification changes.

- **A template can say who is meant to sign it and which scopes it is meant for** (#300, ui-design
  for MH's architecture view, MH 25.11.). Two optional template keys: `signerRoles`, a list of
  opaque role IRIs or CURIEs (resolved through the alias file), and `scopes`, a list of scope seed
  IRIs (`https://kton.dev/o/<64-hex>`; absent means any scope). Both are advisory, like `target`:
  signing, verifying and the store ignore them, a claim from the template is the same with or
  without them, and kton grants no permissions. A reader compares them with the signers and scopes
  it observes. `nekton templates --show` prints them. An empty role, a role that does not resolve
  to an absolute IRI (a bare word, an undeclared prefix, spaces or `<>"{}|^`\`), a role or scope
  named twice, or a scope that is not a seed IRI refuses that template with the reason. A template without the
  keys keeps its id.

- **`nekton verify --store` names the store lines that do not parse** (#287 part 1, kton-review N2).
  `Unreadable()` gave a count and the warning only the file, so repairing a store meant finding the
  line yourself. It prints each line's file, line number, byte offset, first bytes and parse error
  (`--json` for the same as data), reads the files without opening the store, and changes nothing:
  exit 0 when every line parses, 5 when some do not. `registry.UnreadableLines(dir)` is the same
  list for a library caller, decided by the same rule as the count, so the two cannot disagree. The
  skip warning now points at the command.

### Upgrading

- **The kernel's first dependency outside the standard library**: `golang.org/x/crypto` v0.33.0,
  of which only `x/crypto/blowfish` is used, plus `x/term` (and `x/sys`) for the passphrase prompt.
  It is required by `kton.dev/plankton` and imported only by the new `keys` package; `core` and
  every package a verifier uses stay standard-library only, and no kernel package depends on
  `x/crypto/ssh`, for any target (both checked by `scripts/check-import-direction.sh`). The OpenSSH
  key format is read and written by the kernel's own Ed25519-only reader (`keys/openssh.go`), over
  `bcrypt_pbkdf` copied verbatim from `x/crypto/ssh/internal/bcrypt_pbkdf` v0.33.0 (BSD-3-Clause,
  its licence beside it) and the standard library's AES-CTR: `x/crypto/ssh` would have brought the
  whole SSH protocol into the kernels and their WebAssembly builds for one key format (MH 23.11. on
  #277). v0.33.0 is the newest `x/crypto` release that keeps the `go 1.22` floor.

## 0.4.3 — released 2026-11-23

- **A declared step is projected as `nk:declared`** (#292, kton-cockpit, MH 21.11.). A foton whose
  `protocol.descriptor.declared` is a string - `hand` (a person stated the step) or
  `heuristic:<name>` (a tool inferred it) - carries `nk:declared "<value>"` in its record quads
  (`rdf.RecordOf`, `Record`) and in `plankton export --rdf`. A foton without it carries none: it was
  not declared by its signer, which does not make it observed. SPEC 6.2 names the field, the
  vocabulary lists the term. The kernel does not act on the value, and the field is covered like the
  rest of the descriptor, so no existing id changes; a declared foton's projection gains one triple.

## 0.4.2 — released 2026-11-20

### Upgrading from 0.4.1

- **`nekton mirror` and `kton mirror nekton` fail on a peer store with a line that does not parse**
  (#286, #287). They copied the rest and exited 0; now they copy the rest, name the count and exit
  non-zero with "this copy is INCOMPLETE". A script that mirrors from such a store sees the failure.
  Look at the line first: resolve a merge conflict; a torn last line can be removed.

### Added and changed

- **A nekton store line that does not parse is counted** (#286, kton-review F2, via kton-cockpit). It was
  skipped with a warning and was in neither the index, `RawRecords` nor `Dropped`, so a reader could
  not tell that a store was short by it. `Registry.Unreadable()` reports how many lines `Open`,
  `OpenUnion` (over every source) and an `OpenForWrite` scope load skipped; a reader that needs the
  whole store refuses a non-zero count, as for plankton's `Degraded()`. `nekton mirror` reports such
  peer lines and fails with "this copy is INCOMPLETE", as it does for a refused claim; `kton mirror
  nekton` does the same (#287).

## 0.4.1 — released 2026-11-20

### Upgrading from 0.4.0

- **An alias file that a template could be redirected through is refused when it loads** (#278): a
  template alias named like a template, a prefix named `urn`, `tag`, `did`, `mailto`, `http` or `https`
  (any case), or a term whose name is an absolute IRI. Rename the alias; nothing else changes.

### Added and changed

- **`Registry.AddAll` adds a batch of claims in a few write-lock stretches** (#281, kton-cockpit). Each envelope goes
  through `Add` as before. A stretch ends after the claim that takes it past about 2 s, and the lock is
  then left free for 20 ms, so a reader's open waits for one stretch, not for the whole batch; each stretch reads the scope files and the position map once and
  writes the position map once, where N `Add`s re-read both per claim. The store ends up byte for byte as N
  `Add`s leave it. 2000 claims into one scope: 10.3 s one by one, 0.5 s as a batch; 16,600 claims: 5.1 s.
- **Opening a nekton store checks each stored claim once, not twice** (#279, kton-cockpit). Replay admitted
  every row and then admitted it again while indexing it; an open is about 1.6x faster (2000 claims
  in one scope: 274 ms -> 175 ms). Writing a claim no longer decodes every line of its scope file to
  look for earlier lines of the same claim.
- **An alias file can no longer redirect what a template signs** (#278, kton-review). A template alias
  that takes a template's own name, a prefix named after an IRI scheme (`urn`, `tag`, `did`,
  `mailto`, `http`, `https`, any case) and a term whose name is an absolute IRI are refused when the
  alias file loads. An absolute IRI is never resolved further, so a template predicate such as
  `urn:qm:approves` is signed as written; `--template` finds an exact template name before an alias.
- **Writing the position map (`.seq`) retries a rename that Windows refuses for a moment** (plankton
  core, #281): a reader holding the file open made a write fail with "Access is denied".

## 0.4.0 — released 2026-11-19

### Upgrading from 0.3

- **A 0.2 per-claim nekton store is refused** (no migration before 1.0). Open it with nekton 0.3 or
  re-create it from its envelopes with `nekton add`; the error names the first such file.
- **Every nekton store has a root scope** (#213). `nekton init` creates it (`--name` pins its name);
  a store without one gets it on its first write. Unscoped claims are chained under the root and a
  scope seeded without `--parent` hangs under it, so tools that read a seed's parent now see the
  root where they saw none. `nekton verify --root` reports the chain.
- **Content IRIs are lower case** (#262). A `sha256:` address given in upper case projects to the
  same `https://kton.dev/o/<hex>` IRI as its lower-case form; a triple store loaded from an older
  projection may hold a second, upper-case IRI.
- **The nanopub projection asserts every subject and attributes every verified signer** (#253, #210):
  a claim with several subjects or co-signatures exports more triples than before.
- **Ids are reproducible only with a pinned root** (#213). The first write into a fresh store creates
  a root named `root/<random>` at the current time, and seeds without `--parent` and unscoped claims
  hang off it, so the same `nekton seed … --add --when T` gives a different id on every run. A corpus
  that must rebuild to the same ids runs `nekton init --sign K --name N --when T` before its first write.
  A seed's registration entry in the root carries the seed's own `--when`, not the wall clock, so
  the root chain rebuilds too.
- **Templates are checked harder** (#255, #257). A field type the kernel does not know is refused at
  load (0.3 signed it): use `integer`, `iri` or `string`. A field of its own named `replaces` is
  refused too, since `replaces` is reserved for the claim this one replaces: rename it. Templates are
  federated data, so this can break other people's templates.
- **A subject with a broken %-escape is skipped from the nanopub registry projection** (#268) and
  named in the report; 0.3 escaped it into another IRI.

### Changed

**Verifying against trusted keys checks the named key first** ([#247](https://github.com/kton-protocol/kton/issues/247)).
`export --trust-keys` (both kernels), the RDF and nanopub attribution, reproductions and
`core.VerifiedSignerKeyID` checked every signature against every trusted key, rebuilding the PAE for
each. `core.VerifiedKeys(env, keys)` builds it once and tries each signature first against the trusted
key its keyid names; only a signature with an empty, unknown or wrong keyid falls back to the other
keys. The answer is the same as before (a test compares it with per-key `Verify` over hinted, unhinted,
mis-hinted, forged-hint and co-signed envelopes); the keyid stays a hint (SPEC §8). With 7 trusted keys
and one signature: 65 µs instead of 444 µs per record.

### Removed

**nekton no longer reads or migrates the per-claim store layout of 0.2** (core round: no backwards
compatibility before 1.0). Stores written before subnekton files (`objects/<algo>/<hash>.json`, one
file per claim) were read and migrated on the first write that touched a record. That code is gone. A
store that still holds such a file is refused when opened, with the file named - never read as though
the records were absent. Re-create it from its envelopes (`nekton add`), or read it with nekton 0.3. A
stray `.json` that is not a record file does not block a store.

### Fixed

**Two diagnostics say what is wrong** ([#186](https://github.com/kton-protocol/kton/issues/186)). A
template file with a JSON mistake (e.g. `"fields": []`) was skipped with "it declares no fields,
predicate or predicateType, so it is not a template"; the note now gives the parse error
(`template.Set.SkipReason`). A known flag at the end without its value (`plankton producer <id>
--source`, `--sources-file`, `plankton reproduces <a> <b> --via`) was reported as an unknown flag; it is
now reported as a flag that needs a value.

**RDF projection follow-ups from the #206/#207 review** ([#210](https://github.com/kton-protocol/kton/issues/210)).
- `nanopub.RegistryReport` skips a *deferred* claim (its seed or prev is not held) and names it, where
  it was rendered like any claim; and renders a co-signed claim once, with every signature, where the
  feed's one line per co-signature rendered it once per signer - so `RegistryReport`'s count for a
  store with co-signed claims is lower than before.
- A claim is attributed to every trusted key that verifies it (`prov:wasAttributedTo` each), as
  plankton does since #207; it was the first one only. An empty declared keyid no longer falls onto a
  shared `agent/` node: the claimed signer is the first non-empty keyid, else the slug of `by`.
- Structured values: an empty list is `rdf:nil` (it disappeared), a list inside a list is its own
  `rdf:Seq` node with members `rdf:_1`, `rdf:_2`, … (its items were flattened into the parent field).
  Flat lists project as before.
- A `%` that does not start a `%XX` escape: in a value, `iriEsc` escapes it (it made an invalid IRI);
  a subject carrying one is no IRI and is skipped and named, because escaping it would turn
  `urn:x:%zz` into `urn:x:%25zz`, another subject's IRI.
- plankton RDF: with trusted keys and none verifying, `nk:signerVerified false` is emitted even when
  the declared keyid is not hex (the claimed signer is then not named).
The Trusty URI of a nanopublication changes only for claims with an empty or nested list, several
trusted signers, or an empty declared keyid.

**A claim about a `urn:`, `tag:`, `did:` or `mailto:` subject projects to RDF** (#245). The nanopub
projection took a value as an IRI only if it began with `sha256:` or contained `://`, so a subject
like `urn:werk:x` became a literal in subject position: invalid RDF. `nanopub.Record` refused the claim
(`"urn:werk:x" is not an absolute IRI`), and an index that skips refused records lost it. A subject is a
Ref (SPEC §3), so every absolute IRI (RFC 3987: a scheme starting with a letter, `:`, a non-empty rest,
no space or forbidden character) is now an IRI, after the `sha256:` mapping. `Registry` skips a claim
whose subject is still not one instead of emitting a document a parser rejects. Object field values keep
their rule: they are untyped text, and `Note:foo` is an absolute IRI by syntax alone. The Trusty URI of
a nanopublication changes only for a subject that was not `://`-shaped, whose quads were invalid before.

**nekton: a store being created could not be opened in parallel** ([#251](https://github.com/kton-protocol/kton/issues/251)).
The `objects/.format` marker was written with `os.WriteFile`, which creates the file empty first, so a
process opening a store another process was creating read an empty marker and refused the store. It is
now written through a temp file and a rename.

**The nanopub projection asserts every subject of a claim** ([#253](https://github.com/kton-protocol/kton/issues/253)).
A claim signed about several subjects was asserted only about the first, in the published TriG, in the
signed graph and in `nanopub.Record`, and `nekton show` printed only the first. Each subject now gets its
own triple with the same predicate and object. A single-subject claim projects byte for byte as before;
a multi-subject claim gets a new Trusty URI, because its signed graph now holds every subject.

### Added

**Conditional fotons are marked in every plankton export** ([#224](https://github.com/kton-protocol/kton/issues/224)).
The per-record quads marked a conditional foton (#212); the JSON graph and the Turtle export did not, so
a view or query built on them showed it as an ordinary activity. The JSON graph now carries
`conditional: true` and `conditions` on the foton; the Turtle carries `nk:conditional true` and one
`nk:condition [ nk:conditionKind …; nk:conditionRef … ]` per condition, the terms the per-record quads
use. `verifiedSigners` still says only who signed; it is not a reproducibility statement.

**Environment and locator material travels and is shown** ([#225](https://github.com/kton-protocol/kton/issues/225)).
`plankton mirror`, `nekton mirror` and `kton mirror plankton|nekton` now carry a record's verification material (SPEC §8.1) with it,
skipping what the peer already holds (`Registry.CarryMaterial`): `kton-env/v1` and `kton-locator/v1`
were lost on a peer, so a fact a covered `envRef` used to carry before #223 went missing. `plankton
show --trust-keys D` (and `--json`, field `carried`) lists, per trusted producer, the concrete
environment it ran in and where its copies live, and says when producers ran in different
environments. A `reuse` hit from a foton/v1 record that declares an environment class carries
`qualification: "required"` and `envClass`, so the SPEC §6.5 obligation - a trusted qualifies-as claim
for the concrete environment - is on the answer.

**Writing a claim no longer opens the whole store** ([#248](https://github.com/kton-protocol/kton/issues/248)).
`nekton claim/annotate/seed --add` opened the registry first - read, parsed and indexed every
subnekton - and then appended one line: about 1 s at 1k claims, 72-126 s at 100k. A write registry
(`registry.OpenForWrite`) loads only the scope file of each claim it adds: everything `Add` needs for
one claim (its twin, its scope's seed, its prev) is there, because the scope is part of the signed
payload. `registry.WriteTo(dir, spec, key)` is the whole write path on it, and the CLI uses it. The
result on disk is byte-identical to a full Open + Add (test); a record on disk without a position yet
(an unopened merge) makes the write fall back to a full Open, so numbering stays as a full Open gives
it. A write registry loads every scope file the write touches before it stores
anything, so that fallback never lands between storing a seed and registering it, and it refuses a
0.2 per-claim store exactly as Open does. Measured: one write beside 5000 claims, 30 ms instead of 756 ms.

**The root nekton: a store's unscoped claims are chained, and its subnektons registered** ([#213](https://github.com/kton-protocol/kton/issues/213)).
The root of a nekton store was a bag: unscoped claims had no signed order, and a mirror or copy that
dropped one went unnoticed. Now every store has a root, an ordinary scope opened by a seed signed by
whoever creates the store (`nekton init --sign key`, or the first `--add` write into a store without
one). A claim written with `--add` and no `--scope` is chained under the root (`scope` = root, `prev` =
the entry this store appended last), so removal or reordering is detectable as in any scope. A new seed
without `--parent` names the root as parent and is registered in the root chain (`nk:registers`).
`nekton verify --root [--json]` reports the chain, the registered subnektons and whether each is held,
and forks: two copies of a store that both keep writing fork the root, which is reported and never
rejected; a mirrored entry does not move the local head. Only the store's own chain counts - the path
from the entry it appended last back to the root seed: the head moves only on the store's own writes
(`Write`, `RegisterSubnekton`), never on `add` or mirror, and entries anyone else filed under the root
are reported as off-chain. The root seed's scope name is `root/<random>`, so two stores never share a
root (`nekton init --name` pins it for a corpus that must rebuild to the same ids). Ingest, `add` of signed envelopes and mirror
never create or extend a root. Library: `Registry.Write` (the same write path for linked writers such as the cockpit's say: `Place`,
sign, `Add`, register), `Place`, `CreateRoot`, `RegisterSubnekton`, `Root`, `RootHead`, `SetRoot(id, head)`, `Chain`, `OffChain`, `Forks`,
`Registered`.
SPEC §7.4 (Root, Fork), vocabulary `nk:registers`.

**Diffs: `Position.Held` and `rdf.RecordOf`** ([#260](https://github.com/kton-protocol/kton/issues/260)).
`Position` (#233) now also carries `held`: the XOR of sha256(key) over every distinct record key on disk
(a plankton object file's name, a nekton line's `claimId`), computed without opening the store. A
consumer that follows a store by `Records(since)` takes `held` from the `Position` it read with its last
full read as its baseline, and adds every new key with `core.HeldWith` and `registry.HeldKey`; if the store's `held` differs from it, something was removed from outside (a git
checkout or merge: the kernel never removes), and the consumer reads again from 0. Twins and
co-signatures share a key and never change it. A key counts only where the content proves it (a line whose payload
hashes to its claimId, an object file whose record derives its name) and that carries at least one
signature, as `Add` requires: `Records` never delivers an unsigned record, so counting one made a
consumer re-read for ever. `held` detects loss, not a
forger with write access to the store: XOR is linear. `rdf.RecordOf(envelope)` gives a foton's per-record quads
from the envelope alone, as `nanopub.Record` already does for claims; `registry.ParseFotonEnvelope`
decodes a foton envelope as ingest does.

**One content IRI, and claims about claims, written down** (core round). SPEC §14 states that every RDF
projection names a content address `sha256:<hex>` (a file, a foton, a claim) by the one IRI
`https://kton.dev/o/<hex>` with the hex in lower case (the nanopub faces copied an upper-case address
as given, so `sha256:ABAB…` and `sha256:abab…` were two IRIs); a projection format's own names (Trusty URI, graph names) are bound to it by
`prov:wasDerivedFrom`. A claim id as a subject (§7.1) already worked; a test now holds that a review
of a claim is found by `About(<claim id>)` and that its RDF subject is the IRI the reviewed claim's
nanopub derives from.

**Condition kinds `manual` and `llm`** ([#249](https://github.com/kton-protocol/kton/issues/249)).
Two more conventional `kind`s for a conditional foton (SPEC §6.2, `spec/vocabulary.md` §2): `manual`, a
step a person did (`ref` names the procedure, never the person), and `llm`, a step a language-model agent
did (`ref` = the model or agent id where known). `llm` covers the model call; `network` is added only if
the step also read other remote state. Vocabulary only: the kernel acts on the presence of `conditions`.

**A foton's protocol descriptor is in the RDF** ([#240](https://github.com/kton-protocol/kton/issues/240)).
`rdf.Record` and `plankton export --rdf` carry the descriptor whole, as one literal in canonical JSON,
`nk:protocolDescriptor`, so a question like "steps whose command matches a pattern" can be asked with
`REGEX` or `CONTAINS`. It is covered (it hashes to `protocol.ref`); the kernel does not interpret it. A
foton without a descriptor carries none.

**A scope seed's parent is projected** ([#239](https://github.com/kton-protocol/kton/issues/239)). A seed
that names its parent (`nekton seed --parent`) now projects `<urn:nekton:scope:<name>> nk:parent <parent>`
in its assertion: the parent seed's IRI, or the parent URI. A study > project > programme hierarchy is
then walkable in SPARQL. Applies to the TriG export, the signed nanopub quads and `nanopub.Record`. A
seed with a parent gets a different Trusty URI; seeds without one are unchanged.
**`nanopub.RegistryReport` names what a registry projection skipped** ([#245](https://github.com/kton-protocol/kton/issues/245)). `nanopub.Registry` dropped a
record it could not project without a trace, so a triple store loaded from it was incomplete and
nobody knew. `RegistryReport` returns the same TriG and count, plus one `Skipped{ClaimID, Reason}` per
record left out. `Registry` keeps its signature.

**Templates say when a claim replaces an earlier one** ([#257](https://github.com/kton-protocol/kton/issues/257)).
A template may declare `"replace": "previous"`: the signing tool then fills the reserved field
`replaces` with the id of the claim this one supersedes. `replaces` takes only a claim id, a template
that declares it must make it a `ref`, and an unknown `replace` value refuses the template. The kernel
does not look the previous claim up; that is the signing tool's part. A value is signed normalised (`SHA256:5F2B…` as `sha256:5f2b…`), and it projects under
the reserved term `nk:replaces` (spec/vocabulary.md), whatever an alias file maps the name to.

**Template field types `integer` and `iri`, and unknown types refused** ([#255](https://github.com/kton-protocol/kton/issues/255)).
A template field's type was any string, and `Spec` checked only `ref`, `enum` and `file`, so a value of
a field meant as a number or an IRI was signed unchecked and a typo in a type went unnoticed. `integer`
now refuses a value that is not an `xsd:integer`; `iri` takes an IRI or a CURIE or term the alias file
resolves, and signs the resolved IRI. A claim template that declares a type the kernel does not know
is refused at load, by itself, with the reason named; the rest of the set keeps working.

## 0.3.0 — released 2026-10-23

### Added

**`foton/v1`, the canonical form** ([#208](https://github.com/kton-protocol/kton/issues/208)). The same
work recorded by two producers is now the same record with both signatures. In v0 that failed silently
whenever the producers differed in input order or carried a locator: the payloads differed, the registry
kept the first and answered "already there". v1 orders inputs and outputs by path (UTF-8 bytes), carries
no `uri` and no `specVersion` in the signed bytes, leaves out an absent descriptor, and includes its
version in the id, so it never contends with a v0 twin. Potentials work on v1: an unbound slot is a subject
without a `digest`. **A registry admits a v1 payload only if it is
byte-identical to the canonical statement derived from its record**, so two tools that serialise the
same statement differently, or a field this kernel does not know, cannot take the record from the
honest producers. `foton.Spec.Statement = "v1"`, `plankton author --statement v1`. SPEC §6.3, §6.6.1,
§16. PoC: `security/attacks/v1-payload-variant.sh` (gated).

**Locators as material: `kton-locator/v1`** (#208, SPEC §8.1). Each producer signs where its copies of a
record's files live, as verification material bound to the foton id; `foton.SignLocators`,
`foton.ReadLocators`. `plankton author --statement v1 --located P=URI --add` attaches them.

**RDF projections as library packages** ([#204](https://github.com/kton-protocol/kton/issues/204)).
`kton.dev/plankton/rdf` (`Turtle`, the lineage as PROV) and `kton.dev/nekton/nanopub` (`NewContext`,
`RenderTrig`, `Registry` for a whole registry as one TriG document). Before, both lived in
`package main` of the CLIs, so a linking caller could not project a registry for a triple store without
a second mapping. The CLIs call the packages.

**Structured claim values reach the RDF** (#204). A claim object field holding an object or a list
was projected with Go's `%v`: `{"role": "step"}` became the literal `"map[role:step]"`, signed but
unreachable by any query. Both projections (published TriG and signed nanopub quads) now unfold it
the same way into named nodes `sub:o.<field>`.

**`plankton export --rdf` attributes a co-signed foton to every signer it can verify**
([#205](https://github.com/kton-protocol/kton/issues/205)). A foton done twice with byte-identical
outputs is one record with two signatures, which is the evidence of the reproduction. The projection
wrote `prov:wasAttributedTo` for the first trusted key only, so a query for "who ran this" saw one
producer. Now there is one per trusted key that verifies the envelope, each once. An empty keyid on the
first signature no longer suppresses the attribution.

**Reuse hits assembled in the library** ([#218](https://github.com/kton-protocol/kton/issues/218)).
`Registry.ReuseHits(actionKey)` returns one `ReuseHit` per competing match: foton id, declared signer
(the envelope's keyid hint), outputs, and `verification: "unchecked"`. Before, `plankton reuse` built
these rows itself and a linking caller had to rebuild them. `plankton reuse` prints the library's rows;
its output, prose and `--json`, is byte-for-byte unchanged.

**Spectrum fulfilment as a library** ([#216](https://github.com/kton-protocol/kton/issues/216)).
`kton.dev/plankton/spectrum`: `Spectrum`/`Member` (the manifest), `Check(registry, spectrum,
candidates)` with a status per member and `Result.Outcome()` (fulfilled, incomplete, failed). Before, it
lived only in `package main` of the CLI, so a linking caller had to shell out or reimplement it. The
per-member comparison is `Registry.Reproduces`, the rule `plankton reproduces` applies. `plankton
spectrum check` calls the package; its output and exit codes are unchanged. `plankton spectrum check
--json` prints the same answer as JSON (the statuses per member and the outcome), with the same exit
code.

**Conditional fotons** ([#212](https://github.com/kton-protocol/kton/issues/212), SPEC §6.2). A step that
read state no input pins (a database, the network, the clock) can now be recorded and marked
`protocol.conditions: [{kind, ref?}]`, `foton/v1` only. The mark is covered: a conditional foton never
shares an action key with the unconditional computation, nor with the same step against another
database. It never counts toward `reproductions` (↻N), a conditional normalizer is not followed to an L1
match - neither when the application foton carries the mark nor when the potential it is named by does -
and a `spectrum check` fulfilment cannot rest on one (new statuses `reference-conditional`,
`candidate-conditional`; a spectrum whose normalizer is a conditional potential is refused). `reuse`
marks the hit (`conditions` in `--json`), `show` lists the conditions, and `lineage`, `reproductions` and
`spectrum check` say when the answer rests on one upstream (`dependsOnConditional`). `plankton author --statement v1
--condition KIND[=REF]`; `core.Condition`, `Foton.Conditional()`, `Registry.ConditionalIn`. A `foton/v0`
statement carrying `protocol.conditions` is refused. PoC: `security/attacks/conditional-merge.sh`
(gated).

**A cheap registry position** ([#233](https://github.com/kton-protocol/kton/issues/233)).
`registry.ReadPosition(dir)` (plankton and nekton; `core.ReadPosition`) and `plankton position` /
`nekton position [--json]` give `{epoch, maxSeq, objects}` without opening the store. `objects` is a
sha256 over the path, size and modification time of every file under `objects/`, so a record that
arrived by git merge, which has no position until a writer opens the store, still changes it. Equal
positions mean nothing changed; any difference means open the store and apply `records --since`, from
0 when `epoch` differs or when `objects` changed while `maxSeq` did not. `objects` covers every file
`Open` reads, dot paths and symlinks included. `plankton add` of a record already stored, byte for byte,
no longer rewrites it, so re-adding moves no position.

**A per-record RDF projection with attribution apart** ([#232](https://github.com/kton-protocol/kton/issues/232)).
`rdf.Record(reg, fotonID)` and `nanopub.Record(ctx, envelope)` return one record's own quads as
canonical N-Quads. They take no keys and include no signature data, so they are the same bytes on every
machine and for every signature set. `rdf.Attribution` / `nanopub.Attribution(…, keys)` return one graph
per key that verifies the record (`https://kton.dev/attribution/<record hex>/<keyid>`: `prov:wasAttributedTo`,
`nk:signerVerified true`, and for a claim `pav:createdBy` / `dct:creator`). An index stores each record
once and selects attribution graphs by trusted key at query time; no attribution graph means
unverified. A conditional foton carries `nk:conditional` and its conditions in its own quads. Every own
quad of a foton is in its own graph `https://kton.dev/o/<hex>`, and every own quad of a claim in one of
its four nanopub graphs; none is in the default graph. Batch forms `rdf.Records`, `nanopub.Records`;
`nanopub.NewRecordContext` builds a context without keys. The nekton record path uses a stricter term
rule than `nanopublish` (whose quads feed the Trusty URI and are unchanged): a value is an IRI only if
it is a valid content hash or absolute IRI, control characters are escaped, unsigned envelopes are
refused.

### Changed

**`plankton export --rdf` writes `nk:signerVerified false` only when keys were given** (#232). Without
`--trust-keys` nobody was asked, and `false` read as checked and failed; the claimed signer is still
carried as `nk:claimedSigner`. This is the rule nekton's projection already followed.

**`plankton author --env-ref` is carried when a class is declared on `foton/v1`**
([#211](https://github.com/kton-protocol/kton/issues/211), SPEC §6.5, §8.1). With `--environment` and
`--statement v1`, the concrete environment no longer goes into the descriptor: it travels beside the
record as signed `kton-env/v1` material (`foton.SignEnv`, `foton.ReadEnv`), and needs `--add`. Two runs of
the same computation in two images of one class now have one action key and one record, which both
producers co-sign. Without `--environment`, and on `foton/v0`, `--env-ref` stays covered as before.
`foton.ReadEnv` reads the material only on a `foton/v1` record with a class and only from a key that
also signed the record. `--environment` must now be a whole content hash (`sha256:` alone was accepted).
PoC: `security/attacks/envref-collision.sh` (gated).
Existing records keep their ids. For new v1 records written with a class, the foton id and the action
key differ from a record of the same work written before this change: the two never hit each other in
the cache.

**Builds from `main` say `0.3.0-dev`** ([#227](https://github.com/kton-protocol/kton/issues/227)). `kton`,
`nekton` and `plankton version` printed `0.2.1` from three literals. They now print one constant,
`core.Version`.

**The projection of some claims changes, and with it their Trusty URI** (#204). A re-rendered claim
whose object holds a number (now `1000000`, where `%v` wrote `1e+06`), a `null` (now `null`, was
`<nil>`) or a structured value (now unfolded into named nodes, was `"map[...]"`) projects to different
RDF than before, so its Trusty URI changes. No record identity changes: claim ids and foton ids are
computed from the signed statement, not from the projection.

### Fixed

**A dangling record link no longer fails the whole plankton registry**
([#236](https://github.com/kton-protocol/kton/issues/236)). A file named like a record that cannot be
read at all (a dangling symlink a checkout brought, a missing permission) failed `Open`, so every read
over every good record failed with it. It is now skipped, named on stderr and counted as degraded, like
a corrupt record, and `--strict` still refuses the read. nekton already skipped it.

**The normalizer comparison uses one spelling on both sides**
([#226](https://github.com/kton-protocol/kton/issues/226)). `spectrum check` and `reproduces --via`
normalised the normalizer they were asked about, but not the indexed `protocol.ref` of a v0 normalizer
without a descriptor, which v0 keeps as written. Since #217 a padded or bare query fulfilled while an
upper-case or bare indexed ref no longer did. Both sides are now canonical; `spectrum check` prints the
canonical spelling. `spectrum.Check` documents that it does not verify signatures (SPEC §8).
A conditional potential named by its `protocol.ref` instead of its foton id is no longer followed
either (`Registry.ConditionalPotential`): `reproduces --via <ref>` reached L1 and `spectrum check`
fulfilled through it.

**An environment class has one spelling** ([#230](https://github.com/kton-protocol/kton/issues/230)).
`plankton author --environment` accepted upper-case hex and covered it as given, so one class was two
classes and the same work two ids. It now requires `sha256:` and 64 lowercase hex, on v0 too, and refuses
anything else rather than lowercasing it. `foton.ReadEnv` requires the record's class to be a content hash.

**The nanopub export is byte-stable when two prefixes share a namespace**
([#214](https://github.com/kton-protocol/kton/issues/214)). An alias set that declared a second prefix
for a namespace the projection already knows (`dcterms` beside `dct`) let map order pick which prefix an
IRI got, so the same claims exported to different TriG bytes from run to run. Ties are now broken by
prefix name.

## 0.2.2 — not released separately; everything below ships in 0.3.0

### Security

**A seed's scope name could open graphs of its own in `nekton export --nanopub`** ([#200](https://github.com/kton-protocol/kton/issues/200)). The scope name
is signed record data, but the export wrote it unescaped into `<urn:nekton:scope:...>`, the one
record-derived IRI the earlier injection fix had not routed through escaping. A name containing `>`
and a newline closed the IRI and the assertion graph, and could add, for example, a provenance graph
with an attribution no trusted key established. The scope subject now goes through the same escaping
as every other IRI. `nekton nanopublish` was not affected. PoC: `security/attacks/seed-scope-trig.sh`
(gated).

### Added

**`plankton export --trust-keys <dir>`: the JSON export says who signed, the way `nekton export`
does.** A consumer that needed to know which fotons a trusted key signed had to open every envelope
and verify DSSE itself - a second implementation of the signature check outside the kernel. Each
foton now carries `keyids` (self-declared, unverified), `verifiedSigner` / `verifiedSigners` (every
trusted key that actually signed, so co-signing producers are all reported) and `signerVerified`:
`verified`, `failed`, or `unchecked` without `--trust-keys` - the same three words as `nekton
export`. `inputRefs` / `outputRefs` (hash and path as this foton recorded them) and `descriptor`
are added so a consumer never has to read the envelope for them; `files[].paths` is a union over
all fotons and cannot say which name a hash had in one of them.

### Changed

**`plankton export` emits one row per foton, sorted by id.** It iterated the arrival feed, so a foton
whose signature was unioned from a second producer could be exported twice, and with one key trusted
the two rows would carry contradictory verdicts - the defect `nekton export` fixed for claims in
0.2.0. It now iterates the indexed fotons (`FotonIDs`), as `export --rdf` already did. Consumers
that relied on arrival order get id order.

### Fixed

**One claim no longer makes an export unparseable** ([#201](https://github.com/kton-protocol/kton/issues/201)). String literals escaped only `\ " \n \t`; a raw
carriage return in a claim value is not allowed in a Turtle string, so the whole document failed to
parse. Every control character is now escaped. This changes the text of the export, not any literal's
value. A local name starting with `-` or `.`, or ending with `.`, is no longer emitted as a prefixed
name (Turtle refuses it) but as a full, escaped IRI.

## 0.2.1 — released 2026-09-17

### Fixed

**A stored claim id is derived, never declared** ([#197](https://github.com/kton-protocol/kton/issues/197)).
nekton's replay admission compared a row's stored `claimId` to the id its envelope derives **only
when the stored one was nonempty**, so the empty string passed as an identity. Neither JSONL nor
legacy loading requires the field. Two distinct signed claims whose rows carried `"claimId":""` —
or no such property at all — collapsed onto one key:

```
Len()=1  len(Records(0))=2  Dropped()=0
Claim(idA) found=false   Claim(idB) found=false   both feed rows: claimId=""
```

Neither claim was retrievable by its real id, both were published to peers under the empty one, and
nothing was reported as rejected. No forged signature is needed: the trigger is a malformed stored
row arriving through filesystem or git federation. The admission gate now returns the **derived**
id and every caller keys on that. A nonempty stored id that disagrees is an assertion and is still
refused; an absent one is a missing cache — incomplete, not invalid (SPEC §11) — and is derived.

Reported by @rschmidt-scinteco (MAIN-FU-01), reviewing `e48c668..7ce67ed`.

### Changed

**`go install` now works for all three modules.** `nekton` and `kton` carried
`replace kton.dev/plankton => ../../reference`, and `go install` refuses any module with a replace
directive. The workspace (`go.work`) already resolves the in-repo dependency on its own, so the
replaces were redundant for every build in this repository and blocking for every build outside it.
They are gone; each module now requires the published version of what it depends on:

```sh
go install kton.dev/plankton/cmd/plankton@v0.2.1   # Go 1.25 or newer
go install kton.dev/nekton/cmd/nekton@v0.2.1
go install kton.dev/kton/cmd/kton@v0.2.1
```

The cost is that the three modules must now be **tagged in dependency order** — plankton, then
nekton, then kton — because a module cannot require a version that does not yet exist. Local
development is unaffected: inside the workspace the `use` directives still win over the requires,
so a change to plankton is visible to nekton immediately and without a tag.

## 0.2.0 — released 2026-09-17

### ⚠️ Known limitation in 0.2: a claim can lose a signature when the same claim arrives twice

**Not fixed in this release.**

A claim id is `sha256(canon(Statement))`, so two DIFFERENT serializations of one statement — a
compact one and a pretty-printed one, say — share a claim id while carrying signatures over
**different literal payload bytes**. A DSSE signature stands over `PAE(payloadType, payload)`, so
these are two genuine signatures over two genuine byte strings, neither of them wrong.

nekton's signature union correctly refuses to attach a signature to bytes its owner did not sign.
Persistence then misreads that refusal as *nothing new to store*:

```
Add A (compact, key A):  isNew=true   err=<nil>
Add B (pretty,  key B):  isNew=false  err=<nil>     <- reported as a duplicate
same claim id:           true
after reopen:            1 signature, key A only
BySigner(A)=1   BySigner(B)=0
```

Reverse the arrival order and the result reverses with it: `BySigner(A)=0  BySigner(B)=1`.

**What this costs you.** The second signer's evidence is gone, and nothing says so — `Add` returned
success. Because the outcome depends on which serialization arrived first, **mirroring is
order-dependent**: two peers that ingest the same two envelopes in different orders end up retaining
different signatures, and a consumer's ability to verify against the key *it* trusts becomes an
accident of replication order. This is loss of signing evidence, not signature forgery: nothing here
lets anyone produce a signature they could not otherwise produce.

**What you can do now.** Within one authoring toolchain the payload is canonical every time, so the
case does not arise: it needs two producers, or a hand-assembled envelope, signing the same statement
in different spellings. If you federate signed claims from parties you do not control, and you rely
on a specific signer's endorsement being present, verify that signer against the envelope you
received rather than against the merged store.

**Why it is not fixed here.** The fix is a storage decision — preserve distinct signed envelope
variants under one canonical claim id, and union signatures only where the signed bytes actually
match — and it changes how claims are persisted. Rushing it risks exactly what it is meant to
prevent: canonicalizing payloads on the way in would leave old signatures standing over bytes nobody
signed. It is scheduled with the shared-validator work rather than taken in a hurry before a tag.

### ⚠️ Read this before upgrading a nekton registry

**A nekton store written by 0.2 reads as EMPTY on 0.1, and 0.1 exits 0 while saying so.**

```
$ NEKTON_DIR=<a 0.2 store> nekton-0.1 about sha256:...
(none)
$ echo $?
0
```

The claims are there, signed, intact. A 0.1 binary looks for `objects/**/*.json`, finds none, and
reports an empty registry successfully — a verification tool answering *"nothing is recorded"*
where the truthful answer is *"I cannot read this store"*. There is no marker in a 0.1-era store
that could have prevented this, which is why the layout change ships as a minor version rather
than a patch, and why this note is the first thing in the file.

**What to do:** upgrade every binary that touches a shared registry at the same time. Do not point
a 0.1 binary at a 0.2 store to "check something quickly". If a registry is served or mirrored,
upgrade the server before the peers.

**Going forward this cannot recur.** A 0.2 store records its layout in `objects/.format`, and any
build reading a format it does not know refuses loudly instead of reporting an empty registry.

### Added — the two reproduction answers are linkable, not only runnable

`Registry.Reproductions(outputHash, trusted)` and `Registry.Reproduces(refHash, candHash, via)`.
Both existed only inside `cmd/plankton`, so a cockpit could get them only by running a binary and
parsing its output — while everything else it needs (authoring via `foton.SignWith` and
`claim.SignWith`, verifying, reading, material, scopes) is already a package it can link.

The reason is not convenience. A consumer that must not take a reproduction level from whoever is
asking has to **run** the comparison; if the only implementation is a command, every integrator
writes a second one — and two implementations of an identity rule are two opinions about identity.
That is the argument that moved foton and claim authoring out of `package main`; these two are what
was left.

Methods rather than a package, because both are joins over indexes this type already owns
(`byOutput`, the envelopes, the normalized-output index) — a separate package would have to be
handed the registry anyway.

Two things travel with the logic rather than staying behind in the CLI: `Reproductions.Verified`
says whether the count was checked at all (false means self-declared keyids, which are not covered
by the DSSE signature and are therefore forgeable), and `Reproduces` refuses arguments that are not
content hashes — equality of two malformed strings is not a reproduction, and a linked caller needs
that rule as much as the CLI does.

Nothing is removed: `plankton reproductions` and `plankton reproduces` behave exactly as before and
are now flag parsing over the methods, the shape `plankton author` already has.

### Fixed — eight more, in the two changes that fixed the previous eighteen

**A malformed alias file was swallowed and reached published RDF.** The fallback chain ended in an
empty alias set, so every CURIE resolved to itself: `nekton export --nanopub … --aliases broken.json`
emitted `<qa:reviewed>` — a bare term as an IRI — and `nanopublish` minted a permanent Trusty URI
over that graph and exited 0. Exactly the harm the function's own doc says must stay fatal. An
*absent* alias file still means no sugar; one that was meant to define meanings and does not parse
is now an error on every path that resolves a CURIE.

**Settling deferred records was quadratic.** It re-parsed every pending record on every ingest, and
the cascade that finally unblocked a chain cost m². The seed `Add` that unblocks n claims went
153 ms at n=100 and 566 ms at n=200 — doubling n quadrupling the time, in the command that exists
for bulk out-of-order federation. Indexed by the dependency each record waits on, it is now
29 ms / 59 ms / 85 ms at n=100 / 200 / 400.

**The deferred counters double-counted and the feed double-delivered.** A deferred claim is not in
the seen-set, so re-adding one counted it again: `Deferred()=2` for one record, two feed entries, and
counters stuck above zero after it resolved — `head` reporting a truncation that is not there, and
the new `deferred` count in `export` wrong. The re-add is now a no-op, which also removes the
double delivery the settling comment claimed to avoid.

**`add` still contradicted itself when the dependency never arrived at all** — *"indexed 2 claims,
0 refused (registry now holds 0)"*, exit 0. Deferred has its own count now, and the classification
happens **after** the batch, so a seed arriving last is not miscounted as leaving its claims
deferred.

**`--foton` overwrote a positional subject**, the same failure two positionals are refused for, one
flag over. They are mutually exclusive now.

**A stray file that does not unmarshal still killed the whole template load.** The skip only covered
files that parsed *into* a Template; `[1,2,3]` and `{"name":{"a":1}}` — the likeliest shapes of a
stray config or data file — still took the corpus down.

**And a contract test was made vacuous by the rename it was testing:** `reuse --json` renamed
`"verified"` to `"verification"`, the test still decoded the old key, so it was always false and its
assertion could never fire. The regression test for the exact property that change was about passed
while checking nothing.

Two doc comments that had been detached from their functions by insertions are reattached.

### Fixed — five from a follow-up review of the fix-review range

**A planted row reached the feed as a "twin" (#190).** The admission gate went on `Add` and on
replay's ordinary branch and stopped there. A second row filed under a claim id the store already
holds was taken for a co-signature on the strength of the id *field*:

```
Len()=1  feed=2  Dropped()=0
feed row: stored=d3abf60a…  derives=703c9fda…  MATCH=false
```

and it survived `OpenUnion` too. Every replay branch now checks admission **before** deciding what
kind of row it is.

**An unsigned same-id object still defeated repair (#191).** The check added for that case verified
the stored envelope's derived foton id and stopped. An envelope can derive the right id and still be
one this store would never admit — a signature *array* whose entry carries an empty `sig`. The union
counted the entry, the stored envelope won, and re-ingesting the authentic foton left `Len()=0`
before, after, and after a reopen. `CheckAdmissible` — the gate `Add` runs, extracted two changes
earlier so `verify` could stop keeping a shorter copy — is applied here now.

**`anchor --store` trusted a claim id to pin bytes (#192).** The claim branch skipped the byte check
the foton branch makes, on reasoning written into the code: *"a claim id IS the payload hash"*. It is
not — it is `sha256(canon(Statement))`. Two genuinely signed envelopes carrying one Statement in
different serializations share an id and differ in bytes (236 vs 327, both admissible), and a Rekor
entry binds the bytes it was handed. The known 0.2 signature-loss limitation in another hat, used as
an argument for safety where it means the opposite.

**A partial checklist counted as a defence (#193).** The four-eyes PoC excluded *no* checklist and
not *half* a checklist: a scenario that printed an unrelated condition and stopped before evaluating
four-eyes fell through to UNTICKED, which the verdict reads as prevention. It now requires the
four-eyes line itself.

**An empty file was treated as no file (#194).** A zero-length artifact is an ordinary result and has
a content address like any other. An optional one was silently dropped from what gets signed; a
required one was refused as *missing* although it had been supplied.

### Fixed — a co-signature lost on a deferred claim, and two counts that disagreed with the store

The idempotence guard added a change earlier for a double-count returned unconditionally on a
re-add, and so **discarded the merged envelope**. A co-signature on a deferred claim reached disk —
persistence had already unioned it — but not the live record and not the feed, so a syncing peer
never received the second signature and the claim was later indexed carrying one. Only a reopen
recovered it. That is loss of signing evidence, the one class the known-limitation note at the head
of this file is about. A re-add is a no-op only when the merge changed nothing; when it grew the
envelope the record is refreshed and the co-signature gets its own feed line, exactly as an indexed
twin does — while still counting one deferred record.

The same double-count fix had been applied to ingest and **not** to replay, so it returned on every
reopen: a co-signed deferred claim has one stored line per signature set, and each was counted.
`Deferred()` and `Unresolved()` then read 2 for one record and stuck at 1 after it resolved — `head`
reporting a truncation that is not there, and `export`'s deferred count wrong.

And `add` printed `already present` for a re-added deferred claim, bypassing the deferred branch
added in the same release: present and *deferred* are different facts, and reporting them as one is
the contradiction that branch exists to remove.

`by predicate` also silently ignored a **malformed** alias file — answering `{"records":[]}` and
exit 0 for records the store holds. The missing-*directory* case had been fixed one function over and
this one left reachable; both are fatal now, while an absent alias file still simply means no sugar.

### Fixed — plankton's query commands took the last positional, not the first

The positional hardening reached nekton's `annotate`, `attach` and `material` and stopped at the
kernel boundary — in the very change that was fixing a plankton/nekton twin:

```
plankton producer <a> <b>        answered about <b>
plankton uses <a> <b>            answered about <b>
plankton lineage <a> <b>         answered about <b>
plankton material <a> <b>        answered about <b>
plankton reproduces <a> <b> <c>  compared <a> against <c>
```

A question the caller did not ask, answered with no sign the first argument was dropped — and
`producer`/`uses`/`lineage` are the commands a cockpit consumes. The §12 clause quoted a few lines
below the shared parser rules out an empty answer to a malformed question for the same reason:
answering the *wrong* question is not better. A misspelled flag was also reported as a second
*subject* by `attach`, sending the reader after an argument they never passed.

`reproduces` needed a **subprocess** test, and the reason is worth recording: with two well-formed
hashes it reaches its verdict path and signals "not reproduced" with `os.Exit(1)`, so removing its
guard kills the test binary and the run reports nothing at all rather than a failure. The first
version of that test had exactly that defect — a check that cannot fail, found by mutating it.

### Fixed — thirteen more, from reviewing the 25 commits no external reviewer had seen

Five of them are regressions from the template extraction earlier in this release, measured against
a build of its parent commit rather than inferred.

**Aliases were being discarded with the template directory, changing a published term IRI.**
`template.Load` fails when `./templates` does not exist, and the fallback had no aliases at all. But
`export --nanopub` and `nanopublish` have nothing to do with templates and take `--aliases`
explicitly, so that is the *normal* case for a publisher:

```
pre-extraction, ./templates present or absent:  nk:outcome  =  https://kton.dev/v/outcome
after,          ./templates absent:             <https://kton.dev/v/lab/outcome>
```

A different term, into signed RDF, decided by whether an unrelated directory happened to exist. The
same root cause made `nekton by predicate qa:reviewed` answer `(none)` for a record the store held —
the exact silent-empty-answer that function's own comment says it exists to prevent. Aliases now
load on their own (`template.LoadAliases`).

**A duplicate template name resolved by map order.** Two files declaring one name: six consecutive
`nekton templates` runs printed one predicate five times and the other once, so
`annotate --template qa/review` could sign a **different predicate** run to run. Refused now, naming
the directory and both predicates.

**Two smaller ones from the same extraction:** `--set report=` on an *optional* file field failed
where it used to sign (a script passing an unset variable), and the default output filename used the
alias rather than the resolved name.

**`annotate`, `attach` and `material` took last-wins positionals.** `annotate <a> <b>` signed a claim
about `<b>` and said nothing. The argument for refusing this on `seed` was that a scope name is
identity; a claim's subject is what the claim is *about*, is covered by its id, and is signed.

**The torn-tail repair had not reached either material appender.** Same failure mode as the record
log's: a crash mid-append leaves an unterminated line, the next write concatenates onto it, and the
reader discards **both** — an acknowledged attach lost to somebody else's interrupted one.

**`Add` never re-settled, so a deferred record stayed deferred for the life of the process** even
after its dependency arrived. The CLI hid it (the next command reopens); a linked consumer saw a
claim that never resolved. It also made `add`'s own summary contradict itself and depend on argument
order — *"indexed 2 claims, 0 refused (registry now holds 1)"*.

**Four outputs reported a verdict nobody established**, all the shape §8.1 forbids. `export` answered
`"claims": []` for a store that holds and serves a record; `signerVerified: false` was emitted for
every claim when no `--trust-keys` was given; `nanopublish` asserted `nk:signerVerified false` into
permanent RDF on the same basis, with the flag that changes it undocumented; and `plankton reuse`
carried a constant `"verified": false`. Verification is reported as `verified` / `failed` /
`unchecked` now, the unchecked case asserts nothing in published RDF, and `export` names what it
holds but cannot assert.

Two shell-quoting artefacts (`'"'"'`) that had been committed into source comments were removed.

### Fixed — five defects found by re-reviewing this release's own fixes

An external review reported that several fixes work for their original reproductions and remain
incomplete. Each claim was checked against a reproduction rather than argued about. All five held.

**A planted subnekton line became the record (#172).** `persistClaim` collected every line whose
`claimId` **field** matched the id being written and unioned it — without checking the envelope
derives that id. A planted line (target's id, another claim's envelope) won, because
`unionSignatures` keeps the first when payloads differ:

```
Add -> isNew=true  err=<nil>     Len()=0     Claim(target) held=false
```

A successful ingest of a claim the store does not hold and cannot return, unrepairable by
re-ingestion. The nekton twin of the plankton fix above; a claim id **is** the payload digest, so
the line either derives its own id or it is not this claim. A genuine co-signature — same payload,
second key — still merges.

**The feed carried what the index refused (#171).** `Add` discarded `index()`'s return and appended
anyway, so a peer received a false id → claim binding and refused it in turn: an import that looks
complete and is not. `settle` has honoured that answer since this release; `Add` had not. Stated
plainly in the code: with the fix above in place that branch is now unreachable, and the regression
beside it does not fail when the gate is removed. It stays because it is where the invariant is
enforced rather than merely currently true.

**`verify` and `show` asserted a chain verdict without looking (#173).** The chain report was derived
from one string — empty meant *not deferred* — and a claim read from a **file** leaves it empty, so
against a registry holding zero records:

```
chain:           RESOLVED - this store holds what the claim depends on
"chain": "resolved"
```

Nothing had been looked up. That is §8.1's read-path boundary exactly, added in this same release:
*presence is not a check*, and a kernel's own output MUST NOT carry a field that reads as a
verification verdict. It also inverted the exit contract — a caller branching on `4` got `0` for the
case it most needs to catch. `unchecked` is now a first-class state and the default.

**One stray file disabled the whole template surface (#174).** A `*.json` in the template directory
that is not a template failed the entire load, so `templates`, `--show` and even
`annotate --template qa/review` stopped working — an editor backup made a working corpus unusable
for signing. It is now skipped and **named** on stderr, which fixes what the guard was for (an alias
file silently absorbed as a template) without taking the corpus down. A malformed *alias* file stays
fatal: that one changes what a CURIE means.

**A deferred claim could not be anchored (#175).** `storeAnchor` asked `Claim()`, which answers from
the index, so a deferred claim fell through to the foton branch and failed as
`json: cannot unmarshal string into Go struct field Subject.subject.uri` — telling a reader their
record is malformed when its predecessor simply had not arrived. `AttachMaterial` had the same
blind spot one level down. Both route it as a claim now; §8.1 says a record's validity never depends
on its material, and the converse has to hold too.

Measured, not assumed: all 8 templates in the example corpus produce byte-identical claim ids before
and after the template extraction, and the plankton re-ingest fix was re-probed with two further
variants and holds.

### Fixed — re-ingesting a valid foton could not repair a planted object

`persistRecord` reused whatever envelope was already at the object path, on the strength of it being
there. An object whose stored `fotonId` named the target while its signed envelope described a
**different** foton therefore kept its own envelope — `unionSignatures` keeps the first when the
payloads differ — and:

```
new=true, err=nil, Len()=0, degraded count 1 → 2
```

`Add` reported a successful repair, `apply` rejected the retained envelope again, and re-ingesting
the authentic foton could never fix it. A store with one planted file held a record that the one
operation meant to heal it could not heal.

The test is **identity, not bytes**, which is what keeps the legitimate case working: a genuine
co-signature is the same payload signed by a second key — same id, same bytes — and still merges.
What cannot merge is an envelope that is not this foton at all; the incoming valid one replaces it,
and nothing is lost that belonged there, since the read path had already refused it and counted it
degraded. A stored object that no longer parses is treated the same way: its signatures stand over
bytes we cannot identify, so they are not evidence about this record.

Not addressed here, and unchanged: a foton arriving in two different **serializations** of the same
statement still keeps only the first signer's signature. That is the known 0.2 limitation recorded at
the head of this file, it is a storage-format decision rather than a validation one, and it was
measured against `dev` rather than assumed while writing this fix.

### Fixed — a deferred claim answered exactly like one the registry never saw

A scoped claim whose `prev` or seed has not arrived is **persisted and offered to peers**, and kept
out of every index — deliberately, and the code said so. What was never drawn is the consequence for
a *local* lookup: `records` returned the claim, while `show <id>` and `verify <id>` answered with the
same message and the same exit code as a hash nobody has ever heard of.

SPEC §12 makes this normative — *"we do not have it" and "we have nothing about it" are different
answers, and a reader acts differently on each* — and **held but waiting** is a third. The kernel
already knew which it was; nothing new is tracked, only reported:

```
unknown id          show: exit 1, an error
deferred id         show: exit 0, chain: DEFERRED + "waitingOnScope" in --json
                    verify: exit 4
resolved            show: exit 0, chain: resolved      verify: exit 0
tampered / wrong key                                   verify: exit 1 / 2   (unchanged)
malformed                                              verify: exit 3       (unchanged)
```

Exit **4** because the existing codes keep their meanings and this is none of them: nothing is wrong
with the record, something is missing from this store. Reporting it as success would say the chain
checks out; reporting it as 3 would say the claim is malformed. Both are false — which is why the
examples workstream, finding no honest way to tell the cases apart, was verifying scope claims
through their envelope bytes rather than by id.

`export --nanopub` and `nanopublish` note the state on stderr rather than refusing: an unresolved
predecessor makes a claim *incomplete*, not invalid (§11), and the claim itself is genuine — but a
projection published from this store asserts it, and the publisher should know the chain has a gap.

Both deferral paths record it — `Add`'s and `settle`'s — because a claim deferred at ingest and one
deferred on replay are the same fact, and a reader must not get a different answer across a restart.
The lookup is deliberately separate from `Claim`: a deferred claim must not answer `about`/`by` as
though its chain resolved, and merging them would put it back into query results by the back door.

### Fixed — `kton anchor --store` archived proofs that could never be checked again

A foton id is the **covered** projection (§6.3); `uri` is carried, not covered (§6.1). So two valid
signed fotons differing only in an output URI share an id and carry **different payload bytes** — and
a Rekor entry binds the bytes it was handed.

`--store` attached the proof by id. Store variant A, anchor variant B, and it printed `stored`; on
reopen the only envelope present is A, and `Entry.VerifyBinds` rejects it as a different payload. The
archived entry holds a payload digest for bytes nobody kept. A successful archival has to preserve
the input its own later binding check needs.

The store keeps one envelope per id and `anchor` cannot add a second, so the honest outcome is a
refusal that names the collision — not a success that defers the failure to whoever verifies next.
Anchoring a foton the store does not hold at all is refused for the same reason. The nekton branch
needs none of this: a claim id **is** the payload hash, so a variant is a different claim.

`storeAnchor` had no test at all, which is why a green suite said nothing about it. The regression
now checks its own premise first (one id, two payloads — if that ever stops holding the test proves
nothing), then that the mismatch is refused **and writes nothing**, that the matching variant still
stores and survives a reopen with the envelope its proof binds to, and that an absent record is
refused.

### Fixed — `plankton verify` blessed records `add` refuses

`verify` prints

```
structure:       VALID - the record is one this store would accept
```

and that sentence is a claim about `Add`. It was false for two genuinely signed records, because
`verify` kept its **own, shorter** list of admission rules: it returned success immediately for any
non-foton predicate, and it never computed the action key.

- a signed in-toto Statement that is not a foton — `Add` refuses it with `ErrNotFoton`
- a foton with two inputs at one path carrying different hashes — `Add` refuses it: the action key
  is a `{path → hash}` map and could hold only one, so an input would silently vanish from the
  computation's identity

Both printed a clean bill of health. Anyone who verified a file and did not immediately add it
believed it was good.

The context-free gates moved into `registry.CheckAdmissible`, which `Add` and `verify` both call —
two lists of admission rules are two opinions about admission, the same reasoning that put the
§5.1/§6.1/§6.3 rules in `core.Foton.ValidateStructure` beside the type they validate. The
canonical-JSON check deliberately stays in `verify`: it is about the whole payload, where the foton
id covers only the projection, so a duplicate key elsewhere passes the id check and still means
different things to two readers.

The regression does not assert that `verify` refuses. It asserts that `verify` and `Add` **agree**,
in both directions and about the reason — so a rule added to one and not the other fails the test,
and an ordinary foton still passes both.

### Fixed — four argument-parsing traps that succeeded while doing something else

A command that fails is a signal. A command that succeeds while doing something other than what was
asked is not, and the wrong thing is then signed, stored, or named.

- **`nekton claim <spec> <key> -o out.json` wrote a file literally named `-o`.** `claim` takes its
  output as a third POSITIONAL while `seed` and `annotate` take `-o`, so one verb in three punishes
  the habit the other two teach. The flag became the filename, the requested path was dropped, and
  the command printed `-> -o` as though that were the plan. Without `--add` the record then existed
  nowhere the caller was looking. A dash-prefixed token is now refused, and the message says where
  the output actually goes.

- **`nekton seed sc -x v` opened the scope `v`.** The guard tested for `--`, so `-x` fell through to
  the positional branch, and the *last* positional won. A scope name is identity: it enters the
  seed's canonical bytes and therefore the scope id that every scoped claim names. Both halves are
  refused now — any dash prefix, and a second name.

- **`material` answered a malformed question.** `nekton material -x` and `plankton material -x`
  printed `(none) - no verification material attached to -x` and exited 0. §12 forbids exactly this:
  *"an empty answer to a malformed question is a successful wrong answer."* A caller asking whether
  a record carries evidence read that as *checked, none there*, about a string that is not a record
  id. Both kernels now require a content address — while a well-formed id with nothing attached
  stays a plain `(none)`, because that is a true answer about a record that could have material.

Same shape as #45, where `templates` read any positional as a template name. Each guard was
mutation-checked: disabling it fails its own test, and the forms that were always correct still work.

### Fixed — nekton's record queries answered a shape the spec does not declare

`about --json` and `by --json` are the `claims(subject | object | signer | predicate)` queries of
SPEC §12, and the clause pins the answer: `{ "records": [ <envelope> ... ] }`. They returned a bare
array of `{claimId, envelope}` instead.

The wrapper is the half that bites. Nesting an envelope under a field does not make the array
element an envelope, so a consumer decoding the declared contract read `payload=""`,
`payloadType=""`, `signatures=0` — it could neither verify what it held nor re-ingest it, and
nothing in the answer said why. It had to know a second, undocumented shape.

plankton's record queries had exactly this defect and were fixed earlier in this release; this is
the nekton half, which stayed open because the test covering it decoded the wrapper the command
emitted rather than the contract the spec declares. A test shaped like the implementation cannot
disagree with it. The new one parses the declared types, base64-decodes the payload and re-derives
the claim id from it — the thing a consumer actually does.

The claim id is not dropped, it moves: keyed by id in a `summary` beside the array, together with
`predicate`, `by` and the envelope's `declaredKeyid` (named that way because a keyid is
self-declared and not covered by the signature). For a claim the id is the payload digest, so a
consumer holding the envelope can also derive it.

**This changes an output shape.** A reader of `nekton about --json` or `nekton by --json` that
indexes `[0]["claimId"]` or takes the array's length must read `.records` instead.

### Fixed — each kernel now applies its own structure at every boundary

Two findings that get filed together and are **not one fix**. plankton validates fotons — hash
grammar, work-tree paths, action keys. nekton validates claims — subjects, predicates, scope, `prev`,
`genesis`. Below the envelope layer they share nothing, and cannot: a foton has no `prev`, a claim
has no `inputs`. What they share is a defect *shape* — within one kernel, the same context-free rules
applied at some boundaries and not others.

- **plankton had the rules in one place only.** Authoring refused a malformed hash and an escaping
  path; ingest checked the protocol binding and the action key; the read path matched ingest. So a
  foton with input digest `sha256:not-a-digest` or path `/outside.csv`, signed elsewhere and arriving
  by mirror or by a git merge — a documented federation transport — was accepted and indexed, and
  lineage then exposed references that resolve to nothing.

  The rules moved to `core.Foton.ValidateStructure`, beside the type they validate, and authoring,
  ingest and the read path all call it. Authoring keeps no copy: two copies of an identity rule are
  two opinions about identity.

- **nekton had the plumbing missing, not the rules.** `index()` returned nothing, so `settle` could
  not learn it had refused a record — the record went into the feed and progress was marked anyway.
  `records --json` and the JSON export then republished claims the store itself will not serve: a
  peer refuses them in turn, so a source that looks usable delivers an **incomplete import**. And
  `Dropped()` did not count them, so the number said everything had arrived.

  `index()` now reports acceptance, only what it accepts reaches the feed, and refused records are
  counted — separately from deferred ones, because a deferred record may still resolve when its
  dependency arrives and a refused one never will.

*Not in this group: re-ingesting a valid foton still cannot repair a rejected stored object. That one
is not a validation gap at all — `persistRecord` unions signatures from an existing object file
before anything validates it against the requested id, and `Add` reports success when indexing then
rejects the result. It touches persistence, and rushing persistence is what the signature-loss note
at the top of this file warns about.*

### Fixed — the specification cited a PAV property that does not exist

`pav:reviewedBy` was named in Annex A, in the vocabulary annex and in the examples for the whole of
0.1 — and **published**, in four triples of signed nanopublications.

PAV defines 33 terms. `authoredBy`, `createdBy`, `curatedBy`, `importedBy`, `retrievedBy`,
`contributedBy` are among them; `reviewedBy` is not. It reads as plausible, which is exactly why
nobody looked it up.

Every other borrowed term was checked the same way, against the fetched ontology rather than from
memory — `prov:` (9 terms), `dct:` (5), `dcat:downloadURL`, `pav:createdBy`, the four `npx:`
signature terms, the four nanopublication-schema terms, `sec:controller`, `schema:AcceptAction`,
`owl:sameAs`, `rdfs:label`, `skos:broader`, `xsd:dateTime`. **All real and correctly spelled.** The
six RDF files the example suite emits parse cleanly, 772 triples. One invented term in the lot.

**And it would have been the wrong shape even if it existed.** `reviewedBy` is passive — "X was
reviewed **by** Y" — so its object is the reviewer's identity, and putting a verdict there asserts
that the record was reviewed by "looks correct". The example suite had already found that half in
September and moved to an application term of its own whose object is the verdict, leaving the
reviewer to the signature. Nobody checked whether the term being replaced existed at all.

The annex now says so plainly rather than quietly swapping a name, and notes the near-miss for the
next person: `oa:assessing` is the right *motivation* in the Web Annotation vocabulary and is real,
but it is an instance of `oa:Motivation`, not a property — it belongs in `oa:motivatedBy
oa:assessing` on an `oa:Annotation`, never in a predicate slot. Naming it as one would repeat the
mistake in a better disguise.

### Fixed — a gated proof that proved nothing, and a coverage claim that was not true

- **`fourEyes-graphpoll` could not conclude anything, twice over.** Its closing
  `grep -E 'two distinct PRINCIPALS'` could never match — `release.py` prints "two distinct
  **authority-vouched** PRINCIPALS" — and `|| true` swallowed that, so it exited 0 having printed
  nothing. Worse, it emitted **no `VERDICT:` line at all**, so `check.sh` could not have read a result
  even with the grep repaired.

  And the scenario left **all seven** conditions unticked, so "four-eyes stayed unticked" was true
  with and without the attack — precisely the defect this suite found in `envtally-CF2` and downgraded
  to INCONCLUSIVE for.

  It now runs **four** scenarios over the shipped gate: two genuine vouched reviewers (must tick — and
  does, which is what makes the rest evidence), one genuine reviewer plus the author reviewing its own
  fit (must not), that plus the injected attribution edge (must not — **PREVENTED**), and the honest
  case *with* the decoy, reported rather than required. That last one answered a question worth
  asking: it stays ticked, so the injected claim cannot block a legitimate release either. `release.py`
  ignores it because `Q_AUTHOR` counts only verified agents.

- **An executable PoC in neither `GATED` nor `OPEN` was invisible**, which is how the above went
  unnoticed: nothing ran it, so `self-check.sh` never saw it and the can-it-fail guard did not cover
  it. `check.sh` now **fails** if a PoC that emits a verdict is in neither list. Sixteen scripts are
  unlisted; thirteen are one-line prose notes and stay that way.

- **`security/README.md` claimed coverage that does not exist:** *"The example-12 gate attacks
  (four-eyes, spectrum-launder, normalizer-forge) run against the full capstone in the kton-examples
  CI."* They do not — that workflow builds binaries, runs the examples and checks permalinks, and has
  no such step. The same false framing was in `check.sh`'s own coverage line. Both corrected, with
  each of the three named and its actual status given.

- **`normalizer-forge` took the binary path as `$1`** where every other PoC takes a kton-examples
  checkout, which is what made the first attempt to run it look like a failure. It now uses `plankton`
  from PATH like the rest, and reads the store through `_records.sh` instead of globbing
  `objects/sha256/*.json` — the very trap that helper exists to close. It stays verdict-less on
  purpose: it demonstrates *specified* behaviour, and the property it points at is tested by example
  12's Act 8a.

### Fixed — five divergences between the specification and the reference

A clause-by-clause sweep of `spec/SPEC.md` against both kernels. §5 (canonicalization), §6 (foton
identity and the action key), §7 (claims, opaque predicates, the scope/seed grammar) and §8
(signatures, §8.1 material) came back clean. Five real divergences, plus one thing that looked wrong
and was not:

- **A malformed query parameter answered `(none)` and exited 0** — across five commands and both
  kernels. §12 says an unrecognised query parameter *"MUST be an error, never an empty result: an
  empty answer to a malformed question is a successful wrong answer."* That sentence described the
  behaviour exactly. A script asking who produced a result, with a typo in the hash, was told nobody
  had, and carried on. `plankton producer|uses|lineage` and `nekton about|by signer` now refuse a
  parameter that is not a content address (or, for a subject, a URI).

- **A union view carried an empty `epoch`** — both kernels. A union's positions are synthetic,
  assigned per open over whatever sources were named, so a fresh epoch each time is the honest
  answer: the epoch's contract is *"if this changed, your cursor means nothing"*, and a cursor
  against a union means nothing on the next open anyway. An empty one was neither "same" nor a usable
  "different".

- **`plankton producer|uses|lineage --json` returned summaries, not records.** §12 says the record
  queries answer `{records: [<envelope> …]}`; a consumer handed `{fotonId, kind, inputs, outputs}`
  cannot verify a signature or re-derive the id, and has to come back for the record it was just told
  about. Each element now carries its `envelope`; the summary fields stay alongside it.

- **§15.6 contradicted §7 and §9.** It required a conforming implementation to *"refuse … ill-formed
  reproduction claims lacking a level"*. §9 assigns that to a conforming **consumer**, and §7 forbids
  the kernel from doing it — predicates are opaque, and refusing a `reproduces` claim for lacking a
  level needs exactly the vocabulary knowledge §7 says a kernel MUST NOT require. The implementation
  follows §7; the clause was wrong and now says whose duty it is.

- **§11's "a verdict MUST carry its corpus" had no subject.** Nothing implements it, and nothing
  should: a verdict belongs to a gate or a reviewer, not to a kernel that has no verdicts and treats
  the predicate as opaque. Stated, so an implementer stops looking for it.

- Annex **C** sat between **A** and **B**; reordered.

Not a defect, checked and cleared: §15.2 names an exact foton id and action key that appear nowhere
in `reference/testdata/`. They are *derived* from `foton.dsse.json` rather than stored, and
`TestGoldenVectors` asserts both and passes.

**Left open deliberately:** `nekton about --json` answers a bare array where §12 says
`{records: […]}`. The wrapper cannot be added without breaking `claude-science-cockpit`, which parses
that array today. Filed rather than changed unilaterally.

### Fixed — identity and the action key disagreed about an empty descriptor

`FotonID` marshalled `Protocol` through `descriptor,omitempty`, and for a map `omitempty` drops an
**empty** map as well as a nil one — so `descriptor: {}` and no descriptor at all produced the same
covered bytes and the same foton id. `EffectiveRef` and `ActionKey` draw the opposite distinction,
and deliberately: only nil is absent there, because a bare ref is an unverifiable pointer to an
off-record protocol and must not share an action key with an inline descriptor.

Identical id, different action key. Ingest took the `{}` form for a duplicate of the descriptor-less
one (`new=false`, no error) and it never acquired its own entry in the reuse index — one record,
two answers about what it is.

Presence is now explicit in the covered projection. A non-empty descriptor and a nil one produce
exactly the bytes they produced before — the key set is unchanged and canonicalization sorts — so
**no existing foton id moves**; only `{}` becomes distinct, and no record in this repository or in
the example suite carries one. Checked before changing it, because covered bytes are identity.

### Fixed — two checks of my own that could report a pass without having looked

Both were added earlier the same day, and both had the defect they were written to prevent.

- **A gated attack reported PREVENTED when its negative scenarios had not run.** The four-eyes PoC
  guards the *honest* control against `NORUN` — the case where the release gate produces no checklist
  at all — but tested the self-review and attack scenarios only for `TICKED`. A `NORUN` there fell
  straight through to the final verdict:

  ```
  honest=TICKED, self-review=NORUN, attack=NORUN
  VERDICT: PREVENTED
  ```

  *"The attack did not tick"* read as evidence when the attack had not been evaluated. The honest
  control proves the branch **can** light; it says nothing about whether the other two were run. A
  negative scenario must now come back explicitly `UNTICKED`; anything else is `INCONCLUSIVE`, which
  the strict gate fails.

- **The sigstore helper checked that the payload decoded, not that it was canonical.** A DSSE payload
  need not be canonical — the kernel canonicalizes when deriving the claim id — so a pretty-printed
  payload is a valid, genuinely signed claim with the same id as its compact twin, and signing those
  bytes binds the external identity to bytes the claim is not addressed by. The fixtures varied the
  **envelope** serialization and never the **payload** serialization, so the test could not see it.

  A non-canonical payload is now **refused** rather than canonicalized. Signing `canon(payload)` would
  leave the Sigstore bundle standing over different bytes than the envelope's own DSSE signatures —
  one claim, two signatures, two artifacts. Refusing keeps both over the same bytes; re-author through
  the kernel, which always emits canonical.

  The canonicality test asks the kernel instead of reimplementing JCS in a shell script: **a claim id
  is `sha256(canon(payload))`, so a payload whose own sha256 equals the claim id is canonical.** The
  test gained a fixture that varies the payload spelling, and the script now names its own missing
  prerequisite rather than letting every case fail under a misleading summary.

### Fixed — the record queries did not answer the wire form §12 pins for them

§12 fixes **two** shapes and they are not the same:

```
sync            { "records": [ { "seq", "fotonId", "envelope" } … ], "max", "epoch" }
record queries  { "records": [ <envelope> … ] }
```

`producer --json` and `uses --json` answered summary objects with an envelope nested inside. A
consumer decoding the declared shape therefore got an array of things that were not envelopes —
empty `payloadType`, no signatures, nothing to verify or re-ingest:

```
records=1, payload="", payloadType="", signatures=0
```

`records` now carries bare envelopes. The summary is not lost, it moves: **keyed by foton id** beside
the array, so a reader that wants `kind` or the slot counts still has them without a second lookup
and without index-matching two parallel arrays.

*Why this survived two spec audits: `reference/testdata/federation/` holds a conformance fixture for
the `sync` answer and none for the record queries, so half the clause was never exercised. The tests
now decode the record-query answer through `[]core.Envelope` — the declared shape — because that is
precisely what a conforming consumer must be able to do.*

**Two requirements meet here and the resolution is worth stating.** An earlier change made the id a
NAMED field on each record, so a consumer would never have to regex one out of prose. §12 wants bare
envelopes, and an id inside an element makes that element something other than an envelope. The id
therefore moved rather than went: `summary` is keyed by it, so it is still a named thing a reader
looks up rather than parses, and the array is what the clause says it is.


### Fixed — adding an empty source to a union removed evidence from the sync feed

`OpenUnion` zeroes foreign positions on purpose: a number issued by another store means nothing here.
The position was then reassigned on one `settle` path only — and a **co-signature row** takes the
already-seen path, which never reaches `index()`. So it kept `Seq 0`, and `Records(since)` answers
`Seq > since`, which filters `0` out of every answer including `Records(0)`.

The claim still carried both signatures in the index. The feed simply stopped offering the second one
to any peer — **merely widening a union reduced what the public sync API delivers**, with an empty
store as the second source.

Every record entering the feed is now positioned, deferred ones included: held and owed to a peer,
but never delivered, is the same loss. The old line also read `r.maxSeq + 1` without moving `maxSeq`,
which was harmless only where `index()` advanced it afterwards — a collision on any other path.

### Fixed — two ways to lose work: a torn log tail, and a number that costs seconds

- **An acknowledged write was lost to somebody else's interrupted one.** A crash mid-append leaves a
  torn final line with no newline. Losing *that* line is correct — it was never acknowledged. What
  happened next was not: an `O_APPEND` write landed directly on the fragment, concatenating them, so
  the reader discarded **both**. `Add` had already returned success and indexed the claim:

  ```
  Add B: acknowledged
    in-memory after the acknowledged Add: 2
    after reopen:                          1
  ```

  The tail is now isolated before appending — a lone newline turns the fragment into a line of its
  own, which the reader skips with a warning, and the new record starts clean. Written in one call
  with the record, so the repair cannot itself be interrupted halfway. A read error on the tail is a
  persistence failure, not a shrug: appending onto a file we could not inspect is how the record was
  lost in the first place. The one-file subnekton is 0.2's headline layout change, and this failure
  arrived with it.

- **A 1,101-byte document took 1.8 seconds to canonicalize.** The exact-integer check parses the
  literal with `big.Rat`, and `1e-1000000` builds a denominator of 10^1000000 — hundreds of kilobytes
  of digits — for a value `ParseFloat` has already underflowed to zero. Ingest and verify
  canonicalize externally supplied payloads, so work decided by an **exponent's value** rather than by
  the **input's size** is an amplifier: a hundred small numbers, no large document needed.

  ```
  ordinary                   401 bytes       144µs
  tiny negative exponent    1101 bytes    1.82235s
  ```

  The exact parse now runs only where it can fire. A value below 2^53 is not the case it exists for,
  and a number with a negative exponent cannot be a large integer at all, so an upper bound on the
  integer magnitude — computed from the literal by counting digits and reading the exponent, never by
  arbitrary-precision arithmetic — decides whether the parse is worth doing. Every spelling that was
  refused before is still refused, `canon(canon(x)) == canon(x)` still holds, and the regression test
  asserts the **ratio** against ordinary numbers of the same size rather than a wall-clock threshold,
  which would be a property of the machine that ran it.

  *This one arrived with the fix for the earlier canonicalization finding: the exactness check that
  made acceptance depend on the value rather than the spelling brought an unbounded parse with it.*

### Fixed — four more from the development-branch review

- **`sync(since)` did not answer in append order.** §12 promises *"records with a local sequence above
  `since`, **in append order**"*. `Records(since)` filtered the in-memory slice and never sorted it,
  and after a reopen that slice is in object-filename order — hash order, which has nothing to do
  with when anything was appended. A consumer that checkpoints incrementally reads a batch in order
  and keeps the last seq it saw; handed a descending batch it either mis-checkpoints or has to
  re-sort a promise it was already given. Sorted on a copy, so the store's own slice is never
  reordered under a concurrent reader. Tested before and after a reopen and with a non-zero cursor,
  which is how a peer actually calls it.

- **`spectrum define` replaced a manifest it could not read.** Every `loadSpectrum` error was treated
  as "not there yet", so a manifest that was malformed, truncated or unreadable was overwritten with
  a fresh one holding only what that invocation named — a qualification corpus silently reduced, and
  a later check then run over fewer cases than the operator believed. **A file we cannot read is not
  a file that is not there:** only `os.IsNotExist` starts a fresh manifest now; anything else refuses
  and says why.

- **The JSON export showed one claim as two rows.** `buildClaims` iterated the arrival feed. Two
  envelopes carrying the same payload signed by different keys are two feed entries with **one** claim
  id, so the claim exported twice — same `claimId`, and with only one key trusted, contradictory
  `signerVerified`. A consumer keying a map by claim id kept whichever row arrived second, making the
  projection depend on arrival order rather than on evidence. It now iterates the unique indexed
  claims and computes trust over the merged record's whole signature set: `keyids` lists every
  declared signer and `verifiedSigners` every trusted key that actually signed — a co-signed claim
  with two trusted signers is the case four-eyes rests on, and reporting one of them loses exactly
  the fact that matters. *(The RDF/nanopub projection is a separate path and is unchanged.)*

- **`sigstore-sign-claim.sh` signed the envelope file.** §8.1 requires an external scheme to sign the
  canonical Statement bytes and says outright it "MUST NOT rest on … a particular serialization of
  the envelope". Handing cosign the whole `.dsse.json` meant re-indenting the file, or adding a
  co-signature, changed the signed artifact while the claim was unchanged. It now decodes the
  payload, checks it really is an in-toto Statement, and signs those bytes — the same bytes the claim
  id is computed over.

  **`scripts/sigstore-sign-claim_test.sh`** proves it without OIDC, network or real cosign: a stub
  records which bytes the helper hands the signer. Three serializations of one claim — compact,
  pretty-printed, co-signed — must produce **one** signed artifact. Against the old script they
  produced three. Runs in CI; a live round-trip against real cosign is opt-in (`--live`), because it
  needs a human at an OIDC prompt and writes a permanent public Rekor entry.

### Fixed — three declared shapes that did not match the bytes

A second pass over the specification, asking one question the earlier passes did not: **does the
reference emit the shape the spec declares?** Every structure in `SPEC.md` was compared field by field
against a signed record produced by the reference. Three disagreed, and in each case the spec's own
normative prose elsewhere already said what the code does — so the shape, not the code, was wrong.

- **§6.6's wire form omitted a field the reference signs.** It declared `subject` and
  `predicate.inputs` as `{name, digest}`, while §6.1 says a `FileRef`'s carried `uri` **is** emitted
  and round-tripped at 0.1 — and it is, as a list, on inputs and subjects alike. `specVersion` was
  missing too. An implementer working from §6.6 would have produced records missing a field this one
  signs. The listing is now complete, says `path`→`name` and `hash`→`digest.sha256`, and states that
  it is exhaustive.

- **§7.3's claim wire form had no room for a scoped claim.** It listed
  `{predicate, object?, context?, by, when, why?, evidence?}` — and §7.4 requires `scope` and `prev`
  on every scoped statement, which the reference duly emits. Two clauses, one set of bytes, no
  overlap. §7.3 now says the structural fields of §7.4 travel in the same predicate.

- **§7.4 made `responsible` look mandatory.** The seed shape read
  `{ scope, parent?, responsible: [Identity], genesis: true }` — `parent` marked optional, so the
  unmarked `responsible` reads as required. The reference never emits it, the kernel never requires
  it, and the field is `omitempty`; §7.4 itself says its *meaning* is convention rather than kernel.
  Requiring its presence would be the kernel enforcing a convention it does not interpret. Marked
  optional, and `by`/`when` — which the reference does emit — added.

Verified afterwards the way the divergence was found: every field in a signed foton, a seed and a
scoped claim is now named by the clause that declares it, and no clause declares a required field the
reference omits.

### Changed — the specification no longer reserves an application vocabulary

`spec/vocabulary.md` said, in one paragraph, both that application vocabulary "live[s] in
aliases/templates, not the spec" **and** that a specific namespace was RESERVED, enumerating seven
terms and naming the template that carried one of them. The example suite then renamed that
namespace, and the two sides contradicted each other: a published specification reserving a
vocabulary no example uses.

The reservation is gone; the substance is not. What mattered was the warning — **use a term that
asserts regulated weight only when a real validated process stands behind the claim** — and that
stays, without naming a prefix or a template. The live set is whatever the example suite ships, and
the kernel requires none of it (§7.1: every predicate is an opaque IRI).

- **`plankton spectrum check` stopped naming a template in its own output.** It printed *"record it
  in nekton (…/tool-validation)"* — a kernel command telling the operator which application term to
  use, and depending on what a template in another repository happened to be called. It now says to
  record the judgment as a claim, and leaves the term to the reader's vocabulary.

- **A gated attack no longer hard-codes the companion suite's names.** `fourEyes-graphpoll` built its
  scenario with `--template <a fixed name>`. When the example suite renamed that template the
  `annotate` calls resolved to nothing, the honest control stopped ticking, and the PoC reported
  `INCONCLUSIVE` — correctly, and the gate went red. It now **discovers** the review template
  (`nekton templates`, first `*/review`) and refuses with a reason if none exists. Verified against
  both the pre-rename and post-rename example suites, so the two repositories can merge in either
  order.

  The property under test — whether four-eyes can be forged — never had anything to do with what the
  template is called.

### Fixed — `nekton verify` said yes to records `add` refuses

`verify`'s exit 0 is documented to mean *"this claim is genuine AND storable"*. It answered only the
first half.

The structural check sat inside `if st, _, perr := claim.ParseEnvelope(env); perr == nil { … }`, so a
payload that could not be parsed at all — duplicate JSON member names, say — fell through to
`return nil`. The command printed a clean signature verdict, **no `structure:` line**, and exited 0.
The absence of a line was the only signal, and no automation reads an absence. `add` refused the same
file outright:

```
$ nekton verify duplicate-members.dsse.json k.pub
signature:       VALID - verified as keyid 790901b82a89fe50
$ echo $?                                            # was 0; `add` rejects this file
```

A parse failure is now a structural failure: exit 3, with the reason printed. So is a predicate that
will not parse, whose error was being discarded into `_`.

**And the seed rules moved to where both commands can see them.** The second case was a
scope/v0 seed carrying `genesis:false`: it parses, so `verify` said `structure: VALID`, and `add`
refused it. The rule lived *only* in the registry's chain check, and `verify` never reaches a
registry. The context-free part of §7.4 — where `genesis` may appear, that a seed carries no `prev` —
is now `claim.ValidateChainStructure`, called from **both** the registry and `verify`. Two copies of
a rule is how two commands come to disagree about what a storable record is.

What stays with the registry is what needs registry state: whether a scope resolves, whether a `prev`
links to something present. That split is the point: a shared validator is worth having where the
rules are context-free, and moving a context-dependent check into one would break it.

### Fixed — a DNS rebind in `kton fetch`, and no native test on two shipped platforms

- **`kton fetch` followed a DNS rebind.** `checkDestination` resolved the hostname, and the
  `http.Client` then resolved it **again** on its own — two lookups with nothing tying them together,
  so a resolver answering a public address to the check and a loopback address to the connection
  bypassed `--allow-local` without it ever being passed. A hash check afterwards does not help: the
  request has already been made, and making the request *is* the exploit against a metadata service
  or an internal host.

  The previous release note said this "leaves with #103". That was a deferral dressed as a
  mitigation: `kton fetch` **ships in 0.2**, so the binary in the archive had the bypass whatever a
  future issue says. Fixed here instead. The name is resolved once, every address it returns is
  checked, and the connection is made to a checked address **as an IP literal** — there is no second
  lookup for a second answer to come back from. TLS still verifies against the URL's hostname.

- **CI never ran on two of the five platforms we publish.** `release.yml` ships linux/amd64,
  linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64; every CI job ran on ubuntu. A packaged
  target with no passing native baseline is a claim nobody checked, and it was hiding two real
  failures — a test-setup bug that built a directory name out of an absolute path (a drive letter
  produced `...\reg\C::`), and one that matters:

  **A private key file asks for `0600` and gets `0666` on Windows.** Every statement this project
  makes about a private key being unreadable by other users rests on that mode. `WriteKeyFile` now
  **verifies** the mode after writing rather than assuming the platform honoured the request, reports
  the shortfall to its caller, and `keygen` prints a warning naming the mode it actually got — at the
  one moment the operator can still act on it. Implementing Windows ACLs would need
  `golang.org/x/sys`, and the kernels carry no third-party dependencies; what changed is that the
  protection is now checked instead of asserted. A new `platforms` job builds and tests natively on
  windows-latest and macos-latest.

### Fixed — a gate that proved nothing, a keygen that deleted keys, and two false answers

- **The security gate printed PASS having executed nothing.** With the binaries absent from
  `PATH` every one of the sixteen gated attacks reported `N-A`, `N-A` was accepted in the GATED list
  as though it were a pass, and the gate ended with *"every finding recorded as fixed is still
  PREVENTED"* and exit 0 — a security claim over zero executed proofs. Worse, the banner added days
  earlier **already printed "NOT ON PATH" three times**: the evidence was on screen and the verdict
  ignored it, which makes a hollow run look thorough.

  Prerequisites (`plankton`, `nekton`, `kton`, `jq`) are now checked before a single verdict is
  printed, and a missing one refuses to produce a verdict at all. `N-A` in the gated list is no
  longer a pass: the only honest reason left is the companion checkout, so those attacks report
  **NOT RUN** and the gate ends `INCOMPLETE`, naming how many of its proofs actually executed.
  `KTON_GATE_STRICT=1` — now set in CI — makes missing coverage fail the build, and CI's
  kton-examples checkout is no longer `continue-on-error`: two gated attacks can only run against it,
  and a fixture allowed to fail silently is the same defect one level up. With it present the gate runs
  **16 of 16** rather than 14.

- **`keygen` deleted a private key it had never written.** `WriteKeyFile` returns success for a
  file that already holds exactly the requested key, so the caller could not tell *I created this*
  from *it was already here* — and on a failure writing the public half it removed `name.key`
  unconditionally. Re-running `keygen` over an existing identity whose `.pub` had drifted therefore
  destroyed the private key, while printing *"refusing to overwrite an identity"* and *"would destroy
  the only copy of that private seed"* in the same breath. The message described a protection that
  was not there.

  `WriteKeyFile` now returns a `KeyWrite` saying what it did — created, or renamed a previous file
  aside — and `Undo` reverses only that. A pre-existing key is left alone; a half-written pair is
  rolled back; a `--force` replacement that fails restores the original from its backup. Four cases,
  four tests, in both kernels, verified to fail against the old code.

- **`reproduces` claimed a byte-identity match between two malformed strings.** Hash
  normalization was attempted and its failure ignored, so `reproduces not-a-hash not-a-hash --json`
  answered `{"level":"L0","matched":true}` with exit 0. L0 means *the same output bytes*; neither
  argument named any bytes. Both compared arguments must now normalize. Equivalent spellings — bare
  hex, uppercase, surrounding whitespace — still compare equal, which is why normalizing happens at
  all.

- **`seed --parent` signed a reference its own parser cannot read.** It emitted the *subject*
  shape, `{"digest":{"sha256":…}}`, while `claim.Ref` reads `{hash?, uri?}` (nekton SPEC §7.4:
  `parent?: Ref`). A seed authored with `--parent` round-tripped to an empty `Hash` and an empty
  `Parent.Key()`: the scope hierarchy the operator asked for was signed into a permanent claim id in
  a form nothing could interpret. Now emits `{"hash":"sha256:…"}`, normalizes the argument, and
  refuses one that is neither a content hash nor a URI. The test asserts the round trip through the
  public parser, not the shape of the JSON — a test that merely grepped for `"hash"` would pass on
  output nothing can read.

- **`cursor-shift` was crying wolf** (found while re-running the gate). Its nekton half grinds a
  scope id that sorts below an existing one, and used a **random** key — so whether the precondition
  could be built in 60 attempts was luck, and a failure to build it was counted as a miss and
  reported **VULNERABLE**. A PoC that flakes into a false REGRESSION costs exactly the attention a
  real one needs. The key and timestamps are now fixed, so the ids are identical on every machine and
  every run, and an unbuildable precondition reports `INCONCLUSIVE` — *I could not set up the attack*
  and *the attack worked* are different answers.

### Fixed — the kernel reported a verification verdict it is forbidden to have

- **`material --json` emitted `"verified": false`, in both kernels.** SPEC §8.1 defines
  `VerificationMaterial` as **four** fields and says outright *"The kernel MUST NOT interpret or
  verify `material`"* — so the JSON projection added a fifth field asserting exactly the posture the
  clause denies it. The value was a constant, so it carried no information, and it carried the wrong
  one: a consumer reads `verified: false` as **checked and failed** when the truth is **nobody
  looked**. One word, two meanings, in the field a cockpit is most likely to key on. Removed; the
  four fields of §8.1 and nothing else.

  Found by a cockpit implementer building against this surface, before 0.2 froze it. After a release
  it would have cost a migration note instead of a line.

- **The test that should have caught it could not fail.** nekton's material CLI test read the field
  into a `bool` and asserted it was false — against a hardcoded `false`. It now asserts the **key
  set** against §8.1's four fields, which fails when a fifth appears (verified both ways). plankton's
  `material --json` had no test at all; it has one now, covering a listed scheme and a carried
  unknown one.

- **SPEC §8.1 now states the read-path boundary** rather than leaving it to be inferred. A kernel
  does not verify material when it stores it and does not verify it when it hands it back:
  **presence is not a check.** Whatever verification happened, happened in some tool at some earlier
  moment under a trust configuration the kernel neither recorded nor can reproduce. The clause also
  says what a kernel's output must not contain, and points a consumer that *does* evaluate evidence
  at a three-way vocabulary — *verified here* (naming who checked), *carried*, *failed* — because a
  single boolean cannot hold those three apart.

### Fixed — six divergences between the specification and the reference

All **103** normative statements in `spec/SPEC.md` were checked against the reference. Ninety-seven
held; six did not, and each is closed on the side that was actually wrong.

- **`reproduces --via` did not surface the consumer's obligation in `--json`** (§9). The human line
  did; `--json` did not — and `--json` exists precisely so a machine consumer stops parsing prose. An
  L1 (normalized) match is only valid if the normalizer is **itself** L0-qualified; a consumer that
  never sees that requirement treats L1 as settled. Now emitted as `consumerObligation`, carrying the
  clause, the requirement, the normalizer and the command that discharges it.
- **Five places where the spec overstated and the implementation was right.** §5.1's SHOULD to keep
  the hash algorithm identifier pluggable (it is hardcoded — now recorded as a deliberate 0.1 choice
  with its cost); §5.3's SHOULD to use a tested JCS rather than a hand-rolled one (impossible here:
  zero third-party dependencies is the property that keeps the kernels auditable and
  WebAssembly-compilable, so what stands in for "tested" is now named — the frozen §15 vectors, a
  `canon(canon(x)) == canon(x)` fuzz target, and the RFC 8785 example set); §6.5's `EnvData`, defined
  but unimplemented and, unlike `meta`, not marked reserved (now **RESERVED at 0.1**); and §12's
  demand that ingest "always advance the peer cursor", asked of kernels that do not sync at all — now
  stated as a duty of the party that **pulls**, which is who holds the cursor.
- **A cross-reference that pointed at nothing.** §5.3 claimed the string-for-precision rule was
  "called out where plankton/nekton fields are defined". It was not — one occurrence in the whole
  document. The honest options were to delete the claim or to write the callouts; deleting it would
  have been the cheaper lie, because a measurement really can enter a record at exactly two places.
  §6.1 now carries the rule for a `FileRef`'s `meta` (non-covered, so no identity protects it from a
  lossy round-trip) and §7.2 for a claim's `object` Literal — where the stakes are highest, since a
  claim id is `sha256(canon(Claim))` and a rounded value would be **signed**, leaving the claim
  attesting to a number nobody measured.

### Fixed — the `envtally-CF2` proof can finally decide something

- It had **two** reasons it could never run its own scenario, and both had to go before it could say
  anything. The `EXDIR` pointing at its own directory was the first (fixed earlier); the second was
  that it passed `fit.dsse.json` as a fourth argument to `release.py`, whose contract is
  `ttl trig query FIT_HASH HEAD_HASH`. So `fit_hash` was the **filename**, the gate was bound to a
  submission that does not exist, and not one condition could light whatever the graph said.

  It now runs **two** scenarios over the shipped gate — an honest 3/3 and a forged one — because
  "the attack did not light it" and "this branch never lights" are indistinguishable without the
  control. The honest one lights; the forged one lights too:

  ```
  CONTROL  foton 3/3, claim 3/3  ->  [x] the fit's environment is qualified
  ATTACK   foton 2/3, claim 3/3  ->  [x] the fit's environment is qualified
  ```

  `release.rq`'s `FILTER(?nful = ?ntot)` compares the numbers **in the qualification**, which its
  author writes; the verdict recorded inside the cited fulfilment foton is never read. The gate's own
  comment says the forgery is caught by a re-run in Act 8a — so the guarantee is real but lives
  outside the gate, while the checklist line reads as though the gate verified it. Filed as
  gitmick/kton-examples#14.

  Recorded **OPEN** and VULNERABLE, not gated: it is a property of the shipped example gate, not of
  the kernels, which record the 2/3 verdict faithfully.

### Added — properties, not just examples

- **Fuzz targets over the canonicalization boundary**, and a CI job that actually searches (30 s per
  target) rather than only replaying the seed corpus. There were no `Fuzz` entrypoints at all, and
  what makes that matter is a whole class of numbers where `canon(canon(x)) != canon(x)` — which no
  example-based test would have found, because they all used values someone had already thought of. Measured locally at **1.48 M executions, 406 new
  interesting inputs, no failure**.

  The job is separate from the main gate deliberately: a find is *not* a regression in the pull
  request's own code, and a red mark in `verify` would say exactly that.

- **Sync convergence as a property** (nekton). §12's cursor makes one promise — follow it and you
  lose nothing — and the failure mode it has to exclude is one where a full rescan recovers what an
  incremental follow cannot. The test drives the interleavings that broke it (a co-signature arriving
  after the peer is past the claim; a chain whose seed arrives late) and asserts the **consumer's
  final state**: a peer that only ever followed cursors must hold exactly what a peer reading from
  zero holds. Verified against the pre-fix behaviour, where it reports

  > the cursor-following peer holds 4 claims, the full-read peer 5 - following the cursor lost
  > something a rescan would have found

### Changed — guards and housekeeping

- **The architecture guard now enforces that the kernels open no socket** (#104). It checked
  `net/http` only, so a kernel could have grown a network dependency through bare `net` (which dials
  one directly) or `crypto/tls` (which wraps one) with the guard green. It now covers both, plus
  `net/url`. The cockpit *may* reach an address — that is what it is for — but the files that do are
  named in the guard, so growing that surface is a deliberate act visible in a diff. Verified to fail
  in both directions.

- **CI checks `gofmt`.** Nothing did; two files sat unformatted on `dev` for weeks.

- **A truncated verification-material file is reported, not swallowed.** `bufio.Scanner` stops at the
  first error and reports it only through `Err()`, which neither reader checked — one line longer
  than the 16 MiB buffer ended the loop silently and every attachment *after* it disappeared, the
  file reading as though it had simply ended. §8.1 keeps material from affecting a record's validity,
  and it still does; what was wrong was losing evidence without a word. Both readers now say the file
  is incomplete, and still return what they could read.

- **nekton's `SetPeerCursor` takes the lock plankton got in #77.** `peers.json` is one file every
  mirror mutates, so two concurrent mirrors lost one another's cursor — and a lost cursor is a
  silently re-fetched or silently *skipped* range. Merged by maximum under the lock and written
  atomically, so a cursor only ever moves forward.

### Fixed — documentation honesty

- **`docs/federation.md` named a federation client that was deleted** (#128). The line said the
  reference implementation "has a federation **client** (`kton mirror`) and **no server**". Half of
  that has been false since #101: `kton serve` went in #83, the HTTP client went with #101, and what
  `kton mirror` dispatches to today overlays a peer registry on the **local filesystem** by hash.
  Restated precisely rather than sweepingly — the kernels open no socket in either direction and
  `check-import-direction.sh` fails the build if that changes, while the cockpit still makes outbound
  requests from exactly two files on record (`kton fetch`, Rekor anchoring), neither of which
  federates.

- **§8.1 no longer overstates the binding for foton ids.** It justified a *structural* binding using
  the claim case alone — `claimId = sha256(canon(Statement))`, which is exactly the payload digest.
  For a foton that is not true: `fotonId = sha256(canon(Foton))` over the covered projection, so a
  scheme signing the payload commits to the Statement that *derives* the id, one canonicalization
  away. Measured: the two digests differ. Still checkable with no outside information, but a
  derivation rather than an identity — and a consumer comparing digests without performing it finds
  they do not match. My overclaim, corrected.

- **`security/REPORT.md` no longer presents 70 dead permalinks as evidence.** They pointed at the
  archived predecessor repository, whose history did not carry over, so none of them resolves — while
  a footer claimed they "resolve for repo members". The hashes are kept as plain text, so the trail
  survives for anyone holding the archive and nothing claims to be checkable that is not.

### Fixed — the cursor contract: `sync(since)` delivers what it promises

- **A change to a record that a peer is already past now reaches it, and the feed no longer hides
  what the store holds.** Two failures, both measured, and neither was really a numbering problem:

  **A co-signature reached nobody.** The subnekton was **rewritten in place**, so nothing was
  appended, nothing got a position, and no cursor could notice. A subnekton is an append-only log
  *because in nekton the order carries meaning* (`prev`, head, seal) — rewriting an entry erased the
  record that anything had changed. A co-signature is now its own **line**, carrying the signature
  set it arrived with; the reader unions lines that share a claim id, exactly as `Add` already
  unioned a twin at ingest.

  **A deferred claim reached nobody either.** A claim whose seed or `prev` is not held is persisted
  and structurally valid — incomplete is not invalid (§11) — but it was absent from `Records()`, so
  a peer never received it *at all*; and when the dependency later arrived and it resolved locally,
  it entered the index at its **original** position, below every cursor already issued. The feed was
  hiding a record the store was holding. `Records()` now answers from the store's lines, not from
  the index: a deferred record is offered (and still answers no query here, joins no head, and
  counts toward no scope).

  A position is now issued against the **stored bytes** rather than the record's identity, so "a new
  stored thing" and "a new position" are the same event, and a re-mirror of identical bytes is
  idempotent for free. The two kernels then differ, correctly: nekton leaves the old line in place
  and appends; plankton keeps one file per record and fotons are an *unordered* set of
  content-addressed facts, so there is no order to preserve and the record simply takes the new
  position.

  `MaxSeq` now comes from the feed, not the index — it used to return a cursor that did not cover
  what had just been delivered, so a peer would have been handed the same co-signature on every
  sync, forever.

- **§12 restated.** The normative properties belong to the **cursor's guarantee**, not to the
  record: never decreases, newer-or-changed is higher, never derived from author-influenced content.
  *"Issued once"* was an implementation detail masquerading as a promise and is gone; nothing it
  guaranteed is lost. §12 also now says a participant MUST offer records it holds but cannot
  resolve, and that how a change reaches a peer is the participant's business as long as rule 2
  holds.

- **The numbering carries an `epoch`** (`sync` answers `{records, max, epoch}`). If a store's
  numbering is lost or replaced — a deleted counter, a restored backup, a rebuild — positions start
  again from the beginning and a peer holding a high cursor would sit silently above everything it
  is offered, receiving nothing, forever. A peer whose stored epoch differs MUST discard its cursor
  and resync. A comment in `ReadSeqMap` used to assert that peers "just resync"; nothing in the wire
  form made them, so that was a claim the protocol did not support.

- `co-signer-drop` measured `max(signatures per stored line)` — the storage shape rather than the
  finding, which is whether a co-signer can be **lost**. It now counts distinct signers surviving a
  mirror *and* asks `by signer` for each, which is what the finding was about.

### Fixed — boundary and identity rules

- **Canonicalization is idempotent, and the number rule is on the value rather than the spelling**. The exactness check ran only when the literal held no `.`, `e` or `E`, so acceptance
  depended on how a number was written:

  ```
  100000000000000000000   refused
  1e20                    ACCEPTED -> canonicalized to 100000000000000000000, which the same
                          canonicalizer then refused on a later parse
  9007199254740993.0      ACCEPTED and silently rounded, while the integer token was refused
  ```

  Two tests now run on every number, because neither alone suffices: the **literal**, parsed
  exactly (`9007199254740993` rounds to a double whose magnitude is exactly 2^53, so a test on the
  parsed value would accept 2^53+1 and sign its neighbour), and the resulting **value**
  (`12345678901234567890.5` is no integer literal, but its double is a huge integer whose canonical
  form the first test would then refuse). `canon(canon(x)) == canon(x)` now holds for everything
  accepted, checked over a corpus.

  **This narrows the accepted input set relative to RFC 8785**, which happily serializes `1e30`.
  That is deliberate: `9007199254740993` and `9007199254740992` serialize to the *same* bytes, so
  two records differing by one would share a content address. §5.3 now states the restriction, and
  its normative example list no longer implies `1E30` is accepted.

- **A field that would vanish before signing is refused**. Both authoring parsers decoded
  straight into structs, which destroys the evidence: Go keeps the **last** of a duplicate name and
  stops at the end of the first document. `"why":"first","why":"second"` was signed as `"second"`;
  `CanonJSON` accepted `{"x":1} {"ignored":2}` and returned only `{"x":1}`. The new
  `core.CheckJSONDocument` runs on the raw bytes — one complete document, no duplicate names — and
  plankton's foton spec additionally rejects unknown fields, so a misspelled `inputs` no longer
  disappears. The opaque `descriptor` stays fully extensible.

- **A precomputed foton id now equals the id of the record signed**. `FotonID` used the
  supplied hash strings verbatim while the signing path normalized them, so an accepted uppercase
  hash produced two different ids for one spec — a cockpit that precomputes a result id held a
  reference that did not resolve to the record it went on to sign. Both paths go through one
  normalized representation.

- **Structural foton validation is complete, and its failures are refusals**. A signed
  foton with two different hashes at the same **absolute** input path was accepted *and indexed*;
  its action key then failed to compute and the registry silently omitted the action-key index while
  leaving the record queryable everywhere else. `Validate` now checks bound-hash syntax, relative
  work-tree paths and duplicate input paths (path-only unbound slots stay legitimate), and both
  ingest and the read path refuse a record whose action key cannot be computed.

  Separately, `len(descriptor) == 0` conflated `descriptor: {}` with **no** descriptor, so an empty
  object let an arbitrary incorrect ref through unchecked and shared the bare-ref action-key
  namespace. Only `nil` is absent now; a present descriptor is hashed, empty or not.

### Changed — release and contributor plumbing

- **CI runs on `dev`, not only `main`** — a direct push to the active development branch was
  ungated; only pull requests were ever checked.

- **The gate and released binaries build on a supported Go line**. 1.22 is outside Go's
  support window, and the standard library ships inside every released binary — having no
  third-party modules does not remove toolchain maintenance. The declared `go 1.22` floor is now
  *proven* by a separate `compat` job rather than doubling as the release baseline.

- **`CONTRIBUTING` no longer tells readers to run `go test ./...` from the repo root**,
  which fails: the workspace root is not a module. It gives the per-module loop CI actually runs.

- Stale capability claims removed: the root README advertised `serve`, Annex C said the reference
  ships the HTTP federation **client** (deleted in #101), §13 said `kton anchor` cannot store a
  proof though `--store` does, and `kton/README` gave a build command from the wrong directory.

### Fixed — a union is now commutative

- **A multi-source read gave a different answer depending on argument order**. §11–§12 promise a conflict-free set union, and an operation whose result depends on the
  order of its arguments is not one. Three separate ways it did:

  | | before | after |
  |---|---|---|
  | a scoped child in A whose seed is in B | `child_first=false, seed_first=true` | held either way |
  | the same claim signed by two parties | 1 signature; which signer survived depended on order | 2 signatures either way |
  | material attached in the second source | lost (plankton: lost even to an **empty** second source) | merged from every source |

  `OpenUnion` opened `dirs[0]` normally — which *settled it alone* and **dropped**
  whatever did not resolve — and then settled only the remaining sources against that finished
  view. A's unresolved child was therefore discarded before B had even been read. Every source's
  raw records are now collected first and settled **together**, once.

  `settle` skipped a claim id it had already seen. A claim id covers the **payload**
  only, so two independent signers of identical bytes are one claim with two signatures — which is
  what `Add` already did at ingest. The union now merges them in memory (never writing: a read must
  not mutate a source), and refreshes the signer index so `BySigner` finds both. `unionSignatures`
  still refuses to merge across **differing** payload bytes, which is the point and is preserved.

  plankton allocated an empty material map for a union and never filled it; nekton kept
  only the first source's. Material is now merged from every source, deduplicated by attachment, and
  independently of settling — §8.1 says a record's validity never depends on its material, and the
  converse has to hold too.

  Regression tests walk **all six permutations** of a three-link chain across three stores, both
  orders of a co-signed twin, and material in every source position including empty and duplicate
  sources — each verified to fail without its fix.

### Fixed — identities are protected, and failed writes say so

- **`keygen` no longer overwrites an identity, and no longer inherits a file's permissions**. `os.WriteFile(path, seed, 0600)` looks safe and is not: the mode applies only when the
  call *creates* the file, so a pre-existing world-readable `alice.key` kept `0644` and received the
  new private seed. And `keygen alice` twice succeeded twice — the first seed was gone, and records
  signed with it could no longer be checked against that filename. The signatures stayed
  cryptographically valid; what was destroyed was the ability to check them.

  Both kernels now go through one shared `core.WriteKeyFile`: `O_EXCL`, so the mode is always the
  one asked for; an existing destination is refused with a message naming the fix; `--force`
  **moves** the old file to `<name>.key.old` rather than deleting it — this path destroys key
  material under no circumstances. An identical `--seed` is a no-op, so a reproducible snapshot
  re-runs without `--force`. A failure writing the public half removes the private half rather than
  leaving a keypair whose public key nobody has.

- **A mirror that cannot write now fails, loudly**. All three entrypoints reported success
  after storing nothing:

  ```
  plankton mirror <peer>      "0 new; registry holds 0 fotons"                        exit 0
  kton mirror plankton <peer> "0 new, 2 skipped"                                      exit 0
  nekton mirror <peer>        "1 unresolved (missing dependency - an incomplete chain)" exit 0
  ```

  The nekton wording was not merely vague, it was a wrong diagnosis of the only error class that
  could arrive: `Add` **persists** a claim whose seed or prev is missing and returns nil (§11 —
  incomplete is not invalid), so a missing dependency never reached that branch. Every error that
  did was permanent (unparseable, unsigned, structurally invalid) or environmental (a local write
  failure). The retry loops could therefore heal nothing, and are gone.

  `nekton/registry` gains `ErrPersist`, mirroring plankton's, so a caller can tell *"this record is
  invalid, skip it"* from *"I could not write, nothing was stored"*. A local write failure now
  returns non-zero and names the cause; a refused peer record is counted, named, and also exits
  non-zero, because a silent skip is how an incomplete mirror looks complete.

- **`nanopublish --rsa` no longer claims to have saved a key it lost**. With a path whose
  parent did not exist, the command generated an RSA key, published, printed *"generated a new RSA
  key and saved it to …"* and exited 0 — and the file did not exist, so the next run minted a
  different identity. The save's error was discarded with `_ =`. Separately, **any** read error was
  treated as "no key here" and fell through to generating a new one, so a permission problem
  silently replaced the identity that was requested. Both now fail with the reason.

### Changed

- **A subnekton is one file** (#41). A nekton store is now one JSONL file per scope plus one for
  the unscoped nekton:

  ```
  objects/scope/<scope_id>.nekton.jsonl    a subnekton: its seed and every claim chained under it
  objects/unscoped.nekton.jsonl            the unscoped nekton
  objects/.format                          the layout marker
  ```

  A scope is a bounded, federatable sub-registry, and this gives it one artifact — a thing that can
  be chmod'd, sparse-checked-out, copied or handed over whole, none of which a flat pile of
  per-claim hashes can be. The file is a bag, not a sequence: order stays the chain's alone
  (`prev`), so the file never becomes a second, unsigned representation of order that could drift
  from the signed one. Reads still resolve pre-0.2 per-claim objects, and a write migrates a record
  the first time it touches it, so an existing store keeps working and converts as it is used.

- **`sync(since)` stops losing records** (#97). §12 always said the answer is "records with
  a local sequence above `since`, **in append order**". Both kernels instead derived that sequence
  from the record's rank in the hash-sorted store, recomputed on every load — so the one guarantee a
  cursor exists to give (*ask again with this number and you lose nothing*) did not hold. In plain
  use, only a record whose hash happened to sort last was ever delivered to an already-synced peer:
  measured at **7 of 8** new records silently withheld. It is also grindable — a scope id is the
  hash of a seed an attacker writes, and a scope that sorts early pushes an existing scope's records
  back under the peer's cursor for good (1–20 attempts, measured).

  A position is now issued **once**, at first sight, and never recomputed. It lives in a `.seq` file
  next to `peers.json` — deliberately outside `objects/`, so the record tree a git federation ships
  stays byte-identical across peers and conflict-free to merge. Gated as `cursor-shift`.

  **On upgrade:** an existing store is numbered on first open, in the same order it was already
  being numbered in, so peers do not re-sync. Positions are not dense — a record that is dropped or
  refused may still consume one — and gaps carry no meaning.

- Claim ids, envelopes, signatures and the wire format are unchanged. `specVersion` stays `0.1`:
  this is a storage layout revision, not a protocol change.

- **`pin` and `blob` are plankton commands** (#102). `plankton pin <file>` and
  `plankton blob <sha256:…>`. Pinning needs no address — a hash says *what*, and the bytes are
  already on this machine — so it was never a cockpit capability. Fetching bytes that are **not**
  here is a different thing and stays in the cockpit (`kton fetch`).

  The store's location moves with them: `blobstore.Subdir` and `blobstore.OpenFor(registryDir)`
  replace a `filepath.Join` every caller wrote by hand against a constant that lived in the
  cockpit's `federation` package — plankton's own storage layout declared in a package that
  *depends on* plankton.

  The path is unchanged (`<registry>/blobs`), so an existing store stays readable and both
  spellings reach the same bytes; a test pins that layout so a later refactor cannot quietly
  relocate everyone's pinned data. `kton pin` and `kton blob` still work and print a deprecation
  note; they go when the cockpit leaves the repository.

### Fixed

- **A claim spec could name a subject that silently disappeared** (#106). The authoring spec spells a
  subject `hash: "sha256:…"`; the signed statement spells the same thing `digest: {sha256: …}` (the
  in-toto form, SPEC §7.3). Anyone who read a signed statement and reasoned backwards wrote `digest`
  in the spec — `encoding/json` dropped the field it did not know, and the subject rendered as `{}`.

  ```
  in                          out
  {hash:"sha256:…"}           {digest:{sha256:…}}   ok
  {name, hash:"sha256:…"}     {digest, name}        ok
  {digest:{sha256:…}}         {}                    everything gone, in silence
  {name, digest:{…}}          {name}                the hash gone, in silence
  ```

  The claim was then **signed, ingested, verified and attachable** — and about nothing. `about <hash>`
  could never reach it, because it was about no hash. `show` printed `subject:` followed by an empty
  line. Not one word of warning.

  Three changes, because the hole had three mouths:

  1. `Validate` now refuses a subject entry whose `Key()` is empty — neither a `digest` nor a `uri`.
     Counting the subjects was never enough; `subject: []` was refused while `subject: [{}]` passed.
     It sits at the gate **every** claim crosses, so a record arriving by mirror or by a git merge is
     caught too, not only one authored locally. A `name` alone is a label, not an identity.
  2. `ParseSpec` refuses an **unknown field** instead of dropping it, and says what to write instead
     when it sees `digest`. A misspelling in a document about to be signed must never be an omission;
     this also catches `predicat`, `subjects`, and every other typo at the one place a human writes
     the file.
  3. `verify` now reports the **structure** as well as the signature, in both kernels, and exits 3
     when the signature is genuine but ingest would refuse the record. A valid signature says who
     signed the bytes, not that the substrate will store them — so `verify` used to issue a clean
     bill of health for a claim `add` rejects, and anyone who verified a file without adding it
     believed it was good. Exit 0 now means genuine **and** storable; 1 and 2 keep their meanings.

  Found by the examples workstream while writing claims by hand. One of the project's own test
  fixtures had fallen into the same trap: `claim_test.go` built a Statement with `subject: [{"hash":
  …}]`, which is the spec spelling in the wire position, and had been asserting over a claim about
  nothing — green the whole time.

- **`nekton seed --when` / `nekton annotate --when`** (#42). `when` is covered by the claim id, and a
  scope id *is* its seed's claim id — so a wall-clock timestamp made the identity a function of when
  you ran the command. A 2243-claim corpus rebuilt three times produced three different root ids,
  and every child scope and claim moved with it. Pin the timestamp and a rebuild lands on the same
  ids. A non-RFC-3339 value is refused before signing, not at ingest: a timestamp caught after
  signing has already been signed.

- **`keygen --seed <64-hex>` and `pubkey <key.key|hex>`**, both kernels (#44). The sibling of #42 for
  the other half of a record's identity: the public key sits inside every signed payload, so a random
  key per run moved every record id no matter how fixed `when` was. A hand-written seed was already
  accepted as a `.key`; what was missing was the way back to the `.pub` hex that `verify`,
  `--trust-keys` and the viewer key directories read. With both, two runs of the same corpus produce
  a byte-identical store. A seeded key is only as strong as its seed — for fixtures, not for an
  identity anyone must trust.

- `plankton add` no longer needs one process per record for bulk ingest (#37).

- `nekton about` / `nekton by` emit structured JSON with `--json`, so a consumer can read the claim
  axis without parsing prose (#39).

- Foton authoring lifted out of the CLI into `kton.dev/plankton/foton` (#35).

- A claim about a URI subject renders as an edge, not a floating node (#33).

### Removed

- **The HTTP federation client** (#101) — `kton mirror <url>`, the `kton/federation` package, and
  the two raw `http.Get` call sites behind `--with-material`. `kton serve` went in #83; this is the
  other half. A protocol repository is about bytes, not about which other protocol carries them
  somewhere: §12 fixes the queries and the wire form and leaves the **transport** unspecified, and
  the HTTP binding in Annex C is informative.

  It had **no caller**. `kton mirror` appears 25 times across the examples, the cockpit and
  kton-web — not once with an `http(s)://` peer. The only URL occurrences anywhere were two lines
  of documentation.

  Three of the four unbounded HTTP clients in the repository disappear with it, rather than being
  hardened: `federation.Sync` and `federation.GetBlob` (no timeout; `GetBlob` read the **whole**
  body into memory before comparing the hash), `nektonHTTPMirror`, and the material pull that made
  one untimed request **per claim id**. `mirror --pin` and `mirror --with-material` go too: both
  only ever did anything for a URL peer and were silent no-ops on a local directory.

  **What replaces it:** nothing, because nothing used it. `plankton records --json --since N` and
  `nekton records --json --since N` answer `sync(since)` on stdout — the binding the cockpit
  already reads. Mirroring a local registry directory is unchanged and stays in the kernels
  (`plankton mirror` / `nekton mirror`); a URL is now refused with a message saying where the
  capability went.

  The deleted package held the only tests over the §12 conformance vectors, and they tested the
  **consuming** side. They are replaced by a producer-side test that asserts
  `plankton records --json` re-emits `testdata/federation/sync-plankton.json` as the same document —
  the direction that matters now, and the first thing to actually compare the two.

- **`kton serve`, and the whole HTTP server** (#83) — the largest breaking change in this release.
  `federation.NewServer`, the nekton handler, the `serve` verb, and with them the `:8787`/`:8788`
  defaults. **A consumer that read a registry over `/sync` must move to `plankton records --json
  --since N` / `nekton records --json --since N`**, which return exactly the same document on stdout.

  SPEC Clause 12 was restated first: the queries and the wire form are normative, the transport is
  not, and the HTTP binding moved to informative Annex C. A specification of a protocol is not a
  place to distribute a network service — a listening socket brings authentication, transport
  security, rate limiting and request bounds with it, and those belong to a deployment. Writing a
  server over the Clause 12 table is a small amount of code in any language, and
  `reference/testdata/federation/` fixes the bytes it must produce.

  The federation **client** is unaffected: `kton mirror` over a URL or a directory still works.

- **`kton/reference/web/graph/`** (#72) - ~2500 lines of browser-facing code, and with it the
  `graph.wasm` release artifact, its `wasm_exec.js`, their checksums and the `graph.wasm.buildinfo`
  recipe. Nothing in Go imported it; it was a leaf `package main` whose own harness described it as
  validating "the exact logic that the wasm build serves to the browser". kton-web already built it,
  copying `graph.go` and `sign.go` out of a pinned kernel checkout, and already superseded
  `main_wasm.go` with its own export groups. It belongs there.

  The reproducibility check moves rather than dies - two builds from different directories with
  `-trimpath`, required to be byte-identical - because reproducibility of a browser artifact is
  kton-web's concern. What stayed here is the kernels' own obligation to compile for
  `GOOS=js GOARCH=wasm` (`CONTRIBUTING.md:13`), which CI now proves by compiling rather than by
  grepping imports.

  Consumers of the `graph.wasm` release asset must take it from kton-web from 0.2 on.

- The 3.7 MB unstripped native harness binary that `web/graph` had committed into the tree.

### Added

- **`plankton records` / `nekton records`** (#85) — every record with its signed envelope, the
  Clause 12 `sync(since)` answer on stdout. `plankton show --json` now carries the envelope too: a
  consumer that has to *verify* needs the bytes the signature stands over, and a projection is not
  those bytes.

- **`plankton attach` / `material`, `nekton attach` / `material`** (#62, #64) — bind external
  verification material to a record by its content address (§8.1) and read back what is attached.
  Stored, never evaluated.

- **`kton anchor --store`** (#62) — record the verified Rekor entry on the record, which is what §13
  asks for; without it the proof only ever reached stdout.

- **`kton mirror --with-material`** (#62) — make this copy of the evidence complete, asking the peer
  about every claim held rather than about the last sync batch.

- **`--print-id`** on `nekton claim`, `annotate` and `seed` (#56) — the bare id alone on stdout, the
  contract `plankton author` already had. `plankton add` too (#74).

- **`--json`** on `plankton producer`/`uses`/`lineage`/`reproductions`/`reuse` and `nekton head`
  (#57, #74, #89). A record's id is a named field there, so nothing has to assume it is the first
  hash on a line — and `reproduces --json` reports its **level** as a field, which a signed
  `reproduces` claim records and which the exit code cannot distinguish.

- **`kton fetch --allow-local`** (#81) — see Security.

### Security

- **`kton fetch` no longer dereferences a locator nobody verified** (#81). A located-at claim is a
  suggestion from whoever signed it, and ingest stores signed claims *without* verifying them
  (§8: the wire carries a keyid, not a key) — so anyone able to put a claim in front of a registry
  chose the URI this process opened. Dereferencing is a request made from the host, and for
  `file://` a read of its disk; the hash check afterwards proves what the bytes are, cannot undo the
  request, and for a file whose hash is known does not even reject the result.

  `--trust-keys <dir>` is now required, the signer is derived from the key that actually verifies
  (never the declared keyid), `file://` and addresses on this host or network need `--allow-local`
  on top, redirects are re-checked against the same rule, and a body is bounded.

- **`blobstore` refuses a path built from anything that is not a content hash** (#79), and `/blob`
  answers 400 rather than 404 for a malformed one. Fixing it surfaced a second bug: `Get` compared
  the content hash against the caller's *spelling*, so an uppercase or bare digest found its file
  and then reported it corrupt.

### Security suite

- **`security/REPORT.md` was overclaiming its own coverage — in the release whose headline is that
  the security suite stopped doing that.** Its posture line said *"27/29 spectrum members fulfilled ·
  27 closed · 2 open"* over a Closed table with **24** rows, and *"10 of the 28 PoCs are executable
  and run in `check.sh`"* when **17** are executable and the gate runs **16**. Four gated PoCs
  (`cursor-shift`, `read-path-ungated`, `scope-path-traversal`, `union-across-payloads`) had no row
  in any summary table, and `cursor-shift` had no entry at all. Recounted from the directory: **27
  closed · 3 open · 2 accepted boundary, of 32**.

- **`envtally-CF2` was recorded closed and is not.** REPORT.md had it under Closed with a fixed-at
  commit; `check.sh` has it in the OPEN list because, once the PoC's path to the shipped release gate
  was repaired, the gate ticks **none** of its seven conditions — so "env-qualified stayed unticked"
  is true with *and without* the attack and decides nothing. It reports `INCONCLUSIVE`, never a pass.
  Filed as gitmick/kton-examples#14, still open. Moved to Open with the reason written down.

- **`security/check-report-counts.sh`** — new guard, run by `check.sh`. REPORT.md states counts about
  its own directory; a number in prose is maintained by whoever remembers to, which is the same
  defect this suite keeps finding in the code it attacks: a claim nothing can falsify. The guard
  recomputes attack totals, closed/open/boundary rows, executable PoCs and what the gate actually
  runs, and fails on any disagreement — including a PoC on disk that no table records. Verified to
  fail both ways (a wrong count, and an unrecorded script) before being wired in.

- **`check.sh` now prints which binaries it tested** and warns when one predates the working tree.
  Four findings read as REGRESSION during the spec audit against stale binaries in `~/bin` while the
  tree was clean. Every PoC resolves `plankton`/`nekton`/`kton` off `PATH`, so a green gate — and a
  red one — is a statement about whatever binaries happened to be there. A gate whose verdicts cannot
  be attributed to a build is not evidence.

- **The plankton registry takes a lock around its signature union** (#77), and re-reads from disk
  under it. `concurrency-races` was VULNERABLE on every run: the union merged against this process's
  in-memory copy, so two processes co-signing one record each merged into a stale view and the
  second atomic rename discarded the first's signature. Atomic rename makes each write indivisible;
  it does nothing for a read-modify-write spanning two of them. The lock is **per object file**, not
  store-wide — writers contend only on the same record, and a bulk ingest of distinct records has
  nothing to serialize. `peers.json` gets its own, and merges cursors by maximum rather than
  overwriting, so two concurrent mirrors cannot lose one another's position. Posture returns to 24
  closed / 2 open, this time with an executable PoC behind the claim.

- `security/REPORT.md` recorded `concurrency-races` as closed with an "atomic temp+rename + locked
  union-write". There is no lock in the plankton registry — nekton serialises its union with
  `.objects.lock`, plankton does not — so two processes still lose a co-signature. Reopened, with
  the half that was genuinely fixed (the atomic write) stated as such. Posture is now 23 closed /
  3 open, not 24 / 2.

- The `concurrency-races` PoC was a stub that printed a sentence and no verdict, so the gate could
  not see the gap. It is executable now and loses a signature in every run.

- `security/check.sh` gained an `OPEN` list, so a known-open finding runs and reports without
  failing the build; it prints its own coverage ratio (10 of 28 recorded attacks) and names a
  skipped attack instead of dropping it silently from the gate.

- `security/README.md` claimed every PoC prints a verdict and that the gate runs them all; 18 of 28
  print none and it ran 9. `REPORT.md` claimed it could be regenerated by
  `provenance/render_report.py` and verified against `keys/redteam.pub`; neither the renderer, the
  signed claims nor `keys/` are in this repository. Both corrected.

- Attack PoCs read the nekton store through `security/attacks/_records.sh` instead of globbing a
  layout. Three of them hardcoded `objects/sha256/*.json` and reported a false regression under the
  new layout while the property they test still held.
