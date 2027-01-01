# kton - a content-addressed provenance protocol

### Version 0.5.8 (in development)
### Status: Draft

© 2026 Michael Hackl

This specification is subject to the **Community Specification License 1.0**, available at
[../community-specification/01-community-specification-license-v1.md](../community-specification/01-community-specification-license-v1.md).
Its scope and governance are in [../community-specification/](../community-specification/).

---

## Foreword

kton specifies a minimal, transport-neutral protocol for **content-addressed data provenance**: a
format and a set of verification semantics for recording *how a result was produced* (the **plankton**
layer) and *what has been attested about it* (the **nekton** layer), such that any party can re-derive
and independently verify those records **without trusting their producer**.

This document unifies and supersedes the earlier layer-specific drafts (`../nekton/spec/SPEC.md` and
prior revisions of this file), which are retained only as working notes. Where this document and those
disagree, this document governs.

Drafted following ISO standard conventions (per the Community Specification template) to ease a later
transition to a formal standards body. Clauses are **normative** unless marked *(informative)*.
Sections still hardening at 0.1 are marked *(0.1 - subject to change)*.

## Introduction

A kton record is a signed statement over content hashes. Two records with the same content have the
same identity; a record whose bytes were altered after signing does not verify; a reference to content
that does not hash as claimed does not resolve. From these three properties everything else follows:
lineage is a hash join, federation is a conflict-free union, and trust is a matter of *which keys a
reader chooses to believe* - never of a central authority. The protocol **documents; it never
executes**.

## 1 Scope

This specification defines:

- the **canonicalization** and **content-addressing** rules by which record identity is computed
  (§5); <!-- scope:in canonicalization -->
- the **plankton** result format - `FileRef`, `Foton`, action key, potentials, optional environment -
  and its wire form (§6); <!-- scope:in plankton-format -->
- the **nekton** attestation format - `Ref`, `TermRef`, `Claim`, and the scope/seed/chain grammar -
  and its wire form (§7); <!-- scope:in nekton-format -->
- the shared **signature and identity** model (§8), including where external verification
  material - identity and time evidence produced by other schemes - attaches (§8.1);
  <!-- scope:in signing-model --> <!-- scope:in verification-material -->
- **reproduction and normalization** semantics (§9) and **tool/environment qualification**
  (§10); <!-- scope:in reproduction --> <!-- scope:in tool-qualification -->
- **registry resolution** and the completeness/validity distinction (§11), **federation and
  aggregation** (§12), and **conformance** (§15).
  <!-- scope:in registry-resolution --> <!-- scope:in federation -->

The following are **out of scope** (implementation choices; no patent commitment attaches):
specific transports and hosting (git, GitHub, HTTP, object stores) <!-- scope:out transports -->;
specific signing backends (Sigstore, RSA/nanopublication, a particular transparency log, an eIDAS
trust service) <!-- scope:out signing-backends --> and the evaluation of any evidence they produce
<!-- scope:out evidence-evaluation -->; **document-rendered signature forms** such as signed PDFs,
which sign a rendering rather than the record and are therefore projections (§14 and §8.1)
<!-- scope:out document-rendered -->; specific tools, executors, and cockpits
<!-- scope:out tools-and-cockpits -->; and the reference source code (licensed separately,
Apache-2.0) <!-- scope:out reference-code -->.

The **patent** Scope of this Working Group - what the Community Specification License commits - is
defined by `../Scope.md`, not by this clause. The two are deliberately
kept in step and `scripts/check-scope-drift.sh` fails CI if they diverge, but they answer different
questions: this clause says what *this document* specifies, that file says what the commitment
covers.

A conforming implementation MUST NOT require any particular cockpit, executor, transport, or hosting
provider, and MUST NOT execute the protocols, normalizers, or tools that records describe.

## 2 Normative references

- **RFC 2119 / RFC 8174** - keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, MAY, OPTIONAL.
- **RFC 8785** - JSON Canonicalization Scheme (JCS).
- **RFC 4648** - Base64.
- **RFC 3339** - date/time on the Internet (timestamps).
- **in-toto Attestation Framework v1** - the Statement envelope shape.
- **DSSE** (Dead Simple Signing Envelope) - the signing envelope and PAE.
- **Multihash** - the self-describing hash convention (`sha256:` prefix).
- **FIPS 180-4** - SHA-256.

## 3 Terms and definitions

- **content hash** - the SHA-256 of a byte string, written `"sha256:" + hex` (lowercase).
- **canonical JSON** - the byte-exact JSON form defined in §5.
- **FileRef** - a reference to a file by content hash (§6.1).
- **foton** - the run, recorded: input tree → protocol → output tree, and optionally where it ran
  (§6.2, §6.5). An edge in the graph.
- **action key** - the identity of a *computation* (inputs + protocol), independent of outputs (§6.3).
- **potential** - a foton with unbound slots; a template/normalizer definition (§6.4).
- **conditional foton** - a foton whose step read state the record cannot pin (a database, the
  network, the clock), marked by `protocol.conditions`: verifiable by hash, but reproducible only when
  its conditions hold (§6.2).
- **claim** - a signed subject–predicate–object attestation (§7.2).
- **scope / seed** - the structural chain grammar for accountable claim ordering (§7.4).
- **ray** - a connected subgraph (a path or DAG) of fotons (§10).
- **spectrum** - a set of rays (e.g. package and integration tests) that defines a tool or environment
  (§10).
- **reproduction level** - L0 byte-identical / L1 canonical-identical / L2 within-tolerance (§9).
- **kernel** - an implementation of the record layer itself: canonicalization, identity, storage,
  indexing, resolution and verification. Requirements addressed to "a conforming kernel" bind that
  layer, whether it ships as a library or behind a command-line tool. A *cockpit* (a tool that
  drives a kernel), an *executor* and an *aggregator* are not kernels.
- **aggregator** - a discovery index over records; not a store and not a trust anchor (§12).
- **store** - the records one party holds in one place, with what is attached to them. Every store
  has a root (§7.4); there is no central store (§11).
- **registry** - the index a kernel keeps over a store, by which it resolves records (§11).
- **participant** - a party that holds a store and answers the §12 queries over it.
- **source** - a store a reader reads from; resolution is relative to the sources read (§11).
- **reader** - whoever reads records and decides what to believe: verifies signatures, applies a
  trust policy and, where this document says so, refuses an ill-formed record (a *conforming
  reader*). A reader is not a kernel.
- **verification material** - external evidence *about* a record - who signed it, or that it existed
  by a given time - bound to the record by its content address and opaque to the kernel (§8.1).

## 4 Conventions

Key words are per RFC 2119/8174. A **conforming implementation** is one that satisfies every MUST and
MUST NOT in §5–§15. `object.field` denotes JSON member access. `sha256(x)` denotes the content
hash of byte string `x`. `canon(v)` denotes the canonical JSON encoding (§5) of value `v`.

## 5 Content addressing and canonicalization  *(interoperability core - highest priority)*

Canonicalization is the single most interoperability-critical part of this specification: two
independent implementations MUST compute the **same** hash for the **same** content, and they can only
do so if the canonical byte form is exact.

5.1 The content hash function is **SHA-256**. A content hash is the ASCII string `"sha256:"` followed
by the lowercase hex encoding of the 32-byte digest. Implementations SHOULD keep the algorithm
identifier pluggable for future agility, but MUST emit and accept `sha256:` at 0.1.

*The reference implementation does **not** follow that SHOULD: `HashBytes` calls `sha256.Sum256` directly
and `NormalizeContentHash` hardcodes the seven-character prefix and the 64-character digest. That is a
deliberate choice at 0.1 - a pluggable identifier with exactly one value is indirection without
agility - and the cost of changing it later is a search for two literals. Stated so the gap is a
decision rather than an oversight.*

5.2 A **file's** content hash is computed over its uncompressed byte content.

5.3 **Canonical JSON** is defined as **RFC 8785 (JSON Canonicalization Scheme, JCS)**. A conforming
implementation MUST canonicalize per RFC 8785 before hashing, and SHOULD use a tested JCS
implementation rather than a hand-rolled serializer or a `JSON.stringify`-style encoder, which are not
JCS-conformant at the edges. The rules are restated here so this specification is self-contained and
testable (see the conformance tests in `../reference/core/canon_test.go`):

- **Numbers** MUST be serialized by the ECMAScript Number-to-String algorithm (RFC 8785 §3.2.2.3):
  shortest round-tripping IEEE-754 double form, lowercase `e`, explicit `+` on positive exponents, no
  trailing zeros - e.g. `4.50` → `4.5`, `2e-3` → `0.002`, `1.0` → `1`, `1e-27` → `1e-27`.
- **Numbers are additionally *restricted* on input, beyond what RFC 8785 will serialize.** A number whose
  value is an **integer with `|v| > 2^53`** MUST be refused, in every spelling: `9007199254740993`,
  `9007199254740993.0` and `1e30` alike. RFC 8785 defines a serialization for such values, and that is
  the problem: `9007199254740993` and `9007199254740992` serialize to the *same* bytes, so two records
  differing by one would share a content address. A canonicalizer for a content-addressed substrate
  cannot accept an input whose identity it cannot keep distinct.

  The restriction is on the **value**, never on the spelling. Enforcing it only for integer literals -
  and letting the exponent and decimal forms of the same value through - would make acceptance depend
  on how a number was written, and would produce canonical output the same canonicalizer then refuses
  to parse. **`canon(canon(x)) == canon(x)` MUST hold for every
  accepted input.**
- **A value that needs more precision or range than an IEEE-754 double can hold** - a high-precision
  measurement, a large integer id, an exact decimal - **MUST be carried as a JSON string, never a JSON
  number.** This is a schema-design rule, called out where plankton/nekton fields are defined, not
  merely a serialization rule; the input restriction above is what enforces it at the boundary. It is
  called out again at each field that can carry a measurement: §6.1 (a `FileRef`'s carried `meta`) and
  §7.2 (a claim's `object` Literal and its `evidence`).
- **Strings** MUST be escaped per RFC 8785 §3.2.2.2: control characters below U+0020 use the five named
  short escapes (backspace, tab, line-feed, form-feed, carriage-return) or otherwise a **lowercase**
  four-hex-digit escape; above U+0020 only the double-quote and the backslash are escaped; every other
  character - including all non-ASCII and the forward slash - is emitted literally as UTF-8. (Uppercase
  hex, escaping non-ASCII, or escaping `/` each produce different bytes and break interoperability.)
- **Object member names** MUST be sorted by their UTF-16 code units; **array element order MUST be
  preserved** - never sorted, because order is data (a reproduction chain, a list of parents).
- No insignificant whitespace; `null` / `true` / `false` serialized as those tokens.
- Input MUST conform to I-JSON (RFC 7493): no duplicate member names; valid Unicode; and **no Unicode
  normalization is applied** - strings differing only in composition form (NFC vs NFD) are different
  content and hash differently.

Canonicalization fixes the byte representation, not the meaning: parsing canonical bytes back yields the
same logical value. It is the technical floor under kton's truth-coupling - without "same content →
same bytes → same hash" holding across independent implementations, "well-formed ⇒ verifiable across
strangers" cannot hold.

*(0.1 limitation: the reference implementation hard-rejects duplicate member names and
non-double-representable integers, but routes values through the platform JSON layer, which
**deterministically** replaces invalid UTF-8 with U+FFFD instead of erroring as strict I-JSON requires,
and does not yet hard-reject lone surrogates. This affects only malformed input; well-formed records are
fully JCS-conformant and the conformance vectors verify byte-for-byte.)*

*The reference implementation cannot follow the SHOULD above: the kernels use the Go standard
library only - the property that keeps them auditable and WebAssembly-compilable - so its JCS is
hand-rolled, 392 lines of it. The one exception is `golang.org/x/crypto/blowfish` (with `x/term` and
`x/sys`), maintained by the Go team, for reading an encrypted OpenSSH signing key (`plankton/keys`);
nothing that canonicalizes, hashes or verifies depends on it. What stands in for "tested" is the frozen
conformance vectors of §15, a fuzz target asserting `canon(canon(x)) == canon(x)` over machine-generated
input, and the RFC 8785 example set. An implementation that *can* take a dependency should take one; this
one weighs the two and chooses.*

5.4 **Record identity** (foton id, claim id, `scope_id`, `protocol.ref`, action key) is `sha256(canon(
…))` over the indicated value. **Identical content coincides**: two records whose canonical forms are
equal have the same identity, regardless of cosmetic input differences (member order, whitespace, line
endings). *(This is the requirement Scenario 1, "The Misunderstanding," tests.)*

5.5 Canonical JSON is used for **identity and addressing only**. It MUST NOT be relied on for
signatures: signatures are computed over literal payload bytes (§8), keeping the trust layer
independent of canonicalization.

5.6 **Hash binding.** Wherever a record references content by hash, a reader that fetches bytes for
that hash MUST reject them if their SHA-256 does not equal the referenced hash. Trust the hash, not the
host. *(Scenario 2 / Scenario 8.)*

## 6 The plankton layer - results

### 6.1 FileRef

A reference to a file. The protocol stores **no bytes**.

```
FileRef := {
  hash?:      ContentHash,   # present = BOUND; ABSENT = an unbound slot (§6.4), keyed by `path`
  path?:      string,        # RELATIVE path within the foton work tree, e.g. "raw/data.csv"
  id?:        string,        # OPTIONAL persistent identity, `<scheme>:<value>` (locator material, §8.1)
  uri?:       [ string ],    # OPTIONAL location hints (carried, not covered)
  mediaType?: string,        #                                         (reserved at 0.1 - see below)
  meta?:      object         #                                         (reserved at 0.1 - see below)
}
```

- Identity and integrity derive from `hash`. `uri`, `id`, `mediaType`, and `meta` are **carried, not
  covered**: they are location/description hints and MUST NOT affect any identity computation (foton id
  or action key). A reader MUST verify fetched bytes against `hash` (§5.6).
- **A co-signature attests the covered projection.** A co-signer signs the stored payload as it is, so
  any carried hints in those bytes (a `foton/v0` output's `uri`) are the first producer's account,
  not the co-signer's; a reader MUST NOT read them as something the co-signer stated.
- **`meta` carries descriptions, and a description can be a measurement.** Whenever a `meta` member
  would hold a value needing more precision or range than an IEEE-754 double - an instrument reading,
  an exact decimal, a large identifier - it MUST be a JSON string, never a JSON number (§5.3). `meta`
  is non-covered, so no identity protects it from a lossy round-trip; the string form is the only
  thing that does.
- **`id` names a file version by an identity that is neither a location nor its content**: a DOI, a
  Software Heritage id, an entity and version in a versioned repository. Its form is `<scheme>:<value>`:
  a scheme as RFC 3986 §3.1 spells one, a colon, and a non-empty value without whitespace. It is opaque
  to the kernel, which keeps and returns it and never resolves it; schemes are free-form, and
  `vocabulary.md` §5 lists known ones informatively. Fetched bytes are verified against `hash`, never
  against `id`. `id` MUST NOT carry how a computation is wired ("this input is output `b.txt` of step
  A"): that is part of the computation's identity and is covered in the potential's descriptor (§6.4),
  which `id` by definition is not.
- **Wire transport.** `uri` travels in `kton-locator/v1` material (§8.1); a `foton/v0` record (Annex D)
  carries it on its wire, round-tripped. `id` travels
  only in `kton-locator/v1` material beside a record (§8.1), signed by whoever states it, and never in a
  foton record: a `foton/v1` record MUST NOT carry it (§6.6.1), and a `foton/v0` reader MAY ignore one.
  `mediaType` and `meta` are **reserved**: defined for forward compatibility but not yet emitted or
  parsed, and a conforming implementation MAY ignore them. (The reference `FileRef` type declares
  `id`/`mediaType` and omits `meta` accordingly.) Transporting them is a later-revision addition;
  because they are non-covered, adding them will not change any existing foton id or action key.
- `path` is **structural** - tools depend on layout - and is part of foton identity and the action key
  (§6.3). Absolute paths and the execution sandbox root are incidental and MUST NOT be recorded.
- A FileRef with no `hash` (path only) is an **unbound slot** (§6.4).

### 6.2 Foton

```
Foton := { inputs: [FileRef], outputs: [FileRef], protocol: Protocol }
Protocol := {
  kind:        string,       # e.g. "nonmem","r","normalize","compare"
  ref:         ContentHash,  # = sha256(canon(descriptor)) when descriptor present
  descriptor?: object,       # opaque to the kernel; interpreted only by external executors
  conditions?: [ { kind: string, ref?: string } ]   # COVERED; foton/v1 only (below)
}
```

- `protocol.ref` MUST equal `sha256(canon(descriptor))` when `descriptor` is present.
- The descriptor is **opaque**: a conforming kernel MUST NOT interpret it.
- **Declared steps.** `protocol.descriptor.declared` MAY be a string saying that the step was not
  observed by a recorder but declared by its signer: `hand` (a person stated it) or
  `heuristic:<name>` (a tool inferred it). A foton without it was **not declared** by its signer; the
  kernel cannot tell whether a recorder observed it (that is a question of who signed it and how). It is
  covered like the rest of the descriptor (§6.3): the same computation with and without `declared` is two
  records. The kernel does not act on it; the RDF projection carries it as `nk:declared` with the value
  as written, so a reader can find declared steps without decoding the descriptor.
- **Conditional fotons.** `conditions` marks a step whose output depended on state the record cannot
  pin: a database query, a network call, the clock, an unseeded random source, a person's or a
  language-model agent's judgment. The output can be
  captured and everything downstream is an ordinary foton, but re-running the step with the same inputs
  and protocol need not reproduce it. *If you can hash it, it is an input, not a condition.*
  - `conditions` sits **outside** the descriptor, so the kernel sees it while the descriptor stays
    opaque. `kind` is an opaque string; the kernel acts on the **presence** of `conditions`, never on a
    kind's value (conventional kinds: [`vocabulary.md`](vocabulary.md)). `ref` optionally names what the step
    depended on (an endpoint, a database, a query id).
  - `conditions` and every `ref` in it are **covered** (§6.3): the same query against a production
    database and against a replica are two computations.
  - Canonical form: ordered by `kind`, then by `ref` (an entry without `ref` before one with a `ref` of
    the same `kind`), comparing UTF-8 bytes; no duplicates; every entry has a non-empty `kind`; an
    empty `ref` is left out. `conditions: []` MUST be refused: the kernel acts on presence, and an empty
    list would give an unconditional computation a second action key.
  - `conditions` is admissible **only on `foton/v1`** (§6.6.1). A conforming kernel MUST reject a
    `foton/v0` statement that carries `protocol.conditions`. (A v0 kernel decodes `protocol` without
    refusing unknown members, so it would merge a conditional record into its unconditional twin; a v0
    kernel refuses `foton/v1` altogether.)
  - The mark protects honest producers from each other. A producer who leaves it out records an
    ordinary foton; the kernel cannot tell.

### 6.3 Action key and foton id

- **action key** = `sha256(canon({ inputs: {relpath → hash}, protocol: P }))`, the identity of the
  *computation* (inputs and protocol only; outputs are *not* included). Two fotons with equal action key
  describe the same computation. The preimage MUST be formed as follows:
  - **inputs** - the `{relpath → hash}` map. An input without a `path` is keyed by its `hash`
    (the hash string as written, e.g. `"sha256:…"`), so a pathless input still enters the computation
    identity. Two inputs sharing a `relpath` with different hashes MUST be
    rejected: the map cannot hold both, and a silent last-wins would erase an input from the computation
    identity (letting a 2-input foton falsely reuse a 1-input result).
  - **protocol `P`** -
    - when a `descriptor` is present, `P = { kind, ref }` and `ref` MUST be the **effective ref**,
      `sha256(canon(descriptor))` recomputed from the carried descriptor (§6.2) - never a self-declared
      `ref` that disagrees with it;
    - when **no** `descriptor` is present (a bare, unverifiable `ref`), `P = { kind, ref, refUnverified: true }`.
      The `refUnverified: true` marker MUST be present in this case, so a descriptor-less foton can never
      share an action key with a descriptor-ful foton whose descriptor happens to hash to the same `ref`.
      (Without it, an attacker's descriptor-less foton asserting `ref = sha256(canon(victim descriptor))`
      would collide with - and poison the cache of - the victim's verifiable computation.)
    - when `conditions` is present (§6.2), it is a member of `P` in its canonical form. A conditional
      foton therefore never shares an action key with an unconditional one, nor with the same step under
      other conditions.
- **foton id** = `sha256(canon(Foton))`. Carried, non-covered FileRef fields (§6.1) MUST NOT change it.
  For a `foton/v1` record (§6.6.1), the one form written, the preimage is
  `{ statement: "v1", inputs, outputs, protocol }` with `inputs` and `outputs` ordered by `path`, then by
  `hash`: their order is not part of the work, and the version keeps a v1 record from ever sharing an id
  with a `foton/v0` record of the same work. A `foton/v0` record's preimage has no `statement` member and
  keeps its inputs and outputs in the order written (Annex D).

### 6.4 Potentials

A **potential** is a foton with unbound slots - input *holes* and/or *virtual outputs* (FileRefs
lacking `hash`). It is a definition (a template; a **normalizer** is one), not an execution. A
conforming kernel MUST canonicalize unbound slots by `path` (omitting `hash`), give the potential a
stable foton id, and MUST NOT realize it. An external executor realizes a potential by binding its
holes and producing its declared virtual outputs; a realized (fully bound) foton is a distinct record.

### 6.5 Execution environment *(optional)*

How a foton was produced MAY be recorded, executor-agnostically, in two independent OPTIONAL parts.
(0.1 drafts reserved an inline `EnvData` member for the concrete stack; it is not part of the record:
the concrete environment travels as described in the second part.)

- **env-spectrum reference - COVERED.** `protocol.descriptor.environment` MAY be a `SpectrumId`
  (§10) naming an environment class the producer claims to satisfy. Because it lives inside the
  descriptor, it is part of `protocol.ref` and therefore the action key and foton id: a foton produced
  "under a qualified-X environment" is a distinct computation. It names a *qualification*, not an image.
- **The concrete environment of one producer's run** (an OCI digest, a nix path, a run-server id) is
  that producer's fact, not the record's. For a `foton/v1` record **that declares an environment class**
  it travels beside the record as verification material, scheme `kton-env/v1` (§8.1), one signed
  statement per producer: two runs of the same computation in two images of one class are then the same
  computation, with one action key, and their producers co-sign one record. **Without a declared class**
  a concrete environment is the only statement of what ran; an authoring tool that records one SHOULD
  keep it covered (the reference puts it in the descriptor as `envRef`), or two computations in
  different environments collide on one action key. `foton/v0` has no place for carried material, and
  the reference covers it there.

A concrete environment is bound to an env-spectrum by a nekton `qualifies-as` claim (§7.2): mechanically
the environment *fulfills* the spectrum (§10); acceptance as qualified is a signed claim on top.

- **A reader MUST ignore `kton-env/v1` material on a record that declares no environment class, is not
  `foton/v1`, or covers a concrete environment in its descriptor (`envRef`).** There the concrete
  environment is covered, in the signed record, and a carried account of it would contradict it. An
  authoring tool MUST NOT write both for one record. A reader MUST take a `kton-env/v1` statement only under a key that also signed
  the foton: it is that producer's account of its own run.
- **A class is only a label until it is qualified.** Anyone can name class X and run in an image that
  never fulfilled it. A reader MUST NOT treat a result from another concrete environment of class X as
  equivalent unless that environment carries a `qualifies-as` X claim under a key the reader trusts;
  otherwise it MUST treat the result as unqualified. Without this, reuse across environments reopens the
  collision the covered pin closes. Like the L1 obligation in §9, this binds the reader, and the
  kernel cannot check it: it returns every candidate.

### 6.6 Wire form - foton as an in-toto Statement

A foton travels as an in-toto Statement (`_type = "https://in-toto.io/Statement/v1"`) with
`predicateType = "https://kton.dev/foton/v1"`, in the canonical form of §6.6.1. **It is the one form a
conforming writer writes.** `foton/v0`, the earlier form, is read and verified wherever a record of it
exists, and never written (Annex D).

A `FileRef`'s `path` travels as `name` and its `hash` as `digest.sha256`. No CARRIED field (§6.1) is on
the wire: a location (`uri`) or an identity (`id`) travels beside the record as verification material
(§8.1), and `mediaType` and `meta` are reserved and are not emitted.

#### 6.6.1 The canonical form - `foton/v1`

Signatures are never merged across differing payloads (§8, §12), so a form that lets a producer vary
what its id does not cover - the order of inputs and subjects, a carried hint, a version stamp, the
serialization itself - keeps two producers of the same work from co-signing it (as `foton/v0` does,
Annex D). `predicateType = "https://kton.dev/foton/v1"` leaves a producer nothing to vary:

**A v1 payload MUST be byte-identical to the canonical statement of the record it carries**, and one that
is not MUST be refused on ingest. The canonical statement is `canon(v)` (§5) of

```
{ "_type": "https://in-toto.io/Statement/v1",
  "subject": [ { "name": path, "digest"?: { "sha256": lowercase hex } } ... ],  # the outputs
  "predicateType": "https://kton.dev/foton/v1",
  "predicate": { "inputs": [ same shape ... ],
                 "protocol": { "kind", "ref", "descriptor"?, "conditions"? } } }
```

which means in particular:

- `subject` and `predicate.inputs` are ordered by `name`, then by `digest.sha256`, comparing the
  **bytes of the UTF-8 encoding** (not UTF-16 code units, as §5 orders object keys: the two differ for
  names outside the Basic Multilingual Plane);
- no subject or input carries `uri` or `id`; locators and identities travel beside the record as
  verification material, scheme `kton-locator/v1` (§8.1), one signed statement per producer;
- `predicate` holds exactly `inputs` and `protocol` (no `specVersion`: the predicateType is the version);
- a protocol without a descriptor **leaves the member out**; `"descriptor": null` is a different payload;
- `conditions` (§6.2) is present only on a conditional foton, in its canonical form; `[]` is refused;
- `protocol.ref` is `sha256:` followed by 64 **lowercase** hex digits. Without a descriptor it cannot be
  recomputed, so its spelling would otherwise decide the id and the action key;
- each path occurs **once** among the outputs, as among the inputs (§6.3);
- `digest` is present **if and only if** the file is bound. An unbound slot of a potential (§6.4) is
  `{ "name": path }`; `"digest": {}` and `"digest": { "sha256": "" }` are different payloads;
- nothing else: no second digest algorithm, and no member the shape above does not name. A member a
  kernel does not know is therefore refused, never dropped and merged into a record that does not carry
  it.

The same work therefore yields the same foton id **and** the same payload whoever records it, with any
tool, and a second producer's signature unions onto the record. A `foton/v0` record (Annex D) keeps its
form, its id and its meaning; v0 and v1 records of the same work are two records (§6.3). The action key
does not depend on the statement version.

The kernel records exactly **one** plankton predicate type - the foton. Signed statements *about*
fotons are nekton claims (§7). A reproduction is stated as a nekton claim carrying its level
(§9); the mechanical L0/L1/L2 comparison behind it is computed by the reader from the fotons
already held, and is not itself recorded as a foton.

## 7 The nekton layer - attestations

### 7.1 Ref and TermRef

```
Ref     := { hash?: ContentHash, uri?: string }   # at least one present
TermRef := { hash?: ContentHash, uri?: string }   # the relation/context, opaque
```

- A `Ref.hash` MAY address a plankton object (foton, file) or another claim id - enabling claims about
  claims.
- `predicate` and `context` are `TermRef`s. A conforming kernel MUST treat them as **opaque
  identifiers**: store, index, and federate them, and MUST NOT require a known vocabulary, validate term
  membership, or perform inference. Meaning resolves downstream.

### 7.2 Claim

```
Claim := {
  subject:   [ Ref ],            # REQUIRED ; one or more, in signed order
  predicate: TermRef,            # REQUIRED
  object?:   Ref | Literal | Id,  # OPTIONAL ; Literal := { value, datatype?: TermRef } ; Id := { id: string }
  context?:  TermRef,            # OPTIONAL
  by:        Identity,           # REQUIRED label; not key-bound - the §8 keyid is authoritative
  when:      string,             # REQUIRED ; RFC 3339 UTC
  why?:      string,
  evidence?: [ Ref ]
}
```

- **claim id** = `sha256(canon(Statement))`, the canonical form of the whole in-toto Statement the claim
  travels as (§7.3), excluding signature material (signatures live in the envelope).
- A claim is **constituted by its signature**: a claim carrying no signature is not a nekton claim and
  a conforming kernel MUST reject it on ingest.
- **`by` is a self-asserted label, not a proof of identity.** It is covered by the signature (so it
  cannot be altered after signing), but the kernel does *not* enforce that it matches the signing key -
  the authoritative identity is the **keyid** (§8). A reader that trusts a named identity MUST check
  the keyid, not `by`; a reader SHOULD present the proven keyid at least as prominently as `by`.
- **`when` is the signer's clock, not a trusted time.** It is covered by the signature, and a
  conforming kernel checks only its form (RFC 3339) on ingest; that it is UTC, as the grammar asks,
  is not checked, and an offset such as `+02:00` is accepted. A well-formed `when` in the past or the
  future is accepted: the kernel cannot know the time a record was signed, and a key can be used to
  sign any date. A reader that needs a time no signer can choose uses an anchor, such as a
  transparency-log entry carried as verification material (§8.1, §13), whose time is the log's.
- `object` MAY be omitted (unary predicates such as `reviewed`), a `Ref`, a `Literal`, or an
  identity reference `Id` (a DID, a key IRI, a pinned image, a spectrum IRI). An `id`
  object is indexed like a `Ref` (a content hash in it is normalized as one); the kernel does not
  interpret it. `object` is a JSON object: members other than those of its form (a template's fields)
  are carried and covered like the rest of the payload, and the kernel interprets none of them.
- **`object.replaces`** is reserved: when present it is the claim id of a claim this one supersedes
  (§7.5, §11). Like any member it is covered by the claim id; it is left out of the statement key
  (§7.5); the kernel records it and decides nothing from it.
- **A `Literal.value` that is a measurement MUST be a JSON string.** A claim's `object` is the one
  place in nekton where a free-form quantity enters the record, and a claim id is `sha256(canon(Statement))`,
  so a value that an IEEE-754 double cannot hold exactly would be signed in its rounded form and the
  claim would attest to a number nobody measured. Carry it as a string with an explicit `datatype`
  (§5.3). The same applies to any quantity a `why` or an `evidence` Ref describes.
- **Directional object-refs.** When `object` is a `Ref.hash`, the claim asserts a directional relation
  from `subject` to `object` (e.g. `reproduces`, `refines`, `qualifies-as`). The kernel stores the
  direction; it does not interpret the predicate.

### 7.3 Wire form

A claim travels as an in-toto Statement with `predicateType = "https://kton.dev/claim/v0"`, its
`subject` being the claim's subject Ref(s) and its `predicate` carrying `{predicate, object?, context?,
by, when, why?, evidence?}`. A reviewer sign-off, a delegation, and a `sameAs` mapping are all this one
shape with different `predicate` terms.

A claim that belongs to a **scope** additionally carries the structural fields §7.4 mandates -
`scope` and `prev` - in the same predicate; a **seed** carries `scope`, `genesis` and an optional
`parent` instead. Those are not extra shapes but the same one with §7.4's fields present: the kernel
reads them structurally and interprets none of them.

### 7.4 Scopes, seeds, and the chain - the one structural grammar

This is the **only** grammar the kernel mandates. It concerns *structure* (identity, order, boundary,
nesting), never meaning.

- **Seed.** A seed is a signed Statement with `predicateType = "https://kton.dev/scope/v0"` and
  predicate `{ scope, genesis: true, by?, when?, parent?, responsible?: [Identity] }`. A scope's identity
  is `scope_id = sha256(canon(Seed))`. `by` and `when` are written by the reference on every seed,
  as on every statement, but a kernel does not check them on a seed: the §7.2 required-field rule
  applies to claims, and a seed is governed by the structural fields alone;
  `responsible` is OPTIONAL and the reference emits none - its *meaning* is convention (below), so
  requiring its presence would be the kernel enforcing a convention it does not interpret.
  A seed MUST NOT carry `prev`. `genesis: true` is admissible *only* on a seed: a conforming kernel MUST
  reject `genesis: true` on any non-`scope/v0` statement.
- **Chain.** Every non-genesis statement belonging to a scope MUST carry `scope` (= the `scope_id`) and
  `prev` (the hash of the immediately preceding statement in that scope). **Ingest is monotone:** a
  well-formed, signed scoped statement is accepted even if its `prev` is not yet resolvable (it may live
  in another source; §11). The closed-world guarantee - that the chain reaches `scope_id` without a
  gap - is a **seal-verification** judgment, evaluated over the resolved union of sources *when the seal
  is relied upon*, not an ingest-time rejection. Removal or reordering then breaks the chain and MUST be
  detectable. *(Scenario 5 / Scenario 2; see §11, Monotonicity.)*
- **Root.** Every store has a **root**: an ordinary scope, opened by an ordinary seed signed by whoever
  creates the store, on that caller's own write path - never during ingest, mirror or sync, because a
  kernel does not sign on ingest (§8). The store knows which seed is its root; where it keeps that is
  the store's business (no layout is prescribed). A statement written into a store **without naming a
  scope belongs to that store's root**: the writer sets `scope` = the root's `scope_id` and `prev` = the
  root entry it appended last (or the seed). A seed written into a store without a `parent` names the
  root as its `parent`, and the root chain gets one entry registering it (predicate `nk:registers`,
  subject = the child's `scope_id`). The root seed SHOULD be unique to its store (the reference puts a
  random part in its scope name), so that two stores never share a root. **The store's own chain** is
  the path from the root entry it appended last back to the root seed, following `prev`; the entry a
  writer continues from moves only when the store itself writes. That chain is the signed, ordered list
  of what this store said and opened: removal or reordering between two linked entries is detectable as
  in any scope. Entries that name the root but arrive by ingest - from a copy of the store, or signed by
  any key - are not on it; they are reported, never counted as the store's. The chain does **not**
  prove that nothing else was said - a key can sign outside the root, in another store or
  without naming any scope; a statement without `scope` stays valid (§11). Whether anything is missing
  after the last entry held is answered as for every scope, by a seal. A root belongs to a store, not
  to a key: "everything key K said" is the `by-signer` index (§11).
- **Fork.** Two statements of one scope naming the same `prev` are a fork. It happens when a store is
  copied and both copies keep writing. Both statements are valid (§11); an implementation reports a
  fork as a fact and MUST NOT reject either. A writer continues from the entry it appended itself, not
  from one that arrived by mirroring.
- **What stays convention (not kernel):** the meaning of `responsible`, registration of a child in a
  parent other than the store's root, and sealing rules are checked by readers and aggregators, not the
  kernel.

### 7.5 Statement key - the same statement said again

A claim id covers the whole payload, and the payload carries fields that differ each time something is
said: `when`, `prev`, `by` (which the signature attests anyway) and the reserved object field
`replaces`. So the same statement, said again, gets a new claim id. The **statement key** names the
statement without those fields:

- `statement_key = "sha256:" + hex(sha256("kton:statement-key/v0" || 0x00 || canon(P')))`, where `P'` is
  the claim payload (the in-toto Statement, §7.3) with `predicate.when`, `predicate.prev`,
  `predicate.by` and `predicate.object.replaces` removed, and `canon` is §5's canonical JSON. Every
  other member stays in, including `why`, `evidence`, `scope`, the subject list in its signed order,
  and members the kernel does not know.
- A seed (`predicateType = "https://kton.dev/scope/v0"`) has no statement key. Neither has a payload
  that is not canonicalizable (§5).
- The statement key is **not an identity**. Nothing signs it, resolves it or stores it, and it changes
  nothing a conforming kernel accepts or refuses. Two claims with one statement key are both valid
  (§11), like the two sides of a fork.
- An implementation that offers a lookup by statement key MUST compute it exactly as above: what counts
  as a repeat must not depend on the implementation. The frozen vectors are in the reference's
  `nekton/reference/testdata/statement-key-vectors.json`.
- **A reader obligation.** A writer that skips saying a statement because an equal one is held MUST
  skip only when the held claim is still in force by the writer's own replacement rule (what is in
  force is the reader's verdict, not the kernel's). Saying `c` again after it was replaced by `c'` is a
  revert, not a repeat. Its key equals the replaced claim's, because `replaces` is out of the key; a
  writer that skipped it would leave `c'` in force.
  The same writer looks a repeat up under its own key and MUST verify that key's signature on the claim
  found (§8) before relying on it: a lookup by keyid matches the envelope's label, and a relabeled
  envelope carries any label.

## 8 Signatures and identity (DSSE) - shared trust layer

Every plankton and nekton Statement is published as a signed DSSE envelope. This is the *same* envelope
for both layers.

```
Envelope := { payloadType: "application/vnd.in-toto+json",
              payload:     base64(Statement bytes),
              signatures:  [ { keyid, sig } ] }
PAE = "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
```

- **The payload is the Statement's JSON bytes.** A kernel emits them in canonical form (§5), and a
  `foton/v1` payload MUST be canonical (§6.6.1); any other payload need only canonicalize. Every
  identity - foton id, claim id - is computed over `canon(payload)`, never over the bytes as sent, so
  two payloads that differ only in serialization have one id.
- **A signature belongs to its payload bytes.** An envelope MAY gather several signatures, all over its
  one payload. Signatures are never merged across differing payload bytes, even when the payloads
  share an id: a store keeps the envelope it holds and attaches no signature over other bytes to it;
  which variant it holds then depends on ingest order (a known limitation).
- Signatures are computed over `PAE`. Default algorithm **Ed25519**; an implementation MAY support
  ECDSA/RSA.
- `keyid` = first 16 hex chars of `sha256(public_key_raw)`.
- **The envelope's `keyid` is a self-reported hint, not a proof.** It is not covered by the signature,
  so it can be forged; the *authoritative* signer keyid is the one derived from a key that actually
  verifies. `verify` MUST report the **verifying** key's keyid on success (and SHOULD flag a declared
  keyid that differs from it); a reader MUST NOT present an unverified declared keyid as authoritative.
- A conforming kernel MUST be able to verify a signature on demand (`verify`, which succeeds if **any**
  of an envelope's signatures verifies). It MUST NOT sign on **ingest**, MUST NOT hold or manage signing
  keys, and MUST NOT add a signature its caller did not ask for. Offering a signing helper to a caller
  that holds its own key is permitted and expected; a kernel SHOULD additionally expose the two halves
  separately - the bytes to be signed, and a seal call that takes a signature back - so that a caller signing
  in a browser, a smartcard or an HSM never hands the kernel a private key at all. It does **not** verify
  signatures on **ingest**: the wire carries a `keyid`, not the key, so ingest cannot check a signature:
  it rejects *unsigned* claims (§7.2) but stores signed ones unverified. Trust is conferred only by an
  explicit `verify` against a key the reader chooses (trust policy, below). An index / `show` entry
  therefore means "a claim signed by *some* key exists," not "verified" - mirroring ≠ confirming.
- **Tamper-evidence (Scenario 2).** A signature that does not verify against the presented payload bytes
  MUST be reported as invalid. An implementation SHOULD distinguish *wrong key* (the signer's key was
  not supplied) from *tampered* (the supplied key is the signer's, but the bytes no longer match) - the
  first is a key-resolution problem, the second is an integrity failure.
- **Identity (Scenario 4).** The attestant's identity is the signing key, readable via `keyid`.
  *Whether* an attestant is a human or a specific agent/model session is a property of the **identity
  bound to that key**, resolvable from the key's accountable identity (org PKI/X.509 for regulated
  signers - a 21 CFR Part 11 e-signature is signer + meaning + timestamp; Sigstore-Fulcio/OIDC or DIDs
  for open federation). It is *not* a pre-assigned record role. Keys SHOULD bind to accountable
  identities. Ephemeral signing is permitted - a throwaway key whose `by` label need not identify a
  person - so a record can be unlinkable to any accountable identity; trust then rests on re-running
  the record, not on the signer. (`by` remains a required field; anonymity lives in the *key*, not in
  omitting the label.)
- **Trust policy** - *which* keys/identities count, for which predicates/contexts - is *out* of the
  kernel (a cockpit/reader concern).

### 8.1 Attached verification material

The DSSE signature proves that *some key* signed the payload. It does not carry what a reader needs to
decide **whose key that was**, nor that the record existed at a given time. A short-lived Sigstore
certificate, a transparency-log inclusion proof, an X.509 chain from an organization's PKI, a
qualified certificate under eIDAS, an RFC 3161 timestamp token - §8 and §13 both call for these, and
none of them has anywhere to live. This clause gives them one.

```
VerificationMaterial := { subject:   "sha256:<hex>",
                          scheme:    <token>,
                          mediaType: <media type>,
                          material:  base64(<the scheme's own artifact>) }
```

- **`subject` MUST be the record's content address** - a foton id or a claim id - and a scheme that
  signs bytes MUST sign the **canonical Statement bytes**, `canon(payload)`, which are the envelope's
  `payload` whenever it was emitted canonical (§8), as a kernel always emits it.
  It MUST NOT rest on a filename, on a particular serialization of the envelope, or on co-location.

  How tight the binding then is differs between the two layers, and an implementer should know which
  one they have:

  - For a **claim**, `claimId = sha256(canon(Statement))`, so the digest the external scheme committed
    to *is* the record's identity. The binding is **structural** - nothing has to be recomputed to see
    that the witness is about this record.
  - For a **foton**, `fotonId = sha256(canon(Foton))` over the covered projection, which is **not** the
    payload digest. A scheme signing the payload therefore commits to the Statement that *derives*
    this foton id, one canonicalization away. That is still a binding a verifier can check with no
    outside information, but it is a **derivation**, not an identity, and a reader that compares
    digests without performing it will find they differ.
- **The kernel MUST NOT interpret or verify `material`.** This is the §8 posture exactly: stored is not
  verified. A kernel carries verification material as opaque bytes; evaluating it - and deciding which
  issuers, trust lists or identities count - is a reader concern, like trust policy.

  This holds on **both** paths, and the read path is the one that surprises people: a kernel does not
  verify material when it stores it, and does not verify it when it hands it back. **Presence is not
  a check.** Whatever verification happened - a Rekor SET and inclusion proof checked at submission
  time, say - happened in some tool at some earlier moment, under a trust configuration this kernel
  neither recorded nor can reproduce. A reader that treats a stored artifact as evidence *because it
  is stored* has verified nothing.

  A consequence for implementers: **a kernel's own output MUST NOT carry a field that reads as a
  verification verdict** - a `verified` flag on a listed material, however it is spelled. The kernel
  has no verdict to report, and a constant one is worse than none: a reader reads `false` as
  *checked and failed* when the truth is *nobody looked*. Emit the four fields above. A reader that
  does evaluate the evidence SHOULD report in its own vocabulary, distinguishing at least *verified
  here* (naming who checked), *carried* (nobody here evaluated it), and *failed*.
- **Presence, absence, or invalidity MUST NOT affect the record's validity or resolvability** (§11).
  Verification material is evidence *about* a record, never a precondition of it. A kernel that
  cannot read a material MUST still resolve the record.
- **Several are permitted per record**, and they answer different questions: an identity witness
  (*who stands behind this*), a time witness (*that it existed by then*), and a legally qualified
  signature are independent and MAY coexist.
- **An unrecognized `scheme` MUST be carried, not rejected.** Refusing unknown evidence would make the
  set of schemes a protocol version, which is precisely what this clause exists to avoid.

Initial scheme tokens (the list is open; registration is out of scope for 0.1):

| `scheme` | typical `mediaType` | answers |
|---|---|---|
| `sigstore-bundle` | `application/vnd.dev.sigstore.bundle.v1+json` | who (OIDC identity via Fulcio) |
| `rekor-entry` | `application/json` | when (transparency-log inclusion, §13) |
| `rfc3161` | `application/timestamp-reply` | when (qualified timestamp) |
| `cms-detached` | `application/pkcs7-signature` | who (X.509: organization PKI, smartcard, detached CAdES) |
| `jades` | `application/jose+json` | who (the eIDAS JSON signature form) |
| `pgp-detached` | `application/pgp-signature` | who |
| `kton-locator/v1` | `application/vnd.dsse.envelope.v1+json` | where, or under which identity (the producer's own locators for a `foton/v1` record, §6.6.1) |
| `kton-env/v1` | `application/vnd.dsse.envelope.v1+json` | in what (the producer's concrete environment for a `foton/v1` record with a class, §6.5) |

`kton-locator/v1` is a DSSE envelope over an in-toto Statement with `predicateType =
"https://kton.dev/locator/v1"`, `predicate = { foton: <foton id> }` and one subject per located file,
`{ name: path, digest, uri?: [ string ], id?: string }` with at least one of `uri` and `id` (§6.1),
ordered by path. A reader MUST accept a locator only for a file the foton actually has at that path with
that hash, only under a key it trusts, and only with an `id` of the §6.1 form; bytes found under either
are verified against `digest`. The kernel stores and federates it like any material and does not read
it.

`kton-env/v1` has the same envelope, `predicateType = "https://kton.dev/env/v1"`, `predicate = { foton:
<foton id>, envRef: string }` and one subject, the record itself (`name` = foton id, `digest` = its
hash). A reader MUST accept it only about that foton, only under a key it trusts that also signed the
foton, and only on a `foton/v1` record that declares an environment class (§6.5).

**Document-rendered signature forms (e.g. PAdES / signed PDFs) are out of scope.** They sign a
*rendered* representation of a record, and the relationship between that rendering and the canonical
bytes is not content-addressed - a second representation free to drift from the first. A signed
document is therefore a projection (§14), and its signature stands over the projection, not over the
record.

**A projection is bound to its record by reference, not by hash.** A publication projection (§14) or a
signed document MUST carry an explicit provenance reference to the record's id (in RDF, for example
`prov:wasDerivedFrom` to its content IRI); its own hash or signature is not the record's.

## 9 Reproduction and normalization

A reproduction is stated as a nekton claim: subject the reproduced foton, predicate the convention term
`nk:reproduces` ([`vocabulary.md`](vocabulary.md)), carrying `reproducedBy` (the candidate that
reproduces it), `level` and, for L1, `normalizer` (the normalizer potential's id). The comparison behind
it is computed by the reader from fotons already held (the reference `plankton reproduces`); it is not
recorded as a foton of its own.

- **Reproduction levels:** **L0** byte-identical; **L1** canonical-identical after a declared
  normalizer; **L2** within a declared numeric tolerance.
- **A reproduction claim MUST carry its level and its normalization.** A claim asserting that a result
  reproduces another, without stating the comparison level (and, for L1, the normalizer potential it was
  compared under), is **ill-formed** and a conforming reader MUST reject it as such. "Reproduced"
  alone is not a well-formed statement. This is a **reader rule**: the kernel carries the claim
  unchanged and does not check its fields (§7; §15, note under item 6). *(Scenario 6.)*
- Normalization is itself a **potential** (§6.4) applied by an external executor and recorded as a linked
  foton; the normalized output is referenced by hash. A normalizer used to qualify other tools MUST
  itself be qualified at L0 (byte-exact re-run) before its outputs are trusted. This is a **reader
  obligation**: the kernel renders the mechanical L1 match but does not gate on the normalizer's own
  qualification, so a conforming reader MUST establish it (e.g. ≥2 verified producers of the
  normalizer's output, or a spectrum) before relying on an L1 result. The reference `plankton reproduces
  --via` surfaces this obligation on every L1 result.
- A normalizer that declares an environment class is pinned by that class, and its concrete environment
  is carried (§6.5): a re-run "via" it means in **some** environment of the class, which is sound only as
  far as the class is qualified. A normalizer without a class keeps its concrete environment covered,
  and a re-run via it means **this** environment.
- **Conditional fotons (§6.2) are no evidence of reproduction.** Their conditions cannot be pinned, so
  "they held" can only be asserted, never verified. A conditional normalizer is not a normalizer: a
  conforming kernel MUST NOT follow one to an L1 match - whether the application foton carries the mark
  or the potential it is named by does, whether it is named by foton id or by its `protocol.ref` (a ref
  whose recorded potentials are all conditional names a conditional potential) - and it can never be
  L0-qualified. A producer
  foton that is conditional MUST NOT count toward the number of distinct producers of an output
  (↻N): capturing the same answer from a database is not reproducing a computation. A reproduction *of*
  a conditional foton may be recorded, but never counts toward qualification.

## 10 Tool and environment qualification - Spectrum

A **spectrum** defines a tool (or an execution environment) structurally - by a set of rays (e.g. its
package and integration tests) plus an optional normalizer - so it belongs in the protocol. Each member
names the output its ray must reproduce. Which rays go into a spectrum (e.g. chosen by risk) is
practice, not protocol.

```
Spectrum := { spectrum: string, of?: string, normalizer?: string,  # the normalizer potential's id (§9)
              members: [ { name, output: ContentHash, model?: string, data?: string } ] }
```

`model` and `data` are optional provenance of a member, each a content hash or a URI written as a
string; `spectrum check` does not read them.

- A candidate **fulfills** a spectrum iff it reproduces **every** member of the reference set (raw-equal,
  or equal after following the declared normalizer). **Partial fulfillment is non-fulfillment**: a
  conforming `spectrum check` MUST refuse qualification if any member is not reproduced. *(Scenario 7.)*
- **A fulfillment MUST NOT rest on a conditional foton (§6.2).** A member is fulfilled only if both the
  reference and the candidate output have a producer that is not conditional, and only through a
  normalizer that is not conditional (§9); a spectrum whose normalizer is a conditional potential MUST be
  refused. Spectrum members are output hashes, so the rule attaches to the fulfillment, not to the
  member. (At L0 the candidate hash is the reference hash, so a conditional candidate can only be told
  apart through a normalizer.)
- **An empty reference proves nothing.** A member whose reference output is the empty content (the
  hash of zero bytes, `sha256:e3b0c442…b855`) is reproduced by any run that writes nothing, so a
  conforming `spectrum check` MUST refuse a spectrum that has one. For the same reason a member is not
  fulfilled through a normalizer that maps the reference to the empty content.
- `spectrum check` compares fotons that already exist; the kernel runs neither the tool nor the
  normalizer and renders **no verdict**. Whether fulfillment is *named* (e.g. "validated at L1") and
  whether a human *accepts* it as a qualified tool is a signed nekton claim on top of these facts.
- The same object qualifies an **environment** (§6.5): a foton's `protocol.descriptor.environment`
  references such a spectrum; a concrete stack is bound to it by a `qualifies-as` claim once it fulfills.

## 11 Registry, resolution, and completeness

A store is a self-hosted collection of records; its **registry** is the index a kernel keeps over it
to resolve them. There is no central store.

- **Lineage** of a file hash `H` is the visible foton(s) whose `subject` contains `H`, resolved over the
  **union of accessible stores**. A hash with no visible producer is a lineage root.
- **Subject resolution** for claims (including claims-about-claims) resolves the same way.
- **Conditional fotons stay visible as such.** `by-action-key` returns a conditional foton (§6.2) like any
  other, **marked as conditional**; the reader decides. Downstream fotons are ordinary (their inputs
  are pinned by hash), but every answer that makes a reproducibility statement over a lineage - lineage,
  the number of distinct producers (§9), spectrum fulfillment (§10) - MUST show that the lineage depends
  on a conditional foton.
- A conforming implementation MUST provide O(1) hash indexes: for plankton `by-output-hash`,
  `by-input-hash`, `by-action-key`, `id → object`; for nekton `by-subject`, `by-predicate`,
  `by-signer(keyid)`, `by-object`, `claim-id → claim`.
- **Completeness vs validity (Scenario 9).** A record that references a parent/subject which cannot be
  resolved is **incomplete**, not invalid. A conforming implementation MUST still verify such a record's
  own content and signature, and MUST distinguish "a referenced object cannot be resolved" (an
  incomplete chain) from "this record is invalid" (a failed hash or signature). A dead link elsewhere
  MUST NOT invalidate an otherwise-sound record.
- **Retraction/supersession** is an explicit, later claim, never deletion: a claim names the claim it
  replaces in its reserved `replaces` field (§7.5, `nk:replaces`). What is in force is the reader's
  verdict, not the kernel's.
- **Monotonicity (the substrate invariant).** A record's **validity is intrinsic** - determined by its
  own hash and signature alone, checkable locally and independent of any source list. Its
  **resolvability** (whether referenced parents/subjects are found) is relative to the sources read.
  Adding a source can only **add**: it may surface more records and resolve more references, but MUST
  NOT make a valid record invalid or retract a statement. Two readers with different source lists
  therefore reach the **same validity judgment** on a record and may differ only in what they can
  resolve. (This is why "incomplete" MUST NOT be conflated with "invalid" above, and why retraction is
  additive.)
- **The two deliberate closed worlds.** Exactly two operations introduce a closed world over this
  monotone substrate, and **both carry that world in a signature**:
  1. a **sealed scope** (§7.4) is a *defined*, not discovered, world - its seed fixes membership, its
     head seals order; a gap is fatal, but as a **seal-verification** check over the resolved union, not
     an ingest rejection.
  2. a **gate/verdict** is the only **non-monotone** operation - one more source can surface a reject
     and flip pass → fail - so a verdict MUST carry its **corpus** (the signed list of sources it was
     decided over) inside its signed payload. A verdict without its corpus is a configuration, not a
     statement.

     *This obligation is on whoever **issues** a verdict - a gate, a release process, a reviewer - not on
     the kernel, which has no verdicts of its own and treats such a claim's predicate as opaque (§7).
     A kernel carries and indexes it; it neither adds the corpus nor checks for it.*

  A conforming reader MUST NOT generalize either closed-world rule (e.g. "a dangling link is rejected")
  to the open substrate; outside a sealed scope or a gate, an unresolved reference is *incomplete*, not
  invalid.
- **Qualification is monotone, and is not a third closed world.** Environment/tool qualification (§10)
  asks for completeness over a spectrum's member set, which may appear closed-world, but is not: the
  member set is fixed by the spectrum's own **content hash** (a *defined* set that travels with the
  spectrum, not one *discovered* per source), and each member check is a **positive existence** (a
  fulfilling foton is resolvable). Adding a source can therefore only *complete* a qualification, never
  revoke one - a not-yet-fulfilled spectrum is **incomplete**, not **failed**. Qualification thus obeys
  monotonicity; a conforming implementation MUST NOT evaluate it with a non-monotone test (e.g. a
  negative existential over "unfulfilled members") that a later source could flip. The signed
  `qualifies-as` acceptance built on top SHOULD cite the fulfillment record (the spectrum-check foton, by
  hash) so the tally is re-derivable rather than asserted.

## 12 Federation and aggregation

Records are immutable and content-addressed, so replication is a conflict-free set union.

- `sync?since=T` returns append-only records since cursor `T`; **mirroring** = `sync` + persistence.
  Because a batch may deliver a scoped child before its seed, ingest MUST settle scoped claims in
  dependency order and skip records that never become valid, and **the party driving the sync** MUST
  keep advancing its stored cursor, so one malformed or hostile record cannot wedge replication.

  *The cursor belongs to the party that **pulls**, not to the store it pulls into: it is per-peer state
  about a conversation the kernel does not conduct. The reference kernels expose `PeerCursor` /
  `SetPeerCursor` for such a party to use and never call them themselves - since the HTTP client left
  this repository there is no code path here that pulls at all.* A local-directory overlay (`mirror <dir>`) is
  cursorless overlay-by-hash, so it **re-attempts** a previously-unresolved record whenever a later
  mirror supplies its missing ancestry - an incomplete chain heals as its dependencies arrive.
- **Aggregator independence (Scenario 8).** An aggregator is a **discovery index**: it indexes and
  unions records to help find them. It is **not a store and not a trust anchor**. A conforming
  aggregator MUST NOT be required for verification: every record it surfaces remains independently
  verifiable by hash and signature from the participant that holds it. An aggregator that omits, adds,
  or misreports an entry cannot make an invalid record valid or a valid record invalid; a missing entry
  is a discovery gap, not a trust failure.
- **Byte pinning is OPTIONAL** and lives outside the kernel: a mirror MAY fetch a referenced file's
  bytes, verify against the hash (§5.6), and re-serve them. Fetched bytes MUST be rejected if their hash
  differs from the request.
- **Minimum federation surface.** A federating implementation MUST offer these queries, and the
  answers MUST be in the wire form below. **How they are carried is not specified** - a transport is
  an implementation choice (§1), and this clause is about what is asked and what comes back:

  | query | answers |
  |---|---|
  | `producer(hash)` | the foton(s) whose *output* is `hash` |
  | `uses(hash)` | the foton(s) whose *input* is `hash` |
  | `sync(since)` | records with a local sequence above `since`, in append order, with the new cursor |
  | `blob(hash)` *(optional)* | the pinned bytes for `hash`, if this participant holds them |
  | `claims(subject\|object\|signer\|predicate)` | the claims matching that axis |
  | `claim(id)` | the one claim with that id, or a distinct not-held answer |

  A `claim(id)` for a record the participant does not hold MUST be distinguishable from a record it
  holds with nothing to say - "we do not have it" and "we have nothing about it" are different
  answers, and a reader acts differently on each. An unrecognized or absent query parameter MUST be
  an error, never an empty result: an empty answer to a malformed question is a successful wrong
  answer.

  **The sequence.** `seq` is a participant's own numbering of what it holds. It is *local*: two
  participants holding the same records may number them differently, how a participant numbers is
  its own business, and a cursor is only ever meaningful against the participant that issued it.
  What is normative is the *guarantee* a peer gets, not the mechanism:

  1. **Never decreases.** A record already answered for MUST NOT be renumbered downward.
  2. **Newer is higher.** Anything first held after a cursor was issued - **or whose stored bytes
     have changed since** - MUST be numbered above it.
  3. **Independent of content.** The sequence MUST NOT be derived from the record's identity, its
     hash, or any ordering a record's author can influence. Otherwise a participant who can write a
     record - for example by a git merge of a store - can choose one that reorders the store
     and pushes an existing record back under a peer's cursor, where that peer will never ask for it
     again.

  A sequence need not be dense, and gaps carry no meaning: a record dropped, refused, or never
  indexed may still have consumed a number. Only the ordering is normative.

  **What must be in the answer.** A participant MUST offer every record it holds that satisfies the
  cursor, including one that is **persisted but unresolved** - a claim whose scope seed or `prev` it
  does not hold. Such a record is incomplete, not invalid (§11); it answers no query at the
  participant that holds it, but withholding it loses information, because federation is monotone and
  the receiver may hold the very dependency that resolves it. A participant that withholds unresolved
  records and later resolves one locally can never deliver it: it was never offered while unresolved,
  and once resolved it sits at a position below every cursor already issued.

  Resolving a record is **not** a change to it. When a participant later obtains the dependency and
  settles a record it already offered, the record's bytes are the same, so nothing new is offered
  and its position stays where it was. A peer is therefore not told by `sync` that a record moved
  from unresolved to resolved at the participant that holds it. It settles the record against its
  own union once it holds the dependency (§11), or it asks `claim(id)` again. A participant MAY
  renumber a settled record, but a peer MUST NOT rely on it. A peer that receives a record it
  already holds, with the same id and bytes, changes nothing: records are content-addressed and
  replication is a set union.

  A change to a record that has already been answered for - a co-signature added to it - MUST reach a
  peer that is past it. How is the participant's business: a store whose records carry an order of
  their own (a hash chain) records the change as a new entry and leaves the existing one in place; a
  store of unordered content-addressed records may simply renumber. Either satisfies rule 2.

  **The epoch.** `sync` answers carry an `epoch` identifying the numbering that issued the cursor. If
  a participant's numbering is lost or replaced - a deleted counter, a restored backup, a store
  rebuilt - positions start again from the beginning, and a peer holding a high cursor would sit
  silently above everything it is offered and receive nothing, forever. A peer whose stored epoch
  differs from the one in an answer MUST discard its cursor and resync from zero.

  **Wire form.** `sync` answers `{ "records": [ { "seq", "fotonId"|"claimId", "envelope" } ... ],
  "max": <cursor>, "epoch": <string> }`; the record queries answer `{ "records": [ <envelope> ... ] }`. Envelopes are
  as in §8. Conformance fixtures for these answers live in `../reference/testdata/federation/`.

  *An HTTP(S) binding - `GET /sync?since=`, `GET /claim?id=` and so on - is one realization and is
  described in Annex C. It is informative: an implementation carrying these queries over anything
  else is equally conforming. The reference implementation answers `sync(since)` over **stdout**
  (`plankton records --json --since N`, `nekton records --json --since N`), which is why the fixtures
  are generated from that command rather than written by hand.*

## 13 Long-term verifiability  *(0.1 - subject to change)*

For a record to remain verifiable long after signing, it should carry what durable verification needs.
When a short-lived signing certificate is used (e.g. Sigstore-Fulcio), the transparency-log inclusion
proof (e.g. Rekor) SHOULD be carried **inside the record**, so that verification a year later does not
depend on the certificate still being valid or an external service still answering. The on-record encoding is
§8.1: an inclusion proof is verification material with `scheme: "rekor-entry"`, bound to the record by
its content address like any other. *(Scenario 3. A cockpit records the verified entry as §8.1
verification material on the record (kton-cockpit: `cockpit anchor`); the reference checks a carried
entry with no network (`kton.dev/kton/sigstore`: VerifyBinds, VerifySET, VerifyInclusion). What remains open
is *offline* re-verification of a saved proof - and note that the anchor path reconstructs a root
supplied by the proof and does not authenticate the log's own checkpoint, so a verified SET is not
by itself proof that the tree root was authenticated.)*

## 14 Publication projections  *(informative)*

A nekton claim MAY be **projected** into an external publication format (e.g. a nanopublication,
RSA-signed with a Trusty URI) for durable, network-discoverable publication. Such a projection is
"the same but different": the projection's content hash (a Trusty-URI hash over normalized RDF)
legitimately differs from the claim's multihash id, **by design**. The binding between the two is
an **explicit provenance reference** (the projection carries a back-reference to the source claim id),
not an assumption of hash equality; §8.1 states the requirement. The way back from a projection to the authoritative claim is via
that reference. In the reference implementation, `nekton export --nanopub` renders this projection with
a *pre-Trusty* namespace (the source claim id stands in for the not-yet-minted Trusty URI), and
`nekton nanopublish` RSA-signs the normalized RDF per the nanopublication convention and mints its
Trusty URI. Byte-exact agreement with the nanopublication ecosystem's own normalizer is not yet
calibrated, and publishing to nanopublication servers is outside the kernel, which opens no network
connection. The source binding is always the explicit `prov:wasDerivedFrom` reference.
*(Scenario 10.)*

**One content IRI.** In every RDF projection, a content address `sha256:<hex>` - a file, a foton, a
claim - is the IRI `https://kton.dev/o/<hex>` with `<hex>` in lower case, whatever case the record
carries it in, and nothing else. A claim about a claim (§7.1) therefore
has as its subject the same IRI that the reviewed claim's projection derives from, and a foton's
projection names its inputs and outputs by the same IRIs as the claims about those files: projections
join on it without any mapping. The names a projection format gives its own documents (a
nanopublication's Trusty URI, its graph names) are that format's, and are bound to the content IRI by
the provenance reference above.

## 15 Conformance

A conforming implementation MUST:

1. compute SHA-256 file hashes and canonical JSON (§5) that reproduce the frozen conformance
   vectors in `../reference/testdata/`;
2. for the shipped foton vector, reproduce exactly
   `foton id = sha256:5da55d7885d87097e5decf17d7edf6e49597a655f401249cca66bd77a17121f1` and
   `action_key = sha256:8bcde68d3d76cd4bf158c015c64aa587fb747402ce63dbdb528871488eb897fd`;
3. via `verify` against the published public keys, verify the shipped vectors' DSSE signatures, reject a
   one-byte-tampered payload, and distinguish wrong-key from tampered (§8) - this is a `verify`-time
   guarantee: **ingest** rejects *unsigned* claims (§7.2) but does not verify signatures;
4. index and resolve records per §11–§12, including the completeness/validity distinction (§11);
5. enforce the scope/seed/chain grammar (§7.4) and reject unsigned claims (§7.2) and forged `genesis`
   (§7.4);
6. refuse partial spectrum fulfillment (§10);

   *A conforming **kernel** does not refuse an ill-formed reproduction claim. §9 assigns that to a
   conforming **reader**, and §7 forbids the kernel from doing it: predicates are opaque
   identifiers, and a kernel that rejected a `reproduces` claim for lacking a level would have to
   know what `reproduces` means - which is exactly the vocabulary knowledge §7 says it MUST NOT
   require. The kernel's duty is to carry and index the claim faithfully; the duty to refuse it is
   the reader's.*
7. if it carries verification material (§8.1) - which is OPTIONAL to produce and OPTIONAL to carry -
   not reject an unrecognized `scheme`, not treat its absence or invalidity as affecting a record's
   validity or resolvability, and not report a record as verified on the strength of material it did
   not itself evaluate.

The conformance vectors are frozen with deterministic test keys and regenerated by
`../reference/testdata/gen`; CI fails on drift. Additional behavioral scenarios (canonicalization
equivalence, tamper-evidence, cross-repo chains, aggregator independence, missing-link robustness,
publication round-trip) are maintained as the conformance scenario suite.

## 16 Versioning and stability

- Predicate types are versioned in their URI (`/v0`, `/v1`, …), each on its own: the version is the
  **contract** marker of that record type's form. It moves only when that form changes, never with a
  release. The forms written are `foton/v1` and `claim/v0`.
- `foton/v1` (§6.6.1) is the canonical form of the same record type, not a new meaning: it differs from
  `foton/v0` only in what a producer may vary on the wire, and therefore in its id. A writer writes
  `foton/v1` only; a kernel admits and verifies both (Annex D).
- A `foton/v0` record MAY carry **`specVersion`** - the spec revision it was authored under (e.g.
  `"0.1"`) - as a **CARRIED, non-covered** field: signed, but excluded from the foton id and action key.
  `foton/v1` carries none: its predicateType is its version.
  A **claim** carries no equivalent: a claim id is the hash of its whole statement, so it has no carried
  region - claims are versioned by their `claim/v0` predicateType.
- **The specification's version is the kton release it belongs to.** The text at the tag `vX.Y.Z` is
  version X.Y.Z; on `main` between releases it carries the next version, marked *in development*. Every
  release moves the version, also one that changes no clause; the `CHANGELOG` says which clauses
  changed.
- This specification is a **Draft Specification** (Community Specification Governance §4.2): shapes MAY
  change before 1.0. The stable invariants are:
  records are content-addressed and DSSE-signed; identity excludes carried (non-covered) fields;
  plankton records results and nekton records attestations; the plankton kernel depends on nothing
  of nekton, while records reference each other by hash - a claim names the result it is about, and a
  foton may take any file, a claim or a nekton file included, as an input; the kernel documents and never executes; and trust is a reader policy over
  keys, not a property of the kernel.

## Annex A *(informative)* - reuse of established standards

Structure/envelope: in-toto Attestation + DSSE. Hashing/addressing: SHA-256 + multihash. Lineage/agent:
W3C **PROV-O**; authoring/versioning provenance: **PAV** (`pav:createdBy`, `pav:authoredBy`).
Location/retrieval (a FileRef's
`uri`, §6.1, and `kton-locator/v1` material, §8.1): **DCAT** (`dcat:downloadURL`) is the standard to
project them to, and **Dublin Core** (`dcterms:identifier`) a locator's `id`; the reference export does
not emit them yet. Equivalence/hierarchy: **OWL/SKOS**.
Licensing identifiers: SPDX. Publication: nanopublication / Trusty URI (§14). Domain vocabularies
used by *examples* (not the protocol) - EDAM/SWO/STATO/OBI, Cell Ontology, HGNC, SEPIO/micropublication
for evidence - are application vocabulary, not normative kton terms. The full reuse ↔ native mapping is
in [`vocabulary.md`](vocabulary.md), which also says why this specification names no application
namespace of its own.

## Annex B *(informative)* - scenario → clause map

1 Canonicalization → 5. 2 Tamper → 5.6, 7.4, 8. 3 Long-term → 13. 4 Identity → 8. 5 Cross-repo chain → 7.4,
11. 6 Normalization level → 9. 7 Spectrum fulfillment → 10. 8 Aggregator independence → 5.6, 12. 9 Missing
links → 11. 10 Publication round-trip → 14.

## Annex C *(informative)* - an HTTP binding for §12

One realization of the §12 queries. Nothing here is
normative: an implementation carrying the same queries and the same wire form over another transport
conforms equally.

```
GET /producer?hash=<content hash>          -> { "records": [ <envelope> ... ] }
GET /uses?hash=<content hash>              -> { "records": [ <envelope> ... ] }
GET /sync?since=<cursor>                   -> { "records": [ ... ], "max": <cursor>, "epoch": <string> }
GET /blob?hash=<content hash>              -> the bytes, or 404; 400 if not a content hash
GET /claims?subject=|object=|signer=|predicate=  -> { "records": [ <envelope> ... ] }
GET /claim?id=<claim id>                   -> { "records": [ <envelope> ] }, or 404 if not held
GET /material?subject=<record id>          -> { "subject", "material": [ ... ] }   (§8.1; an extension, not in §12's minimum)
```

A malformed or missing parameter answers 400. A record this participant does not hold answers 404.
Both are distinct from an empty `records` list, which means "held, nothing matches".

The reference implementation ships **neither half** of this binding: no server, and no client
either. A specification of a protocol is not a place to distribute a network service - a server that
binds a port carries security obligations (authentication, transport security, rate limiting, request
bounds) that belong to a deployment - and a client belongs to the application that calls it. Writing either over the table above is a small amount
of code in any language, and `../reference/testdata/federation/` fixes the bytes it must produce.

It does answer §12 over a different binding: `plankton records --json --since N` and
`nekton records --json --since N` return exactly the `sync(since)` document above on stdout. A server
over HTTP is then a shell around that, which is what "the transport is not specified" means in
practice.

## Annex D *(normative)* - `foton/v0`, read and never written

`foton/v0` is the form a foton was written in before `foton/v1` (§6.6.1). Records of it exist, signed,
and keep their ids and their meaning, so a conforming kernel **reads and verifies** them. A conforming
writer **MUST NOT** write one: every new record is `foton/v1`.

A `foton/v0` record is an in-toto Statement with `predicateType = "https://kton.dev/foton/v0"`:

```
subject:            outputs            # [{ name, digest: {sha256}, uri? }]
predicate.inputs:   [ {name, digest, uri?} ]   # materials / dependencies
predicate.protocol: { kind, ref, descriptor? }
predicate.specVersion?:  string        # the spec revision it was authored under (§16)
```

- Of the CARRIED fields (§6.1) only `uri` is on its wire, as a **list**, on subjects and inputs alike;
  being non-covered it changes no identity. On a co-signed record it is the first producer's account
  (§6.1).
- Its id is `sha256(canon(Foton))` with inputs and outputs in the order written and no `statement`
  member (§6.3). Its action key is the same as a `foton/v1` record of the same work.
- Its payload is not checked against a canonical form: the order of inputs and subjects, `uri`,
  `specVersion` and the serialization vary between producers, and a store keeps the first payload it
  holds for an id. This is why it is no longer written.
- It cannot be conditional: a conforming kernel MUST reject a `foton/v0` statement that carries
  `protocol.conditions` (§6.2).
- It carries no material beside it: a reader MUST ignore `kton-env/v1` material on it (§6.5), and its
  concrete environment, if recorded, is covered in its descriptor.
- A `foton/v0` record cannot be turned into a `foton/v1` one without being signed again: the signature
  covers the payload. Re-recording the same work as `foton/v1` gives a second record with the same
  action key.
