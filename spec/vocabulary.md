# kton vocabulary - reuse and native terms

*Informative annex to [`SPEC.md`](SPEC.md). Vocabulary policy per [decisions](../docs/decisions.md) §20: reuse a published
ontology wherever one fits; mint a kton-native IRI only for a concept no standard covers; keep the
regulated terms reserved. The **protocol** defines a small owned set; specific **predicates** used by
examples are application vocabulary, not the protocol.*

## 1. Reused published ontologies (do not reinvent)

| Concept | Standard | Term(s) |
|---|---|---|
| Statement / envelope | in-toto Attestation + DSSE | the wire form (SPEC §6.6 / §7.3 / §8) |
| Content hash / addressing | multihash | `sha256:` |
| Lineage, agents, activities | **PROV-O** | `prov:wasDerivedFrom`, `prov:used`, `prov:wasGeneratedBy`, `prov:wasAttributedTo`, `prov:wasAssociatedWith`, `prov:actedOnBehalfOf` |
| Authoring / versioning provenance | **PAV** | `pav:createdBy`, `pav:authoredBy`, `pav:retrievedFrom`. PAV has **no** review property; see §3 |
| Key -> principal control (identity) | **W3C Security Vocabulary** | `sec:controller`, `sec:Multikey` - a signed key-to-principal binding is a lightweight Verifiable Credential; keys are named by their content IRI (`pk:<hash>`), principals by IRI (`did:web:`, `model:`) |
| Location / retrieval | **DCAT** | `dcat:downloadURL`, the projection of a FileRef's `uri` (SPEC §6.1) and of `kton-locator/v1` material (SPEC §8.1); not emitted by the reference export yet |
| Persistent identity of a file | **Dublin Core** | `dcterms:identifier`, the projection of a locator's `id` (SPEC §6.1, §8.1); schemes in §5; not emitted by the reference export yet |
| Equivalence / hierarchy | **OWL / SKOS** | `owl:sameAs`, `skos:broader` |
| Licensing identifiers | SPDX | license ids |
| Publication projection | nanopublication / Trusty URI | SPEC §14 |
| Evidence / assertion modeling | **SEPIO** / micropublication | evidence graphs over review claims *(candidate; not yet mapped to specific terms)* |

## 2. kton-native terms (owned - no published equivalent)

Defined under `kton.dev` (IRIs to be served; `w3id.org/kton` is a candidate stable home). Each is small
and versioned:

| Term | IRI | Meaning |
|---|---|---|
| foton | `https://kton.dev/foton/v1` | the run, recorded: inputs → protocol → outputs (SPEC §3, §6). `foton/v0` records are read, never written (SPEC Annex D) |
| claim | `https://kton.dev/claim/v0` | a signed subject–predicate–object attestation (SPEC §7) |
| scope / seed | `https://kton.dev/scope/v0` | the structural chain grammar (SPEC §7.4) |
| reproduces (L0/L1/L2) | `nk:reproduces` | convention: a reproduction claim about the reproduced foton, carrying `reproducedBy` (the candidate), `level` (L0/L1/L2) and, for L1, `normalizer` (SPEC §9). The kernel carries it and checks nothing in it |
| spectrum / fulfillment | (spectrum object) | a tool/environment definition + its fulfillment (SPEC §10) |
| qualifies-as | `nk:qualifies-as` | convention: binds a concrete env/tool to an env/tool spectrum (SPEC §6.5/§10). The kernel carries it and checks nothing in it |
| env-spectrum | (a `SpectrumId`) | an environment qualification class (SPEC §6.5) |
| action_key | (computed) | the identity of a computation, inputs+protocol (SPEC §6.3) |
| declared step | `nk:declared` | a step its signer declares was not observed by a recorder: `protocol.descriptor.declared` = `hand` (a person stated it) or `heuristic:<name>` (a tool inferred it); absent = not declared by its signer (which does not make it observed). Projected as written; the kernel does not act on it (SPEC §6.2) |
| conditional foton | `protocol.conditions` | a foton reproducible only under conditions (SPEC §6.2). Conventional `kind`s: `database`, `network`, `clock`, `random`, `license`, `manual` (a person did the step; `ref` names the procedure followed, never the person - who did it is the signature's business), `llm` (a language-model agent did the step; `ref` = model or agent id where known, self-declared; add `network` only if the step also read other remote state) - the kernel acts on presence, not on the value ([#249](https://github.com/kton-protocol/kton/issues/249)) |
| registers | `nk:registers` | a root entry: this store opened the child scope whose seed is the subject (SPEC §7.4) |
| replaces | `nk:replaces` | the claim this claim replaces: the reserved template field `replaces`, a claim id, projected under this IRI whatever an alias file maps the name to. What is in force is the reader's verdict, not the kernel's |
| sealed at | `nk:sealedAt` | a seal: subject a scope's seed, object the head that scope stood at as `{"hash": "sha256:…"}` (the head's claim id, not an IRI), the claim chained into its parent scope. The parent now carries that head, so a tail dropped from the scope afterwards is detectable (SPEC §7.4) |
| closed at | `nk:closedAt` | a close: as a seal, and the scope is finished; a reader may leave it out of what it loads. Subject the seed, object the head at closing (`{"hash": "sha256:…"}`), chained into the parent |
| reopened at | `nk:reopenedAt` | a reopen: subject a closed scope's seed, object its head at reopening (`{"hash": "sha256:…"}`), chained into the parent after the close it lifts |

The `nk:` terms the kernel itself writes in its projections - those above that it emits, its
attribution terms (`nk:signerVerified`, `nk:claimedSigner`), the scope grammar of a claim
(`nk:Scope`, `nk:scope`, `nk:parent`, `nk:genesis`, `nk:prev`), `nk:evidence`, the DSSE signature
terms, the foton's protocol and condition terms, and `nk:position` (a claim's place in its scope's
chain: the seed at 0, a claim one past its prev) - are exported by the reference as
`kton.dev/plankton/vocab`. Terms an application mints for its own rules are not kernel terms and
stay in its own vocabulary (SPEC §7.1).

`nk:sealedAt`, `nk:closedAt` and `nk:reopenedAt` name scope conventions, not kernel rules. SPEC §7.4
leaves sealing rules to readers, and the kernel never interprets these predicates. Which seal or
close a reader accepts (who may sign it, and which of several counts) is the reader's rule. So is
what a reader does when a scope grew past the head a seal or close names. The reference exports the
three names beside the kernel's terms (`ScopeTerms`), so applications don't mint them again.

`nk:reproduces` and `nk:qualifies-as` are convention names in the same sense. SPEC §9's rule that a
reproduction claim carries its level and normalizer is a reader rule. The reference exports both
beside the kernel's terms (`ConventionTerms`); neither is in `Terms()`.

A general confirmation is application vocabulary (§3): `nk:confirmed` is no longer a protocol term.
An application that confirms things mints its own term.

## 3. Application / example vocabulary (NOT the protocol)

These demonstrate the protocol; the kernel treats every predicate as an opaque IRI (SPEC §7.1) and
never requires them. They live in aliases/templates, not the spec.

- **Governance example:** `vote`, `vote-initialised`, `delegate` (liquid democracy).
- **Regulated:** a namespace of its own for claims that assert regulated weight - a review performed
  under a validated process, a qualified environment, an accepted risk, a deviation, a CAPA.
  **Use such a term only when a real validated process stands behind the claim.**

  Review uses an application term of its own. No published ontology defines a "reviewed by"
  property, and a passive one would be the wrong shape anyway: its object is the reviewer, where
  the verdict belongs. The object is the verdict; the reviewer is the signature.

  This annex does not name that namespace or enumerate its terms. Application vocabulary lives in
  aliases and templates and moves independently of the specification; an annex that reserved it
  would document a vocabulary no example uses. The live set is whatever
  [`gitmick/kton-examples`](https://github.com/gitmick/kton-examples) ships in `templates/` and
  `aliases`, and the kernel requires none of it (SPEC §7.1).
- **Domain example:** `pmx:model-role` (pharmacometrics); `ddmore-entry`, `workbench-run` (integrations).

## 4. Deprecated

- **`nk:confirmed`** → removed from the protocol vocabulary: a lightweight confirmation
  is application vocabulary (§3).
- **`identity-equivalent`** → removed. Byte/canonical identity is `reproduces` at `level: L0`/`L1`
  (SPEC §9); logical identity is `owl:sameAs`. There is no separate native term.
- **`nk:actsAs`** → alias of **`sec:controller`** (W3C Security Vocabulary). Key-to-principal control
  reuses the published DID / Verifiable-Credential vocabulary; `actsAs` is kept only as an alias
  resolving to `sec:controller`. See [decisions](../docs/decisions.md) §21.

## 5. Identity schemes for a locator's `id` (informative)

A file's `id` (SPEC §6.1) is `<scheme>:<value>`, and the scheme is free-form: the kernel keeps and returns
the id and never resolves it, so an unlisted scheme is as valid as a listed one. The schemes below have a
published meaning; a producer that has one of these identities SHOULD use its scheme as written here, so
that two producers naming the same file version write the same id.

| Scheme | Identity | Example |
|---|---|---|
| `doi` | Digital Object Identifier (ISO 26324), the DOI name without a resolver prefix | `doi:10.5281/zenodo.1234567` |
| `swh` | Software Heritage persistent identifier (SWHID), as written: it begins with `swh:` itself | `swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2` |
| `hdl` | Handle System handle | `hdl:20.500.12345/abc` |
| `ark` | Archival Resource Key | `ark:/12345/x9t38` |
| `urn` | a URN of any registered namespace (RFC 8141) | `urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66` |

An entity-and-version in a versioned repository has no public scheme; a deployment names one for its
store (for example `x-<store>:<entity>@<version>`) and says what it means. An id says *which version*,
never *how a step is wired*: wiring is covered in a potential's descriptor (SPEC §6.4).

