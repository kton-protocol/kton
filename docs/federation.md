# Federation - many registries, one graph by hash

Federated from day one. There is **no central registry**. Every organization **self-hosts**
its own - a university, a pharma, a lab each run their own plankton instance, typically a
**public** one (what they share) and a **private** one (what they keep). Registries are
**peers that overlay by hash.**

> **Both layers federate - independently.** The substrate is two layers: **plankton** (foton
> registries) and **nekton** (claim registries; see [../nekton/spec/SPEC.md](../nekton/spec/SPEC.md)).
> Each has its **own** registry and federates the same way - by hash. A **cockpit** (e.g. kton)
> **joins them by subject hash**: a nekton claim's subject is the hash of the plankton foton/ray/file
> it vouches for, so the two overlays line up with no shared identifiers to reconcile. Everything
> below about hash-joined federation applies to each layer on its own; the attestation/confirmation
> mechanics are the **nekton** side.

This is not a bolt-on; it falls out of the kernel (files are hashes, fotons are edges over
hashes), which is why it costs almost nothing to support.

## The one mechanism: resolve producers by hash

A foton's input is a hash. Lineage is the query:

> *Does any **visible** registry hold a foton whose **output** == this hash?*

- **Yes** → lineage extends into that registry.
- **No** → the file is a **lineage root**: a `{hash, uri}` with no visible producer - *a
  file without lineage.*

So **the graph you see = the union of the registries you can access, joined by file hash.**
Partial lineage is the default state, not a feature you switch on.

## Selective publication (the aggregated-data example)

```
PRIVATE registry (university)              PUBLIC registry (university shares)
─────────────────────────────             ───────────────────────────────────
source_data ──F1──▶ cleaned ──F2──▶ AGG          AGG ──F3──▶ result
                                    │              ▲
                                    └──────────────┘  same hash(AGG)
```

The university publishes only `F3` (and onward) to its public registry. `F3`'s input is
`hash(AGG)`.

- **Viewer with the private registry** (or granted access): `hash(AGG)` resolves to `F2`'s
  output → lineage runs **back to `source_data`**.
- **Viewer without it**: `hash(AGG)` has no visible producer → AGG is a **plain file**, and
  the public graph starts at `result`. Exactly what you wanted.

No "hide lineage" operation exists - the upstream fotons simply aren't in the graph the
viewer can see. And critically: the public registry need not even *mention* the private
upstream hashes (publish *starting at* AGG), so nothing leaks.

## Splicing is automatic and verifiable

When access is later granted (or two orgs connect), the private `F2.output.hash ==` the
public `F3.input.hash` → the edges join **with cryptographic certainty**. No identifiers to
reconcile, no manual stitching - content-addressing does the join.

## Sync = set reconciliation of append-only, content-addressed records

Because fotons/files/attestations are **immutable and content-addressed**:
- Syncing two registries = **set union** of records (the same record has the same hash
  everywhere → no conflicts, CRDT-trivial; Merkle-style reconciliation to find diffs).
- A **public instance** = open read; a **private instance** = authenticated read with
  access control. Federation is "ask the registries you're allowed to, union the answers."

  That is a description of deployments, not of anything this repository ships. The reference
  implementation has **no federation client and no server**: `kton serve` went in #83 and the HTTP
  federation client went in #101. The kernels open **no socket at all**, inbound or outbound, and
  `scripts/check-import-direction.sh` fails the build if that changes; the cockpit still makes
  outbound requests, but only from two files on record (`kton fetch` dereferencing a locator, and
  Rekor anchoring) - never to federate. What federates is `plankton mirror` / `nekton mirror`, which
  overlay a peer registry **on the local filesystem** by hash: federation as a data operation, with
  no transport in it at all. The §12 queries are
  normative, the transport is not (SPEC Annex C), and a listening socket brings authentication,
  transport security, rate limiting and request bounds with it — obligations that belong to whoever
  deploys, not to a protocol reference. Serving the §12 table is a small amount of code in any
  language, and `reference/testdata/federation/` fixes the bytes it has to produce.
- Lazy as ever: you exchange *metadata*; bytes are fetched from uris on demand, verified by
  hash.

## What a registry must expose (federation API, small)

The queries are normative in SPEC §12; how they are served is not:

- `producer(hash)` - the foton(s) whose output is `hash`: the lineage join.
- `uses(hash)` - the foton(s) whose input is `hash`: discovery / alternative scenarios.
- `sync(since)` - the records added after a cursor, in append order: set reconciliation.
- `blob(hash)` *(optional)* - the pinned bytes for `hash`, if held.
- `claims(subject|object|signer|predicate)` and `claim(id)` - who authored / confirmed. *(The
  **nekton** side, keyed by the plankton subject hash; see [../nekton/spec/SPEC.md](../nekton/spec/SPEC.md).)*

A subgraph (a ray) is not a query of its own: it is what `producer` and `uses` walk. Access control
belongs to whoever deploys: a public endpoint exposes only what was published into it.

With the reference CLIs the same questions are local: `plankton lineage|producer|uses --source D`
(repeatable, or `--sources-file F`) reads several stores at once; `nekton about` and `nekton by`
read one store, so claims from several stores are joined by mirroring them into one first.

## Mirroring - pull, persist, re-serve

You can always **mirror** any registry you can see. Because records are content-addressed
and append-only, mirroring is just **sync (above) with persistence**:

- **Metadata mirror** - copy the fotons/files/attestations (the graph). Cheap; gives you
  offline lineage, speed, and resilience.
- **Byte pinning** - also fetch the bytes behind the uris into your own backend and add
  your store as a new uri location. This is the defence against **uri-rot** and the
  realisation of **GxP retention**: mirror + pin the public DDMORE registry and you hold a
  **durable, re-runnable qualification corpus even if DDMORE goes offline.**
- **Re-serve** - a mirror is itself a peer/cache; mirroring strengthens the whole
  federation (Nix-cache / IPFS-pin / Software-Heritage pattern).
- **Mirroring ≠ confirming.** Copied attestations keep their **original signer**; you
  vouch for nothing unless you add your *own* attestation.

`plankton mirror <dir>` and `nekton mirror <dir>` (or `kton mirror plankton|nekton <dir>`) take a
whole store, on the local filesystem. What a mirror holds is therefore what the peer put into the store
it offers - a single ray, a scope, or a whole public registry.

## Keeping a store in git

A store can live in a git repository. Where several people or processes write in parallel, the rule
that keeps it sound is **each store is written from one branch, by one writer at a time, and nekton is
never merged**:

- **Each writer writes its own store, on its own branch; a common scope is the exception below.** A
  root belongs to a store, and nekton's `objects/.root` records the entry that store's own chain
  continues from: local state, which one writer at a time moves. No store is written from two
  branches.
- **Others' stores are read in place, never merged.** A reader checks out (or fetches) the other
  branches and reads their stores as sources: `OpenUnion(dirs...)`, or `ScopeHeads(scope, dirs...)` for
  one scope's heads. Nothing is copied into the reader's own store. A scope written in two stores is
  read whole by the union. If two writers continue it from the same head it has two heads, both valid,
  and the fork is reported, never rejected (§7.4).
- **A common scope several writers share is written as one chain, serialised by the push.** The
  writer fetches, signs its claim on the scope's current head, commits and pushes. A rejected push
  means someone else was first: discard the unpublished claim, fetch, and sign again on the new head.
  The host's ref update is atomic, so the push is the lock. The scope keeps one head, so its order and
  completeness can be checked. Every writer continues from what it fetched, so `objects/.root` moves
  forward without conflicts.
- **Commit the records; keep the bookkeeping local.**

| Commit | Keep local (`.gitignore`, and untracked) |
|---|---|
| `objects/` - the record files, `*.nekton.jsonl`, `*.material.jsonl`, `material.jsonl`, `.format`, nekton's `.root` | `.seq`, `peers.json`, `*.lock` |

- **`.seq` is local numbering** (SPEC §12): the positions a follower's cursor is compared against.
  Two stores that hold the same records in a different order number them differently. A checkout
  without `.seq` opens normally: the first writing open numbers what it holds under a new epoch, and a
  follower that sees the epoch change syncs again from 0.
- **plankton records can be merged.** A foton is one content-addressed file, so the same foton on two
  sides is the same bytes. Two limits remain. A co-signature over the same payload is merged into the
  foton's existing file, so two branches that add different signatures to one foton conflict on it.
  (A twin with a different payload, e.g. another carried `uri`, is not merged: the stored payload
  stays, so two branches that store different twins also conflict on the file.) And `material.jsonl` is one shared,
  appended file; line order in it means nothing, so git's union driver (`material.jsonl merge=union`
  in `.gitattributes`) merges it.
- **A held reader whose files changed under it.** When a fetch, checkout or reset rewrote a file
  instead of appending to it (a discarded claim makes a file shorter), `Refresh` returns `ErrNeedsReopen`: open the store again.

## Trust across the federation

Seeing a foreign ray ≠ trusting it. Trust is carried by **attestations** (`authored` /
`confirmed`), which are the **nekton** layer - signed claims about plankton results, keyed by
subject hash ([attestation.md](attestation.md), [../nekton/spec/SPEC.md](../nekton/spec/SPEC.md)) -
and decided by **per-galaxy policy** (whose confirmations count). nekton only *stores and verifies*
signatures; cockpits decide whom to believe. (Sigstore/Rekor-style transparency logs fit here.)

## The privacy caveat of content-addressing

A hash can be a **confirmation oracle** for sensitive data: if content is guessable, anyone
can hash a candidate and check whether your registry references it ("did this patient record
exist here?"). Mitigations, per data class:
- publish only at a safe boundary (aggregated/anonymized), never reference raw-sensitive
  hashes in any shared scope;
- use **salted/HMAC** content addresses for sensitive files (hash with a private key →
  still dedups within a trust domain, opaque outside);
- keep sensitive scopes private and access-controlled.
This is a real design constraint, called out so it isn't discovered late.

## Prior art

- **Nix substituters / binary caches** - ask multiple caches for a hash; closest analog to
  "resolve a producer/output across instances."
- **Git remotes / DataLad siblings, git-annex** - content available from many remotes; you
  see what you can fetch; decentralized by design.
- **IPFS/IPNS** - content from any peer by CID.
- **Software Heritage** - durable fallback source archive (the pin/retention role).
- a modeling workbench's **cross-repo import** scripts - repository-local, not federated.

## Requirements

See **F13** in `requirements.md`. Federation strengthens N1 (no single host), N4 (metadata
is small, cheap to self-host and sync), and N7 (federation trust).

## Open questions

- Discovery *reach*: how does a viewer learn which registries to ask? (registry directory /
  peer list / gossip - a cockpit concern, kept out of the kernel.)
- Revocation of access vs already-synced records (you can't un-send metadata someone pulled).
- Per-record vs per-scope access control granularity.
