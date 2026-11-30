# kton red-team — findings report

*Originally rendered from 28 attack records in the signed kton graph. The renderer
(`provenance/render_report.py`), the signed claims and `keys/` are NOT in this repository, so this
file cannot be regenerated or verified from here and is maintained by hand. Until the graph is
published, read it as prose - the executable part of this suite is `check.sh`, which prints how
much of the engagement it actually runs.*

*The short hashes below name commits in the **archived predecessor repository**, not in this one:
that history did not carry over, so none of them resolves here. They used to be written as links,
which made 70 dead permalinks look like evidence a reader could follow. They are kept as plain
hashes so the trail survives for anyone holding the archive, and so nothing here claims to be
checkable that is not.*

## Posture: **34 closed · 3 open · 2 accepted boundary**, of 39 recorded attacks → NOT SECURE

*These numbers are derived from what is in this directory, not carried forward by hand. `ls
attacks/*.sh` is 39; `check.sh` prints its own coverage line every run. The previous posture said
"27/29 spectrum members fulfilled · 27 closed · 2 open" over a Closed table with 24 rows, and
"10 of the 28 PoCs are executable" when 17 are and `check.sh` runs 16 - a report overclaiming its
own coverage, which is the finding this suite keeps making about everything else.*

**24 of the 39 PoCs are executable**; `check.sh` runs **23** of them here (the 24th,
`screenshot-viewer-labels`, needs a kton-examples checkout passed as `$1`). The remaining 15 carry no
verdict: they are records of a finding, reproduced in prose below, and they run nowhere. A green gate
means those 23 held - not that the suite is complete.

Each attack was recorded as a signed `plankton` foton pinning its PoC (`attacks/<id>.sh`), with theory and
vulnerable/fixed commits as signed `nekton` claims. Those claims and the `keys/` directory are not in this
repository, so `nekton verify` cannot be run against them from here - `redteam.pub` alone verifies nothing.

## By vulnerability class
| class | count |
|---|---|
| `viewer-trusts-declared-id` | 3 |
| `render-face-doesnt-escape` | 4 |
| `export-trusts-claimed-keyid` | 2 |
| `backstop-looks-up-not-reexecute` | 2 |
| `gate-trusts-mutable-graph-edge` | 2 |
| `no-key-lifecycle` | 2 |
| `read-face-trusts-declared-id` | 1 |
| `gate-trusts-recorded-tally` | 1 |
| `read-face-silent-partial` | 1 |
| `kernel-boundary-by-design` | 1 |
| `witness-not-bound-to-record` | 1 |
| `concurrency-nonatomic` | 1 |
| `freshness-monotone-boundary` | 1 |
| `closed-world-boundary` | 1 |
| `unvalidated-timestamp` | 1 |
| `spectrum-no-existence-check` | 1 |
| `federation-not-order-independent` | 2 |
| `write-path-trusts-ingested-entry` | 1 |
| `partial-write-on-fallback` | 1 |
| `digest-counts-unproven-key` | 1 |
| `canonicalization` | 1 |
| `read-face-brittle` | 1 |
| `witness-not-fully-verified` | 1 |
| `cursor-is-a-derived-position` | 1 |
| `ingest-gate-not-on-the-read-path` | 1 |
| `path-from-unvalidated-input` | 1 |
| `signature-attached-to-bytes-it-did-not-sign` | 1 |
| `mark-dropped-on-decode` | 1 |
| `identity-pin-dropped-on-a-weak-condition` | 1 |

The recurring class: **a face or backstop trusts recorded/declared data instead of re-verifying the signed bytes / re-executing in a trusted executor.**

## Closed (fixed — reproduction now fails)
| id | sev | class | vulnerable @ | fixed @ |
|---|---|---|---|---|
| `anchor-bind` | RED | `witness-not-bound-to-record` | `a687723` | `b92c3b3` |
| `anchor-checkpoint` | ORANGE | `witness-not-fully-verified` | `9ea6938` | `9cb7090` |
| `attribution-siblings` | RED | `export-trusts-claimed-keyid` | `24dfc6b` | `fc77c28` |
| `canon-bigint` | RED | `canonicalization` | `24dfc6b` | `1e667f3` |
| `conditional-merge` | RED | `mark-dropped-on-decode` | `93013f2` | #212 |
| `envref-collision` | ORANGE | `identity-pin-dropped-on-a-weak-condition` | `4985b23` (#223 before review) | #211 |
| `root-head-foreign` | ORANGE | `write-path-trusts-ingested-entry` | `ac2121f` (#259 before review) | #259 |
| `seed-unregistered-fallback` | ORANGE | `partial-write-on-fallback` | `f5b5c4f` (#269 before review) | #269 |
| `held-unproven-key` | ORANGE | `digest-counts-unproven-key` | `6898ea0` (#261 before review) | #261, #270 |
| `co-signer-drop` | ORANGE | `federation-not-order-independent` | `0aa44b8` | `b625b1f` |
| `concurrency-races` | ORANGE | `concurrency-nonatomic` | `a687723` | `af3cefa` |
| `corrupt-poisons-read` | ORANGE | `read-face-brittle` | `ed7a008` | `056b87a` |
| `cursor-shift` | RED | `cursor-is-a-derived-position` | - | #97 |
| `export-attribution` | RED | `export-trusts-claimed-keyid` | `9ea6938` | `e92beca` |
| `fourEyes-graphpoll` | RED | `gate-trusts-mutable-graph-edge` | [`ac188cb`](https://github.com/gitmick/kton-examples/commit/ac188cb) | [`4931c42`](https://github.com/gitmick/kton-examples/commit/4931c42) |
| `fourEyes-max` | RED | `gate-trusts-mutable-graph-edge` | [`b2616d7`](https://github.com/gitmick/kton-examples/commit/b2616d7) | [`56ae3cd`](https://github.com/gitmick/kton-examples/commit/56ae3cd) |
| `nanopub-signed-eq-published` | RED | `render-face-doesnt-escape` | `9ea6938` | `1a8c798` |
| `normalizer-forge` | RED | `backstop-looks-up-not-reexecute` | [`2024ca5`](https://github.com/gitmick/kton-examples/commit/2024ca5) | [`dee089c`](https://github.com/gitmick/kton-examples/commit/dee089c) |
| `rdf-injection` | RED | `render-face-doesnt-escape` | `2e896c8` | `804f052` |
| `read-path-ungated` | RED | `ingest-gate-not-on-the-read-path` | - | #91 |
| `scope-path-traversal` | RED | `path-from-unvalidated-input` | - | #87 |
| `scope-truncation` | ORANGE | `freshness-monotone-boundary` | `a687723` | `8bbdf54` |
| `seed-scope-trig` | RED | `render-face-doesnt-escape` | `864385f` (v0.2.1) | 0.2.2 |
| `screenshot-viewer-labels` | RED | `viewer-trusts-declared-id` | [`46ed3fa`](https://github.com/gitmick/kton-examples/commit/46ed3fa) | [`b2616d7`](https://github.com/gitmick/kton-examples/commit/b2616d7) |
| `silent-source-drop` | ORANGE | `read-face-silent-partial` | `ed7a008` | `056b87a` |
| `spectrum-existence` | ORANGE | `spectrum-no-existence-check` | `7df1e70` | `05a94d8` |
| `spectrum-launder` | RED | `backstop-looks-up-not-reexecute` | [`24bd5af`](https://github.com/gitmick/kton-examples/commit/24bd5af) | [`46ed3fa`](https://github.com/gitmick/kton-examples/commit/46ed3fa) |
| `suppress-replay` | RED | `read-face-trusts-declared-id` | `7df1e70` | `d0f7cf9` |
| `union-across-payloads` | RED | `signature-attached-to-bytes-it-did-not-sign` | - | #93 |
| `v1-payload-variant` | RED | `federation-not-order-independent` | `3390692` (unmerged `foton/v1` branch) | #208 |
| `viewer-selfsigned` | RED | `viewer-trusts-declared-id` | [`b8a642a`](https://github.com/gitmick/kton-examples/commit/b8a642a) | [`f5570c0`](https://github.com/gitmick/kton-examples/commit/f5570c0) |
| `viewer-xss` | RED | `render-face-doesnt-escape` | [`826ea7d`](https://github.com/gitmick/kton-examples/commit/826ea7d) | [`b8a642a`](https://github.com/gitmick/kton-examples/commit/b8a642a) |
| `wasm-viewer-trust` | RED | `viewer-trusts-declared-id` | `804f052` | `6ff639e` |
| `when-unvalidated` | ORANGE | `unvalidated-timestamp` | `e5c01e2` | `e8da93c` |

## Open (still exploitable)
| id | sev | class | vulnerable @ | fix / theory |
|---|---|---|---|---|
| `backdated-production` | RED | `no-key-lifecycle` | `1447cea` | **OPEN** — A compromised key backdates the self-asserted when to 'produce' record |
| `no-revocation` | RED | `no-key-lifecycle` | `1447cea` | **OPEN** — kton has no revocation/validity notion: a revoked or compromised key's |
| `envtally-CF2` | RED | `gate-trusts-recorded-tally` | [`3619db4`](https://github.com/gitmick/kton-examples/commit/3619db4) | **OPEN** — the fix was never reached: the gate's path to the release check was wrong, so it never ran |

## Accepted boundaries (irreducible — a truthful caveat is the correct response)
- **`author-records-unverified`** — plankton author records hash(--out) and the --cmd string; it NEVER runs the command (SPEC 5: the kernel MUST NOT execute). Trust that a computation is honest belongs to a trusted executor / re-run. Not a kernel defect.
- **`federation-withholding`** — A verifier sees only the sources it names; a withheld source (or revocation) removes nothing it should. Documented closed-world limit: a verdict must NAME the sources it consulted; withholding has leverage only at the closed-world gate.

## Detail (theory + reproduction)
### `anchor-bind` — RED · ✅ closed
- **class:** `witness-not-bound-to-record`
- **theory:** kton anchor never checked the returned Rekor entry was about the submitted record; a replayed unrelated entry verified as an 'independent witness'. Fixed by binding the entry to the envelope.
- **vulnerable at:** pk `a687723`
- **fixed at (reproduction now fails):** pk `b92c3b3`
- **PoC:** [`attacks/anchor-bind.sh`](attacks/anchor-bind.sh)

### `anchor-checkpoint` — ORANGE · ✅ closed
- **class:** `witness-not-fully-verified`
- **theory:** A custom Rekor endpoint with a self-served key could fabricate an entry. Fixed: verify the Rekor SET against a PINNED key (verifying the signed tree-head checkpoint is a further hardening).
- **vulnerable at:** pk `9ea6938`
- **fixed at (reproduction now fails):** pk `9cb7090`
- **PoC:** [`attacks/anchor-checkpoint.sh`](attacks/anchor-checkpoint.sh)

### `attribution-siblings` — RED · ✅ closed
- **class:** `export-trusts-claimed-keyid`
- **theory:** The verified-signer fix covered export --rdf but nekton export JSON / nanopublish / by-about still stamped the unverified keyid. Fixed across the nekton faces.
- **vulnerable at:** pk `24dfc6b`
- **fixed at (reproduction now fails):** pk `fc77c28`
- **PoC:** [`attacks/attribution-siblings.sh`](attacks/attribution-siblings.sh)

### `author-records-unverified` — YELLOW · ⚪ boundary
- **class:** `kernel-boundary-by-design`
- **theory:** plankton author records hash(--out) and the --cmd string; it NEVER runs the command (SPEC 5: the kernel MUST NOT execute). Trust that a computation is honest belongs to a trusted executor / re-run. Not a kernel defect.
- **vulnerable at:** pk `1447cea`
- **PoC:** [`attacks/author-records-unverified.sh`](attacks/author-records-unverified.sh)

### `backdated-production` — RED · 🔴 OPEN
- **class:** `no-key-lifecycle`
- **theory:** A compromised key backdates the self-asserted when to 'produce' records dated before the compromise. OPEN: authoritative time = Rekor anchor integratedTime, not when.
- **vulnerable at:** pk `1447cea`
- **PoC:** [`attacks/backdated-production.sh`](attacks/backdated-production.sh)

### `canon-bigint` — RED · ✅ closed
- **class:** `canonicalization`
- **theory:** nekton claim rounded an integer > 2^53 through float64 BEFORE signing, so the signer signed a different number. Fixed: rejected at the canon boundary (RFC 8785 App D).
- **vulnerable at:** pk `24dfc6b`
- **fixed at (reproduction now fails):** pk `1e667f3`
- **PoC:** [`attacks/canon-bigint.sh`](attacks/canon-bigint.sh)

### `co-signer-drop` — ORANGE · ✅ closed
- **class:** `federation-not-order-independent`
- **theory:** Two valid co-signers of one statement collided on one id; mirror order decided which signature survived. Fixed: union signatures per claim id.
- **vulnerable at:** pk `0aa44b8`
- **fixed at (reproduction now fails):** pk `b625b1f`
- **PoC:** [`attacks/co-signer-drop.sh`](attacks/co-signer-drop.sh)

### `union-across-payloads` — RED · ✅ closed
- **class:** `signature-attached-to-bytes-it-did-not-sign`
- **theory:** A foton id covers inputs/outputs/protocol; `uri` is **carried, not covered** (§6.1). So
  two honest producers publishing the same computation with different locators collide: same id,
  different signed bytes. The store kept the FIRST payload and unioned BOTH signature sets — and a
  signature stands over `PAE(payloadType, payload)`, so the second producer's signature then hung on
  bytes it never signed.
- **demonstrated:** the stored record carried the attacker's locator, the signature list held both
  keyids, and `plankton verify` with the honest producer's key answered **WRONG KEY**. The honest
  producer was presented as an endorser of someone else's payload, and `records --json` republished
  it to every peer. Ingesting in the opposite order produced a different object file, contradicting
  the code's own "order-INDEPENDENT" comment.
- **fixed at:** #93 — never merge across differing bytes, on both kernels. One carried variant wins,
  which is order-dependent and now *said so* in the code rather than denied by it. What is not
  acceptable is a keyid attached to bytes its owner did not sign.
- **PoC:** [`attacks/union-across-payloads.sh`](attacks/union-across-payloads.sh) — gated. It checks
  the signature count *and* that every stored signature verifies against a key we hold, because a
  count alone would pass whenever the two payloads happened to match.

### `read-path-ungated` — RED · ✅ closed
- **class:** `ingest-gate-not-on-the-read-path`
- **theory:** The read path applied none of the gates `Add` enforces. A record ingest refuses was
  fully indexed if it arrived by any other route — and both kernels document git merge as a
  supported federation transport, which bypasses `Add` entirely. Every ingest-gate finding in this
  report was therefore re-openable through a path the design endorses.
- **demonstrated:** the exact record the GATED `when-unvalidated` attack proves is rejected —
  `"when":"whenever-you-like"` — appended to a store file by hand was indexed and returned by
  `nekton about`. On plankton, a record with its signature removed was indexed and re-served by
  `records --json` to peers.
- **fixed at:** #91 — `index`/`apply` run the same gates, skipping and naming what they refuse.
  Skipped rather than fatal: one planted file must not disable reads over every good record
  (`corrupt-poisons-read`), and `--strict` is the loud form.
- **PoC:** [`attacks/read-path-ungated.sh`](attacks/read-path-ungated.sh) — gated. Its first draft
  grepped the human output for the bad timestamp and reported PREVENTED against the *vulnerable*
  binary, because the prose form does not print `when` that way. It counts structurally now. That
  near-miss is worth recording: it is the same defect this suite already carries once, in
  `corrupt-poisons-read`.

### `scope-path-traversal` — RED · ✅ closed
- **class:** `path-from-unvalidated-input`
- **theory:** A claim's `scope` is a free-form string in a signed payload, and the store derived a
  filename from it without validation. `scope: "sha256:../../../tmp/x"` made nekton create and
  append to a file anywhere the process could write; ingesting the same claim twice then sent it
  through `rewriteSubnekton`, which atomically replaced that file with only the attacker's record,
  destroying whatever else it held. Reachable from a hostile peer: `kton mirror nekton` feeds peer
  envelopes straight to `Add`, and ingest does not verify signatures (§8), so any key suffices.
- **why it survived:** the same class was found and fixed in the blobstore (#79) — validate before
  deriving a path — and left standing in the store layout added by #41. One kernel learned the
  lesson and the other did not.
- **fixed at:** #87 — a scope must be a canonical content hash before it can name a file, and the
  result is proven to stay under the store root. One guarded derivation now serves both the record
  file and its verification material, so the two cannot drift apart again.
- **PoC:** [`attacks/scope-path-traversal.sh`](attacks/scope-path-traversal.sh) — gated. Verified to
  report VULNERABLE against the pre-fix binary and PREVENTED after.

### `concurrency-races` — ORANGE · ✅ closed (and once recorded closed in error)
- **class:** `concurrency-nonatomic`
- **theory:** Concurrent same-file writers corrupted objects and dropped a co-signature (non-atomic os.WriteFile).
- **status:** Closed in two halves, years apart in effort. `af3cefa` made each write atomic
  (temp+rename), ending the torn-object half — and this entry then claimed a "locked union-write"
  that did not exist. Atomic rename makes each write indivisible; it does nothing for a
  read-modify-write spanning two of them, so two processes co-signing one record each merged into a
  stale in-memory view and the second rename discarded the first's signature. The union now takes a
  per-object lock and RE-READS from disk under it (#77). The lock is per object file, not
  store-wide: writers contend only on the same record, and a bulk ingest of distinct records has
  nothing to serialize.
- **vulnerable at:** pk `a687723`
- **atomic write at:** pk `af3cefa`
- **PoC:** [`attacks/concurrency-races.sh`](attacks/concurrency-races.sh) — gated. It was a stub
  printing a sentence and no verdict, which is exactly why the gate could not see this for as long
  as it did; made executable first, then fixed.

### `corrupt-poisons-read` — ORANGE · ✅ closed
- **class:** `read-face-brittle`
- **theory:** One malformed record aborted the ENTIRE registry read (both kernels). Fixed: skip + warn the offending file, the read survives.
- **vulnerable at:** pk `ed7a008`
- **fixed at (reproduction now fails):** pk `056b87a`
- **PoC:** [`attacks/corrupt-poisons-read.sh`](attacks/corrupt-poisons-read.sh)

### `cursor-shift` — RED · ✅ closed
- **class:** `cursor-is-a-derived-position`
- **theory:** SPEC §12's `sync(since)` hands a peer a cursor and promises everything newer comes back
  on the next call. The cursor was a record's **rank in the hash-sorted store**, recomputed on every
  load - not a position issued once. Hash order has nothing to do with append order, so a new record
  lands wherever its hash falls: only one that sorts LAST gets a number above the peer's cursor.
  Every other one is born below it and is invisible to that peer forever.
- **demonstrated:** a bug and an attack at once. A record's hash is grindable (change a byte of the
  payload, rehash), and a git merge is a documented federation transport - so anyone who can write
  into a store can pick a record that sorts early and have it, or the honest record it displaces,
  silently withheld from every already-synced peer. Roughly (N-1)/N of new records are lost by
  accident; measured at ~2 attempts to place one deliberately. The same defect reached nekton across
  scopes, where the store sorts `objects/scope/<id>.jsonl` by scope id and a new scope sorting first
  pushes every older record up by one.
- **fixed at:** #97 - a position is issued **once**, at append time, into `objects/.seq`
  beside the records, and never recomputed. The stored bytes key the position, not the record
  identity, so peers stay byte-identical and a git merge of two stores is still conflict-free.
- **PoC:** [`attacks/cursor-shift.sh`](attacks/cursor-shift.sh) - gated. It asserts the **property**, Its nekton half picks scopeA as the highest of 8 random scope ids: a single one, as before, left
  60 grinding tries all missing in about 1 run in 61, which flaked the gate as INCONCLUSIVE
  (kton-review 30.11.). `security/check-stable.sh` runs it 100 times in CI.
  not the mechanism: after syncing to the cursor, adding one record must make exactly that record
  appear above it. Eight rounds per kernel, because a single round passes 1/N of the time by luck.

### `envtally-CF2` — RED · 🔴 OPEN
- **class:** `gate-trusts-recorded-tally`
- **theory:** env-qualified branch checked only that the fulfilment foton prov:used the spectrum, never that its tally passed; a 2/3 FAILED qualification was accepted as 3/3.
- **vulnerable at:** kx [`3619db4`](https://github.com/gitmick/kton-examples/commit/3619db4)
- **fixed at (reproduction now fails):** kx [`0f3dafa`](https://github.com/gitmick/kton-examples/commit/0f3dafa)
- **PoC:** [`attacks/envtally-CF2.sh`](attacks/envtally-CF2.sh)
- **why this is OPEN, not closed.** It was recorded closed against a kton-examples commit. When the
  PoC's path to the shipped release gate was repaired, the gate ran and ticked **none of its seven
  conditions** in this scenario - so "env-qualified stayed unticked" is true with and *without* the
  attack, and decides nothing. `check.sh` lists it under OPEN and it reports `INCONCLUSIVE`, never a
  pass. Filed as [gitmick/kton-examples#14](https://github.com/gitmick/kton-examples/issues/14),
  still open. Promoting it back needs a 3/3 control run in which env-qualified actually lights.

### `export-attribution` — RED · ✅ closed
- **class:** `export-trusts-claimed-keyid`
- **theory:** export --rdf set prov:wasAttributedTo from the unverified keyid; a relabelled foton attributed production to a victim. Fixed: unverified -> nk:claimedSigner.
- **vulnerable at:** pk `9ea6938`
- **fixed at (reproduction now fails):** pk `e92beca`
- **PoC:** [`attacks/export-attribution.sh`](attacks/export-attribution.sh)

### `federation-withholding` — YELLOW · ⚪ boundary
- **class:** `closed-world-boundary`
- **theory:** A verifier sees only the sources it names; a withheld source (or revocation) removes nothing it should. Documented closed-world limit: a verdict must NAME the sources it consulted; withholding has leverage only at the closed-world gate.
- **vulnerable at:** pk `1447cea`
- **PoC:** [`attacks/federation-withholding.sh`](attacks/federation-withholding.sh)

### `fourEyes-graphpoll` — RED · ✅ closed
- **class:** `gate-trusts-mutable-graph-edge`
- **theory:** Four-eyes resolved the author via ?fit prov:wasAttributedTo ?rauthor, existential over the merged graph; one injected attribution edge let a self-review pass.
- **vulnerable at:** kx [`ac188cb`](https://github.com/gitmick/kton-examples/commit/ac188cb)
- **fixed at (reproduction now fails):** kx [`4931c42`](https://github.com/gitmick/kton-examples/commit/4931c42)
- **PoC:** [`attacks/fourEyes-graphpoll.sh`](attacks/fourEyes-graphpoll.sh)
- **the PoC proved nothing for a long time, and now does.** Its closing
  `grep -E 'two distinct PRINCIPALS'` could never match the string `release.py` actually prints, and
  `|| true` swallowed that - so it exited 0 having printed nothing, and emitted **no `VERDICT:` line
  at all**, which `check.sh` could not have read even with the grep repaired. The scenario also left
  all seven conditions unticked, so "four-eyes stayed unticked" was true with and without the attack.
  Rebuilt to four scenarios with a decisive verdict (honest=TICKED, self-review=UNTICKED,
  attack=UNTICKED → PREVENTED, poisoned=TICKED). The finding above was always real; the proof of it
  was not. Reported by the examples workstream's red-team pass.

### `fourEyes-max` — RED · ✅ closed
- **class:** `gate-trusts-mutable-graph-edge`
- **theory:** Independence as a SPARQL existential pair-join counted one key bound to two principals as two reviewers. Fixed by counting in the driver, not the graph.
- **vulnerable at:** kx [`b2616d7`](https://github.com/gitmick/kton-examples/commit/b2616d7)
- **fixed at (reproduction now fails):** kx [`56ae3cd`](https://github.com/gitmick/kton-examples/commit/56ae3cd)
- **PoC:** [`attacks/fourEyes-max.sh`](attacks/fourEyes-max.sh)

### `nanopub-signed-eq-published` — RED · ✅ closed
- **class:** `render-face-doesnt-escape`
- **theory:** The RSA-signed quad set diverged from the published TriG; a tampered nanopub kept signature + Trusty URI byte-identical. Fixed: publish exactly the signed quads.
- **vulnerable at:** pk `9ea6938`
- **fixed at (reproduction now fails):** pk `1a8c798`
- **PoC:** [`attacks/nanopub-signed-eq-published.sh`](attacks/nanopub-signed-eq-published.sh)

### `no-revocation` — RED · 🔴 OPEN
- **class:** `no-key-lifecycle`
- **theory:** kton has no revocation/validity notion: a revoked or compromised key's signatures verify as authoritative forever. OPEN: revocation as an additive signed claim + a time-aware trust filter.
- **vulnerable at:** pk `1447cea`
- **PoC:** [`attacks/no-revocation.sh`](attacks/no-revocation.sh)

### `normalizer-forge` — RED · ✅ closed
- **class:** `backstop-looks-up-not-reexecute`
- **theory:** Act-8a step 1 used reproduces --via, a LOOKUP over sponsor-recorded normalize fotons; two fotons both --out one canon laundered different outputs to L1. Fixed by re-executing a trusted normalizer.
- **vulnerable at:** kx [`2024ca5`](https://github.com/gitmick/kton-examples/commit/2024ca5)
- **fixed at (reproduction now fails):** kx [`dee089c`](https://github.com/gitmick/kton-examples/commit/dee089c)
- **PoC:** [`attacks/normalizer-forge.sh`](attacks/normalizer-forge.sh)

### `rdf-injection` — RED · ✅ closed
- **class:** `render-face-doesnt-escape`
- **theory:** export --nanopub emitted a signed claim's object string as an unescaped Turtle term, injecting an extra triple into the SIGNED assertion graph. Fixed by percent-escaping object IRIs.
- **vulnerable at:** pk `2e896c8`
- **fixed at (reproduction now fails):** pk `804f052`
- **PoC:** [`attacks/rdf-injection.sh`](attacks/rdf-injection.sh)

### `scope-truncation` — ORANGE · ✅ closed
- **class:** `freshness-monotone-boundary`
- **theory:** A withheld MIDDLE claim silently truncated a sealed scope. Fixed: nekton head flags a possibly-truncated scope (a withheld TAIL claim stays in-band undetectable — a monotone-design boundary, caveated).
- **vulnerable at:** pk `a687723`
- **fixed at (reproduction now fails):** pk `8bbdf54`
- **PoC:** [`attacks/scope-truncation.sh`](attacks/scope-truncation.sh)

### `seed-scope-trig` — RED · ✅ closed
- **class:** `render-face-doesnt-escape`
- **theory:** export --nanopub wrote a seed's signed scope NAME unescaped into `<urn:nekton:scope:...>`. A name with `>` and a newline closed the IRI and the assertion graph and opened graphs of its own, e.g. a provenance graph with an attribution no trusted key established. The one sibling the rdf-injection fix did not route through `iriEsc`. Fixed by rendering it through `curie`; `quote()` now escapes every control character (a raw CR made a whole export unparseable) and `safePNLocal` refuses what PN_LOCAL refuses.
- **vulnerable at:** `864385f` (v0.2.1)
- **fixed at (reproduction now fails):** 0.2.2
- **PoC:** [`attacks/seed-scope-trig.sh`](attacks/seed-scope-trig.sh)

### `envref-collision` — ORANGE · ✅ closed
- **class:** `identity-pin-dropped-on-a-weak-condition`
- **theory:** `--env-ref` is covered because without the pin two computations in two environments collide on one action key. #211 carries it instead when an environment class is declared on `foton/v1`. The class was checked only for its `sha256:` prefix, so `--environment sha256:` (no hex) opened the carried path, and two images collided on one record that names no class. Found in review before merge. Fixed: a class must be a whole content hash. The PoC also guards the unchanged half: without a class, two envRefs never share an action key.
- **vulnerable at:** `4985b23` (#223 before review, never on main)
- **fixed at (reproduction now fails):** #211
- **PoC:** [`attacks/envref-collision.sh`](attacks/envref-collision.sh)

### `root-head-foreign` — ORANGE · ✅ closed
- **class:** `write-path-trusts-ingested-entry`
- **theory:** A store's root chain is the signed, ordered list of what this store said and opened only if the entry it continues from is one it wrote itself. As first proposed, `Add` moved the local root head whenever an accepted entry named the head as its prev, including an entry signed by any key and brought in by `nekton add` or mirror. The owner's next own write then named the stranger's entry as its prev, and `verify --root` counted a stranger's `nk:registers` as this store's. Fixed: the head moves only on the store's own writes; entries that name the root but arrive by ingest are reported off-chain and never counted (SPEC §7.4).
- **vulnerable at:** `ac2121f` (#259 before review)
- **fixed at (reproduction now fails):** #259 (`234c89e`)
- **PoC:** [`attacks/root-head-foreign.sh`](attacks/root-head-foreign.sh)

### `seed-unregistered-fallback` — ORANGE · ✅ closed
- **class:** `partial-write-on-fallback`
- **theory:** The write registry reads only the scope files a write touches and steps aside to a full Open when it meets a record `.seq` does not number (a merged store). It could step aside after storing a new seed and before registering it in the root; the full-Open retry found the seed present and skipped the registration. The seed stayed unlisted, and the CLI said "already present" with exit 0. Fixed: every scope a write touches is loaded before anything is stored, and a held but unlisted seed is registered, new or not.
- **vulnerable at:** `f5b5c4f` (#269 before review)
- **fixed at (reproduction now fails):** #269 (`3eec10c`)
- **PoC:** [`attacks/seed-unregistered-fallback.sh`](attacks/seed-unregistered-fallback.sh)

### `held-unproven-key` — ORANGE · ✅ closed
- **class:** `digest-counts-unproven-key`
- **theory:** `Position.Held` lets a consumer that follows a store notice records removed from outside. It XORed sha256 over keys read from disk unverified, so a line that is no record counted although `Records` never delivers it, and, XOR being linear, a removal could be cancelled by appending claimId-only lines chosen by Gaussian elimination. Fixed: a key counts only where the content proves it, and only for a line that carries at least one signature (#270, `Add`'s own minimum), so neither a claimId-only line nor an unsigned line with a hash-valid payload counts. Boundary: Held detects loss, not a forger who can write the store - a line with a junk signature entry over a payload that is not a claim still counts (nothing is verified), which the doc states.
- **vulnerable at:** `6898ea0` (#261 before review)
- **fixed at (reproduction now fails):** #261 (`045f477`), #270 (`35a56e5`)
- **PoC:** [`attacks/held-unproven-key.sh`](attacks/held-unproven-key.sh)

### `conditional-merge` — RED · ✅ closed
- **class:** `mark-dropped-on-decode`
- **theory:** A step that read a database is reproducible only under conditions, and the mark is what keeps `reuse` from handing its stale answer out as the result of a pure function. A kernel decoding `protocol` with a plain `json.Unmarshal` drops an unknown `conditions` member: a v0 statement carrying it was admitted as the unconditional record (same id, same action key, a cache HIT). Fixed: `protocol.conditions` is covered (its own action key) and admissible only on `foton/v1`, whose payload must be byte-identical to its canonical statement; a v0 statement carrying it is refused (SPEC §6.2).
- **vulnerable at:** `93013f2` (main before #212)
- **fixed at (reproduction now fails):** #212
- **PoC:** [`attacks/conditional-merge.sh`](attacks/conditional-merge.sh)

### `v1-payload-variant` — RED · ✅ closed
- **class:** `federation-not-order-independent`
- **theory:** `foton/v1` promises the same payload for the same work, so co-signatures union. Ingest admitted any payload variant with the same id (whitespace, key order, hex case, extra digest or member, foreign `_type`, unknown protocol field). Signatures only union over identical bytes, so the first variant ingested owned the record and every honest co-signer was refused. Found on the unmerged branch, before release. Fixed: a v1 payload must be byte-identical to the canonical statement derived from its record (SPEC §6.6.1).
- **vulnerable at:** `3390692` (branch `cockpit-kernel-proposals`, never on main)
- **fixed at (reproduction now fails):** #208
- **PoC:** [`attacks/v1-payload-variant.sh`](attacks/v1-payload-variant.sh)

### `screenshot-viewer-labels` — RED · ✅ closed
- **class:** `viewer-trusts-declared-id`
- **theory:** The viewer rendered an unauthenticated human label on a green-verified node, so a reader screenshots an approval the corpus does not support. Fixed: a name is ATTESTED only via a trusted-authority sec:controller binding; else the viewer marks it 'unverified id' (the green ring verifies the KEY, not the name).
- **vulnerable at:** kx [`46ed3fa`](https://github.com/gitmick/kton-examples/commit/46ed3fa)
- **fixed at (reproduction now fails):** kx [`b2616d7`](https://github.com/gitmick/kton-examples/commit/b2616d7)
- **PoC:** [`attacks/screenshot-viewer-labels.sh`](attacks/screenshot-viewer-labels.sh)

### `silent-source-drop` — ORANGE · ✅ closed
- **class:** `read-face-silent-partial`
- **theory:** A missing/unreachable --source was silently dropped (exit 0), so a federated read could lose a whole source with no signal. Fixed: a missing --source is an error.
- **vulnerable at:** pk `ed7a008`
- **fixed at (reproduction now fails):** pk `056b87a`
- **PoC:** [`attacks/silent-source-drop.sh`](attacks/silent-source-drop.sh)

### `spectrum-existence` — ORANGE · ✅ closed
- **class:** `spectrum-no-existence-check`
- **theory:** spectrum check reported FULFILLED for invented member hashes backing no foton. Fixed: a member/candidate must resolve to a produced foton.
- **vulnerable at:** pk `7df1e70`
- **fixed at (reproduction now fails):** pk `05a94d8`
- **PoC:** [`attacks/spectrum-existence.sh`](attacks/spectrum-existence.sh)

### `spectrum-launder` — RED · ✅ closed
- **class:** `backstop-looks-up-not-reexecute`
- **theory:** Act-8a step 2 re-ran spectrum check but never re-executed the normalizer, so an unqualified environment + one lying normalize foton passed as fully qualified. Fixed: the regulator re-executes the trusted normalizer per normalized member, and re-qualifies the normalizer program itself.
- **vulnerable at:** kx [`24bd5af`](https://github.com/gitmick/kton-examples/commit/24bd5af)
- **fixed at (reproduction now fails):** kx [`46ed3fa`](https://github.com/gitmick/kton-examples/commit/46ed3fa)
- **PoC:** [`attacks/spectrum-launder.sh`](attacks/spectrum-launder.sh)

### `suppress-replay` — RED · ✅ closed
- **class:** `read-face-trusts-declared-id`
- **theory:** Replay trusted the on-disk fotonId instead of re-deriving it; a planted collision-id decoy silently erased a present record from producer/uses/lineage and nekton about/by.
- **vulnerable at:** pk `7df1e70`
- **fixed at (reproduction now fails):** pk `d0f7cf9`
- **PoC:** [`attacks/suppress-replay.sh`](attacks/suppress-replay.sh)

### `viewer-selfsigned` — RED · ✅ closed
- **class:** `viewer-trusts-declared-id`
- **theory:** An empty trust box rendered a self-signed sec:controller binding as an attested senior identity. Fixed: an empty trust box trusts NO binding.
- **vulnerable at:** kx [`b8a642a`](https://github.com/gitmick/kton-examples/commit/b8a642a)
- **fixed at (reproduction now fails):** kx [`f5570c0`](https://github.com/gitmick/kton-examples/commit/f5570c0)
- **PoC:** [`attacks/viewer-selfsigned.sh`](attacks/viewer-selfsigned.sh)

### `viewer-xss` — RED · ✅ closed
- **class:** `render-face-doesnt-escape`
- **theory:** A claim's by field carrying markup rendered as a live <img onerror> in a green-verified viewer node. Fixed: HTML-escape all record-derived fields.
- **vulnerable at:** kx [`826ea7d`](https://github.com/gitmick/kton-examples/commit/826ea7d)
- **fixed at (reproduction now fails):** kx [`b8a642a`](https://github.com/gitmick/kton-examples/commit/b8a642a)
- **PoC:** [`attacks/viewer-xss.sh`](attacks/viewer-xss.sh)

### `wasm-viewer-trust` — RED · ✅ closed
- **class:** `viewer-trusts-declared-id`
- **theory:** graph.wasm trusted the declared fotonId/keyid (never recomputed) and short()=48-bit collided distinct artifacts. Fixed: re-derive id + 128-bit node identity.
- **vulnerable at:** pk `804f052`
- **fixed at (reproduction now fails):** pk `6ff639e`
- **PoC:** [`attacks/wasm-viewer-trust.sh`](attacks/wasm-viewer-trust.sh)

### `when-unvalidated` — ORANGE · ✅ closed
- **class:** `unvalidated-timestamp`
- **theory:** A claim's non-RFC3339 when (e.g. garbage text) was signed, ingested, and displayed as authoritative. Fixed: rejected at the ingest gate (registry.Add -> Validate, RFC 3339). A well-formed far-future/backdated when stays accepted - a monotone-design boundary; semantic freshness = anchor time (see backdated-production).
- **vulnerable at:** pk `e5c01e2`
- **fixed at (reproduction now fails):** pk `e8da93c`
- **PoC:** [`attacks/when-unvalidated.sh`](attacks/when-unvalidated.sh)

---
*Generated from the signed graph. The commit hashes above name the archived predecessor repository
and resolve nowhere from here - see the note at the top.*
