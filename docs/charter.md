# Charter - what kton is for

**Mission.** kton is a neutral, content-addressed substrate for scientific work: a
**communication, verification, and exploration layer** that any tool can write to and read from.

**Origin.** kton was written from scratch, as a protocol of its own. What it carries over is
experience - many years of building validated systems - not code, specifications or formats of
any product. Tools adapt to kton, not the other way round: improve is one tool that does, and
the dependency always points **tool → kton**, never the reverse.

## Independence

- **Neutral & shareable** - an open substrate that any tool or organisation can adopt (`N1`,
  `N2`). No tool owns it, and none is required to use it.
- **Trust-transferable** - it is assembled from established standards (in-toto/DSSE, Sigstore,
  W3C PROV; `N8`), so others can check and adopt it on their own terms.
- **Independently licensable** - Apache 2.0, with no entanglement with any tool's code or
  licensing.
- **Adapters, not dependencies** - a tool's data (an export, a workflow file, a file and its hash)
  reaches kton through an adapter that reads that format. kton itself knows no tool.

## The three layers

| Layer | What a tool gets from kton |
|-------|----------------------------|
| **Communication** | share, publish, federate, mirror - across steps, repos, and organisations; attestation of **authorship** |
| **Verification** | prove a tool produced the correct result; prove a ray is what it claims: qualification, reproduction identity (L0/L1/L2), **confirmation** attestations and digital signatures |
| **Exploration** | see where data came from and what else was done with it: the lineage graph, discovery of alternative scenarios, the metadata plane |

All three run on a two-layer substrate - **plankton** records reproducible *fotons* (files
`{hash, uri, id?}` → protocol(+env) → files, by hash), and **nekton** records signed *claims*
about those results (attestations: authorship, confirmation, qualification), rendered as
nanopublications and federated independently. A third component, **kton**, is a reference
cockpit (a shell CLI) that conducts both but reimplements neither - delete kton and every
operation still runs via the protocols directly. The dividing invariant: machine-verifiable
(re-run / hash) → plankton; human-vouched (signature) → nekton. So the **Verification** and the
confirmation/qualification parts of the table above are the **nekton** layer (see
[../nekton/spec/SPEC.md](../nekton/spec/SPEC.md) and [attestation.md](attestation.md)), not the
plankton kernel; plankton records only fotons. The layers are *uses*, not separate systems.

## Why this shape survives (the edge is structural, not technical)

The combination is assembled from existing parts (see `novelty-and-build-vs-assemble.md`), so the
durable edge is **not** technical novelty - it is that this shape can **live without central funding
or a server**. A registry of `{hash, uri}` + signed fotons costs nothing to *persist*: it lives in
each participant's own repo and overlays by hash, with no hub to keep alive. That is the deliberate
counter to how comparable efforts die - a central, funded service (a converter stack, a hosted
repository) needs money and maintenance over years, and when the funding ends the artifact
disperses; the substrate outlives it only if no one had to keep a server running. plankton's
non-execution, no-filestore, federated design *is* that survivability property: there is almost
nothing to operate, so there is almost nothing to defund. (Governance - protecting the trademark and
the spec - is handled by a lean neutral steward, not by operating infrastructure.)

## Non-goals (what kton deliberately is **not**)

- **Not an execution engine** - executors run protocols; kton records and connects.
- **Not a filestore** - `{hash, uri}` is enough; bytes live elsewhere (pinning optional).
- **Not a UI** - tools provide that; the reference cockpit is a shell CLI.
- **Not a replacement for any tool** - it is the layer tools communicate, verify, and explore
  *through*.

## One-sentence form

> kton is a content-addressed lineage substrate, written from scratch, that gives any tool a
> neutral, federated, trust-bearing layer to **communicate**, **verify**, and **explore**
> scientific work.
