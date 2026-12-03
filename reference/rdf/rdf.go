// Package rdf renders the plankton foton lineage as RDF (Turtle, PROV-O). It reuses the SAME IRIs the
// nekton nanopub export uses - pk:<hex> for a content object (a file hash or a foton id) and
// agent:<keyid> for a signer - so the two projections MERGE into one graph: a nekton claim ABOUT a
// foton and that foton's plankton lineage meet at the same pk: node. That is what lets a consumer
// reason across the whole kton (e.g. "is there a REVIEWED qc step in the LINEAGE of this model?"):
// plankton contributes the verifiable prov:used / prov:wasGeneratedBy edges, nekton the signed
// attestations. plankton documents; it does not reason - this is a pure, offline serialization (no
// net, WASM-clean), a projection you feed to a triplestore/reasoner, never an inference step.
package rdf

import (
	"crypto/ed25519"
	"fmt"
	"slices"
	"sort"
	"strings"

	"kton.dev/plankton/core"
	"kton.dev/plankton/registry"
	"kton.dev/plankton/vocab"
)

const (
	rdfNsPK    = "https://kton.dev/o/"
	rdfNsAgent = "https://kton.dev/agent/"
	rdfNsNK    = vocab.NS
	rdfNsProv  = "http://www.w3.org/ns/prov#"
	rdfNsRDFS  = "http://www.w3.org/2000/01/rdf-schema#"
)

// Turtle renders the (whole or sel-restricted) lineage to a Turtle string. trustKeys is the
// verifier's trusted key set: a foton is attributed (prov:wasAttributedTo) only to the key that
// actually signed it; a record no trusted key verifies carries its claimed signer as nk:claimedSigner
// (NOT prov:wasAttributedTo), so a relabelled or unverifiable attribution is never presented as
// established identity, and is marked nk:signerVerified false when keys were given. For an index that
// decides trust at query time, see Record and Attribution.
func Turtle(r *registry.Registry, sel string, trustKeys []ed25519.PublicKey) (string, error) {
	var ids []string
	if sel == "" {
		ids = r.FotonIDs()
	} else {
		ids = lineageIDs(r, sel)
		if len(ids) == 0 {
			return "", fmt.Errorf("no foton lineage for %q (not a foton id or output hash in the registry)", sel)
		}
	}

	var b strings.Builder
	for _, p := range []struct{ pfx, ns string }{
		{"pk", rdfNsPK}, {"agent", rdfNsAgent}, {"nk", rdfNsNK}, {"prov", rdfNsProv}, {"rdfs", rdfNsRDFS},
	} {
		fmt.Fprintf(&b, "@prefix %s: <%s> .\n", p.pfx, p.ns)
	}
	b.WriteString("\n# plankton lineage as PROV: a foton is a prov:Activity; inputs are prov:used,\n")
	b.WriteString("# outputs prov:wasGeneratedBy. pk:<hash> nodes join nekton claims about the same hash.\n\n")

	labeled := map[string]bool{}     // entity nodes already given an rdfs:label (from an output)
	var rootInputs []string          // input nodes (ordered, deduped) that may need their own label
	inputPath := map[string]string{} // node -> relative path
	inputSeen := map[string]bool{}

	for _, id := range ids {
		f, ok := r.Foton(id)
		if !ok {
			continue
		}
		act := pkNode(id)
		fmt.Fprintf(&b, "%s a prov:Activity ;\n", act)
		fmt.Fprintf(&b, "    nk:protocolKind %s", rdfLiteral(f.Protocol.Kind))
		if ref := pkNode(f.Protocol.Ref); ref != "" {
			fmt.Fprintf(&b, " ;\n    nk:protocolRef %s", ref)
		}
		// The environment a foton was produced in (an env-spectrum id) is COVERED in its protocol
		// descriptor; emit it as a triple so a consumer/gate binds it FROM THE GRAPH, instead of
		// base64-decoding the DSSE payload out of band (rdf-interop F2). It stays tied to this exact
		// attested foton - the descriptor is part of the signed, id-covered projection.
		if envh, ok := f.Protocol.Descriptor["environment"].(string); ok {
			if en := pkNode(envh); en != "" {
				fmt.Fprintf(&b, " ;\n    nk:environment %s", en)
			}
		}
		// A conditional foton is marked as in the per-record quads (#224): nk:conditional true and
		// one node per condition with its kind and ref.
		if f.Conditional() {
			fmt.Fprintf(&b, " ;\n    nk:conditional true")
			for _, c := range f.Protocol.Conditions {
				fmt.Fprintf(&b, " ;\n    nk:condition [ nk:conditionKind %s", rdfLiteral(c.Kind))
				if c.Ref != "" {
					fmt.Fprintf(&b, " ; nk:conditionRef %s", rdfLiteral(c.Ref))
				}
				b.WriteString(" ]")
			}
		}
		if d := declaredOf(f.Protocol.Descriptor); d != "" {
			fmt.Fprintf(&b, " ;\n    nk:declared %s", rdfLiteral(d))
		}
		if d := descriptorLiteral(f.Protocol.Descriptor); d != "" {
			fmt.Fprintf(&b, " ;\n    nk:protocolDescriptor %s", rdfLiteral(d))
		}
		if env, ok := r.Envelope(id); ok && len(env.Signatures) > 0 {
			// Attribute to the VERIFIED signer (the trusted key that actually signed this foton), never the
			// self-declared keyid. If no trusted key verifies it, do NOT assert prov:wasAttributedTo -
			// carry the claimed signer as unverified so a consumer/gate never reads a forged attribution
			// as established (systemic cold-session finding: the kernel knows, the readers did not ask).
			// A co-signed foton (the same work done again, L0: a reproduction) carries one signature
			// per producer; each trusted one is an attribution of its own (#205).
			//
			// Verification comes first and does not depend on the declared keyids: an empty keyid on the
			// first signature used to suppress every attribution, verified ones included. A key listed
			// twice among the trusted keys is one attribution.
			var verified []string
			for i, ok := range core.VerifiedKeys(env, trustKeys) {
				if ok {
					verified = append(verified, core.KeyIDHex(trustKeys[i]))
				}
			}
			sort.Strings(verified)
			verified = slices.Compact(verified)
			claimed := ""
			for _, sig := range env.Signatures {
				if sig.KeyID != "" {
					claimed = sig.KeyID
					break
				}
			}
			if len(verified) > 0 {
				for _, vk := range verified {
					if a := agentNode(vk); a != "" {
						fmt.Fprintf(&b, " ;\n    prov:wasAttributedTo %s", a)
					}
				}
				fmt.Fprintf(&b, " ;\n    nk:signerVerified true")
			} else {
				// The claimed signer is named only when its keyid can be an IRI segment; the verdict does
				// not depend on that (#210: a non-hex keyid suppressed `false` as well).
				if a := agentNode(claimed); a != "" {
					fmt.Fprintf(&b, " ;\n    nk:claimedSigner %s", a)
				}
				// false only when keys were given and none verified, as nekton writes it (#232): with
				// no keys nobody was asked, and `false` would read as checked and failed.
				if len(trustKeys) > 0 {
					fmt.Fprintf(&b, " ;\n    nk:signerVerified false")
				}
			}
		}
		// prov:used one line per input; remember its path so a lineage-root input still gets a label
		for _, in := range f.Inputs {
			if n := pkNode(in.Hash); n != "" {
				fmt.Fprintf(&b, " ;\n    prov:used %s", n)
				if in.Path != "" && !inputSeen[n] {
					inputSeen[n] = true
					rootInputs = append(rootInputs, n)
					inputPath[n] = in.Path
				}
			}
		}
		b.WriteString(" .\n")
		// each output: an entity generated by this activity, derived from the inputs
		for _, o := range f.Outputs {
			on := pkNode(o.Hash)
			if on == "" {
				continue
			}
			fmt.Fprintf(&b, "%s a prov:Entity ;\n    prov:wasGeneratedBy %s", on, act)
			if o.Path != "" {
				fmt.Fprintf(&b, " ;\n    rdfs:label %s", rdfLiteral(o.Path))
				labeled[on] = true
			}
			for _, in := range f.Inputs {
				if n := pkNode(in.Hash); n != "" {
					fmt.Fprintf(&b, " ;\n    prov:wasDerivedFrom %s", n)
				}
			}
			b.WriteString(" .\n")
		}
		b.WriteString("\n")
	}

	// Inputs that are never an output (lineage roots, e.g. the dataset) get no label from the loop
	// above; declare them as labeled entities too so every node in the graph carries its path.
	var roots []string
	for _, n := range rootInputs {
		if !labeled[n] {
			roots = append(roots, n)
		}
	}
	if len(roots) > 0 {
		b.WriteString("# lineage-root inputs (never produced here): labeled so every node carries a path\n")
		for _, n := range roots {
			fmt.Fprintf(&b, "%s a prov:Entity ;\n    rdfs:label %s .\n", n, rdfLiteral(inputPath[n]))
		}
	}
	return b.String(), nil
}

// lineageIDs resolves sel to the foton ids to emit: sel as a foton id yields that foton plus every
// ancestor (via each output's lineage); sel as an output hash yields the producers of that hash and
// their ancestors. Sorted + deduped for deterministic output.
func lineageIDs(r *registry.Registry, sel string) []string {
	set := map[string]bool{}
	if f, ok := r.Foton(sel); ok {
		set[sel] = true
		for _, o := range f.Outputs {
			for _, id := range r.Lineage(o.Hash) {
				set[id] = true
			}
		}
	} else {
		for _, id := range r.Lineage(sel) {
			set[id] = true
		}
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// pkNode renders a "sha256:<hex>" content hash as the curie pk:<hex>; returns "" for a non-hash.
// pkNode maps a content hash to its `pk:<hex>` prefixed-name node. It VALIDATES the hash through the
// kernel's own NormalizeContentHash first: a digest field is attacker-authored (a self-signed foton can
// carry any string as `subject.digest.sha256`), so an un-validated `"pk:"+rest` interpolated raw into
// Turtle lets a malformed digest like `aa ; prov:wasAttributedTo agent:X` inject forged triples - past
// the verified-signer attribution logic, because it enters through the hash field, not the signer field
// (RDF-injection, round-2 H-b). A non-normalizable digest returns "" and every call site already skips
// an empty node (`if n := pkNode(...); n != ""`), so the injected string never reaches the output.
func pkNode(hash string) string {
	n, ok := core.NormalizeContentHash(hash)
	if !ok {
		return ""
	}
	return "pk:" + strings.TrimPrefix(n, "sha256:")
}

// agentNode renders a signer keyid as the prefixed-name agent:<hex>, the SAME guard pkNode gives a
// content hash. The declared keyid (env.Signatures[0].KeyID) is attacker-authored: a self-signed foton
// can carry any string there, and it is emitted even when signerVerified is false. Interpolated raw into
// Turtle, a crafted keyid like `x .\n forged:triple .\n agent:y` would inject triples through the signer
// field (RDF-injection, round-2 H-b sibling; pkNode already closed the hash field). A keyid is a 16-hex
// prefix of a key digest, so anything outside [0-9a-f] (bounded) returns "" and the call site omits the
// attribution rather than emitting poison.
func agentNode(keyid string) string {
	if keyid == "" || len(keyid) > 64 {
		return ""
	}
	for _, c := range keyid {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return "agent:" + keyid
}

// rdfLiteral renders s as a double-quoted Turtle literal, escaping the Turtle metacharacters.
func rdfLiteral(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r", "\t", "\\t")
	return "\"" + r.Replace(s) + "\""
}
