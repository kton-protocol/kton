package nanopub

import (
	"crypto/ed25519"
	"fmt"
	"sort"
	"strings"

	"kton.dev/nekton/claim"
	"kton.dev/nekton/template"
	"kton.dev/plankton/core"
	"kton.dev/plankton/vocab"
)

// Package nanopub renders a signed nekton claim to its INTEROP FACE: a nanopublication (RDF/TriG,
// four named graphs - Head, assertion, provenance, pubinfo). Per docs/nekton-as-nanopub-profile.md
// a nekton statement IS a nanopublication; TriG is a rendering of the same inert claim, not a new
// storage form. The claim stays DSSE-signed on disk; this is the network face for reuse.
//
// The mapping (doc's table): subject-by-hash -> assertion subject (pk:<hash>); predicate -> the
// resolved IRI; the multi-field object bag -> a blank node with one property per field, each field
// key resolved to an IRI via the vocab/aliases; by/when/context -> provenance; the DSSE signature
// + the seedchain (scope/prev/genesis) -> pubinfo.

// defaultPrefixes are the nanopublication + provenance vocab prefixes; merged with (and overridden
// by) whatever the aliases file declares.
var defaultPrefixes = map[string]string{
	"np":    "http://www.nanopub.org/nschema#",
	"npx":   "http://purl.org/nanopub/x/",
	"prov":  "http://www.w3.org/ns/prov#",
	"pav":   "http://purl.org/pav/",
	"dct":   "http://purl.org/dc/terms/",
	"xsd":   "http://www.w3.org/2001/XMLSchema#",
	"rdfs":  "http://www.w3.org/2000/01/rdf-schema#",
	"nk":    vocab.NS,
	"pk":    "https://kton.dev/o/",
	"agent": "https://kton.dev/agent/",
}

type trigCtx struct {
	prefixes  map[string]string // prefix -> IRI namespace
	revExp    []struct{ pfx, ns string }
	fieldNS   string // default namespace for unresolved object-field keys
	al        template.Set
	trustKeys []ed25519.PublicKey // verifier's trusted keys; attribution is derived from these, not the claimed keyid
	// strict is the per-record projection's term rule (#232): a value becomes an IRI only if it is a
	// valid content hash or a valid absolute IRI, else a literal. The nanopublish path keeps the
	// historical rule, because its quads feed the Trusty URI.
	strict bool
}

func newTrigCtx(al template.Set) *trigCtx {
	pfx := map[string]string{}
	for k, v := range defaultPrefixes {
		pfx[k] = v
	}
	for k, v := range al.Prefixes() {
		pfx[k] = v
	}
	c := &trigCtx{prefixes: pfx, fieldNS: pfx["lab"], al: al}
	if c.fieldNS == "" {
		c.fieldNS = vocab.FieldNS
	}
	for k, v := range pfx {
		c.revExp = append(c.revExp, struct{ pfx, ns string }{k, v})
	}
	// Longest namespace first; two prefixes for one namespace are ordered by name, so the choice does not
	// depend on map order and the same claims always project to the same bytes.
	sort.Slice(c.revExp, func(i, j int) bool {
		a, b := c.revExp[i], c.revExp[j]
		if len(a.ns) != len(b.ns) {
			return len(a.ns) > len(b.ns)
		}
		return a.pfx < b.pfx
	})
	return c
}

// iriEsc percent-encodes the characters a Turtle/TriG IRIREF forbids ( <>"{}|^`\ and controls/space,
// per the grammar). WITHOUT this, an attacker-controlled object value like `http://x> . sub:o
// prov:wasAttributedTo <agent/CEO-BOARD` - which reaches the IRI path because it contains "://" - would
// close the <...> early and INJECT triples into the SIGNED assertion graph (the rendering face != the
// signed content; cold-session RDF-injection RED). Escaping keeps the value one inert IRI.
func iriEsc(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ { // iterate BYTES: forbidden chars are all ASCII; UTF-8 tails (>=0x80) pass
		ch := s[i]
		// A '%' that does not start a %XX escape is escaped itself (#210): left alone it made an invalid
		// IRI. This is for values; a SUBJECT with one is refused before it gets here (absoluteIRI), since
		// escaping it could make it another subject's IRI (#268 review T1).
		loneP := ch == '%' && !(i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]))
		if ch <= 0x20 || loneP || strings.IndexByte("<>\"{}|^`\\", ch) >= 0 {
			fmt.Fprintf(&b, "%%%02X", ch)
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// safePNLocal reports whether local is safe to emit UNESCAPED as a prefixed-name local part - a
// conservative PN_LOCAL subset. Anything else falls back to an escaped full IRI, so a crafted value
// can never break out of the term.
func safePNLocal(local string) bool {
	// PN_LOCAL may not start with '-' or '.', nor end with '.'. The character loop below allows both.
	if local == "" || local[0] == '-' || local[0] == '.' || local[len(local)-1] == '.' {
		return false
	}
	for i := 0; i < len(local); i++ {
		c := local[i]
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// curie shortens a full IRI to prefix:local when a known namespace matches; else an ESCAPED <IRI>.
func (c *trigCtx) curie(iri string) string {
	for _, e := range c.revExp {
		if strings.HasPrefix(iri, e.ns) && len(iri) > len(e.ns) {
			local := iri[len(e.ns):]
			// Only emit an unescaped prefixed name for a safe local part; else fall back to an escaped
			// full IRI (a Turtle parser rejects e.g. `nk:lab/value`, and a crafted local must not inject).
			if safePNLocal(local) {
				return e.pfx + ":" + local
			}
			return "<" + iriEsc(iri) + ">"
		}
	}
	return "<" + iriEsc(iri) + ">"
}

// fieldIRI resolves an object-field key (e.g. "outcome") to a term IRI, via the aliases if it is a
// known term/CURIE, else minting it in the default lab namespace.
func (c *trigCtx) fieldIRI(key string) string {
	// The reserved field has a reserved term (#257, review R2): an alias file must not move it, or a
	// replacement is found under one IRI in one registry and another in the next.
	if key == template.ReplacesField {
		return c.curie(c.prefixes["nk"] + "replaces")
	}
	if r := c.al.Resolve(key); strings.Contains(r, "://") {
		return c.curie(r)
	}
	return c.curie(c.fieldNS + key)
}

// hashRef renders a "sha256:<hex>" value as pk:<hex>; a URI as its curie; anything else as a literal.
func (c *trigCtx) hashRef(v string) string {
	if strings.HasPrefix(v, "sha256:") {
		// one content IRI (SPEC §14): the hex in lower case, whatever case the claim carries (#262 O1)
		if n, ok := core.NormalizeContentHash(v); ok {
			v = n
		}
		return c.curie(c.prefixes["pk"] + strings.TrimPrefix(v, "sha256:"))
	}
	if strings.Contains(v, "://") {
		return c.curie(v)
	}
	return quote(v)
}

// subjectRef renders a claim subject. A subject is a Ref (SPEC §3): a content hash or a URI, so any
// absolute IRI stands as one - urn:, tag:, did:, mailto: as well as http(s) - not only a value that
// contains "://". hashRef's rule made `urn:werk:x` a literal in subject position: invalid RDF, which
// the per-record projection refused and a TriG parser rejects. A subject that is neither a content
// hash nor an absolute IRI still comes out as a literal, which Record refuses and Registry skips.
//
// Object field values keep hashRef's rule: they are untyped text, "Note:foo" is an absolute IRI by
// syntax alone, and their form feeds nanopublish's Trusty URI.
func (c *trigCtx) subjectRef(v string) string {
	// The per-record projection takes a subject as an IRI only as written: hashRef would percent-encode
	// "https://x/a b" to the IRI of a different subject, "https://x/a%20b" (kton-review N2 on #314).
	// Such a subject stays a literal, which Record refuses. The published TriG keeps its encoding.
	if c.strict && !strings.HasPrefix(v, "sha256:") && !claim.IRIText(v) {
		return quote(v)
	}
	if r := c.hashRef(v); !strings.HasPrefix(r, `"`) {
		return r
	}
	if absoluteIRI(v) {
		return c.curie(v)
	}
	return quote(v)
}

// quote renders s as a Turtle string literal. Every control character is escaped, not only the ones
// the grammar forbids raw (LF, CR): a raw CR made the whole document unparseable, and one such claim
// broke an export of every claim with it. Escaping changes the text, never the literal's value.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func agentIRI(c *trigCtx, by string) string {
	if strings.Contains(by, "://") {
		return c.curie(by)
	}
	return c.curie(c.prefixes["agent"] + core.HashBytes([]byte(by))[7:19]) // stable slug from `by`
}

// parentRef is a seed's signed parent - "sha256:<hex>" for a parent seed named by hash, or its URI -
// or "" when the seed names none (#239). The hierarchy a seed signs (study > project > programme) is
// then walkable in the graph, not only in the store.
func parentRef(body map[string]any) string {
	p, _ := body["parent"].(map[string]any)
	if h, _ := p["hash"].(string); h != "" {
		return h
	}
	u, _ := p["uri"].(string)
	return u
}

func str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func uriOf(m map[string]any, k string) string {
	if o, ok := m[k].(map[string]any); ok {
		if u, ok := o["uri"].(string); ok {
			return u
		}
	}
	return ""
}

// renderTrig serializes a claim to nanopublication TriG. baseOverride, when non-empty, replaces the
// default (pre-Trusty) base URI - `nekton nanopublish` passes the minted Trusty URI. extraPubinfo, when
// non-empty, is injected into the pubinfo graph (the npx: signature block).
func renderTrig(c *trigCtx, st *claim.Statement, body map[string]any, env core.Envelope, id, creator, baseOverride, extraPubinfo string) string {
	var b strings.Builder
	base := "https://kton.dev/np/" + id + "."
	if baseOverride != "" {
		base = baseOverride
	}
	// prefixes
	keys := make([]string, 0, len(c.prefixes))
	for k := range c.prefixes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "@prefix %s: <%s> .\n", k, c.prefixes[k])
	}
	b.WriteString("# pre-Trusty: this np id stands in for the not-yet-minted Trusty URI (it equals the source\n# claim id here) - do NOT read that coincidence as hash equality; the binding is prov:wasDerivedFrom (spec §14).\n")
	fmt.Fprintf(&b, "@prefix this: <%s> .\n@prefix sub: <%s#> .\n\n", base, base)

	// Head
	b.WriteString("sub:Head {\n  this: a np:Nanopublication ;\n    np:hasAssertion sub:assertion ;\n    np:hasProvenance sub:provenance ;\n    np:hasPublicationInfo sub:pubinfo .\n}\n\n")

	by, when := str(body, "by"), str(body, "when")
	// Attribute to EVERY cryptographically-verified signer (the trusted keys that actually signed this
	// claim), never to the self-declared keyid a relabeler can forge (#210: it was the first one only,
	// where plankton attributes every verified signer since #207). Without a trusted key that verifies
	// it, the attribution is marked UNVERIFIED below (nk:claimedSigner, not prov:wasAttributedTo), so a
	// gate/consumer never reads a forged signer as established. agent is the primary one: the first
	// verified signer, else the first non-empty declared keyid, else the slug of `by` - never a
	// shared agent/ node for a blank keyid (#210).
	agent := agentIRI(c, by)
	verified := verifiedSigners(env, c.trustKeys)
	signerVerified := len(verified) > 0
	if signerVerified {
		agent = c.curie(c.prefixes["agent"] + verified[0])
	} else if kid := declaredSigner(env); kid != "" {
		agent = c.curie(c.prefixes["agent"] + kid)
	}

	// Assertion
	b.WriteString("sub:assertion {\n")
	if st.PredicateType == claim.ScopePredicateType {
		// a seed: the scope comes into being
		scope := str(body, "scope")
		// The scope NAME comes from the signed seed, so it is record data like any object value and
		// goes through curie (an escaped IRI), never straight into <...>: a name containing `>` or a
		// newline closed the IRI and could open graphs of its own in the export (B1, 0.2.2).
		fmt.Fprintf(&b, "  %s a nk:Scope ;\n    rdfs:label %s", c.curie("urn:nekton:scope:"+scope), quote(scope))
		if pr := parentRef(body); pr != "" {
			// a parent is a Ref like a subject: a urn: parent is an IRI too (kton-review N2)
			fmt.Fprintf(&b, " ;\n    nk:parent %s", c.subjectRef(pr))
		}
		b.WriteString(" .\n")
	} else {
		// Every subject the claim was signed with gets its own triple (same predicate, same object):
		// asserting only the first said less than the signature (#253).
		subjs := []string{"<urn:nekton:claim>"}
		if len(st.Subject) > 0 {
			subjs = subjs[:0]
			for _, s := range st.Subject {
				subjs = append(subjs, c.subjectRef(s.Key()))
			}
		}
		// Expand a raw CURIE predicate (e.g. a bare `nekton claim` stored "gxp:reviewed") to its full
		// IRI first, so curie() re-renders it as a DECLARED prefixed name (or the full IRI) - not a bare
		// <gxp:reviewed>, which a prefixed SPARQL query silently never matches.
		pred := c.curie(c.expand(uriOf(body, "predicate")))
		for _, subj := range subjs {
			fmt.Fprintf(&b, "  %s %s sub:o .\n", subj, pred)
		}
		// object field bag -> properties of sub:o; structured values unfold into named nodes (value.go)
		var lines []string
		var nestedLines []string
		if obj, ok := body["object"].(map[string]any); ok {
			var nested []string // properties of nested nodes, each its own statement after sub:o's
			for _, p := range unfold("o", obj) {
				val := ""
				if p.child != "" {
					val = nodeTerm(p.child)
				} else {
					val = c.hashRef(p.scalar)
				}
				if p.node == "o" {
					lines = append(lines, fmt.Sprintf("    %s %s", c.fieldIRI(p.field), val))
				} else {
					nested = append(nested, fmt.Sprintf("  %s %s %s .", nodeTerm(p.node), c.fieldIRI(p.field), val))
				}
			}
			nestedLines = nested
		}
		if ev, ok := body["evidence"].([]any); ok {
			for _, e := range ev {
				if em, ok := e.(map[string]any); ok {
					if h, ok := em["hash"].(string); ok {
						lines = append(lines, fmt.Sprintf("    nk:evidence %s", c.hashRef(h)))
					}
				}
			}
		}
		if len(lines) > 0 {
			fmt.Fprintf(&b, "  sub:o\n%s .\n", strings.Join(lines, " ;\n"))
		}
		for _, l := range nestedLines {
			fmt.Fprintln(&b, l)
		}
	}
	b.WriteString("}\n\n")

	// Provenance
	b.WriteString("sub:provenance {\n  sub:assertion")
	if signerVerified {
		for _, kid := range verified {
			fmt.Fprintf(&b, "\n    prov:wasAttributedTo %s ;", c.curie(c.prefixes["agent"]+kid))
		}
		fmt.Fprint(&b, "\n    nk:signerVerified true")
	} else {
		// no trusted key verified this signature: carry the CLAIMED signer, but do not assert it as
		// established attribution (a consumer/gate that trusts prov:wasAttributedTo must not see it here).
		fmt.Fprintf(&b, "\n    nk:claimedSigner %s", agent)
		// NO nk:signerVerified false when nobody was ASKED. `false` conflates "a trusted key was
		// supplied and did not verify" with "no trusted key was supplied", and this goes into
		// published, permanent RDF. Absence is the honest form: the attribution is already downgraded
		// to nk:claimedSigner, which is the part a gate reads. Asserting a verdict nobody established
		// is what SPEC §8.1's read-path boundary forbids.
		//
		// The predicate keeps its meaning where it IS asserted, so no published graph is reinterpreted.
		if len(c.trustKeys) > 0 {
			fmt.Fprint(&b, " ;\n    nk:signerVerified false")
		}
	}
	if when != "" {
		fmt.Fprintf(&b, " ;\n    prov:generatedAtTime %s^^xsd:dateTime", quote(when))
	}
	if ctx := uriOf(body, "context"); ctx != "" {
		fmt.Fprintf(&b, " ;\n    dct:subject %s", c.curie(ctx))
	}
	b.WriteString(" .\n")
	if ev, ok := body["evidence"].([]any); ok {
		for _, e := range ev {
			if em, ok := e.(map[string]any); ok {
				h, _ := em["hash"].(string)
				mt, _ := em["mediaType"].(string)
				if h != "" && mt != "" {
					fmt.Fprintf(&b, "  %s dct:format %s .\n", c.hashRef(h), quote(mt))
				}
			}
		}
	}
	b.WriteString("}\n\n")

	// Publication info (incl. the seedchain profile + the DSSE signature). prov:wasDerivedFrom is
	// always present, so it anchors the property list; createdBy/creator are added ONLY when we actually
	// know the publisher - an explicit creator IRI, or a CRYPTOGRAPHICALLY-VERIFIED signer. An unverified
	// (e.g. relabelled) signer must NOT be stamped as pav:createdBy/dct:creator: that reads as an
	// established publisher identity, the same forgeable-attribution hole verified-attribution closed in
	// the provenance graph (the claimed signer is still carried, unverified, as nk:claimedSigner above).
	b.WriteString("sub:pubinfo {\n  this:")
	// Explicit back-reference to the source nekton claim, by content hash. `this:` currently encodes the
	// claim id in its base URI, but a network-verifiable nanopub replaces `this:` with a Trusty URI
	// (hash of the normalized RDF), which would drop that implicit link. Stating it explicitly keeps the
	// durable projection bound to the authoritative claim it is a projection of - the provenance join
	// between the ephemeral (DSSE/Sigstore) and permanent (RSA nanopub) records.
	fmt.Fprintf(&b, "\n    prov:wasDerivedFrom %s", c.hashRef("sha256:"+id))
	if creator != "" {
		cb := c.curie(creator)
		fmt.Fprintf(&b, " ;\n    pav:createdBy %s ;\n    dct:creator %s", cb, cb)
	} else if signerVerified {
		fmt.Fprintf(&b, " ;\n    pav:createdBy %s ;\n    dct:creator %s", agent, agent)
	}
	if when != "" {
		fmt.Fprintf(&b, " ;\n    dct:created %s^^xsd:dateTime", quote(when))
	}
	if g, _ := body["genesis"].(bool); g {
		fmt.Fprintf(&b, " ;\n    nk:genesis true ;\n    nk:scope %s", c.hashRef("sha256:"+id))
	} else {
		if sc := str(body, "scope"); sc != "" {
			fmt.Fprintf(&b, " ;\n    nk:scope %s", c.hashRef(sc))
		}
		if pv := str(body, "prev"); pv != "" {
			fmt.Fprintf(&b, " ;\n    nk:prev %s", c.hashRef(pv))
		}
	}
	fmt.Fprintf(&b, " ;\n    rdfs:label %s .\n", quote(by))
	fmt.Fprintf(&b, "  %s rdfs:label %s .\n", agent, quote(by))
	if len(env.Signatures) > 0 {
		// The authoritative signature is DSSE/Ed25519 over the in-toto Statement (verify via
		// `nekton verify`), NOT a nanopublication-native RSA signature over the normalized RDF.
		// So we carry it as nekton provenance - NOT as npx:hasSignature, which would falsely assert
		// a nanopub-verifiable signature (wrong algorithm AND wrong signed bytes). Identity here is
		// the content address (this:). A network-verifiable nanopub must RE-SIGN over the canonical
		// RDF at this export edge (RSA, per the npx convention); that step is deferred.
		fmt.Fprintf(&b, "  this:\n    nk:signedAs \"in-toto/DSSE\" ;\n    nk:signatureAlgorithm \"ed25519\" ;\n    nk:keyid %s ;\n    nk:dsseSignature %s .\n",
			quote(env.Signatures[0].KeyID), quote(env.Signatures[0].Sig))
	}
	if extraPubinfo != "" {
		b.WriteString(extraPubinfo)
	}
	b.WriteString("}\n")
	return b.String()
}

// nodeTerm renders an object-node path ("o", "o.value") under the nanopublication's sub: prefix.
// Every segment is a plain name or a digest (segment), so the path is always a safe local name.
func nodeTerm(path string) string {
	return "sub:" + path // segments are plain names or digests (value.go: segment)
}

// verifiedSigners returns the keyids of every trusted key that verifies a signature of env, sorted
// and without repeats (#210), through the one verification path plankton uses too (#264).
func verifiedSigners(env core.Envelope, keys []ed25519.PublicKey) []string {
	seen := map[string]bool{}
	var out []string
	for i, ok := range core.VerifiedKeys(env, keys) {
		if kid := core.KeyIDHex(keys[i]); ok && !seen[kid] {
			seen[kid] = true
			out = append(out, kid)
		}
	}
	sort.Strings(out)
	return out
}

// declaredSigner is the first non-empty keyid the envelope declares (unverified), or "".
func declaredSigner(env core.Envelope) string {
	for _, s := range env.Signatures {
		if s.KeyID != "" {
			return s.KeyID
		}
	}
	return ""
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
