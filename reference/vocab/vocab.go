// Package vocab names the RDF terms the kton kernel itself emits under https://kton.dev/v/ (the nk:
// prefix), so an application that reads the kernel's projections can refer to them by name instead of
// minting the same IRIs again.
//
// The list is exactly what the kernel's renderings write - plankton's foton projection
// (kton.dev/plankton/rdf), nekton's claim projection (its nanopub package) and nekton's root
// registration - plus Position, which no rendering writes but which names the chain position nekton's
// registry computes (a seed is at 0, a claim one past its prev). A test in each kernel renders every
// term from its fixtures and refuses one that is not here.
//
// Terms an application mints for its own rules stay the application's (SPEC §7.1): the kernel treats
// every claim predicate as an opaque IRI, and only the terms below have a kernel rule behind them -
// except the scope conventions (ScopeTerms), which are names only.
// What a term means is in spec/vocabulary.md §2.
package vocab

// NS is the kton-native term namespace, the nk: prefix of every kernel projection.
const NS = "https://kton.dev/v/"

// FieldNS is where nekton's projection puts an object-field key no alias file resolves (nk:lab/...).
// It is a namespace for application fields, not a kernel term.
const FieldNS = NS + "lab/"

// A foton (plankton): its protocol, environment class and conditions.
const (
	ProtocolKind       = NS + "protocolKind"
	ProtocolRef        = NS + "protocolRef"
	ProtocolDescriptor = NS + "protocolDescriptor"
	Environment        = NS + "environment"
	Declared           = NS + "declared"
	Conditional        = NS + "conditional"
	Condition          = NS + "condition"
	ConditionKind      = NS + "conditionKind"
	ConditionRef       = NS + "conditionRef"
)

// Attribution (both kernels): a trusted key verified the signature, or only the claimed signer.
const (
	SignerVerified = NS + "signerVerified"
	ClaimedSigner  = NS + "claimedSigner"
)

// A claim (nekton): the scope grammar, evidence, the reserved replaces field and the DSSE signature.
const (
	ScopeClass         = NS + "Scope" // the class of a seed's scope node
	Scope              = NS + "scope" // the scope (seed id) a claim belongs to
	Parent             = NS + "parent"
	Genesis            = NS + "genesis"
	Prev               = NS + "prev"
	Evidence           = NS + "evidence"
	Replaces           = NS + "replaces"
	Registers          = NS + "registers"
	SignedAs           = NS + "signedAs"
	SignatureAlgorithm = NS + "signatureAlgorithm"
	KeyID              = NS + "keyid"
	DSSESignature      = NS + "dsseSignature"
)

// Position is a claim's place in its scope's chain: the seed is 0, a claim one past its prev, forks
// share a position. No rendering writes it; it is named here so an index that stores the position
// does not mint its own term for a kernel fact.
const Position = NS + "position"

// Scope conventions: a seal, a close and a reopen, each a claim chained into the parent scope with a
// scope's seed as its subject and that scope's head as its object, written {"hash": <head claim id>}.
// The kernel has no rule for them (Clause 7.4 leaves sealing rules to readers) and no rendering writes
// them: they are named here so applications that seal, close or reopen scopes use one set of names.
// Which seal or close counts is the reader's rule. See spec/vocabulary.md §2.
const (
	SealedAt   = NS + "sealedAt"
	ClosedAt   = NS + "closedAt"
	ReopenedAt = NS + "reopenedAt"
)

// FotonTerms returns the terms of plankton's foton projection, in a fixed order.
func FotonTerms() []string {
	return []string{
		ProtocolKind, ProtocolRef, ProtocolDescriptor, Environment, Declared,
		Conditional, Condition, ConditionKind, ConditionRef,
	}
}

// AttributionTerms returns the attribution terms both projections write.
func AttributionTerms() []string { return []string{SignerVerified, ClaimedSigner} }

// ClaimTerms returns the terms of nekton's claim projection and root registration, in a fixed order.
func ClaimTerms() []string {
	return []string{
		ScopeClass, Scope, Parent, Genesis, Prev, Evidence, Replaces, Registers,
		SignedAs, SignatureAlgorithm, KeyID, DSSESignature,
	}
}

// Convention predicates for reproduction and qualification (SPEC §9, §10, vocabulary.md §2). Like the
// scope terms they are readers' conventions, not kernel rules: the kernel carries such a claim and
// checks nothing in it. Exported so applications use the one name instead of minting their own.
const (
	Reproduces  = NS + "reproduces"
	QualifiesAs = NS + "qualifies-as"
)

// ConventionTerms returns the reproduction and qualification predicates. They are not in Terms():
// the kernel never writes them.
func ConventionTerms() []string { return []string{Reproduces, QualifiesAs} }

// ScopeTerms returns the scope convention terms, in a fixed order. They are not in Terms, which
// lists what the kernel's renderings write.
func ScopeTerms() []string { return []string{SealedAt, ClosedAt, ReopenedAt} }

// Terms returns every exported term: the foton, attribution and claim terms, then Position. Each call
// returns a new slice.
func Terms() []string {
	t := FotonTerms()
	t = append(t, AttributionTerms()...)
	t = append(t, ClaimTerms()...)
	return append(t, Position)
}
