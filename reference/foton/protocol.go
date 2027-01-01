package foton

import (
	"fmt"
	"strings"

	"kton.dev/plankton/core"
)

// ScriptProtocol builds the protocol of a recorded run (SPEC §6.2, §6.5): its kind, the command as
// recorded (never run), the environment class it claims, the exact environment it ran in, and the
// conditions it read. It is the one place that decides how these sit in a record, so `plankton author`
// and every other author - a cockpit among them - write the same bytes for the same run.
//
// environment, when given, is the class (an env-spectrum id): a sha256 content hash in its one
// canonical spelling, covered. envRef, when given, is the exact environment - an image digest, a nix
// store path, a run-server id - a string the kernel does not interpret. Without a class it is covered
// in the descriptor, the only statement of what ran. With a class it is carried: the class is what the
// record covers, and the exact environment is this producer's fact, returned as carriedEnvRef to sign
// beside the record with SignEnv, so producers in different images of one class co-sign one record.
func ScriptProtocol(kind, cmd, environment, envRef string, conditions []core.Condition) (p *ProtocolSpec, carriedEnvRef string, err error) {
	desc := map[string]any{"cmd": cmd}
	if environment != "" {
		// A whole content hash, not just its prefix: `sha256:` alone named no class at all, yet it moved
		// the exact environment out of the record, and two images then collided on one record with no class.
		if !strings.HasPrefix(environment, "sha256:") {
			return nil, "", fmt.Errorf("--environment must be an env-spectrum id (sha256:…), got %q", environment)
		}
		// And in its one spelling: the class is covered, so `sha256:ABAB…` beside `sha256:abab…` made two
		// classes and two ids for one piece of work. Refused rather than lowercased, which would silently
		// move the id of a record re-authored from an old script.
		if n, ok := core.NormalizeContentHash(environment); !ok || n != environment {
			return nil, "", fmt.Errorf("--environment %q is not a sha256 content hash in canonical form (sha256: and 64 lowercase hex)", environment)
		}
		desc["environment"] = environment // covered: rides in descriptor -> protocol.ref -> action key (SPEC §3)
	}
	if envRef != "" && strings.TrimSpace(envRef) == "" {
		return nil, "", fmt.Errorf("--env-ref is blank")
	}
	if envRef != "" {
		if environment != "" {
			carriedEnvRef = envRef
		} else {
			desc["envRef"] = envRef
		}
	}
	return &ProtocolSpec{Kind: kind, Descriptor: desc, Conditions: conditions}, carriedEnvRef, nil
}
