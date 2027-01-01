package core

import (
	"os"
	"strings"
	"testing"
)

// The specification's version is the kton release it belongs to (SPEC §16): its header must name
// core.Version, with "-dev" written as "(in development)". A release that bumps Version without the
// header, or the reverse, fails here.
func TestSpecHeaderFollowsVersion(t *testing.T) {
	b, err := os.ReadFile("../../spec/SPEC.md")
	if err != nil {
		t.Skipf("spec not beside the module: %v", err)
	}
	want := "### Version " + Version
	if v, ok := strings.CutSuffix(Version, "-dev"); ok {
		want = "### Version " + v + " (in development)"
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSuffix(line, "\r") // a Windows checkout has CRLF line ends
		if strings.HasPrefix(line, "### Version ") {
			if line != want {
				t.Fatalf("SPEC.md header %q, want %q (core.Version %s)", line, want, Version)
			}
			return
		}
	}
	t.Fatal("SPEC.md has no \"### Version\" header")
}
