package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plankton author --identified (#220): an id travels as locator material beside a foton/v1 record.
// Each refusal is checked by its message, next to the run that is accepted, so that a refusal
// cannot pass by failing for some other reason.
func TestAuthorIdentifiedRefusals(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "b.txt"), filepath.Join(dir, "c.txt")
	for p, b := range map[string]string{in: "b", out: "c"} {
		if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := keygen([]string{filepath.Join(dir, "k"), "--seed", strings.Repeat("7e", 32)}); err != nil {
		t.Fatal(err)
	}
	n := 0
	author := func(extra ...string) error {
		n++
		args := append([]string{"--cmd", "cp b.txt c.txt", "--in", "b.txt=" + in, "--out", "c.txt=" + out,
			"--sign", filepath.Join(dir, "k.key"), "--registry", filepath.Join(dir, "reg"+string(rune('a'+n)))}, extra...)
		return run("author", args)
	}
	if err := author("--add", "--identified", "c.txt=doi:10.1234/x"); err != nil {
		t.Fatalf("precondition: an id is accepted (plankton writes foton/v1), got %v", err)
	}
	if err := author("--statement", "v1", "--add", "--identified", "c.txt=doi:10.1234/x"); err != nil {
		t.Fatalf("precondition: --statement v1 with an id is accepted, got %v", err)
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"on foton/v0":       {[]string{"--statement", "v0", "--add", "--identified", "c.txt=doi:10.1234/x"}, "never written"},
		"without --add":     {[]string{"--identified", "c.txt=doi:10.1234/x"}, "add --add"},
		"an unmatched path": {[]string{"--statement", "v1", "--add", "--identified", "d.txt=doi:10.1234/x"}, "names no --in or --out path"},
		"a malformed id":    {[]string{"--statement", "v1", "--add", "--identified", "c.txt=not an id"}, "is not <scheme>:<value>"},
		"two ids on a path": {[]string{"--statement", "v1", "--add", "--identified", "c.txt=doi:10.1234/x", "--identified", "c.txt=doi:10.1234/y"}, "a file has one identity"},
	} {
		err := author(c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want a refusal containing %q, got %v", name, c.want, err)
		}
	}
}
