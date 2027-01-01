package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A second producer authors a run the registry holds, with its own key and --add. The message must
// say whether THIS run added the signature: the first time it did, a repeated time it did not.
func TestAuthorAddSaysWhoseSignatureIsNew(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "b.txt"), filepath.Join(dir, "c.txt")
	for p, b := range map[string]string{in: "b", out: "c"} {
		if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, seed := range map[string]string{"a": "7a", "b": "7b"} {
		if err := keygen([]string{filepath.Join(dir, name), "--seed", strings.Repeat(seed, 32)}); err != nil {
			t.Fatal(err)
		}
	}
	const indexed, added, carries = "indexed foton", "your signature was added to it", "it already carries your signature"
	for i, c := range []struct{ key, want string }{
		{"a", indexed}, {"b", added}, {"b", carries}, {"a", carries},
	} {
		got := captureStdout(t, func() {
			if err := run("author", []string{"--cmd", "cp b.txt c.txt", "--in", "b.txt=" + in, "--out", "c.txt=" + out,
				"--sign", filepath.Join(dir, c.key+".key"), "--registry", filepath.Join(dir, "reg"), "--add"}); err != nil {
				t.Errorf("run %d: %v", i, err)
			}
		})
		for _, m := range []string{indexed, added, carries} {
			if strings.Contains(got, m) != (m == c.want) {
				t.Errorf("run %d, key %s: want only %q, got:\n%s", i, c.key, c.want, got)
				break
			}
		}
	}
}
