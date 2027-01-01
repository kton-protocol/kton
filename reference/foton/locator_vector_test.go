package foton_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kton.dev/plankton/foton"
)

var updateVectors = flag.Bool("update", false, "rewrite the conformance vectors in ../testdata from the code")

// TestLocatorStatementVector pins the exact canonical bytes of a kton-locator/v1 statement with a uri
// and an id (SPEC §6.1, §8.1; #220), so that another implementation can check its own locator
// statements byte for byte: one subject with both, one with an id only, ordered by path, each
// `{name, digest, uri?, id?}`, predicate.foton naming the record.
func TestLocatorStatementVector(t *testing.T) {
	got, err := foton.LocatorStatement("sha256:"+strings.Repeat("1", 64), []foton.FileSpec{
		{Path: "out/table.csv", Hash: "sha256:" + strings.Repeat("3", 64), ID: "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"},
		{Path: "out/data.csv", Hash: "sha256:" + strings.Repeat("2", 64),
			URI: []string{"https://example.org/data.csv"}, ID: "doi:10.5281/zenodo.1234567"},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "testdata", "locator-v1-id.statement.json")
	if *updateVectors {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./foton -run TestLocatorStatementVector -update once to write it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the locator statement is not the vector's bytes:\n got  %s\n want %s", got, want)
	}
}
