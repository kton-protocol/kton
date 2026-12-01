package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kton.dev/nekton/claim"
	"kton.dev/nekton/registry"
)

// #287: `nekton verify --store` names the unreadable lines and reports how many, so the caller
// can exit 5; a whole store reports none.
func TestVerifyStoreNamesUnreadableLines(t *testing.T) {
	dir := t.TempDir()
	r, _ := registry.Open(dir)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	env, _, err := claim.SignWith(claim.Spec{Subject: []claim.SubjectSpec{{URI: "urn:x"}}, Predicate: "https://kton.dev/v/x", By: "b", When: "2026-11-18T00:00:00Z"}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(env); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n, err := storeLinesReport(&out, dir, false); err != nil || n != 0 || !strings.Contains(out.String(), "every line parses") {
		t.Fatalf("whole store: n=%d err=%v out=%q", n, err, out.String())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "objects", "*.nekton.jsonl"))
	fh, err := os.OpenFile(files[0], os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	fh.WriteString(`{"claimId":"sha256:half` + "\n")
	fh.Close()

	out.Reset()
	n, err := storeLinesReport(&out, dir, false)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v, want 1", n, err)
	}
	if s := out.String(); !strings.Contains(s, filepath.Base(files[0])+":") || !strings.Contains(s, `sha256:half`) {
		t.Errorf("the report does not name the file and the line: %q", s)
	}
	out.Reset()
	if n, err := storeLinesReport(&out, dir, true); err != nil || n != 1 {
		t.Fatalf("--json: n=%d err=%v", n, err)
	}
	var j struct {
		Unreadable []registry.UnreadableLine `json:"unreadable"`
	}
	if err := json.Unmarshal(out.Bytes(), &j); err != nil || len(j.Unreadable) != 1 || j.Unreadable[0].Line == 0 {
		t.Errorf("--json: %v %+v", err, j)
	}
}

// kton-review T1 on #297: the command, not only the report, exits 5 on a torn store and 0 on a whole
// one. Removing the exit fails this test.
func TestVerifyStoreExitCode(t *testing.T) {
	dir := t.TempDir()
	r, _ := registry.Open(dir)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	env, _, err := claim.SignWith(claim.Spec{Subject: []claim.SubjectSpec{{URI: "urn:x"}}, Predicate: "https://kton.dev/v/x", By: "b", When: "2026-11-18T00:00:00Z"}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(env); err != nil {
		t.Fatal(err)
	}
	code := -1
	exitStore = func(c int) { code = c }
	defer func() { exitStore = os.Exit }()
	if err := run("verify", []string{"--store", "--registry", dir}); err != nil || code != -1 {
		t.Fatalf("whole store: err=%v, exit=%d; want no exit (0)", err, code)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "objects", "*.nekton.jsonl"))
	fh, err := os.OpenFile(files[0], os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	fh.WriteString("<<<<<<< HEAD\n")
	fh.Close()
	if err := run("verify", []string{"--store", "--registry", dir}); err != nil || code != 5 {
		t.Fatalf("torn store: err=%v, exit=%d; want 5", err, code)
	}
}

// #287 rest: a line that is JSON but no record (here `null`) is named under "refused", with its
// reason, and counts toward exit 5 like an unreadable one.
func TestVerifyStoreNamesRefusedLines(t *testing.T) {
	dir := t.TempDir()
	r, _ := registry.Open(dir)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	env, _, err := claim.SignWith(claim.Spec{Subject: []claim.SubjectSpec{{URI: "urn:x"}}, Predicate: "https://kton.dev/v/x", By: "b", When: "2026-11-18T00:00:00Z"}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(env); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "objects", "*.nekton.jsonl"))
	fh, err := os.OpenFile(files[0], os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	fh.WriteString("null\n")
	fh.Close()

	var out bytes.Buffer
	n, err := storeLinesReport(&out, dir, false)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v, want 1", n, err)
	}
	if s := out.String(); !strings.Contains(s, "refused on open") || !strings.Contains(s, filepath.Base(files[0])+":2") {
		t.Errorf("the report does not name the refused line: %q", s)
	}
	out.Reset()
	if _, err := storeLinesReport(&out, dir, true); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Unreadable []registry.UnreadableLine `json:"unreadable"`
		Refused    []registry.RefusedLine    `json:"refused"`
	}
	if err := json.Unmarshal(out.Bytes(), &j); err != nil || len(j.Unreadable) != 0 || len(j.Refused) != 1 || j.Refused[0].Line != 2 || j.Refused[0].Reason == "" {
		t.Errorf("--json: %v %+v", err, j)
	}
	code := -1
	exitStore = func(c int) { code = c }
	defer func() { exitStore = os.Exit }()
	if err := run("verify", []string{"--store", "--registry", dir}); err != nil || code != 5 {
		t.Fatalf("err=%v, exit=%d; want 5", err, code)
	}
}
