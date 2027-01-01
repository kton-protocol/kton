#!/usr/bin/env bash
# The protocol repository opens no socket (#104). A hash says WHAT, an address says WHERE, and
# everything here works from hashes: reaching an address (anchoring in a transparency log,
# dereferencing a locator, mirroring a peer over a network) is a cockpit's job and lives in
# kton-cockpit (#103).
#
# Fails if
#   1. any Go file in this repository, tests included, imports net, net/<anything> or crypto/tls;
#   2. any package outside the standard library that a module here builds with (tests included)
#      imports one of them, unless it is on record below with the reason it is harmless - so a new
#      dependency that dials out is a decision visible in a diff, not a side effect. A module whose
#      packages cannot be listed fails too: what is not checked never passes;
#   3. any Go file opens a socket through syscall or golang.org/x/sys/unix directly (Socket, Connect,
#      Bind, Listen), which no import of net would show.
# The standard library is not checked transitively: crypto/x509 imports net for IP addresses in
# certificates, which opens nothing.
#
#   scripts/check-no-network.sh              check this repository
#   scripts/check-no-network.sh --self-test  show the check fails on a planted import, a planted raw
#                                            socket and a module it cannot list, and passes on this
#                                            tree (CI runs all four)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SELF="$ROOT/scripts/$(basename "$0")"
NET='"(net|net/[a-z/]+|crypto/tls)"'

# module|package|why: third-party packages that import a network package and are accepted
ON_RECORD='reference/keys/oracle|golang.org/x/crypto/ssh|test oracle for the OpenSSH key format (scripts/check-openssh-interop.sh); parses keys, dials nothing; not shipped'

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  cp -r "$ROOT/reference" "$ROOT/nekton" "$ROOT/kton" "$ROOT/scripts" "$tmp/"
  cat > "$tmp/reference/core/zz_planted.go" <<'EOF'
package core

import _ "net/http"
EOF
  if bash "$tmp/scripts/$(basename "$0")" > "$tmp/out.txt" 2>&1; then
    echo "FAIL: self-test: a planted net/http import in reference/core passed the check" >&2
    exit 1
  fi
  grep -q 'zz_planted.go' "$tmp/out.txt"
  echo "ok: self-test: a planted net/http import fails the check, and the failure names the file"
  rm "$tmp/reference/core/zz_planted.go"
  cat > "$tmp/reference/core/zz_socket.go" <<'EOF'
package core

import "syscall"

var _, _ = syscall.Socket(0, 0, 0)
EOF
  if bash "$tmp/scripts/$(basename "$0")" > "$tmp/out.txt" 2>&1; then
    echo "FAIL: self-test: a planted syscall.Socket in reference/core passed the check" >&2
    exit 1
  fi
  grep -q 'zz_socket.go' "$tmp/out.txt"
  echo "ok: self-test: a planted syscall.Socket fails the check, and the failure names the file"
  rm "$tmp/reference/core/zz_socket.go"
  printf 'module broken\n\ngo 1.22\n\nrequire example.invalid/nothing v0.0.0\n' > "$tmp/reference/keys/oracle/go.mod"
  if GOPROXY=off GOFLAGS=-mod=mod bash "$tmp/scripts/$(basename "$0")" > "$tmp/out.txt" 2>&1; then
    echo "FAIL: self-test: a module whose packages cannot be listed passed the check" >&2
    exit 1
  fi
  grep -q 'FAIL: reference/keys/oracle: go list could not list' "$tmp/out.txt"
  echo "ok: self-test: a module it cannot list fails the check, never a silent pass"
  bash "$SELF"
  echo "ok: self-test: this tree passes"
  exit 0
fi

fail=0

# 1. this repository's own files
hits="$(cd "$ROOT" && grep -rnE --include='*.go' "^[[:space:]]*(import[[:space:]]+)?([A-Za-z_.]+[[:space:]]+)?$NET" . || true)"
if [[ -n "$hits" ]]; then
  echo "FAIL: a Go file in this repository imports a network package (#104)" >&2
  echo "$hits" >&2
  fail=1
else
  echo "ok: no Go file in this repository imports net, net/* or crypto/tls"
fi

# 2. the packages each module builds with, outside the standard library
for mod in $(cd "$ROOT" && find . -name go.mod -not -path '*/testdata/*' | sed 's|^\./||; s|/go.mod$||' | sort); do
  # a module whose packages cannot be listed is not checked, so it fails: never a silent pass
  if ! listed="$(cd "$ROOT/$mod" && GOWORK=off GOFLAGS=-mod=mod go list -deps -test \
    -f '{{if not .Standard}}{{.ImportPath}} {{join .Imports " "}}{{end}}' ./... 2>&1)"; then
    echo "FAIL: $mod: go list could not list the packages it builds with, so they are not checked:" >&2
    echo "$listed" | head -5 >&2
    fail=1
    continue
  fi
  deps="$(grep -E " (net|net/[a-z/]+|crypto/tls)( |$)" <<< "$listed" | awk '{print $1}' | grep -v '^kton\.dev/' | sort -u || true)"
  for pkg in $deps; do
    if grep -qF "$mod|$pkg|" <<< "$ON_RECORD"; then
      echo "ok: $mod builds with $pkg, which imports a network package; on record: $(grep -F "$mod|$pkg|" <<< "$ON_RECORD" | cut -d'|' -f3)"
    else
      echo "FAIL: $mod builds with $pkg, which imports a network package and is not on record in $0" >&2
      fail=1
    fi
  done
done
# 3. a raw socket, which no import of net would show
raw="$(cd "$ROOT" && grep -rnE --include='*.go' '\b(syscall|unix)\.(Socket|Connect|Bind|Listen)\(' . || true)"
if [[ -n "$raw" ]]; then
  echo "FAIL: a Go file opens a socket through syscall or x/sys/unix (#104)" >&2
  echo "$raw" >&2
  fail=1
else
  echo "ok: no Go file opens a socket through syscall or x/sys/unix"
fi
if [[ "$fail" == 0 ]]; then
  echo "ok: the protocol repository opens no socket"
fi
exit "$fail"
