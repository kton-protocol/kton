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
#      dependency that dials out is a decision visible in a diff, not a side effect.
# The standard library is not checked transitively: crypto/x509 imports net for IP addresses in
# certificates, which opens nothing.
#
#   scripts/check-no-network.sh              check this repository
#   scripts/check-no-network.sh --self-test  show the check fails on a planted import and passes on
#                                            this tree (CI runs both)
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
  deps="$(cd "$ROOT/$mod" && GOWORK=off GOFLAGS=-mod=mod go list -deps -test \
    -f '{{if not .Standard}}{{.ImportPath}} {{join .Imports " "}}{{end}}' ./... 2>/dev/null \
    | grep -E " (net|net/[a-z/]+|crypto/tls)( |$)" | awk '{print $1}' | grep -v '^kton\.dev/' | sort -u || true)"
  for pkg in $deps; do
    if grep -qF "$mod|$pkg|" <<< "$ON_RECORD"; then
      echo "ok: $mod builds with $pkg, which imports a network package; on record: $(grep -F "$mod|$pkg|" <<< "$ON_RECORD" | cut -d'|' -f3)"
    else
      echo "FAIL: $mod builds with $pkg, which imports a network package and is not on record in $0" >&2
      fail=1
    fi
  done
done
if [[ "$fail" == 0 ]]; then
  echo "ok: the protocol repository opens no socket"
fi
exit "$fail"
