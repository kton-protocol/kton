#!/usr/bin/env bash
# CI guard for the layered architecture (docs/decisions.md §2, issue #2):
#
#   kton -> {plankton, nekton}      (cockpit conducts both)
#   nekton -> plankton              (commitments about reproducible results)
#   plankton -> (nothing)           (the clean kernel)
#
# and the invariant that THE KERNELS OPEN NO SOCKET: neither may import net/http, bare net, or
# crypto/tls. Reaching an address is a transport and belongs to a cockpit; a hash says WHAT, an
# address says WHERE, and the kernels work from hashes (#104). This is also what keeps them
# WASM-compilable. Fails the build if any edge points the wrong way.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail=0

check() { # <label> <grep-pattern> <dir>
  local label="$1" pat="$2" dir="$3"
  local hits
  hits="$(grep -rn --include='*.go' "$pat" "$dir" || true)"
  if [[ -n "$hits" ]]; then
    echo "FAIL: $label" >&2
    echo "$hits" >&2
    fail=1
  else
    echo "ok: $label"
  fi
}

# Dependency direction - the kernels never depend upward.
check "plankton kernel imports no nekton (direction nekton -> plankton)" 'kton.dev/nekton' "$ROOT/reference"
check "plankton kernel imports no kton (nothing depends on the cockpit)"  'kton.dev/kton'   "$ROOT/reference"
check "nekton kernel imports no kton (nothing depends on the cockpit)"    'kton.dev/kton'   "$ROOT/nekton/reference"

# The kernels open no socket. net/http alone was not enough: bare `net` dials one directly and
# crypto/tls wraps one, so a kernel could have grown a network dependency with this guard green.
# (Match the import path only, not prose comments.)
for mod in reference nekton/reference; do
  for pkg in '"net/http"' '"net"' '"crypto/tls"' '"net/url"'; do
    check "${mod} imports no ${pkg} (the kernels open no socket, and stay WASM-clean)" "$pkg" "$ROOT/$mod"
  done
done

# The cockpit folder (kton/) opens no socket either since #103: the whole repository is checked by
# scripts/check-no-network.sh (#104), which CI runs beside this guard.

# "documents, never executes" - no kernel (or cockpit) may spawn a process. Executors are
# separate programs; plankton/nekton/kton only hash, canonicalize, verify, compare, index, serve.
check 'plankton imports no os/exec (documents, never executes)' '"os/exec"' "$ROOT/reference"
check 'nekton imports no os/exec (documents, never executes)'   '"os/exec"' "$ROOT/nekton/reference"
check 'kton imports no os/exec (conducts, never executes)'      '"os/exec"' "$ROOT/kton/reference"

# Verifying stays dependency-free (#277 K8): only signing reads a key file, and only the keys
# package and the CLIs that sign import it. Every other kernel package - everything a verifier
# uses - has no golang.org/x module among its dependencies. And no kernel package, for any
# target, pulls in golang.org/x/crypto/ssh: the key format is read by keys/openssh.go over
# x/crypto/blowfish alone (MH 23.11. on #277).
for mod in reference nekton/reference; do
  pkgs="$(cd "$ROOT/$mod" && go list ./... | grep -v -e '/keys$' -e '/keys/' -e '/cmd/')"
  xdeps="$(cd "$ROOT/$mod" && go list -deps $pkgs | grep '^golang.org/x/' || true)"
  if [[ -n "$xdeps" ]]; then
    echo "FAIL: ${mod}: a package outside keys and cmd depends on golang.org/x (K8 on #277)" >&2
    echo "$xdeps" >&2
    fail=1
  else
    echo "ok: ${mod}: no package outside keys and cmd depends on golang.org/x (K8)"
  fi
  for target in "" "GOOS=js GOARCH=wasm"; do
    ssh="$(cd "$ROOT/$mod" && env $target go list -deps ./... | grep '^golang.org/x/crypto/ssh' || true)"
    if [[ -n "$ssh" ]]; then
      echo "FAIL: ${mod} ${target:-native}: golang.org/x/crypto/ssh is a dependency" >&2
      echo "$ssh" >&2
      fail=1
    else
      echo "ok: ${mod} ${target:-native}: golang.org/x/crypto/ssh is no dependency"
    fi
  done
done

exit $fail
