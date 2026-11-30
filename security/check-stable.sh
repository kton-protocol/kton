#!/usr/bin/env bash
# security/check-stable.sh - is a PoC whose precondition is randomised stable?
#
# self-check.sh runs every PoC against stub binaries; it cannot see a PoC that FLAKES against the
# real ones. cursor-shift did (kton-review 30.11.): it ground 60 scope ids below one random scope
# id and missed in about 1 run in 61, which the gate rightly read as INCONCLUSIVE - and a flaky
# gate costs the attention a real regression needs. This runs each listed PoC N times against the
# binaries on PATH and fails if any run gives a verdict other than PREVENTED.
#
#   bash security/check-stable.sh [runs]      (default 100; about 0.6 s a run for cursor-shift)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RUNS="${1:-100}"
# PoCs that draw random ids or keys while building their precondition.
RANDOMISED="cursor-shift"
fail=0
for a in $RANDOMISED; do
  declare -A seen=()
  for i in $(seq 1 "$RUNS"); do
    v=$(bash "$HERE/attacks/$a.sh" 2>/dev/null | grep -oE 'VERDICT: [A-Z-]+' | tail -1 | sed 's/^VERDICT: //')
    seen[${v:-NO-VERDICT}]=$(( ${seen[${v:-NO-VERDICT}]:-0} + 1 ))
  done
  summary=""; for k in "${!seen[@]}"; do summary+="$k=${seen[$k]} "; done
  if [ "${seen[PREVENTED]:-0}" -eq "$RUNS" ]; then
    echo "ok: $a PREVENTED in all $RUNS runs"
  else
    echo "FAIL: $a is not stable over $RUNS runs: $summary" >&2
    fail=1
  fi
  unset seen
done
exit $fail
