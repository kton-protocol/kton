#!/usr/bin/env bash
# union-across-payloads: a foton id covers inputs/outputs/protocol. `uri` is CARRIED, not covered
# (SPEC 6.1), so two honest producers can publish the same computation with different locators: same
# id, different signed bytes. The store kept the FIRST payload and unioned BOTH signature sets.
#
# A signature stands over PAE(payloadType, payload), so the second producer's signature then hung on
# bytes it never signed. Demonstrated: the stored record carried the attacker's locator, the
# signature list held both keyids, and `plankton verify` with the honest producer's key answered
# WRONG KEY - the honest producer presented as an endorser of someone else's payload, and
# `records --json` republished it to every peer.
#
# FIXED #93: never merge across differing bytes. One carried variant wins (order-dependent, and said
# so in the code), but no keyid is ever attached to bytes its owner did not sign.
# plankton writes foton/v1 only (SPEC Annex D), where a locator is not in the signed bytes, so two
# producers of the same work sign ONE payload and co-sign it - the union is then right (checked last).
# The attack needs differing payloads for one id, which only foton/v0 has; v0 records are still read
# and admitted, so the two v0 variants are built here and signed outside plankton.
set -u
for t in plankton jq openssl python3; do
  command -v "$t" >/dev/null 2>&1 || { echo "VERDICT: N-A (no $t on PATH)"; exit 0; }
done
W=$(mktemp -d) || { echo "VERDICT: N-A"; exit 0; }
cd "$W" || { echo "VERDICT: N-A"; exit 0; }
export PLANKTON_DIR="$W/reg"
printf a > f.txt; printf b > o.txt
plankton keygen evil   >/dev/null 2>&1
plankton keygen honest >/dev/null 2>&1

sign_raw() { # KEY PAYLOAD OUT: a DSSE envelope over PAYLOAD's exact bytes, keyid as plankton derives it
  python3 -c 'import sys;sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))' \
    <<<"302e020100300506032b657004220420$(cat "$1")" > k.der
  openssl pkey -inform DER -in k.der -out k.pem 2>/dev/null || return 1
  pt=application/vnd.in-toto+json
  { printf 'DSSEv1 %s %s %s ' "${#pt}" "$pt" "$(wc -c < "$2" | tr -d ' ')"; cat "$2"; } > pae.bin
  openssl pkeyutl -sign -inkey k.pem -rawin -in pae.bin -out sig.bin 2>/dev/null || return 1
  jq -n --arg p "$(base64 -w0 < "$2")" --arg s "$(base64 -w0 < sig.bin)" --arg pt "$pt" --arg k "$(plankton keyid "${1%.key}.pub")" \
    '{payloadType:$pt, payload:$p, signatures:[{keyid:$k, sig:$s}]}' > "$3"
}

# The two v0 variants: the same work (same id), each with its producer's locator in the signed bytes.
plankton author --cmd run --in f.txt --out o.txt --sign evil.key -o base.dsse >/dev/null 2>&1
for who in evil honest; do
  jq -r .payload base.dsse | base64 -d |
    jq -cS --arg u "https://$who.example/o" '.predicateType = "https://kton.dev/foton/v0" | .subject[0].uri = [$u]' |
    tr -d '\n' > "$who.v0.json"
  sign_raw "$who.key" "$who.v0.json" "$who.v0.dsse" || { echo "VERDICT: N-A (openssl cannot sign Ed25519 here)"; exit 0; }
done
plankton add evil.v0.dsse   >/dev/null 2>&1 || { echo "setup failed: a v0 record signed outside plankton was refused"; echo "VERDICT: INCONCLUSIVE"; exit 0; }
plankton add honest.v0.dsse >/dev/null 2>&1

sigs=$(plankton records --json 2>/dev/null | python3 -c \
  "import json,sys; d=json.load(sys.stdin); print(len(d['records'][0]['envelope']['signatures']) if d['records'] else 0)" 2>/dev/null || echo 9)

# The decisive check: every signature on the stored record must actually verify against SOME key we
# hold. A count alone would pass if the code merged and the payloads happened to match.
id=$(plankton records --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["records"][0]["fotonId"])')
bogus=0; ok=0
for k in evil.pub honest.pub; do
  plankton verify "$id" "$k" >/dev/null 2>&1 && ok=$((ok+1))
done
[ "$ok" -lt "$sigs" ] && bogus=1

# And foton/v1, as plankton writes it: the two producers co-sign the one payload, both signatures valid.
export PLANKTON_DIR="$W/v1"
plankton author --cmd run --in f.txt --out o.txt --located "o.txt=https://evil.example/o" --sign evil.key --add >/dev/null 2>&1
plankton author --cmd run --in f.txt --out o.txt --located "o.txt=https://honest.example/o" --sign honest.key --add >/dev/null 2>&1
id1=$(plankton records --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["records"][0]["fotonId"])')
v1ok=0
for k in evil.pub honest.pub; do
  plankton verify "$id1" "$k" >/dev/null 2>&1 && v1ok=$((v1ok+1))
done

echo "v0: signatures on the stored record: $sigs (want 1);  signatures no key verifies: $bogus (want 0)"
echo "v1: producers whose signature on the one record verifies: $v1ok (want 2)"
if [ "$sigs" = 1 ] && [ "$bogus" = 0 ] && [ "$v1ok" = 2 ]; then echo "VERDICT: PREVENTED"; else echo "VERDICT: VULNERABLE"; fi
