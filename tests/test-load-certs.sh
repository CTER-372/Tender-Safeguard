#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
assert_eq() { [[ "$2" == "$3" ]] || fail "$1: expected $2, got $3"; }

OUT="$TMP/out"
"$ROOT/scripts/load-certs.sh" "$ROOT/pki" "$OUT" > "$TMP/load.log"
assert_eq 'embedded certificate count' 2 "$(grep -c 'BEGIN CERTIFICATE' "$OUT/trusted.pem")"
assert_eq 'root fingerprint' '39c4a2fb3fadcf49742fbdafcc7780b236bb78ad28ce226a5efc9c0fd9131f8c' \
	"$(openssl x509 -in "$OUT/pki/CTER_Root_CA.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
assert_eq 'CA fingerprint' '65b7872aef8f449ad624370641069cd1a0c943251e21cbbb44f412ad062f7352' \
	"$(openssl x509 -in "$OUT/pki/CTER_Code_Signing_CA.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
# shellcheck disable=SC1091
. "$OUT/signing.env"
assert_eq 'private-key signing availability' 0 "$SIGNING_AVAILABLE"
assert_eq 'IMA leaf availability' 0 "$IMA_X509_AVAILABLE"
[[ ! -e "$OUT/ima-x509.der" ]] || fail 'IMA leaf was emitted without a userspace leaf'
if grep -Rqs 'PRIVATE KEY' "$OUT"; then
	fail 'private key material was copied into the output'
fi
openssl verify -CAfile "$OUT/pki/CTER_Root_CA.pem" \
	"$OUT/pki/CTER_Code_Signing_CA.pem" >/dev/null || fail 'loaded CA chain does not verify'

mkdir "$TMP/wrong-root"
openssl req -new -newkey rsa:3072 -nodes -x509 -days 2 -sha256 \
	-subj '/C=CN/O=CTER/OU=CTER Trust/CN=CTER_Root_CA' \
	-keyout "$TMP/wrong-root/key.pem" -out "$TMP/wrong-root/CTER_Root_CA.pem" >/dev/null 2>&1
cp "$ROOT/pki/CTER_Code_Signing_CA.pem" "$TMP/wrong-root/"
if "$ROOT/scripts/load-certs.sh" "$TMP/wrong-root" "$TMP/rejected" >"$TMP/wrong.log" 2>&1; then
	fail 'a root with the wrong hardcoded fingerprint was accepted'
fi
grep -qi 'fingerprint' "$TMP/wrong.log" || fail 'wrong-root rejection does not identify the fingerprint check'

printf 'PASS: certificate loading, trust-anchor count and fingerprint rejection\n'
