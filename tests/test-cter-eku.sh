#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

cc -std=c11 -Wall -Wextra -Werror -I"$ROOT/kernel/cter" \
	"$ROOT/tests/cter-eku-test.c" "$ROOT/kernel/cter/cter_eku.c" -o "$TMP/cter-eku-test"
"$TMP/cter-eku-test" || fail 'label/domain policy assertions'

make_cert() {
	local name=$1 eku=$2 extra=${3:-}
	cat > "$TMP/$name.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = Arbitrary name must not decide a label
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = $eku
$extra
EOF
	openssl req -new -newkey rsa:3072 -nodes -x509 -days 2 -sha256 \
		-config "$TMP/$name.cnf" -keyout "$TMP/$name.key" \
		-out "$TMP/$name.pem" >/dev/null 2>&1
	openssl x509 -in "$TMP/$name.pem" -outform DER -out "$TMP/$name.der"
}

check() {
	local name=$1 expected=$2
	local actual
	actual="$("$TMP/cter-eku-test" "$TMP/$name.der")"
	[[ "$actual" == *"$expected"* ]] || fail "$name: expected '$expected', got '$actual'"
}

make_cert ring1 '2.25.224968978279401677147721240358714425184.3'
make_cert ring2 '2.25.224968978279401677147721240358714425184.4'
make_cert admitted_ring1 '2.25.224968978279401677147721240358714425184.2,2.25.224968978279401677147721240358714425184.3'
make_cert no_label 'codeSigning'
make_cert userspace '2.25.224968978279401677147721240358714425184.1'
make_cert dual_domain '2.25.224968978279401677147721240358714425184.3,2.25.224968978279401677147721240358714425184.4'
make_cert three_labels '2.25.224968978279401677147721240358714425184.1,2.25.224968978279401677147721240358714425184.2,2.25.224968978279401677147721240358714425184.5'
make_cert duplicate_label '2.25.224968978279401677147721240358714425184.3,2.25.224968978279401677147721240358714425184.3'
make_cert out_of_range '2.25.224968978279401677147721240358714425184.7'
make_cert short_arc '2.25.224968978279401677147721240358714425184'
make_cert long_arc '2.25.224968978279401677147721240358714425184.128'
make_cert unknown_critical 'codeSigning' '1.2.3.4 = critical,DER:05:00'

check ring1 'rc=0 mask=0x04 count=1'
check ring2 'rc=0 mask=0x08 count=1'
check admitted_ring1 'rc=0 mask=0x06 count=2'
check no_label 'rc=0 mask=0x00 count=0'
check userspace 'rc=0 mask=0x01 count=1'
for name in dual_domain three_labels duplicate_label out_of_range short_arc long_arc; do
	check "$name" 'rc=12'
done
check unknown_critical 'rc=2'

openssl x509 -in "$ROOT/pki/CTER_Root_CA.pem" -outform DER -out "$TMP/root.der"
openssl x509 -in "$ROOT/pki/CTER_Code_Signing_CA.pem" -outform DER -out "$TMP/ca.der"
check root 'rc=0'
check root 'basic=1 ca=1 pathlen=1'
check ca 'rc=0'
check ca 'basic=1 ca=1 pathlen=0'

printf 'PASS: EKU byte parsing, label combinations, domains and declarations\n'
