#!/usr/bin/env bash
# Load the two CTER public trust-anchor certificates.
#
# Usage: load-certs.sh CERT_SRC DEST
#
# Certificate roles are selected by the hardcoded root fingerprint and by the
# verified root -> intermediate chain, never by CN or by an input filename.
# Exactly the root and intermediate CA are written to trusted.pem.  Any other
# certificates are verified as leaves and copied for inspection, but are not
# embedded in the kernel.  Private keys are neither read nor copied.
set -euo pipefail

die() { printf 'load-certs: %s\n' "$*" >&2; exit 1; }

CTER_ROOT_FP_SHA256="39c4a2fb3fadcf49742fbdafcc7780b236bb78ad28ce226a5efc9c0fd9131f8c"

SRC="${1:-}"
DEST="${2:-}"
[[ -n "$SRC" && -n "$DEST" ]] || die 'usage: load-certs.sh CERT_SRC DEST'
[[ -d "$SRC" ]] || die "certificate source not found: $SRC"
mkdir -p "$DEST/pki" "$DEST/pki/crl"

to_pem() {
	if openssl x509 -in "$1" -noout >/dev/null 2>&1; then
		openssl x509 -in "$1"
	else
		openssl x509 -inform DER -in "$1" 2>/dev/null || return 1
	fi
}

fingerprint_hex() {
	printf '%s\n' "$1" | openssl x509 -noout -fingerprint -sha256 \
		| cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
}

declare -A by_fingerprint=()
while IFS= read -r file; do
	pem="$(to_pem "$file")" || continue
	fp="$(fingerprint_hex "$pem")"
	by_fingerprint["$fp"]="$pem"
done < <(find "$SRC" -maxdepth 1 -type f \
	\( -name '*.crt' -o -name '*.pem' -o -name '*.der' \) | sort)
((${#by_fingerprint[@]})) || die "no certificates in $SRC"

root=''
for fp in "${!by_fingerprint[@]}"; do
	if [[ "$fp" == "$CTER_ROOT_FP_SHA256" ]]; then
		root="${by_fingerprint[$fp]}"
		break
	fi
done
[[ -n "$root" ]] || die "no root certificate matches fingerprint $CTER_ROOT_FP_SHA256"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$root" > "$tmp/root.pem"
openssl verify -check_ss_sig -CAfile "$tmp/root.pem" "$tmp/root.pem" >/dev/null \
	|| die 'root CA is not a correctly self-signed certificate'

ca='' ca_fp=''
declare -A leaves=()
for fp in "${!by_fingerprint[@]}"; do
	pem="${by_fingerprint[$fp]}"
	[[ "$fp" == "$CTER_ROOT_FP_SHA256" ]] && continue
	printf '%s\n' "$pem" > "$tmp/candidate.pem"
	basic="$(openssl x509 -in "$tmp/candidate.pem" -noout -ext basicConstraints 2>/dev/null || true)"
	usage="$(openssl x509 -in "$tmp/candidate.pem" -noout -ext keyUsage 2>/dev/null || true)"
	if [[ "$basic" == *'CA:TRUE, pathlen:0'* ]] &&
	   grep -q 'Certificate Sign' <<<"$usage" &&
	   openssl verify -CAfile "$tmp/root.pem" "$tmp/candidate.pem" >/dev/null 2>&1; then
		[[ -z "$ca" ]] || die 'more than one intermediate CA matches the root chain'
		ca="$pem"
		ca_fp="$fp"
	else
		leaves["$fp"]="$pem"
	fi
done
[[ -n "$ca" ]] || die 'no CA:TRUE/pathlen:0 intermediate is signed by the pinned root'
printf '%s\n' "$ca" > "$tmp/ca.pem"

# Additional certificates are never trust anchors.  Keep only leaves whose
# complete root -> intermediate -> leaf chain verifies.
for fp in "${!leaves[@]}"; do
	printf '%s\n' "${leaves[$fp]}" > "$tmp/leaf.pem"
	openssl verify -CAfile "$tmp/root.pem" -untrusted "$tmp/ca.pem" "$tmp/leaf.pem" >/dev/null \
		|| die "leaf certificate $fp is not signed by the embedded intermediate CA"
	printf '%s\n' "${leaves[$fp]}" > "$DEST/pki/leaf-$fp.pem"
done

printf '%s\n' "$root" > "$DEST/pki/CTER_Root_CA.pem"
printf '%s\n' "$ca" > "$DEST/pki/CTER_Code_Signing_CA.pem"
printf '%s\n' "$root" > "$DEST/CTER-db.pem"
cat "$DEST/pki/CTER_Root_CA.pem" "$DEST/pki/CTER_Code_Signing_CA.pem" \
	> "$DEST/trusted.pem"
chmod 0444 "$DEST/pki"/*.pem "$DEST/CTER-db.pem" "$DEST/trusted.pem"

# CRLs are optional independent data, not part of chain construction.  Verify
# each signature against an actual embedded public key rather than a CN.
crl_count=0
while IFS= read -r crl; do
	if openssl crl -in "$crl" -noout >/dev/null 2>&1; then
		pem_crl="$(openssl crl -in "$crl")"
	else
		pem_crl="$(openssl crl -inform DER -in "$crl" 2>/dev/null)" \
			|| die "$crl is not a CRL"
	fi
	printf '%s\n' "$pem_crl" > "$tmp/crl.pem"
	issuer_fp=''
	for issuer_fp_candidate in "$CTER_ROOT_FP_SHA256" "$ca_fp"; do
		[[ "$issuer_fp_candidate" == "$CTER_ROOT_FP_SHA256" ]] \
			&& issuer_file="$tmp/root.pem" || issuer_file="$tmp/ca.pem"
		if openssl crl -in "$tmp/crl.pem" -noout -CAfile "$issuer_file" 2>&1 \
			| grep -q 'verify OK'; then
			issuer_fp="$issuer_fp_candidate"
			break
		fi
	done
	[[ -n "$issuer_fp" ]] || die "$crl failed signature verification by both embedded CAs"
	openssl crl -in "$tmp/crl.pem" -outform PEM \
		-out "$DEST/pki/crl/crl-$issuer_fp.pem"
	crl_count=$((crl_count + 1))
done < <(find "$SRC" -maxdepth 1 -type f -name '*.crl' | sort)
[[ $crl_count -eq 0 ]] || chmod 0444 "$DEST/pki/crl/"*.pem

cat > "$DEST/signing.env" <<EOF
SIGNING_AVAILABLE=0
IMA_X509_AVAILABLE=0
ROOT_FP_SHA256='$CTER_ROOT_FP_SHA256'
CA_FP_SHA256='$ca_fp'
ROOT_CERT='$DEST/pki/CTER_Root_CA.pem'
CA_CERT='$DEST/pki/CTER_Code_Signing_CA.pem'
EOF

printf 'CTER PKI loaded from %s\n' "$SRC"
printf '  root fp    %s\n' "$CTER_ROOT_FP_SHA256"
printf '  CA fp      %s\n' "$ca_fp"
printf '  leaves     %d (not embedded)\n' "${#leaves[@]}"
printf '  crls       %d\n' "$crl_count"
printf '  signing    disabled (no private keys are loaded)\n'
