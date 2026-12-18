#!/usr/bin/env bash
# Load the CTER PKI trust set from a directory of certificates and CRLs.
#
# Usage: load-certs.sh CERT_SRC DEST
#
# Accepts PEM, DER and .crt inputs (the same certificate may appear in more than
# one encoding; duplicates are collapsed by fingerprint) plus PEM or DER CRLs.
# Certificates are public material and are the only thing this script needs;
# private keys are optional and only decide whether the build can sign.
#
# Outputs in DEST:
#   trusted.pem      root + intermediate + leaves, for CONFIG_SYSTEM_TRUSTED_KEYS
#   ima-x509.der     DER of the userspace leaf, for CONFIG_IMA_X509_PATH
#   CTER-db.pem      root CA, for enrolling the CTER trust anchor in firmware
#   domains.tsv      domain name, subject and CN of every signing leaf
#   signing.env      shell fragment: SIGNING_AVAILABLE plus key/cert paths
#   pki/*.pem        the verified certificate set, installed into the rootfs
#   pki/crl/*.pem    CRLs re-encoded as PEM, one per issuing CA
set -euo pipefail

die() { printf 'load-certs: %s\n' "$*" >&2; exit 1; }

SRC="${1:-}"
DEST="${2:-}"
[[ -n "$SRC" && -n "$DEST" ]] || die 'usage: load-certs.sh CERT_SRC DEST'
[[ -d "$SRC" ]] || die "certificate source not found: $SRC"
mkdir -p "$DEST/pki" "$DEST/pki/crl"

# Normalise every certificate to PEM on stdout, whatever the input encoding.
to_pem() {
	if openssl x509 -in "$1" -noout >/dev/null 2>&1; then
		cat "$1"
	else
		openssl x509 -inform DER -in "$1" || {
			printf 'load-certs: %s is not a certificate\n' "$1" >&2
			return 1
		}
	fi
}

declare -A by_fingerprint=()
while IFS= read -r file; do
	pem="$(to_pem "$file")" || continue
	fp="$(printf '%s\n' "$pem" | openssl x509 -noout -fingerprint -sha256)"
	by_fingerprint["$fp"]="$pem"
done < <(find "$SRC" -maxdepth 1 -type f \
	\( -name '*.crt' -o -name '*.pem' -o -name '*.der' \) | sort)

((${#by_fingerprint[@]})) || die "no certificates in $SRC"

subj() { printf '%s\n' "$1" | openssl x509 -noout -subject -nameopt RFC2253 | sed 's/^subject=//'; }
cn()   { subj "$1" | tr ',' '\n' | sed -n 's/^CN=//p'; }

root='' ca=''
declare -A leaves=()
for pem in "${by_fingerprint[@]}"; do
	name="$(cn "$pem")"
	case "$name" in
		CTER_Root_CA) root="$pem" ;;
		CTER_Code_Signing_CA) ca="$pem" ;;
		CTER_*_Signing) leaves["$name"]="$pem" ;;
	esac
done

[[ -n "$root" ]] || die 'CTER_Root_CA certificate is missing'
[[ -n "$ca" ]] || die 'CTER_Code_Signing_CA certificate is missing'
((${#leaves[@]})) || die 'no CTER signing leaf certificates found'

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$root" > "$tmp/root.pem"
printf '%s\n' "$ca" > "$tmp/ca.pem"

openssl verify -CAfile "$tmp/root.pem" "$tmp/root.pem" >/dev/null \
	|| die 'root CA is not self-signed'
openssl verify -CAfile "$tmp/root.pem" "$tmp/ca.pem" >/dev/null \
	|| die 'CTER_Code_Signing_CA is not signed by CTER_Root_CA'
for name in "${!leaves[@]}"; do
	printf '%s\n' "${leaves[$name]}" > "$tmp/leaf.pem"
	openssl verify -CAfile "$tmp/root.pem" -untrusted "$tmp/ca.pem" "$tmp/leaf.pem" >/dev/null \
		|| die "$name is not signed by CTER_Code_Signing_CA"
done

# Every code signing leaf carries the CTER private EKU arc; map its last
# component to the privilege domain it identifies.
domain_of_oid() {
	case "$1" in
		2.25.224968978279401677147721240358714425184.1) echo userspace ;;
		2.25.224968978279401677147721240358714425184.2) echo kernel-module ;;
		2.25.224968978279401677147721240358714425184.3) echo privileged-domain ;;
		2.25.224968978279401677147721240358714425184.4) echo restricted-domain ;;
		2.25.224968978279401677147721240358714425184.5) echo system-extension ;;
		2.25.224968978279401677147721240358714425184.6) echo virtualization ;;
		*) echo '' ;;
	esac
}

: > "$DEST/domains.tsv"
for name in "${!leaves[@]}"; do
	eku_oids="$(printf '%s\n' "${leaves[$name]}" | openssl x509 -noout -ext extendedKeyUsage 2>/dev/null \
		| tr ',' '\n' | tr -d ' ' | grep -E '^[0-9.]+$' || true)"
	domain=''
	for oid in $eku_oids; do
		domain="$(domain_of_oid "$oid")"
		[[ -n "$domain" ]] && break
	done
	if [[ -z "$domain" ]]; then
		case "$name" in
			CTER_TimeStamping_Signing|CTER_OCSP_Responder_Signing)
				# Auxiliary leaves: RFC 3161 and OCSP, not a privilege domain.
				printf '%s\n' "${leaves[$name]}" > "$DEST/pki/$name.pem"
				continue
				;;
			*) die "$name has no CTER domain EKU" ;;
		esac
	fi
	printf '%s\t%s\t%s\n' "$domain" "$(subj "${leaves[$name]}")" "$name" >> "$DEST/domains.tsv"
	printf '%s\n' "${leaves[$name]}" > "$DEST/pki/$name.pem"
done
sort -o "$DEST/domains.tsv" "$DEST/domains.tsv"
printf '%s\n' "$root" > "$DEST/pki/CTER_Root_CA.pem"
printf '%s\n' "$ca" > "$DEST/pki/CTER_Code_Signing_CA.pem"
printf '%s\n' "$root" > "$DEST/CTER-db.pem"
chmod 0444 "$DEST/pki"/*.pem "$DEST/CTER-db.pem"

# Trust bundle: root first so the kernel keyring can build the chain.
cat "$DEST/pki/CTER_Root_CA.pem" "$DEST/pki/CTER_Code_Signing_CA.pem" \
	"$DEST"/pki/CTER_*_Signing.pem > "$DEST/trusted.pem"
chmod 0444 "$DEST/trusted.pem"

userspace_leaf="$DEST/pki/CTER_Userspace_Program_Signing.pem"
[[ -f "$userspace_leaf" ]] || die 'CTER_Userspace_Program_Signing is missing'
openssl x509 -in "$userspace_leaf" -outform DER -out "$DEST/ima-x509.der"
chmod 0444 "$DEST/ima-x509.der"

# CRLs are optional, but a CRL that does not verify against its issuer is a
# hard error: shipping a forged revocation list would be worse than none.
crl_count=0
while IFS= read -r crl; do
	if openssl crl -in "$crl" -noout >/dev/null 2>&1; then
		pem_crl="$(openssl crl -in "$crl")"
	else
		pem_crl="$(openssl crl -inform DER -in "$crl" 2>/dev/null)" \
			|| die "$crl is not a CRL"
	fi
	issuer="$(printf '%s\n' "$pem_crl" | openssl crl -noout -issuer -nameopt RFC2253 \
		| sed 's/^issuer=//' | tr ',' '\n' | sed -n 's/^CN=//p')"
	case "$issuer" in
		CTER_Root_CA) ca_file="$tmp/root.pem" ;;
		CTER_Code_Signing_CA) ca_file="$tmp/ca.pem" ;;
		*) die "$crl is issued by an unknown CA: $issuer" ;;
	esac
	printf '%s\n' "$pem_crl" > "$tmp/crl.pem"
	openssl crl -in "$tmp/crl.pem" -noout -CAfile "$ca_file" 2>&1 \
		| grep -q 'verify OK' || die "$crl failed signature verification"
	openssl crl -in "$tmp/crl.pem" -outform PEM -out "$DEST/pki/crl/$issuer.pem"
	crl_count=$((crl_count + 1))
done < <(find "$SRC" -maxdepth 1 -type f -name '*.crl' | sort)
[[ $crl_count -eq 0 ]] || chmod 0444 "$DEST/pki/crl/"*.pem

# Signing is optional: it only happens when the matching private keys are
# supplied next to the certificates.
priv_for() {
	local base="${1%.pem}"
	local candidate
	for candidate in "$base.key" "$base.pem" "$base.key.pem"; do
		if [[ -f "$candidate" ]] && grep -q 'PRIVATE KEY' "$candidate"; then
			printf '%s' "$candidate"
			return 0
		fi
	done
	return 1
}
root_key="$(priv_for "$DEST/pki/CTER_Root_CA.pem" || true)"
user_key="$(priv_for "$userspace_leaf" || true)"

if [[ -n "$root_key" && -n "$user_key" ]]; then signing=1; else signing=0; fi
cat > "$DEST/signing.env" <<EOF
SIGNING_AVAILABLE=$signing
ROOT_KEY='${root_key}'
ROOT_CERT='$DEST/pki/CTER_Root_CA.pem'
USER_KEY='${user_key}'
USER_CERT='$userspace_leaf'
EOF

printf 'CTER PKI loaded from %s\n' "$SRC"
printf '  root       %s\n' "$(subj "$root")"
printf '  code CA    %s\n' "$(subj "$ca")"
printf '  leaves     %d\n' "${#leaves[@]}"
printf '  crls       %d\n' "$crl_count"
printf '  signing    %s\n' "$([[ $signing == 1 ]] && echo enabled || echo 'disabled (no private keys)')"
