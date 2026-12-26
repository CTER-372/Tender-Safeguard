#!/usr/bin/env bash
# Extract the CTER signing material from the PKCS#12 bundles in .uploads/.
#
# Output layout (in $DEST, created if missing):
#   cter-root-ca.pem / .key          self-signed CTER root CA (the trust anchor)
#   cter-kernel-module-sign.pem/.key leaf: kernel module signing
#   cter-virt-module-sign.pem/.key   leaf: virtualization module signing
#   cter-userspace-sign.pem/.key     leaf: userspace program signing (as shipped)
#   cter-userspace-sign-skid.pem     same key/issuer, re-issued with an X.509
#                                    SubjectKeyIdentifier (see note below)
#   system-trusted.pem               PEM bundle: root + all three leaves (goes
#                                    into the kernel .system keyring)
#   ima-x509.der                     DER of the SKID userspace leaf (loaded onto
#                                    the .ima keyring via CONFIG_IMA_X509_PATH)
#
# Why the SKID re-issue: the shipped userspace leaf carries no SubjectKeyId.
# Without one, the kernel derives an IMA keyid from the certificate serial while
# evmctl derives one from the public key, so the two disagree and a valid CTER
# signature is rejected as "unknown key".  Giving the cert a SubjectKeyId makes
# both sides use the last four bytes of that SKID as the keyid, which is the
# standard IMA keyid convention.  The re-issued cert keeps the same key pair and
# the same issuer (CTER root), so the trust chain is unchanged.
#
# All four PFX files are empty-password.  Private keys are written 0600 and are
# only ever used at build time for signing; they are never copied into the
# shipped rootfs, ISO, or dist/ artifacts.
set -euo pipefail

SRC="${1:-/workspace/.uploads}"
DEST="${2:-/tmp/tender-safeguard-certs}"

shopt -s nullglob

die() {
	printf 'extract-certs: %s\n' "$*" >&2
	exit 1
}

mkdir -p "$DEST"
chmod 0700 "$DEST"

pfx_for() {
	# $1 = unique substring of the uploaded filename
	local f
	for f in "$SRC"/*.pfx; do
		[[ "$f" == *"$1"* ]] && { printf '%s\n' "$f"; return 0; }
	done
	return 1
}

# Extract the leaf certificate (first cert in the bundle, excluding the root
# that the bundles also carry) and the private key from a PFX.
extract_leaf() {
	local label=$1 pfx=$2 cert=$3 key=$4
	openssl pkcs12 -in "$pfx" -nocerts -nodes -passin pass: 2>/dev/null > "$key"
	[[ -s "$key" ]] || die "no private key in $pfx"
	openssl pkcs12 -in "$pfx" -nokeys -passin pass: 2>/dev/null \
		| awk '/-----BEGIN CERTIFICATE-----/{c++} c==1{print}' > "$cert"
	[[ -s "$cert" ]] || die "no leaf certificate in $pfx"
	openssl x509 -in "$cert" -noout -subject >/dev/null || die "invalid cert: $cert"
	chmod 0600 "$key"
}

ROOT_PFX="$(pfx_for 'CTER.pfx')" || die "CTER root PFX not found in $SRC"
KMOD_PFX="$(pfx_for 'CTER_Kernel_Module_Signing')" || die "kernel module PFX not found"
VIRT_PFX="$(pfx_for 'CTER_Virtualization_Kernel_Module_Signing')" || die "virt module PFX not found"
USER_PFX="$(pfx_for 'CTER_Userspace_Program_Signing')" || die "userspace PFX not found"

# Root CA: CTER.pfx contains exactly one cert (the self-signed root).
openssl pkcs12 -in "$ROOT_PFX" -nocerts -nodes -passin pass: 2>/dev/null > "$DEST/cter-root-ca.key"
openssl pkcs12 -in "$ROOT_PFX" -nokeys -passin pass: 2>/dev/null > "$DEST/cter-root-ca.pem"
chmod 0600 "$DEST/cter-root-ca.key"
[[ -s "$DEST/cter-root-ca.pem" ]] || die "empty root cert"
openssl x509 -in "$DEST/cter-root-ca.pem" -noout -subject -issuer >/dev/null || die "invalid root cert"
# The root must be self-signed (subject DN equals issuer DN).
subj=$(openssl x509 -in "$DEST/cter-root-ca.pem" -noout -subject | sed 's/^subject=//')
iss=$(openssl x509 -in "$DEST/cter-root-ca.pem" -noout -issuer | sed 's/^issuer=//')
[[ "$subj" == "$iss" ]] || die "CTER root is not self-signed"

extract_leaf "kernel-module" "$KMOD_PFX" "$DEST/cter-kernel-module-sign.pem" "$DEST/cter-kernel-module-sign.key"
extract_leaf "virt-module"    "$VIRT_PFX" "$DEST/cter-virt-module-sign.pem"  "$DEST/cter-virt-module-sign.key"
extract_leaf "userspace"      "$USER_PFX" "$DEST/cter-userspace-sign.pem"    "$DEST/cter-userspace-sign.key"

# Every leaf must chain to the root CA.
for cert in cter-kernel-module-sign cter-virt-module-sign cter-userspace-sign; do
	openssl verify -CAfile "$DEST/cter-root-ca.pem" "$DEST/$cert.pem" >/dev/null \
		|| die "$cert does not chain to the CTER root CA"
done

# Re-issue the userspace leaf with an X.509 SubjectKeyIdentifier (see the
# header comment for why).  The re-signed cert keeps the original key pair and
# issuer (CTER root), so the trust chain is identical; only an SKID is added,
# which is what makes the kernel's IMA keyid agree with the one evmctl bakes
# into the imasig blobs.
reissue_dir="$(mktemp -d)"
trap 'test -n "${reissue_dir:-}" && rm -rf -- "$reissue_dir"' EXIT
cat > "$reissue_dir/ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning
subjectKeyIdentifier=hash
EOF
# Derive a CSR from the existing leaf so the subject DN and public key are
# preserved exactly, then re-sign it with the CTER root CA.
openssl x509 -x509toreq -in "$DEST/cter-userspace-sign.pem" \
	-signkey "$DEST/cter-userspace-sign.key" -out "$reissue_dir/leaf.csr" \
	|| die "failed to create userspace CSR for SKID re-issue"
openssl x509 -req -in "$reissue_dir/leaf.csr" \
	-CA "$DEST/cter-root-ca.pem" -CAkey "$DEST/cter-root-ca.key" \
	-CAcreateserial -days 3650 -sha256 \
	-extfile "$reissue_dir/ext.cnf" \
	-out "$DEST/cter-userspace-sign-skid.pem" \
	|| die "failed to re-issue userspace leaf with SKID"
# The re-issued cert must still chain to the root and carry the same public key
# as the shipped leaf (only the SKID is new).
openssl verify -CAfile "$DEST/cter-root-ca.pem" "$DEST/cter-userspace-sign-skid.pem" >/dev/null \
	|| die "re-issued userspace cert does not chain to the CTER root CA"
orig_pub="$(openssl x509 -in "$DEST/cter-userspace-sign.pem" -noout -pubkey)"
skid_pub="$(openssl x509 -in "$DEST/cter-userspace-sign-skid.pem" -noout -pubkey)"
[[ "$orig_pub" == "$skid_pub" ]] || die "re-issued userspace cert has a different public key"
openssl x509 -in "$DEST/cter-userspace-sign-skid.pem" -noout -text \
	| grep -q 'Subject Key Identifier' || die "re-issued userspace cert has no SKID"

# Bundle for the kernel built-in system keyring: root plus every leaf.  Order
# does not matter for a keyring; root-first is conventional.
cat "$DEST/cter-root-ca.pem" \
    "$DEST/cter-kernel-module-sign.pem" \
    "$DEST/cter-virt-module-sign.pem" \
    "$DEST/cter-userspace-sign.pem" > "$DEST/system-trusted.pem"

# DER of the CTER root CA, loaded onto .ima at boot by CONFIG_IMA_LOAD_X509.
# The root CA is the trust anchor for all CTER service leaves (kernel-module,
# virt-module, userspace, privileged_domain, restricted_domain,
# system_extension).  IMA pkcs7 verification walks the chain: the blob
# carries the signing leaf, which chains to the root already in the .ima
# keyring, so no intermediate CAs are needed.
openssl x509 -in "$DEST/cter-root-ca.pem" -outform DER > "$DEST/ima-x509.der"
[[ -s "$DEST/ima-x509.der" ]] || die "failed to write ima-x509.der"

printf 'Certificates extracted to %s\n' "$DEST"
for c in cter-root-ca cter-kernel-module-sign cter-virt-module-sign cter-userspace-sign; do
	printf '  %-28s %s\n' "$c" "$(openssl x509 -in "$DEST/$c.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
done
