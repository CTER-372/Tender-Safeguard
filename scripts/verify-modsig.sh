#!/usr/bin/env bash
# Strip-verify every appended modsig in the shipped rootfs:
#   [content][CMS blob (sig_len bytes)][module_signature 12B]["~Module signature appended~\n" 28B]
# The detached data is the file minus [blob+hdr+marker].
set -euo pipefail

ROOTFS=/tmp/tender-safeguard-build/rootfs
LIST=/tmp/tender-safeguard-build/exec-files.list
CERT_DIR=/tmp/tender-safeguard-build/certs
MARKER='~Module signature appended~
'
# Verification needs the signer chain: root CA + SKID userspace leaf.
CHAIN="$CERT_DIR/chain-verify.pem"
cat "$CERT_DIR/cter-root-ca.pem" "$CERT_DIR/cter-userspace-sign-skid.pem" > "$CHAIN"

python3 - "$ROOTFS" "$LIST" <<'PY'
import struct, sys, subprocess, os

MARKER = b"~Module signature appended~\n"
HDR = struct.Struct(">BBBBBBBBI")
rootfs, lst = sys.argv[1], sys.argv[2]
n_ok = n_bad = n_skip = 0
with open(lst) as f:
    rels = [line.strip() for line in f if line.strip()]
for rel in rels:
    path = os.path.join(rootfs, rel)
    with open(path, "rb") as fh:
        data = fh.read()
    if not data.endswith(MARKER):
        print(f"SKIP  {rel}: no trailer")
        n_skip += 1
        continue
    sig_len = HDR.unpack(data[-28 - 12: -28])[-1]
    blob = data[-28 - 12 - sig_len: -28 - 12]
    content = data[:-28 - 12 - sig_len]
    assert blob.startswith(b"\x30"), f"{rel}: blob not DER"
    with open("/tmp/.vblob", "wb") as fh:
        fh.write(blob)
    with open("/tmp/.vcontent", "wb") as fh:
        fh.write(content)
    p = subprocess.run(
        ["openssl", "cms", "-verify", "-inform", "DER", "-in", "/tmp/.vblob",
         "-content", "/tmp/.vcontent", "-CAfile", "/tmp/tender-safeguard-build/certs/chain-verify.pem",
         "-partial_chain", "-purpose", "any", "-out", "/dev/null"],
        capture_output=True)
    if p.returncode == 0:
        print(f"OK    {rel} ({sig_len}B)")
        n_ok += 1
    else:
        print(f"FAIL  {rel}: {p.stderr.decode(errors='replace').strip()[:160]}")
        n_bad += 1
print(f"\n{n_ok} verified, {n_bad} failed, {n_skip} skipped")
sys.exit(1 if n_bad else 0)
PY
