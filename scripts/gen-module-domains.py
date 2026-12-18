#!/usr/bin/env python3
"""Generate the CTER module domain database.

Every loadable module carries an appended PKCS#7 signature.  This script
derives, for each module, the SHA-256 of the unsigned image and the domain
named by the signing certificate's CTER EKU, and writes a table of

    <sha256> <module> <domain>

that the kernel reads from the read-only initramfs at load time.  A module
whose signer is not a verified CTER domain certificate is recorded as
restricted; the kernel applies the same default to anything it cannot find.

The signature is parsed with the openssl command line tool: the module
signature blob is a signer description followed by a DER PKCS#7 structure.
"""

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile

MAGIC = b"~Module signature appended~\n"
MODSIG_LEN = 12


def fail(message):
    print(f"gen-module-domains: {message}", file=sys.stderr)
    sys.exit(1)


def module_signature(data):
    """Return (payload, signature_blob) for a signed module image."""
    if not data.endswith(MAGIC):
        return None, None
    trailer = len(data) - len(MAGIC) - MODSIG_LEN
    sig_len = int.from_bytes(data[trailer + 8:trailer + 12], "big")
    if sig_len <= 0 or sig_len > trailer:
        return None, None
    return data[:trailer - sig_len], data[trailer - sig_len:trailer]


def openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True, text=True)


def signer_cn(cert):
    result = openssl("x509", "-in", cert, "-noout", "-subject", "-nameopt", "RFC2253")
    if result.returncode != 0:
        return None
    for field in result.stdout.strip().removeprefix("subject=").split(","):
        if field.startswith("CN="):
            return field[3:]
    return None


def load_domains(certs):
    """Map certificate CN to the domain its EKU names."""
    path = os.path.join(certs, "domains.tsv")
    if not os.path.isfile(path):
        fail(f"{path} is missing; run scripts/load-certs.sh first")
    domains = {}
    with open(path, encoding="utf-8") as table:
        for line in table:
            if not line.strip():
                continue
            domain, _subject, name = line.rstrip("\n").split("\t")
            domains[name] = domain
    return domains


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--certs", required=True, help="output directory of load-certs.sh")
    parser.add_argument("--modules", required=True, help="module tree to scan")
    parser.add_argument("--output", required=True, help="database file to write")
    args = parser.parse_args()

    trusted = os.path.join(args.certs, "trusted.pem")
    if not os.path.isfile(trusted):
        fail(f"{trusted} is missing; run scripts/load-certs.sh first")
    domains = load_domains(args.certs)

    modules = []
    for root, _dirs, files in os.walk(args.modules):
        for name in files:
            if name.endswith(".ko"):
                modules.append(os.path.join(root, name))
    modules.sort()

    rows = []
    unsigned = 0
    unverified = 0
    with tempfile.TemporaryDirectory(prefix="cter-domains-") as work:
        blob = os.path.join(work, "signature.der")
        cert = os.path.join(work, "signer.pem")
        for path in modules:
            with open(path, "rb") as stream:
                data = stream.read()
            payload, signature = module_signature(data)
            if payload is None:
                unsigned += 1
                print(f"gen-module-domains: {path} is unsigned", file=sys.stderr)
                continue

            # struct module_signature is { algo, hash, id_type, signer_len,
            # key_id_len, pad[3], sig_len }; the blob starts with the signer
            # description and key id, then the DER encoded PKCS#7 structure.
            modsig = data[len(data) - len(MAGIC) - MODSIG_LEN:-len(MAGIC)]
            der = signature[modsig[3] + modsig[4]:]
            with open(blob, "wb") as stream:
                stream.write(der)
            result = openssl("pkcs7", "-inform", "DER", "-in", blob,
                             "-print_certs", "-out", cert)
            if result.returncode != 0:
                unverified += 1
                print(f"gen-module-domains: {path} has an unreadable signature",
                      file=sys.stderr)
                continue

            name = os.path.basename(path)[:-3]
            digest = hashlib.sha256(payload).hexdigest()
            verify = openssl("verify", "-CAfile", trusted, cert)
            signer = signer_cn(cert) if verify.returncode == 0 else None
            if signer in domains:
                domain = ("privileged" if domains[signer] == "privileged-domain"
                          else "restricted")
            else:
                domain = "restricted"
                unverified += 1
            rows.append((name, digest, domain))

    rows.sort()
    tmp = args.output + ".tmp"
    with open(tmp, "w", encoding="utf-8") as out:
        out.write("# CTER module privilege domains\n")
        out.write("# <sha256 of the unsigned image> <module> <domain>\n")
        for name, digest, domain in rows:
            out.write(f"{digest} {name} {domain}\n")
    os.replace(tmp, args.output)

    privileged = sum(1 for row in rows if row[2] == "privileged")
    print(f"gen-module-domains: {len(rows)} modules, {privileged} privileged, "
          f"{len(rows) - privileged} restricted, {unsigned} unsigned, "
          f"{unverified} without a verified CTER domain signer")


if __name__ == "__main__":
    main()
