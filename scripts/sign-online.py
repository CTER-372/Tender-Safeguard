#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sign every shipped executable/shared library via the CTER online signing
service (https://cter-code.traesite.cn) and lay the imasig blobs out exactly
as the old local evmctl flow did: one <rel-escaped>.sig per file plus one
`rel blob` line per file in the manifest, consumed by rootfs/init (xset).

Labels map files by privilege domain:
  - privileged_domain : tender-privd (keeps the full root token)
  - restricted_domain : everything that runs inside the restricted shell
  - system_extension  : HPYC monitoring daemons and the source tree
  - userspace         : everything else (desktop, tools, shared libraries)
The CA certificate (CTER_Code_Signing_CA) is the IMA trust anchor, so one
keyring key verifies every leaf.
"""
import argparse
import concurrent.futures as futures
import hashlib
import io
import json
import os
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile

BASE = "https://cter-code.traesite.cn"


def load_tokens(path):
    tokens = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            tokens[key.strip()] = value.strip()
    return tokens


def label_for(rel):
    if rel == "usr/libexec/tender-privd":
        return "privileged_domain"
    restricted = {
        "usr/libexec/tender-restricted-shell",
        "usr/libexec/tender-root",
        "usr/bin/tender-root",
        "usr/libexec/tender-desktop",
        "usr/bin/tender-desktop",
        "usr/bin/xset",
        "sbin/xset",
        "bin/xset",
        "usr/sbin/xset",
    }
    if rel in restricted:
        return "restricted_domain"
    if rel.startswith("usr/sbin/hpycd") or rel.startswith("usr/src/hpyc") or "hpycd" in rel:
        return "system_extension"
    return "userspace"


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def post_sign(fpath, label, token):
    boundary = hashlib.sha256(os.urandom(32)).hexdigest()
    parts = []
    parts.append(("file", os.path.basename(fpath),
                  open(fpath, "rb").read()))
    body = bytearray()
    for name, filename, payload in parts:
        body += (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"; '
            f'filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        body += payload
        body += b"\r\n"
    body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\n{label}\r\n".encode()
    body += f"--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        BASE + "/api/sign",
        data=bytes(body),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        return json.loads(response.read().decode())


def fetch_zip(url):
    request = urllib.request.Request(BASE + url)
    with urllib.request.urlopen(request, timeout=90) as response:
        return zipfile.ZipFile(io.BytesIO(response.read()))


def sign_one(tokens, sigs_dir, cache_dir, rel, fpath, lock, manifest_lines):
    digest = sha256(fpath)
    label = label_for(rel)
    blob = rel.replace("/", ".") + ".sig"
    cached = os.path.join(cache_dir, f"{digest[:32]}-{label}.sig")
    if os.path.isfile(cached) and os.path.getsize(cached) > 0:
        shutil.copyfile(cached, os.path.join(sigs_dir, blob))
        with lock:
            manifest_lines.append(f"{rel} {blob}")
        return
    token = tokens[label]
    if not token:
        raise RuntimeError(f"no token for label {label} ({rel})")
    last_error = None
    for attempt in range(3):
        try:
            result = post_sign(fpath, label, token)
            if "download_url" not in result:
                raise RuntimeError(result.get("detail", "no download_url"))
            archive = fetch_zip(result["download_url"])
            sig_name = None
            sig_data = None
            for name in archive.namelist():
                if name.endswith(".sig") and not name.endswith("VERIFY.txt"):
                    sig_name = name
                    sig_data = archive.read(name)
                    break
            if not sig_data:
                raise RuntimeError("signature package has no .sig file")
            os.makedirs(cache_dir, exist_ok=True)
            with open(cached, "wb") as fh:
                fh.write(sig_data)
            shutil.copyfile(cached, os.path.join(sigs_dir, blob))
            with lock:
                manifest_lines.append(f"{rel} {blob}")
            return
        except (urllib.error.URLError, urllib.error.HTTPError, zipfile.BadZipFile,
                RuntimeError, OSError, json.JSONDecodeError) as error:
            last_error = error
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"failed to sign {rel}: {last_error}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--tokens", required=True)
    parser.add_argument("--sigs", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--cache", required=True)
    parser.add_argument("--jobs", type=int, default=6)
    args = parser.parse_args()

    tokens = load_tokens(args.tokens)
    lock = threading.Lock()
    manifest_lines = []
    files = {}
    with open(args.list, "rb") as fh:
        for raw in fh.read().split(b"\0"):
            if not raw:
                continue
            fpath = raw.decode()
            rel = fpath[len(args.root):].lstrip("/")
            files[rel] = fpath
    if not files:
        print("sign-online: no files to sign", file=sys.stderr)
        return 1

    os.makedirs(args.cache, exist_ok=True)
    os.makedirs(args.sigs, exist_ok=True)
    failures = []
    # The signing service accepts only one in-flight request per token, so a
    # concurrent first pass signs the bulk and every 404 falls out into a
    # serial retry phase (single-threaded, so no request ever collides).
    with futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        work = {
            pool.submit(sign_one, tokens, args.sigs, args.cache, rel, fpath,
                        lock, manifest_lines): rel
            for rel, fpath in files.items()
        }
        for future in futures.as_completed(work):
            rel = work[future]
            try:
                future.result()
            except Exception as error:  # noqa: BLE001 - retried serially below
                failures.append((rel, files[rel]))
                print(f"sign-online: deferred {rel}: {error}", file=sys.stderr)
    retry_round = 0
    while failures and retry_round < 8:
        retry_round += 1
        still = []
        for rel, fpath in failures:
            try:
                sign_one(tokens, args.sigs, args.cache, rel, fpath,
                         lock, manifest_lines)
            except Exception as error:  # noqa: BLE001
                still.append((rel, fpath))
                print(f"sign-online: retry {retry_round} {rel}: {error}",
                      file=sys.stderr)
            time.sleep(1)
        failures = still
    if failures:
        print(f"sign-online: {len(failures)} file(s) still failed after "
              f"{retry_round} serial retry rounds", file=sys.stderr)
        return 1
    with open(args.manifest, "w", encoding="utf-8") as fh:
        fh.write("\n".join(manifest_lines) + "\n")
    print(f"Signed {len(manifest_lines)} files via CTER online signing service")
    return 0


if __name__ == "__main__":
    sys.exit(main())
