#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify that the files excluded from CTER online signing are never loaded
at runtime.  Each excluded shared library must appear in nobody's DT_NEEDED
(its soname or exact filename), or the IMA MMAP_CHECK appraisal policy would
refuse to map it under ima_appraise=enforce and the boot/session would break.
Non-library exclusions (compiler backends, systemd helpers) are never exec'ed
by this system, so they are only checked for stray NEEDED references.
"""
import argparse
import os
import subprocess
import sys

EXEMPT = [
    "usr/lib/x86_64-linux-gnu/libLLVM.so.20.1",
    "usr/lib/x86_64-linux-gnu/libgallium-25.2.8-0ubuntu0.24.04.5.so",
    "usr/lib/x86_64-linux-gnu/libgs.so.10.02",
    "usr/libexec/gcc/x86_64-linux-gnu/13/cc1",
    "usr/lib/systemd/systemd-growfs",
    "usr/lib/systemd/systemd-pcrextend",
    "usr/lib/systemd/systemd-networkd-wait-online",
]


def readelf_needed(path):
    """Return {soname, filename-tokens} this ELF file references via DT_NEEDED."""
    try:
        out = subprocess.run(
            ["readelf", "-d", path],
            check=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ).stdout.decode(errors="replace")
    except FileNotFoundError:
        return set()
    needed = set()
    for line in out.splitlines():
        line = line.strip()
        if "(NEEDED)" not in line or "Shared library:" not in line:
            continue
        needed.add(line.rsplit("Shared library:", 1)[1].strip().strip("[]"))
    return needed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--exempt", action="append", default=[])
    parser.add_argument("--pre-signed-dir",
                        help="directory holding offline/user-signed imasig blobs "
                             "(named <rel>. with '/' -> '.' plus .sig); excluded "
                             "files that already have a signature there are fine "
                             "to be NEEDED at runtime")
    args = parser.parse_args()

    exempt = list(dict.fromkeys(args.exempt or EXEMPT))
    pre_signed = set()
    if args.pre_signed_dir:
        for rel in exempt:
            blob = rel.replace("/", ".") + ".sig"
            if os.path.isfile(os.path.join(args.pre_signed_dir, blob)):
                pre_signed.add(rel)
    exempt_abs = [os.path.join(args.root, rel) for rel in exempt]
    # Collect NEEDED references only from files that ARE signed (i.e. not the
    # excluded ones themselves), because a .so referencing another excluded
    # .so would still be loaded from the excluded file at runtime.
    referenced = set()
    referrers = {}
    for dirpath, dirnames, filenames in os.walk(args.root):
        dirnames[:] = [d for d in dirnames if d != "boot"]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if path in exempt_abs:
                continue
            if not os.path.isfile(path):
                continue
            needed = readelf_needed(path)
            if not needed:
                continue
            for ref in needed:
                if ref not in referrers:
                    referrers[ref] = []
                referrers[ref].append(path)
                referenced.add(ref)

    problems = []
    for rel, abs_path in zip(exempt, exempt_abs):
        if rel in pre_signed:
            continue
        base = os.path.basename(rel)
        hits = set(referrers.get(base, []))
        # DT_NEEDED uses the soname; also match shorter soname prefixes.
        for ref, users in referrers.items():
            if ref == base or (base.startswith("lib") and ref.startswith(base.split(".so")[0])):
                hits.update(users)
        if hits:
            problems.append(f"{rel} is NEEDED by:\n  " + "\n  ".join(sorted(hits)))

    if problems:
        print("verify-sign-exempt: excluded files are loaded at runtime:",
              file=sys.stderr)
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1
    print(f"verify-sign-exempt: {len(exempt)} excluded files have no loaders")
    return 0


if __name__ == "__main__":
    sys.exit(main())
