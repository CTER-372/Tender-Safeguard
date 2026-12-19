#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append CTER PKCS#7 modsigs to every shipped executable and shared library.

Appended-modsig layout: [file][PKCS#7 DER][struct module_signature][marker]:
  - struct module_signature: algo=0, hash=0, id_type=2 (PKCS7),
    signer_len=0, key_id_len=0, __pad[3]=0, __be32 sig_len
  - marker: "~Module signature appended~\\n"
The patched kernel (ima_main.c) reads the whole file for BPRM_CHECK/MMAP_CHECK,
locates the marker, parses the PKCS#7, hashes the file minus the appendix and
verifies it against the CTER_Code_Signing_CA key on the .ima keyring.  cpio
initramfs archives cannot carry xattrs, so this appended form is what survives
into the booted system.

Two subcommands:
  fixup --root ROOT --list LIST
    Append an interpreter-terminating final line to sh/python/perl scripts so
    the appended signature bytes are never executed.  MUST run BEFORE signing
    (it changes the content the signature covers).  ELF binaries, files
    without a recognised shebang, and files already carrying the marker are
    left alone.
  append --root ROOT --list LIST --sigs SIGDIR
    Append [blob][sig header][marker] to every file in LIST (paths relative
    to ROOT), in place with O_APPEND so hard-linked applets (busybox) share
    the new tail.  The blob for a rel is SIGDIR/<rel with '/' -> '.'>.sig and
    must be bare PKCS#7 DER (0x30 ...).  Files already ending with the marker
    are skipped, so the step is idempotent.
"""
import argparse
import os
import struct
import sys

MARKER = b"~Module signature appended~\n"
# u8 algo, u8 hash, u8 id_type, u8 signer_len, u8 key_id_len, u8 __pad[3],
# __be32 sig_len  (9 fields, 12 bytes)
SIG_HDR = struct.Struct(">BBBBBBBBI")

TERMINATORS = {
    "sh": b"\nexit 0\n",
    "python": b"\nraise SystemExit\n",
    "perl": b"\nexit 0;\n",
}
# Final-line prefixes that already stop interpretation before the appendix.
SAFE_FINAL = (
    b"exit", b"exec", b"return", b":",
    b"raise SystemExit", b"sys.exit", b"exit(", b"die", b"__END__",
)


def read_list(path, root):
    rels = []
    with open(path, "rb") as fh:
        for raw in fh.read().split(b"\0"):
            if not raw:
                continue
            fpath = raw.decode()
            rel = fpath[len(root):].lstrip("/")
            rels.append(rel)
    return rels


def rel_blob(rel):
    return rel.replace("/", ".") + ".sig"


def shebang_kind(head):
    if head.startswith(b"#!"):
        interp = head.split(b"\n", 1)[0].decode("utf-8", "replace").lower()
        if "/sh" in interp or "sh " in interp or interp.endswith("sh"):
            return "sh"
        if "python" in interp:
            return "python"
        if "perl" in interp:
            return "perl"
    return None


def last_line_safe(tail):
    line = tail.rstrip(b"\r\n").rsplit(b"\n", 1)[-1].strip()
    if not line:
        return True
    return line.startswith(SAFE_FINAL)


def cmd_fixup(args):
    changed = skipped = 0
    for rel in read_list(args.list, args.root):
        path = os.path.join(args.root, rel)
        try:
            with open(path, "rb") as fh:
                head = fh.read(256)
                if head.startswith(MARKER):
                    skipped += 1
                    continue
                if head.startswith(b"\x7fELF"):
                    continue
                kind = shebang_kind(head)
                if not kind:
                    continue
                fh.seek(0)
                data = fh.read()
        except OSError as error:
            print(f"modsig-append: fixup {rel}: {error}", file=sys.stderr)
            return 1
        if data.endswith(MARKER):
            skipped += 1
            continue
        if last_line_safe(data[-4096:]):
            skipped += 1
            continue
        with open(path, "ab") as fh:
            fh.write(TERMINATORS[kind])
        changed += 1
        print(f"modsig-append: fixup {rel} ({kind})")
    print(f"modsig-append: fixup {changed} script(s), skipped {skipped}")
    return 0


def cmd_append(args):
    appended = skipped = 0
    missing = []
    for rel in read_list(args.list, args.root):
        path = os.path.join(args.root, rel)
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if size >= len(MARKER):
                    fh.seek(-len(MARKER), os.SEEK_END)
                    tail = fh.read(len(MARKER))
                else:
                    fh.seek(0)
                    tail = fh.read()
            if tail == MARKER:
                skipped += 1
                continue
            blob_path = os.path.join(args.sigs, rel_blob(rel))
            with open(blob_path, "rb") as fh:
                blob = fh.read()
            if not blob or blob[:1] != b"\x30":
                print(f"modsig-append: blob for {rel} is not PKCS#7 DER "
                      f"({len(blob)} bytes)", file=sys.stderr)
                return 1
        except OSError as error:
            missing.append((rel, str(error)))
            continue
        # O_APPEND appends in place on the existing inode, so every hard link
        # to this file (busybox applets) observes the signed tail.
        with open(path, "ab") as fh:
            fh.write(blob)
            fh.write(SIG_HDR.pack(0, 0, 2, 0, 0, 0, 0, 0, len(blob)))
            fh.write(MARKER)
        appended += 1
    if missing:
        print("modsig-append: missing blob or unreadable file:",
              file=sys.stderr)
        for rel, error in missing:
            print(f"  {rel}: {error}", file=sys.stderr)
        return 1
    print(f"modsig-append: appended {appended} modsig(s), skipped {skipped}")
    return 0


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name, needs_sigs in (("fixup", False), ("append", True)):
        p = sub.add_parser(name)
        p.add_argument("--root", required=True)
        p.add_argument("--list", required=True)
        if needs_sigs:
            p.add_argument("--sigs", required=True)
    args = parser.parse_args()
    if args.cmd == "fixup":
        return cmd_fixup(args)
    return cmd_append(args)


if __name__ == "__main__":
    sys.exit(main())
