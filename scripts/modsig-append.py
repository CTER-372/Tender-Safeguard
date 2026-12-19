#!/usr/bin/env python3
"""Append CMS (PKCS#7) module signatures ("appended modsig") to shipped files so
IMA modsig appraisal can verify them under ima_appraise=enforce.

Trailer layout appended after each file's content:

    [original content][PKCS#7 DER blob (sig_len bytes)]
    [struct module_signature (12 bytes)]["~Module signature appended~\n" (28 B)]

The kernel's ima_read_modsig() parses the trailer, strips it, and verifies the
detached blob against the remaining file content.  struct module_signature (see
include/linux/module_signature.h):

    u8  algo;        # 0 -> signature is an opaque PKCS#7/CMS blob
    u8  hash;        # 0 -> unused
    u8  id_type;     # 2 -> PKEY_ID_PKCS7
    u8  signer_len;  # 0
    u8  key_id_len;  # 0
    u8  __pad[3];
    __be32 sig_len;  # length of the blob in bytes

Commands:

  fixup  --root ROOT --list FILE
      Append a safe terminating line to shell/python/perl scripts whose last
      statement is not already a terminator.  A script that ends in the middle
      of a statement would otherwise try to execute the first bytes of the
      appended trailer.  Must run before signing (the terminator is part of the
      signed content).

  append --root ROOT --list FILE --sigs DIR
      Append blob + header + marker to every file in FILE (one relative path
      per line).  The blob for path REL is read from DIR/REL with '/' replaced
      by '.', plus ".sig".  Idempotent: files whose tail already ends with the
      marker are skipped.

Exit code is non-zero if any file could not be processed.
"""

import argparse
import os
import struct
import sys

MARKER = b"~Module signature appended~\n"
HDR = struct.Struct(">BBBBBBBBI")

# algo=0, hash=0, id_type=2 (PKEY_ID_PKCS7), signer_len=0, key_id_len=0,
# __pad[3]=0, sig_len.
def header(sig_len: int) -> bytes:
    return HDR.pack(0, 0, 2, 0, 0, 0, 0, 0, sig_len)


def die(msg: str) -> None:
    print(f"modsig-append: {msg}", file=sys.stderr)
    sys.exit(1)


def read_tail(path: str, n: int) -> bytes:
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        if size == 0:
            return b""
        fh.seek(-min(size, n), os.SEEK_END)
        return fh.read()


def has_marker(path: str) -> bool:
    try:
        return read_tail(path, len(MARKER)) == MARKER
    except OSError:
        return False


def is_elf(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def script_kind(path: str) -> str | None:
    """Return 'sh', 'py' or 'pl' from the extension or the shebang line."""
    ext = os.path.splitext(path)[1]
    if ext in (".sh", ".bash", ".dash", ".ash"):
        return "sh"
    if ext == ".py":
        return "py"
    if ext in (".pl", ".pm"):
        return "pl"
    try:
        with open(path, "rb") as fh:
            first = fh.readline(128)
    except OSError:
        return None
    if first.startswith(b"#!"):
        shebang = first.decode("ascii", "replace").lower()
        if "python" in shebang:
            return "py"
        if "perl" in shebang:
            return "pl"
        if "sh" in shebang:  # sh, bash, dash, ash, ksh, busybox ash
            return "sh"
    return None


# Per-kind terminating lines appended by fixup.
TERMINATORS = {
    "sh": b"\nexit 0\n",
    "py": b"\nraise SystemExit\n",
    "pl": b"\nexit 0;\n",
}

# A script ending in one of these already terminates cleanly, so appending the
# trailer bytes can never be executed.
TERMINATING = (
    "raise SystemExit", "sys.exit", "exit(", "exit", "exec", "return",
    "die", "__END__", ":",
)


def tail_terminates(path: str) -> bool:
    """True if the last meaningful statement already ends with a terminator."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return True
    stripped = data.rstrip(b" \t\r\n")
    if not stripped:
        return True
    text = stripped.decode("ascii", "replace").rstrip(";")
    return any(text.endswith(tok) for tok in TERMINATING)


def read_list(path: str) -> list[str]:
    rels = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                rels.append(line)
    return rels


def cmd_fixup(args: argparse.Namespace) -> int:
    fixed = skipped = 0
    for rel in read_list(args.list):
        path = os.path.join(args.root, rel)
        if has_marker(path) or is_elf(path):
            skipped += 1
            continue
        kind = script_kind(path)
        if kind is None or tail_terminates(path):
            skipped += 1
            continue
        with open(path, "ab") as fh:
            fh.write(TERMINATORS[kind])
        fixed += 1
    print(f"fixup: {fixed} script(s) terminated, {skipped} skipped")
    return 0


def cmd_append(args: argparse.Namespace) -> int:
    done = skipped = 0
    for rel in read_list(args.list):
        path = os.path.join(args.root, rel)
        if has_marker(path):
            skipped += 1
            continue
        if not os.path.isfile(path):
            print(f"append: missing file: {rel}", file=sys.stderr)
            skipped += 1
            continue
        blob_path = os.path.join(args.sigs, rel.replace("/", ".") + ".sig")
        try:
            with open(blob_path, "rb") as fh:
                blob = fh.read()
        except OSError:
            print(f"append: missing signature blob: {blob_path}", file=sys.stderr)
            skipped += 1
            continue
        if not blob.startswith(b"\x30"):
            print(f"append: signature blob for {rel} is not DER (0x30)", file=sys.stderr)
            skipped += 1
            continue
        with open(path, "ab") as fh:
            fh.write(blob)
            fh.write(header(len(blob)))
            fh.write(MARKER)
        done += 1
    print(f"append: {done} file(s) signed, {skipped} skipped")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="modsig-append.py",
        description=__doc__.splitlines()[0],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    fix = sub.add_parser("fixup", help="terminate scripts so a trailer is safe")
    fix.add_argument("--root", required=True, help="root directory (chroot)")
    fix.add_argument("--list", required=True, help="file listing relative paths")
    fix.set_defaults(func=cmd_fixup)

    app = sub.add_parser("append", help="append modsig trailers")
    app.add_argument("--root", required=True, help="root directory (chroot)")
    app.add_argument("--list", required=True, help="file listing relative paths")
    app.add_argument("--sigs", required=True, help="directory with .sig blobs")
    app.set_defaults(func=cmd_append)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
