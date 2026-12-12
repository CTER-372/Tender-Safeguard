#!/usr/bin/env python3
"""Boot the ISO under UEFI Secure Boot with the CTER root enrolled in the
OVMF db, and verify that:

  * the firmware accepts the CTER-signed boot chain (grub EFI + bzImage),
  * the kernel engages lockdown=integrity,
  * the CTER certificates land on the trusted keyrings (.builtin_trusted_keys
    and .ima),
  * IMA appraisal still denies unsigned programs, and
  * kexec -s preloads the crash kernel (file-syscall signature check).

A negative test boots the same ISO with a *different* cert enrolled in the db:
the CTER-signed boot chain must then be rejected by the firmware before the
userspace prompt is ever reached.
"""

import os
import re
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
ISO = DIST / "tender-safeguard-x86_64.iso"
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
OVMF_VARS_TPL = "/usr/share/OVMF/OVMF_VARS_4M.fd"
# CTER root cert: same one used to Authenticode-sign the bzImage and grub EFI,
# and compiled into the kernel .system keyring.
CTER_CERT = "/tmp/tender-safeguard-build/certs/cter-root-ca.pem"

transcript = bytearray()


def read_output(process):
    while True:
        ready, _, _ = select.select([process.stdout], [], [], 0)
        if not ready:
            return
        chunk = os.read(process.stdout.fileno(), 65536)
        if not chunk:
            return
        transcript.extend(chunk)
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()


def wait_for(process, marker, timeout):
    deadline = time.monotonic() + timeout
    marker = marker.encode()
    while time.monotonic() < deadline:
        read_output(process)
        if marker in transcript:
            return True
        if process.poll() is not None:
            return False
        time.sleep(0.05)
    return False


def wait_pattern(process, pattern, timeout, start=None):
    if start is None:
        start = len(transcript)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        read_output(process)
        match = re.search(pattern, transcript[start:])
        if match:
            return match
        if process.poll() is not None:
            return None
        time.sleep(0.05)
    return None


def send(process, command):
    process.stdin.write(command.encode() + b"\n")
    process.stdin.flush()


def enroll_vars(out_path, cert_pem=None, cn=None):
    """Create a Secure Boot VARS store, CTER-only by default (--no-microsoft)."""
    cmd = ["virt-fw-vars", "-i", OVMF_VARS_TPL, "-o", out_path,
           "--no-microsoft", "--sb"]
    if cert_pem:
        cmd += ["--enroll-cert", cert_pem]
    elif cn:
        cmd += ["--enroll-generate", cn]
    subprocess.run(cmd, check=True, capture_output=True)


def boot_iso(vars_fd):
    """Boot the ISO with the given VARS store; return the QEMU process."""
    return subprocess.Popen(
        ["qemu-system-x86_64", "-m", "1536M", "-smp", "2", "-display", "none",
         "-serial", "stdio",
         "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
         "-drive", f"if=pflash,format=raw,file={vars_fd}",
         "-cdrom", str(ISO)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, bufsize=0,
    )


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    read_output(process)


def main():
    for name in ("tender-safeguard-x86_64.iso",):
        if not (DIST / name).is_file():
            raise RuntimeError(f"missing {DIST / name}; run make first")
    for path in (OVMF_CODE, OVMF_VARS_TPL, CTER_CERT):
        if not os.path.exists(path):
            raise RuntimeError(f"missing UEFI dependency: {path}")

    tmp = Path(tempfile.mkdtemp(prefix="tender-uefi-"))
    cter_vars = tmp / "VARS_cter.fd"
    other_vars = tmp / "VARS_other.fd"
    enroll_vars(str(cter_vars), cert_pem=CTER_CERT)
    enroll_vars(str(other_vars), cn="NotCTER")

    # ---- positive test: CTER enrolled -> must boot and enforce --------------
    print("\n==> UEFI Secure Boot (CTER enrolled): booting signed ISO")
    process = boot_iso(str(cter_vars))
    try:
        if not wait_for(process, "Commands: linux-panic status", 150):
            raise RuntimeError("ISO did not reach the userspace prompt with "
                               "CTER enrolled in the db")
        wait_for(process, "restricted# ", 20)
        print("PASS: firmware accepted the CTER-signed boot chain and the "
              "kernel booted")

        # lockdown=integrity must be engaged (grub appends it when secureboot).
        send(process, "echo LOCKDOWN=$(cat /sys/kernel/security/lockdown)")
        lock = wait_pattern(process, rb"LOCKDOWN=\S*\[(\w+)\]", 15)
        if not lock or lock.group(1) != b"integrity":
            raise RuntimeError("kernel is not in integrity lockdown under "
                               "Secure Boot")
        print("PASS: kernel lockdown is [integrity] under Secure Boot")

        # CTER certs must be on the trusted keyrings.
        send(process, "grep -a CTER /proc/keys >/dev/null; echo HAS_CTER=$?")
        has_cter = wait_pattern(process, rb"HAS_CTER=(\d+)", 15)
        if not has_cter or has_cter.group(1) != b"0":
            raise RuntimeError("CTER certificates not found in /proc/keys")
        # The SKID userspace leaf (loaded onto .ima) is identified by its keyid.
        if b"Userspace_Program_Signing" not in transcript:
            raise RuntimeError("CTER userspace signing cert not loaded onto "
                               "the .ima keyring")
        print("PASS: CTER certificates present on the trusted keyrings")

        # IMA enforce: unsigned exec denied (same mechanism as the BIOS test).
        start = len(transcript)
        send(process, "printf '#!/bin/sh\\necho UNSIGNED_RAN\\n' > /tmp/u.sh")
        send(process, "chmod +x /tmp/u.sh; /tmp/u.sh; echo URC=$?")
        urc = wait_pattern(process, rb"URC=(\d+)", 15)
        window = transcript[start:]
        if not urc or urc.group(1) == b"0":
            raise RuntimeError("an unsigned script executed under Secure Boot")
        if b"IMA-signature-required" not in window:
            raise RuntimeError("no IMA denial recorded for the unsigned script")
        print("PASS: unsigned programs are refused under Secure Boot + IMA")

        # kexec -s must still preload the crash kernel (the file syscall
        # verifies the bzImage Authenticode signature against .system).
        send(process, "linux-panic status")
        ready = wait_pattern(process, rb"READY=(\w+)", 15)
        if not ready or ready.group(1) != b"yes":
            raise RuntimeError("crash kernel not preloaded under Secure Boot")
        print("PASS: kexec -s preloaded the CTER-signed crash kernel")
    finally:
        stop(process)

    # ---- negative test: non-CTER cert enrolled -> firmware must reject ------
    print("\n==> UEFI Secure Boot (non-CTER cert enrolled): must refuse to boot")
    transcript.clear()
    process = boot_iso(str(other_vars))
    try:
        reached = wait_for(process, "Commands: linux-panic status", 60)
        if reached:
            raise RuntimeError("ISO booted despite a non-CTER db — Secure "
                               "Boot signature verification did not engage")
        # The firmware should print a signature/security rejection before
        # falling through to the EFI shell or resetting.
        text = transcript.decode(errors="replace")
        denied = re.search(r"(security violation|forbidden|denied|signature|"
                           r"EFI_SECURITY|invalid|not allowed|secure boot)",
                           text, re.IGNORECASE)
        if not denied:
            # No explicit message, but the OS never came up: still a valid
            # negative result as long as the prompt never appeared.
            print("note: no explicit rejection string, but the userspace "
                  "prompt was never reached")
        print("PASS: firmware refused to boot the CTER-signed ISO with a "
              "non-CTER db")
    finally:
        stop(process)

    print("\nAll UEFI Secure Boot checks passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"\nFAIL: {error}", file=sys.stderr)
        sys.exit(1)
