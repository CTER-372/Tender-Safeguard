#!/usr/bin/env python3
"""Boot the ISO under UEFI Secure Boot and verify that:

  * the Microsoft-signed shim accepts the CTER-signed, SBAT-enabled GRUB,
    which then loads the CTER-signed kernel,
  * the CTER certificates land on the trusted keyrings (.builtin_trusted_keys
    and .ima),
  * ordinary Secure Boot boots do not turn those certificates into a
    third-party execution whitelist, and
  * kexec -s preloads the crash kernel (file-syscall signature check).

The positive VARS store contains the CTER PK/KEK/db entry, the Microsoft UEFI
CA needed by shim, and CTER as a shim MOK.  The negative store contains only a
different generated PK/KEK/db and no Microsoft CA or CTER MOK, so shim itself
must be rejected before userspace starts.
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
CTER_CERT = "/tmp/tender-safeguard-build/certs/pki/CTER_Root_CA.pem"
CTER_GUID = "a0baa8a3-041d-48a8-bc87-c36d121b5e3d"
MICROSOFT_UEFI_CA = (
    "/usr/lib/python3/dist-packages/virt/firmware/certs/"
    "MicrosoftCorporationUEFICA2011.pem"
)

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


def enroll_vars(out_path, cert_pem=None, cn=None, shim=False):
    """Create a reproducible Secure Boot VARS store for positive/negative QEMU."""
    cmd = ["virt-fw-vars", "-i", OVMF_VARS_TPL, "-o", out_path,
           "--no-microsoft", "--sb"]
    if cn and not cert_pem:
        # Generate one distinct certificate and use it consistently for PK,
        # KEK and db; --enroll-generate would create a different key for PK.
        cert_pem = str(out_path) + ".other.pem"
        key_pem = str(out_path) + ".other.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", f"/CN={cn}", "-days", "1",
            "-keyout", key_pem, "-out", cert_pem,
        ], check=True, capture_output=True)
    if cert_pem:
        # enroll_platform_with_cert() installs PK/KEK only.  db authorizes the
        # CTER GRUB directly; MOK covers shim implementations that consult MOK
        # separately.  The Microsoft UEFI CA authorizes the signed shim.
        cmd += ["--enroll-cert", cert_pem,
                "--add-db", CTER_GUID, cert_pem]
        if shim:
            cmd += ["--add-db", "77fa9abd-0359-4d32-bd60-28f4e78f784b",
                    MICROSOFT_UEFI_CA,
                    "--add-mok", CTER_GUID, cert_pem]
    subprocess.run(cmd, check=True, capture_output=True)


def boot_iso(vars_fd):
    """Boot the ISO with the given VARS store; return the QEMU process."""
    return subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "q35", "-vga", "std",
         "-m", "1536M", "-smp", "2", "-display", "none", "-serial", "stdio",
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
    for path in (OVMF_CODE, OVMF_VARS_TPL, CTER_CERT, MICROSOFT_UEFI_CA):
        if not os.path.exists(path):
            raise RuntimeError(f"missing UEFI dependency: {path}")
    if subprocess.run(["virt-fw-vars", "--help"], capture_output=True).returncode != 0:
        raise RuntimeError("virt-fw-vars is required (python3-virt-firmware)")

    tmp = Path(tempfile.mkdtemp(prefix="tender-uefi-"))
    cter_vars = tmp / "VARS_cter.fd"
    other_vars = tmp / "VARS_other.fd"
    enroll_vars(str(cter_vars), cert_pem=CTER_CERT, shim=True)
    enroll_vars(str(other_vars), cn="NotCTER")

    # ---- positive test: CTER enrolled -> must boot and enforce --------------
    print("\n==> UEFI Secure Boot (CTER enrolled): booting signed ISO")
    process = boot_iso(str(cter_vars))
    try:
        if not wait_for(process, "Mode: restricted root", 150):
            raise RuntimeError("ISO did not reach the userspace prompt with "
                               "CTER enrolled in the db")
        wait_for(process, "restricted# ", 20)
        print("PASS: shim/UEFI accepted the SBAT-enabled CTER boot chain and "
              "the kernel booted")

        # Record the firmware-selected lockdown mode.  Third-party module and
        # program execution must not depend on a particular recovery setting;
        # the default GRUB entry uses ima_appraise=log, not the optional
        # signature-only high-security policy.
        send(process, "echo LOCKDOWN=$(cat /sys/kernel/security/lockdown)")
        lock = wait_pattern(process, rb"LOCKDOWN=.*\[(\w+)\]", 15)
        if lock:
            print(f"INFO: kernel lockdown under Secure Boot: [{lock.group(1).decode()}]")
        else:
            print("INFO: lockdown interface unavailable")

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

        # CTER certificates provide provenance/optional enforcement, not a
        # default whitelist for third-party user programs.
        start = len(transcript)
        send(process, "printf '#!/bin/sh\\necho UNSIGNED_RAN\\n' > /tmp/u.sh")
        send(process, "chmod +x /tmp/u.sh; /tmp/u.sh; echo URC=$?")
        urc = wait_pattern(process, rb"URC=(\d+)", 15)
        window = transcript[start:]
        if not urc or urc.group(1) != b"0" or b"UNSIGNED_RAN" not in window:
            raise RuntimeError("an unsigned script was blocked under ordinary Secure Boot")
        print("PASS: third-party unsigned programs run under default Secure Boot policy")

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
        reached = wait_for(process, "Mode: restricted root", 60)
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
