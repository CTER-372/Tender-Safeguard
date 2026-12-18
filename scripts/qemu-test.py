#!/usr/bin/env python3
"""Boot the distribution, preload linux-panic, and verify a real QEMU panic."""

import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
LOG = DIST / "qemu-boot.log"
PPM = Path(f"/tmp/tender-safeguard-panic-{os.getpid()}.ppm")
PNG = DIST / "panic-screen.png"
MONITOR = Path(f"/tmp/tender-safeguard-qemu-{os.getpid()}.monitor")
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
            return
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited with status {process.returncode}")
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {marker!r}")


def wait_pattern(process, pattern, timeout):
    """Wait for a regex that appears after the current transcript position."""
    start = len(transcript)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        read_output(process)
        match = re.search(pattern, transcript[start:])
        if match:
            return match
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited with status {process.returncode}")
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for pattern {pattern!r}")


def send(process, command):
    process.stdin.write(command.encode() + b"\n")
    process.stdin.flush()


def screendump():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(MONITOR))
        client.recv(4096)
        client.sendall(f"screendump {PPM}\n".encode())
        time.sleep(1)
        client.recv(4096)


def save_png_and_check():
    data = PPM.read_bytes()
    header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+(\d+)\s", data)
    if not header:
        raise RuntimeError("QEMU did not produce a valid PPM screenshot")
    width, height, depth = map(int, header.groups())
    if depth != 255:
        raise RuntimeError("unexpected screenshot color depth")
    pixels = data[header.end():]
    if len(pixels) != width * height * 3:
        raise RuntimeError("truncated screenshot")

    blue = 0
    white = 0
    rows = []
    for y in range(height):
        row = pixels[y * width * 3:(y + 1) * width * 3]
        rows.append(b"\0" + row)
        for x in range(0, len(row), 3):
            red, green, blue_value = row[x:x + 3]
            if blue_value > 80 and blue_value > red * 1.5 and blue_value > green * 1.5:
                blue += 1
            if red > 180 and green > 180 and blue_value > 180:
                white += 1

    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
    png += chunk(b"IEND", b"")
    PNG.write_bytes(png)

    blue_ratio = blue / (width * height)
    if blue_ratio < 0.30 or white < 100:
        raise RuntimeError(f"panic screen not detected: blue={blue_ratio:.1%}, white_pixels={white}")
    print(f"\nPASS: panic screen detected ({blue_ratio:.1%} blue, {white} white pixels)")


def prepare_unsigned_module(work):
    """Return a temporary initramfs containing a stripped, renamed .ko.

    The source nf_reject_ipv4 module has no dependencies.  Removing both the
    signature trailer and the name in .modinfo proves that loading depends on
    the signature, not on a module-name allowlist.
    """
    if os.environ.get("TEST_UNSIGNED_MODULE") != "1":
        return DIST / "initramfs.img", None
    source = work / "source.img"
    shutil.copy2(DIST / "initramfs.img", source)
    root = work / "rootfs"
    root.mkdir()
    subprocess.run(f"gzip -dc {source} | (cd {root} && cpio -idm --quiet)",
                   shell=True, check=True)
    release = subprocess.check_output(
        ["make", "-s", "-C", "/tmp/tender-safeguard-build/linux-7.4-rc6",
         "kernelrelease"], text=True).strip()
    relpath = (f"lib/modules/{release}/kernel/net/ipv4/netfilter/"
               "nf_reject_ipv4.ko")
    module = root / relpath
    data = module.read_bytes()
    magic = b"~Module signature appended~\n"
    if not data.endswith(magic):
        raise RuntimeError("expected signed module trailer was not found")
    trailer_at = len(data) - len(magic) - 12
    signature_len = struct.unpack(">I", data[trailer_at:trailer_at + 4])[0]
    data = data[:trailer_at - signature_len]
    if data.endswith(magic):
        raise RuntimeError("failed to remove module signature")
    old_modinfo_name = b"name=nf_reject_ipv4\0"
    new_modinfo_name = b"name=xx_third_party\0"
    # The actual load name lives in .gnu.linkonce.this_module; .modinfo name=
    # is only informational.  Rename both fixed-width occurrences.
    old_module_name = b"nf_reject_ipv4\0"
    new_module_name = b"xx_third_party\0"
    if (len(old_modinfo_name) != len(new_modinfo_name)
            or len(old_module_name) != len(new_module_name)
            or old_modinfo_name not in data
            or data.count(old_module_name) < 2):
        raise RuntimeError("could not rename both test module name fields")
    data = data.replace(old_modinfo_name, new_modinfo_name)
    data = data.replace(old_module_name, new_module_name)
    module = root / "tmp/tender-third-party.ko"
    module.write_bytes(data)
    os.chmod(module, 0o644)
    output = work / "test-initramfs.img"
    with output.open("wb") as stream:
        pack = subprocess.Popen(
            f"cd {root} && find . -print | LC_ALL=C sort | "
            "cpio -o -H newc --reproducible --owner=0:0 --quiet | gzip -9n",
            shell=True, stdout=stream)
        if pack.wait() != 0:
            raise RuntimeError("could not repack module-test initramfs")
    return output, root


def main():
    for name in ("bzImage", "initramfs.img", "crash-initramfs.img"):
        if not (DIST / name).is_file():
            raise RuntimeError(f"missing {DIST / name}; run make first")

    work = Path(tempfile.mkdtemp(prefix="tender-module-test-"))
    initrd, _ = prepare_unsigned_module(work)
    MONITOR.unlink(missing_ok=True)
    PPM.unlink(missing_ok=True)
    PNG.unlink(missing_ok=True)
    command = [
        "qemu-system-x86_64", "-m", "1536M", "-smp", "2", "-vga", "std",
        "-display", "none", "-serial", "stdio", "-monitor", f"unix:{MONITOR},server,nowait",
        "-no-reboot", "-kernel", str(DIST / "bzImage"), "-initrd", str(initrd),
        "-append", os.environ.get(
            "QEMU_APPEND",
            "console=tty0 console=ttyS0 crashkernel=512M ima_appraise=log desktop=0",
        ),
    ]
    process = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        bufsize=0,
    )
    try:
        wait_for(process, "hpycd: ready", 120)
        wait_for(process, "restricted# ", 20)
        print("\nPASS: mainline kernel booted into a restricted shell")

        # The initramfs table recorded vmwgfx's digest when the module was
        # built; the kernel must have matched it and fixed the domain there.
        send(process, "cat /proc/cter_module_domains")
        wait_pattern(process,
                     rb"vmwgfx\s+(privileged|restricted)-domain\s+verified\s+matched",
                     15)
        print("PASS: vmwgfx was assigned a CTER domain from the signed module table")

        send(process, "grep '^12' /proc/cter_capabilities")
        wait_pattern(process, rb"12\s+yes\s+no", 15)
        print("PASS: kernel hooking is disabled for the restricted domain")

        send(process, "hpycctl status")
        status = wait_pattern(process, rb'\{"ok":true.*"kernel":true.*"rules":\d+', 20)
        if b'"mode":"enforce"' not in status.group(0):
            raise RuntimeError("HPYC is not in enforce mode")
        print("PASS: HPYC daemon, built-in kernel control plane and rules are active")

        send(process, "hpycctl scan /tmp")
        denied = wait_pattern(process, rb'\{"ok":false[^}]*\}', 15)
        if b'tender-root' not in denied.group(0):
            raise RuntimeError("unexpected HPYC denial response")
        print("PASS: restricted HPYC queries are allowed but management scans are denied")

        send(process, "linux-panic status")
        wait_for(process, "READY=yes", 20)
        if b"KERNEL_RELEASE=7.4.0-rc6-tender-safeguard" not in transcript:
            raise RuntimeError("unexpected mainline kernel release")
        print("PASS: linux-panic crash kernel is preloaded")

        # 1. The interactive session holds no capability at all.
        send(process, "awk '/^CapEff/{print ($2==\"0000000000000000\")?\"ZERO_OK_STEP1\":\"ZERO_BAD_STEP1\"}' "
                      "/proc/self/status")
        wait_for(process, "ZERO_OK_STEP1", 15)
        print("PASS: restricted root has an empty capability set")

        # 2. The policy file cannot be rewritten from the restricted session.
        send(process, "sed -i s/root/guest/ /etc/tender-safeguard/admins 2>/dev/null; echo TAMPER_SED=$?")
        tamper = wait_pattern(process, rb"TAMPER_SED=(\d+)", 10)
        if tamper.group(1) == b"0":
            raise RuntimeError("the admin list was rewritten from the restricted shell")
        send(process, "cat /etc/tender-safeguard/admins")
        wait_pattern(process, rb"\nroot\r?\n", 10)
        print("PASS: the admin list cannot be rewritten by the restricted root")

        # 3. Ring 0 entry points are refused.
        send(process, "mount -t tmpfs probe /mnt 2>/dev/null; echo MOUNT_RC=$?")
        mount_result = wait_pattern(process, rb"MOUNT_RC=(\d+)", 10)
        if mount_result.group(1) == b"0":
            raise RuntimeError("mount was not blocked in the restricted shell")
        send(process, "kexec -p -u 2>/dev/null; echo KEXEC_RC=$?")
        kexec_result = wait_pattern(process, rb"KEXEC_RC=(\d+)", 10)
        if kexec_result.group(1) == b"0":
            raise RuntimeError("kexec was not blocked in the restricted shell")
        print("PASS: mount and kexec are blocked for the restricted root")

        # An explicitly empty -c request is still a one-shot command, not an
        # interactive root shell, and must release the session immediately.
        start = len(transcript)
        send(process, "tender-root -c ''; echo EMPTY_C_RC=$?")
        empty_rc = wait_pattern(process, rb"\r?\nEMPTY_C_RC=(\d+)\r?\n", 20)
        if (empty_rc.group(1) != b"0"
                or b"full root session" in transcript[start:]):
            raise RuntimeError("tender-root -c '' did not complete as a one-shot command")
        print("PASS: empty -c request exits without opening an interactive root shell")

        # 3. An administrator gets a temporary full root session.
        send(process, "tender-root")
        wait_for(process, "full-root# ", 20)
        send(process, "awk '/^CapEff/{print ($2==\"0000000000000000\")?\"FULL_BAD_STEP3\":\"FULL_OK_STEP3\"}' "
                      "/proc/self/status")
        wait_for(process, "FULL_OK_STEP3", 15)
        print("PASS: tender-root granted a full root session to the administrator")

        send(process, "hpycctl scan /tmp")
        wait_pattern(process, rb'\{"ok":true[^}]*"scanned":\d+[^}]*\}', 30)
        print("PASS: full-root HPYC management scan is allowed")

        # The signed test module tries to register a kprobe three times.  A
        # restricted module must be refused each time and unloaded once its
        # five second violation budget is spent.
        start = len(transcript)
        send(process, "insmod /usr/lib/tender-safeguard/cter-domain-test.ko; "
                      "echo DOMAIN_LOAD_RC=$?")
        domain_load = wait_pattern(process, rb"DOMAIN_LOAD_RC=(\d+)", 20)
        if not domain_load or domain_load.group(1) != b"0":
            raise RuntimeError("the signed domain test module did not load")
        send(process, "sleep 3; test ! -d /sys/module/cter_domain_test; "
                      "echo DOMAIN_GONE=$?")
        domain_gone = wait_pattern(process, rb"DOMAIN_GONE=(\d+)", 20)
        if not domain_gone or domain_gone.group(1) != b"0":
            raise RuntimeError(
                "a restricted module was not unloaded after three violations")
        window = transcript[start:].decode(errors="replace")
        if window.count("audit: deny module=cter_domain_test "
                        "domain=restricted-domain capability=12") < 3:
            raise RuntimeError("the capability refusals were not audited")
        if "audit: unloaded module=cter_domain_test result=0" not in window:
            raise RuntimeError("the violation-triggered unload was not audited")
        print("PASS: restricted module refused kprobes and unloaded after three violations")

        # 4. A non-administrator account is refused by the same command.
        send(process, "chpst -u guest tender-root; echo DENY_RC=$?")
        wait_pattern(process, rb"DENY_RC=\d+", 20)
        if "refused" not in transcript[-4096:].decode(errors="replace"):
            raise RuntimeError("a non-administrator account was not refused")
        print("PASS: guest account is refused by tender-root")

        # Init pre-creates this root-owned directory, so the guest cannot
        # replace it with a link before the desktop performs mode changes.
        start = len(transcript)
        send(process, "chpst -u guest sh -c 'ln -sfn /usr/bin/vmtoolsd /tmp/.X11-unix; "
                      "[ -L /tmp/.X11-unix ] && echo RUNTIME_LINK_BAD || "
                      "echo RUNTIME_DIR_SAFE'; echo RUNTIME_LINK_RC=$?")
        runtime = wait_pattern(process, rb"\r?\n(RUNTIME_LINK_BAD|RUNTIME_DIR_SAFE)\r?\n", 15)
        if runtime.group(1) != b"RUNTIME_DIR_SAFE":
            raise RuntimeError("guest could replace /tmp/.X11-unix with a symlink")
        print("PASS: guest cannot replace the pre-created X11 runtime directory")

        start = len(transcript)
        send(process, "chpst -u guest sh -c 'rm -f /run/tender-root.lock; "
                      "ln -s /usr/bin/vmtoolsd /run/tender-root.lock' "
                      ">/tmp/lock-attack.out 2>&1; echo LOCK_ATTACK_RC=$?; "
                      "stat -c 'LOCK_MODE=%a LOCK_OWNER=%U' /run/tender-root.lock")
        wait_pattern(process, rb"LOCK_ATTACK_RC=(\d+)[\s\S]*?"
                              rb"LOCK_MODE=(\d+) LOCK_OWNER=(\w+)", 15)
        lock_mode = re.search(rb"LOCK_MODE=(\d+) LOCK_OWNER=(\w+)", transcript[start:])
        if lock_mode.groups() != (b"600", b"root"):
            raise RuntimeError("guest could replace the privileged session lock")
        print("PASS: guest cannot replace or pre-create the privileged session lock")

        # A setuid-root copy gives the guest euid 0 but keeps ruid/suid 1000.
        # Effective UID alone must not make it an administrator: otherwise a
        # compromised setuid entry point could ask privd for full capabilities.
        high_security = b"tender_ima=enforce" in command[-1].encode()
        if not high_security:
            send(process, "cp /usr/bin/tender-root /tmp/tender-root-suid && "
                          "chmod 4755 /tmp/tender-root-suid; echo SUID_SETUP_RC=$?")
            wait_pattern(process, rb"SUID_SETUP_RC=0", 15)
            # Start the guest while this shell can still call setgroups.  It
            # waits for the console lock to be released after the root exit.
            send(process, "rm -f /tmp/root-exited /tmp/suid-test.out; "
                          "(chpst -u guest sh -c 'while [ ! -e /tmp/root-exited ]; "
                          "do sleep 0.1; done; /tmp/tender-root-suid -c "
                          "\"echo SUID_ROOT_RAN\"; echo SUID_DENY_RC=$?' "
                          ">/tmp/suid-test.out 2>&1) &")

        # 5. Leaving the elevated shell returns to the restricted session and
        #    releases the supervisor's console lock before the nested request.
        send(process, "exit")
        send(process, "awk '/^CapEff/{print ($2==\"0000000000000000\")?\"ZERO_OK_STEP5\":\"ZERO_BAD_STEP5\"}' "
                      "/proc/self/status")
        wait_for(process, "ZERO_OK_STEP5", 20)
        print("PASS: exiting the full root session drops privileges again")

        if not high_security:
            # A redirected stdout must not make an interactive stdin disappear.
            # The command reads the serial TTY while output goes to a file.
            start = len(transcript)
            send(process, "rm -f /tmp/stdin-test.out; tender-root -c "
                          "'read line; echo STDIN_GOT=$line' >/tmp/stdin-test.out 2>&1; "
                          "echo STDIN_RC=$?")
            deadline = time.monotonic() + 20
            while (time.monotonic() < deadline
                   and b"tender-root: granted" not in transcript[start:]):
                read_output(process)
                if process.poll() is not None:
                    raise RuntimeError("QEMU exited during stdin privilege test")
                time.sleep(0.05)
            if b"tender-root: granted" not in transcript[start:]:
                raise TimeoutError("one-shot privileged command was not granted")
            send(process, "INPUT_FROM_TTY")
            stdin_rc = wait_pattern(process, rb"STDIN_RC=(\d+)", 20)
            if stdin_rc.group(1) != b"0":
                raise RuntimeError("privileged stdin test command failed")
            send(process, "cat /tmp/stdin-test.out")
            wait_pattern(process, rb"\r?\nSTDIN_GOT=(?!\$)([^\r\n]*)", 15)
            stdin_output = re.search(rb"\r?\nSTDIN_GOT=(?!\$)([^\r\n]*)", transcript[start:])
            if not stdin_output or b"INPUT_FROM_TTY" not in stdin_output.group(1):
                raise RuntimeError("one-shot root command did not inherit TTY stdin: "
                                   + stdin_output.group(0).decode(errors="replace"))
            print("PASS: one-shot root commands preserve TTY stdin with redirected stdout")

            start = len(transcript)
            send(process, ": >/tmp/root-exited; while ! grep -q SUID_DENY_RC "
                          "/tmp/suid-test.out 2>/dev/null; do sleep 0.2; done; "
                          "echo ===SUID_OUT===; cat /tmp/suid-test.out; echo ===SUID_END===")
            end_pattern = rb"\r?\n===SUID_END===\r?\n"
            deadline = time.monotonic() + 25
            while (time.monotonic() < deadline
                   and re.search(end_pattern, transcript[start:]) is None):
                read_output(process)
                if process.poll() is not None:
                    raise RuntimeError("QEMU exited during setuid authorization test")
                time.sleep(0.05)
            if re.search(end_pattern, transcript[start:]) is None:
                raise TimeoutError("setuid authorization result was not printed")
            output = transcript[start:].replace(b"\r", b"")
            output_start = output.rfind(b"\n===SUID_OUT===\n")
            output_end = output.rfind(b"\n===SUID_END===\n")
            if output_start < 0 or output_end < output_start:
                raise RuntimeError("could not locate the actual setuid test output")
            window = output[output_start + len(b"\n===SUID_OUT===\n"):output_end]
            suid_result = re.search(rb"SUID_DENY_RC=(\d+)", window)
            if (not suid_result or suid_result.group(1) == b"0"
                    or b"SUID_ROOT_RAN" in window or b"refused" not in window):
                raise RuntimeError("guest with euid 0 was accepted as administrator: "
                                   + window.decode(errors="replace"))
            print("PASS: guest real UID is rejected even through a setuid-root request")

        # 6. Signature policy.  The default boot measures/logs but must not
        #    turn the four CTER certificates into an execution whitelist.
        #    QEMU_APPEND with tender_ima=enforce selects the optional
        #    signature-only policy instead.
        start = len(transcript)
        send(process, "printf '#!/bin/sh\\necho UNSIGNED_RAN\\n' > /tmp/u.sh")
        send(process, "chmod +x /tmp/u.sh; /tmp/u.sh; echo URC=$?")
        urc = wait_pattern(process, rb"URC=(\d+)", 10)
        window = transcript[start:]
        if high_security:
            if urc.group(1) == b"0":
                raise RuntimeError("unsigned script executed in high-security mode")
            if b"IMA-signature-required" not in window or b"/tmp/u.sh" not in window:
                raise RuntimeError("no IMA appraisal denial recorded for unsigned script")
            print("PASS: unsigned programs are refused in explicit high-security mode")

            # Desktop binaries are dynamically linked.  Signing only files with
            # an execute bit would omit their libraries and fail MMAP_CHECK.
            start = len(transcript)
            send(process, "dbus-send --system --print-reply "
                           "--dest=org.freedesktop.DBus /org/freedesktop/DBus "
                           "org.freedesktop.DBus.ListNames >/dev/null; echo DYNAMIC_RC=$?")
            dynamic = wait_pattern(process, rb"DYNAMIC_RC=(\d+)", 20)
            if dynamic.group(1) != b"0" or b"IMA-signature-required" in transcript[start:]:
                raise RuntimeError("signed dynamic program or shared library was refused")
            print("PASS: signed dynamic programs and their shared libraries execute")
        else:
            if urc.group(1) != b"0" or b"UNSIGNED_RAN\r\n" not in window:
                raise RuntimeError("an unsigned script was blocked by the default policy")
            # A copied ELF has no security.ima xattr in tmpfs.  This exercises
            # both bprm and mmap appraisal paths, unlike a shell script alone.
            # Keep the BusyBox basename: unlike a normal standalone program,
            # it selects its applet from argv[0].  The new /tmp file has no
            # security.ima xattr even though /bin/busybox was signed at build.
            send(process, "cp /bin/busybox /tmp/busybox && chmod 755 /tmp/busybox; "
                          "/tmp/busybox echo THIRD_PARTY_ELF_OK; echo ERC=$?")
            erc = wait_pattern(process, rb"ERC=(\d+)", 15)
            if erc.group(1) != b"0" or b"THIRD_PARTY_ELF_OK" not in transcript[start:]:
                raise RuntimeError("an unsigned ELF was blocked by the default policy")
            print("PASS: unsigned scripts and ELF executables run under the default log policy")

            if os.environ.get("TEST_UNSIGNED_MODULE") == "1":
                start = len(transcript)
                # Single quotes keep the restricted shell from expanding $?
                # before tender-root passes the string to its own shell.
                send(process, "tender-root -c 'insmod /tmp/tender-third-party.ko "
                              ">/tmp/insmod.out 2>&1; echo INSMOD_RC=$?; "
                              "test ! -d /sys/module/xx_third_party; echo ABSENT_RC=$?'")
                module_result = wait_pattern(
                    process, rb"INSMOD_RC=(\d+)[\s\S]*?ABSENT_RC=(\d+)", 25)
                if module_result.group(1) == b"0":
                    raise RuntimeError(
                        "unsigned kernel module was loaded despite module signature "
                        "enforcement")
                if module_result.group(2) != b"0":
                    raise RuntimeError(
                        "rejected kernel module still left a live module behind")
                window = transcript[start:].decode(errors="replace")
                if "Loading of unsigned module is rejected" not in window:
                    raise RuntimeError(
                        "no module signature rejection recorded: " + window[-1500:])
                print("PASS: unsigned kernel modules are rejected outright")

        # 7. Panic from the full root session reaches the crash kernel.
        send(process, "tender-root")
        wait_for(process, "full-root# ", 20)
        send(process, "echo c > /proc/sysrq-trigger")
        wait_for(process, "Kernel panic", 20)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            read_output(process)
            time.sleep(0.05)
        screendump()
        save_png_and_check()
        print("PASS: QEMU panic and crash-kernel handoff completed")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        read_output(process)
        LOG.write_bytes(transcript)
        MONITOR.unlink(missing_ok=True)
        PPM.unlink(missing_ok=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        LOG.write_bytes(transcript)
        print(f"\nFAIL: {error}", file=sys.stderr)
        sys.exit(1)
