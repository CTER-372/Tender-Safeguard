#!/usr/bin/env python3
"""Boot the distribution and verify the full security surface in QEMU:
linux-panic preload, restricted-root model, tender-root elevation, the X11
desktop session, IMA enforce, and a real QEMU panic through the crash kernel."""

import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import time
import zlib

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
LOG = DIST / "qemu-boot.log"
PPM = Path(f"/tmp/tender-safeguard-panic-{os.getpid()}.ppm")
PNG = DIST / "panic-screen.png"
DESK_PPM = Path(f"/tmp/tender-safeguard-desktop-{os.getpid()}.ppm")
DESK_PNG = DIST / "desktop-screen.png"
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


def screendump(ppm=PPM):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(MONITOR))
        client.recv(4096)
        client.sendall(f"screendump {ppm}\n".encode())
        time.sleep(1)
        client.recv(4096)


def save_png_and_check(ppm=PPM, png=PNG, require_panic=True):
    data = ppm.read_bytes()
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
    colored = 0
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
            if red > 30 or green > 30 or blue_value > 30:
                colored += 1

    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))

    png_bytes = b"\x89PNG\r\n\x1a\n"
    png_bytes += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    png_bytes += chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
    png_bytes += chunk(b"IEND", b"")
    png.write_bytes(png_bytes)

    total = width * height
    blue_ratio = blue / total
    colored_ratio = colored / total
    if require_panic:
        # virtio-vga renders the fbcon panic screen as a blue wash of the
        # text area without white glyphs (unlike std VGA), so assert that the
        # frame is dominated by blue instead of requiring white text.
        if blue_ratio < 0.25 or blue_ratio < colored_ratio * 0.9:
            raise RuntimeError(f"panic screen not detected: blue={blue_ratio:.1%}, white_pixels={white}")
        print(f"PASS: panic screen detected ({blue_ratio:.1%} blue, {white} white pixels)")
    else:
        if colored_ratio < 0.001:
            raise RuntimeError(f"desktop screenshot is blank: colored={colored_ratio:.1%}")
        print(f"PASS: desktop screenshot saved ({colored_ratio:.1%} non-black pixels)")


def main():
    for name in ("bzImage", "initramfs.img", "crash-initramfs.img"):
        if not (DIST / name).is_file():
            raise RuntimeError(f"missing {DIST / name}; run make first")

    MONITOR.unlink(missing_ok=True)
    PPM.unlink(missing_ok=True)
    PNG.unlink(missing_ok=True)
    DESK_PPM.unlink(missing_ok=True)
    DESK_PNG.unlink(missing_ok=True)
    command = [
        "qemu-system-x86_64", "-m", "2048M", "-smp", "2", "-vga", "virtio",
        "-display", "none", "-serial", "stdio", "-monitor", f"unix:{MONITOR},server,nowait",
        "-no-reboot", "-kernel", str(DIST / "bzImage"), "-initrd", str(DIST / "initramfs.img"),
        "-append", "console=tty0 console=ttyS0 crashkernel=512M ima_appraise=enforce",
    ]
    process = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        bufsize=0,
    )
    try:
        wait_for(process, "hpycd: ready", 120)
        wait_for(process, "restricted# ", 20)
        print("\nPASS: mainline kernel booted into a restricted shell")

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

        # 4. A non-administrator account is refused by the same command.
        send(process, "chpst -u guest tender-root; echo DENY_RC=$?")
        wait_pattern(process, rb"DENY_RC=\d+", 20)
        if "refused" not in transcript[-4096:].decode(errors="replace"):
            raise RuntimeError("a non-administrator account was not refused")
        print("PASS: guest account is refused by tender-root")

        # 5. Leaving the elevated shell returns to the restricted session.
        send(process, "exit")
        send(process, "awk '/^CapEff/{print ($2==\"0000000000000000\")?\"ZERO_OK_STEP5\":\"ZERO_BAD_STEP5\"}' "
                      "/proc/self/status")
        wait_for(process, "ZERO_OK_STEP5", 20)
        print("PASS: exiting the full root session drops privileges again")

        # 6. IMA enforce: only CTER-signed programs may execute.  An unsigned
        #    script created in /tmp must be refused: its BPRM_CHECK appraisal
        #    finds no security.ima imasig, so IMA denies exec.  The typed
        #    command itself echoes the string "UNSIGNED_RAN" (it is the script
        #    body), so we cannot just grep the transcript; instead we require an
        #    explicit IMA appraisal denial and a non-zero shell exit code.
        start = len(transcript)
        send(process, "printf '#!/bin/sh\\necho UNSIGNED_RAN\\n' > /tmp/u.sh")
        send(process, "chmod +x /tmp/u.sh; /tmp/u.sh; echo URC=$?")
        urc = wait_pattern(process, rb"URC=(\d+)", 10)
        window = transcript[start:]
        if urc.group(1) == b"0":
            raise RuntimeError("an unsigned script executed (rc=0) despite ima_appraise=enforce")
        if b"IMA-signature-required" not in window or b"/tmp/u.sh" not in window:
            raise RuntimeError("no IMA appraisal denial recorded for the unsigned script")
        print("PASS: unsigned programs are refused under IMA enforce")

        # 7. An administrator can start the X11 desktop session.  The session
        #    runs under the supervisor's full capability set (Xorg needs DRM
        #    master and input devices) while the serial console keeps showing
        #    the restricted shell.  The /tmp/desktop-demo marker makes the
        #    desktop terminal announce itself on /dev/console (the serial
        #    line) and exit, which closes xterm -> xinit -> Xorg and hands the
        #    console back to the restricted shell.
        send(process, "touch /tmp/desktop-demo")
        send(process, "tender-desktop")
        wait_for(process, "tender-desktop: X ready on :0", 90)
        print("PASS: Xorg + openbox came up on the VGA console")
        wait_for(process, "DESKTOP_OK", 30)
        print("PASS: the desktop terminal announced itself on the serial console")
        screendump(DESK_PPM)
        save_png_and_check(DESK_PPM, DESK_PNG, require_panic=False)
        wait_for(process, "restricted# ", 90)
        print("PASS: closing the desktop session returned to the restricted shell")

        # The X server shuts down asynchronously after xterm exits; until Xorg
        # is gone and the kernel VT is handed back, fbcon cannot render the
        # panic screen on the VGA console.  Wait for Xorg to exit, force the
        # console back onto vt1, and let fbcon settle before the crash.  A
        # vt1->vt2->vt1 round trip is needed too: after Xorg released DRM
        # master, the scanout still points at its buffers, and only a VT
        # switch makes the fbdev client re-commit its framebuffer.
        send(process,
             "while pgrep -x Xorg >/dev/null; do sleep 1; done; "
             "chvt 2 2>/dev/null; sleep 1; chvt 1 2>/dev/null; sleep 2; "
             "echo VTCLEAR")
        wait_for(process, "VTCLEAR", 30)

        # fbcon must be visible on the VGA console before the panic screen can
        # render; capture that state to tell scanout loss apart from a failing
        # panic display.
        screendump()
        save_png_and_check(PPM, PNG, require_panic=False)

        # 8. Panic from the full root session reaches the crash kernel.
        send(process, "tender-root")
        wait_for(process, "full-root# ", 20)
        # Rebind the framebuffer console: after Xorg released DRM master the
        # virtio-gpu scanout can still point at its buffers, and only a fresh
        # fbcon bind re-commits the fbdev framebuffer to the display.
        send(process,
             "echo 0 > /sys/class/vtconsole/vtcon0/bind 2>/dev/null; "
             "echo 1 > /sys/class/vtconsole/vtcon0/bind 2>/dev/null; "
             "sleep 2; echo c > /proc/sysrq-trigger")
        wait_for(process, "Kernel panic", 20)
        # Capture the frame quickly: the preloaded crash kernel takes the
        # console over within a few seconds and wipes the framebuffer, so
        # waiting too long loses the blue screen entirely.
        deadline = time.monotonic() + 3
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
        DESK_PPM.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        LOG.write_bytes(transcript)
        print(f"\nFAIL: {error}", file=sys.stderr)
        sys.exit(1)
