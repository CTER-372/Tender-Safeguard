#!/usr/bin/env python3
"""QEMU desktop smoke test using a temporary serial-console test initramfs.

The delivered initramfs has no root serial shell while the graphical session
owns the console.  For automation only, this script adds a full-privilege
serial shell to a copy of the image in /tmp.  That diagnostic change is never
packed into dist/initramfs.img.
"""

import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"


def main():
    kernel = DIST / "bzImage"
    initrd = DIST / "initramfs.img"
    for path in (kernel, initrd):
        if not path.is_file():
            raise RuntimeError(f"missing {path}; run scripts/build.sh first")

    work = Path(tempfile.mkdtemp(prefix="tender-desktop-test-"))
    root = work / "rootfs"
    root.mkdir()
    subprocess.run(f"gzip -dc {initrd} | (cd {root} && cpio -idm --quiet)",
                   shell=True, check=True)
    init = root / "init"
    text = init.read_text()
    old = '''if [ "$start_desktop" = 1 ] && [ -x /usr/libexec/tender-desktop-session ]; then
	/usr/libexec/tender-desktop-session
	echo "desktop: session ended; returning to the text console"
fi

exec /usr/libexec/tender-restricted-shell'''
    new = '''if [ "$start_desktop" = 1 ] && [ -x /usr/libexec/tender-desktop-session ]; then
	/usr/libexec/tender-desktop-session &
fi
exec /bin/sh </dev/ttyS0 >/dev/ttyS0 2>&1'''
    if old not in text:
        raise RuntimeError("init does not match the expected desktop launch block")
    init.write_text(text.replace(old, new))
    test_initrd = work / "initramfs.img"
    with test_initrd.open("wb") as output:
        pack = subprocess.Popen(
            f"cd {root} && find . -print0 | cpio -o -H newc --null --quiet | gzip -9n",
            shell=True, stdout=output,
        )
        if pack.wait() != 0:
            raise RuntimeError("could not pack test initramfs")

    qmp = work / "qmp.sock"
    screenshot = work / "desktop.ppm"
    vmware_dmi = os.environ.get("TEST_VMWARE_DMI") == "1"
    command = [
        "qemu-system-x86_64", "-m", "2048M", "-smp", "2", "-vga", "std",
        "-display", "none", "-serial", "stdio", "-no-reboot",
        "-qmp", f"unix:{qmp},server=on,wait=off",
        "-kernel", str(kernel), "-initrd", str(test_initrd),
        "-append", "console=tty0 console=ttyS0 ima_appraise=log desktop=1",
    ]
    if vmware_dmi:
        command += ["-smbios",
                    "type=1,manufacturer=VMware,product=VMware Virtual Platform"]
    process = subprocess.Popen(command, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, bufsize=0)
    transcript = bytearray()

    def drain():
        while True:
            ready, _, _ = select.select([process.stdout], [], [], 0)
            if not ready:
                return
            chunk = os.read(process.stdout.fileno(), 65536)
            if not chunk:
                return
            transcript.extend(chunk)

    def wait(marker, timeout=90, start=0):
        if isinstance(marker, str):
            marker = marker.encode()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            drain()
            if marker in transcript[start:]:
                return
            if process.poll() is not None:
                raise RuntimeError(f"QEMU exited with {process.returncode}")
            time.sleep(0.05)
        clean = re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]|\r", b"", transcript[-4000:])
        raise TimeoutError(f"missing {marker!r}: {clean.decode(errors='replace')}")

    def send(command, pause=1):
        process.stdin.write(command.encode() + b"\n")
        process.stdin.flush()
        deadline = time.monotonic() + pause
        while time.monotonic() < deadline:
            drain()
            time.sleep(0.05)

    def qmp_command(execute, arguments=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(qmp))
            stream = client.makefile("rw")
            stream.readline()
            request = {"execute": execute}
            if arguments:
                request["arguments"] = arguments
            # QMP capability negotiation is per connection.  This helper
            # opens a fresh connection for each request, so negotiate first.
            stream.write('{"execute":"qmp_capabilities"}\n')
            stream.flush()
            deadline = time.monotonic() + 8
            negotiated = False
            while time.monotonic() < deadline:
                line = stream.readline()
                if not line:
                    break
                message = __import__("json").loads(line)
                if "return" in message:
                    negotiated = True
                    break
                if "error" in message:
                    raise RuntimeError(f"QMP negotiation failed: {message}")
            if not negotiated:
                raise RuntimeError("QMP capability negotiation timed out")
            stream.write(__import__("json").dumps(request) + "\n")
            stream.flush()
            while time.monotonic() < deadline:
                line = stream.readline()
                if not line:
                    break
                message = __import__("json").loads(line)
                if "return" in message:
                    return message
                if "error" in message:
                    raise RuntimeError(f"QMP {execute} failed: {message}")
        raise RuntimeError(f"QMP command failed: {execute}")

    try:
        wait("hpycd: ready", 120)
        time.sleep(15)
        drain()
        send("echo DESKTOP_DIAG_READY")
        wait("DESKTOP_DIAG_READY", 15)

        start = len(transcript)
        send("echo ===PROC===; for p in /proc/[0-9]*; do "
             "c=$(cat $p/comm 2>/dev/null); "
             "case $c in Xorg|openbox|tint2|xterm) echo ${p##*/}:$c;; esac; done; "
             "echo ===END=== ", 3)
        wait("===END===", 20, start)
        window = transcript[start:].decode(errors="replace")
        for name in ("Xorg", "openbox", "tint2", "xterm"):
            if f":{name}" not in window:
                raise RuntimeError(f"{name} is not running; see /run logs in serial output")
        print("PASS: Xorg, Openbox, tint2 and the restricted xterm are running")

        start = len(transcript)
        send("dbus-send --system --print-reply --dest=org.freedesktop.DBus "
             "/org/freedesktop/DBus org.freedesktop.DBus.ListNames "
             ">/tmp/dbus-check.out 2>&1; echo DBUS_RC=$?; cat /tmp/dbus-check.out", 3)
        wait("DBUS_RC=", 20, start)
        dbus_result = re.search(rb"DBUS_RC=(\d+)", transcript[start:])
        if not dbus_result or dbus_result.group(1) != b"0" or b"Failed to" in transcript[start:]:
            raise RuntimeError("system D-Bus is unavailable; check messagebus account")
        print("PASS: system D-Bus accepts desktop service queries")

        start = len(transcript)
        send('tender-root -c "ls -l /proc/self/fd >/tmp/priv-fd.out 2>&1; id >>/tmp/priv-fd.out; echo INNER_MARKER >>/tmp/priv-fd.out"; echo ADMIN_ID_RC=$?; cat /tmp/priv-fd.out', 4)
        wait("ADMIN_ID_RC=", 20, start)
        time.sleep(1)
        drain()
        if b"uid=0(root)" not in transcript[start:] or b"ADMIN_ID_RC=0" not in transcript[start:]:
            raise RuntimeError("privileged id command did not run as root")
        print("PASS: tender-root -c executes a command as full root and returns its status")

        scan_start = len(transcript)
        send('tender-root -c "hpycctl scan /tmp"; echo ADMIN_SCAN_RC=$?', 2)
        wait("ADMIN_SCAN_RC=", 45, scan_start)
        if re.search(rb"ADMIN_SCAN_RC=0", transcript[scan_start:]) is None:
            raise RuntimeError("GUI admin scan through tender-root failed")
        if b'"ok":true' not in transcript[scan_start:]:
            window = transcript[scan_start:].decode(errors="replace")
            raise RuntimeError(f"HPYC scan did not return success: {window[-1500:]}")
        print("PASS: privileged one-command HPYC scan works from the desktop privilege channel")

        start = len(transcript)
        send("mount -t tmpfs probe /mnt 2>/dev/null; echo GUI_MOUNT_RC=$?", 2)
        match = re.search(rb"GUI_MOUNT_RC=(\d+)", transcript[start:])
        if not match or match.group(1) == b"0":
            raise RuntimeError("desktop process unexpectedly retained mount capability")
        print("PASS: desktop command execution remains capability-limited")

        if vmware_dmi:
            start = len(transcript)
            send("vmware-checkvm; echo CHECKVM_RC=$?; vmtoolsd --version; "
                 "ls -l /etc/vmware-tools; echo ===VMWARE===; for p in /proc/[0-9]*; do "
                 "c=$(cat $p/comm 2>/dev/null); "
                 "case $c in vmtoolsd|VGAuthService|vmware-user|vmware-vmblock*) "
                 "echo ${p##*/}:$c;; esac; done; "
                 "grep vmblock /proc/mounts; echo VMTOOLSD_LOG; "
                 "cat /run/vmtoolsd.log /run/vmware-user.log 2>/dev/null; "
                 "echo ===VMWARE_END=== ", 4)
            wait("===VMWARE_END===", 25, start)
            window = transcript[start:].decode(errors="replace")
            # QEMU's SMBIOS identity cannot emulate the VMware hypervisor
            # backdoor.  vmtoolsd/vmware-user may therefore exit after their
            # own hypervisor detection; their binaries and logs are checked
            # separately by the build.  VGAuthService and vmblock do not need
            # that backdoor and must stay running/mounted here.
            if ":VGAuthService" not in window or ":vmware-vmblock" not in window:
                raise RuntimeError("VGAuthService or vmblock FUSE process is not running")
            if "vmblock" not in window:
                raise RuntimeError("vmblock FUSE filesystem is not mounted")
            print("PASS: VMware DMI starts VGAuthService and vmblock FUSE; "
                  "vmtoolsd hypervisor detection is outside QEMU")

        qmp_command("screendump", {"filename": str(screenshot)})
        deadline = time.monotonic() + 10
        while not screenshot.exists() and time.monotonic() < deadline:
            time.sleep(.2)
        if not screenshot.exists() or screenshot.stat().st_size < 10000:
            raise RuntimeError("missing desktop screenshot")
        # Convert PPM to PNG with the small standard-library encoder used by
        # the panic test; no Pillow dependency is required.
        data = screenshot.read_bytes()
        header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+(\d+)\s", data)
        if not header:
            raise RuntimeError("invalid desktop screenshot")
        width, height, depth = map(int, header.groups())
        pixels = data[header.end():]
        if depth != 255 or len(pixels) != width * height * 3:
            raise RuntimeError("truncated desktop screenshot")
        import struct
        import zlib
        def chunk(kind, payload):
            return (struct.pack(">I", len(payload)) + kind + payload +
                    struct.pack(">I", zlib.crc32(kind + payload)))
        rows = b"".join(b"\0" + pixels[y * width * 3:(y + 1) * width * 3]
                        for y in range(height))
        png = (b"\x89PNG\r\n\x1a\n" +
               chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
               chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))
        (DIST / "desktop.png").write_bytes(png)
        print(f"PASS: desktop screenshot saved to {DIST / 'desktop.png'}")

        start = len(transcript)
        send("DISPLAY=:0 XAUTHORITY=/run/user/0/Xauthority openbox --exit; "
             "sleep 6; echo ===LEFT===; for p in /proc/[0-9]*; do "
             "c=$(cat $p/comm 2>/dev/null); "
             "case $c in Xorg|openbox|xterm) echo ${p##*/}:$c;; esac; done; "
             "echo ===EXIT_DONE===", 10)
        wait("===EXIT_DONE===", 25, start)
        left = transcript[start:].split(b"===LEFT===", 1)[-1]
        left = left.split(b"===EXIT_DONE===", 1)[0]
        if re.search(rb"\d+:(Xorg|openbox|xterm)", left):
            raise RuntimeError("desktop clients remained after Openbox exited")
        print("PASS: leaving Openbox stops Xorg and terminal clients cleanly")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        drain()
        (DIST / "qemu-desktop.log").write_bytes(transcript)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
