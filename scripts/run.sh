#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
MEMORY="${MEMORY:-2048M}"
CPUS="${CPUS:-2}"
CMDLINE="console=tty0 console=ttyS0 crashkernel=512M ima_appraise=enforce"
# virtio-gpu is needed so Xorg's modesetting driver finds a DRM device; the
# kernel ships DRM_VIRTIO_GPU with KMS built in.
QEMU=(qemu-system-x86_64 -m "$MEMORY" -smp "$CPUS" -vga virtio -nographic -no-reboot)

if [[ "${1:-}" == "--iso" ]]; then
	shift
	exec "${QEMU[@]}" -boot d -cdrom "$ROOT/dist/tender-safeguard-x86_64.iso" "$@"
fi

exec "${QEMU[@]}" \
	-kernel "$ROOT/dist/bzImage" \
	-initrd "$ROOT/dist/initramfs.img" \
	-append "$CMDLINE" "$@"
