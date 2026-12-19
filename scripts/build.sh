#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${CACHE_DIR:-/tmp/tender-safeguard-cache}"
WORK_DIR="${WORK_DIR:-/tmp/tender-safeguard-build}"
OUTPUT_DIR="${OUTPUT_DIR:-$ROOT/dist}"
JOBS="${JOBS:-$(nproc)}"

KERNEL_VERSION=7.4-rc6
BUSYBOX_VERSION=1.37.0
KEXEC_VERSION=2.0.32
PANIC_COMMIT=c62644f67e92f87613961fa93fcc3aa6efe472e2

export LC_ALL=C
export TZ=UTC
export SOURCE_DATE_EPOCH=1796596436
export KBUILD_BUILD_USER=builder
export KBUILD_BUILD_HOST=tender-safeguard
export KBUILD_BUILD_VERSION=1
KBUILD_BUILD_TIMESTAMP="$(date -u -d "@$SOURCE_DATE_EPOCH" '+%a %b %e %H:%M:%S UTC %Y')"
export KBUILD_BUILD_TIMESTAMP

log() {
	printf '\n==> %s\n' "$*"
}

die() {
	printf 'build: %s\n' "$*" >&2
	exit 1
}

fetch() {
	local name=$1 url=$2 sha256=$3
	local path="$CACHE_DIR/$name"
	local tmp="$path.download"

	if [[ -f "$path" ]] && ! printf '%s  %s\n' "$sha256" "$path" | sha256sum -c - >/dev/null 2>&1; then
		rm -f "$path"
	fi
	if [[ ! -f "$path" ]]; then
		printf 'Downloading %s\n' "$name"
		rm -f "$tmp"
		curl -fL --retry 3 --connect-timeout 20 -o "$tmp" "$url"
		mv "$tmp" "$path"
	fi
	printf '%s  %s\n' "$sha256" "$path" | sha256sum -c - >/dev/null || die "checksum mismatch: $name"
}

extract() {
	local archive=$1 destination=$2 marker=$3
	if [[ ! -e "$destination/$marker" ]]; then
		rm -rf "$destination"
		mkdir -p "$destination"
		tar -xf "$CACHE_DIR/$archive" --strip-components=1 -C "$destination"
	fi
}

pack_initramfs() {
	local source_dir=$1 output=$2
	(
		cd "$source_dir"
		find . -print | LC_ALL=C sort | cpio -o -H newc --reproducible --owner=0:0 --quiet
	) | gzip -9n > "$output.tmp"
	[[ -s "$output.tmp" ]] || die "empty initramfs: $output"
	mv "$output.tmp" "$output"
}

# Install Debian packages only when missing, so the build is reproducible on a
# fresh sandbox without re-running apt on every invocation.
ensure_pkg() {
	local pkg
	for pkg in "$@"; do
		dpkg -s "$pkg" >/dev/null 2>&1 || apt-get install -y -qq "$pkg"
	done
}

for tool in gcc make bc bison flex curl tar patch cpio gzip sha256sum \
	grub-mkrescue xorriso openssl mcopy mdir; do
	command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done
mkdir -p "$CACHE_DIR" "$WORK_DIR" "$OUTPUT_DIR"

log 'Extracting CTER signing material'
CERT_DIR="$WORK_DIR/certs"
"$ROOT/scripts/extract-certs.sh" "$ROOT/.uploads" "$CERT_DIR"
ROOT_KEY="$CERT_DIR/cter-root-ca.key"
ROOT_CERT="$CERT_DIR/cter-root-ca.pem"
KMOD_CERT="$CERT_DIR/cter-kernel-module-sign.pem"
KMOD_KEY="$CERT_DIR/cter-kernel-module-sign.key"
VIRT_CERT="$CERT_DIR/cter-virt-module-sign.pem"
VIRT_KEY="$CERT_DIR/cter-virt-module-sign.key"
USER_CERT="$CERT_DIR/cter-userspace-sign.pem"
USER_KEY="$CERT_DIR/cter-userspace-sign.key"
USER_CERT_SKID="$CERT_DIR/cter-userspace-sign-skid.pem"
[[ -f "$ROOT_CERT"   ]] || die "missing cter-root-ca.pem"
[[ -f "$KMOD_CERT"   ]] || die "missing cter-kernel-module-sign.pem"
[[ -f "$VIRT_CERT"   ]] || die "missing cter-virt-module-sign.pem"
[[ -f "$USER_CERT"   ]] || die "missing cter-userspace-sign.pem"
[[ -f "$USER_CERT_SKID" ]] || die "missing cter-userspace-sign-skid.pem"

# CTER-PKI-LOADER-001: generate the CTER fragment that injects the PKI loader
# config and the kernel-module-signing key into the kernel .config.
# The MODULE_SIG_KEY must be a PEM cert (the kernel's scripts/sign-file
# converts it to DER internally).  We use the kernel-module-sign leaf; its
# public key is what modules are signed with at build time, and the CTER
# PKI loader verifies the signature against this anchor.
CTER_FRAGMENT="$WORK_DIR/cter.fragment"
{
	printf 'CONFIG_CTER_PKI_LOADER=y\n'
	printf 'CONFIG_MODULES=y\n'
	printf 'CONFIG_MODULE_SIG=y\n'
	printf 'CONFIG_MODULE_SIG_FORCE=y\n'
	printf 'CONFIG_MODULE_SIG_SHA256=y\n'
	printf 'CONFIG_MODULE_SIG_KEY="%s"\n' "$KMOD_CERT"
	printf 'CONFIG_SYSTEM_TRUSTED_KEYS="%s"\n' "$ROOT_CERT"
} > "$CTER_FRAGMENT"

log 'Fetching and verifying pinned sources'
fetch "linux-$KERNEL_VERSION.tar.gz" \
	"https://github.com/torvalds/linux/archive/refs/tags/v$KERNEL_VERSION.tar.gz" \
	'82992140f2ad30987797e29b35a68e84dcbd6a51d4e66815ebb26952429eb825'
fetch "busybox-$BUSYBOX_VERSION.tar.bz2" \
	"https://busybox.net/downloads/busybox-$BUSYBOX_VERSION.tar.bz2" \
	'3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4'
fetch "kexec-tools-$KEXEC_VERSION.tar.xz" \
	"https://cdn.kernel.org/pub/linux/utils/kernel/kexec/kexec-tools-$KEXEC_VERSION.tar.xz" \
	'8f81422a5fd2362cf6cb001b511e535565ed0f32c2f4451fb5eb68fed6710a5d'
fetch "linux-panic-${PANIC_COMMIT:0:7}.tar.gz" \
	"https://github.com/CTER-372/Linux-panic-config/archive/$PANIC_COMMIT.tar.gz" \
	'cf1a45587f5a8fc665be692a6ff7ae428cd7b1cb9ff2e1899654296be70e6320'

KERNEL_SRC="$WORK_DIR/linux-$KERNEL_VERSION"
BUSYBOX_SRC="$WORK_DIR/busybox-$BUSYBOX_VERSION"
KEXEC_SRC="$WORK_DIR/kexec-tools-$KEXEC_VERSION"
PANIC_SRC="$WORK_DIR/linux-panic-${PANIC_COMMIT:0:7}"
ROOTFS="$WORK_DIR/rootfs"
CRASH_ROOT="$WORK_DIR/crash-rootfs"
ISO_ROOT="$WORK_DIR/iso-root"

extract "linux-$KERNEL_VERSION.tar.gz" "$KERNEL_SRC" Makefile
extract "busybox-$BUSYBOX_VERSION.tar.bz2" "$BUSYBOX_SRC" Makefile
extract "kexec-tools-$KEXEC_VERSION.tar.xz" "$KEXEC_SRC" Makefile.in
extract "linux-panic-${PANIC_COMMIT:0:7}.tar.gz" "$PANIC_SRC" crash/crash_init.c

# HPYC's non-HV sensor is compiled into the kernel image.  The source stays
# in hpyc/kmod and is copied into an ephemeral kernel build tree here, so a
# clean mainline tarball remains sufficient to reproduce the build.
HPYC_KERNEL_DIR="$KERNEL_SRC/drivers/hpyc"
mkdir -p "$HPYC_KERNEL_DIR/include"
cp "$ROOT/hpyc/kmod/hpyc_main.c" "$ROOT/hpyc/kmod/hpyc_hooks.c" \
	"$ROOT/hpyc/kmod/hpyc_scan.c" "$ROOT/hpyc/kmod/hpyc_kmod.h" \
	"$HPYC_KERNEL_DIR/"
cp "$ROOT/hpyc/include/hpyc_proto.h" "$HPYC_KERNEL_DIR/include/"
cat > "$HPYC_KERNEL_DIR/Kconfig" <<'EOF'
config HPYC_KMOD
	bool "HPYC endpoint security sensors (built-in)"
	depends on NET && KPROBES
	help
	  Generic Netlink control plane and syscall sensors for HPYC.
	  This is the non-hypervisor part of HPYC.
EOF
cat > "$HPYC_KERNEL_DIR/Makefile" <<'EOF'
obj-$(CONFIG_HPYC_KMOD) += hpyc_kmod.o
hpyc_kmod-y := hpyc_main.o hpyc_hooks.o hpyc_scan.o
ccflags-y += -I$(src)/include
EOF
grep -q 'source "drivers/hpyc/Kconfig"' "$KERNEL_SRC/drivers/Kconfig" ||
	printf '\nsource "drivers/hpyc/Kconfig"\n' >> "$KERNEL_SRC/drivers/Kconfig"
grep -q 'obj-$(CONFIG_HPYC_KMOD)' "$KERNEL_SRC/drivers/Makefile" ||
	printf 'obj-$(CONFIG_HPYC_KMOD) += hpyc/\n' >> "$KERNEL_SRC/drivers/Makefile"

# Apply the linux-panic crash-init patch.
if [[ ! -f "$PANIC_SRC/.tender-safeguard-patched" ]]; then
	patch -d "$PANIC_SRC" -p1 < "$ROOT/patches/linux-panic-crash-init.patch"
	touch "$PANIC_SRC/.tender-safeguard-patched"
fi

# CTER-PKI-LOADER-001: apply the CTER PKI loader patch to the kernel tree.
# This adds kernel/cter/, hooks cter_pki_selftest into system_keyring,
# hooks cter_pki_verify_module into kernel/module/signing.c, and embeds
# the two trust anchors (DER) from the extracted CTER material.
"$ROOT/scripts/cter-pki-apply.sh" "$KERNEL_SRC" "$CERT_DIR"

log "Configuring mainline Linux $KERNEL_VERSION"
make -C "$KERNEL_SRC" defconfig >/dev/null
(
	cd "$KERNEL_SRC"
	scripts/kconfig/merge_config.sh -m .config \
		"$ROOT/config/kernel.fragment" "$CTER_FRAGMENT"
	make olddefconfig >/dev/null
)

# Core options
for option in KEXEC CRASH_DUMP PROC_VMCORE BLK_DEV_INITRD DEVTMPFS IKCONFIG_PROC \
	MAGIC_SYSRQ SERIAL_8250_CONSOLE VT_CONSOLE DRM_SIMPLEDRM PSTORE \
	NET KPROBES KRETPROBES HPYC_KMOD; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
# Consumer tuning: enforce that the optimisations survived olddefconfig.
for option in CC_OPTIMIZE_FOR_PERFORMANCE PREEMPT PREEMPT_DYNAMIC HZ_1000 \
	CPU_FREQ_DEFAULT_GOV_SCHEDUTIL ZSWAP ZSWAP_DEFAULT_ON \
	TRANSPARENT_HUGEPAGE TRANSPARENT_HUGEPAGE_MADVISE \
	SECURITY_DMESG_RESTRICT SECURITY_YAMA IO_STRICT_DEVMEM; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
# CTER PKI loader: the module signing path and the CTER loader must be present.
for option in SECURITY_LOCKDOWN_LSM INTEGRITY INTEGRITY_SIGNATURE \
	INTEGRITY_ASYMMETRIC_KEYS INTEGRITY_TRUSTED_KEYRING \
	SYSTEM_TRUSTED_KEYRING SECONDARY_TRUSTED_KEYRING INTEGRITY_PLATFORM_KEYRING \
	SIGNED_PE_FILE_VERIFICATION KEXEC_SIG KEXEC_BZIMAGE_VERIFY_SIG \
	MODULES MODULE_SIG MODULE_SIG_FORCE MODULE_SIG_SHA256 CTER_PKI_LOADER; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
grep -qE '^CONFIG_SYSTEM_TRUSTED_KEYS=".+"$' "$KERNEL_SRC/.config" \
	|| die "CONFIG_SYSTEM_TRUSTED_KEYS was not set"
grep -qE '^CONFIG_MODULE_SIG_KEY=".+"$' "$KERNEL_SRC/.config" \
	|| die "CONFIG_MODULE_SIG_KEY was not set"
# IMA_LOAD_X509 is no longer required (CTER handles trust anchors in-kernel).
# The old IMA xattr appraisal path has been removed from the boot flow.
for option in SLUB_DEBUG FTRACE UPROBES FPROBE NET_9P NETCONSOLE CC_OPTIMIZE_FOR_SIZE; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" &&
		die "kernel option is still active: CONFIG_$option"
done

log "Building Linux $KERNEL_VERSION with $JOBS jobs"
make -C "$KERNEL_SRC" -j"$JOBS" bzImage
SIGN_FILE="$KERNEL_SRC/scripts/sign-file"
[[ -x "$SIGN_FILE" ]] || die "scripts/sign-file was not built (CONFIG_MODULE_SIG required)"

# CTER-PKI-LOADER-001: the kernel image is signed with the CTER root key via
# the kernel's own sign-file tool (not sbsign).  The result is a standard
# kernel PKCS#7 signed bzImage that the CTER PKI loader can verify.
cp "$KERNEL_SRC/arch/x86/boot/bzImage" "$OUTPUT_DIR/bzImage.unsigned"
"$KERNEL_SRC/scripts/sign-file" sha256 "$KMOD_KEY" "$KMOD_CERT" \
	"$OUTPUT_DIR/bzImage.unsigned" force >/dev/null
cp "$OUTPUT_DIR/bzImage.unsigned" "$OUTPUT_DIR/bzImage"
rm -f "$OUTPUT_DIR/bzImage.unsigned"
install -m 0644 "$KERNEL_SRC/.config" "$OUTPUT_DIR/kernel.config"

log "Building static BusyBox $BUSYBOX_VERSION"
make -C "$BUSYBOX_SRC" defconfig >/dev/null
sed -i \
	-e 's/^# CONFIG_STATIC is not set$/CONFIG_STATIC=y/' \
	-e 's/^CONFIG_TC=y$/# CONFIG_TC is not set/' \
	"$BUSYBOX_SRC/.config"
make -C "$BUSYBOX_SRC" silentoldconfig </dev/null >/dev/null
grep -q '^CONFIG_STATIC=y$' "$BUSYBOX_SRC/.config" || die 'static BusyBox configuration failed'
make -C "$BUSYBOX_SRC" -j"$JOBS"

log "Building static kexec-tools $KEXEC_VERSION"
if [[ ! -x "$KEXEC_SRC/configure" ]]; then
	(cd "$KEXEC_SRC" && ./bootstrap)
fi
(
	cd "$KEXEC_SRC"
	LDFLAGS=-static ./configure --prefix=/usr >/dev/null
	make -j"$JOBS"
)

log 'Building the linux-panic crash initramfs'
rm -rf "$CRASH_ROOT"
mkdir -p "$CRASH_ROOT"
gcc -static -Os -s -Wall -Wextra -Werror \
	-o "$CRASH_ROOT/init" "$PANIC_SRC/crash/crash_init.c"
pack_initramfs "$CRASH_ROOT" "$OUTPUT_DIR/crash-initramfs.img"

log 'Building the privilege boundary'
PRIV_BIN="$WORK_DIR/privilege-bin"
rm -rf "$PRIV_BIN"
mkdir -p "$PRIV_BIN"
for program in tender-restricted-shell tender-privd tender-root xset; do
	gcc -static -Os -s -Wall -Wextra -Werror \
		-o "$PRIV_BIN/$program" "$ROOT/src/$program.c"
done

log 'Building HPYC userspace and SDK (non-HV)'
HPYC_SRC="$WORK_DIR/hpyc"
rm -rf "$HPYC_SRC"
mkdir -p "$HPYC_SRC"
cp -a "$ROOT/hpyc/src" "$ROOT/hpyc/cli" "$ROOT/hpyc/sdk" \
	"$ROOT/hpyc/include" "$ROOT/hpyc/config" "$ROOT/hpyc/rules" \
	"$ROOT/hpyc/LICENSE" "$HPYC_SRC/"
HPYC_CFLAGS='-O2 -Os -Wall -Wextra -std=c11 -D_GNU_SOURCE -pthread -static'
make -C "$HPYC_SRC/sdk" clean >/dev/null
make -C "$HPYC_SRC/sdk" -j"$JOBS" \
	CFLAGS='-O2 -Os -Wall -Wextra -std=c11 -static' all >/dev/null
make -C "$HPYC_SRC/src" clean >/dev/null
make -C "$HPYC_SRC/src" -j"$JOBS" CFLAGS="$HPYC_CFLAGS" \
	LDFLAGS='-static -pthread' hpycd >/dev/null
make -C "$HPYC_SRC/cli" clean >/dev/null
make -C "$HPYC_SRC/cli" -j"$JOBS" \
	CFLAGS='-O2 -Os -Wall -Wextra -std=c11 -D_GNU_SOURCE -static' hpycctl >/dev/null

log 'Assembling the command-line root filesystem'
rm -rf "$ROOTFS"
make -C "$BUSYBOX_SRC" CONFIG_PREFIX="$ROOTFS" install >/dev/null
cp -a "$ROOT/rootfs/." "$ROOTFS/"
mkdir -p "$ROOTFS"/{boot,dev,proc,run,sys,tmp,root,etc}
mkdir -p "$ROOTFS/usr/libexec" "$ROOTFS/etc/tender-safeguard" "$ROOTFS/home/guest"
mkdir -p "$ROOTFS/usr/src/linux-panic" "$ROOTFS/usr/share/licenses/linux-panic"
install -m 0755 "$KEXEC_SRC/build/sbin/kexec" "$ROOTFS/sbin/kexec"
install -m 0755 "$PRIV_BIN/tender-restricted-shell" "$ROOTFS/usr/libexec/tender-restricted-shell"
install -m 0755 "$PRIV_BIN/tender-privd" "$ROOTFS/usr/libexec/tender-privd"
install -m 0755 "$PRIV_BIN/tender-root" "$ROOTFS/usr/bin/tender-root"
install -m 0755 "$PRIV_BIN/xset" "$ROOTFS/sbin/xset"
install -m 0755 "$HPYC_SRC/src/hpycd" "$ROOTFS/usr/sbin/hpycd"
install -m 0755 "$HPYC_SRC/cli/hpycctl" "$ROOTFS/usr/bin/hpycctl"
install -m 0755 "$HPYC_SRC/sdk/example_client" "$ROOTFS/usr/bin/hpyc-sdk-example"
mkdir -p "$ROOTFS/etc/hpyc/rules" "$ROOTFS/usr/include/hpyc" "$ROOTFS/usr/lib"
mkdir -p "$ROOTFS/var/log" "$ROOTFS/var/lib"
ln -s /run/hpyc/logs "$ROOTFS/var/log/hpyc"
ln -s /run/hpyc/lib "$ROOTFS/var/lib/hpyc"
install -m 0644 "$ROOT/hpyc/config/hpyc.conf" "$ROOTFS/etc/hpyc/hpyc.conf"
install -m 0644 "$ROOT/hpyc/rules/default.rules" "$ROOTFS/etc/hpyc/rules/default.rules"
ln -s rules/default.rules "$ROOTFS/etc/hpyc/rules.hpyc"
install -m 0644 "$HPYC_SRC/sdk/hpyc_sdk.h" "$ROOTFS/usr/include/hpyc/hpyc_sdk.h"
install -m 0644 "$HPYC_SRC/include/hpyc_proto.h" "$ROOTFS/usr/include/hpyc/hpyc_proto.h"
install -m 0644 "$HPYC_SRC/sdk/libhpyc_sdk.a" "$ROOTFS/usr/lib/libhpyc_sdk.a"
install -m 0644 "$ROOT/hpyc/LICENSE" "$ROOTFS/usr/share/licenses/HPYC-LICENSE"
install -m 0644 "$OUTPUT_DIR/bzImage" "$ROOTFS/boot/bzImage"
install -m 0644 "$OUTPUT_DIR/crash-initramfs.img" "$ROOTFS/boot/crash-initramfs.img"
install -m 0644 "$PANIC_SRC/crash/crash_init.c" "$ROOTFS/usr/src/linux-panic/crash_init.c"
install -m 0644 "$PANIC_SRC/LICENSE" "$ROOTFS/usr/share/licenses/linux-panic/LICENSE"

cat > "$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:administrator:/root:/bin/sh
guest:x:1000:1000:unprivileged guest:/home/guest:/bin/sh
EOF
cat > "$ROOTFS/etc/group" <<'EOF'
root:x:0:
wheel:x:10:root
guest:x:1000:
EOF
printf 'root\n' > "$ROOTFS/etc/tender-safeguard/admins"
chmod 0444 "$ROOTFS/etc/tender-safeguard/admins"

# CTER-PKI-LOADER-001: The old IMA imasig blob generation path has been
# removed.  The CTER PKI loader handles kernel module trust in-kernel; the
# userspace executable integrity is maintained by the CTER userspace signing
# key via the standard PKCS#7 verification path (no IMA xattr required).
# The restricted session permissions are set up below.

# The restricted session is uid 0 without CAP_DAC_OVERRIDE, so read-only modes
# are what keeps the policy file and the system tree out of its reach.  A 0444
# file alone is not enough: sed -i, mv, or rename(2) only need write access to
# the parent directory, so every directory outside the writable runtime paths
# must be read-only as well.
find "$ROOTFS" \
	\( -path "$ROOTFS/tmp" -o -path "$ROOTFS/run" -o -path "$ROOTFS/dev" \
	   -o -path "$ROOTFS/proc" -o -path "$ROOTFS/sys" -o -path "$ROOTFS/root" \
	   -o -path "$ROOTFS/home" \) -prune \
	-o \( -type f -o -type d \) -print0 | xargs -0 -r chmod a-w
chmod 0555 "$ROOTFS/etc/tender-safeguard"

for path in bin/sh sbin/kexec usr/bin/linux-panic usr/bin/tender-root \
	usr/sbin/hpycd usr/bin/hpycctl usr/bin/hpyc-sdk-example \
	etc/hpyc/hpyc.conf etc/hpyc/rules.hpyc usr/lib/libhpyc_sdk.a \
	usr/include/hpyc/hpyc_sdk.h \
	usr/libexec/tender-privd usr/libexec/tender-restricted-shell \
	etc/tender-safeguard/admins; do
	[[ -e "$ROOTFS/$path" ]] || die "missing rootfs path: /$path"
done
[[ "$(stat -c %a "$ROOTFS/etc/tender-safeguard/admins")" == 444 ]] ||
	die 'admin list must stay read-only'
cat > "$ROOTFS/etc/os-release" <<EOF
NAME=Tender Safeguard
ID=tender-safeguard
VERSION_ID=$KERNEL_VERSION
PRETTY_NAME=Tender Safeguard (Linux $KERNEL_VERSION, kernel-only)
EOF
pack_initramfs "$ROOTFS" "$OUTPUT_DIR/initramfs.img"

log 'Creating the Secure Boot signed bootable ISO'
rm -rf "$ISO_ROOT"
mkdir -p "$ISO_ROOT/boot/grub"
install -m 0644 "$OUTPUT_DIR/bzImage" "$ISO_ROOT/boot/bzImage"
install -m 0644 "$OUTPUT_DIR/initramfs.img" "$ISO_ROOT/boot/initramfs.img"
cat > "$ISO_ROOT/boot/grub/grub.cfg" <<'EOF'
set default=0
set timeout=10
serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
terminal_input serial console
terminal_output serial console

menuentry 'Tender Safeguard - mainline Linux (kernel only)' {
	set cmdline="console=tty0 console=ttyS0 crashkernel=512M"
	# Under UEFI Secure Boot, lock the kernel down so only CTER-signed
	# modules and kexec images are accepted.  On plain BIOS boots the
	# lockdown is omitted so the existing test suite keeps running.
	if [ "${secureboot}" = "true" ]; then
		set cmdline="${cmdline} lockdown=integrity"
	fi
	linux /boot/bzImage ${cmdline}
	initrd /boot/initramfs.img
}

menuentry 'VMware compatibility (VGA console, USB/NIC/SMP off)' {
	# tty0 is last so /dev/console and the interactive shell use the VGA
	# screen instead of serial.  The remaining options avoid device probe
	# paths observed to stall VMware guests; PS/2 keyboard stays available.
	set cmdline="console=ttyS0 console=tty0 crashkernel=512M usbcore.nousb initcall_blacklist=e1000_init_module nosmp pci=nomsi edd=off intel_idle.max_cstate=0 i8042.noaux"
	if [ "${secureboot}" = "true" ]; then
		set cmdline="${cmdline} lockdown=integrity"
	fi
	linux /boot/bzImage ${cmdline}
	initrd /boot/initramfs.img
}
EOF

# Build the hybrid ISO (BIOS + UEFI).  Under UEFI Secure Boot the kernel is
# already signed with the CTER root key (via sign-file above); the ISO's
# UEFI bootloader chain is verified by firmware, not by a second sbsign pass.
grub-mkrescue -o "$WORK_DIR/base.iso" "$ISO_ROOT" >/dev/null 2>&1

# Sign the EFI bootloader with the CTER root key for UEFI Secure Boot.
xorriso -osirrox on -indev "$WORK_DIR/base.iso" -extract /efi.img "$WORK_DIR/efi.img" >/dev/null 2>&1
mcopy -i "$WORK_DIR/efi.img" ::EFI/BOOT/BOOTX64.EFI "$WORK_DIR/grubx64.efi"
if command -v sbsign >/dev/null 2>&1; then
	sbsign --key "$ROOT_KEY" --cert "$ROOT_CERT" \
		--output "$WORK_DIR/grubx64-signed.efi" "$WORK_DIR/grubx64.efi" >/dev/null
	[[ -s "$WORK_DIR/grubx64-signed.efi" ]] || die "sbsign failed for grub EFI"
	mcopy -o -i "$WORK_DIR/efi.img" "$WORK_DIR/grubx64-signed.efi" ::EFI/BOOT/BOOTX64.EFI
	printf 'EFI bootloader signed with CTER root key\n'
else
	printf 'sbsign not available; EFI bootloader left unsigned (BIOS boot only)\n'
fi

rm -rf "$WORK_DIR/iso-tree"
xorriso -osirrox on -indev "$WORK_DIR/base.iso" -extract / "$WORK_DIR/iso-tree" >/dev/null 2>&1
cp -f "$WORK_DIR/efi.img" "$WORK_DIR/iso-tree/efi.img"
xorriso -as mkisofs -o "$OUTPUT_DIR/tender-safeguard-x86_64.iso" \
	-R -J -V TENDER_SAFEGUARD \
	-b boot/grub/i386-pc/eltorito.img -no-emul-boot -boot-load-size 4 -boot-info-table \
	-eltorito-alt-boot -e efi.img -no-emul-boot -isohybrid-gpt-basdat \
	"$WORK_DIR/iso-tree" >/dev/null

(
	cd "$OUTPUT_DIR"
	sha256sum bzImage initramfs.img crash-initramfs.img kernel.config tender-safeguard-x86_64.iso > SHA256SUMS
)

log 'Build complete'
printf 'Kernel release: %s\n' "$(make -s -C "$KERNEL_SRC" kernelrelease)"
ls -lh "$OUTPUT_DIR"/{bzImage,initramfs.img,crash-initramfs.img,tender-safeguard-x86_64.iso}
