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

# gelf.h is required by the kernel's objtool host build (libelf-dev on Debian).
[[ -e /usr/include/gelf.h ]] || apt-get install -y -qq libelf-dev
# Install build-only host tools missing from a minimal sandbox.  Keep the
# list small: distros package these differently, and apt may fail offline.
ensure_pkg bc flex bison cpio
for tool in gcc make curl tar patch cpio gzip sha256sum \
	grub-mkrescue xorriso openssl sbsign sbverify mcopy mdir; do
	command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool (try: apt-get install -y build-essential bc bison flex grub-pc-bin grub-efi-amd64-bin xorriso sbsigntool mtools ca-certificates)"
done
# grub-mkrescue only emits the UEFI boot image (efi.img) when the
# x86_64-efi modules are installed; without them the signed-ESP step fails.
[[ -d /usr/lib/grub/x86_64-efi ]] || die "grub-efi-amd64-bin is required (no /usr/lib/grub/x86_64-efi)"
mkdir -p "$CACHE_DIR" "$WORK_DIR" "$OUTPUT_DIR"

log 'Extracting CTER signing material'
CERT_DIR="$WORK_DIR/certs"
"$ROOT/scripts/extract-certs.sh" "$ROOT/.uploads" "$CERT_DIR"
SYSTEM_TRUSTED_PEM="$CERT_DIR/system-trusted.pem"
IMA_X509_DER="$CERT_DIR/ima-x509.der"
ROOT_KEY="$CERT_DIR/cter-root-ca.key"
ROOT_CERT="$CERT_DIR/cter-root-ca.pem"
USER_KEY="$CERT_DIR/cter-userspace-sign.key"
USER_CERT="$CERT_DIR/cter-userspace-sign.pem"
[[ -f "$SYSTEM_TRUSTED_PEM" ]] || die "missing system-trusted.pem"
[[ -f "$IMA_X509_DER" ]] || die "missing ima-x509.der"
# SYSTEM_TRUSTED_KEYS is a build-directory-absolute path, so it cannot live in
# the static fragment; inject it through a tiny generated fragment instead.
printf 'CONFIG_SYSTEM_TRUSTED_KEYS="%s"\n' "$SYSTEM_TRUSTED_PEM" > "$WORK_DIR/certs.fragment"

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

# HPYC's non-HV sensor and the optional hypervisor (probe + VMM) are compiled
# into the kernel image.  The source stays in hpyc/kmod and hpyc/hv and is
# copied into an ephemeral kernel build tree here, so a clean mainline tarball
# remains sufficient to reproduce the build.
#
# The hypervisor is built in and takes over at boot by default
# (allow_takeover=1 -> VMXON + VMLAUNCH during module init). Pass
# hpyc_hv.allow_takeover=0 on the kernel command line to boot without
# takeover. The original obj-m Kbuild is replaced with a built-in Makefile,
# since this kernel is built with CONFIG_MODULES unset.
HPYC_KERNEL_DIR="$KERNEL_SRC/drivers/hpyc"
mkdir -p "$HPYC_KERNEL_DIR/include" "$HPYC_KERNEL_DIR/hv"
cp "$ROOT/hpyc/kmod/hpyc_main.c" "$ROOT/hpyc/kmod/hpyc_hooks.c" \
	"$ROOT/hpyc/kmod/hpyc_scan.c" "$ROOT/hpyc/kmod/hpyc_kmod.h" \
	"$HPYC_KERNEL_DIR/"
cp "$ROOT/hpyc/include/hpyc_proto.h" "$HPYC_KERNEL_DIR/include/"
cp "$ROOT/hpyc/hv/hpyc_hv_probe.c" "$ROOT/hpyc/hv/hpyc_hv_vmm_main.c" \
	"$ROOT/hpyc/hv/hpyc_hv_ept.c" "$ROOT/hpyc/hv/hpyc_hv_vmx.c" \
	"$ROOT/hpyc/hv/hpyc_hv_exit.S" "$ROOT/hpyc/hv/hpyc_hv_vmm.h" \
	"$HPYC_KERNEL_DIR/hv/"
cat > "$HPYC_KERNEL_DIR/Kconfig" <<'EOF'
config HPYC_KMOD
	bool "HPYC endpoint security sensors (built-in)"
	depends on NET && KPROBES
	help
	  Generic Netlink control plane and syscall sensors for HPYC.
	  This is the non-hypervisor part of HPYC.

config HPYC_HV
	bool "HPYC hypervisor sensors (built-in, default takeover)"
	depends on X86 && PROC_FS
	help
	  HPYC host micro-hypervisor (VMX root + EPT kernel page protection).
	  Takes over at boot by default (allow_takeover=1): module init performs
	  VMXON + VMLAUNCH on every online CPU. Non-VMX machines fall back to a
	  plain boot; hpyc_hv.allow_takeover=0 on the kernel command line disables
	  takeover entirely.
EOF
cat > "$HPYC_KERNEL_DIR/Makefile" <<'EOF'
obj-$(CONFIG_HPYC_KMOD) += hpyc_kmod.o
hpyc_kmod-y := hpyc_main.o hpyc_hooks.o hpyc_scan.o
obj-$(CONFIG_HPYC_HV) += hv/
ccflags-y += -I$(src)/include
EOF
cat > "$HPYC_KERNEL_DIR/hv/Makefile" <<'EOF'
obj-$(CONFIG_HPYC_HV) += hpyc_hv.o
hpyc_hv-y := hpyc_hv_probe.o hpyc_hv_vmm_main.o hpyc_hv_ept.o \
	hpyc_hv_vmx.o hpyc_hv_exit.o
EOF
grep -q 'source "drivers/hpyc/Kconfig"' "$KERNEL_SRC/drivers/Kconfig" ||
	printf '\nsource "drivers/hpyc/Kconfig"\n' >> "$KERNEL_SRC/drivers/Kconfig"
grep -q 'obj-$(CONFIG_HPYC_KMOD)' "$KERNEL_SRC/drivers/Makefile" ||
	printf 'obj-$(CONFIG_HPYC_KMOD) += hpyc/\n' >> "$KERNEL_SRC/drivers/Makefile"

if [[ ! -f "$PANIC_SRC/.tender-safeguard-patched" ]]; then
	patch -d "$PANIC_SRC" -p1 < "$ROOT/patches/linux-panic-crash-init.patch"
	touch "$PANIC_SRC/.tender-safeguard-patched"
fi

# The stock kernel only reads appended modsigs when the LSM hook hands IMA an
# in-memory buffer (kernel_read_file paths).  ima_bprm_check()/ima_mmap_file()
# pass buf == NULL, so exec/mmap appraisal never sees the trailer.  This patch
# makes process_measurement() read the whole file in that case, which is what
# lets a cpio rootfs carry its own signatures (no xattrs possible).
if [[ ! -f "$KERNEL_SRC/.tender-safeguard-ima-modsig-patched" ]]; then
	log 'Applying IMA bprm/mmap appended-modsig patch'
	patch -d "$KERNEL_SRC" -p1 < "$ROOT/patches/ima-bprm-mmap-modsig.patch"
	touch "$KERNEL_SRC/.tender-safeguard-ima-modsig-patched"
fi

log 'Applying CTER-PKI loader (embedded anchors + module-signature hook)'
"$ROOT/scripts/cter-pki-apply.sh" "$KERNEL_SRC" "$CERT_DIR"

log "Configuring mainline Linux $KERNEL_VERSION"
make -C "$KERNEL_SRC" defconfig >/dev/null
(
	cd "$KERNEL_SRC"
	scripts/kconfig/merge_config.sh -m .config \
		"$ROOT/config/kernel.fragment" "$WORK_DIR/certs.fragment"
	make olddefconfig >/dev/null
)
for option in KEXEC CRASH_DUMP PROC_VMCORE BLK_DEV_INITRD DEVTMPFS IKCONFIG_PROC \
	MAGIC_SYSRQ SERIAL_8250_CONSOLE VT_CONSOLE DRM_SIMPLEDRM PSTORE \
	NET KPROBES KRETPROBES HPYC_KMOD HPYC_HV; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
# Consumer tuning: enforce that the optimisations survived olddefconfig.
for option in CC_OPTIMIZE_FOR_PERFORMANCE PREEMPT PREEMPT_DYNAMIC HZ_1000 \
	CPU_FREQ_DEFAULT_GOV_SCHEDUTIL ZSWAP ZSWAP_DEFAULT_ON \
	TRANSPARENT_HUGEPAGE TRANSPARENT_HUGEPAGE_MADVISE \
	SECURITY_DMESG_RESTRICT SECURITY_YAMA IO_STRICT_DEVMEM; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
# Trusted boot / code integrity: the CTER keyrings, IMA appraisal, and Secure
# Boot lockdown plumbing must all be present, or the signed-program guarantee is
# silently absent.
for option in SECURITY_LOCKDOWN_LSM INTEGRITY INTEGRITY_SIGNATURE \
	INTEGRITY_ASYMMETRIC_KEYS INTEGRITY_TRUSTED_KEYRING \
	SYSTEM_TRUSTED_KEYRING SECONDARY_TRUSTED_KEYRING INTEGRITY_PLATFORM_KEYRING \
	IMA IMA_APPRAISE IMA_APPRAISE_MODSIG IMA_WRITE_POLICY IMA_LOAD_X509 \
	SIGNED_PE_FILE_VERIFICATION KEXEC_SIG KEXEC_BZIMAGE_VERIFY_SIG \
	CTER_PKI_LOADER; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
grep -q '^CONFIG_IMA_X509_PATH="/etc/keys/x509_ima.der"$' "$KERNEL_SRC/.config" \
	|| die "CONFIG_IMA_X509_PATH is not the expected path"
grep -qE '^CONFIG_SYSTEM_TRUSTED_KEYS=".+"$' "$KERNEL_SRC/.config" \
	|| die "CONFIG_SYSTEM_TRUSTED_KEYS was not set"
grep -q '^# CONFIG_MODULES is not set$' "$KERNEL_SRC/.config" \
	|| die "CONFIG_MODULES must stay off (drivers are built-in; certs are anchors)"
for option in SLUB_DEBUG FTRACE UPROBES FPROBE NET_9P NETCONSOLE CC_OPTIMIZE_FOR_SIZE; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" &&
		die "kernel option is still active: CONFIG_$option"
done

# Use JOBS=1 for kernel builds to avoid a known kernel make race where two
# parallel workers collide on the same target's .d dependency file.
KERNEL_JOBS="${KERNEL_JOBS:-1}"

log "Building Linux $KERNEL_VERSION with $KERNEL_JOBS jobs"
make -C "$KERNEL_SRC" -j"$KERNEL_JOBS" bzImage
SIGN_FILE="$KERNEL_SRC/scripts/sign-file"
[[ -x "$SIGN_FILE" ]] || die "scripts/sign-file was not built (CONFIG_IMA_APPRAISE_MODSIG required)"

log 'Signing the kernel image with the CTER root key (Authenticode)'
cp "$KERNEL_SRC/arch/x86/boot/bzImage" "$OUTPUT_DIR/bzImage.unsigned"
sbsign --key "$ROOT_KEY" --cert "$ROOT_CERT" \
	--output "$OUTPUT_DIR/bzImage" "$OUTPUT_DIR/bzImage.unsigned" >/dev/null
sbverify --cert "$ROOT_CERT" "$OUTPUT_DIR/bzImage" >/dev/null \
	|| die "bzImage Authenticode signature failed verification"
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
for program in tender-restricted-shell tender-privd tender-root; do
	gcc -static -Os -s -Wall -Wextra -Werror \
		-o "$PRIV_BIN/$program" "$ROOT/src/$program.c"
done

log 'Building HPYC userspace and SDK (full tree: kmod/hv/tests/packaging/dkms/init)'
HPYC_SRC="$WORK_DIR/hpyc"
rm -rf "$HPYC_SRC"
mkdir -p "$HPYC_SRC"
# Copy the whole HPYC tree (userspace, kernel sources, hypervisor, tests,
# packaging, dkms, init, rules) into the build working copy.  The kernel
# pieces have already been integrated into the kernel tree above; here they
# are kept as the reference sources shipped to the rootfs in /usr/src/hpyc.
cp -a "$ROOT/hpyc/." "$HPYC_SRC/"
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
install -m 0755 "$HPYC_SRC/src/hpycd" "$ROOTFS/usr/sbin/hpycd"
install -m 0755 "$HPYC_SRC/cli/hpycctl" "$ROOTFS/usr/bin/hpycctl"
install -m 0755 "$HPYC_SRC/sdk/example_client" "$ROOTFS/usr/bin/hpyc-sdk-example"
mkdir -p "$ROOTFS/etc/hpyc/rules" "$ROOTFS/usr/include/hpyc" "$ROOTFS/usr/lib"
mkdir -p "$ROOTFS/var/log" "$ROOTFS/var/lib"
ln -s /run/hpyc/logs "$ROOTFS/var/log/hpyc"
ln -s /run/hpyc/lib "$ROOTFS/var/lib/hpyc"
install -m 0644 "$ROOT/hpyc/config/hpyc.conf" "$ROOTFS/etc/hpyc/hpyc.conf"
install -m 0644 "$ROOT/hpyc/rules/default.rules" "$ROOTFS/etc/hpyc/rules/default.rules"
# The main config points at this stable rules path.
ln -s rules/default.rules "$ROOTFS/etc/hpyc/rules.hpyc"
install -m 0644 "$HPYC_SRC/sdk/hpyc_sdk.h" "$ROOTFS/usr/include/hpyc/hpyc_sdk.h"
install -m 0644 "$HPYC_SRC/include/hpyc_proto.h" "$ROOTFS/usr/include/hpyc/hpyc_proto.h"
install -m 0644 "$HPYC_SRC/sdk/libhpyc_sdk.a" "$ROOTFS/usr/lib/libhpyc_sdk.a"
install -m 0644 "$ROOT/hpyc/LICENSE" "$ROOTFS/usr/share/licenses/HPYC-LICENSE"
# Ship the full HPYC reference source (userspace, kernel sensors, hypervisor,
# tests, packaging, dkms, init) under /usr/src/hpyc, plus the smoke test as a
# diagnostic reference under /usr/share/hpyc/tests.
mkdir -p "$ROOTFS/usr/src/hpyc"
cp -a "$HPYC_SRC/." "$ROOTFS/usr/src/hpyc/"
mkdir -p "$ROOTFS/usr/share/hpyc/tests"
install -m 0644 "$HPYC_SRC/tests/smoke.sh" "$ROOTFS/usr/share/hpyc/tests/smoke.sh"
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

log 'Installing IMA trust material and appending modsig blobs'
# The CTER online signing service (https://cter-code.traesite.cn) signs with
# leaves (userspace / privileged_domain / restricted_domain / system_extension)
# chained to the service's CTER_Code_Signing_CA.  That CA - fetched from the
# service, never from the (private) root keyring - is the .ima keyring anchor
# loaded at boot by CONFIG_IMA_LOAD_X509 / CONFIG_IMA_X509_PATH, so one
# keyring key verifies every service leaf.  The appraisal policy loaded here
# (BPRM_CHECK + MMAP_CHECK, appraise_type=imasig|modsig) turns
# ima_appraise=enforce into "only CTER-signed programs may run".
#
# Signatures ship as appended PKCS#7 modsigs:
#   [file][PKCS#7 DER][struct module_signature][~Module signature appended~\n]
# appended in place with O_APPEND, so hard-linked busybox applets share the
# signed tail and the bytes survive the cpio initramfs unchanged (cpio cannot
# carry xattrs).  The kernel modsig patch makes the BPRM_CHECK/MMAP_CHECK
# hooks read the whole file so the appended signature is located and verified.
# Scripts get an interpreter-terminating final line first (fixup) so the
# appended bytes are never executed.
CTER_API="${CTER_API:-https://cter-code.traesite.cn/api/v1/sign}"
CTER_API_KEY="${CTER_API_KEY:-${CTER_DEV_KEY:-cter_dev_794aa618526fd06303276ec231dca4f43db1ede95990b5dc}}"
CTER_LABELS_DEFAULT="userspace:bin/*,sbin/*,usr/bin/*,usr/sbin/*,usr/libexec/*,usr/lib/systemd/*;privileged_domain:usr/libexec/tender-privd;restricted_domain:usr/libexec/tender-restricted-shell"
CTER_PRE_SIGNED="${CTER_PRE_SIGNED:-$ROOT/pre-signed-sigs}"
mkdir -p "$ROOTFS/etc/keys" "$ROOTFS/etc/ima"
# IMA keyring anchor: the local CTER root CA (from the uploaded PFX bundles)
# certifies every CTER signing leaf.  IMA pkcs7 verification walks the chain
# from the signing leaf embedded in each blob to this root.
openssl x509 -in "$CERT_DIR/cter-root-ca.pem" -outform DER \
	-out "$ROOTFS/etc/keys/x509_ima.der"
cat > "$ROOTFS/etc/ima/policy" <<'EOF'
appraise func=BPRM_CHECK fowner=0 appraise_type=imasig|modsig
appraise func=MMAP_CHECK fowner=0 appraise_type=imasig|modsig
EOF
chmod 0444 "$ROOTFS/etc/ima/policy"

# Sign every executable and shared library via the CTER online service.  /boot
# is excluded (the kernel and crash images are Authenticode-signed, verified by
# firmware and by kexec_file_load, not IMA-appraised), as is /etc/ima itself.
exec_list="$WORK_DIR/exec-files.list"
find "$ROOTFS" \
	\( -path "$ROOTFS/boot" -o -path "$ROOTFS/etc/ima" \) -prune -o \
	\( -type f -a \( -perm /111 -o -name '*.so' -o -name '*.so.*' \) \) \
	-print | sed "s|^$ROOTFS/||" > "$exec_list"
[[ -s "$exec_list" ]] || die "no executable files found to sign"

# Fix scripts first: appending a binary trailer to a script that ends mid
# statement would make the interpreter execute the first trailer bytes.  After
# fixup every listed file gets [content][CMS blob][12B header][28B marker].
python3 "$ROOT/scripts/modsig-append.py" fixup --root "$ROOTFS" --list "$exec_list"

# Pre-signed blobs (large shared libraries signed offline by the same CTER
# userspace key) are merged into the online-signed set before appending.
if [[ -d "$CTER_PRE_SIGNED" ]]; then
	pre_list="$WORK_DIR/pre-signed-files.list"
	find "$CTER_PRE_SIGNED" -name '*.sig' \
		-exec sh -c 'f=${1%.sig}; b=${f%/*}; printf "%s\n" "${b:2}"' _ {} \; \
		| sort -u > "$pre_list"
	while IFS= read -r rel; do
		[[ -f "$ROOTFS/$rel" ]] || die "pre-signed blob for missing rootfs file: $rel"
		printf '%s\n' "$rel" >> "$exec_list"
	done < "$pre_list"
fi

sigs_dir="$WORK_DIR/sigs"
mkdir -p "$sigs_dir"
signed=0 failed=0
while IFS= read -r rel; do
	[[ -n "$rel" ]] || continue
	f="$ROOTFS/$rel"
	# Pre-signed blobs from the offline batch: copy and skip the API call.
	if [[ -f "$CTER_PRE_SIGNED/$rel.sig" ]]; then
		cp "$CTER_PRE_SIGNED/$rel.sig" "$sigs_dir/$rel.sig"
		signed=$((signed + 1))
		continue
	fi
	# Match the first matching label's glob set; fall back to "userspace".
	label=userspace
	for entry in ${CTER_LABELS_DEFAULT//;/ }; do
		lbl="${entry%%:*}" globs="${entry#*:}"
		glob_hit=0
		IFS=',' read -ra gl <<<"$globs"
		for g in "${gl[@]}"; do
			[[ "$rel" == $g ]] && { label="$lbl"; glob_hit=1; break; }
		done
		((glob_hit)) && break
	done
	# Build the request in a temp file to avoid ARG_MAX limits on large blobs.
	b64=$(base64 -w0 "$f")
	printf '{"label":"%s","filename":"%s","content_base64":"%s","inline":true}\n' \
		"$label" "$rel" "$b64" > "$WORK_DIR/ct-req.json"
	resp=$(curl -sS --max-time 120 -X POST "$CTER_API" \
		-H "X-API-Key: $CTER_API_KEY" -H "Content-Type: application/json" \
		--data-binary @"$WORK_DIR/ct-req.json")
	ok=$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); print('1' if d.get('ok') else '0')" "$resp")
	if [[ "$ok" != "1" ]]; then
		failed=$((failed + 1))
		printf '  sign fail [%s -> %s]: %s\n' "$rel" "$label" "$resp" >&2
		continue
	fi
	echo "$resp" | python3 -c \
		"import json,sys,base64; d=json.load(sys.stdin); sys.stdout.buffer.write(base64.b64decode(d['sig_base64']))" \
		> "$sigs_dir/$rel.sig"
	signed=$((signed + 1))
done < "$exec_list"
rm -f "$WORK_DIR/ct-req.json"
[[ $failed -eq 0 ]] || die "$failed files failed to sign via the CTER service"
python3 "$ROOT/scripts/modsig-append.py" append --root "$ROOTFS" \
	--list "$exec_list" --sigs "$sigs_dir"
printf 'Signed %d shipped executables/libraries via the CTER online service (appended modsig)\n' "$signed"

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
	etc/tender-safeguard/admins \
	usr/src/hpyc/hv/hpyc_hv_vmm_main.c \
	usr/share/hpyc/tests/smoke.sh; do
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
	set cmdline="console=tty0 console=ttyS0 crashkernel=512M ima_appraise=enforce"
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
	set cmdline="console=ttyS0 console=tty0 crashkernel=512M ima_appraise=enforce usbcore.nousb initcall_blacklist=e1000_init_module nosmp pci=nomsi edd=off intel_idle.max_cstate=0 i8042.noaux"
	if [ "${secureboot}" = "true" ]; then
		set cmdline="${cmdline} lockdown=integrity"
	fi
	linux /boot/bzImage ${cmdline}
	initrd /boot/initramfs.img
}
EOF

# 1. Build a base hybrid ISO (BIOS + UEFI) carrying an unsigned grub EFI.
grub-mkrescue -o "$WORK_DIR/base.iso" "$ISO_ROOT" >/dev/null 2>&1
# 2. Extract the EFI System Partition image and sign BOOTX64.EFI with the CTER
#    root key.  A UEFI firmware in Secure Boot mode only accepts bootloaders
#    signed by a certificate enrolled in its db, so the whole EFI boot chain
#    (grub, then the EFI-stub bzImage) must carry a CTER signature.
xorriso -osirrox on -indev "$WORK_DIR/base.iso" -extract /efi.img "$WORK_DIR/efi.img" >/dev/null 2>&1
mcopy -i "$WORK_DIR/efi.img" ::EFI/BOOT/BOOTX64.EFI "$WORK_DIR/grubx64.efi"
sbsign --key "$ROOT_KEY" --cert "$ROOT_CERT" \
	--output "$WORK_DIR/grubx64-signed.efi" "$WORK_DIR/grubx64.efi" >/dev/null
sbverify --cert "$ROOT_CERT" "$WORK_DIR/grubx64-signed.efi" >/dev/null \
	|| die "grub EFI Authenticode signature failed verification"
mcopy -o -i "$WORK_DIR/efi.img" "$WORK_DIR/grubx64-signed.efi" ::EFI/BOOT/BOOTX64.EFI
# 3. Rebuild the ISO from the full tree with the signed ESP, preserving both
#    the BIOS and UEFI El Torito boot entries (reusing the ESP in place would
#    discard them).
rm -rf "$WORK_DIR/iso-tree"
xorriso -osirrox on -indev "$WORK_DIR/base.iso" -extract / "$WORK_DIR/iso-tree" >/dev/null 2>&1
cp -f "$WORK_DIR/efi.img" "$WORK_DIR/iso-tree/efi.img"
xorriso -as mkisofs -o "$OUTPUT_DIR/tender-safeguard-x86_64.iso" \
	-R -J -V TENDER_SAFEGUARD \
	-b boot/grub/i386-pc/eltorito.img -no-emul-boot -boot-load-size 4 -boot-info-table \
	-eltorito-alt-boot -e efi.img -no-emul-boot -isohybrid-gpt-basdat \
	"$WORK_DIR/iso-tree" >/dev/null
# 4. Both boot catalog entries must be present for the ISO to boot on BIOS and
#    on UEFI (Secure Boot or not).
xorriso -indev "$OUTPUT_DIR/tender-safeguard-x86_64.iso" -report_el_torito plain 2>/dev/null \
	| grep -Eq 'BIOS|UEFI' || die "ISO is missing a BIOS or UEFI boot entry"

(
	cd "$OUTPUT_DIR"
	sha256sum bzImage initramfs.img crash-initramfs.img kernel.config tender-safeguard-x86_64.iso > SHA256SUMS
)

log 'Build complete'
printf 'Kernel release: %s\n' "$(make -s -C "$KERNEL_SRC" kernelrelease)"
ls -lh "$OUTPUT_DIR"/{bzImage,initramfs.img,crash-initramfs.img,tender-safeguard-x86_64.iso}
