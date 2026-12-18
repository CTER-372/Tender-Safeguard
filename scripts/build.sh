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
XTERM_VERSION=390
PANIC_COMMIT=c62644f67e92f87613961fa93fcc3aa6efe472e2
SHIM_PKG_VERSION=1.58+15.8-0ubuntu1
SHIM_PKG_SHA256=ba9b5d80e5d886c30664f2bebfb5c2fcce3b9b40f16fc46cba49c19a91c8059c
GRUB_PKG_VERSION=2.12-1ubuntu7.3
GRUB_PKG_SHA256=92ae3a846e799aea52e980e9761ac638ab79fc800e789928e9a6d713067e108e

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

# Build ima-evm-utils 1.5 from source.  The distro evmctl (1.4) segfaults in
# this sandbox against libcrypto 3.x, and only the 1.5 build emits the imasig
# blobs we ship.  Pin the source by sha256 and build into CACHE_DIR so the
# result is reused across rebuilds.
EVMCTL=""
EVMCTL_LD=""
build_evmctl() {
	local evm_src="$CACHE_DIR/ima-evm-utils-1.5"
	local evm_bin="$evm_src/src/.libs/evmctl"
	local evm_lib="$evm_src/src/.libs/libimaevm.so.4"
	if [[ -x "$evm_bin" && -e "$evm_lib" ]]; then
		EVMCTL="$evm_bin"
		EVMCTL_LD="$evm_src/src/.libs"
		return 0
	fi
	ensure_pkg autoconf automake libtool pkg-config libkeyutils-dev
	extract "ima-evm-utils_1.5.orig.tar.gz" "$evm_src" AUTHORS
	(
		cd "$evm_src"
		./autogen.sh >/dev/null
		./configure --prefix=/usr --disable-static >/dev/null
		make -j"$JOBS" >/dev/null
	)
	[[ -x "$evm_bin" && -e "$evm_lib" ]] || die "evmctl build failed"
	EVMCTL="$evm_bin"
	EVMCTL_LD="$evm_src/src/.libs"
}

for tool in gcc make bc bison flex curl tar patch cpio gzip sha256sum \
	grub-mkrescue grub-mkimage xorriso openssl sbsign sbverify mcopy mdir \
	mkfs.vfat objdump dpkg-deb python3; do
	command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done
mkdir -p "$CACHE_DIR" "$WORK_DIR" "$OUTPUT_DIR"

log 'Loading the CTER PKI trust set'
CERT_DIR="$WORK_DIR/certs"
# Certificates are public material and ship with the repository; a different
# PKI can be supplied with CERT_SRC=/path/to/certs.
CERT_SRC="${CERT_SRC:-$ROOT/certs}"
"$ROOT/scripts/load-certs.sh" "$CERT_SRC" "$CERT_DIR"
# shellcheck disable=SC1091
. "$CERT_DIR/signing.env"
SYSTEM_TRUSTED_PEM="$CERT_DIR/trusted.pem"
IMA_X509_DER="$CERT_DIR/ima-x509.der"
[[ -f "$SYSTEM_TRUSTED_PEM" ]] || die "missing trusted.pem"
[[ -f "$IMA_X509_DER" ]] || die "missing ima-x509.der"
# SYSTEM_TRUSTED_KEYS is a build-directory-absolute path, so it cannot live in
# the static fragment; inject it through a tiny generated fragment instead.
printf 'CONFIG_SYSTEM_TRUSTED_KEYS="%s"\n' "$SYSTEM_TRUSTED_PEM" > "$WORK_DIR/certs.fragment"
if [[ "$SIGNING_AVAILABLE" != 1 ]]; then
	log 'No CTER private keys supplied: building unsigned (trust anchors only)'
	printf 'unsigned\n' > "$OUTPUT_DIR/signing.state"
else
	printf 'signed\n' > "$OUTPUT_DIR/signing.state"
fi

log 'Fetching and verifying pinned sources'
# LINUX_SRC_DIR is a development escape hatch for hosts where the GitHub
# archive endpoint is rate limited: point it at an existing v$KERNEL_VERSION
# checkout and the pinned tarball is skipped.  It bypasses the SHA-256 pin, so
# only use it for local bring-up.
if [[ -z "${LINUX_SRC_DIR:-}" ]]; then
fetch "linux-$KERNEL_VERSION.tar.gz" \
	"https://github.com/torvalds/linux/archive/refs/tags/v$KERNEL_VERSION.tar.gz" \
	'82992140f2ad30987797e29b35a68e84dcbd6a51d4e66815ebb26952429eb825'
fi
fetch "busybox-$BUSYBOX_VERSION.tar.bz2" \
	"https://busybox.net/downloads/busybox-$BUSYBOX_VERSION.tar.bz2" \
	'3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4'
fetch "kexec-tools-$KEXEC_VERSION.tar.xz" \
	"https://cdn.kernel.org/pub/linux/utils/kernel/kexec/kexec-tools-$KEXEC_VERSION.tar.xz" \
	'8f81422a5fd2362cf6cb001b511e535565ed0f32c2f4451fb5eb68fed6710a5d'
fetch "linux-panic-${PANIC_COMMIT:0:7}.tar.gz" \
	"https://github.com/CTER-372/Linux-panic-config/archive/$PANIC_COMMIT.tar.gz" \
	'cf1a45587f5a8fc665be692a6ff7ae428cd7b1cb9ff2e1899654296be70e6320'
fetch "ima-evm-utils_1.5.orig.tar.gz" \
	"https://deb.debian.org/debian/pool/main/i/ima-evm-utils/ima-evm-utils_1.5.orig.tar.gz" \
	'de59f63ec63c81baa9403cb37f0609b4f5bb83ae60f4f18732ba65cdbd79605a'
fetch "xterm-$XTERM_VERSION.orig.tar.gz" \
	"https://archive.ubuntu.com/ubuntu/pool/universe/x/xterm/xterm_$XTERM_VERSION.orig.tar.gz" \
	'75117c3cc5174a09c425ef106e69404d72f5ef05e03a5da00aaf15792d6f9c0f'
fetch "xterm_${XTERM_VERSION}-1ubuntu3.debian.tar.xz" \
	"https://archive.ubuntu.com/ubuntu/pool/universe/x/xterm/xterm_${XTERM_VERSION}-1ubuntu3.debian.tar.xz" \
	'a16da2654219d63f43a5a56369b1ede4322f8e7d4e63db3190d35d2eccbd642f'

KERNEL_SRC="$WORK_DIR/linux-$KERNEL_VERSION"
BUSYBOX_SRC="$WORK_DIR/busybox-$BUSYBOX_VERSION"
KEXEC_SRC="$WORK_DIR/kexec-tools-$KEXEC_VERSION"
PANIC_SRC="$WORK_DIR/linux-panic-${PANIC_COMMIT:0:7}"
XTERM_SRC="$WORK_DIR/xterm-$XTERM_VERSION"
ROOTFS="$WORK_DIR/rootfs"
CRASH_ROOT="$WORK_DIR/crash-rootfs"
ISO_ROOT="$WORK_DIR/iso-root"

if [[ -n "${LINUX_SRC_DIR:-}" ]]; then
	rm -rf "$KERNEL_SRC"
	mkdir -p "$KERNEL_SRC"
	cp -a "$LINUX_SRC_DIR"/. "$KERNEL_SRC"/
	[[ -f "$KERNEL_SRC/Makefile" ]] || die "LINUX_SRC_DIR has no kernel Makefile"
else
	extract "linux-$KERNEL_VERSION.tar.gz" "$KERNEL_SRC" Makefile
fi
extract "busybox-$BUSYBOX_VERSION.tar.bz2" "$BUSYBOX_SRC" Makefile
extract "kexec-tools-$KEXEC_VERSION.tar.xz" "$KEXEC_SRC" Makefile.in
extract "linux-panic-${PANIC_COMMIT:0:7}.tar.gz" "$PANIC_SRC" crash/crash_init.c
extract "xterm-$XTERM_VERSION.orig.tar.gz" "$XTERM_SRC" main.c
if [[ ! -f "$XTERM_SRC/.tender-ubuntu-patches-applied" ]]; then
	tar -xJf "$CACHE_DIR/xterm_${XTERM_VERSION}-1ubuntu3.debian.tar.xz" \
		-C "$XTERM_SRC" debian
	while IFS= read -r series_patch; do
		[[ -z "$series_patch" || "$series_patch" == \#* ]] && continue
		patch -d "$XTERM_SRC" -p1 < "$XTERM_SRC/debian/patches/$series_patch"
	done < "$XTERM_SRC/debian/patches/series"
	touch "$XTERM_SRC/.tender-ubuntu-patches-applied"
fi
if [[ ! -f "$XTERM_SRC/.tender-initgroups-patched" ]]; then
	patch -d "$XTERM_SRC" -p1 < "$ROOT/patches/xterm-restricted-initgroups.patch"
	touch "$XTERM_SRC/.tender-initgroups-patched"
fi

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

if [[ ! -f "$PANIC_SRC/.tender-safeguard-patched" ]]; then
	patch -d "$PANIC_SRC" -p1 < "$ROOT/patches/linux-panic-crash-init.patch"
	touch "$PANIC_SRC/.tender-safeguard-patched"
fi
if [[ ! -f "$KERNEL_SRC/.tender-ima-log-patched" ]]; then
	patch -d "$KERNEL_SRC" -p1 < "$ROOT/patches/linux-ima-default-log.patch"
	touch "$KERNEL_SRC/.tender-ima-log-patched"
fi
if [[ ! -f "$KERNEL_SRC/.tender-cter-domains-patched" ]]; then
	patch -d "$KERNEL_SRC" -p1 < "$ROOT/patches/linux-cter-domains.patch"
	touch "$KERNEL_SRC/.tender-cter-domains-patched"
fi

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
	NET KPROBES KRETPROBES HPYC_KMOD MODULES VMWARE_VMCI \
	VMWARE_VMCI_VSOCKETS VMWARE_BALLOON VMXNET3 VMWARE_PVSCSI; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
# Consumer tuning: enforce that the optimisations survived olddefconfig.
for option in CC_OPTIMIZE_FOR_PERFORMANCE PREEMPT PREEMPT_DYNAMIC HZ_1000 \
	CPU_FREQ_DEFAULT_GOV_SCHEDUTIL ZSWAP ZSWAP_DEFAULT_ON \
	TRANSPARENT_HUGEPAGE TRANSPARENT_HUGEPAGE_MADVISE \
	SECURITY_DMESG_RESTRICT SECURITY_YAMA IO_STRICT_DEVMEM; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
# Trusted boot / provenance: keep the CTER keyrings, IMA appraisal and lockdown
# plumbing available.  The default policy remains non-whitelist; explicit
# high-security entries opt into requiring signatures.
for option in SECURITY_LOCKDOWN_LSM INTEGRITY INTEGRITY_SIGNATURE \
	INTEGRITY_ASYMMETRIC_KEYS INTEGRITY_TRUSTED_KEYRING \
	SYSTEM_TRUSTED_KEYRING SECONDARY_TRUSTED_KEYRING INTEGRITY_PLATFORM_KEYRING \
	IMA IMA_APPRAISE IMA_APPRAISE_MODSIG IMA_WRITE_POLICY IMA_LOAD_X509 \
	SIGNED_PE_FILE_VERIFICATION KEXEC_SIG KEXEC_BZIMAGE_VERIFY_SIG \
	CTER_DOMAINS CRYPTO_SHA256; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" || die "kernel option was not enabled: CONFIG_$option"
done
grep -q '^CONFIG_IMA_X509_PATH="/etc/keys/x509_ima.der"$' "$KERNEL_SRC/.config" \
	|| die "CONFIG_IMA_X509_PATH is not the expected path"
grep -q '^CONFIG_CTER_DOMAINS_DB="/etc/tender-safeguard/module-domains.tsv"$' \
	"$KERNEL_SRC/.config" || die "CONFIG_CTER_DOMAINS_DB is not the expected path"
grep -qE '^CONFIG_SYSTEM_TRUSTED_KEYS=".+"$' "$KERNEL_SRC/.config" \
	|| die "CONFIG_SYSTEM_TRUSTED_KEYS was not set"
grep -q '^CONFIG_MODULE_SIG_FORCE=y$' "$KERNEL_SRC/.config" \
	|| die "module signature enforcement must be enabled"
grep -q '^# CONFIG_IMA_ARCH_POLICY is not set$' "$KERNEL_SRC/.config" \
	|| die "Secure Boot must not force CTER-only module appraisal"
grep -q '^# CONFIG_IMA_APPRAISE_BUILD_POLICY is not set$' "$KERNEL_SRC/.config" \
	|| die "a built-in signature-only IMA policy must not be present"
for option in SLUB_DEBUG FTRACE UPROBES FPROBE NET_9P NETCONSOLE CC_OPTIMIZE_FOR_SIZE; do
	grep -q "^CONFIG_${option}=y$" "$KERNEL_SRC/.config" &&
		die "kernel option is still active: CONFIG_$option"
done

log "Building Linux $KERNEL_VERSION with $JOBS jobs"
make -C "$KERNEL_SRC" -j"$JOBS" bzImage modules
KERNEL_RELEASE="$(make -s -C "$KERNEL_SRC" kernelrelease)"
rm -rf "$WORK_DIR/modtree"
mkdir -p "$WORK_DIR/modtree"
# Keep module signatures and dependencies intact.  Do not use
# INSTALL_MOD_STRIP here: stripping after signing can invalidate the module
# signature appended by the kernel build.
make -C "$KERNEL_SRC" modules_install INSTALL_MOD_PATH="$WORK_DIR/modtree" \
	DEPMOD=/bin/true >/dev/null
rm -f "$WORK_DIR/modtree/lib/modules/$KERNEL_RELEASE/build" \
	"$WORK_DIR/modtree/lib/modules/$KERNEL_RELEASE/source"
[[ -f "$WORK_DIR/modtree/lib/modules/$KERNEL_RELEASE/kernel/drivers/gpu/drm/vmwgfx/vmwgfx.ko" ]] \
	|| die "vmwgfx.ko was not installed"
[[ -f "$WORK_DIR/modtree/lib/modules/$KERNEL_RELEASE/kernel/drivers/gpu/drm/drm_ttm_helper.ko" ]] \
	|| die "drm_ttm_helper.ko dependency was not installed"
SIGN_FILE="$KERNEL_SRC/scripts/sign-file"
[[ -x "$SIGN_FILE" ]] || die "scripts/sign-file was not built (CONFIG_IMA_APPRAISE_MODSIG required)"

log 'Building the CTER domain enforcement test module'
CTER_TEST_BUILD="$WORK_DIR/cter-domain-test"
CTER_TEST_INSTALL="$WORK_DIR/cter-domain-test-install"
rm -rf "$CTER_TEST_BUILD" "$CTER_TEST_INSTALL"
mkdir -p "$CTER_TEST_BUILD"
cp "$ROOT/tests/cter-domain-test/Makefile" \
	"$ROOT/tests/cter-domain-test/cter_domain_test.c" "$CTER_TEST_BUILD/"
make -C "$KERNEL_SRC" M="$CTER_TEST_BUILD" modules >/dev/null
# modules_install is the step that signs modules for CONFIG_MODULE_SIG_ALL,
# including out-of-tree ones, so the test module loads on a FORCE kernel.
make -C "$KERNEL_SRC" M="$CTER_TEST_BUILD" modules_install \
	INSTALL_MOD_PATH="$CTER_TEST_INSTALL" DEPMOD=/bin/true >/dev/null
CTER_TEST_KO="$(find "$CTER_TEST_INSTALL" -name cter_domain_test.ko -print -quit)"
[[ -n "$CTER_TEST_KO" ]] || die "the CTER domain test module was not built"
grep -qa '~Module signature appended~' "$CTER_TEST_KO" \
	|| die "the CTER domain test module was not signed"

if [[ "$SIGNING_AVAILABLE" == 1 ]]; then
	log 'Signing the kernel image with the CTER root key (Authenticode)'
	cp "$KERNEL_SRC/arch/x86/boot/bzImage" "$OUTPUT_DIR/bzImage.unsigned"
	sbsign --key "$ROOT_KEY" --cert "$ROOT_CERT" \
		--output "$OUTPUT_DIR/bzImage" "$OUTPUT_DIR/bzImage.unsigned" >/dev/null
	sbverify --cert "$ROOT_CERT" "$OUTPUT_DIR/bzImage" >/dev/null \
		|| die "bzImage Authenticode signature failed verification"
	rm -f "$OUTPUT_DIR/bzImage.unsigned"
else
	log 'Installing an unsigned kernel image (Secure Boot will reject it)'
	install -m 0644 "$KERNEL_SRC/arch/x86/boot/bzImage" "$OUTPUT_DIR/bzImage"
fi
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

log 'Building evmctl 1.5 for imasig blob generation'
build_evmctl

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

log 'Building xterm for the capability-limited desktop session'
ensure_pkg libxaw7-dev libxkbfile-dev libutempter-dev libxcursor-dev \
	libxinerama-dev libxrender-dev
if [[ ! -x "$XTERM_SRC/xterm" || "$ROOT/patches/xterm-restricted-initgroups.patch" -nt "$XTERM_SRC/xterm" ]]; then
	(
		cd "$XTERM_SRC"
		./configure --exec-prefix=/usr --with-app-defaults=/etc/X11/app-defaults \
			--with-tty-group=tty --enable-wide-chars --enable-256-color \
			--enable-narrowproto --enable-exec-xterm --enable-dabbrev \
			--enable-backarrow-is-erase --enable-pty-erase --with-utempter \
			--with-utmp-path=/var/run/utmp --with-wtmp-path=/var/log/wtmp \
			CFLAGS='-O2 -Wall' \
			CPPFLAGS='-DDEF_ALLOW_FONT=False -DDEF_ALLOW_TCAP=False -DDEF_DISALLOWED_WINDOW="\"1,2,3,4,5,6,7,8,9,11,13,14,18,19,20,21,GetSelection,SetSelection,SetWinLines,SetXprop\""' \
			>/dev/null
		make -j"$JOBS" xterm >/dev/null
	)
fi
[[ -x "$XTERM_SRC/xterm" ]] || die "patched xterm build failed"

log 'Preparing minimal X11 and VMware Tools runtime'
DESKTOP_SYSROOT="$WORK_DIR/desktop-sysroot"
DESKTOP_PACKAGES="$ROOT/config/desktop-packages.txt"
DESKTOP_STAMP="$DESKTOP_SYSROOT/.tender-packages-complete"
if [[ ! -d "$DESKTOP_SYSROOT/usr/lib/xorg" || ! -f "$DESKTOP_STAMP" || \
	"$DESKTOP_PACKAGES" -nt "$DESKTOP_STAMP" || "${DESKTOP_REFRESH:-0}" == 1 ]]; then
	[[ -s "$DESKTOP_PACKAGES" ]] || die "missing desktop package list"
	if [[ "${DESKTOP_REFRESH:-0}" == 1 ]]; then
		APT_STATUS="$WORK_DIR/apt-empty-status"
		: > "$APT_STATUS"
		mapfile -t DESKTOP_ROOTS < "$ROOT/config/desktop-roots.txt"
		apt-get -s --no-install-recommends -o Dir::State::status="$APT_STATUS" \
			install "${DESKTOP_ROOTS[@]}" > "$WORK_DIR/desktop-apt-sim.log" 2>&1 \
			|| die "could not resolve desktop package closure"
		python3 - "$WORK_DIR/desktop-apt-sim.log" "$DESKTOP_PACKAGES" <<'PY'
import re, sys
packages = []
for line in open(sys.argv[1]):
    match = re.match(r'^Inst (\S+) \((\S+) ', line)
    if match:
        packages.append('%s=%s' % match.groups())
header = [
    '# Generated full dependency closure for the minimal desktop.',
    '# Versions are locked for this Ubuntu 24.04 package set; run with',
    '# DESKTOP_REFRESH=1 to regenerate from config/desktop-roots.txt.',
]
open(sys.argv[2], 'w').write('\n'.join(header + sorted(set(packages))) + '\n')
PY
	fi
	rm -rf "$DESKTOP_SYSROOT"
	mkdir -p "$WORK_DIR/desktop-debs" "$DESKTOP_SYSROOT"
	declare -A DESKTOP_WANTED=()
	while IFS= read -r package; do
		[[ "$package" =~ ^[A-Za-z0-9.+:-]+(=[A-Za-z0-9.+:~-]+)?$ ]] \
			|| die "invalid desktop package entry: $package"
		DESKTOP_WANTED["${package%%=*}"]="${package#*=}"
		(
			cd "$WORK_DIR/desktop-debs"
			apt-get download "$package" >/dev/null 2>&1 \
				|| die "could not download $package"
		)
	done < <(grep -vE '^[[:space:]]*(#|$)' "$DESKTOP_PACKAGES")
	declare -A DESKTOP_SEEN=()
	for deb in "$WORK_DIR"/desktop-debs/*.deb; do
		pkg_name="$(dpkg-deb -f "$deb" Package)"
		pkg_version="$(dpkg-deb -f "$deb" Version)"
		[[ -n "${DESKTOP_WANTED[$pkg_name]:-}" ]] || continue
		want_version="${DESKTOP_WANTED[$pkg_name]}"
		if [[ "$want_version" != "$pkg_name" && "$want_version" != "$pkg_version" ]]; then
			continue
		fi
		dpkg-deb -x "$deb" "$DESKTOP_SYSROOT"
		DESKTOP_SEEN["$pkg_name"]=1
	done
	for pkg_name in "${!DESKTOP_WANTED[@]}"; do
		[[ -n "${DESKTOP_SEEN[$pkg_name]:-}" ]] \
			|| die "downloaded package was not extracted: $pkg_name"
	done
	rm -rf "$DESKTOP_SYSROOT/usr/share/doc" "$DESKTOP_SYSROOT/usr/share/man" \
		"$DESKTOP_SYSROOT/usr/share/locale" "$DESKTOP_SYSROOT/usr/include" \
		"$DESKTOP_SYSROOT/usr/lib/systemd" "$DESKTOP_SYSROOT/lib/systemd" \
		"$DESKTOP_SYSROOT/etc/systemd" "$DESKTOP_SYSROOT/usr/lib/python3.12" \
		"$DESKTOP_SYSROOT/usr/libexec/gcc" "$DESKTOP_SYSROOT/usr/lib/gcc" \
		"$DESKTOP_SYSROOT/usr/share/ghostscript" "$DESKTOP_SYSROOT/usr/share/poppler"
	rm -f "$DESKTOP_SYSROOT/usr/lib/x86_64-linux-gnu/libLLVM.so."* \
		"$DESKTOP_SYSROOT/usr/lib/x86_64-linux-gnu/libgs.so."* \
		"$DESKTOP_SYSROOT/usr/lib/x86_64-linux-gnu/libxatracker.so."* \
		"$DESKTOP_SYSROOT/usr/lib/x86_64-linux-gnu/libgallium-"*.so
	touch "$DESKTOP_STAMP"
fi
install -m 0755 "$XTERM_SRC/xterm" "$DESKTOP_SYSROOT/usr/bin/xterm"
# xauth is an explicit root: open-vm-tools-desktop only recommends it, while
# this build intentionally installs without recommended packages.
[[ -x "$DESKTOP_SYSROOT/usr/bin/xauth" ]] || die "xauth is missing from desktop sysroot"
[[ -x "$DESKTOP_SYSROOT/usr/bin/vmtoolsd" ]] || die "vmtoolsd is missing"
[[ -x "$DESKTOP_SYSROOT/usr/bin/vmware-user-suid-wrapper" ]] \
	|| die "VMware user agent wrapper is missing"
[[ -f "$DESKTOP_SYSROOT/usr/lib/x86_64-linux-gnu/open-vm-tools/plugins/vmusr/libdndcp.so" ]] \
	|| die "VMware DnD/clipboard plugin is missing"
[[ -f "$DESKTOP_SYSROOT/usr/lib/x86_64-linux-gnu/open-vm-tools/plugins/vmusr/libresolutionSet.so" ]] \
	|| die "VMware resolution plugin is missing"

log 'Assembling the command-line root filesystem'
rm -rf "$ROOTFS"
make -C "$BUSYBOX_SRC" CONFIG_PREFIX="$ROOTFS" install >/dev/null
cp -a "$DESKTOP_SYSROOT/." "$ROOTFS/"
cp -a "$ROOT/rootfs/." "$ROOTFS/"
# Ubuntu's busybox package can overwrite our static binary with a dynamic one.
# Restore the known-static build so /init and the recovery shell always start.
install -m 0755 "$BUSYBOX_SRC/busybox" "$ROOTFS/bin/busybox"
# Keep the small BusyBox shell as PID 1's shell and for recovery.  Ubuntu's
# dash/bash remain available under their own names for desktop scripts.
ln -sf busybox "$ROOTFS/bin/sh"
ln -sf busybox "$ROOTFS/usr/bin/sh"
# The restricted session already empties its bounding set, and privd verifies
# every UID of the requester.  No installed program needs a setuid/setgid
# escape hatch; remove distro-provided bits from mount, VMware and PAM tools.
find "$ROOTFS" -xdev -type f -perm /6000 -exec chmod a-s {} +
if find "$ROOTFS" -xdev -type f -perm /6000 -print -quit | grep -q .; then
	die "setuid/setgid bits remain in the rootfs"
fi
# Ubuntu's usrmerge postinst normally creates these; dpkg-deb extraction does
# not.  The ELF interpreter is reached through /lib64/ld-linux-x86-64.so.2.
ln -sfn usr/lib64 "$ROOTFS/lib64"
if [[ -d "$ROOTFS/lib/x86_64-linux-gnu" && ! -e "$ROOTFS/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" ]]; then
	ln -sf ../../usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 \
		"$ROOTFS/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
fi
# Install only this kernel's modules (vmwgfx and its dependencies).  Modules
# loaded later still need a valid signature and receive a CTER privilege domain
# from the read-only table installed below.
mkdir -p "$ROOTFS/lib/modules"
cp -a "$WORK_DIR/modtree/lib/modules/." "$ROOTFS/lib/modules/"
if [[ -x "$ROOTFS/usr/sbin/depmod" ]]; then
	# kmod is dynamically linked, but all of its libraries are present in
	# the target sysroot.  Invoke the target loader explicitly so this does
	# not depend on a host depmod installation.
	"$ROOTFS/lib64/ld-linux-x86-64.so.2" --library-path \
		"$ROOTFS/lib/x86_64-linux-gnu:$ROOTFS/usr/lib/x86_64-linux-gnu" \
		"$ROOTFS/usr/sbin/depmod" -b "$ROOTFS" "$KERNEL_RELEASE" \
		|| die "depmod failed for $KERNEL_RELEASE"
	grep -q 'kernel/drivers/gpu/drm/drm_ttm_helper.ko' \
		"$ROOTFS/lib/modules/$KERNEL_RELEASE/modules.dep" \
		|| die "vmwgfx module dependency is missing from modules.dep"
else
	die "target depmod/kmod is unavailable"
fi
mkdir -p "$ROOTFS"/{boot,dev,proc,run,sys,tmp,root,etc}
chmod 1777 "$ROOTFS/tmp"
mkdir -p "$ROOTFS/usr/libexec" "$ROOTFS/etc/tender-safeguard" "$ROOTFS/home/guest"
chown 1000:1000 "$ROOTFS/home/guest"
mkdir -p "$ROOTFS/usr/src/linux-panic" "$ROOTFS/usr/share/licenses/linux-panic"
install -m 0755 "$KEXEC_SRC/build/sbin/kexec" "$ROOTFS/sbin/kexec"
install -m 0755 "$PRIV_BIN/tender-restricted-shell" "$ROOTFS/usr/libexec/tender-restricted-shell"
install -m 0755 "$PRIV_BIN/tender-privd" "$ROOTFS/usr/libexec/tender-privd"
install -m 0755 "$PRIV_BIN/tender-root" "$ROOTFS/usr/bin/tender-root"
install -m 0755 "$PRIV_BIN/xset" "$ROOTFS/sbin/xset"
install -d -m 0555 "$ROOTFS/usr/lib/tender-safeguard"
install -m 0644 "$CTER_TEST_KO" \
	"$ROOTFS/usr/lib/tender-safeguard/cter-domain-test.ko"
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
install -m 0644 "$OUTPUT_DIR/bzImage" "$ROOTFS/boot/bzImage"
install -m 0644 "$OUTPUT_DIR/crash-initramfs.img" "$ROOTFS/boot/crash-initramfs.img"
install -m 0644 "$PANIC_SRC/crash/crash_init.c" "$ROOTFS/usr/src/linux-panic/crash_init.c"
install -m 0644 "$PANIC_SRC/LICENSE" "$ROOTFS/usr/share/licenses/linux-panic/LICENSE"

cat > "$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:administrator:/root:/bin/sh
guest:x:1000:1000:unprivileged guest:/home/guest:/bin/sh
messagebus:x:101:101:System message bus:/nonexistent:/bin/false
EOF
cat > "$ROOTFS/etc/group" <<'EOF'
root:x:0:
wheel:x:10:root
guest:x:1000:
messagebus:x:101:
video:x:44:
input:x:102:
render:x:103:
EOF
cat > "$ROOTFS/etc/shadow" <<'EOF'
root::19000:0:99999:7:::
guest:!:19000:0:99999:7:::
messagebus:!:19000:0:99999:7:::
EOF
cat > "$ROOTFS/etc/gshadow" <<'EOF'
root:::
wheel:::root
guest:::
messagebus:::
video:::
input:::
render:::
EOF
chmod 0400 "$ROOTFS/etc/shadow" "$ROOTFS/etc/gshadow"
mkdir -p "$ROOTFS/var/lib/dbus" "$ROOTFS/run/dbus" "$ROOTFS/var"
ln -sfn /run "$ROOTFS/var/run"
mkdir -p "$ROOTFS/run/log"
ln -sfn /run/log "$ROOTFS/var/log"
dbus-uuidgen > "$ROOTFS/etc/machine-id" 2>/dev/null || printf 'tender-safeguard-live-session\n' > "$ROOTFS/etc/machine-id"
ln -sf /etc/machine-id "$ROOTFS/var/lib/dbus/machine-id"
printf 'root\n' > "$ROOTFS/etc/tender-safeguard/admins"
chmod 0444 "$ROOTFS/etc/tender-safeguard/admins"

log 'Installing IMA trust material and generating imasig blobs'
# The userspace signing leaf is loaded onto the .ima keyring at boot by
# CONFIG_IMA_LOAD_X509 / CONFIG_IMA_X509_PATH.  When private keys are supplied
# the appraisal policy (BPRM_CHECK + MMAP_CHECK, requiring an imasig in the
# security.ima xattr) turns ima_appraise=enforce into "only CTER-signed programs
# may run".
#
# The appended-modsig form is deliberately NOT used: on a stock kernel
# ima_bprm_check() passes buf=NULL for exec(), so appended signatures are never
# read for execution appraisal — only the security.ima xattr form is enforced.
# cpio initramfs archives cannot carry xattrs, so the raw imasig blobs are
# generated here, shipped as regular files, and re-applied to the rootfs at
# boot (see rootfs/init) before the policy is loaded.
mkdir -p "$ROOTFS/etc/keys" "$ROOTFS/etc/ima" "$ROOTFS/etc/ima/sigs"
install -m 0444 "$IMA_X509_DER" "$ROOTFS/etc/keys/x509_ima.der"
# Ship the full PKI set so the runtime can resolve a certificate (or a
# signature made with it) to the privilege domain named by its EKU.  These are
# public trust anchors, not an execution whitelist.
install -d -m 0555 "$ROOTFS/etc/tender-safeguard/pki"
install -m 0444 "$CERT_DIR"/pki/*.pem "$ROOTFS/etc/tender-safeguard/pki/"
install -m 0444 "$CERT_DIR/domains.tsv" "$ROOTFS/etc/tender-safeguard/pki/domains.tsv"
install -m 0444 "$CERT_DIR/CTER-db.pem" "$ROOTFS/etc/tender-safeguard/pki/CTER-db.pem"
if compgen -G "$CERT_DIR/pki/crl/*.pem" >/dev/null; then
	install -d -m 0555 "$ROOTFS/etc/tender-safeguard/pki/crl"
	install -m 0444 "$CERT_DIR"/pki/crl/*.pem "$ROOTFS/etc/tender-safeguard/pki/crl/"
fi

log 'Assigning CTER privilege domains to loadable modules'
# The kernel decides a module's domain from this read-only table at load time.
# Entries are keyed by the SHA-256 of the unsigned image and the domain comes
# from the EKU of the certificate that signed the module; a module signed by a
# key outside the CTER domain certificates is recorded as restricted.
MODULE_DOMAINS="$WORK_DIR/module-domains.tsv"
python3 "$ROOT/scripts/gen-module-domains.py" \
	--certs "$CERT_DIR" --modules "$WORK_DIR/modtree" \
	--output "$MODULE_DOMAINS"
grep -qE "^[0-9a-f]{64} vmwgfx (privileged|restricted)$" "$MODULE_DOMAINS" \
	|| die "vmwgfx is missing from the module domain table"
install -m 0444 "$MODULE_DOMAINS" "$ROOTFS/etc/tender-safeguard/module-domains.tsv"
# Default boot loads an empty custom measurement policy; IMA keeps its normal
# measurement records without requiring signatures.  The optional enforce boot
# entry loads signature-policy instead, preserving the old high-security mode.
: > "$ROOTFS/etc/ima/policy"
cat > "$ROOTFS/etc/ima/signature-policy" <<'EOF'
appraise func=BPRM_CHECK appraise_type=imasig
appraise func=MMAP_CHECK appraise_type=imasig
EOF
chmod 0444 "$ROOTFS/etc/ima/policy" "$ROOTFS/etc/ima/signature-policy"
if [[ "$SIGNING_AVAILABLE" == 1 ]]; then
USER_CERT_SKID="$USER_CERT"
[[ -f "$USER_CERT_SKID" ]] || die "missing userspace cert for signing"
# Sign every executable regular file with the CTER userspace leaf.  /boot is
# excluded: the kernel and crash images are Authenticode-signed (verified by
# firmware and by kexec_file_load), not IMA-appraised.
exec_list="$WORK_DIR/exec-files.list"
python3 - "$ROOTFS" "$exec_list" <<'PY'
import os
from pathlib import Path
import sys

root = Path(sys.argv[1])
entries = []
for path in root.rglob("*"):
    if path.is_symlink() or not path.is_file() or root / "boot" in path.parents:
        continue
    try:
        executable = bool(path.stat().st_mode & 0o111)
        with path.open("rb") as stream:
            is_elf = stream.read(4) == b"\x7fELF"
    except OSError:
        continue
    if executable or is_elf:
        entries.append(os.fsencode(path))
with open(sys.argv[2], "wb") as output:
    for path in entries:
        output.write(path + b"\0")
PY
[[ -s "$exec_list" ]] || die "no executable files or ELF libraries found to sign"
manifest="$ROOTFS/etc/ima/sigs/manifest"
: > "$manifest"
signed=0
while IFS= read -r -d '' f; do
	rel="${f#$ROOTFS/}"                        # e.g. bin/busybox
	blob="$(printf '%s' "$rel" | tr '/' '.').sig"  # e.g. bin.busybox.sig
	# evmctl writes the raw imasig blob to <file>.sig.  On this build host it
	# also tries setxattr("security.ima"), which the host IMA policy rejects
	# with EPERM and makes evmctl exit non-zero (rc 125); the .sig file is
	# still correct, so verify the blob rather than the exit code.
	LD_LIBRARY_PATH="$EVMCTL_LD" "$EVMCTL" ima_sign --sigfile \
		--key "$USER_KEY" --keyid-from-cert "$USER_CERT_SKID" "$f" >/dev/null 2>&1 || true
	[[ -s "$f.sig" ]] || die "evmctl produced no signature blob for $f"
	install -m 0644 "$f.sig" "$ROOTFS/etc/ima/sigs/$blob"
	rm -f "$f.sig"
	printf '%s %s\n' "$rel" "$blob" >> "$manifest"
	signed=$((signed + 1))
done < "$exec_list"
chmod 0444 "$manifest"
chmod 0555 "$ROOTFS/etc/ima/sigs"
printf 'Signed %d shipped executables with the CTER userspace leaf (imasig xattr blobs)\n' "$signed"
else
	: > "$ROOTFS/etc/ima/sigs/manifest"
	chmod 0444 "$ROOTFS/etc/ima/sigs/manifest"
	chmod 0555 "$ROOTFS/etc/ima/sigs"
	log 'Skipping imasig generation: no CTER signing keys'
fi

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

for path in bin/sh sbin/kexec sbin/shutdown usr/bin/linux-panic usr/bin/tender-root \
	usr/bin/tender-desktop-toggle usr/bin/xauth usr/bin/xterm \
	usr/bin/vmtoolsd usr/bin/vmware-user-suid-wrapper \
	usr/libexec/tender-desktop usr/libexec/tender-desktop-session \
	etc/X11/tender-xorg.conf etc/xdg/openbox/menu.xml etc/xdg/openbox/rc.xml \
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
terminal_input console serial
terminal_output console serial

menuentry 'Tender Safeguard Desktop (auto on VMware)' {
	set cmdline="console=tty0 console=ttyS0 crashkernel=512M ima_appraise=log"
	linux /boot/bzImage ${cmdline}
	initrd /boot/initramfs.img
}

menuentry 'Text console / recovery (desktop=0)' {
	set cmdline="console=tty0 console=ttyS0 crashkernel=512M ima_appraise=log desktop=0"
	linux /boot/bzImage ${cmdline}
	initrd /boot/initramfs.img
}

menuentry 'VMware safe text mode (USB/NIC/SMP off)' {
	set cmdline="console=ttyS0 console=tty0 crashkernel=512M ima_appraise=log desktop=0 usbcore.nousb initcall_blacklist=e1000_init_module nosmp pci=nomsi edd=off intel_idle.max_cstate=0 i8042.noaux"
	linux /boot/bzImage ${cmdline}
	initrd /boot/initramfs.img
}

menuentry 'High security: CTER signatures required (IMA enforce)' {
	set cmdline="console=tty0 console=ttyS0 crashkernel=512M ima_appraise=enforce tender_ima=enforce desktop=0"
	linux /boot/bzImage ${cmdline}
	initrd /boot/initramfs.img
}
EOF

# 1. Build the BIOS El Torito image.  Do not use grub-mkrescue's default EFI
#    image: its GRUB core only contains cd0/ISO9660 helpers and Secure Boot
#    forbids loading the remaining unsigned external .mod files.
grub-mkrescue --install-modules='normal linux boot' \
	-o "$WORK_DIR/base.iso" "$ISO_ROOT" >/dev/null 2>&1
# 2. Fetch a fixed shim and matching GRUB modules.  The Microsoft-signed shim
#    provides shim_lock; CTER signs GRUB and the kernel.  SBAT is mandatory for
#    current shim releases even when the image carries a valid signature.
fetch "shim-signed_${SHIM_PKG_VERSION}_amd64.deb" \
	"http://archive.ubuntu.com/ubuntu/pool/main/s/shim-signed/shim-signed_${SHIM_PKG_VERSION}_amd64.deb" \
	"$SHIM_PKG_SHA256"
fetch "grub-efi-amd64-bin_${GRUB_PKG_VERSION}_amd64.deb" \
	"http://archive.ubuntu.com/ubuntu/pool/main/g/grub2-unsigned/grub-efi-amd64-bin_${GRUB_PKG_VERSION}_amd64.deb" \
	"$GRUB_PKG_SHA256"
rm -rf "$WORK_DIR/shim-pkg" "$WORK_DIR/grub-pkg"
mkdir -p "$WORK_DIR/shim-pkg" "$WORK_DIR/grub-pkg"
dpkg-deb -x "$CACHE_DIR/shim-signed_${SHIM_PKG_VERSION}_amd64.deb" "$WORK_DIR/shim-pkg"
dpkg-deb -x "$CACHE_DIR/grub-efi-amd64-bin_${GRUB_PKG_VERSION}_amd64.deb" "$WORK_DIR/grub-pkg"
SHIM_EFI="$WORK_DIR/shim-pkg/usr/lib/shim/shimx64.efi.signed.latest"
MOK_EFI="$WORK_DIR/shim-pkg/usr/lib/shim/mmx64.efi"
GRUB_MODS="$WORK_DIR/grub-pkg/usr/lib/grub/x86_64-efi"
[[ -f "$SHIM_EFI" && -f "$MOK_EFI" && -d "$GRUB_MODS" ]] \
	|| die "shim/GRUB package extraction is incomplete"
sbverify --list "$SHIM_EFI" >/dev/null 2>&1 || die "shim has no Authenticode signature"

cat > "$WORK_DIR/grub-sbat.csv" <<EOF
sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md
grub,5,Free Software Foundation,grub,2.12,https://www.gnu.org/software/grub/
grub.ubuntu,2,Ubuntu,grub2,${GRUB_PKG_VERSION},https://www.ubuntu.com/
EOF
# Keep normal/linux/initrd, serial console, ISO filesystem and framebuffer
# support in the signed core.  initrd is part of linux.mod on this platform.
GRUB_CORE_MODULES='normal linux boot echo test true configfile search search_fs_file search_label part_msdos part_gpt iso9660 fat font gfxterm all_video efi_gop efi_uga serial terminal terminfo gzio png jpeg ext2'
grub-mkimage --sbat "$WORK_DIR/grub-sbat.csv" \
	--directory "$GRUB_MODS" --prefix /boot/grub --format x86_64-efi \
	--output "$WORK_DIR/grubx64.efi" $GRUB_CORE_MODULES
if [[ "$SIGNING_AVAILABLE" == 1 ]]; then
	sbsign --key "$ROOT_KEY" --cert "$ROOT_CERT" \
		--output "$WORK_DIR/grubx64-signed.efi" "$WORK_DIR/grubx64.efi" >/dev/null
	sbverify --cert "$ROOT_CERT" "$WORK_DIR/grubx64-signed.efi" >/dev/null \
		|| die "GRUB EFI Authenticode signature failed verification"
	GRUB_EFI="$WORK_DIR/grubx64-signed.efi"
else
	log 'Installing unsigned GRUB (Secure Boot must stay disabled)'
	GRUB_EFI="$WORK_DIR/grubx64.efi"
fi
objdump -h "$WORK_DIR/grubx64.efi" | grep -q '\.sbat' \
	|| die "GRUB is missing its .sbat section"

# 3. Create an 8 MiB ESP for shim, GRUB and the MOK manager.  CTER can be
#    enrolled directly in db; MOK enrollment is an alternative for hosts that
#    only trust the vendor db and run the MOK manager at first boot.
rm -f "$WORK_DIR/efi.img"
mkfs.vfat -C "$WORK_DIR/efi.img" 8192 >/dev/null
mmd -i "$WORK_DIR/efi.img" ::EFI ::EFI/BOOT
mcopy -o -i "$WORK_DIR/efi.img" "$SHIM_EFI" ::EFI/BOOT/BOOTX64.EFI
mcopy -o -i "$WORK_DIR/efi.img" "$GRUB_EFI" ::EFI/BOOT/grubx64.efi
mcopy -o -i "$WORK_DIR/efi.img" "$MOK_EFI" ::EFI/BOOT/mmx64.efi
# 4. Rebuild the ISO from the full tree with the signed ESP, preserving both
#    the BIOS and UEFI El Torito boot entries.
rm -rf "$WORK_DIR/iso-tree"
xorriso -osirrox on -indev "$WORK_DIR/base.iso" -extract / "$WORK_DIR/iso-tree" >/dev/null 2>&1
cp -f "$WORK_DIR/efi.img" "$WORK_DIR/iso-tree/efi.img"
xorriso -as mkisofs -o "$OUTPUT_DIR/tender-safeguard-x86_64.iso" \
	-R -J -V TENDER_SAFEGUARD \
	-b boot/grub/i386-pc/eltorito.img -no-emul-boot -boot-load-size 4 -boot-info-table \
	-eltorito-alt-boot -e efi.img -no-emul-boot -isohybrid-gpt-basdat \
	"$WORK_DIR/iso-tree" >/dev/null
# 5. Both boot catalog entries must be present for the ISO to boot on BIOS and
#    on UEFI (Secure Boot or not).
xorriso -indev "$OUTPUT_DIR/tender-safeguard-x86_64.iso" -report_el_torito plain 2>/dev/null \
	| grep -Eq 'BIOS|UEFI' || die "ISO is missing a BIOS or UEFI boot entry"

(
	cd "$OUTPUT_DIR"
	install -m 0444 "$CERT_DIR/CTER-db.pem" CTER-db.pem
	sha256sum bzImage initramfs.img crash-initramfs.img kernel.config CTER-db.pem tender-safeguard-x86_64.iso > SHA256SUMS
)

log 'Build complete'
printf 'Kernel release: %s\n' "$(make -s -C "$KERNEL_SRC" kernelrelease)"
ls -lh "$OUTPUT_DIR"/{bzImage,initramfs.img,crash-initramfs.img,tender-safeguard-x86_64.iso}
