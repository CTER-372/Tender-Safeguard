#!/bin/bash
# 在 Linux 构建机上编译并签名 HPYC 内核模块。
#
# 产物: packaging/prebuilt/<内核版本>/{hpyc_kmod,hpyc_hv_probe,hpyc_hv_vmm}.ko
# 之后用 build_deb.py 打包，安装端只拿到已签名模块，完全不接触私钥。
#
# 证书分工:
#   kmod.key/kmod.crt  主内核模块 hpyc_kmod
#   hv.key/hv.crt      虚拟化模块 hpyc_hv_probe / hpyc_hv_vmm
#
# 用法:
#   ./packaging/build_signed_modules.sh
#   可用 LACE_KMOD_KEY / LACE_KMOD_CRT / LACE_HV_KEY / LACE_HV_CRT 覆盖默认路径。
#
# 要求: 当前内核的头文件（linux-headers-$(uname -r)）、gcc、make
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SIGN="$ROOT/packaging/signing"
KMOD_KEY="${LACE_KMOD_KEY:-$SIGN/kmod.key}"
KMOD_CRT="${LACE_KMOD_CRT:-$SIGN/kmod.crt}"
HV_KEY="${LACE_HV_KEY:-$SIGN/hv.key}"
HV_CRT="${LACE_HV_CRT:-$SIGN/hv.crt}"
KVER="${LACE_TARGET_KVER:-$(uname -r)}"
KSRC="/lib/modules/${KVER}/build"
OUT="$ROOT/packaging/prebuilt/$KVER"

if [ ! -d "$KSRC" ]; then
	echo "[sign] 缺少内核头文件: $KSRC" >&2
	echo "[sign] 请执行: sudo apt install linux-headers-$KVER" >&2
	exit 1
fi
for f in "$KMOD_KEY" "$KMOD_CRT" "$HV_KEY" "$HV_CRT"; do
	if [ ! -f "$f" ]; then
		echo "[sign] 缺少签名材料: $f" >&2
		exit 1
	fi
done

find_sign_file() {
	local c

	# /lib/modules/$(uname -r)/build 是符号链接，必须解析后再查
	for c in "$KSRC/scripts/sign-file" \
		 "$(readlink -f "$KSRC" 2>/dev/null)/scripts/sign-file"; do
		[ -f "$c" ] && { echo "$c"; return 0; }
	done
	c="$(find -L "$KSRC" -type f -name sign-file 2>/dev/null | head -n1)"
	[ -n "$c" ] && { echo "$c"; return 0; }
	c="$(ls -1 /usr/lib/linux-kbuild-*/scripts/sign-file 2>/dev/null | sort -V | tail -n1)"
	[ -n "$c" ] && { echo "$c"; return 0; }
	return 1
}

SIGN_FILE="$(find_sign_file)"
if [ -z "$SIGN_FILE" ]; then
	echo "[sign] 未找到内核 sign-file 工具。诊断信息：" >&2
	echo "  KSRC=$(readlink -f "$KSRC")" >&2
	ls -l "$KSRC/scripts/" 2>/dev/null | head -n 10 >&2
	echo "  可尝试安装: sudo apt install linux-kbuild-$(uname -r | cut -d- -f1)" >&2
	exit 1
fi
echo "[sign] sign-file: $SIGN_FILE"

echo "[sign] 内核: $KVER"
echo "[sign] 输出: $OUT"

rm -rf "$OUT"
mkdir -p "$OUT"

echo "[sign] 编译 hpyc_kmod"
make -C "$ROOT/kmod" KDIR="$KSRC" clean >/dev/null 2>&1 || true
make -C "$ROOT/kmod" KDIR="$KSRC"

echo "[sign] 编译虚拟化模块"
make -C "$KSRC" M="$ROOT/hv" clean >/dev/null 2>&1 || true
make -C "$KSRC" M="$ROOT/hv" modules

sign_one() {
	local ko="$1" key="$2" crt="$3"

	[ -f "$ko" ] || return 0
	echo "[sign] 签名 $(basename "$ko")"
	"$SIGN_FILE" sha256 "$key" "$crt" "$ko"
	cp "$ko" "$OUT/"
}

sign_one "$ROOT/kmod/hpyc_kmod.ko" "$KMOD_KEY" "$KMOD_CRT"
sign_one "$ROOT/hv/hpyc_hv_probe.ko" "$HV_KEY" "$HV_CRT"
sign_one "$ROOT/hv/hpyc_hv_vmm.ko" "$HV_KEY" "$HV_CRT"

make -C "$KSRC" M="$ROOT/hv" clean >/dev/null 2>&1 || true
make -C "$ROOT/kmod" KDIR="$KSRC" clean >/dev/null 2>&1 || true

echo "[sign] 完成，产物："
ls -l "$OUT"
