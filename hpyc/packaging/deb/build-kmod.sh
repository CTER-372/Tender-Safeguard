#!/bin/bash
# 构建/安装 HPYC 内核模块（可重复执行）
#
# 签名策略：私钥不参与用户侧安装流程。
#   1) 包内带有与当前内核匹配的预签名模块（/usr/share/hpyc/prebuilt/<kver>）时，
#      直接安装并加载，用户全程不接触任何密钥；
#   2) 内核版本不匹配时才回落到 DKMS 现场编译，此路径不签名，
#      Secure Boot 开启时需要用户自行处理。
set -u

VERSION="1.1.0"
SRC="/usr/share/hpyc/src"
SIGN="/usr/share/hpyc/signing"
PREBUILT="/usr/share/hpyc/prebuilt"
KVER="$(uname -r)"
KSRC="/lib/modules/${KVER}/build"
DEST="/usr/src/hpyc-kmod-${VERSION}"

if [ "$(id -u)" -ne 0 ]; then
	echo "[HPYC] 需要 root 权限：sudo hpyc-build-kmod" >&2
	exit 1
fi

sb_hint() {
	echo "[HPYC] 内核模块加载失败。若 Secure Boot 开启，请先注册 MOK："
	echo "       sudo mokutil --import ${SIGN}/hpyc-mok.der"
	echo "       重启后在 MOK Manager 中选择 Enroll MOK"
}

# 只在内核版本完全一致时使用预签名模块，避免 vermagic 不匹配导致加载失败
install_prebuilt() {
	local dir="${PREBUILT}/${KVER}"
	local n=0 ko

	[ -d "$dir" ] || return 1
	for ko in "$dir"/*.ko; do
		[ -f "$ko" ] || continue
		install -D -m 0644 "$ko" \
			"/lib/modules/${KVER}/extra/$(basename "$ko")"
		n=$((n + 1))
	done
	[ "$n" -gt 0 ] || return 1

	echo "[HPYC] 已安装 ${n} 个预签名内核模块（${KVER}）"
	depmod -a >/dev/null 2>&1 || true
	if modprobe hpyc_kmod 2>/dev/null; then
		echo "[HPYC] 内核模块已加载"
	else
		sb_hint
	fi
	modprobe hpyc_hv_probe 2>/dev/null || true
	return 0
}

if install_prebuilt; then
	exit 0
fi

if [ ! -d "$KSRC" ]; then
	echo "[HPYC] 缺少当前内核头文件: ${KSRC}"
	echo "[HPYC] 请执行: sudo apt install linux-headers-${KVER}"
	echo "[HPYC] 然后重试: sudo hpyc-build-kmod"
	exit 0
fi

if ! command -v dkms >/dev/null 2>&1; then
	echo "[HPYC] 未安装 dkms，请执行: sudo apt install dkms"
	exit 0
fi

echo "[HPYC] 准备 DKMS 源码 ${DEST}"
rm -rf "$DEST"
mkdir -p "$DEST"
cp -r "$SRC/kmod" "$DEST/"
cp -r "$SRC/include" "$DEST/"
cp "$SRC/dkms/dkms.conf" "$DEST/dkms.conf"

echo "[HPYC] DKMS 注册与构建"
# 清理 source/dkms.conf 已丢失的 DKMS 记录（例如旧的 linux-panic），
# 否则 dkms install 会被这些坏记录拖成非零退出。
for d in /var/lib/dkms/*/*; do
	[ -d "$d" ] || continue
	if [ ! -f "$d/source/dkms.conf" ]; then
		M="$(basename "$(dirname "$d")")"
		V="$(basename "$d")"
		echo "[HPYC] 清理损坏的 DKMS 记录: ${M}/${V}"
		dkms remove -m "$M" -v "$V" --all >/dev/null 2>&1 || true
		rm -rf "$d" "/usr/src/${M}-${V}" 2>/dev/null || true
	fi
done

dkms remove -m hpyc-kmod -v "$VERSION" --all >/dev/null 2>&1 || true
DKMS_OK=1
if ! dkms add -m hpyc-kmod -v "$VERSION"; then
	echo "[HPYC] dkms add 失败，跳过 DKMS（继续尝试可选模块）" >&2
	DKMS_OK=0
fi
if [ "$DKMS_OK" -eq 1 ] && ! dkms build -m hpyc-kmod -v "$VERSION"; then
	echo "[HPYC] 内核模块编译失败（可能是内核 API 不兼容），hpycd 将以降级模式运行" >&2
	DKMS_OK=0
fi

if [ "$DKMS_OK" -eq 1 ]; then
	dkms install -m hpyc-kmod -v "$VERSION" --force || \
		echo "[HPYC] dkms install 返回非零，继续检查模块是否已写入" >&2

	INSTALLED_KO="$(find "/lib/modules/${KVER}" -type f -name 'hpyc_kmod.ko*' 2>/dev/null | head -n1)"
	if [ -n "$INSTALLED_KO" ]; then
		depmod -a >/dev/null 2>&1 || true
		if modprobe hpyc_kmod 2>/dev/null; then
			echo "[HPYC] 内核模块已加载"
		else
			echo "[HPYC] 本机无匹配的预签名模块，现场编译的模块未签名。"
			sb_hint
		fi
	else
		echo "[HPYC] dkms install 失败：未找到 hpyc_kmod.ko" >&2
		DKMS_OK=0
	fi
fi

# 可选：x86 虚拟化模块（只读探针 + 宿主微虚拟化层）
if [ "$(uname -m)" = "x86_64" ] && [ -d "$SRC/hv" ]; then
	echo "[HPYC] 构建虚拟化模块 hpyc_hv_probe / hpyc_hv_vmm"
	if make -C "$KSRC" M="$SRC/hv" modules >/tmp/hpyc-hv-build.log 2>&1; then
		for MOD in hpyc_hv_probe hpyc_hv_vmm; do
			HV_KO="$(find "$SRC/hv" -type f -name "${MOD}.ko" | head -n1)"
			[ -n "$HV_KO" ] || continue
			install -D -m 0644 "$HV_KO" \
				"/lib/modules/${KVER}/extra/${MOD}.ko"
		done
		depmod -a >/dev/null 2>&1 || true
		if modprobe hpyc_hv_probe; then
			echo "[HPYC] hpyc_hv_probe 已加载，可用 hpycctl hvprobe 查看"
		else
			echo "[HPYC] hpyc_hv_probe 加载失败（见 dmesg）"
		fi
		echo "[HPYC] hpyc_hv_vmm 默认未加载（接管动作必须显式开启）："
		echo "       sudo modprobe hpyc_hv_vmm allow_takeover=1"
		echo "       sudo hpycctl hvstatus && sudo hpycctl hvstart"
	else
		echo "[HPYC] 虚拟化模块构建失败（不影响主模块），日志 /tmp/hpyc-hv-build.log："
		tail -n 20 /tmp/hpyc-hv-build.log
	fi
	make -C "$KSRC" M="$SRC/hv" clean >/dev/null 2>&1 || true
fi

if command -v mokutil >/dev/null 2>&1 && mokutil --sb-state 2>/dev/null | grep -qi enabled; then
	if ! mokutil --test-key "$SIGN/root-ca.crt" 2>/dev/null | grep -qi enrolled; then
		echo "[HPYC] Secure Boot 已开启，根证书尚未注册。执行："
		echo "       sudo mokutil --import ${SIGN}/hpyc-mok.der"
	fi
fi
exit 0
