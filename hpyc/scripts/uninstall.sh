#!/usr/bin/env bash
# HPYC 卸载脚本（需要 root）
#   ./uninstall.sh          保留 /etc/hpyc 与 /var/lib/hpyc
#   ./uninstall.sh --purge  同时删除配置与隔离区数据
set -euo pipefail

VERSION="1.1.0"
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

if [ "$(id -u)" -ne 0 ]; then
	echo "请以 root 身份运行" >&2
	exit 1
fi

echo "[1/5] 停止服务"
systemctl disable --now hpycd.service 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true

echo "[2/5] 卸载内核模块（先关闭自保护）"
if [ -d /sys/module/hpyc_kmod ]; then
	if [ -w /sys/module/hpyc_kmod/parameters/self_protect ]; then
		echo 0 > /sys/module/hpyc_kmod/parameters/self_protect || true
	fi
	rmmod hpyc_kmod 2>/dev/null || true
fi

echo "[3/5] 移除 DKMS 模块"
if command -v dkms >/dev/null 2>&1; then
	dkms remove -m hpyc-kmod -v "${VERSION}" --all 2>/dev/null || true
fi
rm -rf "/usr/src/hpyc-kmod-${VERSION}"

echo "[4/5] 删除程序文件"
rm -f "${PREFIX:-/usr}/sbin/hpycd" "${PREFIX:-/usr}/bin/hpycctl"
rm -f /usr/lib/systemd/system/hpycd.service
rm -f /usr/include/hpyc/hpyc_sdk.h /usr/lib/libhpyc_sdk.a
rmdir /usr/include/hpyc 2>/dev/null || true
rm -f /run/hpyc/hpyc.sock
rmdir /run/hpyc 2>/dev/null || true

if [ "${PURGE}" -eq 1 ]; then
	echo "[5/5] 删除配置与数据"
	rm -rf /etc/hpyc /var/lib/hpyc /var/log/hpyc
else
	echo "[5/5] 保留 /etc/hpyc、/var/lib/hpyc、/var/log/hpyc"
fi

echo "卸载完成"
