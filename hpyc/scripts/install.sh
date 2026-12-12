#!/usr/bin/env bash
# HPYC 安装脚本（需要 root）
set -euo pipefail

VERSION="1.1.0"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-/usr}"

if [ "$(id -u)" -ne 0 ]; then
	echo "请以 root 身份运行" >&2
	exit 1
fi

echo "[1/6] 构建用户态组件"
make -C "${ROOT}/sdk"
make -C "${ROOT}/src"
make -C "${ROOT}/cli"

echo "[2/6] 安装二进制与配置"
install -Dm755 "${ROOT}/src/hpycd" "${PREFIX}/sbin/hpycd"
install -Dm755 "${ROOT}/cli/hpycctl" "${PREFIX}/bin/hpycctl"
install -Dm644 "${ROOT}/config/hpyc.conf" /etc/hpyc/hpyc.conf
install -Dm644 "${ROOT}/rules/default.rules" /etc/hpyc/rules.hpyc
install -Dm644 "${ROOT}/init/hpycd.service" \
	/usr/lib/systemd/system/hpycd.service
install -d -m750 /var/log/hpyc /var/lib/hpyc/quarantine /run/hpyc

echo "[3/6] 构建并安装内核模块"
if command -v dkms >/dev/null 2>&1; then
	SRC="/usr/src/hpyc-kmod-${VERSION}"
	rm -rf "${SRC}"
	mkdir -p "${SRC}"
	cp -r "${ROOT}/kmod" "${ROOT}/include" "${SRC}/"
	cp "${ROOT}/dkms/dkms.conf" "${SRC}/"
	dkms remove -m hpyc-kmod -v "${VERSION}" --all >/dev/null 2>&1 || true
	dkms add -m hpyc-kmod -v "${VERSION}"
	dkms build -m hpyc-kmod -v "${VERSION}"
	dkms install -m hpyc-kmod -v "${VERSION}" --force
else
	echo "未检测到 dkms，使用当前内核头文件直接构建"
	make -C "${ROOT}/kmod"
	make -C "${ROOT}/kmod" install
fi

echo "[4/6] 加载内核模块"
modprobe hpyc_kmod 2>/dev/null || true
if ! lsmod | grep -q '^hpyc_kmod'; then
	echo "警告: hpyc_kmod 未加载，hpycd 将以降级模式运行" >&2
fi

echo "[5/6] 启动服务"
systemctl daemon-reload
systemctl enable --now hpycd.service

echo "[6/6] 安装完成"
echo "  查看状态: hpycctl status"
echo "  保护进程: hpycctl protect <pid|路径>"
echo "  文件扫描: hpycctl scan /tmp"
