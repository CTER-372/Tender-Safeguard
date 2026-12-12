#!/bin/bash
# 一键发布：签名内核模块与用户态组件 -> 打包 deb -> 生成 detached CMS 签名。
#
# 必须在 Linux 构建机上执行（需要 /lib/modules/$(uname -r)/build）。
# 私钥只在当前机器上使用，不会被写入安装包。
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[release] 1/4 编译并签名内核模块"
bash packaging/build_signed_modules.sh

echo "[release] 2/4 编译并签名用户态组件"
bash packaging/build_userspace.sh

echo "[release] 3/4 打包 deb"
python3 packaging/build_deb.py

echo "[release] 4/4 生成 deb 的 detached CMS 签名"
if ! python3 -c "import cryptography, asn1crypto" 2>/dev/null; then
	echo "[release] 缺少 Python 依赖，请先执行：" >&2
	echo "  sudo apt install python3-cryptography python3-asn1crypto" >&2
	exit 1
fi
DEB="$(ls -1 dist/hpyc_1.1.0_*.deb | head -n1)"
python3 packaging/sign_artifact.py "$DEB"

echo "[release] 完成，产物在 dist/"
ls -l dist/
