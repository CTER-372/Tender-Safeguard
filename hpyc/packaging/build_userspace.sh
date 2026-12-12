#!/bin/bash
# 预编译用户态组件并用 userspace 证书签名。
#
# 产物: packaging/prebuilt/userspace/
#   hpycd / hpycctl / libhpyc_sdk.a  已编译的二进制与静态库
#   *.p7s                            各自的 detached CMS 签名
#
# 目标机安装时直接使用这些产物，不需要 gcc，也不需要任何私钥。
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SIGN="$ROOT/packaging/signing"
KEY="${LACE_USERSPACE_KEY:-$SIGN/userspace.key}"
CRT="${LACE_USERSPACE_CRT:-$SIGN/userspace.crt}"
OUT="$ROOT/packaging/prebuilt/userspace"

for f in "$KEY" "$CRT"; do
	[ -f "$f" ] || { echo "[usign] 缺少签名材料: $f" >&2; exit 1; }
done
command -v openssl >/dev/null 2>&1 || {
	echo "[usign] 缺少 openssl" >&2; exit 1; }

echo "[usign] 编译用户态组件"
make -C "$ROOT/sdk" clean all
make -C "$ROOT/src" clean all
make -C "$ROOT/cli" clean all

rm -rf "$OUT"
mkdir -p "$OUT"
cp "$ROOT/src/hpycd" "$ROOT/cli/hpycctl" "$ROOT/sdk/libhpyc_sdk.a" "$OUT/"
chmod 0755 "$OUT/hpycd" "$OUT/hpycctl"

for f in hpycd hpycctl libhpyc_sdk.a; do
	echo "[usign] 签名 $f"
	openssl cms -sign -binary -md sha256 -in "$OUT/$f" \
		-signer "$CRT" -inkey "$KEY" -outform DER -out "$OUT/$f.p7s"
done

# 构建中间产物不留在源码树
make -C "$ROOT/src" clean >/dev/null 2>&1 || true
make -C "$ROOT/cli" clean >/dev/null 2>&1 || true
make -C "$ROOT/sdk" clean >/dev/null 2>&1 || true

echo "[usign] 完成，产物："
ls -l "$OUT"
