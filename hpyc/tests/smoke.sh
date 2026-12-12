#!/usr/bin/env bash
# HPYC 冒烟测试：以非 root 的降级模式启动 hpycd，扫描 EICAR 样本
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
HPYCD_PID=""

cleanup() {
	if [ -n "${HPYCD_PID}" ]; then
		kill "${HPYCD_PID}" 2>/dev/null || true
		wait "${HPYCD_PID}" 2>/dev/null || true
	fi
	rm -rf "${TMP}"
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

[ -x "${ROOT}/src/hpycd" ] || fail "请先执行 make"
[ -x "${ROOT}/cli/hpycctl" ] || fail "请先执行 make"

mkdir -p "${TMP}/samples" "${TMP}/rt"
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
	> "${TMP}/samples/eicar.txt"
printf 'this file is clean\n' > "${TMP}/samples/clean.txt"

cat > "${TMP}/hpyc.conf" <<EOF
mode = monitor
log_file = ${TMP}/events.jsonl
quarantine_dir = ${TMP}/quarantine
rules_file = ${ROOT}/rules/default.rules
sdk_socket = ${TMP}/hpyc.sock
scan_path = ${TMP}/samples
watch_path = ${TMP}/rt
watch_recursive = 1
scan_interval_sec = 0
heartbeat_sec = 0
auto_quarantine = 0
EOF

"${ROOT}/src/hpycd" -c "${TMP}/hpyc.conf" -f >"${TMP}/hpycd.log" 2>&1 &
HPYCD_PID=$!

for _ in $(seq 1 100); do
	if [ -S "${TMP}/hpyc.sock" ]; then
		break
	fi
	sleep 0.1
done
if [ ! -S "${TMP}/hpyc.sock" ]; then
	cat "${TMP}/hpycd.log" >&2
	fail "hpycd 未创建 SDK socket"
fi

out="$("${ROOT}/cli/hpycctl" -s "${TMP}/hpyc.sock" ping)"
echo "ping: ${out}"
echo "${out}" | grep -q '"ok":true' || fail "ping 响应异常"

out="$("${ROOT}/cli/hpycctl" -s "${TMP}/hpyc.sock" scan "${TMP}/samples")"
echo "scan: ${out}"
echo "${out}" | grep -q '"infected":1' || fail "未检测到 EICAR 样本"

# 实时监控：启动后新写入的样本应触发 threat 事件
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
	> "${TMP}/rt/live-eicar.txt"
found=0
for _ in $(seq 1 50); do
	if grep -q '"type":"threat"' "${TMP}/events.jsonl" 2>/dev/null; then
		found=1
		break
	fi
	sleep 0.1
done
[ "${found}" -eq 1 ] || fail "实时监控未产生威胁事件"

echo "PASS"
