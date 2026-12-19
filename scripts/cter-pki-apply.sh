#!/usr/bin/env bash
# CTER-PKI-LOADER-001: apply kernel-side CTER PKI loader patches.
#
# This is a *patch application* script, not a .patch file.  It:
#   1. Copies kernel/cter/ sources into the kernel tree.
#   2. Registers Kconfig / Makefile entries.
#   3. Hooks cter_pki_selftest into certs/system_keyring.c.
#   4. Hooks cter_pki_verify_module into kernel/module/signing.c.
#   5. Generates certs/cter_anchors.c (DER arrays of the two trust
#      anchors) from the CTER material in <cert-dir> and registers it.
#
# The generated fragment (CONFIG_CTER_PKI_LOADER, MODULE_SIG_KEY, etc.)
# is injected by build.sh via merge_config.sh.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_SRC="${1:?usage: cter-pki-apply.sh <kernel-src-dir> <cert-dir>}"
CERT_DIR="${2:?usage: cter-pki-apply.sh <kernel-src-dir> <cert-dir>}"

CTER_DIR="$KERNEL_SRC/kernel/cter"
mkdir -p "$CTER_DIR"

# --- Copy cter source files into the kernel tree ---
for f in cter_eku.c cter_eku.h cter_pki.h cter_loader.c Kconfig Makefile; do
	src="$ROOT/kernel/cter/$f"
	[[ -f "$src" ]] || { printf 'cter-pki-apply: missing %s\n' "$src" >&2; exit 1; }
	cp "$src" "$CTER_DIR/$f"
done

# Register CTER_KCONFIG in the top-level Kconfig so kconfig can see it.
# In mainline 7.4-rc6, kernel/Kconfig does not exist; the top-level Kconfig
# sources only specific kernel/Kconfig.* files.  We add our own source line
# after the existing kernel source line.
TOP_KCONFIG="$KERNEL_SRC/Kconfig"
if ! grep -q 'source "kernel/cter/Kconfig"' "$TOP_KCONFIG"; then
	# Insert after the kernel/Kconfig.freezer line
	sed -i '/source "kernel\/Kconfig.freezer"/a source "kernel/cter/Kconfig"' "$TOP_KCONFIG"
fi

# --- kernel/Makefile: add obj-$(CONFIG_CTER_PKI_LOADER) += cter/ ---
if ! grep -q 'CONFIG_CTER_PKI_LOADER.*cter' "$KERNEL_SRC/kernel/Makefile"; then
	printf 'obj-$(CONFIG_CTER_PKI_LOADER) += cter/\n' >> "$KERNEL_SRC/kernel/Makefile"
fi

# --- certs/system_keyring.c: hook cter_pki_selftest ---
SKC="$KERNEL_SRC/certs/system_keyring.c"
if [[ -f "$SKC" ]]; then
	# 1) make <linux/cter_pki.h> reachable (idempotent; independent of
	#    the selftest hook so re-runs repair a missing include)
	if ! grep -q '<linux/cter_pki.h>' "$SKC"; then
		python3 - "$SKC" << 'PYEOF'
import sys

skc = sys.argv[1]
with open(skc, 'r') as f:
    content = f.read()

inc_marker = '#include <crypto/pkcs7.h>'
inc_idx = content.find(inc_marker)
if inc_idx > 0:
    line_end = content.find('\n', inc_idx)
    content = content[:line_end + 1] + '#include <linux/cter_pki.h>\n' + content[line_end + 1:]

with open(skc, 'w') as f:
    f.write(content)
print(f"Patch applied: {skc} (include)")
PYEOF
	fi
	# 2) hook the selftest into system_keyring_init (idempotent)
	if ! grep -q 'cter_pki_selftest' "$SKC"; then
		python3 - "$SKC" << 'PYEOF'
import sys

skc = sys.argv[1]
with open(skc, 'r') as f:
    lines = f.read().split('\n')

target = None
for i, l in enumerate(lines):
    if 'system_keyring_init' in l:
        target = i
        break
if target is not None:
    # Insert the selftest hook right after the function opening brace
    for i in range(target, min(target + 20, len(lines))):
        if '{' in lines[i]:
            lines.insert(i + 1, '\t/* CTER-PKI-LOADER-001: PKI selftest; '
                         'fail -> global disable */\n'
                         '\t{ int rc = cter_pki_selftest(); if (rc) '
                         'pr_crit("CTER PKI selftest failed: %d\\n", rc); }\n')
            break

with open(skc, 'w') as f:
    f.write('\n'.join(lines))
print(f"Patch applied: {skc} (selftest hook)")
PYEOF
	fi
fi

# --- kernel/module/signing.c: hook cter_pki_verify_module ---
# In 7.4-rc6 module signature verification lives in kernel/module/signing.c
# (kernel/module.c does not exist); the CTER policy check runs on top of
# the standard verify_pkcs7_signature() call in mod_verify_sig().
SIGNING_C="$KERNEL_SRC/kernel/module/signing.c"
if [[ -f "$SIGNING_C" ]]; then
	# 1) make <linux/cter_pki.h> reachable (idempotent)
	if ! grep -q '<linux/cter_pki.h>' "$SIGNING_C"; then
		python3 - "$SIGNING_C" << 'PYEOF'
import sys

path = sys.argv[1]
with open(path, 'r') as f:
    content = f.read()

marker = '#include "internal.h"'
idx = content.find(marker)
if idx > 0:
    line_end = content.find('\n', idx)
    content = content[:line_end + 1] + '#include <linux/cter_pki.h>\n' + content[line_end + 1:]

with open(path, 'w') as f:
    f.write(content)
print(f"Patch applied: {path} (include)")
PYEOF
	fi
	# 2) replace the terminal verify_pkcs7_signature() return with the
	#    CTER policy check (idempotent)
	if ! grep -q 'cter_pki_verify_module' "$SIGNING_C"; then
		python3 - "$SIGNING_C" << 'PYEOF'
import sys

path = sys.argv[1]
with open(path, 'r') as f:
    content = f.read()

start = content.find('return verify_pkcs7_signature(')
if start > 0:
    # span the balanced parens, then the terminating ';'
    end = start
    depth = 0
    while end < len(content):
        if content[end] == '(':
            depth += 1
        elif content[end] == ')':
            depth -= 1
            if depth == 0:
                end += 1
                break
        end += 1
    while end < len(content) and content[end] != ';':
        end += 1
    end += 1
    hook = (
        'ret = verify_pkcs7_signature(mod, modlen, mod + modlen, sig_len,\n'
        '\t\t\t      VERIFY_USE_SECONDARY_KEYRING,\n'
        '\t\t\t      VERIFYING_MODULE_SIGNATURE, NULL, NULL);\n'
        '\tif (ret)\n'
        '\t\treturn ret;\n'
        '#ifdef CONFIG_CTER_PKI_LOADER\n'
        '\t/* CTER-PKI-LOADER-001: classify the signer against the embedded\n'
        '\t * anchors and enforce the CTER policy on top of the standard\n'
        '\t * keyring check above. */\n'
        '\t{\n'
        '\t\tuint32_t cter_domain;\n'
        '\t\tbool cter_declarations;\n'
        '\t\tret = cter_pki_verify_module(mod + modlen, sig_len,\n'
        '\t\t\t\t\t mod, modlen,\n'
        '\t\t\t\t\t &cter_domain, &cter_declarations);\n'
        '\t\tif (ret) {\n'
        '\t\t\tpr_warn("CTER: module signature rejected (code %d)\\n", ret);\n'
        '\t\t\treturn ret;\n'
        '\t\t}\n'
        '\t}\n'
        '#endif\n'
        '\treturn 0;\n'
    )
    content = content[:start] + hook + content[end:]

with open(path, 'w') as f:
    f.write(content)
print(f"Patch applied: {path} (mod_verify_sig hook)")
PYEOF
	fi
fi

# --- include/linux/module.h: add cter domain fields ---
MH="$KERNEL_SRC/include/linux/module.h"
if [[ -f "$MH" ]] && ! grep -q 'cter_domain' "$MH"; then
	python3 - "$MH" << 'PYEOF'
import sys
mh = sys.argv[1]
with open(mh, 'r') as f:
    content = f.read()

if 'cter_domain' not in content:
    # Add CTER domain fields to struct module
    marker = 'struct module {'
    idx = content.find(marker)
    if idx > 0:
        # Insert after the opening brace of struct module
        brace = content.find('{', idx)
        insert = '''
#ifdef CONFIG_CTER_PKI_LOADER
	/* CTER PKI loader: domain classification (0=unclassified,
	 * 1=ring1, 2=ring2).  Set during module load. */
	u32 cter_domain;
	int cter_declarations;
#endif
'''
        content = content[:brace + 1] + insert + content[brace + 1:]

with open(mh, 'w') as f:
    f.write(content)
print(f"Patch applied: {mh}")
PYEOF
fi

# --- include/linux/cter_pki.h: make cter_pki.h reachable from certs/ ---
# cter_pki.h includes cter_eku.h which needs <stddef.h>/<stdint.h>; those
# are available in-kernel via <linux/types.h>.  Copy both headers into
# include/linux/ so any .c file can #include <linux/cter_pki.h>.
cp "$ROOT/kernel/cter/cter_pki.h" "$KERNEL_SRC/include/linux/cter_pki.h"
cp "$ROOT/kernel/cter/cter_eku.h"  "$KERNEL_SRC/include/linux/cter_eku.h"

# --- certs/cter_anchors.c: embed the two trust anchors as DER ---
# Anchor 1: CTER root CA (cter-root-ca.pem).  Anchor 2: CTER
# kernel-module-signing leaf (cter-kernel-module-sign.pem); the uploaded
# chain has no intermediate CA, so the leaf itself is the second anchor.
ANCHORS_C="$KERNEL_SRC/certs/cter_anchors.c"
if [[ ! -f "$ANCHORS_C" ]]; then
	python3 - "$CERT_DIR" "$ANCHORS_C" << 'PYEOF'
import os
import subprocess
import sys

certdir, out = sys.argv[1], sys.argv[2]

def der_of(pem):
    return subprocess.check_output(
        ['openssl', 'x509', '-in', pem, '-outform', 'DER'])

root = der_of(os.path.join(certdir, 'cter-root-ca.pem'))
leaf = der_of(os.path.join(certdir, 'cter-kernel-module-sign.pem'))

def arr(b):
    rows = [',\t'.join('0x%02x' % x for x in b[i:i + 12]) + ','
            for i in range(0, len(b), 12)]
    return '\n\t'.join(rows)

with open(out, 'w') as f:
    f.write('// SPDX-License-Identifier: GPL-2.0-only\n')
    f.write('/*\n')
    f.write(' * CTER-PKI-LOADER-001: embedded trust anchors (DER).\n')
    f.write(' * Generated by scripts/cter-pki-apply.sh from the CTER signing\n')
    f.write(' * material.  Anchor 1: CTER root CA.  Anchor 2: CTER\n')
    f.write(' * kernel-module-signing leaf (the uploaded chain has no\n')
    f.write(' * intermediate CA; the root signs the leaf directly).\n')
    f.write(' */\n')
    f.write('#include <linux/types.h>\n\n')
    f.write('const u8 cter_root_der[] = {\n\t%s\n};\n' % arr(root))
    f.write('const unsigned int cter_root_der_size = sizeof(cter_root_der);\n\n')
    f.write('const u8 cter_ca_der[] = {\n\t%s\n};\n' % arr(leaf))
    f.write('const unsigned int cter_ca_der_size = sizeof(cter_ca_der);\n')
print(f"Generated: {out} (root {len(root)}B + leaf {len(leaf)}B DER)")
PYEOF
fi
# Register the anchor object with the certs/ build
if ! grep -q 'cter_anchors.o' "$KERNEL_SRC/certs/Makefile"; then
	printf 'obj-$(CONFIG_CTER_PKI_LOADER) += cter_anchors.o\n' >> "$KERNEL_SRC/certs/Makefile"
fi

echo "CTER PKI loader patches applied to $KERNEL_SRC"
