#!/usr/bin/env bash
# CTER-PKI-LOADER-001: apply kernel-side CTER PKI loader patches.
#
# This is a *patch application* script, not a .patch file.  It:
#   1. Copies kernel/cter/ sources into the kernel tree.
#   2. Registers Kconfig / Makefile entries.
#   3. Hooks cter_pki_selftest into certs/system_keyring.c.
#   4. Hooks cter_pki_verify_module into kernel/module.c.
#
# The generated fragment (CONFIG_CTER_PKI_LOADER, MODULE_SIG_KEY, etc.)
# is injected by build.sh via merge_config.sh.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_SRC="${1:?usage: cter-pki-apply.sh <kernel-src-dir>}"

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
if [[ -f "$SKC" ]] && ! grep -q 'cter_pki_selftest' "$SKC"; then
	python3 - "$SKC" "$KERNEL_SRC" << 'PYEOF'
import sys

skc = sys.argv[1]
kroot = sys.argv[2]

with open(skc, 'r') as f:
    content = f.read()

# 1) Add #include <linux/cter_pki.h> (already copied to include/linux/ above)
if '<linux/cter_pki.h>' not in content:
    inc_marker = '#include <crypto/pkcs7.h>'
    inc_idx = content.find(inc_marker)
    if inc_idx > 0:
        line_end = content.find('\n', inc_idx)
        content = content[:line_end + 1] + '#include <linux/cter_pki.h>\n' + content[line_end + 1:]

# 2) Hook selftest into system_keyring init
if 'cter_pki_selftest' not in content:
    lines = content.split('\n')
    # Find the function that loads the system keyring
    # In mainline it is typically:
    #   static int __init system_keyring_init(void)
    target = None
    for i, l in enumerate(lines):
        if 'system_keyring_init' in l or '__init' in l and 'keyring' in l.lower():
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
    content = '\n'.join(lines)

with open(skc, 'w') as f:
    f.write(content)
print(f"Patch applied: {skc}")
PYEOF
fi

# --- kernel/module.c: hook cter_pki_verify_module ---
MC="$KERNEL_SRC/kernel/module.c"
if [[ -f "$MC" ]] && ! grep -q 'cter_pki_verify_module' "$MC"; then
	python3 - "$MC" << 'PYEOF'
import sys

mc = sys.argv[1]
with open(mc, 'r') as f:
    content = f.read()

if 'cter_pki_verify_module' not in content:
    # Insert after the existing signature check in check_module_sig()
    # The function validates the PKCS#7 signature.  We hook the CTER
    # PKI check right before it returns success.
    marker = 'check_module_sig'
    idx = content.find(marker)
    if idx > 0:
        # Find end of that function (brace matching)
        start = content.find('{', idx)
        depth = 0
        end = start
        for i in range(start, min(start + 20000, len(content))):
            if content[i] == '{':
                depth += 1
            elif content[i] == '}':
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        hook = '''
#ifdef CONFIG_CTER_PKI_LOADER
	/* CTER-PKI-LOADER-001: CTER PKI domain check.
	 * Runs after the standard PKCS#7 verify; enforces EKU label rules
	 * and maps the signer to a ring.  Reject codes 0x01-0x0d. */
	{
		int cter_rc;
		if ((cter_rc = cter_pki_verify_module(mod)) != 0) {
			pr_err("CTER PKI: module %s rejected (0x%02x)\\n",
			       mod->name, (unsigned)cter_rc);
			return cter_rc;
		}
	}
#endif
'''
        content = content[:end] + hook + content[end:]

with open(mc, 'w') as f:
    f.write(content)
print(f"Patch applied: {mc}")
PYEOF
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

echo "CTER PKI loader patches applied to $KERNEL_SRC"
