// SPDX-License-Identifier: GPL-2.0-only
/*
 * CTER-PKI-LOADER-001: kernel-side interface.
 *
 * Two trust anchors (root CA + CTER Code Signing CA) are embedded in the
 * kernel image via .incbin (certs/system_certificates.S, patched under
 * CONFIG_CTER_PKI_LOADER to drop the third signing_key.x509 leaf).  A
 * boot-time self-test validates both anchors; any failure disables module
 * loading globally (pr_crit + no degraded "verify signature value only"
 * path).
 *
 * Module admission:
 *   - Signed modules: the CMS/PKCS#7 modsig blob inside the module is
 *     verified against the embedded root + CA via the in-kernel keyring
 *     path (pkcs7_verify with VERIFYING_UNSPECIFIED_SIGNATURE after
 *     supplying detached data).  The signer must be issued by the
 *     embedded CA, its EKU label set is parsed, and its validity window
 *     is checked.  The signer is recorded on struct module as
 *     cter_domain / cter_declarations.
 *   - Unsigned modules: only admitted when the boot self-test passed
 *     AND a policy flag cter_unsigned_ok is set (default off).  The
 *     CTER loader does NOT create a fallback "no signature" path under
 *     a failed self-test.
 *
 * Reject reasons are the stable CTER_REJECT_* codes from cter_eku.h.
 */
#ifndef _CTER_PKI_H
#define _CTER_PKI_H

#include <linux/types.h>

#include "cter_eku.h"

/*
 * cter_pki_selftest(): validate the two embedded trust anchors and the
 * CTER EKU OID table at boot.  On failure: pr_crit and return
 * -CTER_REJECT_ROOT / -CTER_REJECT_CA; the caller must refuse to enable
 * module loading.  Returns 0 on success.
 */
int cter_pki_selftest(void);

/*
 * cter_pki_init(): module_init/device_initcall entry.  Runs the
 * self-test; on failure module admission stays globally disabled.
 */
int cter_pki_init(void);

/*
 * cter_pki_verify_module(): verify a module's CMS/PKCS#7 modsig against
 * the embedded anchors.  @modsig/@modsig_len is the appended modsig
 * blob; @moddata/@moddata_len is the module file data (detached data
 * for the CMS signature).
 *
 * Returns 0 on success (filling @domain / @declarations out params,
 * which may be NULL), or -CTER_REJECT_* on failure.
 *
 * The function also enforces:
 *   - signer certificate issued by the embedded CTER CA
 *   - signer validity window (now in [not_before, not_after])
 *   - EKU labels parsed; label 3 alone, label >= 3 duplicate, etc.
 *     reject
 *   - signed attributes canonical (strictly ascending OID order, no
 *     duplicates)
 *   - algos restricted to sha256WithRSAEncryption, RSA >= 3072 bits
 */
int cter_pki_verify_module(const uint8_t *modsig, size_t modsig_len,
			   const uint8_t *moddata, size_t moddata_len,
			   uint32_t *domain, bool *declarations);

/*
 * cter_pki_allow_unsigned_module(): true iff the boot self-test passed
 * AND the unsigned-module policy is enabled.  The loader path may only
 * skip signature verification when this returns true.
 */
bool cter_pki_allow_unsigned_module(void);

/*
 * cter_pki_reject_module(): emit a single CTER_LOAD_REJECT audit line
 * carrying the reject code, the module name, and the timestamp.  Call
 * once per rejected load; multiple rejects per module are coalesced.
 */
void cter_pki_reject_module(const char *name, unsigned int code);

#endif /* _CTER_PKI_H */
