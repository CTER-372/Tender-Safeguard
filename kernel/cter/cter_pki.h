/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * CTER-PKI-LOADER-001 restricted module loader interface.
 *
 * The kernel embeds exactly two X.509 certificates -- the root trust anchor
 * and the code-signing CA -- as a DER blob in the read-only data segment
 * (CTER_PKI_BLOB_SIZE in cter_pki_blob.S).  At boot, cter_pki_selftest()
 * walks the blob, fingerprints the anchors and performs the restricted
 * self-signature / issuer-signature checks.  Every module load then goes
 * through cter_pki_verify_module(), which is the only path that can admit
 * a module.  The two functions below mirror the verdicts of the loader
 * and are safe to call on arbitrary (possibly attacker-controlled) input;
 * they never block and use O(1) memory.
 *
 * Reject reasons (stable, used in the CTER_LOAD_REJECT audit):
 *   0x01 FORMAT       signature blob missing or unparsable
 *   0x02 STRUCTURE    DER / CMS structure violation
 *   0x03 ROOT         embedded root anchor failed selftest
 *   0x04 CA          intermediate CA anchor failed
 *   0x05 SIGNER      signer certificate missing or ambiguous
 *   0x06 NAME        signer is not issued by the embedded CA
 *   0x07 TIME        validity window violation
 *   0x08 ALGORITHM    not sha256WithRSAEncryption / RSA < 3072
 *   0x09 CHAIN        CA did not sign the leaf certificate
 *   0x0a KEY         key material inconsistency
 *   0x0b EXTENSION   unknown critical extension
 *   0x0c LABEL       EKU label malformed / forbidden combo
 *   0x0d REVOKED     revoked (CRL path not yet consulted)
 */
#ifndef _CTER_PKI_H
#define _CTER_PKI_H

#ifdef CONFIG_CTER_PKI_LOADER

/*
 * Embedded certificate blob size (DER bytes, root || ca, both in that
 * order).  The build script generates this; it must match the size of the
 * .rodata section emitted by cter_pki_blob.S exactly.
 */
#define CTER_PKI_BLOB_SIZE	1231

/*
 * Run the boot selftest against the embedded PKI blob.  @data/@size are the
 * cter_pki_blob[] array and its byte size.  Returns 0 on success (loader
 * enabled, @*domain and @*declarations are ignored), a CTER_REJECT_* value
 * on failure (loader stays disabled; the value is the stable reason code).
 *
 * Must be called from a __init context after the system trusted keyring is
 * up and before any module load.
 */
int __init cter_pki_selftest(const u8 *data, unsigned long size);

/*
 * Verify a module blob against the embedded PKI chain.
 *
 * @mod/@modlen: the module payload WITHOUT the CTER signature suffix
 *               (i.e. what would be signed by the CA).
 * @sig/@siglen: the PKCS#7/CMS detached signature that the CA produced
 *               over @mod.
 * @domain:       output, the pseudo ring of the signer (1 = ring1,
 *               2 = ring2).  0 on reject.
 * @declarations: output, non-zero when the signer carries labels beyond
 *               ring1 (i.e. ring2, ring3+ declarations).
 *
 * Returns 0 on accept, or the stable CTER_REJECT_* code.  All CTER_*
 * constants come from cter_eku.h; this header intentionally does not
 * repeat them.
 */
int cter_pki_verify_module(const void *mod, size_t modlen,
			  const void *sig, size_t siglen,
			  unsigned int *domain, bool *declarations);

/*
 * Allow-list probe: does the embedded PKI chain admit this (unsigned or
 * CTER-signed) module?  Used by the module loader to gate the "unsigned
 * module" fast path.  Never blocks; O(1) memory.
 */
int cter_pki_allow_unsigned_module(const void *mod, size_t modlen,
				   unsigned int *domain, bool *declarations);

/*
 * Emit the CTER_LOAD_REJECT audit line for a rejected module.  @mod/@modlen
 * are the same as for cter_pki_verify_module(); @reason is the stable
 * reject code.  Safe to call in any context, uses O(1) memory.
 */
void cter_pki_reject_module(const void *mod, size_t modlen,
			    unsigned int reason);

#else /* !CONFIG_CTER_PKI_LOADER */

#include <linux/err.h>

static inline int __init cter_pki_selftest(const u8 *data,
					    unsigned long size)
{
	return 0;	/* no-op: CTER loader not compiled in */
}

static inline int cter_pki_verify_module(const void *mod, size_t modlen,
					 const void *sig, size_t siglen,
					 unsigned int *domain,
					 bool *declarations)
{
	return -EOPNOTSUPP;
}

static inline int cter_pki_allow_unsigned_module(const void *mod, size_t modlen,
						 unsigned int *domain,
						 bool *declarations)
{
	return -EOPNOTSUPP;
}

static inline void cter_pki_reject_module(const void *mod, size_t modlen,
					  unsigned int reason)
{
}

#endif /* CONFIG_CTER_PKI_LOADER */

/* The stable reject codes, re-exported here so call sites need not drag
 * in cter_eku.h.  Keep in sync with enum cter_reject_reason. */
#define CTER_REJECT_FORMAT		0x01
#define CTER_REJECT_STRUCTURE		0x02
#define CTER_REJECT_ROOT		0x03
#define CTER_REJECT_CA			0x04
#define CTER_REJECT_SIGNER		0x05
#define CTER_REJECT_NAME		0x06
#define CTER_REJECT_TIME		0x07
#define CTER_REJECT_ALGORITHM		0x08
#define CTER_REJECT_CHAIN		0x09
#define CTER_REJECT_KEY			0x0a
#define CTER_REJECT_EXTENSION		0x0b
#define CTER_REJECT_LABEL		0x0c
#define CTER_REJECT_REVOKED		0x0d

#endif /* _CTER_PKI_H */
