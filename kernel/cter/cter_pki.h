// SPDX-License-Identifier: GPL-2.0
/*
 * CTER PKI - kernel module-signature policy loader interface.
 */
#ifndef _CTER_PKI_H
#define _CTER_PKI_H

#include "cter_eku.h"

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/module.h>
#endif

/* Signing domains reported by cter_pki_verify_module(). */
#define CTER_DOMAIN_NONE 0
#define CTER_DOMAIN_KERNEL 1

/*
 * Run the embedded-anchor self test.  Informational only: the selftest is
 * globally disabled from blocking anything, it logs and always returns 0.
 */
int cter_pki_init(void);

/*
 * CTER policy hooks used by the injected kernel/module/signing.c path.
 * Unsigned modules are always rejected; signed modules must carry a valid
 * CTER signer (see cter_pki_verify_module()).
 */
bool cter_pki_allow_unsigned(void);
int cter_pki_reject_module(void);

/*
 * Verify that a module's appended PKCS#7 signature is valid CTER material:
 * walk the CMS certificate set for the embedded kernel-module-sign leaf
 * issued by the embedded CTER root, then classify the signer.  On success
 * reports the signing domain and declaration flag; the PKCS#7 cryptographic
 * verification itself is performed by the kernel beforehand.
 */
int cter_pki_verify_module(const void *modsig, size_t modsig_len,
			   const void *mod, unsigned long mod_len,
			   uint32_t *domain, bool *declarations);

#endif /* _CTER_PKI_H */
