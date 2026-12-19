// SPDX-License-Identifier: GPL-2.0
/*
 * CTER PKI - DER/CMS helpers shared by the kernel loader and the host-side
 * unit harness.  The same header compiles both inside the kernel (__KERNEL__)
 * and with a plain host gcc (-std=c11 -Werror) for unit testing.
 */
#ifndef _CTER_EKU_H
#define _CTER_EKU_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/err.h>

typedef u8 uint8_t;
typedef u16 uint16_t;
typedef u32 uint32_t;
typedef s64 int64_t;
#else
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#endif

/* A DER sub-object: pointer plus length into a larger blob. */
struct cter_der_ref {
	const uint8_t *data;
	size_t len;
};

/* Parsed facts about one DER-encoded X.509 certificate. */
struct cter_cert_info {
	struct cter_der_ref spki;	/* SubjectPublicKeyInfo (value bytes) */
	struct cter_der_ref subject;	/* Subject Name (value bytes) */
	struct cter_der_ref issuer;	/* Issuer Name (value bytes) */
	bool is_ca;
};

/* Parse one DER-encoded X.509 certificate into @out. */
int cter_pki_parse_cert(const uint8_t *cert, size_t cert_len,
			struct cter_cert_info *out);

/* Byte-compare two DER references (used for SPKI matching). */
bool cter_pki_tlv_eq(const struct cter_der_ref *a, const struct cter_der_ref *b);

/* Compare two DER Name values for equality. */
bool cter_pki_name_equal(const struct cter_der_ref *a,
			 const struct cter_der_ref *b);

/*
 * Walk a CMS SignedData blob and return the first certificate whose SPKI
 * equals @anchor_spki and whose issuer equals @issuer.  @out receives the
 * parsed signer certificate on success, -ENOENT when no such certificate
 * exists.
 */
int cter_pki_find_cms_signer(const uint8_t *cms, size_t cms_len,
			     const struct cter_der_ref *anchor_spki,
			     const struct cter_der_ref *issuer,
			     struct cter_cert_info *out);

#endif /* _CTER_EKU_H */
