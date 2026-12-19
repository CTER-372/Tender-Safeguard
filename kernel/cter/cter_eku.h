/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * CTER-PKI-LOADER-001 restricted X.509 inspection.
 *
 * This header and cter_eku.c are plain C with no dynamic allocation and no
 * kernel-only APIs: they are compiled both into the kernel and, on the build
 * host, into the regression tests (cc -std=c11).
 */
#ifndef _CTER_EKU_H
#define _CTER_EKU_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/string.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;
typedef size_t size_t;
#endif

/*
 * A certificate whose DER length exceeds CTER_MAX_CERT_SIZE is rejected and a
 * structure that nests deeper than CTER_MAX_DER_DEPTH levels is rejected.
 */
#define CTER_MAX_CERT_SIZE	4096
#define CTER_MAX_DER_DEPTH	8

/* Upper bound on name attributes collected for order-insensitive DN compare. */
#define CTER_MAX_NAME_ATTRS	16

/*
 * Private EKU arc: 2.25.224968978279401677147721240358714425184.
 *
 * The DER content of the arc is exactly CTER_EKU_OID_CONTENT_LEN - 1 fixed
 * bytes, starting with 0x69, followed by one label byte in [1, 6].  A
 * certificate is classified by comparing these content bytes verbatim; CN, OU,
 * O and string forms of the OID are never consulted.
 */
#define CTER_EKU_OID_CONTENT_LEN	21

/* One-hot mask bit for label n (n in [1, 6]). */
#define CTER_LABEL(n)		(1U << ((n) - 1))

/* Pseudo rings assigned to a loaded component by its signer label. */
#define CTER_DOMAIN_RING1	1
#define CTER_DOMAIN_RING2	2

/*
 * Reject reasons (CTER-PKI-LOADER-001, section on load verdicts).  The values
 * are stable and appear in the CTER_LOAD_REJECT audit as %s; 0x0c is the label
 * verdict and is also returned by cter_pki_parse_cert / cter_pki_classify.
 */
enum cter_reject_reason {
	CTER_REJECT_FORMAT	= 0x01,	/* signature blob missing or unparsable */
	CTER_REJECT_STRUCTURE	= 0x02,	/* DER / CMS structure violation */
	CTER_REJECT_ROOT	= 0x03,	/* embedded root anchor failed selftest */
	CTER_REJECT_CA		= 0x04,	/* intermediate CA anchor failed */
	CTER_REJECT_SIGNER	= 0x05,	/* signer certificate missing or ambiguous */
	CTER_REJECT_NAME	= 0x06,	/* signer is not issued by the embedded CA */
	CTER_REJECT_TIME	= 0x07,	/* validity window violation */
	CTER_REJECT_ALGORITHM	= 0x08,	/* not sha256WithRSAEncryption / RSA < 3072 */
	CTER_REJECT_CHAIN	= 0x09,	/* CA did not sign the leaf certificate */
	CTER_REJECT_KEY		= 0x0a,	/* key material inconsistency */
	CTER_REJECT_EXTENSION	= 0x0b,	/* unknown critical extension */
	CTER_REJECT_LABEL	= 0x0c,	/* EKU label malformed / forbidden combo */
	CTER_REJECT_REVOKED	= 0x0d,	/* revoked (not yet consulted) */
};

/* A slice of the raw DER being inspected. */
struct cter_der_ref {
	const unsigned char *data;
	size_t len;
};

/*
 * Everything cter_pki_parse_cert() extracts from one certificate.  All refs
 * point into the caller-supplied buffer, which must stay alive while the info
 * is in use.  For a cert whose signature is verified against the embedded CA,
 * the caller re-points ->subject to its own copy before freeing the cert.
 */
struct cter_cert_info {
	unsigned int label_mask;	/* one-hot labels found in EKU */
	unsigned int label_count;	/* number of label OIDs found */
	int has_basic_constraints;
	int is_ca;			/* basicConstraints CA:TRUE */
	int has_pathlen;
	long pathlen;			/* pathLenConstraint, -1 if absent */
	int has_key_usage;
	int digital_signature;		/* keyUsage bit 0 */
	int key_cert_sign;		/* keyUsage bit 5 */
	int has_eku;
	unsigned int rsa_bits;		/* RSA modulus length from SPKI */
	int has_skid;			/* subjectKeyIdentifier present */
	int has_akid;			/* authorityKeyIdentifier present */
	struct cter_der_ref tbs;
	struct cter_der_ref serial;
	struct cter_der_ref issuer;
	struct cter_der_ref subject;
	struct cter_der_ref not_before;
	struct cter_der_ref not_after;
	struct cter_der_ref spki;
	struct cter_der_ref signature;
};

/*
 * Parse one DER certificate.  Returns 0 on success; a negative errno-style
 * error is NOT returned -- CTER_REJECT_* values are returned instead so the
 * caller can map them straight into the audit.  CTER_REJECT_STRUCTURE covers
 * all DER violations, CTER_REJECT_LABEL all EKU label violations.
 */
int cter_pki_parse_cert(const unsigned char *der, size_t len,
			struct cter_cert_info *info);

/*
 * Turn a label mask/count into a pseudo ring.  Rejects duplicate labels
 * (count > popcount), three or more labels, and the forbidden 3+4 combo.
 * On success writes CTER_DOMAIN_RING1 or CTER_DOMAIN_RING2 and returns 0.
 */
int cter_pki_classify(unsigned int label_mask, unsigned int label_count,
		      unsigned int *domain);

/*
 * Structural gate: returns the DER size when the certificate is well-formed
 * and within CTER_MAX_CERT_SIZE / CTER_MAX_DER_DEPTH, 0 otherwise.
 */
int cter_pki_certificate_size(const unsigned char *der, size_t len);

/*
 * Signed attributes (CMS signedAttrs) canonicality check.  The outer value
 * must be a context-0 constructed SET OF, every element must be valid DER,
 * and the element encodings must be in strict ascending order (X.690 SET OF
 * ordering, shorter encoding first on a prefix tie).  Returns 1 if canonical,
 * 0 otherwise.
 */
int cter_pki_signed_attrs_canonical(const unsigned char *der, size_t len);

/*
 * Order-insensitive DN equality: byte-identical inputs short-circuit; beyond
 * that, both sides are decomposed into attribute (OID, value) sets and the
 * sets are compared with ASCII-aware value normalisation (PrintableString,
 * TeletexString, IA5String, BMPString, UniversalString, UTF8String compare
 * equal when they hold the same ASCII characters).  Returns 1 if equal.
 */
int cter_pki_name_equal(const struct cter_der_ref *a,
			const struct cter_der_ref *b);

/*
 * RSA modulus length in bits of the certificate's SPKI, 0 on any violation
 * (non-RSA SPKI, malformed key, key shorter than required).
 */
unsigned int cter_pki_rsa_bits(const unsigned char *der, size_t len);

#endif /* _CTER_EKU_H */
