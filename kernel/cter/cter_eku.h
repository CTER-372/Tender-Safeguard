// SPDX-License-Identifier: GPL-2.0-only
/*
 * CTER-PKI-LOADER-001: EKU label parsing and DER validation.
 *
 * Pure-C, no kernel dependencies -- buildable on host for unit testing.
 * All functions are O(1) memory, no allocation, no sleeping.
 */
#ifndef _CTER_EKU_H
#define _CTER_EKU_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/err.h>

/* The kernel type set is u8/u16/u32/s64/size_t/bool (linux/types.h);
 * alias the stdint names this header uses so host and kernel builds
 * compile from the same source. */
typedef u8		uint8_t;
typedef u16		uint16_t;
typedef u32		uint32_t;
typedef s64		int64_t;
#else
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#endif

/* Maximum accepted certificate size.  Anything larger is rejected
 * before DER walking begins. */
#define CTER_MAX_CERT_SIZE	4096

/* Maximum DER nesting depth.  The kernel x509 parser is depth-limited;
 * anything deeper than this is treated as malformed. */
#define CTER_MAX_DER_DEPTH	8

/* Maximum number of attribute entries in a Name.  Kept small: the
 * equality check expands attribute values on the stack, and 32 entries
 * overflowed the 2640-byte frame limit with -Werror=frame-larger-than.
 * Real CTER DNs carry fewer than 6 RDNs. */
#define CTER_MAX_NAME_ATTRS	16

/*
 * CTER EKU private arc.
 *
 * The full OID is: 2.25.224968978279401677147721240358714425184.<n>
 *
 * In DER this encodes as a 21-byte OCTET STRING inside an
 * extendedKeyUsage extension:
 *
 *   bytes[ 0.. 3]  2.25 arc prefix  = 0x69 0x82 0xd2 0xbf
 *   bytes[ 4..19]  fixed 16 bytes   = b9 bf b4 a5 c2 87 b9 a3
 *                                      c7 ba a1 a5 bb 94 fe 60
 *   byte [20]      label value n     = 1 .. 6
 *
 * Label semantics:
 *   1 = ring1 (privileged kernel module)
 *   2 = ring2 (general module)
 *   3 = ring3
 *   4 = ring4
 *   5 = ring5
 *   6 = ring6
 *
 * A certificate may carry multiple labels.  The label_mask bit set
 * encodes which labels are present.  The decision table:
 *
 *   mask has only bit 1  -> ring1
 *   mask has bit 2       -> ring2 (label 2 "declares" ring2 capability)
 *   any other bit       -> ring2
 *   mask has bits >= 3   -> ring2 (higher rings map to ring2 for
 *                            module-load admission; the label itself is
 *                            still recorded for audit)
 */
#define CTER_LABEL(n)		(1U << ((n) - 1))
#define CTER_EKU_OID_CONTENT_LEN	21	/* 20 arc + 1 label byte */
#define CTER_EKU_ARC_PREFIX_LEN	20

/* Label OIDs (full 21-byte content, not the DER TLV wrapper). */
static const uint8_t cter_oid_1[CTER_EKU_OID_CONTENT_LEN] = {
	0x69,0x82,0xd2,0xbf,0xb9,0xbf,0xb4,0xa5,
	0xc2,0x87,0xb9,0xa3,0xc7,0xba,0xa1,0xa5,
	0xbb,0x94,0xfe,0x60,0x01 };
static const uint8_t cter_oid_2[CTER_EKU_OID_CONTENT_LEN] = {
	0x69,0x82,0xd2,0xbf,0xb9,0xbf,0xb4,0xa5,
	0xc2,0x87,0xb9,0xa3,0xc7,0xba,0xa1,0xa5,
	0xbb,0x94,0xfe,0x60,0x02 };
static const uint8_t cter_oid_3[CTER_EKU_OID_CONTENT_LEN] = {
	0x69,0x82,0xd2,0xbf,0xb9,0xbf,0xb4,0xa5,
	0xc2,0x87,0xb9,0xa3,0xc7,0xba,0xa1,0xa5,
	0xbb,0x94,0xfe,0x60,0x03 };
static const uint8_t cter_oid_4[CTER_EKU_OID_CONTENT_LEN] = {
	0x69,0x82,0xd2,0xbf,0xb9,0xbf,0xb4,0xa5,
	0xc2,0x87,0xb9,0xa3,0xc7,0xba,0xa1,0xa5,
	0xbb,0x94,0xfe,0x60,0x04 };
static const uint8_t cter_oid_5[CTER_EKU_OID_CONTENT_LEN] = {
	0x69,0x82,0xd2,0xbf,0xb9,0xbf,0xb4,0xa5,
	0xc2,0x87,0xb9,0xa3,0xc7,0xba,0xa1,0xa5,
	0xbb,0x94,0xfe,0x60,0x05 };
static const uint8_t cter_oid_6[CTER_EKU_OID_CONTENT_LEN] = {
	0x69,0x82,0xd2,0xbf,0xb9,0xbf,0xb4,0xa5,
	0xc2,0x87,0xb9,0xa3,0xc7,0xba,0xa1,0xa5,
	0xbb,0x94,0xfe,0x60,0x06 };

/* Pseudo-rings */
#define CTER_DOMAIN_RING1	1u
#define CTER_DOMAIN_RING2	2u

/* Stable reject reasons (returned by cter_pki_verify_module, etc.) */
#define CTER_REJECT_FORMAT	0x01u	/* unparsable signature / DER    */
#define CTER_REJECT_STRUCTURE	0x02u	/* DER structure violation      */
#define CTER_REJECT_ROOT	0x03u	/* embedded root anchor bad     */
#define CTER_REJECT_CA		0x04u	/* embedded CA anchor bad       */
#define CTER_REJECT_SIGNER	0x05u	/* signer cert missing/ambiguous*/
#define CTER_REJECT_NAME	0x06u	/* signer not issued by CTER CA */
#define CTER_REJECT_TIME	0x07u	/* validity window violation    */
#define CTER_REJECT_ALGORITHM	0x08u	/* wrong hash / key algorithm   */
#define CTER_REJECT_CHAIN	0x09u	/* chain verification failed    */
#define CTER_REJECT_KEY		0x0au	/* key material inconsistency  */
#define CTER_REJECT_EXTENSION	0x0bu	/* unknown critical extension   */
#define CTER_REJECT_LABEL	0x0cu	/* EKU label malformed / forbidden */
#define CTER_REJECT_REVOKED	0x0du	/* revoked by CRL               */

/*
 * A reference to a DER value slice inside a larger buffer.
 * data points into the original buffer; len is the content length.
 */
struct cter_der_ref {
	const uint8_t *data;
	size_t len;
};

/*
 * Parsed view of a CTER X.509 certificate.  All fields that are
 * "raw" pointers into the original DER buffer; no copies are made.
 */
struct cter_cert_info {
	/* TBS (to-be-signed) certificate body */
	struct cter_der_ref tbs;

	/* Raw signature bytes (RSASSA-PKCS1-v1_5, no DER wrapper) */
	struct cter_der_ref sig;

	/* Serial number INTEGER content */
	struct cter_der_ref serial;

	/* Issuer / Subject X509Name DER */
	struct cter_der_ref issuer;
	struct cter_der_ref subject;

	/* Validity window (Unix seconds) */
	int64_t not_before;
	int64_t not_after;

	/* SubjectPublicKeyInfo DER (including the OID + params) */
	struct cter_der_ref spki;

	/* Parsed EKU labels */
	uint32_t label_mask;	/* bit (n-1) set for label n */
	uint8_t  label_count;	/* how many distinct labels */

	/* BasicConstraints */
	uint8_t  has_basic_constraints;
	uint8_t  is_ca;
	int32_t  pathlen;		/* -1 if absent */

	/* KeyUsage (raw bitmap, 0 if absent) */
	uint8_t  has_key_usage;
	uint16_t key_usage;

	/* ExtendedKeyUsage extension present? */
	uint8_t  has_eku;

	/* RSA modulus bit-length (0 if not RSA or not parsed) */
	uint16_t rsa_bits;
};

/*
 * Parse and validate a single X.509 certificate DER blob.
 *
 * @der:  DER-encoded X.509 Certificate
 * @len:  byte length of @der
 * @info: out, filled on success (caller owns the struct; all pointers
 *        inside it reference @der and remain valid for its lifetime)
 *
 * Returns 0 on success, a CTER_REJECT_* code on failure.
 * The DER must be:
 *   - at most CTER_MAX_CERT_SIZE bytes
 *   - no nesting deeper than CTER_MAX_DER_DEPTH
 *   - all INTEGERs non-negative with no extra leading zero bytes
 *   - algorithm identifiers restricted to sha256WithRSAEncryption
 *     and rsaEncryption (modulus >= 3072 bits)
 *   - unknown critical extensions cause CTER_REJECT_STRUCTURE
 */
int cter_pki_parse_cert(const uint8_t *der, size_t len,
		       struct cter_cert_info *info);

/*
 * Classify the label mask into a pseudo-ring and a "declarations" flag.
 *
 * @label_mask:  OR of CTER_LABEL(n) for each label present
 * @label_count: number of distinct labels
 * @domain:      out, CTER_DOMAIN_RING1 or CTER_DOMAIN_RING2
 *
 * Decision:
 *   only CTER_LABEL(1)            -> RING1
 *   anything else (2,3,4,5,6)    -> RING2
 *   0 labels                     -> RING2 (no declarations)
 *
 * A label value that is 0 or > 6, or a label_mask with a duplicate
 * bit set for a forbidden combination, returns CTER_REJECT_LABEL.
 *
 * Declarations: labels 2..6 set *declarations = true (the signer
 * "declares" extra capability beyond ring1).  Label 1 alone means
 * no declarations.
 *
 * Returns 0 on success, CTER_REJECT_LABEL on malformed input.
 */
int cter_pki_classify(uint32_t label_mask, uint8_t label_count,
		      uint32_t *domain, bool *declarations);

/*
 * Return the total byte length of a DER X.509 certificate without
 * validating its contents.  Used for size-checking before parsing.
 * Returns 0 if @der/@len do not form a complete DER document.
 */
size_t cter_pki_certificate_size(const uint8_t *der, size_t len);

/*
 * Check that a PKCS#7 SignedData signed-attributes block is in
 * canonical DER (ascending OID order, no trailing padding, no
 * duplicate OIDs).  This is the property the kernel's CMS
 * re-arrangement logic in pkcs7_verify.c relies on: it copies the
 * raw attribute bytes, then re-sorts them before signing.  If the
 * input attributes are already in canonical order the byte-copy
 * path is taken and the signature verifies.
 *
 * Returns 1 if canonical, 0 otherwise.  Does not allocate.
 */
int cter_pki_signed_attrs_canonical(const uint8_t *der, size_t len);

/*
 * Byte-level X509Name equality after normalisation.
 *
 * Two names are equal iff they contain the same set of RDN
 * attributes in any order, where each attribute's OID+value pair
 * matches byte-for-byte after normalising:
 *   - PrintableString, TeletexString, IA5String, BMPString,
 *     UniversalString, UTF8String all compare equal for ASCII
 *     content (byte-identical when both are single-byte encodings)
 *   - attribute order within a name does NOT matter
 *   - RDN order does NOT matter
 *
 * @a, @b: DER X509Name blobs
 * Returns 1 if equal, 0 if not.
 */
int cter_pki_name_equal(struct cter_der_ref a, struct cter_der_ref b);

/*
 * Return the RSA modulus bit-length from a SubjectPublicKeyInfo DER
 * blob, or 0 if not RSA.
 */
uint16_t cter_pki_rsa_bits(const uint8_t *der, size_t len);

/*
 * Locate the signer certificate inside a CMS SignedData blob by
 * matching its SubjectPublicKeyInfo (and issuer name) against the
 * expected anchor.  Walks the CMS structure manually:
 *
 *   ContentInfo ::= SEQUENCE { contentType OID,
 *                              [0] EXPLICIT SignedData }
 *   SignedData ::= SEQUENCE { version, digestAlgorithms,
 *                             encapContentInfo,
 *                             [0] IMPLICIT CertificateSet,
 *                             [1] IMPLICIT CRLs OPTIONAL,
 *                             signerInfos }
 *
 * Every certificate in the set is parsed with
 * cter_pki_parse_cert(); the first one whose SPKI bytes equal
 * @anchor_spki and whose issuer equals @issuer wins.  @out is filled
 * with that certificate's parsed view.
 *
 * Returns 0 on success, -CTER_REJECT_SIGNER if no certificate
 * matches, or -CTER_REJECT_STRUCTURE/-CTER_REJECT_FORMAT on malformed
 * CMS input.  Does not allocate.
 */
int cter_pki_find_cms_signer(const uint8_t *cms, size_t cms_len,
			     const struct cter_der_ref *anchor_spki,
			     const struct cter_der_ref *issuer,
			     struct cter_cert_info *out);

#endif /* _CTER_EKU_H */
