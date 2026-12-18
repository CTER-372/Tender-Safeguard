/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CTER_EKU_H
#define CTER_EKU_H

#ifdef __KERNEL__
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stddef.h>
#endif

#define CTER_MAX_CERT_SIZE 4096
#define CTER_MAX_DER_DEPTH 8

#define CTER_LABEL(n) (1U << ((n) - 1))

#define CTER_REJECT_FORMAT	0x01
#define CTER_REJECT_STRUCTURE	0x02
#define CTER_REJECT_ROOT	0x03
#define CTER_REJECT_CA		0x04
#define CTER_REJECT_SIGNER	0x05
#define CTER_REJECT_NAME	0x06
#define CTER_REJECT_TIME	0x07
#define CTER_REJECT_ALGORITHM	0x08
#define CTER_REJECT_CA_TRUE	0x09
#define CTER_REJECT_DIGEST	0x0a
#define CTER_REJECT_EKU_PLACE	0x0b
#define CTER_REJECT_LABEL	0x0c
#define CTER_REJECT_REVOKED	0x0d

#define CTER_DOMAIN_RING1 1
#define CTER_DOMAIN_RING2 2

struct cter_pki_decision {
	unsigned int domain;
	unsigned int declarations;
};

struct cter_der_ref {
	const unsigned char *data;
	size_t len;
};

struct cter_cert_info {
	unsigned int label_mask;
	unsigned int label_count;
	unsigned int has_basic_constraints;
	unsigned int is_ca;
	int pathlen;
	unsigned int has_key_usage;
	unsigned int digital_signature;
	unsigned int key_cert_sign;
	unsigned int has_eku;
	unsigned int rsa_bits;
	struct cter_der_ref tbs;
	struct cter_der_ref serial;
	struct cter_der_ref issuer;
	struct cter_der_ref subject;
	struct cter_der_ref not_before;
	struct cter_der_ref not_after;
	struct cter_der_ref spki;
	struct cter_der_ref signature;
};

int cter_pki_parse_cert(const unsigned char *der, size_t len,
			struct cter_cert_info *info);
int cter_pki_classify(unsigned int mask, unsigned int count,
		      struct cter_pki_decision *decision);
size_t cter_pki_certificate_size(const unsigned char *der, size_t len);
int cter_pki_signed_attrs_canonical(const unsigned char *der, size_t len);
int cter_pki_name_equal(const struct cter_der_ref *a,
			const struct cter_der_ref *b);
unsigned int cter_pki_rsa_bits(const unsigned char *der, size_t len);

#endif
