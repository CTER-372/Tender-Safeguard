// SPDX-License-Identifier: GPL-2.0
/*
 * CTER PKI - DER and CMS parsing.
 *
 * The kernel side of this file is compiled into kernel/cter/ when
 * CONFIG_CTER_PKI_LOADER is enabled; the identical source also compiles on the
 * build host (gcc -std=c11 -Werror) for unit testing against real
 * certificates.
 *
 * Only the DER subset that CTER certificates use is implemented: short-form
 * tags, definite lengths, and the SEQUENCE / context-tag framing of X.509 and
 * CMS SignedData.  Anything outside that subset is rejected with -EINVAL.
 */
#ifdef __KERNEL__
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/err.h>
#include "cter_eku.h"
#else
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include "cter_eku.h"
#endif

struct cter_der_ctx {
	const uint8_t *p;
	const uint8_t *end;
	const uint8_t *elt;	/* start of the most recently read element */
};

#define DER_CTX_INIT(base, len) \
	((struct cter_der_ctx){ .p = (base), .end = (base) + (len) })

/*
 * Read one TLV: return the tag in @tag and the value pointer/length in @val /
 * @vlen, advancing the cursor past the whole element.  Long-form tags are
 * rejected: none occur in the CTER subset.
 */
static int der_read(struct cter_der_ctx *c, unsigned int *tag,
		    const uint8_t **val, size_t *vlen)
{
	const uint8_t *p = c->p;
	size_t avail;
	unsigned int t;
	unsigned long l;

	avail = (size_t)(c->end - p);
	if (avail < 2)
		return -EINVAL;
	c->elt = p;
	t = *p++;
	if ((t & 0x1f) == 0x1f)
		return -EINVAL;
	l = *p++;
	avail -= 2;
	if (l & 0x80) {
		unsigned int n = l & 0x7f;

		if (n == 0 || n > 4)
			return -EINVAL;
		if (avail < (size_t)n)
			return -EINVAL;
		l = 0;
		while (n--) {
			l = (l << 8) | *p++;
			avail--;
		}
	}
	if (l > avail)
		return -EINVAL;
	*tag = t;
	*val = p;
	*vlen = (size_t)l;
	c->p = p + l;
	return 0;
}

static bool cter_pki_ref_eq(const struct cter_der_ref *a,
			    const struct cter_der_ref *b)
{
	return a->len == b->len &&
	       (a->len == 0 || memcmp(a->data, b->data, a->len) == 0);
}

bool cter_pki_tlv_eq(const struct cter_der_ref *a,
		     const struct cter_der_ref *b)
{
	return cter_pki_ref_eq(a, b);
}

bool cter_pki_name_equal(const struct cter_der_ref *a,
			 const struct cter_der_ref *b)
{
	return cter_pki_ref_eq(a, b);
}

/*
 * Parse the BasicConstraints extension inside a TBSCertificate [3] EXPLICIT
 * extensions value.  Sets *is_ca to true when cA=TRUE is present.
 * id-ce-basicConstraints = 2.5.29.19 = 55 1d 13.
 */
static int cter_pki_parse_basic_constraints(const uint8_t *exts, size_t exts_len,
					    bool *is_ca)
{
	struct cter_der_ctx c = DER_CTX_INIT(exts, exts_len);
	unsigned int tag;
	const uint8_t *v;
	size_t l;

	*is_ca = false;
	if (der_read(&c, &tag, &v, &l) != 0 || tag != 0x30)
		return -EINVAL;			/* Extensions SEQUENCE */
	{
		struct cter_der_ctx e = { .p = v, .end = v + l };

		while (der_read(&e, &tag, &v, &l) == 0) {
			struct cter_der_ctx x = { .p = v, .end = v + l };
			const uint8_t *oid;
			size_t oid_len;

			if (tag != 0x30)
				continue;	/* Extension SEQUENCE */
			if (der_read(&x, &tag, &oid, &oid_len) != 0)
				continue;
			if (tag != 0x06 || oid_len != 3 ||
			    memcmp(oid, "\x55\x1d\x13", 3) != 0)
				continue;	/* not id-ce-basicConstraints */
			/* critical BOOLEAN (0x01) is optional */
			if (der_read(&x, &tag, &v, &l) != 0)
				continue;
			if (tag == 0x01) {
				if (der_read(&x, &tag, &v, &l) != 0)
					continue;
			}
			if (tag != 0x04)
				continue;	/* extnValue OCTET STRING */
			/* extnValue carries BasicConstraints SEQUENCE */
			{
				struct cter_der_ctx bc = { .p = v, .end = v + l };
				struct cter_der_ctx bci;
				unsigned int bt;
				const uint8_t *bv;
				size_t bl;

				if (der_read(&bc, &bt, &bv, &bl) != 0 || bt != 0x30)
					continue;
				bci.p = bv;
				bci.end = bv + bl;
				if (der_read(&bci, &bt, &bv, &bl) == 0 &&
				    bt == 0x01 && bl == 1)
					*is_ca = (bv[0] == 0xff);
				return 0;
			}
		}
	}
	return 0;
}

int cter_pki_parse_cert(const uint8_t *cert, size_t cert_len,
			struct cter_cert_info *out)
{
	struct cter_der_ctx c = DER_CTX_INIT(cert, cert_len);
	unsigned int tag;
	const uint8_t *v;
	size_t l;
	int seq = 0;

	memset(out, 0, sizeof(*out));
	if (der_read(&c, &tag, &v, &l) != 0 || tag != 0x30)
		return -EINVAL;			/* Certificate SEQUENCE */
	{
		struct cter_der_ctx tbs = { .p = v, .end = v + l };

		if (der_read(&tbs, &tag, &v, &l) != 0 || tag != 0x30)
			return -EINVAL;		/* TBSCertificate SEQUENCE */
		{
			struct cter_der_ctx tbc = { .p = v, .end = v + l };

			/*
			 * Direct children of TBSCertificate, in order:
			 *   [0] version (0xa0)          - optional
			 *   serialNumber (0x02)
			 *   signature (0x30)            - seq 1
			 *   issuer Name (0x30)          - seq 2
			 *   validity (0x30)             - seq 3
			 *   subject Name (0x30)         - seq 4
			 *   subjectPublicKeyInfo (0x30) - seq 5
			 *   [1]/[2] unique IDs (0x81/0x82) - optional
			 *   [3] extensions (0xa3)       - optional
			 */
			while (der_read(&tbc, &tag, &v, &l) == 0) {
				switch (tag) {
				case 0x30:
					seq++;
					if (seq == 2) {
						out->issuer.data = v;
						out->issuer.len = l;
					} else if (seq == 4) {
						out->subject.data = v;
						out->subject.len = l;
					} else if (seq == 5) {
						out->spki.data = v;
						out->spki.len = l;
					}
					break;
				case 0xa3:
					(void)cter_pki_parse_basic_constraints(v, l,
									     &out->is_ca);
					break;
				default:
					break;
				}
			}
		}
	}
	if (!out->issuer.data || !out->subject.data || !out->spki.data)
		return -EINVAL;
	return 0;
}

int cter_pki_find_cms_signer(const uint8_t *cms, size_t cms_len,
			     const struct cter_der_ref *anchor_spki,
			     const struct cter_der_ref *issuer,
			     struct cter_cert_info *out)
{
	struct cter_der_ctx c = DER_CTX_INIT(cms, cms_len);
	unsigned int tag;
	const uint8_t *v;
	size_t l;

	/*
	 * ContentInfo ::= SEQUENCE { contentType OID, [0] EXPLICIT content }
	 * content = SignedData ::= SEQUENCE { version INTEGER, digestAlgorithms
	 * SET, encapContentInfo SEQUENCE, certificates [0] IMPLICIT
	 * CertificateSet OPTIONAL, ... }
	 */
	if (der_read(&c, &tag, &v, &l) != 0 || tag != 0x30)
		return -EINVAL;			/* ContentInfo */
	{
		struct cter_der_ctx ci = { .p = v, .end = v + l };

		if (der_read(&ci, &tag, &v, &l) != 0 || tag != 0x06)
			return -EINVAL;		/* contentType */
		if (der_read(&ci, &tag, &v, &l) != 0 || tag != 0xa0)
			return -EINVAL;		/* [0] SignedData */
		{
			struct cter_der_ctx sd = { .p = v, .end = v + l };

			if (der_read(&sd, &tag, &v, &l) != 0 || tag != 0x30)
				return -EINVAL;
			{
				struct cter_der_ctx sdi = { .p = v, .end = v + l };

				while (der_read(&sdi, &tag, &v, &l) == 0) {
					struct cter_cert_info info;

					if (tag != 0xa0)
						continue;	/* certificates [0] */
					{
						struct cter_der_ctx cs = { .p = v, .end = v + l };

						while (der_read(&cs, &tag, &v, &l) == 0) {
							if (tag != 0x30)
								continue;
							/*
							 * 集合元素是完整证书（含自身
							 * SEQUENCE 头），解析须从元素
							 * 起点开始，长度到游标为止。
							 */
							if (cter_pki_parse_cert(cs.elt,
									       (size_t)(cs.p - cs.elt),
									       &info) != 0)
								continue;
							if (cter_pki_tlv_eq(&info.spki,
									   anchor_spki) &&
							    cter_pki_name_equal(&info.issuer,
									       issuer)) {
								*out = info;
								return 0;
							}
						}
					}
					return -ENOENT;
				}
			}
		}
	}
	return -ENOENT;
}
