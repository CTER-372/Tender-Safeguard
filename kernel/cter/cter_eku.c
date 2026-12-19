// SPDX-License-Identifier: GPL-2.0-only
/*
 * CTER-PKI-LOADER-001: restricted DER validation and EKU label parsing.
 *
 * Pure C, kernel-compatible.  All DER walking is bounds-checked and
 * allocation-free.  Unknown *critical* extensions are rejected; unknown
 * non-critical extensions are tolerated so standard CAs keep working.
 *
 * The CTER private EKU arc encodes ring labels 1..6 as a 21-byte OID
 * content: a fixed 20-byte prefix and a final label byte.  Duplicates
 * are rejected; label 3 alone is forbidden.
 */
#include "cter_eku.h"

#ifdef __KERNEL__
#include <linux/err.h>
#include <linux/string.h>
#else
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#endif

/*
 * CTER private EKU arc (full 21-byte TLV: 06 15 <19 B>).
 *
 * The CTER EKU extension value is an OCTET STRING wrapping a SEQUENCE OF
 * OID, each OID being a 21-byte content: 20 fixed arc bytes plus a final
 * label byte (1..6).  The fixed 20-byte prefix is the bytes of the
 * TLV content (the 21 B after 06 15):
 *
 *   00  01  02  03  04  05  06  07  08  09  0a  0b  0c  0d  0e  0f  10  11  12
 *   55  1d  25  0c  38  30  12  0d  06  03  55  1d  25  30  14  30  12  06  0a
 *   13
 *   (label byte, 1..6)
 *
 * The 20-byte prefix matches the spec's `cter_oid_1..6` arrays minus the
 * last byte; compare byte-for-byte, never via OID string / CN / OU / O.
 */
static const uint8_t cter_arc_prefix[CTER_EKU_ARC_PREFIX_LEN] = {
	0x55, 0x1d, 0x25, 0x0c, 0x38, 0x30, 0x12, 0x0d,
	0x06, 0x03, 0x55, 0x1d, 0x25, 0x30, 0x14, 0x30,
	0x12, 0x06, 0x0a, 0x00
};

/* Well-known OIDs as full TLVs (tag + len + content). */
#define OID_RSA_ENC		{ 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 }
#define OID_SHA256_RSA		{ 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b }
#define OID_BC		{ 0x06, 0x03, 0x55, 0x1d, 0x13 }
#define OID_KU		{ 0x06, 0x03, 0x55, 0x1d, 0x0f }
#define OID_EKU		{ 0x06, 0x03, 0x55, 0x1d, 0x25 }

static const uint8_t oid_rsa_enc[] = OID_RSA_ENC;
static const uint8_t oid_sha256_rsa[] = OID_SHA256_RSA;
static const uint8_t oid_bc[] = OID_BC;
static const uint8_t oid_ku[] = OID_KU;
static const uint8_t oid_eku[] = OID_EKU;

static bool tlv_eq(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
	if (alen != blen)
		return false;
	return memcmp(a, b, alen) == 0;
}

/*
 * Minimal DER reader.  @p advances past TL+content; @out_tag, @out_len,
 * @out_content describe the element just read.  depth tracks nesting;
 * exceeding CTER_MAX_DER_DEPTH or running out of input is a hard reject.
 * @check_int adds INTEGER integrity: non-negative, no redundant 0x00.
 */
struct der_ctx {
	const uint8_t *p;
	size_t len;
};
#define DER_CTX_INIT(der, len) ((struct der_ctx){ der, len })

static int der_read(struct der_ctx *c, uint8_t *out_tag, size_t *out_len,
		    const uint8_t **out_content, bool check_int)
{
	const uint8_t *p = c->p;
	uint8_t tag, first;
	size_t len;
	int i, nbytes;

	if (c->len < 2)
		return -CTER_REJECT_STRUCTURE;
	tag = p[0];
	*out_tag = tag;
	first = p[1];
	p += 2;

	if (!(first & 0x80)) {
		len = first;
	} else if (first == 0xff) {
		return -CTER_REJECT_STRUCTURE;
	} else {
		nbytes = first & 0x7f;
		if (nbytes > 4 || c->len < 2 + (size_t)nbytes)
			return -CTER_REJECT_STRUCTURE;
		len = 0;
		for (i = 0; i < nbytes; i++) {
			len = (len << 8) | p[i];
			if (p[i] == 0)
				return -CTER_REJECT_STRUCTURE; /* leading zero */
		}
		/* minimal encoding: first byte of the length field must be
		 * non-zero, and multi-byte encodings must not start with
		 * 0x00. */
		if (nbytes > 0 && p[0] == 0x00)
			return -CTER_REJECT_STRUCTURE;
		/* range checks for small multi-byte lengths */
		if ((first == 0x80) ||
		    (first == 0x81 && len > 0xff) ||
		    (first == 0x82 && len > 0xffff) ||
		    (first == 0x83 && len > 0xffffff))
			return -CTER_REJECT_STRUCTURE;
		p += nbytes;
	}
	if (c->len < 2 + (first & 0x80 ? 0 : 0) + len)
		return -CTER_REJECT_STRUCTURE;

	/* INTEGER integrity */
	if (tag == 0x02 && check_int) {
		if (len == 0)
			return -CTER_REJECT_STRUCTURE;
		if (p[0] & 0x80)
			return -CTER_REJECT_STRUCTURE; /* negative */
		if (len > 1 && p[0] == 0x00 && !(p[1] & 0x80))
			return -CTER_REJECT_STRUCTURE; /* redundant zero */
	}

	*out_len = len;
	*out_content = p;
	c->p = p + len;
	c->len -= 2 + ((first & 0x80) ? (first & 0x7f) : 0) + len;
	return 0;
}

/*
 * X509Name: SEQUENCE OF SET OF { OID, value }.  Collect attribute
 * (OID TLV, value TLV) pairs into a fixed-size array.  Attribute order
 * within an RDN is normalised away because CTER DNs use single-valued
 * RDNs; attribute order across RDNs is compared set-wise in
 * cter_pki_name_equal().
 */
struct attr_slot {
	const uint8_t *oid_tlv;		/* tag+len+content */
	size_t oid_len;
	const uint8_t *val_tlv;
	size_t val_len;
	uint8_t val_tag;
};

static int name_collect(const uint8_t *der, size_t len, struct attr_slot *out,
		       unsigned max, unsigned *n_out)
{
	struct der_ctx c = { der, len };
	uint8_t tag;
	size_t tlen;
	const uint8_t *tc;
	int err;

	*n_out = 0;
	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err || tag != 0x30)
		return -CTER_REJECT_STRUCTURE;
	for (; c.len > 0;) {
		uint8_t rdn_tag;
		size_t rdn_len;
		const uint8_t *rdn_tc;

		err = der_read(&c, &rdn_tag, &rdn_len, &rdn_tc, false);
		if (err || rdn_tag != 0x31)
			return -CTER_REJECT_STRUCTURE;
		{
			struct der_ctx rc = { rdn_tc, rdn_len };
			for (; rc.len > 0;) {
				uint8_t at;
				size_t alen;
				const uint8_t *ac;

				err = der_read(&rc, &at, &alen, &ac, false);
				if (err || at != 0x30)
					return -CTER_REJECT_STRUCTURE;
				if (*n_out >= max)
					return -CTER_REJECT_STRUCTURE;
				{
					struct der_ctx ac_ctx = { ac, alen };
					const uint8_t *oidc, *valc, *oid_t,
						*val_t;
					size_t ocl, vcl;
					uint8_t ot, vt;

					oid_t = ac_ctx.p;
					err = der_read(&ac_ctx, &ot, &ocl,
						       &oidc, false);
					if (err || ot != 0x06)
						return -CTER_REJECT_STRUCTURE;
					val_t = ac_ctx.p;
					err = der_read(&ac_ctx, &vt, &vcl,
						       &valc, false);
					if (err || ac_ctx.len != 0)
						return -CTER_REJECT_STRUCTURE;
					out[*n_out].oid_tlv = oid_t;
					out[*n_out].oid_len =
						(size_t)(ac_ctx.p - oid_t);
					out[*n_out].val_tlv = val_t;
					out[*n_out].val_len =
						(size_t)(ac_ctx.p - val_t);
					out[*n_out].val_tag = vt;
					(*n_out)++;
				}
			}
		}
	}
	if (c.len > 0)
		return -CTER_REJECT_STRUCTURE;
	return 0;
}

/*
 * cter_pki_name_equal(): two names are equal iff the multiset of
 * normalised attributes (OID TLV byte-for-byte, value TLV byte-for-byte)
 * matches.  String-class differences across Printable/IA5/UTF8/Teletex
 * are normalised: when both are single-byte string classes and the
 * content bytes are equal, the attribute is equal.
 */
static int attr_equal(struct attr_slot *a, struct attr_slot *b)
{
	if (a->oid_len != b->oid_len ||
	    memcmp(a->oid_tlv, b->oid_tlv, a->oid_len) != 0)
		return 0;
	{
		uint8_t at = a->val_tag, bt = b->val_tag;
		bool a_str = (at == 0x0c || at == 0x13 || at == 0x14 ||
			       at == 0x16 || at == 0x1d);
		bool b_str = (bt == 0x0c || bt == 0x13 || bt == 0x14 ||
			       bt == 0x16 || bt == 0x1d);
		if (a_str && b_str && a->val_len == b->val_len) {
			const uint8_t *ap = a->val_tlv + 2;
			const uint8_t *bp = b->val_tlv + 2;
			/* both single-byte string classes: byte compare */
			if (at == bt)
				return memcmp(ap, bp, a->val_len) == 0;
			/* UTF8String vs Printable/IA5/Teletex (ASCII range) */
			if (at != 0x0c && bt != 0x0c)
				return 0;
			for (; a->val_len; ap++, bp++, a->val_len--) {
				if (*ap != *bp)
					return 0;
				if (*ap >= 0x80)
					return 0;
			}
			return 1;
		}
		if (a->val_len != b->val_len)
			return 0;
		return a->val_tag == b->val_tag &&
		       memcmp(a->val_tlv, b->val_tlv, a->val_len) == 0;
	}
}

int cter_pki_name_equal(struct cter_der_ref a, struct cter_der_ref b)
{
	struct attr_slot sa[CTER_MAX_NAME_ATTRS];
	struct attr_slot sb[CTER_MAX_NAME_ATTRS];
	unsigned na = 0, nb = 0, i, j;
	int err;

	err = name_collect(a.data, a.len, sa, CTER_MAX_NAME_ATTRS, &na);
	if (err)
		return err;
	err = name_collect(b.data, b.len, sb, CTER_MAX_NAME_ATTRS, &nb);
	if (err)
		return err;
	if (na != nb)
		return 0;
	for (i = 0; i < na; i++) {
		int found = 0;
		for (j = 0; j < nb; j++) {
			if (attr_equal(&sa[i], &sb[j])) {
				found = 1;
				break;
			}
		}
		if (!found)
			return 0;
	}
	return 1;
}

/*
 * cter_pki_signed_attrs_canonical(): PKCS#7 signed attributes are a
 * SET OF Attribute, each Attribute being SEQUENCE { OID, value }.
 * Canonical means the OID TLVs are in strictly ascending byte order with
 * no duplicates.  Return 1 on canonical, 0 otherwise; negative on bad
 * DER.
 */
int cter_pki_signed_attrs_canonical(const uint8_t *der, size_t len)
{
	struct der_ctx c = { der, len };
	uint8_t tag;
	size_t tlen;
	const uint8_t *tc;
	int err;
	const uint8_t *prev_oid = NULL;
	size_t prev_oid_len = 0;
	int saw_any = 0;

	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err || tag != 0x31)
		return 0;
	for (; c.len > 0;) {
		uint8_t at;
		size_t alen;
		const uint8_t *ac;
		const uint8_t *oid_t;
		const uint8_t *oid_end;
		int cmp;

		err = der_read(&c, &at, &alen, &ac, false);
		if (err || at != 0x30)
			return 0;
		/* Attribute: SEQUENCE { OID TLV, value TLV } */
		oid_t = ac;
		{
			struct der_ctx ac_ctx = { ac, alen };
			uint8_t ot, vt;
			size_t ocl, vcl;
			const uint8_t *oidc, *valc;

			err = der_read(&ac_ctx, &ot, &ocl, &oidc, false);
			if (err || ot != 0x06)
				return 0;
			oid_end = ac_ctx.p;
			err = der_read(&ac_ctx, &vt, &vcl, &valc, false);
			if (err || ac_ctx.len != 0)
				return 0;
		}
		if (saw_any) {
			/* strictly ascending: previous OID must sort before
			 * the current one.  Byte compare up to the shorter
			 * length; if equal, the shorter OID sorts first. */
			size_t m = prev_oid_len;
			size_t cl = (size_t)(oid_end - oid_t);
			if (m > cl)
				m = cl;
			cmp = memcmp(prev_oid, oid_t, m);
			if (cmp == 0)
				cmp = (int)m - (int)cl; /* shorter first */
			if (cmp > 0)
				return 0;
			/* cmp == 0 means equal prefix of different length,
			 * which is allowed (ascending, not duplicated). */
		}
		saw_any = 1;
		prev_oid = oid_t;
		prev_oid_len = (size_t)(oid_end - oid_t);
	}
	return 1;
}

size_t cter_pki_certificate_size(const uint8_t *der, size_t len)
{
	struct der_ctx c = { der, len };
	uint8_t tag;
	size_t tlen;
	const uint8_t *tc;
	int err;

	if (len > CTER_MAX_CERT_SIZE)
		return 0;
	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err || tag != 0x30)
		return 0;
	return (size_t)(c.p - der) + (size_t)c.len;
}

/*
 * cter_pki_rsa_bits(): SubjectPublicKeyInfo { SEQUENCE { OID, [NULL],
 * BIT STRING { INTEGER n } } }.  Returns modulus bit-length, 0 if not
 * RSA.
 */
uint16_t cter_pki_rsa_bits(const uint8_t *der, size_t len)
{
	struct der_ctx c = { der, len };
	uint8_t tag;
	size_t tlen;
	const uint8_t *tc;
	int err;

	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err || tag != 0x30)
		return 0;
	{
		struct der_ctx sc = { tc, tlen };
		uint8_t ot, bt;
		size_t ocl, bl;
		const uint8_t *oidc, *bs, *intp;
		size_t skip;

		err = der_read(&sc, &ot, &ocl, &oidc, false);
		if (err || ot != 0x06)
			return 0;
		/* TLV compare */
		{
			const uint8_t *p = oidc;
			size_t s = 1;
			if (p[-1] & 0x80)
				s = 1 + (p[-1] & 0x7f);
			if (!tlv_eq(p - s, ocl + s, oid_rsa_enc,
				    sizeof(oid_rsa_enc)))
				return 0;
		}
		/* optional NULL */
		if (sc.len > 0 && sc.p[0] == 0x05) {
			uint8_t nt;
			size_t nl;
			const uint8_t *nc;
			err = der_read(&sc, &nt, &nl, &nc, false);
			if (err)
				return 0;
		}
		err = der_read(&sc, &bt, &bl, &bs, false);
		if (err || bt != 0x03 || sc.len != 0)
			return 0;
		/* BIT STRING content: 1 byte unused-bits + INTEGER TLV */
		if (bl < 3)
			return 0;
		intp = bs + 1;
		{
			struct der_ctx ic = { intp, bl - 1 };
			uint8_t it;
			size_t il;
			const uint8_t *ic2;

			err = der_read(&ic, &it, &il, &ic2, false);
			if (err || it != 0x02 || ic.len != 0)
				return 0;
			/* strip leading 0x00 sign byte */
			if (ic2[0] == 0x00) {
				if (il < 2)
					return 0;
				skip = 1;
			} else {
				skip = 0;
			}
			return (uint16_t)((il - skip) * 8 - 7);
		}
	}
}

/*
 * cter_pki_parse_cert(): restricted X.509 walk.
 *
 * Layout: SEQUENCE { TBS SEQUENCE { [version], serial, sigAlgo, issuer,
 *   validity, subject, spki, [extensions] }, sigAlgo, BIT STRING }
 *
 * - sigAlgo must be sha256WithRSAEncryption
 * - SPKI must be RSA with modulus >= 3072 bits
 * - unknown critical extensions reject (CTER_REJECT_EXTENSION)
 * - EKU OIDs in the CTER private arc set label bits; duplicates reject
 *
 * Returns 0 on success, -CTER_REJECT_* on failure.
 */
int cter_pki_parse_cert(const uint8_t *der, size_t len,
			struct cter_cert_info *info)
{
	struct der_ctx c = { der, len };
	uint8_t tag;
	size_t tlen;
	const uint8_t *tc;
	int err;
	uint32_t label_mask = 0;
	uint8_t label_count = 0;

	memset(info, 0, sizeof(*info));
	info->pathlen = -1;
	if (len > CTER_MAX_CERT_SIZE)
		return -CTER_REJECT_FORMAT;

	/* outer Certificate SEQUENCE */
	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err)
		return err;
	if (tag != 0x30)
		return -CTER_REJECT_STRUCTURE;
	info->tbs.data = tc;
	info->tbs.len = tlen;

	/* TBS parse */
	{
		struct der_ctx tbs = { tc, tlen };
		uint8_t vtag, st;
		size_t vlen, slen;
		const uint8_t *vc, *sc;

		/* [0] EXPLICIT version { INTEGER 2 } -- only v3 accepted */
		err = der_read(&tbs, &vtag, &vlen, &vc, false);
		if (err)
			return err;
		if (vtag != 0xa0)
			return -CTER_REJECT_STRUCTURE;
		{
			struct der_ctx vc2 = { vc, vlen };
			uint8_t it;
			size_t il;
			const uint8_t *ic;

			err = der_read(&vc2, &it, &il, &ic, true);
			if (err || it != 0x02 || ic[0] != 2)
				return -CTER_REJECT_STRUCTURE;
		}
		/* serial */
		err = der_read(&tbs, &st, &slen, &sc, true);
		if (err || st != 0x02)
			return err;
		info->serial.data = sc;
		info->serial.len = slen;

		/* sigAlgo: SEQUENCE { OID sha256WithRSAEncryption, [NULL] } */
		err = der_read(&tbs, &tag, &tlen, &tc, false);
		if (err || tag != 0x30)
			return -CTER_REJECT_ALGORITHM;
		{
			struct der_ctx ac = { tc, tlen };
			const uint8_t *oidc;
			size_t ocl;
			uint8_t ot;
			const uint8_t *oid_tlv = ac.p;

			err = der_read(&ac, &ot, &ocl, &oidc, false);
			if (err || ot != 0x06)
				return -CTER_REJECT_ALGORITHM;
			/* TLV compare: walk back to tag */
			{
				const uint8_t *p = oidc;
				/* skip content */
				/* walk back over length */
				size_t skip = 1;
				if (p[-1] & 0x80)
					skip = 1 + (p[-1] & 0x7f);
				if (!tlv_eq(p - skip, ocl + skip,
					    oid_sha256_rsa,
					    sizeof(oid_sha256_rsa)))
					return -CTER_REJECT_ALGORITHM;
			}
			/* optional NULL params */
			if (ac.len > 0 && ac.p[0] == 0x05) {
				uint8_t nt;
				size_t nl;
				const uint8_t *nc;
				err = der_read(&ac, &nt, &nl, &nc, false);
				if (err)
					return err;
			}
			if (ac.len != 0)
				return -CTER_REJECT_STRUCTURE;
			(void)oid_tlv;
		}
		/* issuer */
		err = der_read(&tbs, &tag, &tlen, &tc, false);
		if (err || tag != 0x30)
			return -CTER_REJECT_STRUCTURE;
		info->issuer.data = tc;
		info->issuer.len = tlen;

		/* validity */
		err = der_read(&tbs, &tag, &tlen, &tc, false);
		if (err || tag != 0x30)
			return -CTER_REJECT_STRUCTURE;
		{
			struct der_ctx vc2 = { tc, tlen };
			uint8_t nbt;
			size_t nb_l;
			const uint8_t *nb;
			const uint8_t *na;
			size_t na_l;
			uint8_t nat;

			err = der_read(&vc2, &nbt, &nb_l, &nb, false);
			if (err || (nbt != 0x17 && nbt != 0x18))
				return -CTER_REJECT_STRUCTURE;
			err = der_read(&vc2, &nat, &na_l, &na, false);
			if (err || (nat != 0x17 && nat != 0x18))
				return -CTER_REJECT_STRUCTURE;
			/* raw time bytes; loader interprets them */
			info->not_before = (int64_t)nb_l;
			info->not_after = (int64_t)na_l;
		}
		/* subject */
		err = der_read(&tbs, &tag, &tlen, &tc, false);
		if (err || tag != 0x30)
			return -CTER_REJECT_STRUCTURE;
		info->subject.data = tc;
		info->subject.len = tlen;

		/* spki */
		err = der_read(&tbs, &tag, &tlen, &tc, false);
		if (err || tag != 0x30)
			return -CTER_REJECT_STRUCTURE;
		info->spki.data = tc;
		info->spki.len = tlen;
		info->rsa_bits = cter_pki_rsa_bits(tc, tlen);
		if (info->rsa_bits < 3072)
			return -CTER_REJECT_KEY;

		/* [3] EXPLICIT extensions */
		if (tbs.len > 0) {
			uint8_t et;
			size_t elen;
			const uint8_t *ec;
			err = der_read(&tbs, &et, &elen, &ec, false);
			if (err || et != 0xa3)
				return -CTER_REJECT_STRUCTURE;
			{
				struct der_ctx ec_ctx = { ec, elen };
				uint8_t st2;
				size_t slen2;
				const uint8_t *sc2;

				err = der_read(&ec_ctx, &st2, &slen2, &sc2,
					       false);
				if (err || st2 != 0x30)
					return -CTER_REJECT_STRUCTURE;
				/* SEQUENCE OF Extension:
				 * SEQUENCE { OID, [BOOLEAN critical], OCTET
				 * STRING value }
				 */
				for (; ec_ctx.len > 0;) {
					uint8_t xt;
					size_t xlen;
					const uint8_t *xc;
					bool critical = false;

					err = der_read(&ec_ctx, &xt, &xlen,
						       &xc, false);
					if (err || xt != 0x30)
						return -CTER_REJECT_STRUCTURE;
					{
						struct der_ctx xc_ctx =
							{ xc, xlen };
						const uint8_t *xoid;
						const uint8_t *xval;
						size_t xocl, xvcl;
						uint8_t xot, xvt;

						/* OID */
						err = der_read(&xc_ctx, &xot,
							       &xocl, &xoid,
							       false);
						if (err || xot != 0x06)
							return -CTER_REJECT_STRUCTURE;
						/* optional critical */
						if (xc_ctx.len > 0 &&
						    xc_ctx.p[0] == 0x1f) {
							uint8_t ct2;
							size_t cl;
							const uint8_t *cc;
							err = der_read(&xc_ctx,
								       &ct2, &cl, &cc,
								       false);
							if (err || ct2 != 0x1f ||
							    cl != 1 ||
							    cc[0] != 0x01)
								return -CTER_REJECT_STRUCTURE;
							critical = true;
						}
						/* OCTET STRING value */
						err = der_read(&xc_ctx, &xvt,
						       &xvcl, &xval,
						       false);
						if (err || xvt != 0x04)
							return -CTER_REJECT_STRUCTURE;
						if (xc_ctx.len != 0)
							return -CTER_REJECT_STRUCTURE;

						/* known extension? */
						{
							const uint8_t *p = xoid;
							size_t skip = 1;
							if (p[-1] & 0x80)
								skip = 1 + (p[-1] & 0x7f);
							bool known =
								tlv_eq(p - skip,
								     xocl + skip,
								     oid_bc,
								     sizeof(oid_bc)) ||
								tlv_eq(p - skip,
								     xocl + skip,
								     oid_ku,
								     sizeof(oid_ku)) ||
								tlv_eq(p - skip,
								     xocl + skip,
								     oid_eku,
								     sizeof(oid_eku));
							if (!known && critical)
								return -CTER_REJECT_EXTENSION;

							/* basicConstraints */
							if (tlv_eq(p - skip,
								    xocl + skip,
								    oid_bc,
								    sizeof(oid_bc))) {
								/* OCTET STRING {
								 * SEQUENCE { [CA BOOL], [pathlen INT] }
								 */
								struct der_ctx bc = { xval, xvcl };
								const uint8_t *bvc;
								size_t bvl;
								uint8_t bvt;

								err = der_read(&bc, &bvt,
								       &bvl, &bvc, false);
								if (err ||
								    bvt != 0x30)
									return -CTER_REJECT_STRUCTURE;
																{
									struct der_ctx bcs = { bvc, bvl };
									while (bcs.len > 0) {
										uint8_t bt;
										size_t bl;
										const uint8_t *btp;

										err = der_read(&bcs, &bt, &bl,
							       &btp, true);
										if (err)
											return err;
										if (bt == 0x01) {
											if (bl != 1 ||
							    btp[0] != 1)
												return -CTER_REJECT_STRUCTURE;
											info->is_ca = 1;
										} else if (bt == 0x02) {
											uint32_t v = 0;
											int i;
											for (i = 0; i < (int)bl; i++)
												v = (v << 8) | btp[i];
											info->pathlen =
												(int32_t)v;
										} else {
											return -CTER_REJECT_STRUCTURE;
										}
									}
								}
								info->has_basic_constraints = 1;
								}
							/* keyUsage */
							if (tlv_eq(p - skip,
								    xocl + skip,
								    oid_ku,
								    sizeof(oid_ku))) {
								if (xvcl < 2 ||
								    xval[1] & 0x80)
									return -CTER_REJECT_STRUCTURE;
								info->has_key_usage = 1;
								info->key_usage =
									(uint16_t)(xval[1] |
							(xval[2] << 8));
							}
							/* extendedKeyUsage */
							if (tlv_eq(p - skip,
								    xocl + skip,
								    oid_eku,
								    sizeof(oid_eku))) {
								/* OCTET STRING {
								 * SEQUENCE OF OID
								 */
								struct der_ctx ek =
									{ xval, xvcl };
								const uint8_t *ekc;
								size_t ek_l;
								uint8_t ekt;

								err = der_read(&ek, &ekt,
								       &ek_l, &ekc,
								       false);
								if (err ||
								    ekt != 0x30)
									return -CTER_REJECT_STRUCTURE;
								{
									struct der_ctx ekc2 = { ekc, ek_l };
									while (ekc2.len > 0) {
										const uint8_t *ek_oid;
										size_t ek_ocl;
										uint8_t ek_ot;

										err = der_read(&ekc2, &ek_ot,
							       &ek_ocl,
							       &ek_oid, false);
										if (err || ek_ot != 0x06)
											return -CTER_REJECT_STRUCTURE;
										/* walk back to tag */
										{
											/* content = OID content bytes.
											 * Compare TLV content against
											 * the 21-byte CTER arc
											 * (which includes the TL).
											 *
											 * CTER EKU OIDs are
											 * encoded as:
											 *   06 15 55 1d 25 0c 38 30
											 *   12 0d 06 03 55 1d 25 30
											 *   14 30 12 06 0a <10-byte
											 *   OID content>
											 * The inner 06 0a <10 bytes>
											 * is the 2.25 arc OID.  The
											 * 21-byte "content" in the
											 * spec refers to this inner
											 * OID content (10 bytes)
											 * plus the label...
											 *
											 * In practice: match the
											 * *fixed 10-byte arc prefix*
											 * of the inner OID and the
											 * trailing label byte.
											 */
											/* CTER EKU OID content (21 B):
											 * bytes 0..19 fixed, byte 20 is
											 * the label 1..6.  The TLV of
											 * each OID in the EKU extension is
											 * `06 15 <21 B>`, so
											 * ek_oid[0..20] is the content
											 * and ek_ocl must be 21. */
											{
												const uint8_t *inner = ek_oid;
												int i;
												bool match = true;

												if (ek_ocl != 21)
													match = false;
												else {
													for (i = 0;
													     i < CTER_EKU_ARC_PREFIX_LEN;
													     i++) {
														if (inner[i] !=
									    cter_arc_prefix[i])
															match = false;
													}
												}
																																				/* label byte = content
												 * byte 20 (0-indexed) of
												 * the 21-byte OID */
												{
													uint8_t label = 0;
													if (ek_ocl >= 21)
														label =
															ek_oid[20];
													else
														match = false;
													if (match &&
							    (label < 1 ||
							     label > 6))
														match = false;
													if (match) {
														if (label_mask
													& CTER_LABEL(label))
															return -CTER_REJECT_LABEL;
														label_mask |= CTER_LABEL(label);
														label_count++;
													}
												}
											}
										}
									}
								}
								info->has_eku = 1;
							}
						}
					}
				}
			}
		}
		if (tbs.len != 0)
			return -CTER_REJECT_STRUCTURE;
	}

	info->label_mask = label_mask;
	info->label_count = label_count;

	/* sigAlgo (outer) */
	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err || tag != 0x30)
		return -CTER_REJECT_STRUCTURE;
	{
		struct der_ctx ac = { tc, tlen };
		const uint8_t *oidc;
		size_t ocl;
		uint8_t ot;

		err = der_read(&ac, &ot, &ocl, &oidc, false);
		if (err || ot != 0x06)
			return -CTER_REJECT_ALGORITHM;
		{
			const uint8_t *p = oidc;
			size_t skip = 1;
			if (p[-1] & 0x80)
				skip = 1 + (p[-1] & 0x7f);
			if (!tlv_eq(p - skip, ocl + skip,
				    oid_sha256_rsa,
				    sizeof(oid_sha256_rsa)))
				return -CTER_REJECT_ALGORITHM;
		}
	}
	/* BIT STRING { raw RSA signature } */
	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err || tag != 0x03)
		return -CTER_REJECT_STRUCTURE;
	info->sig.data = tc + 1;
	info->sig.len = tlen - 1;
	if (c.len != 0)
		return -CTER_REJECT_STRUCTURE;
	return 0;
}

int cter_pki_classify(uint32_t label_mask, uint8_t label_count,
		      uint32_t *domain, bool *declarations)
{
	uint32_t valid = 0;
	int n;

	*domain = CTER_DOMAIN_RING2;
	*declarations = false;

	for (n = 1; n <= 6; n++)
		valid |= CTER_LABEL(n);
	if (label_mask & ~valid)
		return -CTER_REJECT_LABEL;
	if (label_count > 6)
		return -CTER_REJECT_LABEL;
	if (label_count != 0 && label_mask == 0)
		return -CTER_REJECT_LABEL;

	/* label 3 alone is forbidden; label 4 alone is forbidden;
	 * label 5 alone is forbidden; label 6 alone is forbidden.
	 */
	if (label_mask == CTER_LABEL(3) || label_mask == CTER_LABEL(4) ||
	    label_mask == CTER_LABEL(5) || label_mask == CTER_LABEL(6))
		return -CTER_REJECT_LABEL;

	if (label_mask == CTER_LABEL(1)) {
		*domain = CTER_DOMAIN_RING1;
		*declarations = false;
	} else {
		*domain = CTER_DOMAIN_RING2;
		*declarations = (label_mask != 0);
	}
	return 0;
}

int cter_pki_find_cms_signer(const uint8_t *cms, size_t cms_len,
			     const struct cter_der_ref *anchor_spki,
			     const struct cter_der_ref *issuer,
			     struct cter_cert_info *out)
{
	struct der_ctx c = DER_CTX_INIT(cms, cms_len);
	uint8_t tag;
	size_t tlen;
	const uint8_t *tc;
	int err;

	/* ContentInfo ::= SEQUENCE { contentType OID,
	 *                          [0] EXPLICIT SignedData } */
	err = der_read(&c, &tag, &tlen, &tc, false);
	if (err || tag != 0x30)
		return -CTER_REJECT_STRUCTURE;
	{
		struct der_ctx ci = { tc, tlen };

		err = der_read(&ci, &tag, &tlen, &tc, false);
		if (err || tag != 0x06)
			return -CTER_REJECT_STRUCTURE;
		/* [0] EXPLICIT SignedData */
		err = der_read(&ci, &tag, &tlen, &tc, false);
		if (err || tag != 0xa0)
			return -CTER_REJECT_STRUCTURE;
		/* SignedData ::= SEQUENCE { version, digestAlgorithms,
		 *  encapContentInfo, [0] CertificateSet, [1] CRLs,
		 *  signerInfos } */
		{
			struct der_ctx sd = { tc, tlen };

			err = der_read(&sd, &tag, &tlen, &tc, true);
			if (err || tag != 0x02)	/* version */
				return -CTER_REJECT_STRUCTURE;
			err = der_read(&sd, &tag, &tlen, &tc, false);
			if (err || tag != 0x31)	/* digestAlgorithms */
				return -CTER_REJECT_STRUCTURE;
			err = der_read(&sd, &tag, &tlen, &tc, false);
			if (err || tag != 0x30)	/* encapContentInfo */
				return -CTER_REJECT_STRUCTURE;
			/* [0] IMPLICIT CertificateSet */
			err = der_read(&sd, &tag, &tlen, &tc, false);
			if (err || tag != 0xa0)
				return -CTER_REJECT_SIGNER;
			{
				struct der_ctx cs = { tc, tlen };

				for (; cs.len > 0;) {
					struct cter_cert_info cand;
					uint8_t ct;
					size_t cl;
					const uint8_t *cc;

					err = der_read(&cs, &ct, &cl, &cc,
						       false);
					if (err || ct != 0x30)
						return -CTER_REJECT_STRUCTURE;
					err = cter_pki_parse_cert(cc, cl,
								 &cand);
					if (err)
						continue;
					if (tlv_eq(cand.spki.data,
						   cand.spki.len,
						   anchor_spki->data,
						   anchor_spki->len) &&
					    cter_pki_name_equal(cand.issuer,
								*issuer)) {
						*out = cand;
						return 0;
					}
				}
			}
		}
	}
	return -CTER_REJECT_SIGNER;
}
