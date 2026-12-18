// SPDX-License-Identifier: GPL-2.0-only
/* Minimal, allocation-free DER and CTER EKU parsing for the load path. */
#include "cter_eku.h"

#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

#define DER_BOOLEAN		0x01
#define DER_INTEGER		0x02
#define DER_BIT_STRING		0x03
#define DER_OCTET_STRING	0x04
#define DER_NULL		0x05
#define DER_OID			0x06
#define DER_SEQUENCE		0x30

static const unsigned char cter_oid_prefix[20] = {
	0x69, 0x82, 0xd2, 0xbf, 0xb9, 0xbf, 0xb4, 0xa5, 0xc2, 0x87,
	0xb9, 0xa3, 0xc7, 0xba, 0xa1, 0xa5, 0xbb, 0x94, 0xfe, 0x60
};
static const unsigned char oid_sha256_rsa[] = {
	0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
};
static const unsigned char oid_rsa_encryption[] = {
	0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
};
static const unsigned char oid_basic_constraints[] = { 0x55, 0x1d, 0x13 };
static const unsigned char oid_key_usage[] = { 0x55, 0x1d, 0x0f };
static const unsigned char oid_eku[] = { 0x55, 0x1d, 0x25 };
static const unsigned char oid_skid[] = { 0x55, 0x1d, 0x0e };
static const unsigned char oid_akid[] = { 0x55, 0x1d, 0x23 };

struct der_tlv {
	const unsigned char *tlv;
	const unsigned char *value;
	size_t tlv_len;
	size_t len;
	unsigned char tag;
};

struct der_cursor {
	const unsigned char *p;
	const unsigned char *end;
};

static int der_read(struct der_cursor *cursor, struct der_tlv *tlv)
{
	const unsigned char *start = cursor->p;
	size_t remaining = (size_t)(cursor->end - cursor->p);
	size_t length;
	unsigned int n;
	unsigned char first;

	if (remaining < 2)
		return -1;
	first = *cursor->p++;
	if (!first || (first & 0x1f) == 0x1f)
		return -1;
	tlv->tag = first;
	first = *cursor->p++;
	if (!(first & 0x80)) {
		length = first;
	} else {
		n = first & 0x7f;
		if (!n || n > sizeof(size_t) ||
		    (size_t)(cursor->end - cursor->p) < n ||
		    *cursor->p == 0)
			return -1;
		length = 0;
		while (n--) {
			if (length > ((size_t)-1 >> 8))
				return -1;
			length = (length << 8) | *cursor->p++;
		}
		if (length < 128)
			return -1;
	}
	if (length > (size_t)(cursor->end - cursor->p))
		return -1;
	tlv->tlv = start;
	tlv->value = cursor->p;
	tlv->len = length;
	tlv->tlv_len = (size_t)(cursor->p - start) + length;
	cursor->p += length;
	return 0;
}

static int der_next(struct der_cursor *cursor, unsigned char tag,
		    struct der_tlv *tlv)
{
	if (der_read(cursor, tlv) || tlv->tag != tag)
		return -1;
	return 0;
}

static void der_ref(struct cter_der_ref *ref, const struct der_tlv *tlv)
{
	ref->data = tlv->tlv;
	ref->len = tlv->tlv_len;
}

static int der_integer_ok(const struct der_tlv *tlv)
{
	if (!tlv->len || (tlv->value[0] & 0x80))
		return 0;
	if (tlv->len > 1 && tlv->value[0] == 0 &&
	    !(tlv->value[1] & 0x80))
		return 0;
	return 1;
}

static int der_validate_children(const unsigned char *p, size_t len,
				 unsigned int depth)
{
	struct der_cursor cursor = { p, p + len };
	struct der_tlv tlv;

	if (depth > CTER_MAX_DER_DEPTH)
		return -1;
	while (cursor.p < cursor.end) {
		if (der_read(&cursor, &tlv))
			return -1;
		if (tlv.tag == DER_INTEGER && !der_integer_ok(&tlv))
			return -1;
		if ((tlv.tag & 0x20) &&
		    der_validate_children(tlv.value, tlv.len, depth + 1))
			return -1;
	}
	return cursor.p == cursor.end ? 0 : -1;
}

static int der_validate_document(const unsigned char *p, size_t len,
				 unsigned int depth)
{
	struct der_cursor cursor = { p, p + len };
	struct der_tlv tlv;

	if (der_read(&cursor, &tlv) || cursor.p != cursor.end)
		return -1;
	if (tlv.tag == DER_INTEGER && !der_integer_ok(&tlv))
		return -1;
	if (tlv.tag & 0x20)
		return der_validate_children(tlv.value, tlv.len, depth);
	return depth <= CTER_MAX_DER_DEPTH ? 0 : -1;
}

static int der_algorithm_is(const struct der_tlv *algorithm,
			    const unsigned char *oid, size_t oid_len)
{
	struct der_cursor cursor = { algorithm->value,
		algorithm->value + algorithm->len };
	struct der_tlv tlv;

	if (algorithm->tag != DER_SEQUENCE ||
	    der_next(&cursor, DER_OID, &tlv) ||
	    tlv.len != oid_len || memcmp(tlv.value, oid, oid_len))
		return 0;
	if (cursor.p < cursor.end) {
		if (der_next(&cursor, DER_NULL, &tlv) || tlv.len != 0)
			return 0;
	}
	return cursor.p == cursor.end;
}

static int der_boolean(const struct der_tlv *tlv, unsigned int *value)
{
	if (tlv->tag != DER_BOOLEAN || tlv->len != 1 ||
	    (tlv->value[0] != 0 && tlv->value[0] != 0xff))
		return -1;
	*value = tlv->value[0] != 0;
	return 0;
}

static int der_small_uint(const struct der_tlv *tlv, unsigned int *value)
{
	size_t i;

	if (tlv->tag != DER_INTEGER || !der_integer_ok(tlv) || !tlv->len)
		return -1;
	*value = 0;
	for (i = 0; i < tlv->len; i++) {
		if (*value > (~0U >> 8))
			return -1;
		*value = (*value << 8) | tlv->value[i];
	}
	return 0;
}

unsigned int cter_pki_rsa_bits(const unsigned char *der, size_t len)
{
	struct der_cursor outer = { der, der + len };
	struct der_cursor cursor;
	struct der_tlv sequence, modulus, exponent;
	const unsigned char *p;
	size_t bytes;
	unsigned int bits = 0;

	if (!der || der_next(&outer, DER_SEQUENCE, &sequence) ||
	    outer.p != outer.end)
		return 0;
	cursor.p = sequence.value;
	cursor.end = sequence.value + sequence.len;
	if (der_next(&cursor, DER_INTEGER, &modulus) ||
	    der_next(&cursor, DER_INTEGER, &exponent) ||
	    cursor.p != cursor.end || !der_integer_ok(&modulus) ||
	    !der_integer_ok(&exponent))
		return 0;
	p = modulus.value;
	bytes = modulus.len;
	while (bytes && *p == 0) {
		p++;
		bytes--;
	}
	if (!bytes)
		return 0;
	while (!(*p & (0x80U >> bits)))
		bits++;
	return (unsigned int)(bytes * 8) - bits;
}

static int parse_spki(const struct der_tlv *spki, struct cter_cert_info *info)
{
	struct der_cursor cursor = { spki->value, spki->value + spki->len };
	struct der_cursor key_cursor;
	struct der_tlv algorithm, key, public_key;

	if (der_next(&cursor, DER_SEQUENCE, &algorithm) ||
	    !der_algorithm_is(&algorithm, oid_rsa_encryption,
			      sizeof(oid_rsa_encryption)) ||
	    der_next(&cursor, DER_BIT_STRING, &key) || cursor.p != cursor.end ||
	    key.len < 2 || key.value[0] != 0)
		return CTER_REJECT_ALGORITHM;
	public_key.tlv = key.value + 1;
	info->rsa_bits = cter_pki_rsa_bits(public_key.tlv, key.len - 1);
	if (info->rsa_bits < 3072)
		return CTER_REJECT_ALGORITHM;
	key_cursor.p = key.value + 1;
	key_cursor.end = key.value + key.len;
	if (der_validate_document(key_cursor.p, key.len - 1, 4))
		return CTER_REJECT_STRUCTURE;
	return 0;
}

static int parse_basic_constraints(const unsigned char *der, size_t len,
				   struct cter_cert_info *info)
{
	struct der_cursor outer = { der, der + len };
	struct der_cursor cursor;
	struct der_tlv sequence, tlv;
	unsigned int value;

	if (der_next(&outer, DER_SEQUENCE, &sequence) || outer.p != outer.end)
		return CTER_REJECT_STRUCTURE;
	cursor.p = sequence.value;
	cursor.end = sequence.value + sequence.len;
	info->has_basic_constraints = 1;
	info->is_ca = 0;
	info->pathlen = -1;
	if (cursor.p < cursor.end && *cursor.p == DER_BOOLEAN) {
		if (der_read(&cursor, &tlv) || der_boolean(&tlv, &info->is_ca))
			return CTER_REJECT_STRUCTURE;
	}
	if (cursor.p < cursor.end) {
		if (der_next(&cursor, DER_INTEGER, &tlv) ||
		    der_small_uint(&tlv, &value) || value > 0x7fffffffU ||
		    !info->is_ca)
			return CTER_REJECT_STRUCTURE;
		info->pathlen = (int)value;
	}
	return cursor.p == cursor.end ? 0 : CTER_REJECT_STRUCTURE;
}

static int parse_key_usage(const unsigned char *der, size_t len,
			   struct cter_cert_info *info)
{
	struct der_cursor cursor = { der, der + len };
	struct der_tlv bits;
	unsigned char unused;

	if (der_next(&cursor, DER_BIT_STRING, &bits) || cursor.p != cursor.end ||
	    bits.len < 2)
		return CTER_REJECT_STRUCTURE;
	unused = bits.value[0];
	if (unused > 7 ||
	    (bits.value[bits.len - 1] & ((1U << unused) - 1)))
		return CTER_REJECT_STRUCTURE;
	info->has_key_usage = 1;
	info->digital_signature = !!(bits.value[1] & 0x80);
	info->key_cert_sign = bits.len > 2 ? !!(bits.value[1] & 0x04) : 0;
	return 0;
}

static int parse_eku(const unsigned char *der, size_t len,
		     struct cter_cert_info *info)
{
	struct der_cursor outer = { der, der + len };
	struct der_cursor cursor;
	struct der_tlv sequence, oid;
	unsigned int label;

	info->has_eku = 1;
	if (der_next(&outer, DER_SEQUENCE, &sequence) || outer.p != outer.end)
		return CTER_REJECT_STRUCTURE;
	cursor.p = sequence.value;
	cursor.end = sequence.value + sequence.len;
	while (cursor.p < cursor.end) {
		if (der_next(&cursor, DER_OID, &oid) || !oid.len)
			return CTER_REJECT_STRUCTURE;
		if (oid.len < sizeof(cter_oid_prefix) ||
		    memcmp(oid.value, cter_oid_prefix, sizeof(cter_oid_prefix)))
			continue;
		if (oid.len != sizeof(cter_oid_prefix) + 1 ||
		    oid.value[oid.len - 1] < 1 || oid.value[oid.len - 1] > 6)
			return CTER_REJECT_LABEL;
		label = oid.value[oid.len - 1];
		if (info->label_mask & CTER_LABEL(label))
			return CTER_REJECT_LABEL;
		info->label_mask |= CTER_LABEL(label);
		info->label_count++;
	}
	return 0;
}

static int oid_is(const struct der_tlv *oid, const unsigned char *expected,
		  size_t len)
{
	return oid->len == len && !memcmp(oid->value, expected, len);
}

static int parse_extension(const struct der_tlv *extension,
			   struct cter_cert_info *info)
{
	struct der_cursor cursor = { extension->value,
		extension->value + extension->len };
	struct der_tlv oid, critical, value;
	unsigned int is_critical = 0;
	unsigned int seen;

	if (der_next(&cursor, DER_OID, &oid))
		return CTER_REJECT_STRUCTURE;
	if (cursor.p < cursor.end && *cursor.p == DER_BOOLEAN) {
		if (der_read(&cursor, &critical) ||
		    der_boolean(&critical, &is_critical))
			return CTER_REJECT_STRUCTURE;
	}
	if (der_next(&cursor, DER_OCTET_STRING, &value) ||
	    cursor.p != cursor.end ||
	    der_validate_document(value.value, value.len, 6))
		return CTER_REJECT_STRUCTURE;

	seen = 0;
	if (oid_is(&oid, oid_basic_constraints, sizeof(oid_basic_constraints)))
		seen = 1;
	else if (oid_is(&oid, oid_key_usage, sizeof(oid_key_usage)))
		seen = 2;
	else if (oid_is(&oid, oid_eku, sizeof(oid_eku)))
		seen = 3;
	else if (oid_is(&oid, oid_skid, sizeof(oid_skid)) ||
		 oid_is(&oid, oid_akid, sizeof(oid_akid)))
		seen = 4;
	else if (is_critical)
		return CTER_REJECT_STRUCTURE;

	if ((seen == 1 && info->has_basic_constraints) ||
	    (seen == 2 && info->has_key_usage) || (seen == 3 && info->has_eku))
		return CTER_REJECT_STRUCTURE;
	if (seen == 1)
		return parse_basic_constraints(value.value, value.len, info);
	if (seen == 2)
		return parse_key_usage(value.value, value.len, info);
	if (seen == 3)
		return parse_eku(value.value, value.len, info);
	return 0;
}

static int parse_extensions(const struct der_tlv *wrapper,
			    struct cter_cert_info *info)
{
	struct der_cursor outer = { wrapper->value,
		wrapper->value + wrapper->len };
	struct der_cursor cursor;
	struct der_tlv sequence, extension;
	int rc;

	if (der_next(&outer, DER_SEQUENCE, &sequence) || outer.p != outer.end)
		return CTER_REJECT_STRUCTURE;
	cursor.p = sequence.value;
	cursor.end = sequence.value + sequence.len;
	while (cursor.p < cursor.end) {
		if (der_next(&cursor, DER_SEQUENCE, &extension))
			return CTER_REJECT_STRUCTURE;
		rc = parse_extension(&extension, info);
		if (rc)
			return rc;
	}
	return 0;
}

static int parse_tbs(const struct der_tlv *tbs, struct cter_cert_info *info)
{
	struct der_cursor cursor = { tbs->value, tbs->value + tbs->len };
	struct der_cursor validity_cursor;
	struct der_tlv tlv, signature, spki, validity;
	unsigned int version;
	int rc;

	if (cursor.p < cursor.end && *cursor.p == 0xa0) {
		struct der_cursor version_cursor;
		struct der_tlv value;

		if (der_read(&cursor, &tlv))
			return CTER_REJECT_STRUCTURE;
		version_cursor.p = tlv.value;
		version_cursor.end = tlv.value + tlv.len;
		if (der_next(&version_cursor, DER_INTEGER, &value) ||
		    version_cursor.p != version_cursor.end ||
		    der_small_uint(&value, &version) || version != 2)
			return CTER_REJECT_STRUCTURE;
	}
	if (der_next(&cursor, DER_INTEGER, &tlv) || !der_integer_ok(&tlv))
		return CTER_REJECT_STRUCTURE;
	der_ref(&info->serial, &tlv);
	if (der_next(&cursor, DER_SEQUENCE, &signature) ||
	    !der_algorithm_is(&signature, oid_sha256_rsa,
			      sizeof(oid_sha256_rsa)))
		return CTER_REJECT_ALGORITHM;
	if (der_next(&cursor, DER_SEQUENCE, &tlv))
		return CTER_REJECT_STRUCTURE;
	der_ref(&info->issuer, &tlv);
	if (der_next(&cursor, DER_SEQUENCE, &validity))
		return CTER_REJECT_STRUCTURE;
	validity_cursor.p = validity.value;
	validity_cursor.end = validity.value + validity.len;
	if (der_read(&validity_cursor, &tlv) ||
	    (tlv.tag != 0x17 && tlv.tag != 0x18))
		return CTER_REJECT_STRUCTURE;
	der_ref(&info->not_before, &tlv);
	if (der_read(&validity_cursor, &tlv) ||
	    (tlv.tag != 0x17 && tlv.tag != 0x18) ||
	    validity_cursor.p != validity_cursor.end)
		return CTER_REJECT_STRUCTURE;
	der_ref(&info->not_after, &tlv);
	if (der_next(&cursor, DER_SEQUENCE, &tlv))
		return CTER_REJECT_STRUCTURE;
	der_ref(&info->subject, &tlv);
	if (der_next(&cursor, DER_SEQUENCE, &spki))
		return CTER_REJECT_STRUCTURE;
	der_ref(&info->spki, &spki);
	rc = parse_spki(&spki, info);
	if (rc)
		return rc;
	while (cursor.p < cursor.end) {
		if (der_read(&cursor, &tlv))
			return CTER_REJECT_STRUCTURE;
		if (tlv.tag == 0xa3)
			return parse_extensions(&tlv, info);
		if (tlv.tag != 0x81 && tlv.tag != 0x82)
			return CTER_REJECT_STRUCTURE;
	}
	return 0;
}

size_t cter_pki_certificate_size(const unsigned char *der, size_t len)
{
	struct der_cursor cursor = { der, der + len };
	struct der_tlv tlv;

	if (!der || der_read(&cursor, &tlv) || tlv.tag != DER_SEQUENCE)
		return 0;
	return tlv.tlv_len;
}

int cter_pki_signed_attrs_canonical(const unsigned char *der, size_t len)
{
	struct der_cursor outer = { der, der + len };
	struct der_cursor cursor;
	struct der_tlv set, current, previous;
	size_t common;
	int cmp;

	if (!der || der_read(&outer, &set) || outer.p != outer.end ||
	    set.tag != 0xa0 || der_validate_children(set.value, set.len, 1))
		return 0;
	cursor.p = set.value;
	cursor.end = set.value + set.len;
	previous.tlv = NULL;
	previous.tlv_len = 0;
	while (cursor.p < cursor.end) {
		if (der_read(&cursor, &current))
			return 0;
		if (previous.tlv) {
			common = previous.tlv_len < current.tlv_len ?
				previous.tlv_len : current.tlv_len;
			cmp = memcmp(previous.tlv, current.tlv, common);
			if (cmp > 0 || (cmp == 0 && previous.tlv_len > current.tlv_len))
				return 0;
		}
		previous = current;
	}
	return 1;
}

#define CTER_MAX_NAME_ATTRS 16

struct cter_name_attr {
	struct cter_der_ref oid;
	struct cter_der_ref value;
	unsigned char tag;
};

struct cter_char_cursor {
	const unsigned char *p;
	const unsigned char *end;
	unsigned char tag;
};

static int cter_next_char(struct cter_char_cursor *cursor, unsigned int *cp)
{
	unsigned int value, extra, minimum, i;
	size_t remaining = (size_t)(cursor->end - cursor->p);
	unsigned char first;

	if (!remaining)
		return 0;
	first = *cursor->p;
	switch (cursor->tag) {
	case 0x13: /* PrintableString */
	case 0x14: /* TeletexString: only the ASCII subset is normalised. */
	case 0x16: /* IA5String */
		if (first >= 0x80)
			return -1;
		*cp = first;
		cursor->p++;
		return 1;
	case 0x1e: /* BMPString */
		if (remaining < 2)
			return -1;
		value = (first << 8) | cursor->p[1];
		cursor->p += 2;
		if (value >= 0xd800 && value <= 0xdbff) {
			if ((size_t)(cursor->end - cursor->p) < 2 ||
			    cursor->p[0] < 0xdc || cursor->p[0] > 0xdf)
				return -1;
			*cp = 0x10000 + ((value - 0xd800) << 10) +
				(((cursor->p[0] << 8) | cursor->p[1]) - 0xdc00);
			cursor->p += 2;
			return 1;
		}
		if (value >= 0xdc00 && value <= 0xdfff)
			return -1;
		*cp = value;
		return 1;
	case 0x1c: /* UniversalString */
		if (remaining < 4)
			return -1;
		value = ((unsigned int)cursor->p[0] << 24) |
			((unsigned int)cursor->p[1] << 16) |
			((unsigned int)cursor->p[2] << 8) | cursor->p[3];
		if (value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
			return -1;
		*cp = value;
		cursor->p += 4;
		return 1;
	case 0x0c: /* UTF8String */
		break;
	default:
		return -1;
	}

	if (first < 0x80) {
		*cp = first;
		cursor->p++;
		return 1;
	}
	if (first >= 0xc2 && first <= 0xdf) {
		extra = 1;
		minimum = 0x80;
		value = first & 0x1f;
	} else if (first >= 0xe0 && first <= 0xef) {
		extra = 2;
		minimum = 0x800;
		value = first & 0x0f;
	} else if (first >= 0xf0 && first <= 0xf4) {
		extra = 3;
		minimum = 0x10000;
		value = first & 0x07;
	} else {
		return -1;
	}
	if (remaining <= extra)
		return -1;
	cursor->p++;
	for (i = 0; i < extra; i++) {
		first = *cursor->p++;
		if ((first & 0xc0) != 0x80)
			return -1;
		value = (value << 6) | (first & 0x3f);
	}
	if (value < minimum || value > 0x10ffff ||
	    (value >= 0xd800 && value <= 0xdfff))
		return -1;
	*cp = value;
	return 1;
}

static int cter_name_value_equal(const struct cter_name_attr *a,
				 const struct cter_name_attr *b)
{
	struct cter_char_cursor ca = { a->value.data,
		a->value.data + a->value.len, a->tag };
	struct cter_char_cursor cb = { b->value.data,
		b->value.data + b->value.len, b->tag };
	unsigned int cpa, cpb;
	int ra, rb;

	if (a->tag == b->tag)
		return a->value.len == b->value.len &&
			!memcmp(a->value.data, b->value.data, a->value.len);
	for (;;) {
		ra = cter_next_char(&ca, &cpa);
		rb = cter_next_char(&cb, &cpb);
		if (ra < 0 || rb < 0 || ra != rb)
			return 0;
		if (!ra)
			return 1;
		if (cpa != cpb)
			return 0;
	}
}

static int cter_parse_name(const struct cter_der_ref *name,
			   struct cter_name_attr *attrs, unsigned int *count)
{
	struct der_cursor outer = { name->data, name->data + name->len };
	struct der_cursor rdns, set, attr;
	struct der_tlv sequence, rdn, attribute, oid, value;
	unsigned int n = 0;

	if (der_next(&outer, DER_SEQUENCE, &sequence) || outer.p != outer.end)
		return -1;
	rdns.p = sequence.value;
	rdns.end = sequence.value + sequence.len;
	while (rdns.p < rdns.end) {
		if (der_next(&rdns, 0x31, &rdn))
			return -1;
		set.p = rdn.value;
		set.end = rdn.value + rdn.len;
		while (set.p < set.end) {
			if (n == CTER_MAX_NAME_ATTRS ||
			    der_next(&set, DER_SEQUENCE, &attribute))
				return -1;
			attr.p = attribute.value;
			attr.end = attribute.value + attribute.len;
			if (der_next(&attr, DER_OID, &oid) || !oid.len ||
			    der_read(&attr, &value) || attr.p != attr.end)
				return -1;
			attrs[n].oid.data = oid.value;
			attrs[n].oid.len = oid.len;
			attrs[n].value.data = value.value;
			attrs[n].value.len = value.len;
			attrs[n].tag = value.tag;
			n++;
		}
	}
	*count = n;
	return 0;
}

int cter_pki_name_equal(const struct cter_der_ref *a,
			const struct cter_der_ref *b)
{
	struct cter_name_attr aa[CTER_MAX_NAME_ATTRS];
	struct cter_name_attr ba[CTER_MAX_NAME_ATTRS];
	unsigned int acount, bcount, i, j;
	unsigned int matched = 0;

	if (a->len == b->len && !memcmp(a->data, b->data, a->len))
		return 1;
	if (cter_parse_name(a, aa, &acount) ||
	    cter_parse_name(b, ba, &bcount) || acount != bcount)
		return 0;
	for (i = 0; i < acount; i++) {
		for (j = 0; j < bcount; j++) {
			if (matched & (1U << j))
				continue;
			if (aa[i].oid.len != ba[j].oid.len ||
			    memcmp(aa[i].oid.data, ba[j].oid.data, aa[i].oid.len))
				continue;
			if (!cter_name_value_equal(&aa[i], &ba[j]))
				continue;
			matched |= 1U << j;
			break;
		}
		if (j == bcount)
			return 0;
	}
	return 1;
}

int cter_pki_classify(unsigned int mask, unsigned int count,
		      struct cter_pki_decision *decision)
{
	if (!decision)
		return CTER_REJECT_STRUCTURE;
	decision->domain = CTER_DOMAIN_RING2;
	decision->declarations = 0;
	if (count >= 3 || (mask & (CTER_LABEL(3) | CTER_LABEL(4))) ==
	    (CTER_LABEL(3) | CTER_LABEL(4)))
		return CTER_REJECT_LABEL;
	if (mask & CTER_LABEL(3))
		decision->domain = CTER_DOMAIN_RING1;
	if (mask & (CTER_LABEL(2) | CTER_LABEL(3) | CTER_LABEL(4)))
		decision->declarations = 1;
	return 0;
}

int cter_pki_parse_cert(const unsigned char *der, size_t len,
			struct cter_cert_info *info)
{
	struct der_cursor outer = { der, der + len };
	struct der_cursor certificate;
	struct der_tlv document, tbs, algorithm, signature;
	struct cter_pki_decision decision;
	int rc;

	if (!info)
		return CTER_REJECT_STRUCTURE;
	memset(info, 0, sizeof(*info));
	info->pathlen = -1;
	if (!der || !len || len > CTER_MAX_CERT_SIZE)
		return CTER_REJECT_STRUCTURE;
	if (der_validate_document(der, len, 1) ||
	    der_next(&outer, DER_SEQUENCE, &document) ||
	    outer.p != outer.end)
		return CTER_REJECT_STRUCTURE;
	certificate.p = document.value;
	certificate.end = document.value + document.len;
	if (der_next(&certificate, DER_SEQUENCE, &tbs))
		return CTER_REJECT_STRUCTURE;
	der_ref(&info->tbs, &tbs);
	rc = parse_tbs(&tbs, info);
	if (rc)
		return rc;
	if (der_next(&certificate, DER_SEQUENCE, &algorithm) ||
	    !der_algorithm_is(&algorithm, oid_sha256_rsa,
			      sizeof(oid_sha256_rsa)))
		return CTER_REJECT_ALGORITHM;
	if (der_next(&certificate, DER_BIT_STRING, &signature) ||
	    certificate.p != certificate.end || signature.len < 2 ||
	    signature.value[0] != 0)
		return CTER_REJECT_STRUCTURE;
	info->signature.data = signature.value + 1;
	info->signature.len = signature.len - 1;
	return cter_pki_classify(info->label_mask, info->label_count, &decision);
}
