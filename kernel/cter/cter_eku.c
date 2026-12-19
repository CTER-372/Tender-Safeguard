// SPDX-License-Identifier: GPL-2.0-only
/*
 * CTER-PKI-LOADER-001 restricted X.509 inspection.
 *
 * A deliberately small DER walker: it extracts exactly the fields the loader
 * needs (validity, names, RSA key length, basicConstraints, keyUsage, the
 * private EKU labels, signedAttrs ordering) and rejects everything that does
 * not conform to DER.  No dynamic allocation, no crypto.
 *
 * Compiled both into the kernel and on the build host for the regression
 * tests.
 */
#include "cter_eku.h"

/* 1.2.840.113549.1.1.11 sha256WithRSAEncryption */
static const unsigned char oid_sha256_with_rsa[] = {
	0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
};
/* 1.2.840.113549.1.1.1 rsaEncryption */
static const unsigned char oid_rsa_encryption[] = {
	0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
};
/* basicConstraints 2.5.29.19, keyUsage 2.5.29.15, extKeyUsage 2.5.29.37 */
static const unsigned char oid_basic_constraints[] = { 0x55, 0x1d, 0x13 };
static const unsigned char oid_key_usage[] = { 0x55, 0x1d, 0x0f };
static const unsigned char oid_ext_key_usage[] = { 0x55, 0x1d, 0x25 };
/* subjectKeyIdentifier 2.5.29.14, authorityKeyIdentifier 2.5.29.35 */
static const unsigned char oid_skid[] = { 0x55, 0x1d, 0x0e };
static const unsigned char oid_akid[] = { 0x55, 0x1d, 0x23 };

/*
 * Private EKU arc content, first 20 bytes.  The arc is
 * 2.25.224968978279401677147721240358714425184 whose DER content is exactly
 * these bytes (0x69 = 40*2+25); a label OID appends one byte in [1, 6].
 */
static const unsigned char cter_oid_prefix[CTER_EKU_OID_CONTENT_LEN - 1] = {
	0x69, 0x82, 0xd2, 0xbf, 0xb9, 0xbf, 0xb4, 0xa5, 0xc2, 0x87,
	0xb9, 0xa3, 0xc7, 0xba, 0xa1, 0xa5, 0xbb, 0x94, 0xfe, 0x60,
};

/* DER node cursor. */
struct cter_der_node {
	unsigned char tag;
	size_t hdr;		/* tag + length bytes */
	size_t len;		/* content length */
	const unsigned char *value;
};

static int der_read(const unsigned char *p, size_t n, struct cter_der_node *out)
{
	size_t hdr;
	unsigned long len;
	int nb;

	if (n < 2)
		return -1;
	if (p[1] < 0x80) {
		len = p[1];
		hdr = 2;
	} else {
		nb = p[1] & 0x7f;
		if (nb == 0 || nb > 4 || (size_t)nb + 2 > n)
			return -1;
		len = 0;
		for (int i = 0; i < nb; i++)
			len = (len << 8) | p[2 + i];
		/* long form must not be used for values < 128, nor have a
		 * redundant leading zero octet. */
		if (len < 128 || p[2] == 0)
			return -1;
		hdr = 2 + nb;
	}
	if (len > (unsigned long)(n - hdr))
		return -1;
	out->tag = p[0];
	out->hdr = hdr;
	out->len = len;
	out->value = p + hdr;
	return 0;
}

/*
 * Depth-limited structural walk.  The certificate itself counts as depth 1;
 * each constructed level adds 1.  A depth greater than max_depth is a
 * violation (nested 9 levels with max_depth 8 are rejected).
 */
static int der_validate_children(const unsigned char *p, size_t n, int depth,
				 int max_depth)
{
	const unsigned char *end = p + n;

	while (p < end) {
		struct cter_der_node node;

		if (depth > max_depth)
			return -1;
		if (der_read(p, (size_t)(end - p), &node) != 0)
			return -1;
		if (node.tag & 0x20) {	/* constructed */
			if (node.len &&
			    der_validate_children(node.value, node.len,
						  depth + 1, max_depth) != 0)
				return -1;
		}
		p += node.hdr + node.len;
	}
	return (p == end) ? 0 : -1;
}

/* DER INTEGER sanity: must be non-negative with no redundant leading zero. */
static int der_integer_ok(const unsigned char *v, size_t len)
{
	if (len == 0)
		return -1;
	if (v[0] & 0x80)
		return -1;	/* negative */
	if (v[0] == 0x00) {
		if (len == 1)
			return 0;	/* zero */
		if (!(v[1] & 0x80))
			return -1;	/* redundant leading zero */
	}
	return 0;
}

static int der_oid_is(const unsigned char *v, size_t len,
		      const unsigned char *oid, size_t oid_len)
{
	return len == oid_len && memcmp(v, oid, oid_len) == 0;
}

static int der_algorithm_is(const unsigned char *v, size_t len,
			    const unsigned char *oid, size_t oid_len)
{
	struct cter_der_node alg, p;

	/* AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, ... } */
	if (der_read(v, len, &alg) != 0 || alg.tag != 0x30)
		return 0;
	if (der_read(alg.value, alg.len, &p) != 0 || p.tag != 0x06)
		return 0;
	return der_oid_is(p.value, p.len, oid, oid_len);
}

/*
 * RSA public key inside an SPKI BIT STRING:
 * RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
 * Returns the modulus length in bits, 0 on any violation.
 */
static unsigned int der_rsa_bits(const unsigned char *v, size_t len)
{
	struct cter_der_node bs, seq, mod;
	unsigned int bits = 0;
	unsigned char b;

	if (der_read(v, len, &bs) != 0 || bs.tag != 0x03)
		return 0;
	if (bs.len < 1 || bs.value[0] != 0)	/* unused bits must be 0 */
		return 0;
	if (der_read(bs.value + 1, bs.len - 1, &seq) != 0 || seq.tag != 0x30)
		return 0;
	if (der_read(seq.value, seq.len, &mod) != 0 || mod.tag != 0x02)
		return 0;
	if (der_integer_ok(mod.value, mod.len) != 0)
		return 0;
	if (mod.len == 0)
		return 0;
	if (mod.value[0] == 0x00) {
		if (mod.len < 2)
			return 0;
		mod.value++;
		mod.len--;
	}
	bits = (unsigned int)(mod.len - 1) * 8;
	b = mod.value[0];
	while (b) {
		bits++;
		b >>= 1;
	}
	return bits;
}

static void parse_basic_constraints(const unsigned char *v, size_t len,
				    struct cter_cert_info *info)
{
	struct cter_der_node seq, child;

	info->has_basic_constraints = 1;
	if (der_read(v, len, &seq) != 0 || seq.tag != 0x30)
		return;
	/* BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
	 *                              pathLenConstraint INTEGER OPTIONAL } */
	if (der_read(seq.value, seq.len, &child) != 0)
		return;
	if (child.tag == 0x01) {	/* cA */
		if (child.len == 1 && child.value[0] == 0xff)
			info->is_ca = 1;
		if (child.len == 1 &&
		    (child.value[0] == 0x00 || child.value[0] == 0xff))
			info->has_basic_constraints = 2; /* well-formed */
		/* advance to optional pathLenConstraint */
		{
			size_t off = child.hdr + child.len;
			if (off < seq.len &&
			    der_read(seq.value + off, seq.len - off,
				     &child) == 0 && child.tag == 0x02) {
				info->has_pathlen = 1;
				if (der_integer_ok(child.value, child.len) == 0) {
					long p = 0;
					for (size_t i = 0; i < child.len; i++)
						p = (p << 8) | child.value[i];
					info->pathlen = p;
				}
			}
		}
		return;
	}
	if (child.tag == 0x02) {	/* pathLenConstraint without cA */
		info->has_pathlen = 1;
		if (der_integer_ok(child.value, child.len) == 0) {
			long p = 0;
			for (size_t i = 0; i < child.len; i++)
				p = (p << 8) | child.value[i];
			info->pathlen = p;
		}
	}
}

static void parse_key_usage(const unsigned char *v, size_t len,
			    struct cter_cert_info *info)
{
	struct cter_der_node bs;

	info->has_key_usage = 1;
	if (der_read(v, len, &bs) != 0 || bs.tag != 0x03)
		return;
	if (bs.len < 1)
		return;
	if (bs.value[0] != 0)		/* unused bits must be zero */
		return;
	/* bit 0 = digitalSignature, bit 5 = keyCertSign (both in byte 0) */
	if (bs.len > 1) {
		unsigned char byte = bs.value[1];

		if (byte & 0x80)
			info->digital_signature = 1;
		if (byte & 0x04)
			info->key_cert_sign = 1;
	}
}

/*
 * ExtKeyUsageSyntax ::= SEQUENCE OF KeyPurposeId, KeyPurposeId ::= OBJECT
 * IDENTIFIER.  Label OIDs are the private arc plus one byte in [1, 6] and are
 * compared byte-wise; any private-arc OID that is not an exact 21-byte label
 * is a label violation.
 */
static int parse_eku(const unsigned char *v, size_t len,
		     struct cter_cert_info *info)
{
	struct cter_der_node seq, oid;
	const unsigned char *p = v;
	const unsigned char *end = v + len;

	info->has_eku = 1;
	if (der_read(p, len, &seq) != 0 || seq.tag != 0x30)
		return CTER_REJECT_STRUCTURE;
	p = seq.value;
	end = seq.value + seq.len;
	while (p < end) {
		if (der_read(p, (size_t)(end - p), &oid) != 0)
			return CTER_REJECT_STRUCTURE;
		if (oid.tag != 0x06)
			return CTER_REJECT_STRUCTURE;
		if (oid.len >= CTER_EKU_OID_CONTENT_LEN - 1 &&
		    memcmp(oid.value, cter_oid_prefix,
			   CTER_EKU_OID_CONTENT_LEN - 1) == 0) {
			if (oid.len == CTER_EKU_OID_CONTENT_LEN) {
				unsigned char label = oid.value[oid.len - 1];
				if (label < 1 || label > 6)
					return CTER_REJECT_LABEL;
				if (info->label_mask & CTER_LABEL(label))
					return CTER_REJECT_LABEL; /* duplicate */
				info->label_mask |= CTER_LABEL(label);
				info->label_count++;
			} else {
				/* private arc with the wrong content length */
				return CTER_REJECT_LABEL;
			}
		}
		p += oid.hdr + oid.len;
	}
	return (p == end) ? 0 : CTER_REJECT_STRUCTURE;
}

static int parse_extension(const unsigned char *oid, size_t oid_len,
			   unsigned char critical,
			   const unsigned char *value, size_t value_len,
			   struct cter_cert_info *info)
{
	struct cter_der_node oct;

	/* The extnValue is an OCTET STRING whose content is a DER structure
	 * (or a value like the keyUsage bits); validate nested depth 6. */
	if (der_read(value, value_len, &oct) != 0 || oct.tag != 0x04)
		return CTER_REJECT_STRUCTURE;
	if (oct.len &&
	    der_validate_children(oct.value, oct.len, 6,
				  CTER_MAX_DER_DEPTH) != 0)
		return CTER_REJECT_STRUCTURE;

	if (der_oid_is(oid, oid_len, oid_basic_constraints, 3)) {
		parse_basic_constraints(oct.value, oct.len, info);
		return 0;
	}
	if (der_oid_is(oid, oid_len, oid_key_usage, 3)) {
		parse_key_usage(oct.value, oct.len, info);
		return 0;
	}
	if (der_oid_is(oid, oid_len, oid_ext_key_usage, 3))
		return parse_eku(oct.value, oct.len, info);
	if (der_oid_is(oid, oid_len, oid_skid, 3)) {
		info->has_skid = 1;
		return 0;
	}
	if (der_oid_is(oid, oid_len, oid_akid, 3)) {
		info->has_akid = 1;
		return 0;
	}
	/* Unknown extension: only tolerated when non-critical. */
	return critical ? CTER_REJECT_EXTENSION : 0;
}

static int parse_extensions(const unsigned char *v, size_t len,
			    struct cter_cert_info *info)
{
	struct cter_der_node seq, ext;
	const unsigned char *p, *end;
	int rc;

	if (der_read(v, len, &seq) != 0 || seq.tag != 0x30)
		return CTER_REJECT_STRUCTURE;
	p = seq.value;
	end = seq.value + seq.len;
	while (p < end) {
		struct cter_der_node oid;
		struct cter_der_node crit;
		struct cter_der_node val;
		size_t off;

		if (der_read(p, (size_t)(end - p), &ext) != 0 || ext.tag != 0x30)
			return CTER_REJECT_STRUCTURE;
		/* Extension ::= SEQUENCE { extnID OID,
		 *                          critical BOOLEAN DEFAULT FALSE,
		 *                          extnValue OCTET STRING } */
		if (der_read(ext.value, ext.len, &oid) != 0 || oid.tag != 0x06)
			return CTER_REJECT_STRUCTURE;
		off = oid.hdr + oid.len;
		unsigned char critical = 0;
		if (off < ext.len) {
			if (der_read(ext.value + off, ext.len - off, &crit) != 0)
				return CTER_REJECT_STRUCTURE;
			if (crit.tag == 0x01) {
				if (crit.len != 1 ||
				    (crit.value[0] != 0x00 &&
				     crit.value[0] != 0xff))
					return CTER_REJECT_STRUCTURE;
				critical = crit.value[0];
				off += crit.hdr + crit.len;
			}
			if (off < ext.len) {
				if (der_read(ext.value + off, ext.len - off,
					     &val) != 0 || val.tag != 0x04)
					return CTER_REJECT_STRUCTURE;
			} else {
				return CTER_REJECT_STRUCTURE;
			}
		} else {
			return CTER_REJECT_STRUCTURE;
		}
		rc = parse_extension(oid.value, oid.len, critical,
				     val.value, val.len, info);
		if (rc)
			return rc;
		p += ext.hdr + ext.len;
	}
	return (p == end) ? 0 : CTER_REJECT_STRUCTURE;
}

/* Validity ::= SEQUENCE { notBefore Time, notAfter Time } */
static int parse_validity(const unsigned char *v, size_t len,
			  struct cter_cert_info *info)
{
	struct cter_der_node seq, t1, t2;

	if (der_read(v, len, &seq) != 0 || seq.tag != 0x30)
		return CTER_REJECT_STRUCTURE;
	if (der_read(seq.value, seq.len, &t1) != 0)
		return CTER_REJECT_STRUCTURE;
	if ((t1.tag != 0x17 && t1.tag != 0x18) || t1.len == 0)
		return CTER_REJECT_STRUCTURE;
	info->not_before.data = t1.value;
	info->not_before.len = t1.len;
	{
		size_t off = t1.hdr + t1.len;
		if (der_read(seq.value + off, seq.len - off, &t2) != 0)
			return CTER_REJECT_STRUCTURE;
	}
	if ((t2.tag != 0x17 && t2.tag != 0x18) || t2.len == 0)
		return CTER_REJECT_STRUCTURE;
	info->not_after.data = t2.value;
	info->not_after.len = t2.len;
	return 0;
}

/* Name ::= CHOICE { rdnSequence RDNSequence } */
static int parse_name(const unsigned char *v, size_t len,
		      struct cter_der_ref *out)
{
	struct cter_der_node seq;

	if (der_read(v, len, &seq) != 0 || seq.tag != 0x30)
		return CTER_REJECT_STRUCTURE;
	out->data = seq.value;
	out->len = seq.len;
	return 0;
}

static int parse_tbs(const unsigned char *v, size_t len,
		     struct cter_cert_info *info)
{
	struct cter_der_node seq;
	const unsigned char *p, *end;

	if (der_read(v, len, &seq) != 0 || seq.tag != 0x30)
		return CTER_REJECT_STRUCTURE;
	p = seq.value;
	end = seq.value + seq.len;
	/* [0] EXPLICIT version (optional) */
	if (p < end && *p == 0xa0) {
		struct cter_der_node ver;
		if (der_read(p, (size_t)(end - p), &ver) != 0)
			return CTER_REJECT_STRUCTURE;
		p += ver.hdr + ver.len;
	}
	/* serialNumber INTEGER */
	{
		struct cter_der_node ser;
		if (der_read(p, (size_t)(end - p), &ser) != 0 ||
		    ser.tag != 0x02)
			return CTER_REJECT_STRUCTURE;
		if (der_integer_ok(ser.value, ser.len) != 0)
			return CTER_REJECT_STRUCTURE;
		info->serial.data = ser.value;
		info->serial.len = ser.len;
		p += ser.hdr + ser.len;
	}
	/* signature AlgorithmIdentifier (must be sha256WithRSAEncryption) */
	{
		struct cter_der_node sig;
		if (der_read(p, (size_t)(end - p), &sig) != 0)
			return CTER_REJECT_STRUCTURE;
		if (!der_algorithm_is(sig.value, sig.len, oid_sha256_with_rsa,
				      sizeof(oid_sha256_with_rsa)))
			return CTER_REJECT_ALGORITHM;
		p += sig.hdr + sig.len;
	}
	/* issuer Name */
	if (parse_name(p, (size_t)(end - p), &info->issuer) != 0)
		return CTER_REJECT_STRUCTURE;
	{
		struct cter_der_node nm;
		if (der_read(p, (size_t)(end - p), &nm) != 0)
			return CTER_REJECT_STRUCTURE;
		p += nm.hdr + nm.len;
	}
	/* validity */
	if (parse_validity(p, (size_t)(end - p), info) != 0)
		return CTER_REJECT_STRUCTURE;
	{
		struct cter_der_node val;
		if (der_read(p, (size_t)(end - p), &val) != 0)
			return CTER_REJECT_STRUCTURE;
		p += val.hdr + val.len;
	}
	/* subject Name */
	if (parse_name(p, (size_t)(end - p), &info->subject) != 0)
		return CTER_REJECT_STRUCTURE;
	{
		struct cter_der_node nm;
		if (der_read(p, (size_t)(end - p), &nm) != 0)
			return CTER_REJECT_STRUCTURE;
		p += nm.hdr + nm.len;
	}
	/* subjectPublicKeyInfo */
	{
		struct cter_der_node spki;
		if (der_read(p, (size_t)(end - p), &spki) != 0 ||
		    spki.tag != 0x30)
			return CTER_REJECT_STRUCTURE;
		info->spki.data = spki.value;
		info->spki.len = spki.len;
		p += spki.hdr + spki.len;
		/* SPKI algorithm must be rsaEncryption */
		{
			struct cter_der_node alg;
			if (der_read(spki.value, spki.len, &alg) != 0)
				return CTER_REJECT_STRUCTURE;
			if (!der_algorithm_is(alg.value, alg.len,
					      oid_rsa_encryption,
					      sizeof(oid_rsa_encryption)))
				return CTER_REJECT_ALGORITHM;
		}
	}
	/* [1] / [2] unique ids (ignored), [3] extensions */
	while (p < end) {
		struct cter_der_node extra;
		if (der_read(p, (size_t)(end - p), &extra) != 0)
			return CTER_REJECT_STRUCTURE;
		if (extra.tag == 0xa3) {
			int rc = parse_extensions(extra.value, extra.len, info);
			if (rc)
				return rc;
		}
		p += extra.hdr + extra.len;
	}
	info->tbs.data = v;
	info->tbs.len = len;
	return 0;
}

int cter_pki_parse_cert(const unsigned char *der, size_t len,
			struct cter_cert_info *info)
{
	struct cter_der_node cert, tbs, sigalg, sigval;
	int rc;

	if (!der || !info || len == 0 || len > CTER_MAX_CERT_SIZE)
		return CTER_REJECT_STRUCTURE;
	if (der_validate_children(der, len, 1, CTER_MAX_DER_DEPTH) != 0)
		return CTER_REJECT_STRUCTURE;

	memset(info, 0, sizeof(*info));
	info->pathlen = -1;

	if (der_read(der, len, &cert) != 0 || cert.tag != 0x30)
		return CTER_REJECT_STRUCTURE;
	/* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
	 *                            signatureValue BIT STRING } */
	if (der_read(cert.value, cert.len, &tbs) != 0 || tbs.tag != 0x30)
		return CTER_REJECT_STRUCTURE;
	{
		size_t off = tbs.hdr + tbs.len;
		if (der_read(cert.value + off, cert.len - off, &sigalg) != 0)
			return CTER_REJECT_STRUCTURE;
		if (!der_algorithm_is(sigalg.value, sigalg.len,
				      oid_sha256_with_rsa,
				      sizeof(oid_sha256_with_rsa)))
			return CTER_REJECT_ALGORITHM;
		off += sigalg.hdr + sigalg.len;
		if (der_read(cert.value + off, cert.len - off, &sigval) != 0 ||
		    sigval.tag != 0x03)
			return CTER_REJECT_STRUCTURE;
		info->signature.data = sigval.value;
		info->signature.len = sigval.len;
	}
	rc = parse_tbs(tbs.value, tbs.len, info);
	if (rc)
		return rc;

	info->rsa_bits = der_rsa_bits(info->spki.data, info->spki.len);
	if (info->rsa_bits == 0 || info->rsa_bits < 3072)
		return CTER_REJECT_ALGORITHM;
	return 0;
}

int cter_pki_classify(unsigned int label_mask, unsigned int label_count,
		      unsigned int *domain)
{
	unsigned int bits = 0, m = label_mask;

	while (m) {
		bits += m & 1;
		m >>= 1;
	}
	if (label_count != bits)	/* duplicate label */
		return CTER_REJECT_LABEL;
	if (label_count >= 3)		/* too many labels */
		return CTER_REJECT_LABEL;
	if ((label_mask & CTER_LABEL(3)) && (label_mask & CTER_LABEL(4)))
		return CTER_REJECT_LABEL;	/* forbidden 3+4 combo */
	if (domain)
		*domain = (label_mask & CTER_LABEL(3)) ?
			CTER_DOMAIN_RING1 : CTER_DOMAIN_RING2;
	return 0;
}

int cter_pki_certificate_size(const unsigned char *der, size_t len)
{
	struct cter_cert_info info;
	int rc;

	if (!der || len == 0 || len > CTER_MAX_CERT_SIZE)
		return 0;
	if (der_validate_children(der, len, 1, CTER_MAX_DER_DEPTH) != 0)
		return 0;
	rc = cter_pki_parse_cert(der, len, &info);
	if (rc != 0)
		return 0;
	return (int)len;
}

int cter_pki_signed_attrs_canonical(const unsigned char *der, size_t len)
{
	struct cter_der_node set, a;
	const unsigned char *p, *end;
	const unsigned char *prev = NULL;
	size_t prev_len = 0;

	if (!der || len == 0)
		return 0;
	/* SignedAttributes ::= SET SIZE (1..MAX) OF Attribute, encoded as
	 * context-0 constructed. */
	if (der_read(der, len, &set) != 0 || set.tag != 0xa0)
		return 0;
	if (set.len == 0)
		return 0;
	p = set.value;
	end = set.value + set.len;
	while (p < end) {
		if (der_read(p, (size_t)(end - p), &a) != 0 || a.tag != 0x30)
			return 0;
		if (der_validate_children(a.value, a.len, 1,
					  CTER_MAX_DER_DEPTH) != 0)
			return 0;
		/* strict ascending order of the full element encodings,
		 * shorter encoding first when one is a prefix of the other */
		if (prev) {
			size_t n = a.hdr + a.len;
			size_t m = prev_len < n ? prev_len : n;
			int c = memcmp(prev, p, m);
			if (c == 0 && prev_len != n)
				c = (prev_len < n) ? -1 : 1;
			if (c >= 0)
				return 0;
		}
		prev = p;
		prev_len = a.hdr + a.len;
		p += a.hdr + a.len;
	}
	return (p == end) ? 1 : 0;
}

/* ---- order-insensitive name comparison ---- */

struct cter_name_attr {
	const unsigned char *oid;
	size_t oid_len;
	const unsigned char *val;
	size_t val_len;
	unsigned char tag;
};

/*
 * Collect RDN attributes into a bounded array.  Input is the content of a
 * Name (RDNSequence): a list of RDN SETs; each RDN is a SET OF
 * AttributeTypeAndValue; each ATV is a SEQUENCE of an OBJECT IDENTIFIER and a
 * DirectoryString value.  The full Name SEQUENCE (with its 0x30 header) is
 * also accepted.
 */
static int name_collect(const unsigned char *p, size_t len,
			 struct cter_name_attr *attrs, unsigned int *count)
{
	struct cter_der_node rdn, atv, oid, val;
	const unsigned char *end = p + len;
	const unsigned char *r_end;

	if (len >= 2 && p[0] == 0x30) {
		struct cter_der_node outer;

		if (der_read(p, len, &outer) == 0 && outer.tag == 0x30 &&
		    outer.hdr + outer.len == len) {
			p = outer.value;
			end = outer.value + outer.len;
		}
	}
	while (p < end && *count < CTER_MAX_NAME_ATTRS) {
		if (der_read(p, (size_t)(end - p), &rdn) != 0 || rdn.tag != 0x31)
			return -1;
		r_end = rdn.value + rdn.len;
		{
			const unsigned char *rp = rdn.value;

			while (rp < r_end && *count < CTER_MAX_NAME_ATTRS) {
				if (der_read(rp, (size_t)(r_end - rp), &atv) != 0 ||
				    atv.tag != 0x30)
					return -1;
				if (der_read(atv.value, atv.len, &oid) != 0 ||
				    oid.tag != 0x06)
					return -1;
				{
					size_t off = oid.hdr + oid.len;

					if (der_read(atv.value + off,
						     atv.len - off,
						     &val) != 0)
						return -1;
				}
				attrs[*count].oid = oid.value;
				attrs[*count].oid_len = oid.len;
				attrs[*count].val = val.value;
				attrs[*count].val_len = val.len;
				attrs[*count].tag = val.tag;
				(*count)++;
				rp += atv.hdr + atv.len;
			}
		}
		p += rdn.hdr + rdn.len;
	}
	return 0;
}

/*
 * Decode one string value into code points.  Returns the number of code
 * points, or -1 if the encoding is malformed.
 */
static int value_decode(unsigned char tag, const unsigned char *v, size_t len,
			unsigned int *cp, unsigned int max)
{
	unsigned int n = 0, i = 0;

	if (tag == 0x13 || tag == 0x14 || tag == 0x16) {
		for (i = 0; i < len && n < max; i++)
			cp[n++] = v[i];
		return (int)n;
	}
	if (tag == 0x1e) {	/* BMPString, big-endian UCS-2 */
		if (len & 1)
			return -1;
		for (i = 0; i + 1 < len && n < max; i += 2)
			cp[n++] = ((unsigned int)v[i] << 8) | v[i + 1];
		return (int)n;
	}
	if (tag == 0x1c) {	/* UniversalString, big-endian UCS-4 */
		if (len & 3)
			return -1;
		for (i = 0; i + 3 < len && n < max; i += 4)
			cp[n++] = ((unsigned int)v[i] << 24) |
				  ((unsigned int)v[i + 1] << 16) |
				  ((unsigned int)v[i + 2] << 8) | v[i + 3];
		return (int)n;
	}
	if (tag == 0x0c) {	/* UTF8String */
		for (i = 0; i < len && n < max; i++) {
			unsigned int c = v[i];
			if (c < 0x80) {
				cp[n++] = c;
			} else if ((c & 0xe0) == 0xc0 && i + 1 < len) {
				cp[n++] = ((c & 0x1f) << 6) |
					  (v[i + 1] & 0x3f);
				i += 1;
			} else if ((c & 0xf0) == 0xe0 && i + 2 < len) {
				cp[n++] = ((c & 0x0f) << 12) |
					  ((v[i + 1] & 0x3f) << 6) |
					  (v[i + 2] & 0x3f);
				i += 2;
			} else if ((c & 0xf8) == 0xf0 && i + 3 < len) {
				cp[n++] = ((c & 0x07) << 18) |
					  ((v[i + 1] & 0x3f) << 12) |
					  ((v[i + 2] & 0x3f) << 6) |
					  (v[i + 3] & 0x3f);
				i += 3;
			} else {
				return -1;
			}
		}
		return (int)n;
	}
	return -1;
}

/*
 * ASCII-normalised value comparison: PrintableString "A" equals UTF8String
 * "A".  Values that contain non-ASCII characters compare byte-wise instead.
 */
static int name_value_equal(unsigned char ta, const unsigned char *va,
			    size_t la, unsigned char tb,
			    const unsigned char *vb, size_t lb)
{
	unsigned int ca[CTER_MAX_NAME_ATTRS * 4];
	unsigned int cb[CTER_MAX_NAME_ATTRS * 4];
	int na, nb, i;
	int a_ascii = 1, b_ascii = 1;

	na = value_decode(ta, va, la, ca, CTER_MAX_NAME_ATTRS * 4);
	nb = value_decode(tb, vb, lb, cb, CTER_MAX_NAME_ATTRS * 4);
	if (na < 0 || nb < 0)
		return (ta == tb && la == lb && memcmp(va, vb, la) == 0);
	for (i = 0; i < na; i++)
		if (ca[i] > 0x7f)
			a_ascii = 0;
	for (i = 0; i < nb; i++)
		if (cb[i] > 0x7f)
			b_ascii = 0;
	if (!a_ascii || !b_ascii)
		return (la == lb && memcmp(va, vb, la) == 0);
	if (na != nb)
		return 0;
	for (i = 0; i < na; i++)
		if (ca[i] != cb[i])
			return 0;
	return 1;
}

static int attr_find(const struct cter_name_attr *attrs, unsigned int count,
		     const struct cter_name_attr *attr)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (attrs[i].oid_len == attr->oid_len &&
		    memcmp(attrs[i].oid, attr->oid, attr->oid_len) == 0 &&
		    name_value_equal(attrs[i].tag, attrs[i].val,
				     attrs[i].val_len,
				     attr->tag, attr->val, attr->val_len))
			return 1;
	}
	return 0;
}

int cter_pki_name_equal(const struct cter_der_ref *a,
			const struct cter_der_ref *b)
{
	struct cter_name_attr as[CTER_MAX_NAME_ATTRS];
	struct cter_name_attr bs[CTER_MAX_NAME_ATTRS];
	unsigned int ac = 0, bc = 0, i;

	if (!a || !b || !a->data || !b->data)
		return 0;
	if (a->len == b->len && memcmp(a->data, b->data, a->len) == 0)
		return 1;
	if (a->len > CTER_MAX_NAME_ATTRS * 64 ||
	    b->len > CTER_MAX_NAME_ATTRS * 64)
		return 0;
	if (name_collect(a->data, a->len, as, &ac) != 0)
		return 0;
	if (name_collect(b->data, b->len, bs, &bc) != 0)
		return 0;
	if (ac == 0 || bc == 0 || ac != bc)
		return 0;
	for (i = 0; i < ac; i++)
		if (!attr_find(bs, bc, &as[i]))
			return 0;
	for (i = 0; i < bc; i++)
		if (!attr_find(as, ac, &bs[i]))
			return 0;
	return 1;
}

unsigned int cter_pki_rsa_bits(const unsigned char *der, size_t len)
{
	struct cter_cert_info info;
	int rc;

	rc = cter_pki_parse_cert(der, len, &info);
	if (rc != 0)
		return 0;
	return info.rsa_bits;
}
