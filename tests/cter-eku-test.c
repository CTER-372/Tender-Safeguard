#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cter_eku.h"

static unsigned char *read_file(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	unsigned char *buf;
	long size;

	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET)) {
		fclose(f);
		return NULL;
	}
	buf = malloc((size_t)size);
	if (buf && fread(buf, 1, (size_t)size, f) != (size_t)size) {
		free(buf);
		buf = NULL;
	}
	fclose(f);
	*len = (size_t)size;
	return buf;
}

static int policy_tests(void)
{
	static const unsigned char printable_name[] = {
		0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06,
		0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x41
	};
	static const unsigned char utf8_name[] = {
		0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06,
		0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x41
	};
	static const struct cter_der_ref a = {
		printable_name, sizeof(printable_name)
	};
	static const struct cter_der_ref b = { utf8_name, sizeof(utf8_name) };
	static const unsigned char negative_integer[] = {
		0x30, 0x03, 0x02, 0x01, 0x80
	};
	static const unsigned char padded_integer[] = {
		0x30, 0x04, 0x02, 0x02, 0x00, 0x01
	};
	static const unsigned char sorted_attrs[] = {
		0xa0, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02
	};
	static const unsigned char unsorted_attrs[] = {
		0xa0, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01
	};
	static unsigned char oversized[CTER_MAX_CERT_SIZE + 1];
	static const struct {
		unsigned int mask;
		unsigned int count;
		int reason;
		unsigned int domain;
		unsigned int declarations;
	} cases[] = {
		{ 0, 0, 0, CTER_DOMAIN_RING2, 0 },
		{ CTER_LABEL(1), 1, 0, CTER_DOMAIN_RING2, 0 },
		{ CTER_LABEL(2), 1, 0, CTER_DOMAIN_RING2, 1 },
		{ CTER_LABEL(3), 1, 0, CTER_DOMAIN_RING1, 1 },
		{ CTER_LABEL(4), 1, 0, CTER_DOMAIN_RING2, 1 },
		{ CTER_LABEL(5), 1, 0, CTER_DOMAIN_RING2, 0 },
		{ CTER_LABEL(6), 1, 0, CTER_DOMAIN_RING2, 0 },
		{ CTER_LABEL(2) | CTER_LABEL(3), 2, 0, CTER_DOMAIN_RING1, 1 },
		{ CTER_LABEL(2) | CTER_LABEL(4), 2, 0, CTER_DOMAIN_RING2, 1 },
		{ CTER_LABEL(3) | CTER_LABEL(4), 2, CTER_REJECT_LABEL, 0, 0 },
		{ CTER_LABEL(1) | CTER_LABEL(2) | CTER_LABEL(5), 3, CTER_REJECT_LABEL, 0, 0 },
	};
	unsigned char nested[32] = { 0x05, 0x00 };
	size_t nested_len = 2;
	struct cter_cert_info parsed;
	unsigned int i;

	for (i = 0; i < 9; i++) {
		memmove(nested + 2, nested, nested_len);
		nested[0] = 0x30;
		nested[1] = (unsigned char)nested_len;
		nested_len += 2;
	}
	if (cter_pki_parse_cert(nested, nested_len, &parsed) != CTER_REJECT_STRUCTURE ||
	    cter_pki_parse_cert(oversized, sizeof(oversized), &parsed) != CTER_REJECT_STRUCTURE ||
	    cter_pki_parse_cert(negative_integer, sizeof(negative_integer), &parsed) != CTER_REJECT_STRUCTURE ||
	    cter_pki_parse_cert(padded_integer, sizeof(padded_integer), &parsed) != CTER_REJECT_STRUCTURE) {
		fprintf(stderr, "DER size/depth/integer rejection failed\n");
		return 1;
	}
	if (cter_pki_signed_attrs_canonical(sorted_attrs, sizeof(sorted_attrs)) != 1 ||
	    cter_pki_signed_attrs_canonical(unsorted_attrs, sizeof(unsorted_attrs)) != 0) {
		fprintf(stderr, "signedAttrs DER ordering check failed\n");
		return 1;
	}
	if (cter_pki_name_equal(&a, &b) != 1) {
		fprintf(stderr, "PrintableString/UTF8String name normalisation failed\n");
		return 1;
	}
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct cter_pki_decision d = { 0 };
		int rc = cter_pki_classify(cases[i].mask, cases[i].count, &d);

		if (rc != cases[i].reason ||
		    (!rc && (d.domain != cases[i].domain ||
			     d.declarations != cases[i].declarations))) {
			fprintf(stderr, "policy case %u failed: rc=%d domain=%d declarations=%d\n",
				i, rc, d.domain, d.declarations);
			return 1;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct cter_cert_info info;
	unsigned char *der;
	size_t len;
	int rc;

	if (argc == 1)
		return policy_tests();
	if (argc != 2) {
		fprintf(stderr, "usage: cter-eku-test [cert.der]\n");
		return 2;
	}
	der = read_file(argv[1], &len);
	if (!der) {
		perror(argv[1]);
		return 2;
	}
	memset(&info, 0, sizeof(info));
	rc = cter_pki_parse_cert(der, len, &info);
	printf("rc=%d mask=0x%02x count=%u basic=%u ca=%u pathlen=%d rsa_bits=%u\n",
	       rc, info.label_mask, info.label_count, info.has_basic_constraints,
	       info.is_ca, info.pathlen, info.rsa_bits);
	free(der);
	return 0;
}
