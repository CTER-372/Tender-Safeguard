// SPDX-License-Identifier: GPL-2.0-only
#define pr_fmt(fmt) "CTER: " fmt

#include <linux/cter_pki.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/verification.h>
#include <crypto/pkcs7.h>
#include <crypto/public_key.h>
#include <crypto/sha2.h>
#include <keys/asymmetric-type.h>

#include "../../crypto/asymmetric_keys/pkcs7_parser.h"
#include "cter_eku.h"

static const u8 cter_root_sha256[SHA256_DIGEST_SIZE] = {
	0x39, 0xc4, 0xa2, 0xfb, 0x3f, 0xad, 0xcf, 0x49,
	0x74, 0x2f, 0xbd, 0xaf, 0xcc, 0x77, 0x80, 0xb2,
	0x36, 0xbb, 0x78, 0xad, 0x28, 0xce, 0x22, 0x6a,
	0x5e, 0xfc, 0x9c, 0x0f, 0xd9, 0x13, 0x1f, 0x8c
};

static struct public_key *cter_ca_public_key;
static struct cter_cert_info cter_ca_info;
static u8 cter_ca_subject[256];
static time64_t cter_root_valid_from;
static time64_t cter_ca_valid_from;
static time64_t cter_ca_valid_to;
static bool cter_ready;
static bool cter_clock_warning_logged;
static unsigned int cter_selftest_reason = CTER_REJECT_ROOT;

static const char *cter_domain_name(unsigned int domain)
{
	return domain == CTER_DOMAIN_RING1 ? "ring1" : "ring2";
}

static int cter_time_valid(time64_t valid_from, time64_t valid_to, time64_t now)
{
	if (now > valid_to)
		return 0;
	if (now >= valid_from)
		return 1;
	if (now < cter_root_valid_from) {
		if (!cter_clock_warning_logged) {
			pr_warn("CTER_TIME_UNSYNCED realtime_ns=%llu action=skip-notBefore\n",
				(unsigned long long)ktime_get_real_ns());
			cter_clock_warning_logged = true;
		}
		return 1;
	}
	return 0;
}

static int cter_reject(const void *data, size_t data_len, unsigned int reason,
		       const struct x509_certificate *signer, bool chain_ok,
		       unsigned int label_mask, unsigned int domain)
{
	static const u8 zero_serial[] = { 0 };
	u8 digest[SHA256_DIGEST_SIZE];
	const void *serial = zero_serial;
	unsigned int serial_len = sizeof(zero_serial);

	sha256(data, data_len, digest);
	if (chain_ok && signer) {
		serial = signer->raw_serial;
		serial_len = signer->raw_serial_size;
	}
	pr_err("CTER_LOAD_REJECT component=%*phN serial=%*phN labels=0x%02x domain=%s reason=0x%02x capabilities=- caller=%s mono_ns=%llu realtime_ns=%llu\n",
	       SHA256_DIGEST_SIZE, digest, serial_len, serial, label_mask,
	       cter_domain_name(domain), reason, current->comm,
	       (unsigned long long)ktime_get_ns(),
	       (unsigned long long)ktime_get_real_ns());
	return -EKEYREJECTED;
}

int cter_pki_reject_module(const void *data, size_t data_len,
			   unsigned int reason)
{
	return cter_reject(data, data_len, reason, NULL, false, 0,
			   CTER_DOMAIN_RING2);
}

static void cter_allow(const void *data, size_t data_len,
		       const struct x509_certificate *signer,
		       const struct cter_cert_info *info,
		       const struct cter_pki_decision *decision)
{
	static const u8 zero_serial[] = { 0 };
	const void *serial = zero_serial;
	unsigned int serial_len = sizeof(zero_serial);
	unsigned int mask = info ? info->label_mask : 0;
	u8 digest[SHA256_DIGEST_SIZE];

	sha256(data, data_len, digest);
	if (signer) {
		serial = signer->raw_serial;
		serial_len = signer->raw_serial_size;
	}
	if (mask & CTER_LABEL(1))
		pr_warn("CTER_LABEL_UNEXPECTED component=%*phN label=1 action=ring2 caller=%s mono_ns=%llu realtime_ns=%llu\n",
			SHA256_DIGEST_SIZE, digest, current->comm,
			(unsigned long long)ktime_get_ns(),
			(unsigned long long)ktime_get_real_ns());
	pr_info("CTER_LOAD_ALLOW component=%*phN serial=%*phN labels=0x%02x domain=%s declarations=%s caller=%s mono_ns=%llu realtime_ns=%llu\n",
		SHA256_DIGEST_SIZE, digest, serial_len, serial, mask,
		cter_domain_name(decision->domain),
		decision->declarations ? "on" : "off", current->comm,
		(unsigned long long)ktime_get_ns(),
		(unsigned long long)ktime_get_real_ns());
}

int cter_pki_allow_unsigned_module(const void *data, size_t data_len,
				   unsigned int *domain, bool *declarations)
{
	struct cter_pki_decision decision = {
		.domain = CTER_DOMAIN_RING2,
		.declarations = 0,
	};

	if (!cter_ready)
		return cter_reject(data, data_len, cter_selftest_reason,
				   NULL, false, 0, CTER_DOMAIN_RING2);
	*domain = decision.domain;
	*declarations = decision.declarations;
	cter_allow(data, data_len, NULL, NULL, &decision);
	return 0;
}

static struct x509_certificate *cter_find_signer(struct pkcs7_message *pkcs7,
					 struct pkcs7_signed_info *sinfo)
{
	struct x509_certificate *cert, *found = NULL;

	for (cert = pkcs7->certs; cert; cert = cert->next) {
		if (!asymmetric_key_id_same(cert->id, sinfo->sig->auth_ids[0]) &&
		    !asymmetric_key_id_same(cert->skid, sinfo->sig->auth_ids[0]) &&
		    !asymmetric_key_id_same(cert->skid, sinfo->sig->auth_ids[1]))
			continue;
		if (found)
			return NULL;
		found = cert;
	}
	if (found)
		sinfo->signer = found;
	return found;
}

int cter_pki_verify_module(const void *data, size_t data_len,
			   const void *signature, size_t signature_len,
			   unsigned int *domain, bool *declarations)
{
	struct pkcs7_signed_info *sinfo;
	struct cter_pki_decision decision;
	struct pkcs7_message *pkcs7;
	struct cter_cert_info info = { 0 };
	struct x509_certificate *signer = NULL;
	unsigned int reason;
	time64_t now;
	int label_rc = 0;
	int ret;

	if (!cter_ready)
		return cter_reject(data, data_len, cter_selftest_reason,
				   NULL, false, 0, CTER_DOMAIN_RING2);
	pkcs7 = pkcs7_parse_message(signature, signature_len);
	if (IS_ERR(pkcs7)) {
		ret = PTR_ERR(pkcs7);
		cter_reject(data, data_len, CTER_REJECT_STRUCTURE,
			    NULL, false, 0, CTER_DOMAIN_RING2);
		return ret == -ENOMEM ? ret : -EKEYREJECTED;
	}
	sinfo = pkcs7->signed_infos;
	if (!sinfo || sinfo->next) {
		reason = CTER_REJECT_FORMAT;
		goto reject;
	}
	signer = cter_find_signer(pkcs7, sinfo);
	if (!signer || !signer->raw_cert || !signer->raw_cert_size) {
		reason = CTER_REJECT_SIGNER;
		goto reject;
	}

	label_rc = cter_pki_parse_cert(signer->raw_cert, signer->raw_cert_size,
				       &info);
	if (label_rc && label_rc != CTER_REJECT_LABEL) {
		reason = label_rc;
		goto reject;
	}
	if (sinfo->authattrs &&
	    !cter_pki_signed_attrs_canonical(sinfo->authattrs,
					     sinfo->authattrs_len)) {
		reason = CTER_REJECT_STRUCTURE;
		goto reject;
	}
	if (!sinfo->sig->pkey_algo || !sinfo->sig->hash_algo ||
	    strcmp(sinfo->sig->pkey_algo, "rsa") ||
	    strcmp(sinfo->sig->hash_algo, "sha256")) {
		reason = CTER_REJECT_ALGORITHM;
		goto reject;
	}
	if (!info.has_basic_constraints || info.is_ca) {
		reason = CTER_REJECT_CA_TRUE;
		goto reject;
	}
	if (!info.has_key_usage || !info.digital_signature) {
		reason = CTER_REJECT_SIGNER;
		goto reject;
	}
	if (cter_pki_name_equal(&info.issuer, &cter_ca_info.subject) != 1) {
		reason = CTER_REJECT_NAME;
		goto reject;
	}
	ret = public_key_verify_signature(cter_ca_public_key, signer->sig);
	if (ret) {
		reason = CTER_REJECT_SIGNER;
		goto reject;
	}

	ret = pkcs7_supply_detached_data(pkcs7, data, data_len);
	if (!ret)
		ret = pkcs7_verify(pkcs7, VERIFYING_UNSPECIFIED_SIGNATURE);
	if (ret) {
		if (ret == -ENOPKG)
			reason = CTER_REJECT_ALGORITHM;
		else if (ret == -ENOKEY)
			reason = CTER_REJECT_CA;
		else
			reason = CTER_REJECT_DIGEST;
		goto reject_chain_ok;
	}
	now = ktime_get_real_seconds();
	if (!cter_time_valid(cter_ca_valid_from, cter_ca_valid_to, now) ||
	    !cter_time_valid(signer->valid_from, signer->valid_to, now)) {
		reason = CTER_REJECT_TIME;
		goto reject_chain_ok;
	}
	if (label_rc) {
		reason = CTER_REJECT_LABEL;
		goto reject_chain_ok;
	}
	ret = cter_pki_classify(info.label_mask, info.label_count, &decision);
	if (ret) {
		reason = CTER_REJECT_LABEL;
		goto reject_chain_ok;
	}
	*domain = decision.domain;
	*declarations = decision.declarations;
	cter_allow(data, data_len, signer, &info, &decision);
	pkcs7_free_message(pkcs7);
	return 0;

reject_chain_ok:
	cter_reject(data, data_len, reason, signer, true, info.label_mask,
		    CTER_DOMAIN_RING2);
	pkcs7_free_message(pkcs7);
	return ret == -ENOMEM ? ret : -EKEYREJECTED;
reject:
	cter_reject(data, data_len, reason, signer, false,
		    label_rc == CTER_REJECT_LABEL ? info.label_mask : 0,
		    CTER_DOMAIN_RING2);
	pkcs7_free_message(pkcs7);
	return -EKEYREJECTED;
}

int __init cter_pki_selftest(const u8 *certificate_list,
			     unsigned long certificate_list_size)
{
	struct x509_certificate *certs[2] = { NULL, NULL };
	struct cter_cert_info infos[2];
	u8 fingerprints[2][SHA256_DIGEST_SIZE];
	const u8 *p = certificate_list;
	const u8 *end = certificate_list + certificate_list_size;
	unsigned int count = 0, root_index = 2, ca_index, reason = 0;
	struct x509_certificate *root, *ca;
	struct cter_cert_info *root_info, *ca_info;
	size_t size;
	int ret = -EINVAL;

	cter_ready = false;
	while (p < end && count < 2) {
		size = cter_pki_certificate_size(p, end - p);
		if (!size || size > (size_t)(end - p)) {
			reason = CTER_REJECT_STRUCTURE;
			goto out;
		}
		certs[count] = x509_cert_parse(p, size);
		if (IS_ERR(certs[count])) {
			certs[count] = NULL;
			reason = CTER_REJECT_STRUCTURE;
			goto out;
		}
		reason = cter_pki_parse_cert(p, size, &infos[count]);
		if (reason)
			goto out;
		sha256(p, size, fingerprints[count]);
		p += size;
		count++;
	}
	if (p != end || count != 2) {
		reason = CTER_REJECT_STRUCTURE;
		goto out;
	}
	if (!memcmp(fingerprints[0], cter_root_sha256, SHA256_DIGEST_SIZE))
		root_index = 0;
	else if (!memcmp(fingerprints[1], cter_root_sha256, SHA256_DIGEST_SIZE))
		root_index = 1;
	if (root_index == 2) {
		reason = CTER_REJECT_ROOT;
		goto out;
	}
	ca_index = 1 - root_index;
	root = certs[root_index];
	ca = certs[ca_index];
	root_info = &infos[root_index];
	ca_info = &infos[ca_index];
	cter_root_valid_from = root->valid_from;

	if (!root_info->has_basic_constraints || !root_info->is_ca ||
	    !root_info->has_key_usage || !root_info->key_cert_sign ||
	    cter_pki_name_equal(&root_info->issuer, &root_info->subject) != 1 ||
	    !root->skid || !root->sig->auth_ids[1] ||
	    !asymmetric_key_id_same(root->skid, root->sig->auth_ids[1]) ||
	    public_key_verify_signature(root->pub, root->sig)) {
		reason = CTER_REJECT_ROOT;
		goto out;
	}
	if (!ca_info->has_basic_constraints || !ca_info->is_ca ||
	    ca_info->pathlen != 0 || !ca_info->has_key_usage ||
	    !ca_info->key_cert_sign) {
		reason = CTER_REJECT_CA;
		goto out;
	}
	if (cter_pki_name_equal(&ca_info->issuer, &root_info->subject) != 1) {
		reason = CTER_REJECT_NAME;
		goto out;
	}
	if (public_key_verify_signature(root->pub, ca->sig)) {
		reason = CTER_REJECT_CA;
		goto out;
	}
	if (ca_info->subject.len > sizeof(cter_ca_subject)) {
		reason = CTER_REJECT_CA;
		goto out;
	}
	cter_ca_public_key = ca->pub;
	ca->pub = NULL;
	cter_ca_valid_from = ca->valid_from;
	cter_ca_valid_to = ca->valid_to;
	cter_ca_info = *ca_info;
	memcpy(cter_ca_subject, ca_info->subject.data, ca_info->subject.len);
	cter_ca_info.subject.data = cter_ca_subject;
	cter_selftest_reason = 0;
	cter_ready = true;
	ret = 0;
	pr_info("CTER PKI selftest passed; root and intermediate CA loaded\n");
out:
	if (ret) {
		cter_selftest_reason = reason ? reason : CTER_REJECT_ROOT;
		pr_crit("CTER_LOAD_REJECT component=embedded-pki serial=00 labels=none domain=ring2 reason=0x%02x capabilities=- caller=%s mono_ns=%llu realtime_ns=%llu; component loading disabled\n",
			cter_selftest_reason, current->comm,
			(unsigned long long)ktime_get_ns(),
			(unsigned long long)ktime_get_real_ns());
	}
	x509_free_certificate(certs[0]);
	x509_free_certificate(certs[1]);
	return ret;
}
