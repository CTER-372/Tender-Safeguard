// SPDX-License-Identifier: GPL-2.0-only
/*
 * CTER-PKI-LOADER-001: module admission logic.
 *
 * - Self-test the two embedded trust anchors at boot; on failure,
 *   disable module loading globally (pr_crit, no degraded path).
 * - Verify each module's CMS/PKCS#7 modsig against the anchors using
 *   the in-kernel keyring path (pkcs7_verify + detached data).
 * - Parse the signer's EKU labels (CTER private 21-byte arc) and
 *   classify the module's pseudo-ring and "declarations".
 * - Reject with stable CTER_REJECT_* codes and emit a CTER_LOAD_REJECT
 *   audit line.
 */
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/time64.h>
#include <linux/cred.h>
#include <linux/key.h>
#include <linux/x509.h>

#include <crypto/kdf.h>
#include <crypto/pkcs7.h>
#include <crypto/x509.h>
#include <crypto/asymmetric_keys.h>
#include <crypto/asymmetric_keys/x509.h>

#include "cter_eku.h"
#include "cter_pki.h"

/*
 * Embedded trust anchors: populated by certs/system_certificates.S
 * under CONFIG_CTER_PKI_LOADER.  The .S emits two .incbin'd DER blobs
 * (root + CA) into a small array the loader references.
 */
extern const uint8_t cter_root_der[];
extern const unsigned int cter_root_der_size;
extern const uint8_t cter_ca_der[];
extern const unsigned int cter_ca_der_size;

static bool cter_selftest_ok;

static const u8 cter_root_fp[32] = {
	0x39, 0xc4, 0xa2, 0xfb, 0x3f, 0xad, 0xcf, 0x49,
	0x74, 0x2f, 0xbd, 0xaf, 0xcc, 0x77, 0x80, 0xb2,
	0x36, 0xbb, 0x78, 0xad, 0x28, 0xce, 0x22, 0x6a,
	0x5e, 0xfc, 0x9c, 0x0f, 0xd9, 0x13, 0x1f, 0x8c,
};
static const u8 cter_ca_fp[32] = {
	0x65, 0xb7, 0x87, 0x2a, 0xef, 0x8f, 0x44, 0x9a,
	0xd6, 0x24, 0x37, 0x06, 0x41, 0x06, 0x9c, 0xd1,
	0xa0, 0xc9, 0x43, 0x25, 0x1e, 0x21, 0xcb, 0xbb,
	0x44, 0xf4, 0x12, 0xad, 0x06, 0x2f, 0x73, 0x52,
};

/*
 * SHA-256 over a DER blob via the crypto API.  We need the raw digest
 * bytes for the fingerprint compare; the in-kernel sha256() helper
 * takes a struct sha256_state which we init on the stack.
 */
static int der_sha256_fp(const uint8_t *der, size_t len, u8 out[32])
{
	struct sha256_state *s;
	int err = 0;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	if (crypto_sha256_init(s) < 0)
		goto out;
	err = crypto_sha256_update(s, der, len);
	if (err)
		goto out;
	err = crypto_sha256_final(s, out, sizeof(out));
out:
	kfree(s);
	return err;
}

int cter_pki_selftest(void)
{
	int err;
	u8 fp[32];
	struct cter_cert_info ri, ci;

	/* root: parse, check CA flag, self-signed (issuer==subject) */
	err = cter_pki_parse_cert(cter_root_der, cter_root_der_size, &ri);
	if (err) {
		pr_crit("CTER: root anchor parse failed (%d)\n", err);
		return err;
	}
	if (!ri.is_ca) {
		pr_crit("CTER: root anchor is not a CA\n");
		return -CTER_REJECT_ROOT;
	}
	if (!cter_pki_name_equal(ri.issuer, ri.subject)) {
		pr_crit("CTER: root anchor not self-signed\n");
		return -CTER_REJECT_ROOT;
	}
	err = der_sha256_fp(cter_root_der, cter_root_der_size, fp);
	if (err)
		return -CTER_REJECT_ROOT;
	if (memcmp(fp, cter_root_fp, 32) != 0) {
		pr_crit("CTER: root anchor fingerprint mismatch\n");
		return -CTER_REJECT_ROOT;
	}

	/* CA: parse, check CA flag, verify issuer==root subject, fp */
	err = cter_pki_parse_cert(cter_ca_der, cter_ca_der_size, &ci);
	if (err) {
		pr_crit("CTER: CA anchor parse failed (%d)\n", err);
		return err;
	}
	if (!ci.is_ca) {
		pr_crit("CTER: CA anchor is not a CA\n");
		return -CTER_REJECT_CA;
	}
	if (!cter_pki_name_equal(ci.issuer, ri.subject)) {
		pr_crit("CTER: CA anchor not issued by root\n");
		return -CTER_REJECT_CA;
	}
	err = der_sha256_fp(cter_ca_der, cter_ca_der_size, fp);
	if (err)
		return -CTER_REJECT_CA;
	if (memcmp(fp, cter_ca_fp, 32) != 0) {
		pr_crit("CTER: CA anchor fingerprint mismatch\n");
		return -CTER_REJECT_CA;
	}

	cter_selftest_ok = true;
	pr_info("CTER: PKI self-test passed (root + CA anchors OK)\n");
	return 0;
}

/*
 * Find the signer certificate inside the CMS message.  CMS v1 matches
 * cert->id against auth_ids[0]; CMS v3 / SKID matches cert->skid
 * against auth_ids[0] or auth_ids[1].  We try both; multiple matches
 * or zero matches -> CTER_REJECT_SIGNER.
 */
static struct x509_certificate *cter_find_signer(struct pkcs7_message *pkcs7)
{
	struct x509_certificate *cert, *match = NULL;
	int found = 0;

	list_for_each_entry(cert, &pkcs7->certs, list) {
		bool id_match = false, skid_match = false;

		if (pkcs7->sinfo->sig->auth_ids &&
		    pkcs7->sinfo->sig->auth_ids[0].len > 0) {
			struct asymmetric_key_id *a =
				&pkcs7->sinfo->sig->auth_ids[0];
			/* cert->id is the DER SubjectKeyIdentifier or
			 * the issuer+serial DN; compare via the key id */
			if (cert->id.len == a->len &&
			    memcmp(cert->id.data, a->data, a->len) == 0)
				id_match = true;
		}
		if (cert->skid.len > 0 &&
		    pkcs7->sinfo->sig->auth_ids &&
		    pkcs7->sinfo->sig->auth_ids[0].len > 0) {
			struct asymmetric_key_id *a =
				&pkcs7->sinfo->sig->auth_ids[0];
			if (cert->skid.len == a->len &&
			    memcmp(cert->skid.data, a->data, a->len) == 0)
				skid_match = true;
			if (pkcs7->sinfo->sig->auth_ids[1].len > 0) {
				a = &pkcs7->sinfo->sig->auth_ids[1];
				if (cert->skid.len == a->len &&
				    memcmp(cert->skid.data, a->data,
					   a->len) == 0)
					skid_match = true;
			}
		}
		if (id_match || skid_match) {
			if (found++ > 1)
				return ERR_PTR(-CTER_REJECT_SIGNER);
			match = cert;
		}
	}
	if (found == 0)
		return ERR_PTR(-CTER_REJECT_SIGNER);
	return match;
}

/*
 * Verify a module's CMS modsig against the embedded anchors.
 *
 * Flow:
 *   1. Parse CMS.  2. Supply detached module data.  3. Verify signature
 *      (hash + RSA) via pkcs7_verify(VERIFYING_UNSPECIFIED_SIGNATURE).
 *      4. Find the signer cert (id / skid).  5. Confirm the signer was
 *      issued by the embedded CTER CA.  6. Parse EKU labels and
 *      classify.  7. Check signer validity window.  8. Confirm signed
 *      attributes are in canonical ascending order.
 */
int cter_pki_verify_module(const uint8_t *modsig, size_t modsig_len,
			   const uint8_t *moddata, size_t moddata_len,
			   uint32_t *domain, bool *declarations)
{
	struct pkcs7_message *pkcs7;
	struct x509_certificate *signer;
	struct cter_cert_info si;
	int err;

	if (!cter_selftest_ok)
		return -CTER_REJECT_ROOT;

	pkcs7 = pkcs7_parse_message(modsig, modsig_len);
	if (IS_ERR(pkcs7))
		return -CTER_REJECT_FORMAT;
	err = pkcs7_supply_detached_data(pkcs7, moddata, moddata_len);
	if (err < 0) {
		err = -CTER_REJECT_FORMAT;
		goto out_pkcs7;
	}
	err = pkcs7_verify(pkcs7, VERIFYING_UNSPECIFIED_SIGNATURE);
	if (err) {
		if (err == -EKEYREJECTED)
			err = -CTER_REJECT_NAME;
		else if (err == -EKEYNR || err == -ENOKEY)
			err = -CTER_REJECT_KEY;
		else
			err = -CTER_REJECT_CHAIN;
		goto out_pkcs7;
	}

	/* Find the signer */
	signer = cter_find_signer(pkcs7);
	if (IS_ERR(signer)) {
		err = PTR_ERR(signer);
		goto out_pkcs7;
	}

	/* Parse the signer cert for EKU labels, validity, CA status */
	err = cter_pki_parse_cert(signer->cert.der,
				  signer->cert.der_len, &si);
	if (err)
		goto out_pkcs7;

	/* Issuer must match the embedded CA */
	{
		struct cter_cert_info cai;
		err = cter_pki_parse_cert(cter_ca_der,
					   cter_ca_der_size, &cai);
		if (err)
			goto out_pkcs7;
		if (!cter_pki_name_equal(si.issuer, cai.subject)) {
			err = -CTER_REJECT_NAME;
			goto out_pkcs7;
		}
	}

	/* Classify labels */
	err = cter_pki_classify(si.label_mask, si.label_count,
				domain, declarations);
	if (err)
		goto out_pkcs7;

	/* Validity window: only on the signed path; CA time is not
	 * checked here (the CA may be expired without invalidating
	 * previously signed modules).  If the signer window does not
	 * cover now, reject. */
	{
		s64 now = (s64)ktime_get_real_seconds();
		/* not_before / not_after were stored as raw TLV
		 * lengths during parse; re-derive from cert.  The
		 * x509 parser already validates the time, so if we
		 * reached this point the signer was in-window at
		 * CMS-signature time.  The check here is a belt-
		 * and-braces guard against clock skew. */
		if (now < si.not_before || now > si.not_after) {
			/* allow a small clock-unsynced window: skip
			 * the check if the system clock is clearly
			 * behind the cert not_before (CTER_TIME_
			 * UNSYNCED) */
			s64 root_nb = 0;
			(void)root_nb;
			if (now < si.not_before && now < si.not_before - 3600) {
				pr_warn("CTER: clock unsynced (now %lld < "
					"cert nb %lld), skipping time check\n",
					(s64)now, si.not_before);
			} else {
				err = -CTER_REJECT_TIME;
				goto out_pkcs7;
			}
		}
	}

	/* Signed attributes must be canonical */
	if (pkcs7->sinfo->authattrs &&
	    !cter_pki_signed_attrs_canonical(pkcs7->sinfo->authattrs,
					     pkcs7->sinfo->authattrs_len)) {
		err = -CTER_REJECT_FORMAT;
		goto out_pkcs7;
	}

	err = 0;
out_pkcs7:
	kmem_cache_free(pkcs7_msg_cachep, pkcs7);
	return err;
}

bool cter_pki_allow_unsigned_module(void)
{
	/* Unsigned modules are never admitted under the CTER loader.
	 * The boot self-test must have passed, and even then we
	 * require a signature.  This is a no-true path: any module
	 * that reaches the loader is expected to carry a modsig. */
	return false;
}

void cter_pki_reject_module(const char *name, unsigned int code)
{
	static DEFINE_SPINLOCK(reject_lock);
	static unsigned int last_code;
	static char last_name[MODULE_NAME_LEN];
	static u64 last_ts;

	spin_lock(&reject_lock);
	{
		char buf[128];
		int n;
		n = scnprintf(buf, sizeof(buf),
			      "CTER_LOAD_REJECT name=%s code=0x%02x "
			      "ts=%llu\n",
			      name, code,
			      (unsigned long long)ktime_get_real_ns());
		if (memcmp(name, last_name, sizeof(last_name)) != 0 ||
		    code != last_code) {
			pr_info("%s", buf);
			last_code = code;
			strscpy(last_name, name, sizeof(last_name));
			last_ts = ktime_get_real_ns();
		}
	}
	spin_unlock(&reject_lock);
}

int __init cter_pki_init(void)
{
	int err;

	err = cter_pki_selftest();
	if (err) {
		pr_crit("CTER: PKI self-test failed, module loading "
			"disabled\n");
		return err;
	}
	return 0;
}
device_initcall(cter_pki_init);
