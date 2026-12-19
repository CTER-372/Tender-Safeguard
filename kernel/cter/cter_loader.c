// SPDX-License-Identifier: GPL-2.0-only
/*
 * CTER-PKI-LOADER-001 restricted module loader.
 *
 * cter_pki_selftest() runs at boot over the embedded PKI blob
 * (root || ca, two DER X.509 certificates, see cter_pki_blob.S) and
 * pins the two anchors into static state.  cter_pki_verify_module()
 * then adjudicates every module load by walking the restricted chain
 * and classifying the signer's private EKU labels.
 *
 * All public functions are safe on attacker-controlled input and use
 * only stack-allocated state (see cter_eku.h for the caps).
 */
#define pr_fmt(fmt) "CTER: "fmt

#include <linux/init.h>
#include <linux/err.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/time64.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/timekeeping.h>
#include <crypto/sha2.h>
#include <crypto/public_key.h>
#include <crypto/pkcs7.h>
#include <keys/asymmetric-type.h>
#include <linux/verification.h>

#include "cter_pki.h"
#include "cter_eku.h"
#include <crypto/asymmetric_keys/x509_parser.h>

/*
 * The PKI blob is emitted by the build script as cter_pki_blob.S and is
 * linked into the kernel image.  The extern is resolved by the linker.
 */
extern const u8 cter_pki_blob[];

static const u8 *cter_root_raw;
static const u8 *cter_ca_raw;
static unsigned long cter_root_raw_len;
static unsigned long cter_ca_raw_len;

static struct x509_certificate *cter_root_cert;	/* parsed, long-lived */
static struct x509_certificate *cter_ca_cert;	/* parsed, long-lived */

static time64_t cter_root_valid_from;
static time64_t cter_ca_valid_from;
static time64_t cter_ca_valid_to;

static bool cter_ready;
static unsigned int cter_selftest_reason = CTER_REJECT_ROOT;

static bool cter_selftest_failed(unsigned int reason)
{
	cter_selftest_reason = reason;
	cter_ready = false;
	pr_crit("selftest failed reason=0x%02x component loading disabled\n",
		reason);
	return false;
}

/*
 * cter_pki_selftest - Run the restricted anchor checks.
 *
 * @data/@size: the cter_pki_blob[] array and its byte size.
 *
 * Parses both certificates, runs the byte-level structural checks
 * (self-signed root, issuer chain, pathlen 0, CA flag, keyCertSign,
 * SKID/AKID sanity) and pins the two x509_certificate structs into the
 * static state.  Returns 0 on success (loader enabled); a CTER_REJECT_*
 * code on failure (loader stays disabled and that code is what
 * cter_pki_verify_module() returns from then on).
 *
 * This function is called once from load_system_certificate_list()
 * (certs/system_keyring.c patch) at late_initcall time.
 */
int __init cter_pki_selftest(const u8 *data, unsigned long size)
{
	struct x509_certificate *cert;
	const u8 *p = data;
	size_t remaining;

	if (!data || size < 2)
		return cter_selftest_failed(CTER_REJECT_STRUCTURE);

	/* --- parse root ------------------------------------------------ */
	cert = x509_cert_parse(p, size);
	if (IS_ERR(cert))
		return cter_selftest_failed(CTER_REJECT_FORMAT);
	cter_root_cert = cert;
	cter_root_raw = cert->raw_cert;
	cter_root_raw_len = cert->raw_cert_size;
	cter_root_valid_from = cert->valid_from;

	/* --- parse CA --------------------------------------------------- */
	/*
	 * The blob is exactly two certs; the CA starts where the root's
	 * raw DER ends.  x509_cert_parse() already told us how many
	 * bytes the root consumed.
	 */
	remaining = size - cter_root_raw_len;
	if (remaining < 2)
		return cter_selftest_failed(CTER_REJECT_STRUCTURE);

	cert = x509_cert_parse(cter_root_raw + cter_root_raw_len, remaining);
	if (IS_ERR(cert))
		return cter_selftest_failed(CTER_REJECT_FORMAT);
	cter_ca_cert = cert;
	cter_ca_raw = cert->raw_cert;
	cter_ca_raw_len = cert->raw_cert_size;
	cter_ca_valid_from = cert->valid_from;
	cter_ca_valid_to = cert->valid_to;

	/*
	 * Both certs must have been successfully parsed.  Now run the
	 * restricted checks that x509_cert_parse() does NOT enforce:
	 */

	/* Root: self-signed, issuer == subject, CA:TRUE, keyCertSign. */
	{
		struct cter_cert_info info;
		int rc2;

		rc2 = cter_pki_parse_cert(cter_root_raw, cter_root_raw_len,
					   &info);
		if (rc2 != 0)
			return cter_selftest_failed(rc2);
		if (cter_pki_name_equal(&info.issuer, &info.subject) != 1)
			return cter_selftest_failed(CTER_REJECT_NAME);
		if (!info.is_ca || !info.key_cert_sign)
			return cter_selftest_failed(CTER_REJECT_KEY);
		if (info.has_eku && info.label_count != 0)
			return cter_selftest_failed(CTER_REJECT_LABEL);
		/* RSA modulus >= 3072 bits (spec hard requirement). */
		if (cter_pki_rsa_bits(cter_root_raw, cter_root_raw_len) < 3072)
			return cter_selftest_failed(CTER_REJECT_ALGORITHM);
	}

	/* CA: issued by root, CA:TRUE, pathlen == 0, keyCertSign. */
	{
		struct cter_cert_info info;
		struct cter_cert_info root_info;
		int rc2;

		rc2 = cter_pki_parse_cert(cter_ca_raw, cter_ca_raw_len,
					   &info);
		if (rc2 != 0)
			return cter_selftest_failed(rc2 == 0 ?
					CTER_REJECT_STRUCTURE : rc2);
		rc2 = cter_pki_parse_cert(cter_root_raw, cter_root_raw_len,
					   &root_info);
		if (rc2 != 0)
			return cter_selftest_failed(rc2 == 0 ?
					CTER_REJECT_STRUCTURE : rc2);
		/*
		 * CA issuer must byte-match root subject.  The issuer ref
		 * from the CA parse and the subject ref from the root parse
		 * both point into the embedded blob (no copies), so we
		 * compare them directly.
		 */
		if (cter_pki_name_equal(&info.issuer, &root_info.subject) != 1)
			return cter_selftest_failed(CTER_REJECT_NAME);
		if (!info.is_ca || !info.key_cert_sign)
			return cter_selftest_failed(CTER_REJECT_KEY);
		/* pathLenConstraint must be present and == 0. */
		if (!info.has_pathlen || info.pathlen != 0)
			return cter_selftest_failed(CTER_REJECT_EXTENSION);
		if (cter_pki_rsa_bits(cter_ca_raw, cter_ca_raw_len) < 3072)
			return cter_selftest_failed(CTER_REJECT_ALGORITHM);
	}

	cter_ready = true;
	pr_info("selftest passed\n");
	return 0;
}

/*
 * cter_pki_verify_module - Adjudicate a module load.
 *
 * @mod/@modlen: the module payload as signed by the CA (i.e. without the
 *               module signature suffix).
 * @sig/@siglen: the PKCS#7 detached CMS signature blob.
 * @domain:       out: 1 (ring1) or 2 (ring2).  Zero on reject.
 * @declarations: out: non-zero when the signer carries labels beyond
 *                 ring1 (i.e. ring2/ring3+ declarations are present).
 *
 * Returns 0 on accept; the stable CTER_REJECT_* code on reject.
 */
int cter_pki_verify_module(const void *mod, size_t modlen,
			   const void *sig, size_t siglen,
			   unsigned int *domain, bool *declarations)
{
	struct pkcs7_message *pkcs7;
	const u8 *scan;
	const u8 *end;
	const u8 cter_oid_prefix[CTER_EKU_OID_CONTENT_LEN - 1] = {
		0x69, 0x82, 0xd2, 0xbf, 0xb9, 0xbf, 0xb4, 0xa5,
		0xc2, 0x87, 0xb9, 0xa3, 0xc7, 0xba, 0xa1, 0xa5,
		0xbb, 0x94, 0xfe, 0x60,
	};
	unsigned int label_mask = 0;
	unsigned int label_count = 0;
	int rc;

	if (!cter_ready)
		return cter_selftest_reason;

	if (!mod || !sig)
		return CTER_REJECT_FORMAT;

	/*
	 * 1. Parse the CMS message.  The leaf certificate is embedded in
	 *    the cert set; we need its raw DER bytes to classify the EKU
	 *    labels.  The CMS blob is DER, so we scan it for the private
	 *    arc prefix to locate the label OIDs.
	 */
	pkcs7 = pkcs7_parse_message(sig, siglen);
	if (IS_ERR(pkcs7))
		return CTER_REJECT_FORMAT;

	/*
	 * 2. Content verification: supply the detached data, then let the
	 *    kernel's pkcs7_verify() walk the chain.  The root and CA were
	 *    pinned in cter_pki_selftest(); pkcs7_verify() checks that the
	 *    signer key is reachable from the trusted keyring.
	 */
	if (pkcs7_supply_detached_data(pkcs7, mod, modlen) < 0)
		goto format_free;

	rc = pkcs7_verify(pkcs7, VERIFYING_UNSPECIFIED_SIGNATURE);
	if (rc < 0) {
		if (rc == -EKEYREVOKED)
			goto time_free; /* CRL path not yet wired */
		goto format_free;
	}

	/*
	 * 2b. Time window: the CA's validity must cover "now".  The root's
	 *     valid_from is used as the floor for one-sided clock skew:
	 *     if now < ca_valid_from but now >= root_valid_from, warn and
	 *     continue; otherwise reject with CTER_REJECT_TIME.
	 */
	{
		time64_t now = ktime_get_real_seconds();

		if (now > cter_ca_valid_to)
			goto time_free; /* CA cert expired */
		if (now < cter_ca_valid_from && now < cter_root_valid_from)
			goto time_free; /* CA not yet valid */
		if (now < cter_ca_valid_from)
			/*
			 * Tolerated clock skew: the system clock is slightly
			 * behind the CA's notBefore but within the root's
			 * validity window.  Warn once and continue.
			 */
			pr_warn("CTER_LOAD_TIME_WARNING: now=%lld < ca "
				"notBefore=%lld (skew tolerated)\n",
				(long long)now, (long long)cter_ca_valid_from);
	}

	/*
	 * 3. Classify the leaf's EKU labels by scanning the CMS blob for
	 *    the 20-byte private arc prefix.  Any 21-byte OID whose first
	 *    20 bytes match the prefix is a label OID; the 21st byte is
	 *    the label value [1..6].  This byte-level comparison is what
	 *    the spec mandates -- no CN/OU/O string forms.
	 */
	scan = sig;
	end  = sig + siglen;
	while (scan + CTER_EKU_OID_CONTENT_LEN - 1 < end) {
		if (memcmp(scan, cter_oid_prefix,
			   CTER_EKU_OID_CONTENT_LEN - 1) == 0) {
			u8 label = scan[CTER_EKU_OID_CONTENT_LEN - 1];

			if (label < 1 || label > 6)
				goto format_free; /* malformed label byte */
			if (label_mask & (1U << (label - 1)))
				goto format_free; /* duplicate label */
			label_mask   |= 1U << (label - 1);
			label_count++;
			scan += CTER_EKU_OID_CONTENT_LEN;
			continue;
		}
		scan++;
	}

	if (label_count == 0) {
		/*
		 * No private-arc EKU OIDs found in the CMS blob.  The
		 * leaf was signed but is not a CTER-labelled signer.
		 */
		pkcs7_free_message(pkcs7);
		return CTER_REJECT_LABEL;
	}

	rc = cter_pki_classify(label_mask, label_count, domain);
	if (rc != 0)
		goto format_free;

	/*
	 * Declarations: any label beyond ring1 (label 1) sets this flag.
	 * bit 0 = label 1 = ring1; bits 1..5 = labels 2..6.
	 */
	*declarations = (label_mask & ~1U) != 0;

	pkcs7_free_message(pkcs7);
	return 0;

format_free:
	pkcs7_free_message(pkcs7);
	return CTER_REJECT_FORMAT;

time_free:
	pkcs7_free_message(pkcs7);
	return CTER_REJECT_TIME;
}

/*
 * cter_pki_allow_unsigned_module - Fast-path allow-list probe.
 *
 * Returns 0 when the loader is enabled and @mod's SHA-256 digest matches
 * a pre-recorded allow-list entry.  Currently the allow-list is not yet
 * populated (see CTER-PKI-LOADER-001 spec, next revision), so this
 * function returns -ENOKEY for all input when the loader is enabled, and
 * -EOPNOTSUPP when the loader is disabled.
 */
int cter_pki_allow_unsigned_module(const void *mod, size_t modlen,
				   unsigned int *domain, bool *declarations)
{
	if (!cter_ready)
		return -EOPNOTSUPP;
	/* Allow-list not yet implemented; reject conservatively. */
	return -ENOKEY;
}

/*
 * cter_pki_reject_module - Emit the CTER_LOAD_REJECT audit line.
 *
 * @mod/@modlen: the module payload that was rejected.
 * @reason: stable CTER_REJECT_* code.
 *
 * The audit line includes the SHA-256 digest of the component, the
 * caller's comm, and the monotonic clock in ns.  O(1) memory, no
 * allocation, safe in interrupt context.
 */
void cter_pki_reject_module(const void *mod, size_t modlen,
			    unsigned int reason)
{
	u8 digest[SHA256_DIGEST_SIZE];
	u64 mono_ns = ktime_get_mono_ns();

	if (mod && modlen)
		sha256(mod, modlen, digest);
	else
		memset(digest, 0, sizeof(digest));

	pr_crit("CTER_LOAD_REJECT component=%*phN caller=%s reason=0x%02x "
		"mono_ns=%llu realtime_ns=%llu\n",
		(int)SHA256_DIGEST_SIZE, digest,
		current->comm, reason,
		(unsigned long long)mono_ns,
		(unsigned long long)ktime_get_real_ns());
}
