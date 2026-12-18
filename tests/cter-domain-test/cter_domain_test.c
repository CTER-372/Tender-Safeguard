// SPDX-License-Identifier: GPL-2.0-only
/*
 * Test module for the CTER privilege domain layer.
 *
 * A restricted module must be refused when it registers a kprobe (capability
 * item 12).  This module ignores the refusals, so it stays live with three
 * recorded violations inside the five second window and the domain layer must
 * unload it.
 */

#include <linux/kprobes.h>
#include <linux/module.h>

static int __init cter_domain_test_init(void)
{
	struct kprobe kp = { .symbol_name = "schedule" };
	int i;

	for (i = 0; i < 3; i++) {
		int ret = register_kprobe(&kp);

		pr_info("cter-domain-test: probe attempt %d returned %d\n",
			i + 1, ret);
	}
	return 0;
}

static void __exit cter_domain_test_exit(void)
{
}

module_init(cter_domain_test_init);
module_exit(cter_domain_test_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("CTER privilege domain enforcement test");
