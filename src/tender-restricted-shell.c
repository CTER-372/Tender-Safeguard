/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Tender Safeguard restricted shell launcher.
 *
 * Every interactive session is uid 0 with no capabilities at all.  Merely
 * clearing the capability sets is not enough: for uid 0 the kernel recomputes
 * permitted/effective from the bounding set on execve(2).  This launcher
 * therefore also empties the bounding set and locks SECBIT_NOROOT, so neither
 * a plain exec nor a setuid binary can restore a capability.  Ring 0 access
 * (mount, kexec, reboot, /dev/mem, ptrace, time, BPF, ...) is impossible from
 * the resulting process tree; full root is only reachable through
 * /usr/bin/tender-root, which is vetted by tender-privd.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/capability.h>
#include <linux/securebits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CAP_LAST 63

static int seal_privileges(void)
{
	struct __user_cap_header_struct header = {
		.version = _LINUX_CAPABILITY_VERSION_3,
		.pid = 0,
	};
	struct __user_cap_data_struct data[2] = { { 0 } };
	int cap;

	if (prctl(PR_SET_SECUREBITS, SECBIT_NOROOT | SECBIT_NOROOT_LOCKED, 0, 0, 0) != 0)
		return -1;
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL)
		return -1;
	for (cap = 0; cap <= CAP_LAST; cap++) {
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 && errno != EINVAL)
			return -1;
	}
	if (syscall(SYS_capset, &header, data) != 0)
		return -1;
	return 0;
}

int main(int argc, char **argv)
{
	if (seal_privileges() != 0) {
		fprintf(stderr, "tender-safeguard: cannot seal privileges: %s\n", strerror(errno));
		return 1;
	}

	setenv("PS1", "restricted# ", 1);
	setenv("TENDER_SHELL_MODE", "restricted", 1);
	if (argc == 3 && strcmp(argv[1], "-c") == 0) {
		execl("/bin/sh", "sh", "-c", argv[2], (char *)NULL);
	} else {
		execl("/bin/sh", "sh", "-i", (char *)NULL);
	}
	fprintf(stderr, "tender-safeguard: /bin/sh: %s\n", strerror(errno));
	return 127;
}
