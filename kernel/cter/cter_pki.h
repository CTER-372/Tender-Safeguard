/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_CTER_PKI_H
#define _LINUX_CTER_PKI_H

#include <linux/init.h>
#include <linux/types.h>

#define CTER_REJECT_FORMAT 0x01

int __init cter_pki_selftest(const u8 *certificate_list,
			     unsigned long certificate_list_size);
int cter_pki_verify_module(const void *data, size_t data_len,
			   const void *signature, size_t signature_len,
			   unsigned int *domain, bool *declarations);
int cter_pki_allow_unsigned_module(const void *data, size_t data_len,
				   unsigned int *domain, bool *declarations);
int cter_pki_reject_module(const void *data, size_t data_len,
			   unsigned int reason);

#endif
