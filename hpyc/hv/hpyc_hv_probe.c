// SPDX-License-Identifier: GPL-2.0
/*
 * HPYC 虚拟化能力探测（Phase 0）
 *
 * 只读探测：CPUID / MSR / CR4，不执行 VMXON、不修改任何硬件状态。
 * 目的：判断当前机器（实体机或嵌套虚拟机）是否具备承载 HPYC 微虚拟化层
 * 的条件，避免在不受支持的环境里贸然进入 VMX root 导致宕机。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/percpu.h>
#include <linux/smp.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>

#include <asm/msr.h>
#include <asm/msr-index.h>
#include <asm/processor.h>
#include <asm/processor-flags.h>

#include "hpyc_hv_vmm.h"

static inline void lace_cpuid_count(u32 op, u32 count, u32 *a, u32 *b,
				    u32 *c, u32 *d)
{
	__asm__ __volatile__("cpuid"
			     : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
			     : "a"(op), "c"(count));
}

static inline unsigned long lace_read_cr4(void)
{
	unsigned long v;

	__asm__ __volatile__("mov %%cr4,%0" : "=r"(v));
	return v;
}

struct hpyc_hv_cpu {
	unsigned int present;
	unsigned int cpu;
	unsigned int vmx;
	unsigned int svm;
	unsigned int hypervisor;
	char hv_vendor[13];
	u32 feature_control_valid;
	u64 feature_control;
	u64 cr4;
	u32 efer_valid;
	u64 efer;
	u32 vmx_basic_valid;
	u64 vmx_basic;
	u32 ctls2_valid;
	u64 ctls2;
	u32 ept_cap_valid;
	u64 ept_cap;
};

static struct hpyc_hv_cpu __percpu *hpyc_hv_info;

static void hpyc_hv_probe_one(void *info)
{
	struct hpyc_hv_cpu *c = this_cpu_ptr(hpyc_hv_info);
	u32 eax, ebx, ecx, edx, lo, hi;

	(void)info;
	memset(c, 0, sizeof(*c));
	c->present = 1;
	c->cpu = smp_processor_id();

	/* CPUID.1：VMX 位 5，hypervisor 位 31 */
	lace_cpuid_count(1, 0, &eax, &ebx, &ecx, &edx);
	c->vmx = !!(ecx & (1u << 5));
	c->hypervisor = !!(ecx & (1u << 31));

	if (c->hypervisor) {
		/* CPUID.0x40000000：EBX/ECX/EDX 为 12 字节 hypervisor 签名 */
		lace_cpuid_count(0x40000000u, 0, &eax, &ebx, &ecx, &edx);
		memcpy(&c->hv_vendor[0], &ebx, 4);
		memcpy(&c->hv_vendor[4], &ecx, 4);
		memcpy(&c->hv_vendor[8], &edx, 4);
		c->hv_vendor[12] = '\0';
	}

	/* CPUID.0x80000001 ECX bit2：AMD SVM */
	lace_cpuid_count(0x80000001u, 0, &eax, &ebx, &ecx, &edx);
	c->svm = !!(ecx & (1u << 2));

	if (rdmsr_safe(MSR_IA32_FEATURE_CONTROL, &lo, &hi) == 0) {
		c->feature_control_valid = 1;
		c->feature_control = ((u64)hi << 32) | lo;
	}
	if (rdmsr_safe(MSR_IA32_VMX_BASIC, &lo, &hi) == 0) {
		c->vmx_basic_valid = 1;
		c->vmx_basic = ((u64)hi << 32) | lo;
	}
	if (rdmsr_safe(MSR_IA32_VMX_PROCBASED_CTLS2, &lo, &hi) == 0) {
		c->ctls2_valid = 1;
		c->ctls2 = ((u64)hi << 32) | lo;
	}
	if (rdmsr_safe(MSR_IA32_VMX_EPT_VPID_CAP, &lo, &hi) == 0) {
		c->ept_cap_valid = 1;
		c->ept_cap = ((u64)hi << 32) | lo;
	}
#ifdef MSR_EFER
	if (rdmsr_safe(MSR_EFER, &lo, &hi) == 0) {
		c->efer_valid = 1;
		c->efer = ((u64)hi << 32) | lo;
	}
#endif

	c->cr4 = lace_read_cr4();
}

static int hpyc_hv_show(struct seq_file *m, void *v)
{
	bool any_vmx = false, all_vmx = true, any_svm = false;
	bool hv = false, nested, vmx_allowed = true, ept = false;
	char vendor[13] = { 0 };
	int cpu;

	(void)v;

	for_each_possible_cpu(cpu) {
		struct hpyc_hv_cpu *c = per_cpu_ptr(hpyc_hv_info, cpu);

		if (!c->present)
			continue;
		if (c->vmx)
			any_vmx = true;
		else
			all_vmx = false;
		if (c->svm)
			any_svm = true;
		if (c->hypervisor && !vendor[0]) {
			hv = true;
			memcpy(vendor, c->hv_vendor, 12);
			vendor[12] = '\0';
		}
		/*
		 * IA32_FEATURE_CONTROL：
		 *   bit0 = locked
		 *   bit1 = VMXON allowed inside SMX
		 *   bit2 = VMXON allowed outside SMX
		 * 锁定且两个 VMXON 位都没有时，BIOS 关闭了 VT-x。
		 */
		if (c->feature_control_valid && (c->feature_control & 1ULL)) {
			if (!(c->feature_control & (2ULL | 4ULL)))
				vmx_allowed = false;
		}
		/* PROCBASED_CTLS2 bit1 = EPT allowed（高 32 位为 allowed-1） */
		if (c->ctls2_valid && (c->ctls2 & (2ULL << 32)))
			ept = true;
	}

	nested = hv && any_vmx;

	seq_printf(m, "hpyc_hv_probe 1.1.0\n");
	seq_printf(m,
		   "summary: vmx=%d all_cpus_vmx=%d svm=%d hypervisor=%d "
		   "nested_vmx=%d vmxon_allowed=%d ept=%d vendor=%s\n",
		   any_vmx, all_vmx, any_svm, hv, nested, vmx_allowed, ept,
		   vendor[0] ? vendor : "-");

	for_each_possible_cpu(cpu) {
		struct hpyc_hv_cpu *c = per_cpu_ptr(hpyc_hv_info, cpu);

		if (!c->present)
			continue;
		seq_printf(
			m,
			"cpu%d: vmx=%u svm=%u hypervisor=%u vendor=%s "
			"fc=0x%llx cr4=0x%llx efer=0x%llx vmx_basic=0x%llx "
			"ctls2=0x%llx ept_cap=0x%llx\n",
			c->cpu, c->vmx, c->svm, c->hypervisor,
			c->hv_vendor[0] ? c->hv_vendor : "-",
			(unsigned long long)c->feature_control,
			(unsigned long long)c->cr4,
			(unsigned long long)c->efer,
			(unsigned long long)c->vmx_basic,
			(unsigned long long)c->ctls2,
			(unsigned long long)c->ept_cap);
	}
	return 0;
}

static int __init hpyc_hv_init(void)
{
	hpyc_hv_info = alloc_percpu(struct hpyc_hv_cpu);
	if (!hpyc_hv_info)
		return -ENOMEM;

	on_each_cpu(hpyc_hv_probe_one, NULL, 1);

	if (!proc_create_single("hpyc_hv", 0444, NULL, hpyc_hv_show)) {
		free_percpu(hpyc_hv_info);
		hpyc_hv_info = NULL;
		return -ENOMEM;
	}

	pr_info("hpyc_hv_probe: loaded, see /proc/hpyc_hv\n");
	return 0;
}

static void __exit hpyc_hv_exit(void)
{
	remove_proc_entry("hpyc_hv", NULL);
	free_percpu(hpyc_hv_info);
	hpyc_hv_info = NULL;
	pr_info("hpyc_hv_probe: unloaded\n");
}

module_init(hpyc_hv_init);
module_exit(hpyc_hv_exit);

/* 模块元数据由 hpyc_hv_vmm_main.c 提供：probe 与 VMM 内置合并为单一
 * hpyc_hv 复合对象，此处再声明 MODULE_* 会导致 /sys/module/hpyc_hv
 * 下 version 等文件重复创建（sysfs duplicate filename WARNING）。 */
