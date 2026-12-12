/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HPYC 微虚拟化层（Phase B：宿主接管 / EPT 内核页保护）
 *
 * 本模块在具备 VT-x + EPT 的 CPU 上执行 VMXON，把当前 Linux 内核降为
 * VMX non-root 的 guest，再用 EPT 二级页表把内核代码页设为 RX、只读数据
 * 设为 R，任何违反策略的访问都以 EPT violation 退出并被注入 #PF。
 *
 * 这是真正的“宿主微虚拟化层”：它位于内核之下，而不是内核里的驱动，
 * 由 HPYC 自身提供地址转换与内存访问控制。
 */
#ifndef LACE_HV_VMM_H
#define LACE_HV_VMM_H

#include <linux/types.h>
#include <linux/atomic.h>

/*
 * Linux 7.x 把 VMX 相关 MSR 常量移出了 asm/msr-index.h。
 * 这些都是架构固定编号，这里补一份，旧内核已有定义时不会重复。
 */
#ifndef MSR_IA32_FEATURE_CONTROL
#define MSR_IA32_FEATURE_CONTROL		0x0000003a
#endif
#ifndef MSR_IA32_SYSENTER_CS
#define MSR_IA32_SYSENTER_CS			0x00000174
#endif
#ifndef MSR_IA32_SYSENTER_ESP
#define MSR_IA32_SYSENTER_ESP			0x00000175
#endif
#ifndef MSR_IA32_SYSENTER_EIP
#define MSR_IA32_SYSENTER_EIP			0x00000176
#endif
#ifndef MSR_IA32_PAT
#define MSR_IA32_PAT				0x00000277
#endif
#ifndef MSR_IA32_VMX_BASIC
#define MSR_IA32_VMX_BASIC			0x00000480
#endif
#ifndef MSR_IA32_VMX_PINBASED_CTLS
#define MSR_IA32_VMX_PINBASED_CTLS		0x00000481
#endif
#ifndef MSR_IA32_VMX_PROCBASED_CTLS
#define MSR_IA32_VMX_PROCBASED_CTLS		0x00000482
#endif
#ifndef MSR_IA32_VMX_EXIT_CTLS
#define MSR_IA32_VMX_EXIT_CTLS			0x00000483
#endif
#ifndef MSR_IA32_VMX_ENTRY_CTLS
#define MSR_IA32_VMX_ENTRY_CTLS			0x00000484
#endif
#ifndef MSR_IA32_VMX_CR0_FIXED0
#define MSR_IA32_VMX_CR0_FIXED0			0x00000486
#endif
#ifndef MSR_IA32_VMX_CR0_FIXED1
#define MSR_IA32_VMX_CR0_FIXED1			0x00000487
#endif
#ifndef MSR_IA32_VMX_CR4_FIXED0
#define MSR_IA32_VMX_CR4_FIXED0			0x00000488
#endif
#ifndef MSR_IA32_VMX_CR4_FIXED1
#define MSR_IA32_VMX_CR4_FIXED1			0x00000489
#endif
#ifndef MSR_IA32_VMX_PROCBASED_CTLS2
#define MSR_IA32_VMX_PROCBASED_CTLS2		0x0000048b
#endif
#ifndef MSR_IA32_VMX_EPT_VPID_CAP
#define MSR_IA32_VMX_EPT_VPID_CAP		0x0000048c
#endif

struct page;

/* ---------------- VMCS 16 位字段 ---------------- */#define LACE_VMCS_VPID			0x0000
#define LACE_VMCS_GUEST_ES_SELECTOR	0x0800
#define LACE_VMCS_GUEST_CS_SELECTOR	0x0802
#define LACE_VMCS_GUEST_SS_SELECTOR	0x0804
#define LACE_VMCS_GUEST_DS_SELECTOR	0x0806
#define LACE_VMCS_GUEST_FS_SELECTOR	0x0808
#define LACE_VMCS_GUEST_GS_SELECTOR	0x080a
#define LACE_VMCS_GUEST_LDTR_SELECTOR	0x080c
#define LACE_VMCS_GUEST_TR_SELECTOR	0x080e
#define LACE_VMCS_HOST_ES_SELECTOR	0x0c00
#define LACE_VMCS_HOST_CS_SELECTOR	0x0c02
#define LACE_VMCS_HOST_SS_SELECTOR	0x0c04
#define LACE_VMCS_HOST_DS_SELECTOR	0x0c06
#define LACE_VMCS_HOST_FS_SELECTOR	0x0c08
#define LACE_VMCS_HOST_GS_SELECTOR	0x0c0a
#define LACE_VMCS_HOST_TR_SELECTOR	0x0c0c

/* ---------------- VMCS 64 位控制字段 ---------------- */
#define LACE_VMCS_IO_BITMAP_A		0x2000
#define LACE_VMCS_IO_BITMAP_B		0x2002
#define LACE_VMCS_MSR_BITMAP		0x2004
#define LACE_VMCS_EPTP			0x201a
#define LACE_VMCS_GUEST_PHYSICAL_ADDRESS 0x2400
#define LACE_VMCS_VMCS_LINK_POINTER	0x2800
#define LACE_VMCS_GUEST_IA32_DEBUGCTL	0x2802
#define LACE_VMCS_GUEST_PAT		0x2804
#define LACE_VMCS_GUEST_EFER		0x2806

/* ---------------- VMCS 64 位只读字段 ---------------- */
#define LACE_VMCS_EXIT_QUALIFICATION	0x6400
#define LACE_VMCS_GUEST_LINEAR_ADDRESS	0x640a

/* ---------------- VMCS 32 位控制字段 ---------------- */
#define LACE_VMCS_PIN_BASED_CTLS	0x4000
#define LACE_VMCS_CPU_BASED_CTLS	0x4002
#define LACE_VMCS_EXCEPTION_BITMAP	0x4004
#define LACE_VMCS_PF_ERROR_MASK		0x4006
#define LACE_VMCS_PF_ERROR_MATCH	0x4008
#define LACE_VMCS_CR3_TARGET_COUNT	0x400a
#define LACE_VMCS_EXIT_CTLS		0x400c
#define LACE_VMCS_EXIT_MSR_STORE_COUNT	0x400e
#define LACE_VMCS_EXIT_MSR_LOAD_COUNT	0x4010
#define LACE_VMCS_ENTRY_CTLS		0x4012
#define LACE_VMCS_ENTRY_MSR_LOAD_COUNT	0x4014
#define LACE_VMCS_ENTRY_INTR_INFO	0x4016
#define LACE_VMCS_ENTRY_EXCEPTION_ERROR	0x4018
#define LACE_VMCS_ENTRY_INSTRUCTION_LEN	0x401a
#define LACE_VMCS_TPR_THRESHOLD		0x401c
#define LACE_VMCS_SECONDARY_CTLS	0x401e

/* ---------------- VMCS 32 位只读字段 ---------------- */
#define LACE_VMCS_VM_INSTRUCTION_ERROR	0x4400
#define LACE_VMCS_EXIT_REASON		0x4402
#define LACE_VMCS_EXIT_INTR_INFO	0x4404
#define LACE_VMCS_EXIT_INTR_ERROR	0x4406
#define LACE_VMCS_IDT_VECTORING_INFO	0x4408
#define LACE_VMCS_IDT_VECTORING_ERROR	0x440a
#define LACE_VMCS_EXIT_INSTRUCTION_LEN	0x440c

/* ---------------- VMCS 自然宽度字段 ---------------- */
#define LACE_VMCS_GUEST_CR0		0x6800
#define LACE_VMCS_GUEST_CR3		0x6802
#define LACE_VMCS_GUEST_CR4		0x6804
#define LACE_VMCS_GUEST_ES_BASE		0x6806
#define LACE_VMCS_GUEST_CS_BASE		0x6808
#define LACE_VMCS_GUEST_SS_BASE		0x680a
#define LACE_VMCS_GUEST_DS_BASE		0x680c
#define LACE_VMCS_GUEST_FS_BASE		0x680e
#define LACE_VMCS_GUEST_GS_BASE		0x6810
#define LACE_VMCS_GUEST_LDTR_BASE	0x6812
#define LACE_VMCS_GUEST_TR_BASE		0x6814
#define LACE_VMCS_GUEST_GDTR_BASE	0x6816
#define LACE_VMCS_GUEST_IDTR_BASE	0x6818
#define LACE_VMCS_GUEST_DR7		0x681a
#define LACE_VMCS_GUEST_RSP		0x681c
#define LACE_VMCS_GUEST_RIP		0x681e
#define LACE_VMCS_GUEST_RFLAGS		0x6820
#define LACE_VMCS_GUEST_PENDING_DBG	0x6822
#define LACE_VMCS_GUEST_SYSENTER_ESP	0x6824
#define LACE_VMCS_GUEST_SYSENTER_EIP	0x6826

#define LACE_VMCS_HOST_CR0		0x6c00
#define LACE_VMCS_HOST_CR3		0x6c02
#define LACE_VMCS_HOST_CR4		0x6c04
#define LACE_VMCS_HOST_FS_BASE		0x6c06
#define LACE_VMCS_HOST_GS_BASE		0x6c08
#define LACE_VMCS_HOST_TR_BASE		0x6c0a
#define LACE_VMCS_HOST_GDTR_BASE	0x6c0c
#define LACE_VMCS_HOST_IDTR_BASE	0x6c0e
#define LACE_VMCS_HOST_SYSENTER_ESP	0x6c10
#define LACE_VMCS_HOST_SYSENTER_EIP	0x6c12
#define LACE_VMCS_HOST_RSP		0x6c14
#define LACE_VMCS_HOST_RIP		0x6c16

/* ---------------- VMCS 32 位 guest 字段 ---------------- */
#define LACE_VMCS_GUEST_ES_LIMIT	0x4800
#define LACE_VMCS_GUEST_CS_LIMIT	0x4802
#define LACE_VMCS_GUEST_SS_LIMIT	0x4804
#define LACE_VMCS_GUEST_DS_LIMIT	0x4806
#define LACE_VMCS_GUEST_FS_LIMIT	0x4808
#define LACE_VMCS_GUEST_GS_LIMIT	0x480a
#define LACE_VMCS_GUEST_LDTR_LIMIT	0x480c
#define LACE_VMCS_GUEST_TR_LIMIT	0x480e
#define LACE_VMCS_GUEST_GDTR_LIMIT	0x4810
#define LACE_VMCS_GUEST_IDTR_LIMIT	0x4812
#define LACE_VMCS_GUEST_ES_AR		0x4814
#define LACE_VMCS_GUEST_CS_AR		0x4816
#define LACE_VMCS_GUEST_SS_AR		0x4818
#define LACE_VMCS_GUEST_DS_AR		0x481a
#define LACE_VMCS_GUEST_FS_AR		0x481c
#define LACE_VMCS_GUEST_GS_AR		0x481e
#define LACE_VMCS_GUEST_LDTR_AR		0x4820
#define LACE_VMCS_GUEST_TR_AR		0x4822
#define LACE_VMCS_GUEST_INTERRUPTIBILITY 0x4824
#define LACE_VMCS_GUEST_ACTIVITY_STATE	0x4826
#define LACE_VMCS_GUEST_SMBASE		0x4828
#define LACE_VMCS_GUEST_SYSENTER_CS	0x482a

#define LACE_VMCS_HOST_SYSENTER_CS	0x4c00
#define LACE_VMCS_CR0_GUEST_HOST_MASK	0x6000
#define LACE_VMCS_CR4_GUEST_HOST_MASK	0x6002
#define LACE_VMCS_CR0_READ_SHADOW	0x6004
#define LACE_VMCS_CR4_READ_SHADOW	0x6006

#define LACE_VMCS_HOST_PAT		0x2c00
#define LACE_VMCS_HOST_EFER		0x2c02

/* ---------------- 控制位 ---------------- */
#define LACE_CPU_BASED_USE_IO_BITMAPS	0x02000000
#define LACE_CPU_BASED_USE_MSR_BITMAPS	0x10000000
#define LACE_CPU_BASED_ACTIVATE_SEC	0x80000000

#define LACE_SECONDARY_ENABLE_EPT	0x00000002
#define LACE_SECONDARY_ENABLE_RDTSCP	0x00000008
#define LACE_SECONDARY_ENABLE_INVPCID	0x00001000
#define LACE_SECONDARY_ENABLE_XSAVES	0x00100000
#define LACE_SECONDARY_ENABLE_USR_WAIT_PAUSE 0x02000000

#define LACE_VM_EXIT_IA32E_MODE		0x00000200
#define LACE_VM_EXIT_SAVE_PAT		0x00040000
#define LACE_VM_EXIT_LOAD_PAT		0x00080000
#define LACE_VM_EXIT_SAVE_EFER		0x00100000
#define LACE_VM_EXIT_LOAD_EFER		0x00200000

#define LACE_VM_ENTRY_IA32E_MODE	0x00000200
#define LACE_VM_ENTRY_LOAD_PAT		0x00004000
#define LACE_VM_ENTRY_LOAD_EFER		0x00008000

/* ---------------- 退出原因 ---------------- */
#define LACE_EXIT_CPUID			10
#define LACE_EXIT_VMCALL		18
#define LACE_EXIT_CR_ACCESS		28
#define LACE_EXIT_MSR_READ		32
#define LACE_EXIT_MSR_WRITE		31
#define LACE_EXIT_EPT_VIOLATION		48
#define LACE_EXIT_EPT_MISCONFIG		49
#define LACE_EXIT_XSETBV		55
#define LACE_EXIT_TRIPLE_FAULT		2
#define LACE_EXIT_SHUTDOWN		7

/* ---------------- EPT ---------------- */
#define LACE_EPT_R			0x1ULL
#define LACE_EPT_W			0x2ULL
#define LACE_EPT_X			0x4ULL
#define LACE_EPT_MT_WB			(6ULL << 3)
#define LACE_EPT_MT_UC			(0ULL << 3)
#define LACE_EPT_PS			0x80ULL
#define LACE_EPT_PAGE_MASK		0x000ffffffffff000ULL

/* guest 通用寄存器（与 hpyc_hv_exit.S 的压栈顺序严格对应） */
struct lace_guest_regs {
	u64 rax;
	u64 rbx;
	u64 rcx;
	u64 rdx;
	u64 rsi;
	u64 rdi;
	u64 rbp;
	u64 r8;
	u64 r9;
	u64 r10;
	u64 r11;
	u64 r12;
	u64 r13;
	u64 r14;
	u64 r15;
};

/* 每个逻辑 CPU 的 VMX 资源 */
struct lace_vmx_cpu {
	u8 *vmxon;
	u64 vmxon_pa;
	u8 *vmcs;
	u64 vmcs_pa;
	u8 *msr_bitmap;
	u64 msr_bitmap_pa;
	u8 *io_bitmap;
	u64 io_bitmap_pa;
	u8 *host_stack;
	u64 host_rsp;
	int capable;
	int launched;
	int error;
	u32 vm_error;
};

struct hpyc_hv_stats {
	atomic64_t exits;
	atomic64_t ept_violations;
	atomic64_t blocked_writes;
	atomic64_t blocked_exec;
	atomic64_t faults_injected;
	atomic64_t unknown_exits;
	atomic64_t last_gpa;
	atomic64_t last_qual;
	atomic64_t last_cpu;
};

extern struct lace_vmx_cpu __percpu *lace_cpus;
extern struct hpyc_hv_stats lace_stats;
extern atomic_t lace_vmm_armed;
extern atomic_t lace_vmm_abort;

/* EPT */
int lace_ept_build(struct page *selftest_page);
void lace_ept_free(void);
u64 lace_ept_pointer(void);
u64 lace_ept_selftest_gpa(void);
u64 lace_ept_code_start(void);
u64 lace_ept_code_end(void);
u64 lace_ept_rodata_start(void);
u64 lace_ept_rodata_end(void);

/* VMX */
int lace_vmx_precheck_current(void);
int lace_vmx_alloc_cpu(struct lace_vmx_cpu *c);
void lace_vmx_free_cpu(struct lace_vmx_cpu *c);
void lace_vmx_boot_cpu(void *info);
void lace_vmx_init_host(void);
void lace_vmx_release_host(void);
void lace_vmexit_dispatch(struct lace_guest_regs *regs);

/* 汇编入口 */
extern void lace_vmx_exit_entry(void);
extern char lace_vmx_guest_resume[];
int lace_vmx_launch(void);

#endif /* LACE_HV_VMM_H */
