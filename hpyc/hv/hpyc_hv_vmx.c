// SPDX-License-Identifier: GPL-2.0
/*
 * HPYC VMX 核心
 *
 * 负责：能力检查、VMXON、VMCS 初始化、VMLAUNCH、VM-exit 分发。
 * 退出处理只做两件事：EPT violation 注入 #PF，以及必须前进的指令型退出。
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/smp.h>
#include <linux/percpu.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <asm/processor.h>
#include <asm/processor-flags.h>
#include <asm/msr.h>
#include <asm/msr-index.h>
#include <asm/desc.h>
#include <asm/segment.h>
#include <asm/io.h>

static inline void lace_cpuid_count(u32 op, u32 count, u32 *a, u32 *b,
				    u32 *c, u32 *d)
{
	__asm__ __volatile__("cpuid"
			     : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
			     : "a"(op), "c"(count));
}

#include "hpyc_hv_vmm.h"

static inline u64 lace_msr(u32 msr)
{
	u32 lo, hi;

	rdmsr(msr, lo, hi);
	return ((u64)hi << 32) | lo;
}

static inline u32 lace_adjust_ctls(u32 desired, u32 msr)
{
	u32 lo, hi;

	rdmsr(msr, lo, hi);
	/* 低 32 位 = 必须为 1，高 32 位 = 可以为 1 */
	return (desired & hi) | lo;
}

static inline void lace_vmwrite(u32 field, u64 val)
{
	asm volatile("vmwrite %0, %1" ::"r"(val), "r"((u64)field) : "cc");
}

static inline u64 lace_vmread(u32 field)
{
	u64 v;

	asm volatile("vmread %1, %0" : "=r"(v) : "r"((u64)field) : "cc");
	return v;
}

static inline int lace_vmxon(u64 pa)
{
	u8 err;

	asm volatile("vmxon %1; setna %0" : "=qm"(err) : "m"(pa) : "cc",
		     "memory");
	return err ? -EIO : 0;
}

static inline void lace_vmxoff(void)
{
	asm volatile("vmxoff" ::: "cc", "memory");
}

static inline unsigned long lace_cr0(void)
{
	unsigned long v;

	asm volatile("mov %%cr0,%0" : "=r"(v));
	return v;
}

static inline int lace_vmclear(u64 pa)
{
	u8 err;

	asm volatile("vmclear %1; setna %0" : "=qm"(err) : "m"(pa) : "cc",
		     "memory");
	return err ? -EIO : 0;
}

static inline int lace_vmptrld(u64 pa)
{
	u8 err;

	asm volatile("vmptrld %1; setna %0" : "=qm"(err) : "m"(pa) : "cc",
		     "memory");
	return err ? -EIO : 0;
}

static inline unsigned long lace_cr4(void)
{
	unsigned long v;

	asm volatile("mov %%cr4,%0" : "=r"(v));
	return v;
}

static inline unsigned long lace_cr3(void)
{
	unsigned long v;

	asm volatile("mov %%cr3,%0" : "=r"(v));
	return v;
}

/*
 * 7.x 不再导出 init_mm，这里在模块加载（进程上下文）时直接抓取宿主 CR3，
 * 并固定当前进程的 mm，防止其 PGD 在进程退出后被释放导致宿主崩溃。
 */
u64 lace_host_cr3;
static struct mm_struct *lace_host_mm;

void lace_vmx_init_host(void)
{
	if (lace_host_cr3)
		return;

	if (current->mm) {
		mmget(current->mm);
		lace_host_mm = current->mm;
	}
	lace_host_cr3 = lace_cr3() & PAGE_MASK;
}

void lace_vmx_release_host(void)
{
	if (lace_host_mm) {
		mmput(lace_host_mm);
		lace_host_mm = NULL;
	}
	lace_host_cr3 = 0;
}

static inline unsigned long lace_dr7(void)
{
	unsigned long v;

	asm volatile("mov %%dr7,%0" : "=r"(v));
	return v;
}

static inline void lace_cr4_enable_vmxe(void)
{
	unsigned long v = lace_cr4();

	v |= X86_CR4_VMXE;
	asm volatile("mov %0,%%cr4" ::"r"(v) : "memory");
}

static inline void lace_cr4_disable_vmxe(void)
{
	unsigned long v = lace_cr4();

	v &= ~X86_CR4_VMXE;
	asm volatile("mov %0,%%cr4" ::"r"(v) : "memory");
}

static inline u16 lace_seg_cs(void)
{
	u16 v;

	asm volatile("mov %%cs,%0" : "=r"(v));
	return v;
}

static inline u16 lace_seg_ss(void)
{
	u16 v;

	asm volatile("mov %%ss,%0" : "=r"(v));
	return v;
}

static inline u16 lace_seg_ds(void)
{
	u16 v;

	asm volatile("mov %%ds,%0" : "=r"(v));
	return v;
}

static inline u16 lace_seg_es(void)
{
	u16 v;

	asm volatile("mov %%es,%0" : "=r"(v));
	return v;
}

static inline u16 lace_seg_fs(void)
{
	u16 v;

	asm volatile("mov %%fs,%0" : "=r"(v));
	return v;
}

static inline u16 lace_seg_gs(void)
{
	u16 v;

	asm volatile("mov %%gs,%0" : "=r"(v));
	return v;
}

static inline u16 lace_seg_tr(void)
{
	u16 v;

	asm volatile("str %0" : "=r"(v));
	return v;
}

static inline u16 lace_seg_ldtr(void)
{
	u16 v;

	asm volatile("sldt %0" : "=r"(v));
	return v;
}

static void lace_read_gdtr(struct desc_ptr *d)
{
	asm volatile("sgdt %0" : "=m"(*d));
}

static void lace_read_idtr(struct desc_ptr *d)
{
	asm volatile("sidt %0" : "=m"(*d));
}

/* 从 GDT 描述符解出 base/limit/access-rights（VMCS 格式） */
static void lace_gdt_desc(u16 sel, u64 *base, u32 *limit, u32 *ar)
{
	struct desc_ptr gdtr;
	u8 *p;

	if (!sel) {
		*base = 0;
		*limit = 0;
		*ar = 0x10000; /* unusable */
		return;
	}
	lace_read_gdtr(&gdtr);
	p = (u8 *)(gdtr.address + (sel & ~7UL));
	if (p[5] & 0x10) {
		/* 代码/数据段在 64 位下 base 为 0，limit 忽略 */
		*base = 0;
		*limit = 0xffffffff;
	} else {
		*base = (u64)p[2] | ((u64)p[3] << 8) | ((u64)p[4] << 16) |
			((u64)p[7] << 24);
		*limit = (u32)p[0] | ((u32)p[1] << 8) |
			 (((u32)p[6] & 0x0f) << 16);
	}
	*ar = (u32)p[5] | (((u32)p[6] & 0xf0) << 8);
}

int lace_vmx_precheck_current(void)
{
	u32 a, b, c, d, lo, hi;
	u64 ept_cap;

	lace_cpuid_count(1, 0, &a, &b, &c, &d);
	if (!(c & (1u << 5)))
		return -EOPNOTSUPP;

	rdmsr(MSR_IA32_FEATURE_CONTROL, lo, hi);
	/* bit0=已锁定，bit2=允许在 SMX 之外执行 VMXON（0x5 即锁定且允许） */
	if ((lo & 1) && !(lo & 4))
		return -EOPNOTSUPP;

	rdmsr(MSR_IA32_VMX_PROCBASED_CTLS2, lo, hi);
	if (!(hi & LACE_SECONDARY_ENABLE_EPT))
		return -EOPNOTSUPP;

	ept_cap = lace_msr(MSR_IA32_VMX_EPT_VPID_CAP);
	/* bit6: 4 级页表；bit14: WB 内存类型 */
	if (!(ept_cap & (1ULL << 6)) || !(ept_cap & (1ULL << 14)))
		return -EOPNOTSUPP;

	return 0;
}

int lace_vmx_alloc_cpu(struct lace_vmx_cpu *c)
{
	memset(c, 0, sizeof(*c));

	/* VMXON/VMCS 区域强制放在 4GB 以下：部分嵌套虚拟化实现只接受低 4GB */
	c->vmxon = (u8 *)__get_free_page(GFP_KERNEL | __GFP_ZERO | GFP_DMA32);
	c->vmcs = (u8 *)__get_free_page(GFP_KERNEL | __GFP_ZERO | GFP_DMA32);
	c->msr_bitmap = (u8 *)__get_free_page(GFP_KERNEL | __GFP_ZERO);
	c->io_bitmap = (u8 *)__get_free_pages(GFP_KERNEL | __GFP_ZERO, 1);
	c->host_stack = (u8 *)__get_free_pages(GFP_KERNEL, 2);
	if (!c->vmxon || !c->vmcs || !c->msr_bitmap || !c->io_bitmap ||
	    !c->host_stack) {
		lace_vmx_free_cpu(c);
		return -ENOMEM;
	}

	c->vmxon_pa = (u64)virt_to_phys(c->vmxon);
	c->vmcs_pa = (u64)virt_to_phys(c->vmcs);
	c->msr_bitmap_pa = (u64)virt_to_phys(c->msr_bitmap);
	c->io_bitmap_pa = (u64)virt_to_phys(c->io_bitmap);
	/* 退出时栈顶保持 16 字节对齐：压入 15 个寄存器后仍对齐 */
	c->host_rsp = (u64)(c->host_stack + 4 * PAGE_SIZE - 8);
	return 0;
}

void lace_vmx_free_cpu(struct lace_vmx_cpu *c)
{
	if (c->vmxon)
		free_page((unsigned long)c->vmxon);
	if (c->vmcs)
		free_page((unsigned long)c->vmcs);
	if (c->msr_bitmap)
		free_page((unsigned long)c->msr_bitmap);
	if (c->io_bitmap)
		free_pages((unsigned long)c->io_bitmap, 1);
	if (c->host_stack)
		free_pages((unsigned long)c->host_stack, 2);
	memset(c, 0, sizeof(*c));
}

static int lace_vmcs_setup(struct lace_vmx_cpu *c)
{
	struct desc_ptr gdtr, idtr;
	u32 pin, proc, sec, exitc, entryc, wanted;
	u64 cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1;
	u64 guest_cr0, guest_cr4, host_cr4;
	u64 tr_base, ldtr_base;
	u32 tr_limit, tr_ar, ldtr_limit, ldtr_ar;
	u16 tr = lace_seg_tr(), ldtr = lace_seg_ldtr();
	u16 cs = lace_seg_cs(), ss = lace_seg_ss(), ds = lace_seg_ds();
	u16 es = lace_seg_es(), fs = lace_seg_fs(), gs = lace_seg_gs();
	u32 ds_ar, es_ar, fs_ar, gs_ar;

	lace_read_gdtr(&gdtr);
	lace_read_idtr(&idtr);
	lace_gdt_desc(tr, &tr_base, &tr_limit, &tr_ar);
	lace_gdt_desc(ldtr, &ldtr_base, &ldtr_limit, &ldtr_ar);

	cr0_fixed0 = lace_msr(MSR_IA32_VMX_CR0_FIXED0);
	cr0_fixed1 = lace_msr(MSR_IA32_VMX_CR0_FIXED1);
	cr4_fixed0 = lace_msr(MSR_IA32_VMX_CR4_FIXED0);
	cr4_fixed1 = lace_msr(MSR_IA32_VMX_CR4_FIXED1);

	guest_cr0 = (lace_cr0() | cr0_fixed0) & cr0_fixed1;
	guest_cr4 = (lace_cr4() | cr4_fixed0) & cr4_fixed1;
	guest_cr4 &= ~X86_CR4_VMXE; /* guest 不应看到 VMX 位 */
	host_cr4 = lace_cr4() | X86_CR4_VMXE;

	/*
	 * 64 位下 DS/ES/FS/GS 的 selector 常常是 0，此时必须把 AR 的
	 * unusable 位置 1，否则 VM entry 会以“无效 guest 状态”失败。
	 * FS/GS 的 base 仍然来自 MSR，CPU 在 64 位下照常使用。
	 */
	ds_ar = ds ? 0xc093 : 0x10000;
	es_ar = es ? 0xc093 : 0x10000;
	fs_ar = fs ? 0xc093 : 0x10000;
	gs_ar = gs ? 0xc093 : 0x10000;

	/* ---- 控制字段 ---- */
	wanted = LACE_CPU_BASED_USE_IO_BITMAPS | LACE_CPU_BASED_USE_MSR_BITMAPS |
		 LACE_CPU_BASED_ACTIVATE_SEC;
	proc = lace_adjust_ctls(wanted, MSR_IA32_VMX_PROCBASED_CTLS);
	if ((wanted & ~proc) != 0)
		return -EOPNOTSUPP;

	pin = lace_adjust_ctls(0, MSR_IA32_VMX_PINBASED_CTLS);
	/*
	 * 这些是“启用型”二级控制：不打开的话，guest 执行 RDTSCP/INVPCID/
	 * XSAVES/UMWAIT 等指令会直接 #UD。CPU 不支持时 adjust 会丢弃该位，
	 * 而 CPUID 也不会向 guest 暴露该特性。
	 */
	wanted = LACE_SECONDARY_ENABLE_EPT | LACE_SECONDARY_ENABLE_RDTSCP |
		 LACE_SECONDARY_ENABLE_INVPCID | LACE_SECONDARY_ENABLE_XSAVES |
		 LACE_SECONDARY_ENABLE_USR_WAIT_PAUSE;
	sec = lace_adjust_ctls(wanted, MSR_IA32_VMX_PROCBASED_CTLS2);
	if (!(sec & LACE_SECONDARY_ENABLE_EPT))
		return -EOPNOTSUPP;

	wanted = LACE_VM_EXIT_IA32E_MODE | LACE_VM_EXIT_SAVE_PAT |
		 LACE_VM_EXIT_LOAD_PAT | LACE_VM_EXIT_SAVE_EFER |
		 LACE_VM_EXIT_LOAD_EFER;
	exitc = lace_adjust_ctls(wanted, MSR_IA32_VMX_EXIT_CTLS);
	if ((wanted & ~exitc) != 0)
		return -EOPNOTSUPP;

	wanted = LACE_VM_ENTRY_IA32E_MODE | LACE_VM_ENTRY_LOAD_PAT |
		 LACE_VM_ENTRY_LOAD_EFER;
	entryc = lace_adjust_ctls(wanted, MSR_IA32_VMX_ENTRY_CTLS);
	if ((wanted & ~entryc) != 0)
		return -EOPNOTSUPP;

	lace_vmwrite(LACE_VMCS_PIN_BASED_CTLS, pin);
	lace_vmwrite(LACE_VMCS_CPU_BASED_CTLS, proc);
	lace_vmwrite(LACE_VMCS_SECONDARY_CTLS, sec);
	lace_vmwrite(LACE_VMCS_EXIT_CTLS, exitc);
	lace_vmwrite(LACE_VMCS_ENTRY_CTLS, entryc);

	lace_vmwrite(LACE_VMCS_EXCEPTION_BITMAP, 0);
	lace_vmwrite(LACE_VMCS_PF_ERROR_MASK, 0);
	lace_vmwrite(LACE_VMCS_PF_ERROR_MATCH, 0);
	lace_vmwrite(LACE_VMCS_CR3_TARGET_COUNT, 0);

	lace_vmwrite(LACE_VMCS_IO_BITMAP_A, c->io_bitmap_pa);
	lace_vmwrite(LACE_VMCS_IO_BITMAP_B, c->io_bitmap_pa + PAGE_SIZE);
	lace_vmwrite(LACE_VMCS_MSR_BITMAP, c->msr_bitmap_pa);
	lace_vmwrite(LACE_VMCS_EPTP, lace_ept_pointer());
	lace_vmwrite(LACE_VMCS_VMCS_LINK_POINTER, ~0ULL);

	lace_vmwrite(LACE_VMCS_EXIT_MSR_STORE_COUNT, 0);
	lace_vmwrite(LACE_VMCS_EXIT_MSR_LOAD_COUNT, 0);
	lace_vmwrite(LACE_VMCS_ENTRY_MSR_LOAD_COUNT, 0);
	lace_vmwrite(LACE_VMCS_ENTRY_INTR_INFO, 0);
	lace_vmwrite(LACE_VMCS_ENTRY_EXCEPTION_ERROR, 0);
	lace_vmwrite(LACE_VMCS_ENTRY_INSTRUCTION_LEN, 0);
	lace_vmwrite(LACE_VMCS_TPR_THRESHOLD, 0);

	/* ---- guest 段 ---- */
	lace_vmwrite(LACE_VMCS_GUEST_ES_SELECTOR, es);
	lace_vmwrite(LACE_VMCS_GUEST_CS_SELECTOR, cs);
	lace_vmwrite(LACE_VMCS_GUEST_SS_SELECTOR, ss);
	lace_vmwrite(LACE_VMCS_GUEST_DS_SELECTOR, ds);
	lace_vmwrite(LACE_VMCS_GUEST_FS_SELECTOR, fs);
	lace_vmwrite(LACE_VMCS_GUEST_GS_SELECTOR, gs);
	lace_vmwrite(LACE_VMCS_GUEST_LDTR_SELECTOR, ldtr);
	lace_vmwrite(LACE_VMCS_GUEST_TR_SELECTOR, tr);

	lace_vmwrite(LACE_VMCS_GUEST_ES_BASE, 0);
	lace_vmwrite(LACE_VMCS_GUEST_CS_BASE, 0);
	lace_vmwrite(LACE_VMCS_GUEST_SS_BASE, 0);
	lace_vmwrite(LACE_VMCS_GUEST_DS_BASE, 0);
	lace_vmwrite(LACE_VMCS_GUEST_FS_BASE, lace_msr(MSR_FS_BASE));
	lace_vmwrite(LACE_VMCS_GUEST_GS_BASE, lace_msr(MSR_GS_BASE));
	lace_vmwrite(LACE_VMCS_GUEST_LDTR_BASE, ldtr_base);
	lace_vmwrite(LACE_VMCS_GUEST_TR_BASE, tr_base);
	lace_vmwrite(LACE_VMCS_GUEST_GDTR_BASE, gdtr.address);
	lace_vmwrite(LACE_VMCS_GUEST_IDTR_BASE, idtr.address);

	lace_vmwrite(LACE_VMCS_GUEST_ES_LIMIT, 0xffffffff);
	lace_vmwrite(LACE_VMCS_GUEST_CS_LIMIT, 0xffffffff);
	lace_vmwrite(LACE_VMCS_GUEST_SS_LIMIT, 0xffffffff);
	lace_vmwrite(LACE_VMCS_GUEST_DS_LIMIT, 0xffffffff);
	lace_vmwrite(LACE_VMCS_GUEST_FS_LIMIT, 0xffffffff);
	lace_vmwrite(LACE_VMCS_GUEST_GS_LIMIT, 0xffffffff);
	lace_vmwrite(LACE_VMCS_GUEST_LDTR_LIMIT, ldtr_limit);
	lace_vmwrite(LACE_VMCS_GUEST_TR_LIMIT, tr_limit);
	lace_vmwrite(LACE_VMCS_GUEST_GDTR_LIMIT, gdtr.size);
	lace_vmwrite(LACE_VMCS_GUEST_IDTR_LIMIT, idtr.size);

	lace_vmwrite(LACE_VMCS_GUEST_ES_AR, es_ar);
	lace_vmwrite(LACE_VMCS_GUEST_CS_AR, 0xa09b);
	lace_vmwrite(LACE_VMCS_GUEST_SS_AR, 0xc093);
	lace_vmwrite(LACE_VMCS_GUEST_DS_AR, ds_ar);
	lace_vmwrite(LACE_VMCS_GUEST_FS_AR, fs_ar);
	lace_vmwrite(LACE_VMCS_GUEST_GS_AR, gs_ar);
	lace_vmwrite(LACE_VMCS_GUEST_LDTR_AR, ldtr_ar);
	lace_vmwrite(LACE_VMCS_GUEST_TR_AR, tr_ar);

	lace_vmwrite(LACE_VMCS_GUEST_INTERRUPTIBILITY, 0);
	lace_vmwrite(LACE_VMCS_GUEST_ACTIVITY_STATE, 0);
	lace_vmwrite(LACE_VMCS_GUEST_SMBASE, 0);
	lace_vmwrite(LACE_VMCS_GUEST_SYSENTER_CS, lace_msr(MSR_IA32_SYSENTER_CS));
	lace_vmwrite(LACE_VMCS_GUEST_SYSENTER_ESP,
		     lace_msr(MSR_IA32_SYSENTER_ESP));
	lace_vmwrite(LACE_VMCS_GUEST_SYSENTER_EIP,
		     lace_msr(MSR_IA32_SYSENTER_EIP));

	lace_vmwrite(LACE_VMCS_GUEST_CR0, guest_cr0);
	lace_vmwrite(LACE_VMCS_GUEST_CR3, lace_cr3());
	lace_vmwrite(LACE_VMCS_GUEST_CR4, guest_cr4);
	lace_vmwrite(LACE_VMCS_GUEST_DR7, lace_dr7());
	lace_vmwrite(LACE_VMCS_GUEST_RSP, 0);
	lace_vmwrite(LACE_VMCS_GUEST_RIP, (u64)lace_vmx_guest_resume);
	lace_vmwrite(LACE_VMCS_GUEST_RFLAGS, 0x2);
	lace_vmwrite(LACE_VMCS_GUEST_PENDING_DBG, 0);
	lace_vmwrite(LACE_VMCS_GUEST_PAT, lace_msr(MSR_IA32_PAT));
	lace_vmwrite(LACE_VMCS_GUEST_EFER, lace_msr(MSR_EFER));

	/* ---- host 段 ---- */
	/*
	 * host CR3 必须指向常驻的内核页表，而不是启动时那个进程的 PGD：
	 * 进程退出后 PGD 会被释放，host 再执行退出处理就会踩到野指针。
	 */
	lace_vmwrite(LACE_VMCS_HOST_CR0, lace_cr0());
	lace_vmwrite(LACE_VMCS_HOST_CR3, lace_host_cr3);
	lace_vmwrite(LACE_VMCS_HOST_CR4, host_cr4);
	lace_vmwrite(LACE_VMCS_HOST_FS_BASE, lace_msr(MSR_FS_BASE));
	lace_vmwrite(LACE_VMCS_HOST_GS_BASE, lace_msr(MSR_GS_BASE));
	lace_vmwrite(LACE_VMCS_HOST_TR_BASE, tr_base);
	lace_vmwrite(LACE_VMCS_HOST_GDTR_BASE, gdtr.address);
	lace_vmwrite(LACE_VMCS_HOST_IDTR_BASE, idtr.address);
	lace_vmwrite(LACE_VMCS_HOST_SYSENTER_CS, lace_msr(MSR_IA32_SYSENTER_CS));
	lace_vmwrite(LACE_VMCS_HOST_SYSENTER_ESP,
		     lace_msr(MSR_IA32_SYSENTER_ESP));
	lace_vmwrite(LACE_VMCS_HOST_SYSENTER_EIP,
		     lace_msr(MSR_IA32_SYSENTER_EIP));
	lace_vmwrite(LACE_VMCS_HOST_PAT, lace_msr(MSR_IA32_PAT));
	lace_vmwrite(LACE_VMCS_HOST_EFER, lace_msr(MSR_EFER));
	lace_vmwrite(LACE_VMCS_HOST_RSP, c->host_rsp);
	lace_vmwrite(LACE_VMCS_HOST_RIP, (u64)lace_vmx_exit_entry);

	lace_vmwrite(LACE_VMCS_HOST_ES_SELECTOR, __KERNEL_DS);
	lace_vmwrite(LACE_VMCS_HOST_CS_SELECTOR, __KERNEL_CS);
	lace_vmwrite(LACE_VMCS_HOST_SS_SELECTOR, __KERNEL_DS);
	lace_vmwrite(LACE_VMCS_HOST_DS_SELECTOR, __KERNEL_DS);
	lace_vmwrite(LACE_VMCS_HOST_FS_SELECTOR, 0);
	lace_vmwrite(LACE_VMCS_HOST_GS_SELECTOR, 0);
	lace_vmwrite(LACE_VMCS_HOST_TR_SELECTOR, tr);

	lace_vmwrite(LACE_VMCS_CR0_GUEST_HOST_MASK, 0);
	lace_vmwrite(LACE_VMCS_CR4_GUEST_HOST_MASK, 0);
	lace_vmwrite(LACE_VMCS_CR0_READ_SHADOW, guest_cr0);
	lace_vmwrite(LACE_VMCS_CR4_READ_SHADOW, guest_cr4);

	return 0;
}

static void lace_advance_rip(void)
{
	u32 len = (u32)lace_vmread(LACE_VMCS_EXIT_INSTRUCTION_LEN);
	u64 rip = lace_vmread(LACE_VMCS_GUEST_RIP);

	lace_vmwrite(LACE_VMCS_GUEST_RIP, rip + len);
}

static void lace_handle_ept_violation(struct lace_guest_regs *regs)
{
	u64 gpa = lace_vmread(LACE_VMCS_GUEST_PHYSICAL_ADDRESS);
	u64 qual = lace_vmread(LACE_VMCS_EXIT_QUALIFICATION);
	u64 lin = lace_vmread(LACE_VMCS_GUEST_LINEAR_ADDRESS);
	u64 cr2;
	u32 err;

	(void)regs;
	atomic64_inc(&lace_stats.ept_violations);
	atomic64_set(&lace_stats.last_gpa, gpa);
	atomic64_set(&lace_stats.last_qual, qual);
	atomic64_set(&lace_stats.last_cpu, smp_processor_id());

	if (qual & 2) { /* write */
		atomic64_inc(&lace_stats.blocked_writes);
		err = 0x3; /* P=1, W=1 */
		pr_emerg_ratelimited(
			"HPYC-EPT: blocked kernel code write gpa=0x%llx cpu=%d\n",
			(unsigned long long)gpa, smp_processor_id());
	} else if (qual & 4) { /* execute */
		atomic64_inc(&lace_stats.blocked_exec);
		err = 0x11; /* P=1, I/D=1 */
		pr_emerg_ratelimited(
			"HPYC-EPT: blocked execute of protected page gpa=0x%llx cpu=%d\n",
			(unsigned long long)gpa, smp_processor_id());
	} else {
		err = 0x0; /* P=0 */
	}

	cr2 = (qual & (1ULL << 7)) ? lin : gpa;
	asm volatile("mov %0,%%cr2" ::"r"(cr2) : "memory");

	/* vector 14 (#PF)，type=3 硬件异常，bit11 携带错误码 */
	lace_vmwrite(LACE_VMCS_ENTRY_INTR_INFO, 0x00000b0eULL);
	lace_vmwrite(LACE_VMCS_ENTRY_EXCEPTION_ERROR, err);
	atomic64_inc(&lace_stats.faults_injected);
}

static void lace_fatal(const char *what, u64 gpa)
{
	pr_emerg("hpyc_hv_vmm: %s, gpa=0x%llx cpu=%d\n", what,
		 (unsigned long long)gpa, smp_processor_id());
	for (;;)
		cpu_relax();
}

void lace_vmexit_dispatch(struct lace_guest_regs *regs)
{
	u32 reason = (u32)lace_vmread(LACE_VMCS_EXIT_REASON) & 0xffff;

	atomic64_inc(&lace_stats.exits);

	switch (reason) {
	case LACE_EXIT_EPT_VIOLATION:
		lace_handle_ept_violation(regs);
		break;
	case LACE_EXIT_VMCALL:
		lace_advance_rip();
		break;
	case LACE_EXIT_XSETBV: {
		/* 指令被拦截时尚未生效，这里在 root 里真实执行一次 */
		u32 lo = (u32)regs->rax, hi = (u32)regs->rdx;
		u32 idx = (u32)regs->rcx;

		asm volatile("xsetbv" ::"a"(lo), "d"(hi), "c"(idx));
		lace_advance_rip();
		break;
	}
	case LACE_EXIT_EPT_MISCONFIG:
		lace_fatal("EPT misconfiguration",
			   lace_vmread(LACE_VMCS_GUEST_PHYSICAL_ADDRESS));
		break;
	case LACE_EXIT_TRIPLE_FAULT:
		lace_fatal("guest triple fault", 0);
		break;
	case LACE_EXIT_SHUTDOWN:
		lace_fatal("guest shutdown", 0);
		break;
	default:
		atomic64_inc(&lace_stats.unknown_exits);
		/* 未配置拦截的退出不应出现；前进 RIP 避免死循环 */
		lace_advance_rip();
		break;
	}
}

void lace_vmx_boot_cpu(void *info)
{
	struct lace_vmx_cpu *c = this_cpu_ptr(lace_cpus);
	u32 lo, hi;
	u64 basic;
	u32 rev;
	int err;
	int entered = 0;

	(void)info;
	if (atomic_read(&lace_vmm_abort))
		return;
	if (c->launched)
		return;

	lace_cr4_enable_vmxe();

	rdmsr(MSR_IA32_FEATURE_CONTROL, lo, hi);
	if (!(lo & 1)) {
		wrmsr(MSR_IA32_FEATURE_CONTROL, lo | 0x5, hi);
		rdmsr(MSR_IA32_FEATURE_CONTROL, lo, hi);
	}
	if (!(lo & 4)) {
		c->error = -EOPNOTSUPP;
		atomic_set(&lace_vmm_abort, 1);
		return;
	}

	basic = lace_msr(MSR_IA32_VMX_BASIC);
	rev = (u32)(basic & 0x7fffffff);
	*(u32 *)c->vmxon = rev;
	*(u32 *)c->vmcs = rev;

	err = lace_vmxon(c->vmxon_pa);
	if (err) {
		static const u32 try_revs[] = { 1, 0x1a, 0x1d, 0x1e, 0x20, 0x0 };
		u32 orig = rev;
		unsigned int i;

		pr_err("hpyc_hv_vmm: cpu%d VMXON 失败 fc=0x%x cr0=0x%lx cr4=0x%lx pa=0x%llx rev=0x%x mem=0x%x\n",
		       smp_processor_id(), lo, lace_cr0(), lace_cr4(),
		       (unsigned long long)c->vmxon_pa, rev,
		       *(u32 *)c->vmxon);

		for (i = 0; i < ARRAY_SIZE(try_revs); i++) {
			if (try_revs[i] == orig)
				continue;
			*(u32 *)c->vmxon = try_revs[i];
			if (lace_vmxon(c->vmxon_pa))
				continue;
			pr_err("hpyc_hv_vmm: cpu%d 修订号 0x%x 可用（原 0x%x）\n",
			       smp_processor_id(), try_revs[i], orig);
			lace_vmxoff();
			rev = try_revs[i];
			*(u32 *)c->vmxon = rev;
			*(u32 *)c->vmcs = rev;
			if (!lace_vmxon(c->vmxon_pa)) {
				err = 0;
				break;
			}
			err = -EIO;
		}
		if (err) {
			*(u32 *)c->vmxon = orig;
			pr_err("hpyc_hv_vmm: cpu%d 所有候选修订号均被拒绝\n",
			       smp_processor_id());
			/* 未进入 VMX root，清掉 VMXE，避免影响后续 KVM/重试 */
			lace_cr4_disable_vmxe();
		}
	}
	if (err)
		goto fail;
	entered = 1;

	err = lace_vmclear(c->vmcs_pa);
	if (err) {
		pr_err("hpyc_hv_vmm: cpu%d VMCLEAR 失败\n", smp_processor_id());
		goto fail;
	}
	err = lace_vmptrld(c->vmcs_pa);
	if (err) {
		pr_err("hpyc_hv_vmm: cpu%d VMPTRLD 失败\n", smp_processor_id());
		goto fail;
	}
	err = lace_vmcs_setup(c);
	if (err) {
		pr_err("hpyc_hv_vmm: cpu%d VMCS 初始化失败 %d\n",
		       smp_processor_id(), err);
		goto fail;
	}

	c->launched = 1;
	if (lace_vmx_launch()) {
		/* 仍然在 root：VMLAUNCH 失败，读出精确原因便于排查 */
		c->vm_error = (u32)lace_vmread(LACE_VMCS_VM_INSTRUCTION_ERROR);
		c->error = -EIO;
		c->launched = 0;
		pr_err("hpyc_hv_vmm: cpu%d VMLAUNCH 失败 vmerr=%u\n",
		       smp_processor_id(), c->vm_error);
		if (entered)
			lace_vmxoff();
		atomic_set(&lace_vmm_abort, 1);
	}
	return;

fail:
	c->error = err;
	if (entered)
		lace_vmxoff();
	atomic_set(&lace_vmm_abort, 1);
}
