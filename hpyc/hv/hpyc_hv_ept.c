// SPDX-License-Identifier: GPL-2.0
/*
 * HPYC EPT 策略层
 *
 * 构建 4 级 EPT：先把整个 guest 物理地址空间按 2MB 恒等映射为 RWX/WB，
 * 再把设备区间覆盖为 UC，最后把内核代码段拆成 4K 粒度的 RX、只读数据段
 * 拆成 4K 粒度的 R。内核代码页从此在硬件层面不可写。
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/ioport.h>
#include <linux/string.h>
#include <asm/io.h>

#include "hpyc_hv_vmm.h"

#define LACE_EPT_MAX_PAGES 4096
#define LACE_SIZE_2M (2ULL * 1024 * 1024)
#define LACE_SIZE_4K (4ULL * 1024)

static unsigned long ept_pages[LACE_EPT_MAX_PAGES];
static int ept_npages;

static u64 *ept_pml4;
static u64 ept_pml4_pa;

static u64 ept_code_start, ept_code_end;
static u64 ept_rodata_start, ept_rodata_end;
static u64 ept_selftest_gpa;

u64 lace_ept_pointer(void)
{
	/* bits 2:0 = WB，bits 5:3 = 4 级页表（3） */
	return (ept_pml4_pa & LACE_EPT_PAGE_MASK) | 6ULL | (3ULL << 3);
}

u64 lace_ept_selftest_gpa(void)
{
	return ept_selftest_gpa;
}

static void *lace_ept_alloc_page(void)
{
	unsigned long p;

	if (ept_npages >= LACE_EPT_MAX_PAGES)
		return NULL;
	p = __get_free_page(GFP_KERNEL | __GFP_ZERO);
	if (!p)
		return NULL;
	ept_pages[ept_npages++] = p;
	return (void *)p;
}

static inline u64 *lace_ept_table(u64 entry)
{
	return (u64 *)__va(entry & LACE_EPT_PAGE_MASK);
}

/*
 * 取 4K 叶子的 PTE 指针。alloc=1 时按需分配中间页表，并把 2MB 大页
 * 拆分成 512 个 4K 页表项。
 */
static u64 *lace_ept_pte(u64 gpa, int alloc)
{
	unsigned int i4 = (gpa >> 39) & 0x1ff;
	unsigned int i3 = (gpa >> 30) & 0x1ff;
	unsigned int i2 = (gpa >> 21) & 0x1ff;
	unsigned int i1 = (gpa >> 12) & 0x1ff;
	u64 *pdpt, *pd, *pt;

	if (!ept_pml4)
		return NULL;
	if (!ept_pml4[i4]) {
		void *p;

		if (!alloc)
			return NULL;
		p = lace_ept_alloc_page();
		if (!p)
			return NULL;
		ept_pml4[i4] = (u64)virt_to_phys(p) |
			       LACE_EPT_R | LACE_EPT_W | LACE_EPT_X;
	}
	pdpt = lace_ept_table(ept_pml4[i4]);

	if (!pdpt[i3]) {
		void *p;

		if (!alloc)
			return NULL;
		p = lace_ept_alloc_page();
		if (!p)
			return NULL;
		pdpt[i3] = (u64)virt_to_phys(p) |
			   LACE_EPT_R | LACE_EPT_W | LACE_EPT_X;
	}
	pd = lace_ept_table(pdpt[i3]);

	if (pd[i2] & LACE_EPT_PS) {
		u64 base = pd[i2] & LACE_EPT_PAGE_MASK;
		u64 attrs = pd[i2] & 0x7f; /* R/W/X/MT，去掉 PS 与地址 */
		void *p;

		if (!alloc)
			return NULL;
		p = lace_ept_alloc_page();
		if (!p)
			return NULL;
		pt = (u64 *)p;
		for (i1 = 0; i1 < 512; i1++)
			pt[i1] = (base + (u64)i1 * LACE_SIZE_4K) | attrs;
		pd[i2] = (u64)virt_to_phys(p) |
			 LACE_EPT_R | LACE_EPT_W | LACE_EPT_X;
	} else if (!pd[i2]) {
		void *p;

		if (!alloc)
			return NULL;
		p = lace_ept_alloc_page();
		if (!p)
			return NULL;
		pd[i2] = (u64)virt_to_phys(p) |
			 LACE_EPT_R | LACE_EPT_W | LACE_EPT_X;
	}

	pt = lace_ept_table(pd[i2]);
	return &pt[i1];
}

static int lace_ept_map_2m(u64 start, u64 end, u64 attr)
{
	u64 gpa;

	for (gpa = start; gpa < end; gpa += LACE_SIZE_2M) {
		unsigned int i4 = (gpa >> 39) & 0x1ff;
		unsigned int i3 = (gpa >> 30) & 0x1ff;
		unsigned int i2 = (gpa >> 21) & 0x1ff;
		u64 *pdpt, *pd;

		if (!ept_pml4[i4]) {
			void *p = lace_ept_alloc_page();

			if (!p)
				return -ENOMEM;
			ept_pml4[i4] = (u64)virt_to_phys(p) |
				       LACE_EPT_R | LACE_EPT_W | LACE_EPT_X;
		}
		pdpt = lace_ept_table(ept_pml4[i4]);
		if (!pdpt[i3]) {
			void *p = lace_ept_alloc_page();

			if (!p)
				return -ENOMEM;
			pdpt[i3] = (u64)virt_to_phys(p) |
				   LACE_EPT_R | LACE_EPT_W | LACE_EPT_X;
		}
		pd = lace_ept_table(pdpt[i3]);
		/* 已经拆成 4K 页表时不要用大页覆盖 */
		if (!(pd[i2] & LACE_EPT_PS) && pd[i2])
			continue;
		pd[i2] = (gpa & LACE_EPT_PAGE_MASK) | attr | LACE_EPT_PS;
	}
	return 0;
}

static int lace_ept_map_4k(u64 start, u64 end, u64 attr)
{
	u64 gpa;

	start = ALIGN(start, LACE_SIZE_4K);
	end = ALIGN_DOWN(end, LACE_SIZE_4K);
	for (gpa = start; gpa < end; gpa += LACE_SIZE_4K) {
		u64 *pte = lace_ept_pte(gpa, 1);

		if (!pte)
			return -ENOMEM;
		*pte = (gpa & LACE_EPT_PAGE_MASK) | attr;
	}
	return 0;
}

/* 设备区间：头尾 4K、主体 2MB，全部 UC、可读写不可执行 */
static int lace_ept_map_device(u64 start, u64 end)
{
	u64 s = ALIGN(start, LACE_SIZE_2M);
	u64 e = ALIGN_DOWN(end, LACE_SIZE_2M);
	u64 uc = LACE_EPT_R | LACE_EPT_W | LACE_EPT_MT_UC;
	int ret = 0;

	if (end <= start)
		return 0;
	if (s >= e)
		return lace_ept_map_4k(start, end, uc);

	if (start < s)
		ret = lace_ept_map_4k(start, min(s, end), uc);
	if (!ret && s < e)
		ret = lace_ept_map_2m(s, e, uc);
	if (!ret && e < end)
		ret = lace_ept_map_4k(max(e, start), end, uc);
	return ret;
}

static void lace_iomem_max(struct resource *root, int depth, u64 *max)
{
	struct resource *p;

	for (p = root->child; p; p = p->sibling) {
		if (!(p->flags & IORESOURCE_MEM))
			continue;
		if (p->end < p->start || p->end == (resource_size_t)-1)
			continue;
		if ((u64)p->end + 1 > *max)
			*max = (u64)p->end + 1;
		if (depth < 8)
			lace_iomem_max(p, depth + 1, max);
	}
}

static void lace_iomem_devices(struct resource *root, int depth)
{
	struct resource *p;

	for (p = root->child; p; p = p->sibling) {
		if (!(p->flags & IORESOURCE_MEM))
			continue;
		if (p->end < p->start || p->end == (resource_size_t)-1)
			continue;
		/* 只处理叶子，父窗口由子资源覆盖 */
		if (!p->child && !(p->flags & IORESOURCE_SYSTEM_RAM))
			lace_ept_map_device((u64)p->start, (u64)p->end + 1);
		if (depth < 8)
			lace_iomem_devices(p, depth + 1);
	}
}

static struct resource *lace_find_res(struct resource *root, const char *name,
				      int depth)
{
	struct resource *p;

	for (p = root->child; p; p = p->sibling) {
		struct resource *hit;

		if (p->name && !strcmp(p->name, name))
			return p;
		if (depth <= 0)
			continue;
		hit = lace_find_res(p, name, depth - 1);
		if (hit)
			return hit;
	}
	return NULL;
}

int lace_ept_build(struct page *selftest_page)
{
	struct resource *code, *rodata;
	u64 max = 0;
	int ret;

	if (ept_pml4)
		return -EBUSY;

	ept_pml4 = (u64 *)lace_ept_alloc_page();
	if (!ept_pml4)
		return -ENOMEM;
	ept_pml4_pa = (u64)virt_to_phys(ept_pml4);

	lace_iomem_max(&iomem_resource, 0, &max);
	if (!max)
		return -ENOENT;
	/* 上限 1TB，避免异常资源导致页表爆炸 */
	if (max > (1ULL << 40))
		max = 1ULL << 40;

	ret = lace_ept_map_2m(0, max, LACE_EPT_R | LACE_EPT_W | LACE_EPT_X |
				       LACE_EPT_MT_WB);
	if (ret)
		return ret;

	lace_iomem_devices(&iomem_resource, 0);

	code = lace_find_res(&iomem_resource, "Kernel code", 8);
	if (!code || code->end <= code->start)
		return -ENOENT;
	ept_code_start = (u64)code->start;
	ept_code_end = (u64)code->end + 1;
	ret = lace_ept_map_4k(ept_code_start, ept_code_end,
			      LACE_EPT_R | LACE_EPT_X | LACE_EPT_MT_WB);
	if (ret)
		return ret;

	rodata = lace_find_res(&iomem_resource, "Kernel rodata", 8);
	if (rodata && rodata->end > rodata->start) {
		ept_rodata_start = (u64)rodata->start;
		ept_rodata_end = (u64)rodata->end + 1;
		ret = lace_ept_map_4k(ept_rodata_start, ept_rodata_end,
				      LACE_EPT_R | LACE_EPT_MT_WB);
		if (ret)
			return ret;
	}

	if (selftest_page) {
		ept_selftest_gpa = (u64)page_to_phys(selftest_page);
		ret = lace_ept_map_4k(ept_selftest_gpa,
				      ept_selftest_gpa + LACE_SIZE_4K,
				      LACE_EPT_R | LACE_EPT_X |
					      LACE_EPT_MT_WB);
		if (ret)
			return ret;
	}

	pr_info("hpyc_hv_vmm: EPT 就绪 code=[0x%llx,0x%llx) rodata=[0x%llx,0x%llx) selftest=0x%llx\n",
		ept_code_start, ept_code_end, ept_rodata_start, ept_rodata_end,
		ept_selftest_gpa);
	return 0;
}

void lace_ept_free(void)
{
	int i;

	for (i = 0; i < ept_npages; i++)
		if (ept_pages[i])
			free_page(ept_pages[i]);
	ept_npages = 0;
	ept_pml4 = NULL;
	ept_pml4_pa = 0;
	ept_code_start = ept_code_end = 0;
	ept_rodata_start = ept_rodata_end = 0;
	ept_selftest_gpa = 0;
}

u64 lace_ept_code_start(void)
{
	return ept_code_start;
}

u64 lace_ept_code_end(void)
{
	return ept_code_end;
}

u64 lace_ept_rodata_start(void)
{
	return ept_rodata_start;
}

u64 lace_ept_rodata_end(void)
{
	return ept_rodata_end;
}
