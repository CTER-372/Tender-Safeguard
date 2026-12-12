// SPDX-License-Identifier: GPL-2.0
/*
 * HPYC 内核内存扫描：
 * 借助 access_process_vm() 在目标进程地址空间中搜索字节特征，
 * 用于发现无文件内存马、注入 shellcode、解密后的 payload 等。
 * 仅在进程上下文（Generic Netlink doit）中调用。
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/pid.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "hpyc_kmod.h"

#define LACE_SCAN_CHUNK     4096UL
#define LACE_SCAN_MAX_RANGES 8192
#define LACE_SCAN_TOTAL_MAX (256UL << 20) /* 单次最多扫描 256MB */
#define LACE_SCAN_RANGE_MAX (512UL << 20) /* 跳过单个超大映射 */

struct lace_range {
	unsigned long start;
	unsigned long end;
};

static void lace_search_buffer(const lace_u8 *buf, size_t len,
			       const lace_u8 *pattern, size_t plen,
			       unsigned long base,
			       struct lace_scan_hit *hits, u32 max_hits,
			       u32 *n_hits, bool *full)
{
	size_t i;

	if (plen == 0 || len < plen)
		return;

	for (i = 0; i + plen <= len; i++) {
		if (buf[i] != pattern[0])
			continue;
		if (memcmp(buf + i, pattern, plen) != 0)
			continue;

		if (*n_hits < max_hits) {
			hits[*n_hits].addr = (lace_u64)(base + i);
			hits[*n_hits].len = (lace_u32)plen;
			hits[*n_hits].reserved = 0;
			(*n_hits)++;
		}
		if (*n_hits >= max_hits) {
			*full = true;
			return;
		}
		i += plen - 1;
	}
}

int lace_scan_process(u32 pid, const lace_u8 *pattern, u32 plen,
		      struct lace_scan_hit *hits, u32 max_hits, u32 *n_hits)
{
	struct lace_range *ranges = NULL;
	struct task_struct *task = NULL;
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	lace_u8 *buf = NULL;
	unsigned long total = 0;
	u32 nr = 0, i;
	bool full = false;
	int ret = 0;

	if (!pid || !pattern || !plen || plen > LACE_MAX_PATTERN ||
	    !hits || !max_hits || !n_hits)
		return -EINVAL;
	*n_hits = 0;

	rcu_read_lock();
	{
		struct pid *p = find_vpid(pid);

		if (p)
			task = pid_task(p, PIDTYPE_PID);
		if (task)
			get_task_struct(task);
	}
	rcu_read_unlock();

	if (!task)
		return -ESRCH;

	mm = get_task_mm(task);
	if (!mm) {
		ret = -EINVAL;
		goto out_task;
	}

	ranges = kvmalloc_array(LACE_SCAN_MAX_RANGES, sizeof(*ranges),
				GFP_KERNEL);
	buf = kmalloc(LACE_SCAN_CHUNK, GFP_KERNEL);
	if (!ranges || !buf) {
		ret = -ENOMEM;
		goto out_mm;
	}

	mmap_read_lock(mm);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
#else
	{
		for (vma = mm->mmap; vma; vma = vma->vm_next) {
#endif
			unsigned long start = vma->vm_start;
			unsigned long end = vma->vm_end;

			if (nr >= LACE_SCAN_MAX_RANGES)
				break;
			if (start >= end)
				continue;
			/* 只扫描用户可读、非 IO 的映射 */
			if (!(vma->vm_flags & VM_READ))
				continue;
			if (vma->vm_flags & VM_IO)
				continue;
			if (end - start > LACE_SCAN_RANGE_MAX)
				continue;

			ranges[nr].start = start;
			ranges[nr].end = end;
			nr++;
		}
	}
	mmap_read_unlock(mm);

	for (i = 0; i < nr && !full; i++) {
		unsigned long pos = ranges[i].start;
		unsigned long end = ranges[i].end;

		while (pos < end) {
			size_t want = end - pos;
			int got;

			if (want > LACE_SCAN_CHUNK)
				want = LACE_SCAN_CHUNK;

			got = access_process_vm(task, pos, buf, (int)want, 0);
			if (got > 0) {
				lace_search_buffer(buf, (size_t)got, pattern,
						   plen, pos, hits, max_hits,
						   n_hits, &full);
				total += (unsigned long)got;
			}

			if (full || total >= LACE_SCAN_TOTAL_MAX)
				break;
			/* 保留 plen-1 字节重叠，避免跨块特征漏检 */
			if (want > plen - 1)
				pos += want - (plen - 1);
			else
				pos += 1;
		}
	}

	if (total >= LACE_SCAN_TOTAL_MAX)
		ret = 0; /* 部分扫描，不视为错误 */

out_mm:
	if (buf)
		kfree(buf);
	if (ranges)
		kvfree(ranges);
	mmput(mm);
out_task:
	put_task_struct(task);
	return ret;
}
