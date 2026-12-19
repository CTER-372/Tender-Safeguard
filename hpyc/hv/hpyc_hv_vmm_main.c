// SPDX-License-Identifier: GPL-2.0
/*
 * hpyc_hv_vmm - HPYC 宿主微虚拟化层（EPT 内核页保护）
 *
 * 生命周期：
 *   modprobe hpyc_hv_vmm                -> 只加载，/proc 可读，不接管
 *   modprobe hpyc_hv_vmm allow_takeover=1
 *   echo arm > /proc/hpyc_hv_vmm_ctl    -> 所有 CPU 执行 VMXON + VMLAUNCH
 *   卸载：接管后模块引用计数为 1，rmmod 会失败；只能重启虚拟机退出
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/smp.h>
#include <linux/percpu.h>
#include <linux/mutex.h>

#include "hpyc_hv_vmm.h"

struct lace_vmx_cpu __percpu *lace_cpus;
struct hpyc_hv_stats lace_stats;
atomic_t lace_vmm_armed = ATOMIC_INIT(0);
atomic_t lace_vmm_abort = ATOMIC_INIT(0);

static struct page *lace_selftest_page;
static struct proc_dir_entry *lace_status_entry;
static struct proc_dir_entry *lace_ctl_entry;
static DEFINE_MUTEX(lace_arm_lock);

static int allow_takeover = 1;
module_param(allow_takeover, int, 0444);
MODULE_PARM_DESC(allow_takeover,
		 "VMXON 接管策略（1=启动即接管，0=只加载不接管，默认 1）");

static void lace_precheck_cpu(void *info)
{
	struct lace_vmx_cpu *c = this_cpu_ptr(lace_cpus);

	(void)info;
	c->capable = lace_vmx_precheck_current() == 0;
}

static int lace_selftest(void)
{
	char val = 0x5a;
	u64 before;
	int ret;

	if (!atomic_read(&lace_vmm_armed) || !lace_selftest_page)
		return -EINVAL;

	before = atomic64_read(&lace_stats.blocked_writes);
	/* guest 页表可写、EPT 为 RX：写入必须触发 EPT violation */
	ret = put_user((u8)val,
		       (u8 __user *)page_address(lace_selftest_page));
	if (ret == 0)
		return -EIO;
	if (atomic64_read(&lace_stats.blocked_writes) <= before)
		return -EIO;
	return 0;
}

static int lace_arm(void)
{
	int cpu, ret = 0, launched = 0;
	u64 max;

	if (atomic_read(&lace_vmm_armed))
		return 0;
	if (!allow_takeover)
		return -EPERM;

	mutex_lock(&lace_arm_lock);
	if (atomic_read(&lace_vmm_armed)) {
		mutex_unlock(&lace_arm_lock);
		return 0;
	}

	atomic_set(&lace_vmm_abort, 0);
	for_each_possible_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		c->capable = 0;
		c->launched = 0;
		c->error = 0;
	}

	on_each_cpu(lace_precheck_cpu, NULL, 1);
	for_each_online_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		if (!c->capable) {
			pr_err("hpyc_hv_vmm: cpu%d 不具备 VT-x/EPT 条件\n",
			       cpu);
			ret = -EOPNOTSUPP;
			goto out;
		}
	}

	lace_selftest_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!lace_selftest_page) {
		ret = -ENOMEM;
		goto out;
	}

	ret = lace_ept_build(lace_selftest_page);
	if (ret) {
		pr_err("hpyc_hv_vmm: EPT 构建失败 %d\n", ret);
		goto out_free_page;
	}

	pr_info("hpyc_hv_vmm: 开始接管 %d 个 CPU\n", num_online_cpus());
	atomic_set(&lace_vmm_armed, 1);
	on_each_cpu(lace_vmx_boot_cpu, NULL, 1);

	for_each_online_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		if (c->launched)
			launched++;
	}

	if (atomic_read(&lace_vmm_abort)) {
		pr_err("hpyc_hv_vmm: 接管失败 cpu=%d，详见 dmesg\n", launched);
		if (launched) {
			/* 已有 CPU 进入 VMX root，必须禁止卸载 */
			__module_get(THIS_MODULE);
		} else {
			/* 没有任何 CPU 进入 root，清理后允许重试 */
			atomic_set(&lace_vmm_armed, 0);
			if (lace_selftest_page) {
				__free_page(lace_selftest_page);
				lace_selftest_page = NULL;
			}
			lace_ept_free();
		}
		mutex_unlock(&lace_arm_lock);
		return -EIO;
	}

	max = lace_ept_code_end();
	pr_info("hpyc_hv_vmm: 接管完成 cpu=%d code_end=0x%llx\n", launched,
		(unsigned long long)max);

	/* 接管后禁止 rmmod，避免带着 VMX root 状态卸载 */
	__module_get(THIS_MODULE);
	mutex_unlock(&lace_arm_lock);
	return 0;

out_free_page:
	__free_page(lace_selftest_page);
	lace_selftest_page = NULL;
	lace_ept_free();
out:
	if (!atomic_read(&lace_vmm_abort))
		atomic_set(&lace_vmm_armed, 0);
	mutex_unlock(&lace_arm_lock);
	return ret;
}

static int lace_status_show(struct seq_file *m, void *v)
{
	int cpu, launched = 0, capable = 0;

	(void)v;
	for_each_online_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		if (c->launched)
			launched++;
		if (c->capable)
			capable++;
	}

	seq_printf(m, "hpyc_hv_vmm 1.1.0\n");
	seq_printf(m, "state: %s\n",
		   atomic_read(&lace_vmm_armed) ? "armed" : "idle");
	seq_printf(m, "allow_takeover: %d\n", allow_takeover);
	seq_printf(m, "cpus: possible=%d online=%d capable=%d launched=%d\n",
		   num_possible_cpus(), num_online_cpus(), capable, launched);
	seq_printf(m, "ept: code=[0x%llx,0x%llx) rodata=[0x%llx,0x%llx) "
		      "selftest=0x%llx\n",
		   (unsigned long long)lace_ept_code_start(),
		   (unsigned long long)lace_ept_code_end(),
		   (unsigned long long)lace_ept_rodata_start(),
		   (unsigned long long)lace_ept_rodata_end(),
		   (unsigned long long)lace_ept_selftest_gpa());
	seq_printf(m, "exits: %lld ept_violations: %lld blocked_writes: %lld "
		      "blocked_exec: %lld faults_injected: %lld unknown: %lld\n",
		   (long long)atomic64_read(&lace_stats.exits),
		   (long long)atomic64_read(&lace_stats.ept_violations),
		   (long long)atomic64_read(&lace_stats.blocked_writes),
		   (long long)atomic64_read(&lace_stats.blocked_exec),
		   (long long)atomic64_read(&lace_stats.faults_injected),
		   (long long)atomic64_read(&lace_stats.unknown_exits));
	seq_printf(m, "last: cpu=%lld gpa=0x%llx qual=0x%llx\n",
		   (long long)atomic64_read(&lace_stats.last_cpu),
		   (unsigned long long)atomic64_read(&lace_stats.last_gpa),
		   (unsigned long long)atomic64_read(&lace_stats.last_qual));

	for_each_online_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		seq_printf(m, "cpu%d: capable=%d launched=%d error=%d vmerr=%u\n",
			   cpu, c->capable, c->launched, c->error, c->vm_error);
	}
	return 0;
}

static int lace_status_open(struct inode *inode, struct file *file)
{
	return single_open(file, lace_status_show, NULL);
}

static ssize_t lace_ctl_write(struct file *file, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char cmd[64];
	size_t total = count;
	int ret;

	(void)file;
	(void)ppos;
	if (!count || count >= sizeof(cmd))
		return -EINVAL;
	if (copy_from_user(cmd, ubuf, count))
		return -EFAULT;
	cmd[count] = '\0';

	while (count && (cmd[count - 1] == '\n' || cmd[count - 1] == '\r' ||
			 cmd[count - 1] == ' '))
		cmd[--count] = '\0';

	if (!strcmp(cmd, "arm"))
		ret = lace_arm();
	else if (!strcmp(cmd, "selftest"))
		ret = lace_selftest();
	else if (!strcmp(cmd, "off"))
		ret = atomic_read(&lace_vmm_armed) ? -EBUSY : 0;
	else
		ret = -EINVAL;

	return ret ? ret : (ssize_t)total;
}

static const struct proc_ops lace_status_ops = {
	.proc_open = lace_status_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static const struct proc_ops lace_ctl_ops = {
	.proc_write = lace_ctl_write,
};

static int __init hpyc_hv_vmm_init(void)
{
	int cpu, ret;

	lace_cpus = alloc_percpu(struct lace_vmx_cpu);
	if (!lace_cpus)
		return -ENOMEM;

	/* 在进程上下文捕获宿主 CR3，并固定对应页表 */
	lace_vmx_init_host();

	for_each_possible_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		ret = lace_vmx_alloc_cpu(c);
		if (ret) {
			pr_err("hpyc_hv_vmm: cpu%d 资源分配失败 %d\n", cpu,
			       ret);
			goto err_free;
		}
	}

	lace_status_entry = proc_create("hpyc_hv_vmm", 0444, NULL,
					&lace_status_ops);
	lace_ctl_entry = proc_create("hpyc_hv_vmm_ctl", 0200, NULL,
				     &lace_ctl_ops);
	if (!lace_status_entry || !lace_ctl_entry) {
		ret = -ENOMEM;
		goto err_proc;
	}

	/* 默认接管：allow_takeover=1 时启动即执行 VMXON + VMLAUNCH。
	 * 非 VMX 硬件在 CPUID 门处优雅返回，不影响普通启动。 */
	if (allow_takeover) {
		ret = lace_arm();
		if (ret)
			pr_warn("hpyc_hv_vmm: 启动接管失败 %d（非 VMX 硬件或资源不足），继续普通启动\n",
				ret);
	}

	pr_info("hpyc_hv_vmm: loaded (allow_takeover=%d), see /proc/hpyc_hv_vmm\n",
		allow_takeover);
	return 0;

err_proc:
	if (lace_status_entry)
		proc_remove(lace_status_entry);
	if (lace_ctl_entry)
		proc_remove(lace_ctl_entry);
err_free:
	for_each_possible_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		lace_vmx_free_cpu(c);
	}
	free_percpu(lace_cpus);
	lace_cpus = NULL;
	lace_vmx_release_host();
	return ret;
}

static void __exit hpyc_hv_vmm_exit(void)
{
	int cpu;

	proc_remove(lace_status_entry);
	proc_remove(lace_ctl_entry);
	for_each_possible_cpu(cpu) {
		struct lace_vmx_cpu *c = per_cpu_ptr(lace_cpus, cpu);

		lace_vmx_free_cpu(c);
	}
	free_percpu(lace_cpus);
	lace_cpus = NULL;
	lace_ept_free();
	lace_vmx_release_host();
	if (lace_selftest_page) {
		__free_page(lace_selftest_page);
		lace_selftest_page = NULL;
	}
	pr_info("hpyc_hv_vmm: unloaded\n");
}

module_init(hpyc_hv_vmm_init);
module_exit(hpyc_hv_vmm_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("HPYC host micro-hypervisor with EPT kernel page protection (VMX root + EPT W^X)");
MODULE_AUTHOR("HPYC project");
MODULE_VERSION("1.1.0");
