// SPDX-License-Identifier: GPL-2.0
/*
 * HPYC syscall 探针层
 *
 * 说明：在 x86_64 / arm64 上，sys_call_table 指向的是 __x64_sys_xxx /
 * __arm64_sys_xxx 包装函数，其唯一参数是指向用户态保存寄存器的
 * struct pt_regs *。因此探针里必须先解引用拿到真正的系统调用参数，
 * 修改参数也必须写回这个 pt_regs，才能在函数体执行前生效。
 *
 * 拦截策略：入口处把参数改成非法值（阻止副作用发生），返回处把返回值
 * 改写为 -EPERM，使调用方看到明确的拒绝。
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/bitops.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "hpyc_kmod.h"

#if defined(CONFIG_X86_64)
#define LACE_SYS(name) "__x64_sys_" name
#elif defined(CONFIG_ARM64)
#define LACE_SYS(name) "__arm64_sys_" name
#else
#error "HPYC: unsupported architecture (x86_64 / arm64 only)"
#endif

/* 判断指针是否落在内核地址空间，避免误写用户态地址 */
#if defined(CONFIG_X86_64)
#define LACE_KERNEL_PTR_MIN 0xff00000000000000UL
#elif defined(CONFIG_ARM64)
#define LACE_KERNEL_PTR_MIN 0xffff000000000000UL
#endif

static inline struct pt_regs *lace_user_regs(struct pt_regs *kregs)
{
	unsigned long p;

#if defined(CONFIG_X86_64)
	p = (unsigned long)kregs->di;
#elif defined(CONFIG_ARM64)
	p = (unsigned long)kregs->regs[0];
#endif
	if (p < LACE_KERNEL_PTR_MIN)
		return NULL;
	return (struct pt_regs *)p;
}

#if defined(CONFIG_X86_64)
#define LACE_ARG0(r)      ((r)->di)
#define LACE_ARG1(r)      ((r)->si)
#define LACE_ARG2(r)      ((r)->dx)
#define LACE_ARG3(r)      ((r)->r10)
#define LACE_SET_ARG0(r, v) ((r)->di = (unsigned long)(v))
#define LACE_SET_ARG1(r, v) ((r)->si = (unsigned long)(v))
#elif defined(CONFIG_ARM64)
#define LACE_ARG0(r)      ((r)->regs[0])
#define LACE_ARG1(r)      ((r)->regs[1])
#define LACE_ARG2(r)      ((r)->regs[2])
#define LACE_ARG3(r)      ((r)->regs[3])
#define LACE_SET_ARG0(r, v) ((r)->regs[0] = (unsigned long)(v))
#define LACE_SET_ARG1(r, v) ((r)->regs[1] = (unsigned long)(v))
#endif

struct lace_pdata {
	u8 deny;
	u8 pad[3];
};

static inline bool lace_enforcing(void)
{
	return lace_mode_get() == LACE_MODE_ENFORCE;
}

/*
 * 读取用户态字符串。nofault 拷贝不能跨未映射页，因此失败时逐步缩短长度，
 * 保证至少拿到前缀用于 /proc/<pid>/mem 判断。
 */
static bool lace_read_user_str(char *dst, size_t sz, const void __user *src)
{
	size_t len = sz - 1;

	while (len >= 8) {
		if (!copy_from_user_nofault(dst, src, len)) {
			dst[len] = '\0';
			return true;
		}
		len >>= 1;
	}
	return false;
}

/* /proc/<pid>/mem 识别 */
static bool lace_path_is_proc_mem(const char *path, u32 *pid_out)
{
	const char *s;
	u32 pid = 0;

	if (strncmp(path, "/proc/", 6) != 0)
		return false;
	s = path + 6;
	if (*s < '1' || *s > '9')
		return false;
	while (*s >= '0' && *s <= '9') {
		pid = pid * 10 + (u32)(*s - '0');
		if (pid > 4194304)
			return false;
		s++;
	}
	if (strncmp(s, "/mem", 4) != 0 || s[4] != '\0')
		return false;
	*pid_out = pid;
	return true;
}

/* 通用返回处理器：把被拒绝调用的返回值改写为 -EPERM */
static int lace_deny_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;

	if (d && d->deny)
		regs_set_return_value(regs, -EPERM);
	return 0;
}

/* ---------------- ptrace ---------------- */

#define PTRACE_TRACEME_REQ 0
#define PTRACE_DETACH_REQ  17

static int lace_krp_ptrace_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;
	struct pt_regs *ur;
	unsigned long request, target;
	u32 caller = (u32)current->pid;

	d->deny = 0;
	if (!lace_protected_count())
		return 0;
	ur = lace_user_regs(regs);
	if (!ur)
		return 0;

	request = LACE_ARG0(ur);
	target = LACE_ARG1(ur);

	if (request == PTRACE_TRACEME_REQ || request == PTRACE_DETACH_REQ)
		return 0;
	if (!lace_pid_protected((u32)target))
		return 0;
	if (caller == (u32)target || lace_pid_authorized(caller))
		return 0;

	lace_event_push(LACE_EV_PTRACE, (u32)target,
			lace_enforcing() ? LACE_EF_DENIED : 0,
			request, target, NULL);
	if (!lace_enforcing())
		return 0;

	d->deny = 1;
	LACE_SET_ARG0(ur, 0xffffffffUL);
	LACE_SET_ARG1(ur, 0);
	return 0;
}

static struct kretprobe lace_krp_ptrace = {
	.kp.symbol_name = LACE_SYS("ptrace"),
	.entry_handler = lace_krp_ptrace_entry,
	.handler = lace_deny_ret,
	.data_size = sizeof(struct lace_pdata),
	.maxactive = 64,
};

/* ---------------- process_vm_readv / writev ---------------- */

static int lace_pvm_entry(struct kretprobe_instance *ri, struct pt_regs *regs,
			  u32 type)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;
	struct pt_regs *ur;
	u32 target, caller = (u32)current->pid;

	d->deny = 0;
	if (!lace_protected_count())
		return 0;
	ur = lace_user_regs(regs);
	if (!ur)
		return 0;

	target = (u32)LACE_ARG0(ur);
	if (!lace_pid_protected(target))
		return 0;
	if (caller == target || lace_pid_authorized(caller))
		return 0;

	lace_event_push(type, target,
			lace_enforcing() ? LACE_EF_DENIED : 0,
			target, 0, NULL);
	if (!lace_enforcing())
		return 0;

	d->deny = 1;
	LACE_SET_ARG0(ur, 0); /* 非法 pid，阻止读写 */
	return 0;
}

static int lace_krp_pvm_read_entry(struct kretprobe_instance *ri,
				   struct pt_regs *regs)
{
	return lace_pvm_entry(ri, regs, LACE_EV_PROCVM);
}

static int lace_krp_pvm_write_entry(struct kretprobe_instance *ri,
				    struct pt_regs *regs)
{
	return lace_pvm_entry(ri, regs, LACE_EV_PROCVM);
}

static struct kretprobe lace_krp_pvm_read = {
	.kp.symbol_name = LACE_SYS("process_vm_readv"),
	.entry_handler = lace_krp_pvm_read_entry,
	.handler = lace_deny_ret,
	.data_size = sizeof(struct lace_pdata),
	.maxactive = 64,
};

static struct kretprobe lace_krp_pvm_write = {
	.kp.symbol_name = LACE_SYS("process_vm_writev"),
	.entry_handler = lace_krp_pvm_write_entry,
	.handler = lace_deny_ret,
	.data_size = sizeof(struct lace_pdata),
	.maxactive = 64,
};

/* ---------------- pidfd_getfd ---------------- */

static int lace_krp_pidfd_entry(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;
	struct pt_regs *ur;
	u32 caller = (u32)current->pid;

	d->deny = 0;
	if (!lace_protected_count())
		return 0;
	if (lace_pid_authorized(caller))
		return 0;

	lace_event_push(LACE_EV_PIDFD, 0,
			lace_enforcing() ? LACE_EF_DENIED : 0, 0, 0, NULL);
	if (!lace_enforcing())
		return 0;

	ur = lace_user_regs(regs);
	if (!ur)
		return 0;
	d->deny = 1;
	LACE_SET_ARG0(ur, 0xffffffffUL); /* 非法 pidfd */
	return 0;
}

static struct kretprobe lace_krp_pidfd = {
	.kp.symbol_name = LACE_SYS("pidfd_getfd"),
	.entry_handler = lace_krp_pidfd_entry,
	.handler = lace_deny_ret,
	.data_size = sizeof(struct lace_pdata),
	.maxactive = 32,
};

/* ---------------- kcmp ---------------- */

static int lace_krp_kcmp_entry(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;
	struct pt_regs *ur;
	u32 p1, p2, target, caller = (u32)current->pid;

	d->deny = 0;
	if (!lace_protected_count())
		return 0;
	ur = lace_user_regs(regs);
	if (!ur)
		return 0;

	p1 = (u32)LACE_ARG0(ur);
	p2 = (u32)LACE_ARG1(ur);
	if (lace_pid_protected(p1))
		target = p1;
	else if (lace_pid_protected(p2))
		target = p2;
	else
		return 0;

	if (caller == target || lace_pid_authorized(caller))
		return 0;

	lace_event_push(LACE_EV_KCMP, target,
			lace_enforcing() ? LACE_EF_DENIED : 0,
			LACE_ARG2(ur), 0, NULL);
	if (!lace_enforcing())
		return 0;

	d->deny = 1;
	LACE_SET_ARG0(ur, 0);
	return 0;
}

static struct kretprobe lace_krp_kcmp = {
	.kp.symbol_name = LACE_SYS("kcmp"),
	.entry_handler = lace_krp_kcmp_entry,
	.handler = lace_deny_ret,
	.data_size = sizeof(struct lace_pdata),
	.maxactive = 32,
};

/* ---------------- /proc/<pid>/mem 打开拦截 ---------------- */

static int lace_mem_open_common(struct kretprobe_instance *ri,
				struct pt_regs *regs,
				const char __user *filename_ptr, int name_arg)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;
	struct pt_regs *ur;
	char path[64];
	u32 target, caller = (u32)current->pid;

	d->deny = 0;
	if (!lace_protected_count())
		return 0;
	if (!filename_ptr)
		return 0;
	if (!lace_read_user_str(path, sizeof(path), filename_ptr))
		return 0;
	if (!lace_path_is_proc_mem(path, &target))
		return 0;
	if (!lace_pid_protected(target))
		return 0;
	if (caller == target || lace_pid_authorized(caller))
		return 0;

	lace_event_push(LACE_EV_MEMOPEN, target,
			lace_enforcing() ? LACE_EF_DENIED : 0, 0, target,
			path);
	if (!lace_enforcing())
		return 0;

	ur = lace_user_regs(regs);
	if (!ur)
		return 0;
	d->deny = 1;
	if (name_arg == 0)
		LACE_SET_ARG0(ur, 0);
	else
		LACE_SET_ARG1(ur, 0);
	return 0;
}

static int lace_krp_openat_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;
	struct pt_regs *ur;

	d->deny = 0;
	ur = lace_user_regs(regs);
	if (!ur)
		return 0;
	return lace_mem_open_common(ri, regs,
				    (const char __user *)LACE_ARG1(ur), 1);
}

static int lace_krp_open_entry(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct lace_pdata *d = (struct lace_pdata *)ri->data;
	struct pt_regs *ur;

	d->deny = 0;
	ur = lace_user_regs(regs);
	if (!ur)
		return 0;
	return lace_mem_open_common(ri, regs,
				    (const char __user *)LACE_ARG0(ur), 0);
}

static struct kretprobe lace_krp_openat = {
	.kp.symbol_name = LACE_SYS("openat"),
	.entry_handler = lace_krp_openat_entry,
	.handler = lace_deny_ret,
	.data_size = sizeof(struct lace_pdata),
	.maxactive = 1024,
};

static struct kretprobe lace_krp_open = {
	.kp.symbol_name = LACE_SYS("open"),
	.entry_handler = lace_krp_open_entry,
	.handler = lace_deny_ret,
	.data_size = sizeof(struct lace_pdata),
	.maxactive = 256,
};

/* ---------------- 执行 / 模块加载 审计（仅上报） ---------------- */

static int lace_kp_execve_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *ur = lace_user_regs(regs);
	char path[LACE_PATH_LEN];

	if (!ur)
		return 0;
	if (!lace_read_user_str(path, sizeof(path),
				(const void __user *)LACE_ARG0(ur)))
		return 0;
	lace_event_push(LACE_EV_EXEC, 0, 0, 0, 0, path);
	return 0;
}

static int lace_kp_execveat_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *ur = lace_user_regs(regs);
	char path[LACE_PATH_LEN];

	if (!ur)
		return 0;
	if (!lace_read_user_str(path, sizeof(path),
				(const void __user *)LACE_ARG1(ur)))
		return 0;
	lace_event_push(LACE_EV_EXEC, 0, 0, 0, 0, path);
	return 0;
}

static int lace_kp_module_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *ur = lace_user_regs(regs);
	unsigned long arg0 = ur ? LACE_ARG0(ur) : 0;

	lace_event_push(LACE_EV_MODULE, 0, 0, arg0, 0, NULL);
	return 0;
}

static struct kprobe lace_kp_execve = {
	.symbol_name = LACE_SYS("execve"),
	.pre_handler = lace_kp_execve_pre,
};

static struct kprobe lace_kp_execveat = {
	.symbol_name = LACE_SYS("execveat"),
	.pre_handler = lace_kp_execveat_pre,
};

static struct kprobe lace_kp_finit_module = {
	.symbol_name = LACE_SYS("finit_module"),
	.pre_handler = lace_kp_module_pre,
};

static struct kprobe lace_kp_init_module = {
	.symbol_name = LACE_SYS("init_module"),
	.pre_handler = lace_kp_module_pre,
};

/* rmmod 自保护在 hpyc_main.c 中通过模块引用计数实现，此处不再挂钩
 * delete_module，避免“模块在自己的探针回调中卸载自身”导致的 UAF。 */

/* ---------------- 受保护进程退出清理 ---------------- */

static int lace_kp_do_exit_pre(struct kprobe *p, struct pt_regs *regs)
{
	u32 pid = (u32)current->pid;

	if (!lace_protected_count())
		return 0;
	if (!lace_pid_protected(pid))
		return 0;

	lace_event_push(LACE_EV_EXIT, pid, 0, 0, 0, NULL);
	lace_pid_forget(pid);
	return 0;
}

static struct kprobe lace_kp_do_exit = {
	.symbol_name = "do_exit",
	.pre_handler = lace_kp_do_exit_pre,
};

/* ---------------- 注册 / 注销 ---------------- */

static struct kretprobe *const lace_krp_list[] = {
	&lace_krp_ptrace,
	&lace_krp_pvm_read,
	&lace_krp_pvm_write,
	&lace_krp_pidfd,
	&lace_krp_kcmp,
	&lace_krp_openat,
	&lace_krp_open,
};

static struct kprobe *const lace_kp_list[] = {
	&lace_kp_execve,
	&lace_kp_execveat,
	&lace_kp_finit_module,
	&lace_kp_init_module,
	&lace_kp_do_exit,
};

static unsigned int lace_krp_mask;
static unsigned int lace_kp_mask;

int lace_hooks_init(void)
{
	unsigned int i;
	int ret;

	lace_krp_mask = 0;
	lace_kp_mask = 0;

	for (i = 0; i < ARRAY_SIZE(lace_krp_list); i++) {
		ret = register_kretprobe(lace_krp_list[i]);
		if (ret) {
			pr_warn("hpyc: register_kretprobe(%s) failed: %d\n",
				lace_krp_list[i]->kp.symbol_name, ret);
			continue;
		}
		lace_krp_mask |= BIT(i);
	}

	/* ptrace 探针是核心能力，缺失则整体失败 */
	if (!(lace_krp_mask & BIT(0))) {
		pr_err("hpyc: core ptrace probe unavailable\n");
		lace_hooks_exit();
		return -ENOENT;
	}

	for (i = 0; i < ARRAY_SIZE(lace_kp_list); i++) {
		ret = register_kprobe(lace_kp_list[i]);
		if (ret) {
			pr_warn("hpyc: register_kprobe(%s) failed: %d\n",
				lace_kp_list[i]->symbol_name, ret);
			continue;
		}
		lace_kp_mask |= BIT(i);
	}

	return 0;
}

void lace_hooks_exit(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(lace_krp_list); i++) {
		if (lace_krp_mask & BIT(i))
			unregister_kretprobe(lace_krp_list[i]);
	}
	lace_krp_mask = 0;

	for (i = 0; i < ARRAY_SIZE(lace_kp_list); i++) {
		if (lace_kp_mask & BIT(i))
			unregister_kprobe(lace_kp_list[i]);
	}
	lace_kp_mask = 0;
}
