// SPDX-License-Identifier: GPL-2.0
/*
 * HPYC 内核传感器：
 *  - Generic Netlink 控制面（受保护进程 / 授权进程 / 内存扫描 / 事件排空）
 *  - 事件环形缓冲 + 多播推送
 *
 * 采用“内核态采集与硬拦截 + 用户态策略判断”的分层设计：
 * 内核只做采集与硬拦截，判断逻辑全部放到用户态 hpycd，便于策略热更新。
 */
#include <linux/module.h>
#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/workqueue.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/ktime.h>
#include <net/genetlink.h>

#include "hpyc_kmod.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("HPYC endpoint security sensor (netlink + syscall hooks)");
MODULE_AUTHOR("HPYC project");
MODULE_VERSION("1.1.0");

/*
 * rmmod 自保护：初始时占用一次模块引用，使 rmmod 返回 EBUSY。
 * 卸载前向 /sys/module/hpyc_kmod/parameters/self_protect 写入 0 释放引用。
 * 采用引用计数而非 hook delete_module，避免模块在自身探针回调中被卸载。
 */
static bool lace_self_protect = true;
static bool lace_self_protect_pinned;

static int lace_self_protect_set(const char *val,
				 const struct kernel_param *kp)
{
	bool enable;

	(void)kp;
	if (!val)
		return -EINVAL;
	enable = !(val[0] == '0' || val[0] == 'n' || val[0] == 'N' ||
		   val[0] == 'f' || val[0] == 'F');
	if (!enable) {
		WRITE_ONCE(lace_self_protect, false);
		/* 仅当 init 中确实成功占用过引用时才释放，避免重复 put */
		if (lace_self_protect_pinned) {
			lace_self_protect_pinned = false;
			module_put(THIS_MODULE);
		}
	}
	return 0;
}

static const struct kernel_param_ops lace_self_protect_ops = {
	.set = lace_self_protect_set,
	.get = param_get_bool,
};

module_param_cb(self_protect, &lace_self_protect_ops, &lace_self_protect, 0644);
MODULE_PARM_DESC(self_protect,
		 "Pin module to block rmmod; write 0 to allow unloading");

/* 前向声明：事件广播在 netlink 定义之前使用 */
static struct genl_family lace_family;

struct lace_pid_node {
	struct list_head node;
	u32 pid;
};

static u32 lace_list_count(struct list_head *head)
{
	struct lace_pid_node *n;
	u32 count = 0;

	list_for_each_entry(n, head, node)
		count++;
	return count;
}

/* ---------------- 受保护 / 授权进程表 ---------------- */

static LIST_HEAD(lace_protected);
static LIST_HEAD(lace_authorized);
static DEFINE_SPINLOCK(lace_pid_lock);
static u32 lace_mode = LACE_MODE_ENFORCE;

bool lace_pid_protected(u32 pid)
{
	struct lace_pid_node *n;
	bool found = false;
	unsigned long flags;

	if (!pid)
		return false;

	spin_lock_irqsave(&lace_pid_lock, flags);
	list_for_each_entry(n, &lace_protected, node) {
		if (n->pid == pid) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&lace_pid_lock, flags);
	return found;
}

bool lace_pid_authorized(u32 pid)
{
	struct lace_pid_node *n;
	bool found = false;
	unsigned long flags;

	if (!pid)
		return false;

	spin_lock_irqsave(&lace_pid_lock, flags);
	list_for_each_entry(n, &lace_authorized, node) {
		if (n->pid == pid) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&lace_pid_lock, flags);
	return found;
}

u32 lace_protected_count(void)
{
	unsigned long flags;
	u32 count;

	spin_lock_irqsave(&lace_pid_lock, flags);
	count = lace_list_count(&lace_protected);
	spin_unlock_irqrestore(&lace_pid_lock, flags);
	return count;
}

/* 进程退出时清理，避免 PID 复用造成误保护 */
void lace_pid_forget(u32 pid)
{
	struct lace_pid_node *n, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&lace_pid_lock, flags);
	list_for_each_entry_safe(n, tmp, &lace_protected, node) {
		if (n->pid == pid) {
			list_del(&n->node);
			kfree(n);
		}
	}
	list_for_each_entry_safe(n, tmp, &lace_authorized, node) {
		if (n->pid == pid) {
			list_del(&n->node);
			kfree(n);
		}
	}
	spin_unlock_irqrestore(&lace_pid_lock, flags);
}

u32 lace_mode_get(void)
{
	return READ_ONCE(lace_mode);
}

/* ---------------- 事件环形缓冲 ---------------- */

#define LACE_EV_RING 512

static struct lace_event lace_ev_ring[LACE_EV_RING];
static unsigned int lace_ev_head; /* 写入位置 */
static unsigned int lace_ev_tail; /* 读取位置 */
static DEFINE_SPINLOCK(lace_ev_lock);
static struct work_struct lace_ev_work;
static struct workqueue_struct *lace_wq;

void lace_event_push(u32 type, u32 target, u32 flags,
		     lace_u64 arg0, lace_u64 arg1, const char *path)
{
	struct lace_event ev;
	unsigned long irqflags;

	memset(&ev, 0, sizeof(ev));
	ev.type = type;
	ev.pid = (u32)current->pid;
	ev.tgid = (u32)current->tgid;
	ev.flags = flags | (lace_mode_get() == LACE_MODE_ENFORCE ?
			    LACE_EF_ENFORCE : 0);
	ev.ts = ktime_get_ns();
	ev.arg0 = arg0;
	ev.arg1 = arg1 ? arg1 : target;
	memcpy(ev.comm, current->comm, sizeof(ev.comm) - 1);
	if (path)
		strscpy(ev.path, path, sizeof(ev.path));

	spin_lock_irqsave(&lace_ev_lock, irqflags);
	lace_ev_ring[lace_ev_head] = ev;
	lace_ev_head = (lace_ev_head + 1) % LACE_EV_RING;
	if (lace_ev_head == lace_ev_tail) /* 覆盖最旧事件 */
		lace_ev_tail = (lace_ev_tail + 1) % LACE_EV_RING;
	spin_unlock_irqrestore(&lace_ev_lock, irqflags);

	if (lace_wq)
		queue_work(lace_wq, &lace_ev_work);
}

static void lace_ev_broadcast(const struct lace_event *ev)
{
	struct sk_buff *skb;
	void *hdr;

	skb = genlmsg_new(nla_total_size(sizeof(*ev)) + 64, GFP_KERNEL);
	if (!skb)
		return;
	hdr = genlmsg_put(skb, 0, 0, &lace_family, 0, LACE_CMD_EVENT_DRAIN);
	if (!hdr) {
		nlmsg_free(skb);
		return;
	}
	if (nla_put(skb, LACE_A_DATA, sizeof(*ev), ev)) {
		nlmsg_free(skb);
		return;
	}
	genlmsg_end(skb, hdr);
	/* 无监听者时返回 -ESRCH，skb 已被释放 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	/* 6.13 起去掉了 gfp_t 参数，内部固定 GFP_ATOMIC */
	genlmsg_multicast_allns(&lace_family, skb, 0, 0);
#else
	genlmsg_multicast_allns(&lace_family, skb, 0, 0, GFP_KERNEL);
#endif
}

static void lace_ev_workfn(struct work_struct *w)
{
	for (;;) {
		struct lace_event ev;
		unsigned long irqflags;
		bool empty;

		spin_lock_irqsave(&lace_ev_lock, irqflags);
		empty = (lace_ev_head == lace_ev_tail);
		if (!empty) {
			ev = lace_ev_ring[lace_ev_tail];
			lace_ev_tail = (lace_ev_tail + 1) % LACE_EV_RING;
		}
		spin_unlock_irqrestore(&lace_ev_lock, irqflags);
		if (empty)
			break;
		lace_ev_broadcast(&ev);
	}
}

/* ---------------- Generic Netlink ---------------- */

static struct genl_family lace_family;

static struct genl_multicast_group lace_mcgrps[] = {
	{ .name = LACE_MC_GROUP },
};

static int lace_reply(struct genl_info *info, u8 cmd, const void *data,
		      size_t len, const char *str, u32 count)
{
	struct sk_buff *skb;
	void *hdr;
	size_t alloc = len + 256;

	skb = genlmsg_new(alloc, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	hdr = genlmsg_put(skb, info->snd_portid, info->snd_seq, &lace_family,
			  0, cmd);
	if (!hdr) {
		nlmsg_free(skb);
		return -ENOMEM;
	}
	if (str && nla_put_string(skb, LACE_A_REPLY, str))
		goto nla_fail;
	if (data && len && nla_put(skb, LACE_A_DATA, len, data))
		goto nla_fail;
	if (nla_put_u32(skb, LACE_A_COUNT, count))
		goto nla_fail;

	genlmsg_end(skb, hdr);
	return genlmsg_reply(skb, info);

nla_fail:
	nlmsg_free(skb);
	return -EMSGSIZE;
}

static int lace_cmd_ping(struct sk_buff *skb, struct genl_info *info)
{
	return lace_reply(info, LACE_CMD_PING, NULL, 0, "pong", 0);
}

static int lace_cmd_version(struct sk_buff *skb, struct genl_info *info)
{
	return lace_reply(info, LACE_CMD_VERSION, NULL, 0,
			  "hpyc_kmod 1.1.0", 0);
}

static int lace_pid_add(struct list_head *list, u32 pid)
{
	struct lace_pid_node *n, *tmp;
	unsigned long flags;

	if (!pid || pid > PID_MAX_DEFAULT)
		return -EINVAL;

	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->pid = pid;

	spin_lock_irqsave(&lace_pid_lock, flags);
	list_for_each_entry(tmp, list, node) {
		if (tmp->pid == pid) {
			spin_unlock_irqrestore(&lace_pid_lock, flags);
			kfree(n);
			return 0;
		}
	}
	list_add_tail(&n->node, list);
	spin_unlock_irqrestore(&lace_pid_lock, flags);
	return 0;
}

static int lace_pid_del(struct list_head *list, u32 pid)
{
	struct lace_pid_node *n, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&lace_pid_lock, flags);
	list_for_each_entry_safe(n, tmp, list, node) {
		if (n->pid == pid) {
			list_del(&n->node);
			kfree(n);
		}
	}
	spin_unlock_irqrestore(&lace_pid_lock, flags);
	return 0;
}

static int lace_cmd_protect_add(struct sk_buff *skb, struct genl_info *info)
{
	u32 pid;
	int ret;

	if (!info->attrs || !info->attrs[LACE_A_PID])
		return -EINVAL;
	pid = nla_get_u32(info->attrs[LACE_A_PID]);

	ret = lace_pid_add(&lace_protected, pid);
	if (ret)
		return ret;

	pr_info("hpyc: protect pid %u\n", pid);
	return lace_reply(info, LACE_CMD_PROTECT_ADD, NULL, 0, "ok", 0);
}

static int lace_cmd_protect_del(struct sk_buff *skb, struct genl_info *info)
{
	u32 pid;

	if (!info->attrs || !info->attrs[LACE_A_PID])
		return -EINVAL;
	pid = nla_get_u32(info->attrs[LACE_A_PID]);
	lace_pid_del(&lace_protected, pid);
	return lace_reply(info, LACE_CMD_PROTECT_DEL, NULL, 0, "ok", 0);
}

static int lace_cmd_authorize_add(struct sk_buff *skb, struct genl_info *info)
{
	u32 pid;
	int ret;

	if (!info->attrs || !info->attrs[LACE_A_PID])
		return -EINVAL;
	pid = nla_get_u32(info->attrs[LACE_A_PID]);
	ret = lace_pid_add(&lace_authorized, pid);
	if (ret)
		return ret;
	return lace_reply(info, LACE_CMD_AUTHORIZE_ADD, NULL, 0, "ok", 0);
}

static int lace_cmd_authorize_del(struct sk_buff *skb, struct genl_info *info)
{
	u32 pid;

	if (!info->attrs || !info->attrs[LACE_A_PID])
		return -EINVAL;
	pid = nla_get_u32(info->attrs[LACE_A_PID]);
	lace_pid_del(&lace_authorized, pid);
	return lace_reply(info, LACE_CMD_AUTHORIZE_DEL, NULL, 0, "ok", 0);
}

static int lace_cmd_protect_list(struct sk_buff *skb, struct genl_info *info)
{
	struct lace_pid_node *n;
	u32 *pids;
	u32 count = 0, cap, i = 0;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&lace_pid_lock, flags);
	count = lace_list_count(&lace_protected);
	spin_unlock_irqrestore(&lace_pid_lock, flags);

	cap = count;
	if (!cap)
		return lace_reply(info, LACE_CMD_PROTECT_LIST, NULL, 0, "ok", 0);

	pids = kcalloc(cap, sizeof(u32), GFP_KERNEL);
	if (!pids)
		return -ENOMEM;

	spin_lock_irqsave(&lace_pid_lock, flags);
	list_for_each_entry(n, &lace_protected, node) {
		if (i >= cap)
			break;
		pids[i++] = n->pid;
	}
	spin_unlock_irqrestore(&lace_pid_lock, flags);

	ret = lace_reply(info, LACE_CMD_PROTECT_LIST, pids,
			 i * sizeof(u32), "ok", i);
	kfree(pids);
	return ret;
}

static int lace_cmd_mem_scan(struct sk_buff *skb, struct genl_info *info)
{
	struct lace_scan_hit *hits;
	const lace_u8 *pattern;
	u32 pid, max_hits = 64, n_hits = 0;
	size_t plen;
	int ret;

	if (!info->attrs || !info->attrs[LACE_A_PID] ||
	    !info->attrs[LACE_A_DATA])
		return -EINVAL;

	pid = nla_get_u32(info->attrs[LACE_A_PID]);
	plen = nla_len(info->attrs[LACE_A_DATA]);
	pattern = nla_data(info->attrs[LACE_A_DATA]);

	if (!plen || plen > LACE_MAX_PATTERN)
		return -EINVAL;
	if (info->attrs[LACE_A_COUNT])
		max_hits = nla_get_u32(info->attrs[LACE_A_COUNT]);
	if (!max_hits || max_hits > LACE_MAX_SCAN_HITS)
		max_hits = LACE_MAX_SCAN_HITS;

	hits = kcalloc(max_hits, sizeof(*hits), GFP_KERNEL);
	if (!hits)
		return -ENOMEM;

	ret = lace_scan_process(pid, pattern, plen, hits, max_hits, &n_hits);
	if (ret) {
		kfree(hits);
		return ret;
	}

	ret = lace_reply(info, LACE_CMD_MEM_SCAN, hits,
			 n_hits * sizeof(*hits), "ok", n_hits);
	kfree(hits);
	return ret;
}

static int lace_cmd_event_drain(struct sk_buff *skb, struct genl_info *info)
{
	struct lace_event *evs;
	u32 max = 64, n = 0;
	unsigned long flags;
	int ret;

	if (info->attrs && info->attrs[LACE_A_COUNT])
		max = nla_get_u32(info->attrs[LACE_A_COUNT]);
	if (!max || max > 256)
		max = 256;

	evs = kcalloc(max, sizeof(*evs), GFP_KERNEL);
	if (!evs)
		return -ENOMEM;

	spin_lock_irqsave(&lace_ev_lock, flags);
	while (n < max && lace_ev_tail != lace_ev_head) {
		evs[n++] = lace_ev_ring[lace_ev_tail];
		lace_ev_tail = (lace_ev_tail + 1) % LACE_EV_RING;
	}
	spin_unlock_irqrestore(&lace_ev_lock, flags);

	ret = lace_reply(info, LACE_CMD_EVENT_DRAIN, evs,
			 n * sizeof(*evs), "ok", n);
	kfree(evs);
	return ret;
}

static int lace_cmd_set_mode(struct sk_buff *skb, struct genl_info *info)
{
	u32 mode;

	if (!info->attrs || !info->attrs[LACE_A_MODE])
		return -EINVAL;
	mode = nla_get_u32(info->attrs[LACE_A_MODE]);
	if (mode != LACE_MODE_MONITOR && mode != LACE_MODE_ENFORCE)
		return -EINVAL;
	WRITE_ONCE(lace_mode, mode);
	pr_info("hpyc: mode -> %s\n",
		mode == LACE_MODE_ENFORCE ? "enforce" : "monitor");
	return lace_reply(info, LACE_CMD_SET_MODE, NULL, 0,
			  mode == LACE_MODE_ENFORCE ? "enforce" : "monitor", 0);
}

static int lace_cmd_get_mode(struct sk_buff *skb, struct genl_info *info)
{
	u32 mode = lace_mode_get();

	return lace_reply(info, LACE_CMD_GET_MODE, &mode, sizeof(mode),
			  mode == LACE_MODE_ENFORCE ? "enforce" : "monitor", 0);
}

static const struct nla_policy lace_policy[LACE_A__MAX] = {
	[LACE_A_PID]	= { .type = NLA_U32 },
	[LACE_A_DATA]	= { .type = NLA_BINARY },
	[LACE_A_COUNT]	= { .type = NLA_U32 },
	[LACE_A_MODE]	= { .type = NLA_U32 },
	[LACE_A_LIST]	= { .type = NLA_BINARY },
	[LACE_A_REPLY]	= { .type = NLA_NUL_STRING, .len = 255 },
};

static const struct genl_ops lace_ops[] = {
	{
		.cmd = LACE_CMD_PING,
		.doit = lace_cmd_ping,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_VERSION,
		.doit = lace_cmd_version,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_PROTECT_ADD,
		.doit = lace_cmd_protect_add,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_PROTECT_DEL,
		.doit = lace_cmd_protect_del,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_PROTECT_LIST,
		.doit = lace_cmd_protect_list,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_AUTHORIZE_ADD,
		.doit = lace_cmd_authorize_add,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_AUTHORIZE_DEL,
		.doit = lace_cmd_authorize_del,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_MEM_SCAN,
		.doit = lace_cmd_mem_scan,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_EVENT_DRAIN,
		.doit = lace_cmd_event_drain,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_SET_MODE,
		.doit = lace_cmd_set_mode,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = LACE_CMD_GET_MODE,
		.doit = lace_cmd_get_mode,
		.flags = GENL_ADMIN_PERM,
	},
};

static struct genl_family lace_family = {
	.name = LACE_GENL_NAME,
	.version = LACE_GENL_VERSION,
	.maxattr = LACE_A__MAX - 1,
	.policy = lace_policy,
	.module = THIS_MODULE,
	.ops = lace_ops,
	.n_ops = ARRAY_SIZE(lace_ops),
	.mcgrps = lace_mcgrps,
	.n_mcgrps = ARRAY_SIZE(lace_mcgrps),
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	.resv_start_op = LACE_CMD__MAX,
#endif
};

/* ---------------- 模块入口 ---------------- */

static int __init lace_init(void)
{
	int ret;

	lace_wq = alloc_workqueue("lace_events", WQ_UNBOUND, 1);
	if (!lace_wq)
		return -ENOMEM;
	INIT_WORK(&lace_ev_work, lace_ev_workfn);

	ret = genl_register_family(&lace_family);
	if (ret) {
		pr_err("hpyc: genl_register_family failed: %d\n", ret);
		goto err_wq;
	}

	ret = lace_hooks_init();
	if (ret) {
		pr_err("hpyc: hooks init failed: %d\n", ret);
		goto err_genl;
	}

	/*
	 * 占用一次自身引用：refcnt=0 时 try_module_get() 会失败，因此这里用
	 * __module_get()（模块正在初始化，引用必然安全）。
	 */
	if (READ_ONCE(lace_self_protect)) {
		__module_get(THIS_MODULE);
		lace_self_protect_pinned = true;
	}

	pr_info("hpyc: loaded, proto v%d, mode=%s\n", LACE_PROTO_VERSION,
		lace_mode_get() == LACE_MODE_ENFORCE ? "enforce" : "monitor");
	return 0;

err_genl:
	genl_unregister_family(&lace_family);
err_wq:
	destroy_workqueue(lace_wq);
	lace_wq = NULL;
	return ret;
}

static void __exit lace_exit(void)
{
	struct lace_pid_node *n, *tmp;

	lace_hooks_exit();
	genl_unregister_family(&lace_family);
	if (lace_wq) {
		flush_workqueue(lace_wq);
		destroy_workqueue(lace_wq);
		lace_wq = NULL;
	}

	list_for_each_entry_safe(n, tmp, &lace_protected, node) {
		list_del(&n->node);
		kfree(n);
	}
	list_for_each_entry_safe(n, tmp, &lace_authorized, node) {
		list_del(&n->node);
		kfree(n);
	}
	pr_info("hpyc: unloaded\n");
}

module_init(lace_init);
module_exit(lace_exit);
