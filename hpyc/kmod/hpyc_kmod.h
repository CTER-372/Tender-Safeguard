/* HPYC 内核模块内部接口 */
#ifndef LACE_KMOD_H
#define LACE_KMOD_H

#include <linux/types.h>
#include <linux/list.h>
#include "../include/hpyc_proto.h"

/* 受保护 / 授权 PID 查询（可在原子上下文调用） */
bool lace_pid_protected(u32 pid);
bool lace_pid_authorized(u32 pid);
u32 lace_protected_count(void);
void lace_pid_forget(u32 pid);
u32 lace_mode_get(void);

/* 事件入队：可从 kprobe 等原子上下文调用，实际广播由 workqueue 完成 */
void lace_event_push(u32 type, u32 target, u32 flags,
		     lace_u64 arg0, lace_u64 arg1, const char *path);

/* 进程内存字节串扫描（进程上下文） */
int lace_scan_process(u32 pid, const lace_u8 *pattern, u32 plen,
		      struct lace_scan_hit *hits, u32 max_hits, u32 *n_hits);

int lace_hooks_init(void);
void lace_hooks_exit(void);

#endif /* LACE_KMOD_H */
