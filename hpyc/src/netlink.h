/* Generic Netlink 客户端：与 hpyc_kmod 通信 */
#ifndef LACE_NETLINK_H
#define LACE_NETLINK_H

#include <stddef.h>
#include <stdint.h>

#include "../include/hpyc_proto.h"

typedef struct lace_nl lace_nl;

lace_nl *lace_nl_open(void);
void lace_nl_close(lace_nl *nl);

/* 事件多播 socket，可放入 poll() */
int lace_nl_fd(const lace_nl *nl);

int lace_nl_ping(lace_nl *nl, char *out, size_t outsz);
int lace_nl_version(lace_nl *nl, char *out, size_t outsz);
int lace_nl_protect(lace_nl *nl, uint32_t pid, int add);
int lace_nl_authorize(lace_nl *nl, uint32_t pid, int add);
int lace_nl_protect_list(lace_nl *nl, uint32_t *pids, int max, int *n);
int lace_nl_set_mode(lace_nl *nl, int enforce);
int lace_nl_mem_scan(lace_nl *nl, uint32_t pid, const uint8_t *pattern,
		     size_t plen, int max_hits,
		     struct lace_scan_hit *hits, int *n);
int lace_nl_drain_events(lace_nl *nl, int max, struct lace_event *evs, int *n);

/* 返回 1=读到事件，0=超时/无事件，<0=错误 */
int lace_nl_recv_event(lace_nl *nl, struct lace_event *ev, int timeout_ms);

#endif
