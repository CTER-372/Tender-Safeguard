/* Unix Socket SDK 服务：供 hpycctl / 第三方程序调用 hpycd */
#ifndef LACE_SDK_SERVER_H
#define LACE_SDK_SERVER_H

#include "util.h"

#include <sys/types.h>

typedef struct lace_srv lace_srv;

/* 处理一行请求（JSON），把响应写入 resp（不含换行）。
 * peer_pid 是连接进程的 PID，用于本地管理操作的能力校验。 */
typedef void (*lace_srv_handler)(const char *req, lace_buf *resp, void *ud,
				 pid_t peer_pid);

lace_srv *lace_srv_new(const char *path, lace_srv_handler handler, void *ud);
void lace_srv_free(lace_srv *s);
int lace_srv_start(lace_srv *s);
void lace_srv_stop(lace_srv *s);

#endif
