/* 实时文件监控：基于 inotify 监听目录，发现新建/写入完成的文件后交给扫描引擎 */
#ifndef LACE_WATCHER_H
#define LACE_WATCHER_H

#include "config.h"

typedef struct lace_watcher lace_watcher;

/* 文件就绪回调（新创建或写入完成），path 为完整路径 */
typedef void (*lace_watch_cb)(void *ud, const char *path);

/*
 * 根据配置创建监控器。没有配置 watch_path 时返回 NULL（视为关闭）。
 * 目录会被递归加入 watch（深度与数量有上限）。
 */
lace_watcher *lace_watcher_new(const lace_config *cfg);
void lace_watcher_free(lace_watcher *w);

/* inotify fd，可放入 poll()；无监控器时返回 -1 */
int lace_watcher_fd(const lace_watcher *w);

/*
 * 排空已就绪的 inotify 事件，对每个需要扫描的文件调用 cb。
 * 返回处理的文件事件数量，<0 表示读取失败。
 */
int lace_watcher_dispatch(lace_watcher *w, lace_watch_cb cb, void *ud);

#endif /* LACE_WATCHER_H */
