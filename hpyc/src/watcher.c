#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "watcher.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include "util.h"

/*
 * 只关心“文件内容已经落盘”和“目录中新出现条目”两类事件：
 *   IN_CLOSE_WRITE  写入后关闭（编辑器/下载器常见）
 *   IN_MOVED_TO     原子重命名进入（mv、下载完成改名）
 *   IN_CREATE       新建（随后还会有 CLOSE_WRITE）
 *   IN_DELETE_SELF / IN_MOVE_SELF  目录自身变化
 */
#define LACE_WATCH_MASK                                                   \
	(IN_CLOSE_WRITE | IN_CREATE | IN_MOVED_TO | IN_DELETE_SELF |      \
	 IN_MOVE_SELF | IN_DONT_FOLLOW)

#define LACE_WATCH_MAX_DEPTH 16

struct lace_watch {
	int wd;
	char path[LACE_PATH_MAX];
};

struct lace_watcher {
	int fd;
	int recursive;
	int max_watches;
	int full_warned;
	struct lace_watch *items;
	int n;
	int cap;
};

static struct lace_watch *lace_find_wd(lace_watcher *w, int wd)
{
	int i;

	for (i = 0; i < w->n; i++) {
		if (w->items[i].wd == wd)
			return &w->items[i];
	}
	return NULL;
}

static void lace_drop_wd(lace_watcher *w, int wd)
{
	int i;

	for (i = 0; i < w->n; i++) {
		if (w->items[i].wd != wd)
			continue;
		if (i != w->n - 1)
			w->items[i] = w->items[w->n - 1];
		w->n--;
		return;
	}
}

static int lace_store_wd(lace_watcher *w, int wd, const char *path)
{
	struct lace_watch *it;

	it = lace_find_wd(w, wd);
	if (it) {
		snprintf(it->path, sizeof(it->path), "%s", path);
		return 0;
	}

	if (w->n >= w->max_watches) {
		if (!w->full_warned) {
			lace_log(LACE_LOG_WARN,
				 "watch: 达到上限 %d，后续子目录不再监控",
				 w->max_watches);
			w->full_warned = 1;
		}
		return -1;
	}

	if (w->n == w->cap) {
		int ncap = w->cap ? w->cap * 2 : 256;
		struct lace_watch *np;

		if (ncap > w->max_watches)
			ncap = w->max_watches;
		np = realloc(w->items, (size_t)ncap * sizeof(*np));
		if (!np)
			return -1;
		w->items = np;
		w->cap = ncap;
	}

	w->items[w->n].wd = wd;
	snprintf(w->items[w->n].path, sizeof(w->items[w->n].path), "%s", path);
	w->n++;
	return 0;
}

/* 递归加入目录；depth 仅用于限制递归层数 */
static int lace_add_dir(lace_watcher *w, const char *dir, int depth)
{
	DIR *d;
	struct dirent *de;
	int wd;

	wd = inotify_add_watch(w->fd, dir, LACE_WATCH_MASK);
	if (wd < 0) {
		lace_log(LACE_LOG_DEBUG, "watch: 添加 %s 失败: %s", dir,
			 strerror(errno));
		return -1;
	}
	if (lace_store_wd(w, wd, dir) < 0) {
		/* 达到数量上限时撤销内核 watch，避免资源泄漏 */
		inotify_rm_watch(w->fd, wd);
		return -1;
	}

	if (!w->recursive || depth >= LACE_WATCH_MAX_DEPTH)
		return 0;

	d = opendir(dir);
	if (!d)
		return 0;

	while ((de = readdir(d))) {
		char sub[LACE_PATH_MAX];
		struct stat st;
		int k;

		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		if (w->n >= w->max_watches)
			break;

		k = snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name);
		if (k < 0 || (size_t)k >= sizeof(sub))
			continue;
		/* 只跟随真实目录，避免符号链接造成环路 */
		if (lstat(sub, &st) < 0 || !S_ISDIR(st.st_mode))
			continue;
		lace_add_dir(w, sub, depth + 1);
	}
	closedir(d);
	return 0;
}

lace_watcher *lace_watcher_new(const lace_config *cfg)
{
	lace_watcher *w;
	int i;

	if (!cfg || cfg->n_watch_paths <= 0)
		return NULL;

	w = calloc(1, sizeof(*w));
	if (!w)
		return NULL;
	w->fd = -1;
	w->recursive = cfg->watch_recursive;
	w->max_watches = cfg->watch_max_files > 0 ? cfg->watch_max_files : 8192;
	w->cap = 256;
	w->items = calloc((size_t)w->cap, sizeof(*w->items));
	if (!w->items) {
		free(w);
		return NULL;
	}

	w->fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (w->fd < 0) {
		lace_log(LACE_LOG_WARN, "watch: inotify 初始化失败: %s",
			 strerror(errno));
		lace_watcher_free(w);
		return NULL;
	}

	for (i = 0; i < cfg->n_watch_paths; i++) {
		struct stat st;

		if (lstat(cfg->watch_paths[i], &st) < 0 ||
		    !S_ISDIR(st.st_mode)) {
			lace_log(LACE_LOG_WARN, "watch: 跳过非目录 %s",
				 cfg->watch_paths[i]);
			continue;
		}
		lace_add_dir(w, cfg->watch_paths[i], 0);
	}

	if (w->n == 0) {
		lace_log(LACE_LOG_WARN, "watch: 没有可监控的目录");
		lace_watcher_free(w);
		return NULL;
	}
	lace_log(LACE_LOG_INFO, "watch: 实时监控 %d 个目录（递归=%s）", w->n,
		 w->recursive ? "是" : "否");
	return w;
}

void lace_watcher_free(lace_watcher *w)
{
	if (!w)
		return;
	if (w->fd >= 0)
		close(w->fd);
	free(w->items);
	free(w);
}

int lace_watcher_fd(const lace_watcher *w)
{
	return w ? w->fd : -1;
}

int lace_watcher_dispatch(lace_watcher *w, lace_watch_cb cb, void *ud)
{
	/* inotify_event 需要按 struct 对齐读取 */
	char buf[8192] __attribute__((aligned(__alignof__(struct inotify_event))));
	int handled = 0;

	if (!w || w->fd < 0)
		return 0;

	for (;;) {
		ssize_t n;
		char *p;

		n = read(w->fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return handled;
			return -1;
		}
		if (n == 0)
			return handled;

		for (p = buf; p < buf + n;) {
			struct inotify_event *ev = (struct inotify_event *)p;
			char base[LACE_PATH_MAX];
			struct lace_watch *it;

			p += sizeof(*ev) + ev->len;

			if (ev->mask & IN_Q_OVERFLOW) {
				lace_log(LACE_LOG_WARN,
					 "watch: 事件队列溢出，可能漏报");
				continue;
			}
			if (ev->mask & IN_IGNORED) {
				lace_drop_wd(w, ev->wd);
				continue;
			}

			/* 先复制目录路径：后续 add_dir 可能 realloc items */
			it = lace_find_wd(w, ev->wd);
			if (!it)
				continue;
			snprintf(base, sizeof(base), "%s", it->path);

			if (ev->mask & IN_ISDIR) {
				char sub[LACE_PATH_MAX];
				int k;

				if (!ev->len ||
				    !(ev->mask & (IN_CREATE | IN_MOVED_TO)))
					continue;
				k = snprintf(sub, sizeof(sub), "%s/%s", base,
					     ev->name);
				if (k > 0 && (size_t)k < sizeof(sub))
					lace_add_dir(w, sub, 0);
				continue;
			}

			/*
			 * 普通文件只在内容落盘后扫描：
			 * IN_CREATE 阶段内容通常为空，交给 CLOSE_WRITE 处理。
			 */
			if (ev->len &&
			    (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO))) {
				char file[LACE_PATH_MAX];
				int k;

				k = snprintf(file, sizeof(file), "%s/%s", base,
					     ev->name);
				if (k > 0 && (size_t)k < sizeof(file)) {
					handled++;
					if (cb)
						cb(ud, file);
				}
			}
		}
	}
}
