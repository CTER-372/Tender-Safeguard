#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "integrity.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sha256.h"

static void lace_finding(lace_findings *f, const char *fmt, ...)
{
	va_list ap;

	if (f->n >= (int)(sizeof(f->items) / sizeof(f->items[0])))
		return;
	va_start(ap, fmt);
	vsnprintf(f->items[f->n], sizeof(f->items[0]), fmt, ap);
	va_end(ap);
	f->n++;
}

static int lace_all_digits(const char *s)
{
	if (!s || !*s)
		return 0;
	for (; *s; s++) {
		if (!isdigit((unsigned char)*s))
			return 0;
	}
	return 1;
}

static int lace_proc_alive(int pid)
{
	char path[64];

	snprintf(path, sizeof(path), "/proc/%d", pid);
	return access(path, F_OK) == 0;
}

int lace_pid_from_spec(const char *spec, int *pid)
{
	DIR *d;
	struct dirent *de;

	if (!spec || !*spec)
		return -1;

	if (lace_all_digits(spec)) {
		int p = atoi(spec);

		if (p <= 0 || !lace_proc_alive(p))
			return -1;
		*pid = p;
		return 0;
	}

	d = opendir("/proc");
	if (!d)
		return -1;

	while ((de = readdir(d))) {
		char link[LACE_PATH_MAX];
		char proc[300];
		ssize_t n;

		if (!lace_all_digits(de->d_name))
			continue;
		snprintf(proc, sizeof(proc), "/proc/%s/exe", de->d_name);
		n = readlink(proc, link, sizeof(link) - 1);
		if (n <= 0)
			continue;
		link[n] = '\0';

		if (strcmp(link, spec) == 0) {
			*pid = atoi(de->d_name);
			closedir(d);
			return 0;
		}
	}
	closedir(d);
	return -1;
}

int lace_integrity_add(lace_proc_entry *procs, int max, int *n,
		       const char *spec, char *err, size_t err_sz)
{
	lace_proc_entry *e;
	char path[64];
	char link[LACE_PATH_MAX];
	char sha[65];
	ssize_t len;
	int pid, i;

	if (lace_pid_from_spec(spec, &pid) < 0) {
		snprintf(err, err_sz, "找不到进程: %s", spec);
		return -1;
	}
	for (i = 0; i < *n; i++) {
		if (procs[i].pid == pid) {
			snprintf(err, err_sz, "PID %d 已在保护列表", pid);
			return 0;
		}
	}
	if (*n >= max) {
		snprintf(err, err_sz, "保护列表已满");
		return -1;
	}

	snprintf(path, sizeof(path), "/proc/%d/exe", pid);
	len = readlink(path, link, sizeof(link) - 1);
	if (len <= 0) {
		snprintf(err, err_sz, "无法读取 /proc/%d/exe", pid);
		return -1;
	}
	link[len] = '\0';

	if (lace_sha256_file(link, sha, NULL) < 0)
		sha[0] = '\0';

	e = &procs[*n];
	memset(e, 0, sizeof(*e));
	e->pid = pid;
	e->active = 1;
	snprintf(e->exe, sizeof(e->exe), "%s", link);
	snprintf(e->baseline_sha, sizeof(e->baseline_sha), "%s", sha);
	(*n)++;
	return 0;
}

int lace_integrity_remove(lace_proc_entry *procs, int *n, const char *target)
{
	int pid, i;

	if (lace_pid_from_spec(target, &pid) < 0 && lace_all_digits(target))
		pid = atoi(target);

	for (i = 0; i < *n; i++) {
		if (procs[i].pid == pid ||
		    strcmp(procs[i].exe, target) == 0) {
			memmove(&procs[i], &procs[i + 1],
				(size_t)(*n - i - 1) * sizeof(procs[0]));
			(*n)--;
			return 0;
		}
	}
	return -1;
}

static void lace_check_proc(lace_proc_entry *e, lace_findings *f)
{
	char path[LACE_PATH_MAX];
	char link[LACE_PATH_MAX];
	char *buf = NULL;
	size_t len = 0;
	ssize_t n;

	if (!lace_proc_alive(e->pid)) {
		lace_finding(f, "pid=%d type=exited exe=%s", e->pid, e->exe);
		e->active = 0;
		return;
	}

	/* 1. 可执行文件路径是否被替换 */
	snprintf(path, sizeof(path), "/proc/%d/exe", e->pid);
	n = readlink(path, link, sizeof(link) - 1);
	if (n <= 0) {
		lace_finding(f, "pid=%d type=exe_unreadable", e->pid);
	} else {
		link[n] = '\0';
		if (strcmp(link, e->exe) != 0)
			lace_finding(f, "pid=%d type=exe_changed old=%s new=%s",
				     e->pid, e->exe, link);
		else if (e->baseline_sha[0]) {
			char sha[65];

			if (lace_sha256_file(link, sha, NULL) == 0 &&
			    strcmp(sha, e->baseline_sha) != 0)
				lace_finding(
					f,
					"pid=%d type=exe_hash_mismatch exe=%s",
					e->pid, link);
		}
	}

	/* 2. TracerPid（被调试） */
	snprintf(path, sizeof(path), "/proc/%d/status", e->pid);
	if (lace_read_file(path, &buf, &len) == 0) {
		char *p = strstr(buf, "TracerPid:");

		if (p) {
			int tracer = atoi(p + 10);

			if (tracer > 0)
				lace_finding(f,
					     "pid=%d type=traced tracer=%d",
					     e->pid, tracer);
		}
		free(buf);
		buf = NULL;
	}

	/* 3. LD_PRELOAD / LD_AUDIT 注入 */
	snprintf(path, sizeof(path), "/proc/%d/environ", e->pid);
	if (lace_read_file(path, &buf, &len) == 0) {
		if (memmem(buf, len, "LD_PRELOAD=", 11))
			lace_finding(f, "pid=%d type=ld_preload", e->pid);
		if (memmem(buf, len, "LD_AUDIT=", 9))
			lace_finding(f, "pid=%d type=ld_audit", e->pid);
		free(buf);
		buf = NULL;
	}

	/* 4. 可疑内存映射：deleted / memfd / rwx */
	snprintf(path, sizeof(path), "/proc/%d/maps", e->pid);
	if (lace_read_file(path, &buf, &len) == 0) {
		char *save = NULL;
		char *line;

		for (line = strtok_r(buf, "\n", &save); line;
		     line = strtok_r(NULL, "\n", &save)) {
			char perms[8] = { 0 };

			if (sscanf(line, "%*s %7s", perms) != 1)
				continue;

			if (strstr(line, "memfd:"))
				lace_finding(f,
					     "pid=%d type=memfd_map %s",
					     e->pid, line);
			else if (strstr(line, "(deleted)") &&
				 perms[0] && perms[2] == 'x')
				lace_finding(f,
					     "pid=%d type=deleted_exec_map %s",
					     e->pid, line);
			else if (perms[0] == 'r' && perms[1] == 'w' &&
				 perms[2] == 'x')
				lace_finding(f, "pid=%d type=rwx_map %s",
					     e->pid, line);
			if (f->n >= (int)(sizeof(f->items) /
					  sizeof(f->items[0])))
				break;
		}
		free(buf);
	}
}

int lace_integrity_cycle(lace_proc_entry *procs, int n, lace_findings *out)
{
	int i;

	out->n = 0;
	for (i = 0; i < n; i++) {
		if (!procs[i].active)
			continue;
		lace_check_proc(&procs[i], out);
	}
	return out->n;
}
