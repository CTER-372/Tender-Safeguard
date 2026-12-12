/* 受保护进程完整性 / 反调试检测 */
#ifndef LACE_INTEGRITY_H
#define LACE_INTEGRITY_H

#include <stddef.h>

#include "util.h"

typedef struct {
	int pid;
	char exe[LACE_PATH_MAX];
	char baseline_sha[65];
	int active;
} lace_proc_entry;

typedef struct {
	char items[32][512];
	int n;
} lace_findings;

/* spec 可以是 PID 或可执行文件绝对路径 */
int lace_pid_from_spec(const char *spec, int *pid);

int lace_integrity_add(lace_proc_entry *procs, int max, int *n,
		       const char *spec, char *err, size_t err_sz);
int lace_integrity_remove(lace_proc_entry *procs, int *n, const char *target);
int lace_integrity_cycle(lace_proc_entry *procs, int n, lace_findings *out);

#endif
