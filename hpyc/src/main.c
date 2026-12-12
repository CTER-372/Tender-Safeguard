/*
 * hpycd - HPYC 用户态守护进程
 *
 * 职责：
 *   1. 通过 Generic Netlink 配置内核传感器并接收事件
 *   2. 受保护进程的完整性与反调试巡检
 *   3. 文件特征扫描 / 隔离区管理
 *   4. 事件上报（本地 JSONL + 可选 HTTP）
 *   5. 通过 Unix Socket 向 hpycctl / SDK 暴露控制接口
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "config.h"
#include "integrity.h"
#include "netlink.h"
#include "report.h"
#include "scanner.h"
#include "sdk_server.h"
#include "sha256.h"
#include "util.h"
#include "watcher.h"

#define LACE_VERSION "1.1.0"
#define LACE_MAX_PROC 64

typedef struct {
	lace_config cfg;
	lace_nl *nl;
	lace_engine *eng;
	lace_reporter *rep;
	lace_srv *srv;
	lace_watcher *watcher;
	const char *config_path;

	pthread_mutex_t state_lock; /* procs / counters */
	pthread_mutex_t eng_lock;   /* engine 扫描与重载 */
	pthread_mutex_t nl_lock;    /* netlink 命令通道 */
	pthread_mutex_t rep_lock;   /* 上报日志/HTTP 串行化 */

	lace_proc_entry procs[LACE_MAX_PROC];
	int nprocs;

	int mode;
	uint64_t start_ms;
	unsigned long long ev_count;
	unsigned long long files_scanned;
	unsigned long long infected;
} lace_ctx;

static volatile sig_atomic_t g_stop;
static volatile sig_atomic_t g_reload;

static void lace_on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void lace_on_hup(int sig)
{
	(void)sig;
	g_reload = 1;
}

/* ---------------- JSON 小工具 ---------------- */

static const char *lace_json_key(const char *json, const char *key)
{
	char pat[128];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	return strstr(json, pat);
}

static int lace_json_get_str(const char *json, const char *key, char *out,
			     size_t outsz)
{
	const char *p;
	size_t o = 0;

	if (!json || !out || !outsz)
		return -1;
	p = lace_json_key(json, key);
	if (!p)
		return -1;
	p = strchr(p + 1, ':');
	if (!p)
		return -1;
	p++;
	while (*p == ' ' || *p == '\t')
		p++;
	if (*p != '"')
		return -1;
	p++;

	while (*p && *p != '"' && o + 1 < outsz) {
		if (*p == '\\' && p[1]) {
			p++;
			switch (*p) {
			case 'n':
				out[o++] = '\n';
				break;
			case 't':
				out[o++] = '\t';
				break;
			case 'r':
				out[o++] = '\r';
				break;
			default:
				out[o++] = *p;
				break;
			}
			p++;
		} else {
			out[o++] = *p++;
		}
	}
	out[o] = '\0';
	return 0;
}

static long lace_json_get_int(const char *json, const char *key, long def)
{
	const char *p;

	p = lace_json_key(json, key);
	if (!p)
		return def;
	p = strchr(p + 1, ':');
	if (!p)
		return def;
	return strtol(p + 1, NULL, 10);
}

static void lace_json_str(lace_buf *b, const char *s)
{
	char esc[1024];

	lace_json_escape(s, esc, sizeof(esc));
	lace_buf_appendf(b, "\"%s\"", esc);
}

/* ---------------- 事件 ---------------- */

static const char *lace_ev_name(uint32_t type)
{
	switch (type) {
	case LACE_EV_PTRACE:
		return "ptrace";
	case LACE_EV_PROCVM:
		return "process_vm";
	case LACE_EV_PIDFD:
		return "pidfd_getfd";
	case LACE_EV_KCMP:
		return "kcmp";
	case LACE_EV_MEMOPEN:
		return "mem_open";
	case LACE_EV_EXEC:
		return "exec";
	case LACE_EV_MODULE:
		return "module_load";
	case LACE_EV_RMMOD:
		return "module_unload";
	case LACE_EV_EXIT:
		return "protected_exit";
	case LACE_EV_DENY:
		return "deny";
	default:
		return "unknown";
	}
}

static void lace_event_json(const struct lace_event *ev, lace_buf *b)
{
	char comm[64];
	char path[600];

	lace_json_escape(ev->comm, comm, sizeof(comm));
	lace_json_escape(ev->path, path, sizeof(path));

	lace_buf_appendf(
		b,
		"{\"ts\":%llu,\"kts\":%llu,\"type\":\"%s\",\"pid\":%u,"
		"\"tgid\":%u,\"comm\":\"%s\",\"target\":%llu,"
		"\"arg0\":%llu,\"denied\":%s,\"enforce\":%s,\"path\":\"%s\"}",
		(unsigned long long)lace_now_ms(),
		(unsigned long long)ev->ts, lace_ev_name(ev->type), ev->pid,
		ev->tgid, comm, (unsigned long long)ev->arg1,
		(unsigned long long)ev->arg0,
		(ev->flags & LACE_EF_DENIED) ? "true" : "false",
		(ev->flags & LACE_EF_ENFORCE) ? "true" : "false", path);
}

static void lace_emit(lace_ctx *ctx, const char *json)
{
	pthread_mutex_lock(&ctx->rep_lock);
	lace_report_log(ctx->rep, json);
	lace_report_http(ctx->rep, json);
	pthread_mutex_unlock(&ctx->rep_lock);
}

/* 逐文件威胁事件：便于 SIEM 直接消费，而不是只看扫描汇总 */
static void lace_emit_threat(lace_ctx *ctx, const char *path, const char *rule,
			     const char *sha, unsigned long long size,
			     int quarantined)
{
	lace_buf b;

	lace_buf_init(&b);
	lace_buf_appendf(&b, "{\"ts\":%llu,\"type\":\"threat\",\"path\":",
			 (unsigned long long)lace_now_ms());
	lace_json_str(&b, path ? path : "");
	lace_buf_appendf(&b, ",\"rule\":");
	lace_json_str(&b, rule ? rule : "");
	lace_buf_appendf(&b, ",\"sha256\":");
	lace_json_str(&b, sha ? sha : "");
	lace_buf_appendf(
		&b, ",\"size\":%llu,\"quarantined\":%s,\"mode\":\"%s\"}",
		size, quarantined ? "true" : "false",
		ctx->mode == LACE_MODE_ENFORCE ? "enforce" : "monitor");
	lace_emit(ctx, lace_buf_str(&b));
	lace_buf_free(&b);
}

static void lace_emit_scan_threats(lace_ctx *ctx, const lace_scan_result *res)
{
	int i;

	for (i = 0; i < res->n_hits; i++)
		lace_emit_threat(ctx, res->hits[i].path, res->hits[i].rule,
				 res->hits[i].sha, res->hits[i].size,
				 res->hits[i].quarantined);
}

static void lace_handle_event(lace_ctx *ctx, const struct lace_event *ev)
{
	lace_buf b;

	lace_buf_init(&b);
	lace_event_json(ev, &b);
	ctx->ev_count++;
	lace_emit(ctx, lace_buf_str(&b));

	if ((ev->flags & LACE_EF_DENIED) && ctx->cfg.kill_on_deny && ev->pid &&
	    ev->pid != (uint32_t)getpid()) {
		lace_log(LACE_LOG_WARN, "enforce: 终止攻击进程 pid=%u (%s)",
			 ev->pid, ev->comm);
		kill((pid_t)ev->pid, SIGKILL);
	}
	lace_buf_free(&b);
}

/* ---------------- 巡检 ---------------- */

static void lace_integrity_pass(lace_ctx *ctx)
{
	lace_findings f;
	int i, w;

	pthread_mutex_lock(&ctx->state_lock);
	lace_integrity_cycle(ctx->procs, ctx->nprocs, &f);

	/* 清理已退出进程占用的槽位 */
	for (i = 0, w = 0; i < ctx->nprocs; i++) {
		if (!ctx->procs[i].active)
			continue;
		if (i != w)
			ctx->procs[w] = ctx->procs[i];
		w++;
	}
	ctx->nprocs = w;
	pthread_mutex_unlock(&ctx->state_lock);

	for (i = 0; i < f.n; i++) {
		lace_buf b;

		lace_buf_init(&b);
		lace_buf_appendf(&b,
				 "{\"ts\":%llu,\"type\":\"integrity\","
				 "\"detail\":",
				 (unsigned long long)lace_now_ms());
		lace_json_str(&b, f.items[i]);
		lace_buf_appendf(&b, "}");
		lace_emit(ctx, lace_buf_str(&b));
		ctx->infected++;
		lace_buf_free(&b);
	}
}

static void lace_scan_pass(lace_ctx *ctx, const char *only)
{
	int i;

	pthread_mutex_lock(&ctx->eng_lock);
	if (only && *only) {
		lace_scan_result res;
		lace_buf b;

		memset(&res, 0, sizeof(res));
		lace_engine_scan_path(ctx->eng, only, &res);

		pthread_mutex_lock(&ctx->state_lock);
		ctx->files_scanned += (unsigned long long)res.files_scanned;
		ctx->infected += (unsigned long long)res.files_infected;
		pthread_mutex_unlock(&ctx->state_lock);

		lace_buf_init(&b);
		lace_buf_appendf(&b,
				 "{\"ts\":%llu,\"type\":\"scan\",\"root\":",
				 (unsigned long long)lace_now_ms());
		lace_json_str(&b, only);
		lace_buf_appendf(
			&b,
			",\"scanned\":%d,\"infected\":%d,\"quarantined\":%d,"
			"\"errors\":%d}",
			res.files_scanned, res.files_infected,
			res.files_quarantined, res.errors);
		lace_emit(ctx, lace_buf_str(&b));
		lace_buf_free(&b);
		lace_emit_scan_threats(ctx, &res);
	} else {
		for (i = 0; i < ctx->cfg.n_scan_paths; i++) {
			lace_scan_result res;
			lace_buf b;

			memset(&res, 0, sizeof(res));
			lace_engine_scan_path(ctx->eng,
					      ctx->cfg.scan_paths[i], &res);

			pthread_mutex_lock(&ctx->state_lock);
			ctx->files_scanned +=
				(unsigned long long)res.files_scanned;
			ctx->infected += (unsigned long long)res.files_infected;
			pthread_mutex_unlock(&ctx->state_lock);

			lace_buf_init(&b);
			lace_buf_appendf(
				&b,
				"{\"ts\":%llu,\"type\":\"scan\",\"root\":",
				(unsigned long long)lace_now_ms());
			lace_json_str(&b, ctx->cfg.scan_paths[i]);
			lace_buf_appendf(
				&b,
				",\"scanned\":%d,\"infected\":%d,"
				"\"quarantined\":%d,\"errors\":%d}",
				res.files_scanned, res.files_infected,
				res.files_quarantined, res.errors);
			lace_emit(ctx, lace_buf_str(&b));
			lace_buf_free(&b);
			lace_emit_scan_threats(ctx, &res);
		}
	}
	pthread_mutex_unlock(&ctx->eng_lock);
}

static void lace_heartbeat(lace_ctx *ctx)
{
	lace_buf b;
	int np;

	pthread_mutex_lock(&ctx->state_lock);
	np = ctx->nprocs;
	pthread_mutex_unlock(&ctx->state_lock);

	lace_buf_init(&b);
	lace_buf_appendf(
		&b,
		"{\"ts\":%llu,\"type\":\"heartbeat\",\"uptime_sec\":%llu,"
		"\"mode\":\"%s\",\"protected\":%d,\"events\":%llu,"
		"\"files_scanned\":%llu,\"infected\":%llu}",
		(unsigned long long)lace_now_ms(),
		(unsigned long long)((lace_now_ms() - ctx->start_ms) / 1000),
		ctx->mode == LACE_MODE_ENFORCE ? "enforce" : "monitor", np,
		ctx->ev_count, ctx->files_scanned, ctx->infected);
	lace_emit(ctx, lace_buf_str(&b));
	lace_buf_free(&b);
}

/* ---------------- 实时监控 ---------------- */

static int lace_path_under(const char *path, const char *dir)
{
	size_t n;

	if (!path || !dir || !*dir)
		return 0;
	n = strlen(dir);
	if (strncmp(path, dir, n) != 0)
		return 0;
	return path[n] == '\0' || path[n] == '/';
}

/* 新文件/写入完成时触发：立即扫描并根据结果产出威胁事件 */
static void lace_watch_scan_cb(void *ud, const char *path)
{
	lace_ctx *ctx = (lace_ctx *)ud;
	char rule[64] = { 0 };
	char sha[65] = { 0 };
	struct stat st;
	unsigned long long size = 0;
	int autoq, r;

	if (lstat(path, &st) < 0 || !S_ISREG(st.st_mode))
		return;
	size = (unsigned long long)st.st_size;

	pthread_mutex_lock(&ctx->eng_lock);
	/* 避免扫描自身日志/隔离区造成事件回环 */
	if (lace_path_under(path, ctx->cfg.log_file) ||
	    lace_path_under(path, ctx->cfg.quarantine_dir)) {
		pthread_mutex_unlock(&ctx->eng_lock);
		return;
	}
	autoq = ctx->cfg.auto_quarantine;
	r = lace_engine_scan_file(ctx->eng, path, rule, sizeof(rule), sha,
				  sizeof(sha), autoq);
	pthread_mutex_unlock(&ctx->eng_lock);

	pthread_mutex_lock(&ctx->state_lock);
	ctx->files_scanned++;
	if (r > 0 || r == -2)
		ctx->infected++;
	pthread_mutex_unlock(&ctx->state_lock);

	if (r > 0) {
		lace_log(LACE_LOG_WARN, "实时监控命中: %s (%s)", path, rule);
		lace_emit_threat(ctx, path, rule, sha, size, autoq);
	} else if (r == -2) {
		lace_log(LACE_LOG_WARN, "实时监控命中但隔离失败: %s (%s)", path,
			 rule);
		lace_emit_threat(ctx, path, rule, sha, size, 0);
	}
}

/* ---------------- 配置热加载 ---------------- */

static int lace_reload_config(lace_ctx *ctx)
{
	lace_config nc;
	int rules;

	if (!ctx->config_path)
		return -1;

	lace_config_defaults(&nc);
	if (lace_config_load(&nc, ctx->config_path) < 0) {
		lace_log(LACE_LOG_WARN, "reload: 读取 %s 失败，保留旧配置",
			 ctx->config_path);
		return -1;
	}

	pthread_mutex_lock(&ctx->eng_lock);
	rules = lace_engine_apply_config(ctx->eng, &nc);
	if (rules >= 0)
		ctx->cfg = nc;
	pthread_mutex_unlock(&ctx->eng_lock);

	if (rules < 0) {
		lace_log(LACE_LOG_WARN, "reload: 规则加载失败，保留旧规则");
		return -1;
	}

	ctx->mode = nc.mode;
	if (ctx->nl) {
		pthread_mutex_lock(&ctx->nl_lock);
		lace_nl_set_mode(ctx->nl, ctx->mode == LACE_MODE_ENFORCE);
		pthread_mutex_unlock(&ctx->nl_lock);
	}
	lace_log(LACE_LOG_INFO,
		 "reload: 配置已重载，mode=%s rules=%d（watch_path 变更需重启）",
		 ctx->mode == LACE_MODE_ENFORCE ? "enforce" : "monitor", rules);
	return rules;
}

/* ---------------- SDK 命令 ---------------- */

static void lace_resp_ok(lace_buf *r)
{
	lace_buf_appendf(r, "{\"ok\":true}");
}

static void lace_resp_err(lace_buf *r, const char *msg)
{
	char esc[512];

	lace_json_escape(msg, esc, sizeof(esc));
	lace_buf_appendf(r, "{\"ok\":false,\"error\":\"%s\"}", esc);
}

static void lace_cmd_status(lace_ctx *ctx, lace_buf *r)
{
	int i, nrules;

	pthread_mutex_lock(&ctx->eng_lock);
	nrules = lace_engine_rule_count(ctx->eng);
	pthread_mutex_unlock(&ctx->eng_lock);

	pthread_mutex_lock(&ctx->state_lock);
	lace_buf_appendf(
		r,
		"{\"ok\":true,\"version\":\"%s\",\"mode\":\"%s\","
		"\"kernel\":%s,\"uptime_sec\":%llu,\"events\":%llu,"
		"\"files_scanned\":%llu,\"infected\":%llu,\"rules\":%d,"
		"\"protected\":[",
		LACE_VERSION,
		ctx->mode == LACE_MODE_ENFORCE ? "enforce" : "monitor",
		ctx->nl ? "true" : "false",
		(unsigned long long)((lace_now_ms() - ctx->start_ms) / 1000),
		ctx->ev_count, ctx->files_scanned, ctx->infected, nrules);
	for (i = 0; i < ctx->nprocs; i++) {
		if (!ctx->procs[i].active)
			continue;
		lace_buf_appendf(r, "%s{\"pid\":%d,\"exe\":",
				 i ? "," : "", ctx->procs[i].pid);
		lace_json_str(r, ctx->procs[i].exe);
		lace_buf_appendf(r, "}");
	}
	lace_buf_appendf(r, "]}");
	pthread_mutex_unlock(&ctx->state_lock);
}

static void lace_cmd_protect(lace_ctx *ctx, const char *target, lace_buf *r)
{
	char err[256] = { 0 };
	int prev, pid = 0, rc;

	if (!target || !*target) {
		lace_resp_err(r, "缺少 target");
		return;
	}

	pthread_mutex_lock(&ctx->state_lock);
	prev = ctx->nprocs;
	rc = lace_integrity_add(ctx->procs, LACE_MAX_PROC, &ctx->nprocs,
				target, err, sizeof(err));
	if (rc == 0 && ctx->nprocs > prev)
		pid = ctx->procs[prev].pid;
	pthread_mutex_unlock(&ctx->state_lock);

	if (rc < 0) {
		lace_resp_err(r, err[0] ? err : "保护失败");
		return;
	}
	if (!pid)
		pid = atoi(target);

	if (ctx->nl && pid) {
		pthread_mutex_lock(&ctx->nl_lock);
		rc = lace_nl_protect(ctx->nl, (uint32_t)pid, 1);
		pthread_mutex_unlock(&ctx->nl_lock);
		if (rc < 0)
			lace_log(LACE_LOG_WARN, "protect: 内核注册失败: %s",
				 strerror(-rc));
	}

	lace_buf_appendf(r, "{\"ok\":true,\"pid\":%d}", pid);
}

static void lace_cmd_unprotect(lace_ctx *ctx, const char *target, lace_buf *r)
{
	int pid = 0;

	if (!target || !*target) {
		lace_resp_err(r, "缺少 target");
		return;
	}
	if (lace_pid_from_spec(target, &pid) < 0)
		pid = atoi(target);

	pthread_mutex_lock(&ctx->state_lock);
	lace_integrity_remove(ctx->procs, &ctx->nprocs, target);
	pthread_mutex_unlock(&ctx->state_lock);

	if (ctx->nl && pid > 0) {
		pthread_mutex_lock(&ctx->nl_lock);
		lace_nl_protect(ctx->nl, (uint32_t)pid, 0);
		pthread_mutex_unlock(&ctx->nl_lock);
	}
	lace_buf_appendf(r, "{\"ok\":true,\"pid\":%d}", pid);
}

static void lace_cmd_events(lace_ctx *ctx, long count, lace_buf *r)
{
	struct lace_event evs[64];
	int n = 0, i, got = 0;

	if (!ctx->nl) {
		lace_resp_err(r, "内核模块未加载");
		return;
	}
	if (count <= 0 || count > 64)
		count = 32;

	pthread_mutex_lock(&ctx->nl_lock);
	if (lace_nl_drain_events(ctx->nl, (int)count, evs, &n) < 0)
		n = 0;
	pthread_mutex_unlock(&ctx->nl_lock);

	lace_buf_appendf(r, "{\"ok\":true,\"events\":[");
	for (i = 0; i < n; i++) {
		lace_buf tmp;

		lace_buf_init(&tmp);
		lace_event_json(&evs[i], &tmp);
		lace_buf_appendf(r, "%s%s", got++ ? "," : "",
				 lace_buf_str(&tmp));
		lace_buf_free(&tmp);
	}
	lace_buf_appendf(r, "]}");
}

/* 虚拟化能力探测：读取 hpyc_hv_probe 模块暴露的 /proc/hpyc_hv */
static void lace_cmd_hvprobe(lace_buf *r)
{
	char *buf = NULL;
	size_t len = 0;

	if (lace_read_file("/proc/hpyc_hv", &buf, &len) < 0) {
		lace_resp_err(r, "内核未加载 hpyc_hv_probe 模块");
		return;
	}
	lace_buf_appendf(r, "{\"ok\":true,\"report\":");
	lace_json_str(r, buf);
	lace_buf_appendf(r, "}");
	free(buf);
}

/* EPT 内核页保护：/proc/hpyc_hv_vmm 状态与 /proc/hpyc_hv_vmm_ctl 控制 */
static void lace_cmd_hvstatus(lace_buf *r)
{
	char *buf = NULL, *p, *nl;
	size_t len = 0;
	int first = 1;

	if (lace_read_file("/proc/hpyc_hv_vmm", &buf, &len) < 0) {
		lace_resp_err(r, "内核未加载 hpyc_hv_vmm 模块");
		return;
	}
	lace_buf_appendf(r, "{\"ok\":true,\"report\":[");
	p = buf;
	while (p && *p) {
		nl = strchr(p, '\n');
		if (nl)
			*nl = '\0';
		lace_buf_appendf(r, "%s", first ? "" : ",");
		lace_json_str(r, p);
		first = 0;
		if (!nl)
			break;
		p = nl + 1;
	}
	lace_buf_appendf(r, "]}");
	free(buf);
}

static void lace_cmd_hvctl(lace_buf *r, const char *op)
{
	int fd;
	ssize_t n;

	fd = open("/proc/hpyc_hv_vmm_ctl", O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		lace_resp_err(r, "内核未加载 hpyc_hv_vmm 模块");
		return;
	}
	n = write(fd, op, strlen(op));
	close(fd);
	if (n != (ssize_t)strlen(op)) {
		if (strcmp(op, "arm") == 0)
			lace_resp_err(r, "接管失败：需 allow_takeover=1 且嵌套 VT-x/EPT 可用");
		else if (strcmp(op, "selftest") == 0)
			lace_resp_err(r, "自测失败：写入未被 EPT 拦截（可能尚未接管）");
		else
			lace_resp_err(r, "操作被拒绝：已接管时只能重启虚拟机退出");
		return;
	}
	lace_buf_appendf(r, "{\"ok\":true,\"op\":\"%s\"}", op);
}

static void lace_cmd_scan(lace_ctx *ctx, const char *root, lace_buf *r)
{
	lace_scan_result res;
	int i, first = 1;

	memset(&res, 0, sizeof(res));

	if (root && *root) {
		pthread_mutex_lock(&ctx->eng_lock);
		lace_engine_scan_path(ctx->eng, root, &res);
		pthread_mutex_unlock(&ctx->eng_lock);
	} else {
		pthread_mutex_lock(&ctx->eng_lock);
		for (i = 0; i < ctx->cfg.n_scan_paths; i++)
			lace_engine_scan_path(ctx->eng, ctx->cfg.scan_paths[i],
					      &res);
		pthread_mutex_unlock(&ctx->eng_lock);
	}

	pthread_mutex_lock(&ctx->state_lock);
	ctx->files_scanned += (unsigned long long)res.files_scanned;
	ctx->infected += (unsigned long long)res.files_infected;
	pthread_mutex_unlock(&ctx->state_lock);

	/* 扫描命中同步产出逐文件威胁事件 */
	lace_emit_scan_threats(ctx, &res);

	lace_buf_appendf(
		r,
		"{\"ok\":true,\"scanned\":%d,\"infected\":%d,"
		"\"quarantined\":%d,\"errors\":%d,\"hits\":[",
		res.files_scanned, res.files_infected, res.files_quarantined,
		res.errors);
	for (i = 0; i < res.n_hits; i++) {
		lace_buf_appendf(r, "%s{\"path\":", first ? "" : ",");
		lace_json_str(r, res.hits[i].path);
		lace_buf_appendf(r, ",\"rule\":");
		lace_json_str(r, res.hits[i].rule);
		lace_buf_appendf(r, ",\"sha256\":");
		lace_json_str(r, res.hits[i].sha);
		lace_buf_appendf(r, ",\"quarantined\":%s}",
				 res.hits[i].quarantined ? "true" : "false");
		first = 0;
	}
	lace_buf_appendf(r, "]}");
}

static void lace_cmd_quarantine(lace_ctx *ctx, const char *op, const char *id,
				lace_buf *r)
{
	char err[256] = { 0 };

	if (!op || !*op || strcmp(op, "list") == 0) {
		lace_qentry items[64];
		int n = 0, i;

		pthread_mutex_lock(&ctx->eng_lock);
		lace_engine_qlist(ctx->eng, items, 64, &n);
		pthread_mutex_unlock(&ctx->eng_lock);

		lace_buf_appendf(r, "{\"ok\":true,\"items\":[");
		for (i = 0; i < n; i++) {
			lace_buf_appendf(r, "%s{\"id\":", i ? "," : "");
			lace_json_str(r, items[i].id);
			lace_buf_appendf(r, ",\"path\":");
			lace_json_str(r, items[i].orig_path);
			lace_buf_appendf(r, ",\"sha256\":");
			lace_json_str(r, items[i].sha256);
			lace_buf_appendf(r, ",\"rule\":");
			lace_json_str(r, items[i].rule);
			lace_buf_appendf(r, ",\"size\":%llu,\"ts\":%llu}",
					 (unsigned long long)items[i].size,
					 (unsigned long long)items[i].ts);
		}
		lace_buf_appendf(r, "]}");
		return;
	}

	if (!id || !*id) {
		lace_resp_err(r, "缺少 id");
		return;
	}

	pthread_mutex_lock(&ctx->eng_lock);
	if (strcmp(op, "restore") == 0)
		lace_engine_qrestore(ctx->eng, id, err, sizeof(err));
	else if (strcmp(op, "delete") == 0)
		lace_engine_qdelete(ctx->eng, id, err, sizeof(err));
	else
		snprintf(err, sizeof(err), "未知操作: %s", op);
	pthread_mutex_unlock(&ctx->eng_lock);

	if (err[0])
		lace_resp_err(r, err);
	else
		lace_resp_ok(r);
}

static int lace_hex_decode(const char *s, uint8_t *out, size_t max, size_t *n)
{
	size_t len = 0;
	int hi = -1;

	if (!s)
		return -1;
	for (; *s; s++) {
		int v;

		if (*s == ' ' || *s == ':' || *s == '\t')
			continue;
		if (*s >= '0' && *s <= '9')
			v = *s - '0';
		else if (*s >= 'a' && *s <= 'f')
			v = *s - 'a' + 10;
		else if (*s >= 'A' && *s <= 'F')
			v = *s - 'A' + 10;
		else
			return -1;
		if (hi < 0) {
			hi = v;
		} else {
			if (len >= max)
				return -1;
			out[len++] = (uint8_t)((hi << 4) | v);
			hi = -1;
		}
	}
	if (hi >= 0 || !len)
		return -1;
	*n = len;
	return 0;
}

/* 内核内存扫描：memscan <pid> <hex pattern> */
static void lace_cmd_memscan(lace_ctx *ctx, const char *target,
			     const char *hex, lace_buf *r)
{
	struct lace_scan_hit hits[64];
	uint8_t pattern[LACE_MAX_PATTERN];
	size_t plen = 0;
	int pid, n = 0, i, rc;

	if (!ctx->nl) {
		lace_resp_err(r, "内核模块未加载");
		return;
	}
	pid = atoi(target ? target : "");
	if (pid <= 0) {
		lace_resp_err(r, "需要有效的 PID");
		return;
	}
	if (lace_hex_decode(hex, pattern, sizeof(pattern), &plen) < 0) {
		lace_resp_err(r, "pattern 必须是十六进制字节串");
		return;
	}

	pthread_mutex_lock(&ctx->nl_lock);
	rc = lace_nl_mem_scan(ctx->nl, (uint32_t)pid, pattern, plen, 64, hits,
			      &n);
	pthread_mutex_unlock(&ctx->nl_lock);
	if (rc < 0) {
		lace_resp_err(r, strerror(-rc));
		return;
	}

	lace_buf_appendf(r, "{\"ok\":true,\"pid\":%d,\"hits\":[", pid);
	for (i = 0; i < n; i++)
		lace_buf_appendf(r,
				 "%s{\"addr\":%llu,\"len\":%u}",
				 i ? "," : "",
				 (unsigned long long)hits[i].addr,
				 hits[i].len);
	lace_buf_appendf(r, "]}");
}

/* Tender Safeguard: the daemon retains full root while interactive sessions
 * have an empty capability set.  Do not let a restricted client use that
 * privileged daemon to change policy or read arbitrary process memory. */
static int lace_peer_is_admin(pid_t pid)
{
	char path[64], line[256];
	FILE *fp;
	int allowed = 0;

	if (pid <= 0)
		return 0;
	snprintf(path, sizeof(path), "/proc/%ld/status", (long)pid);
	fp = fopen(path, "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "CapEff:", 7) == 0) {
			unsigned long long caps = 0;

			if (sscanf(line + 7, "%llx", &caps) == 1)
				allowed = (caps & (1ULL << 12)) != 0; /* CAP_NET_ADMIN */
			break;
		}
	}
	fclose(fp);
	return allowed;
}

static int lace_command_needs_admin(const char *cmd)
{
	static const char *const readonly[] = {
		"ping", "version", "status", "events", NULL
	};
	size_t i;

	for (i = 0; readonly[i]; i++) {
		if (strcmp(cmd, readonly[i]) == 0)
			return 0;
	}
	if (strcmp(cmd, "quarantine") == 0) {
		/* The operation is parsed below; list is read-only, every
		 * quarantine mutation requires the full-root session. */
		return -1;
	}
	return 1;
}

static void hpyc_sdk_handler(const char *req, lace_buf *resp, void *ud,
			     pid_t peer_pid)
{
	lace_ctx *ctx = (lace_ctx *)ud;
	char cmd[64] = { 0 };
	char target[LACE_PATH_MAX] = { 0 };
	char path[LACE_PATH_MAX] = { 0 };
	char op[32] = { 0 };
	char id[128] = { 0 };
	char mode[32] = { 0 };
	char pattern[1600] = { 0 };

	if (!req || !*req) {
		lace_resp_err(resp, "空请求");
		return;
	}
	if (lace_json_get_str(req, "cmd", cmd, sizeof(cmd)) < 0) {
		lace_resp_err(resp, "缺少 cmd");
		return;
	}
	lace_json_get_str(req, "target", target, sizeof(target));
	lace_json_get_str(req, "path", path, sizeof(path));
	lace_json_get_str(req, "op", op, sizeof(op));
	lace_json_get_str(req, "id", id, sizeof(id));
	lace_json_get_str(req, "mode", mode, sizeof(mode));
	lace_json_get_str(req, "pattern", pattern, sizeof(pattern));

	{
		int needs_admin = lace_command_needs_admin(cmd);

		if (needs_admin < 0)
			needs_admin = strcmp(op, "list") != 0;
		if (needs_admin && !lace_peer_is_admin(peer_pid)) {
			lace_resp_err(resp, "需要 tender-root 完整 root 权限");
			return;
		}
	}

	if (strcmp(cmd, "ping") == 0) {
		lace_buf_appendf(resp, "{\"ok\":true,\"reply\":\"pong\"}");
	} else if (strcmp(cmd, "version") == 0) {
		lace_buf_appendf(resp, "{\"ok\":true,\"version\":\"%s\"}",
				 LACE_VERSION);
	} else if (strcmp(cmd, "status") == 0) {
		lace_cmd_status(ctx, resp);
	} else if (strcmp(cmd, "protect") == 0) {
		lace_cmd_protect(ctx, target, resp);
	} else if (strcmp(cmd, "unprotect") == 0) {
		lace_cmd_unprotect(ctx, target, resp);
	} else if (strcmp(cmd, "events") == 0) {
		lace_cmd_events(ctx, lace_json_get_int(req, "count", 32), resp);
	} else if (strcmp(cmd, "scan") == 0) {
		lace_cmd_scan(ctx, path[0] ? path : target, resp);
	} else if (strcmp(cmd, "memscan") == 0) {
		lace_cmd_memscan(ctx, target, pattern, resp);
	} else if (strcmp(cmd, "hvprobe") == 0) {
		lace_cmd_hvprobe(resp);
	} else if (strcmp(cmd, "hvstatus") == 0) {
		lace_cmd_hvstatus(resp);
	} else if (strcmp(cmd, "hvstart") == 0) {
		lace_cmd_hvctl(resp, "arm");
	} else if (strcmp(cmd, "hvselftest") == 0) {
		lace_cmd_hvctl(resp, "selftest");
	} else if (strcmp(cmd, "hvstop") == 0) {
		lace_cmd_hvctl(resp, "off");
	} else if (strcmp(cmd, "quarantine") == 0) {
		lace_cmd_quarantine(ctx, op, id, resp);
	} else if (strcmp(cmd, "reload") == 0) {
		int rc = lace_reload_config(ctx);

		if (rc < 0)
			lace_resp_err(resp, "配置/规则重载失败");
		else
			lace_buf_appendf(resp, "{\"ok\":true,\"rules\":%d}", rc);
	} else if (strcmp(cmd, "mode") == 0) {
		int enforce = strcmp(mode, "enforce") == 0;

		ctx->mode = enforce ? LACE_MODE_ENFORCE : LACE_MODE_MONITOR;
		if (ctx->nl) {
			int rc;

			pthread_mutex_lock(&ctx->nl_lock);
			rc = lace_nl_set_mode(ctx->nl, enforce);
			pthread_mutex_unlock(&ctx->nl_lock);
			if (rc < 0) {
				lace_resp_err(resp, "内核设置模式失败");
				return;
			}
		}
		lace_buf_appendf(resp, "{\"ok\":true,\"mode\":\"%s\"}",
				 enforce ? "enforce" : "monitor");
	} else {
		lace_resp_err(resp, "未知命令");
	}
}

/* ---------------- 初始化 ---------------- */

static void lace_add_protect_spec(lace_ctx *ctx, const char *spec)
{
	char err[256] = { 0 };
	int prev, pid = 0, rc;

	pthread_mutex_lock(&ctx->state_lock);
	prev = ctx->nprocs;
	rc = lace_integrity_add(ctx->procs, LACE_MAX_PROC, &ctx->nprocs, spec,
				err, sizeof(err));
	if (rc == 0 && ctx->nprocs > prev)
		pid = ctx->procs[prev].pid;
	pthread_mutex_unlock(&ctx->state_lock);

	if (rc < 0) {
		lace_log(LACE_LOG_WARN, "protect %s: %s", spec,
			 err[0] ? err : "失败");
		return;
	}
	if (ctx->nl && pid) {
		pthread_mutex_lock(&ctx->nl_lock);
		lace_nl_protect(ctx->nl, (uint32_t)pid, 1);
		pthread_mutex_unlock(&ctx->nl_lock);
	}
	lace_log(LACE_LOG_INFO, "protect %s -> pid %d", spec, pid);
}

static int lace_daemonize(void)
{
	pid_t pid;
	int fd;

	pid = fork();
	if (pid < 0)
		return -1;
	if (pid > 0)
		_exit(0);
	if (setsid() < 0)
		return -1;
	if (chdir("/") < 0)
		return -1;
	fd = open("/dev/null", O_RDWR);
	if (fd >= 0) {
		dup2(fd, STDIN_FILENO);
		dup2(fd, STDOUT_FILENO);
		dup2(fd, STDERR_FILENO);
		if (fd > STDERR_FILENO)
			close(fd);
	}
	return 0;
}

static void lace_usage(const char *argv0)
{
	fprintf(stderr,
		"用法: %s [-c 配置文件] [-f] [-d]\n"
		"  -c PATH  指定配置文件（默认 /etc/hpyc/hpyc.conf）\n"
		"  -f       前台运行（默认）\n"
		"  -d       转入后台运行\n"
		"  -h       显示帮助\n",
		argv0);
}

int main(int argc, char **argv)
{
	const char *config_path = "/etc/hpyc/hpyc.conf";
	int foreground = 1;
	lace_ctx ctx;
	struct sigaction sa;
	uint64_t last_integrity, last_scan, last_hb;
	int i;

	memset(&ctx, 0, sizeof(ctx));

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
			config_path = argv[++i];
		} else if (strcmp(argv[i], "-f") == 0) {
			foreground = 1;
		} else if (strcmp(argv[i], "-d") == 0) {
			foreground = 0;
		} else if (strcmp(argv[i], "-h") == 0) {
			lace_usage(argv[0]);
			return 0;
		} else {
			lace_usage(argv[0]);
			return 2;
		}
	}

	lace_config_defaults(&ctx.cfg);
	if (lace_config_load(&ctx.cfg, config_path) < 0)
		lace_log(LACE_LOG_WARN, "无法读取 %s，使用默认配置",
			 config_path);
	ctx.config_path = config_path;

	ctx.mode = ctx.cfg.mode;
	ctx.start_ms = lace_now_ms();

	pthread_mutex_init(&ctx.state_lock, NULL);
	pthread_mutex_init(&ctx.eng_lock, NULL);
	pthread_mutex_init(&ctx.nl_lock, NULL);
	pthread_mutex_init(&ctx.rep_lock, NULL);

	if (!foreground) {
		if (lace_daemonize() < 0) {
			lace_log(LACE_LOG_ERR, "后台化失败: %s",
				 strerror(errno));
			return 1;
		}
	}

	signal(SIGPIPE, SIG_IGN);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = lace_on_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; /* 不设置 SA_RESTART，让 poll 被信号打断 */
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sa.sa_handler = lace_on_hup;
	sigaction(SIGHUP, &sa, NULL);

	if (geteuid() != 0)
		lace_log(LACE_LOG_WARN,
			 "当前非 root，内核传感器与 /proc 访问可能受限");

	ctx.eng = lace_engine_new(&ctx.cfg);
	if (!ctx.eng) {
		lace_log(LACE_LOG_ERR, "扫描引擎初始化失败");
		return 1;
	}
	ctx.rep = lace_reporter_new(&ctx.cfg);
	if (!ctx.rep) {
		lace_log(LACE_LOG_ERR, "上报模块初始化失败");
		lace_engine_free(ctx.eng);
		return 1;
	}

	/* 实时文件监控（配置了 watch_path 才启用） */
	ctx.watcher = lace_watcher_new(&ctx.cfg);
	if (!ctx.watcher && ctx.cfg.n_watch_paths > 0) {
		lace_log(LACE_LOG_WARN,
			 "实时监控未启用，仅保留定期扫描与完整性巡检");
	}

	ctx.nl = lace_nl_open();
	if (ctx.nl) {
		char pong[64];

		/* 确认内核控制面真的可用（非 root 时通常为 -EPERM） */
		pthread_mutex_lock(&ctx.nl_lock);
		if (lace_nl_ping(ctx.nl, pong, sizeof(pong)) < 0) {
			pthread_mutex_unlock(&ctx.nl_lock);
			lace_nl_close(ctx.nl);
			ctx.nl = NULL;
		} else {
			pthread_mutex_unlock(&ctx.nl_lock);
		}
	}
	if (!ctx.nl) {
		lace_log(LACE_LOG_WARN,
			 "内核模块不可用，进入降级模式（仅文件扫描/巡检）");
	} else {
		pthread_mutex_lock(&ctx.nl_lock);
		lace_nl_set_mode(ctx.nl, ctx.mode == LACE_MODE_ENFORCE);
		lace_nl_authorize(ctx.nl, (uint32_t)getpid(), 1);
		pthread_mutex_unlock(&ctx.nl_lock);

		/* 自保护：把自身加入受保护进程 */
		{
			char self[32];

			snprintf(self, sizeof(self), "%d", getpid());
			lace_add_protect_spec(&ctx, self);
		}

		/* 清理启动前的积压事件 */
		{
			struct lace_event evs[64];
			int n = 0, k;

			pthread_mutex_lock(&ctx.nl_lock);
			lace_nl_drain_events(ctx.nl, 64, evs, &n);
			pthread_mutex_unlock(&ctx.nl_lock);
			for (k = 0; k < n; k++)
				lace_handle_event(&ctx, &evs[k]);
		}
	}

	for (i = 0; i < ctx.cfg.n_protect; i++)
		lace_add_protect_spec(&ctx, ctx.cfg.protect_paths[i]);

	ctx.srv = lace_srv_new(ctx.cfg.sdk_socket, hpyc_sdk_handler, &ctx);
	if (!ctx.srv) {
		lace_log(LACE_LOG_ERR, "SDK 服务初始化失败");
		goto cleanup;
	}
	if (lace_srv_start(ctx.srv) < 0) {
		lace_log(LACE_LOG_ERR, "SDK 服务启动失败");
		goto cleanup;
	}

	lace_log(LACE_LOG_INFO,
		 "hpycd %s 启动：mode=%s kernel=%s rules=%d", LACE_VERSION,
		 ctx.mode == LACE_MODE_ENFORCE ? "enforce" : "monitor",
		 ctx.nl ? "yes" : "no", lace_engine_rule_count(ctx.eng));

	last_integrity = last_scan = last_hb = lace_now_ms();

	while (!g_stop) {
		struct pollfd pfds[2];
		int nfds = 0, nl_idx = -1, w_idx = -1;
		int r;

		if (ctx.nl) {
			nl_idx = nfds;
			pfds[nfds].fd = lace_nl_fd(ctx.nl);
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}
		if (ctx.watcher) {
			w_idx = nfds;
			pfds[nfds].fd = lace_watcher_fd(ctx.watcher);
			pfds[nfds].events = POLLIN;
			pfds[nfds].revents = 0;
			nfds++;
		}

		r = poll(nfds ? pfds : NULL, (nfds_t)nfds, 500);

		if (r > 0 && nl_idx >= 0 && (pfds[nl_idx].revents & POLLIN)) {
			struct lace_event ev;

			while (!g_stop &&
			       lace_nl_recv_event(ctx.nl, &ev, 0) == 1)
				lace_handle_event(&ctx, &ev);
		}
		if (r > 0 && w_idx >= 0 && (pfds[w_idx].revents & POLLIN)) {
			if (lace_watcher_dispatch(ctx.watcher, lace_watch_scan_cb,
						  &ctx) < 0)
				lace_log(LACE_LOG_WARN, "watch: 读取事件失败: %s",
					 strerror(errno));
		}

		if (g_reload) {
			g_reload = 0;
			lace_reload_config(&ctx);
		}

		{
			uint64_t now = lace_now_ms();

			if (now - last_integrity >= 15000) {
				lace_integrity_pass(&ctx);
				last_integrity = now;
			}
			if (ctx.cfg.scan_interval_sec > 0 &&
			    now - last_scan >=
				    (uint64_t)ctx.cfg.scan_interval_sec * 1000) {
				lace_scan_pass(&ctx, NULL);
				last_scan = now;
			}
			if (ctx.cfg.heartbeat_sec > 0 &&
			    now - last_hb >=
				    (uint64_t)ctx.cfg.heartbeat_sec * 1000) {
				lace_heartbeat(&ctx);
				last_hb = now;
			}
		}
	}

	lace_log(LACE_LOG_INFO, "收到退出信号，正在停止");

cleanup:
	if (ctx.srv) {
		lace_srv_stop(ctx.srv);
		lace_srv_free(ctx.srv);
		ctx.srv = NULL;
	}
	if (ctx.nl) {
		lace_nl_authorize(ctx.nl, (uint32_t)getpid(), 0);
		lace_nl_close(ctx.nl);
	}
	if (ctx.watcher)
		lace_watcher_free(ctx.watcher);
	if (ctx.rep)
		lace_reporter_free(ctx.rep);
	if (ctx.eng)
		lace_engine_free(ctx.eng);
	pthread_mutex_destroy(&ctx.state_lock);
	pthread_mutex_destroy(&ctx.eng_lock);
	pthread_mutex_destroy(&ctx.nl_lock);
	pthread_mutex_destroy(&ctx.rep_lock);
	return 0;
}
