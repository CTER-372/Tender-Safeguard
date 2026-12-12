#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "scanner.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sha256.h"
#include "util.h"

#define LACE_MAX_RULES      512
#define LACE_MAX_FILE_SIZE  (64u * 1024u * 1024u)
#define LACE_MAX_SCAN_FILES 200000
#define LACE_MAX_DEPTH      12

struct lace_engine {
	lace_config cfg;
	lace_rule *rules;
	int nrules;
	unsigned int qseq;
};

const char *lace_engine_qdir(const lace_engine *e)
{
	return e->cfg.quarantine_dir;
}

int lace_engine_rule_count(const lace_engine *e)
{
	return e->nrules;
}

/* ---------------- 规则解析 ---------------- */

static int lace_hex_decode(const char *s, uint8_t *out, size_t max,
			   size_t *len)
{
	size_t n = 0;
	int hi = -1;

	for (; *s; s++) {
		int v;

		if (*s == ' ' || *s == '\t' || *s == ':')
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
			if (n >= max)
				return -1;
			out[n++] = (uint8_t)((hi << 4) | v);
			hi = -1;
		}
	}
	if (hi >= 0 || n == 0)
		return -1;
	*len = n;
	return 0;
}

static void lace_rule_free(lace_rule *r)
{
	if (r->has_re) {
		regfree(&r->re);
		r->has_re = 0;
	}
}

static int lace_rules_load(const char *path, lace_rule **out, int *n_out)
{
	lace_rule *rules;
	int n = 0;
	char line[4096];
	FILE *fp;

	*out = NULL;
	*n_out = 0;

	rules = calloc(LACE_MAX_RULES, sizeof(*rules));
	if (!rules)
		return -1;

	fp = fopen(path, "r");
	if (!fp) {
		free(rules);
		return -1;
	}

	while (fgets(line, sizeof(line), fp) && n < LACE_MAX_RULES) {
		char *name, *type, *value, *p, *hash;
		lace_rule *r;

		hash = strchr(line, '#');
		if (hash)
			*hash = '\0';

		name = lace_trim(line);
		if (!*name)
			continue;

		p = strchr(name, '|');
		if (!p)
			continue;
		*p++ = '\0';
		type = lace_trim(p);
		p = strchr(type, '|');
		if (!p)
			continue;
		*p++ = '\0';
		value = lace_trim(p);
		name = lace_trim(name);
		type = lace_trim(type);

		r = &rules[n];
		snprintf(r->name, sizeof(r->name), "%s", name);
		if (!r->name[0])
			continue;

		if (strcmp(type, "hex") == 0) {
			r->type = LACE_RULE_HEX;
			if (lace_hex_decode(value, r->bytes,
					    sizeof(r->bytes), &r->blen) < 0)
				continue;
		} else if (strcmp(type, "text") == 0) {
			r->type = LACE_RULE_TEXT;
			snprintf(r->text, sizeof(r->text), "%s", value);
			r->blen = strlen(r->text);
			if (!r->blen)
				continue;
			if (r->blen > sizeof(r->bytes))
				r->blen = sizeof(r->bytes);
			memcpy(r->bytes, r->text, r->blen);
		} else if (strcmp(type, "regex") == 0) {
			r->type = LACE_RULE_REGEX;
			snprintf(r->text, sizeof(r->text), "%s", value);
			if (regcomp(&r->re, r->text,
				    REG_EXTENDED | REG_NOSUB) != 0)
				continue;
			r->has_re = 1;
		} else if (strcmp(type, "sha256") == 0) {
			size_t i;

			r->type = LACE_RULE_SHA256;
			snprintf(r->sha, sizeof(r->sha), "%s", value);
			for (i = 0; r->sha[i]; i++)
				r->sha[i] = (char)tolower((unsigned char)r->sha[i]);
		} else {
			continue;
		}

		n++;
	}
	fclose(fp);

	*out = rules;
	*n_out = n;
	return 0;
}

/* ---------------- 引擎生命周期 ---------------- */

lace_engine *lace_engine_new(const lace_config *cfg)
{
	lace_engine *e;

	e = calloc(1, sizeof(*e));
	if (!e)
		return NULL;
	e->cfg = *cfg;

	if (lace_rules_load(e->cfg.rules_file, &e->rules, &e->nrules) < 0) {
		lace_log(LACE_LOG_WARN, "rules: 无法加载 %s，使用空规则集",
			 e->cfg.rules_file);
		e->rules = NULL;
		e->nrules = 0;
	}
	lace_mkdir_p(e->cfg.quarantine_dir, 0750);
	return e;
}

void lace_engine_free(lace_engine *e)
{
	int i;

	if (!e)
		return;
	for (i = 0; i < e->nrules; i++)
		lace_rule_free(&e->rules[i]);
	free(e->rules);
	free(e);
}

int lace_engine_reload(lace_engine *e)
{
	lace_rule *rules;
	int n = 0, i;

	if (lace_rules_load(e->cfg.rules_file, &rules, &n) < 0)
		return -1;

	for (i = 0; i < e->nrules; i++)
		lace_rule_free(&e->rules[i]);
	free(e->rules);
	e->rules = rules;
	e->nrules = n;
	return 0;
}

int lace_engine_apply_config(lace_engine *e, const lace_config *cfg)
{
	lace_rule *rules;
	int n = 0, i;

	if (!e || !cfg)
		return -1;
	if (lace_rules_load(cfg->rules_file, &rules, &n) < 0)
		return -1;

	for (i = 0; i < e->nrules; i++)
		lace_rule_free(&e->rules[i]);
	free(e->rules);
	e->rules = rules;
	e->nrules = n;
	e->cfg = *cfg;
	return n;
}

/* 记录一条命中，供上层生成逐文件威胁事件 */
static void lace_result_hit(lace_scan_result *res, const char *path,
			    const char *rule, const char *sha,
			    unsigned long long size, int quarantined)
{
	int idx = res->n_hits;

	if (idx >= (int)(sizeof(res->hits) / sizeof(res->hits[0])))
		return;
	snprintf(res->hits[idx].path, sizeof(res->hits[idx].path), "%s", path);
	snprintf(res->hits[idx].rule, sizeof(res->hits[idx].rule), "%s",
		 rule ? rule : "");
	snprintf(res->hits[idx].sha, sizeof(res->hits[idx].sha), "%s",
		 sha ? sha : "");
	res->hits[idx].size = size;
	res->hits[idx].quarantined = quarantined;
	res->n_hits++;
}

/* ---------------- 匹配 ---------------- */

static const char *lace_match_buffer(lace_engine *e, const uint8_t *buf,
				     size_t len, const char *sha)
{
	int i;

	for (i = 0; i < e->nrules; i++) {
		lace_rule *r = &e->rules[i];

		switch (r->type) {
		case LACE_RULE_SHA256:
			if (sha && strcasecmp(sha, r->sha) == 0)
				return r->name;
			break;
		case LACE_RULE_HEX:
		case LACE_RULE_TEXT:
			if (r->blen && len >= r->blen &&
			    memmem(buf, len, r->bytes, r->blen))
				return r->name;
			break;
		case LACE_RULE_REGEX:
			if (r->has_re && len > 0) {
				regmatch_t m;

				m.rm_so = 0;
				m.rm_eo = (regoff_t)len;
				if (regexec(&r->re, (const char *)buf, 1, &m,
					    REG_STARTEND) == 0)
					return r->name;
			}
			break;
		default:
			break;
		}
	}
	return NULL;
}

/* ---------------- 隔离区 ---------------- */

static int lace_write_meta(const char *meta, const char *orig,
			   const char *sha, const char *rule, uint64_t size)
{
	FILE *fp;

	fp = fopen(meta, "w");
	if (!fp)
		return -1;
	fprintf(fp, "orig_path=%s\n", orig);
	fprintf(fp, "sha256=%s\n", sha ? sha : "");
	fprintf(fp, "rule=%s\n", rule ? rule : "");
	fprintf(fp, "size=%llu\n", (unsigned long long)size);
	fprintf(fp, "ts=%llu\n", (unsigned long long)lace_now_ms());
	fclose(fp);
	return 0;
}

static int lace_quarantine_file(lace_engine *e, const char *path,
				const char *rule, const char *sha,
				uint64_t size)
{
	char id[96];
	char dst[LACE_PATH_MAX + 128], meta[LACE_PATH_MAX + 128];
	int n;

	n = snprintf(id, sizeof(id), "%llu-%u",
		     (unsigned long long)lace_now_ms(), e->qseq++);
	if (n < 0 || (size_t)n >= sizeof(id))
		return -1;

	if (lace_mkdir_p(e->cfg.quarantine_dir, 0750) < 0)
		return -1;

	snprintf(dst, sizeof(dst), "%s/%s.quar", e->cfg.quarantine_dir, id);
	snprintf(meta, sizeof(meta), "%s/%s.meta", e->cfg.quarantine_dir, id);

	if (lace_copy_file(path, dst) < 0) {
		unlink(dst);
		return -1;
	}
	if (unlink(path) < 0) {
		unlink(dst);
		return -1;
	}
	if (lace_write_meta(meta, path, sha, rule, size) < 0) {
		/* 元数据写失败则回滚，避免产生孤儿隔离文件 */
		unlink(dst);
		return -1;
	}
	return 0;
}

static int lace_valid_id(const char *id)
{
	const char *p;

	if (!id || !*id)
		return 0;
	for (p = id; *p; p++) {
		if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' &&
		    *p != '.')
			return 0;
	}
	return 1;
}

static int lace_parse_meta(const char *path, lace_qentry *q)
{
	char *buf = NULL, *line, *save = NULL;
	size_t len;

	if (lace_read_file(path, &buf, &len) < 0)
		return -1;

	memset(q, 0, sizeof(*q));
	for (line = strtok_r(buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		char *eq = strchr(line, '=');

		if (!eq)
			continue;
		*eq++ = '\0';
		if (strcmp(line, "orig_path") == 0)
			snprintf(q->orig_path, sizeof(q->orig_path), "%s", eq);
		else if (strcmp(line, "sha256") == 0)
			snprintf(q->sha256, sizeof(q->sha256), "%s", eq);
		else if (strcmp(line, "rule") == 0)
			snprintf(q->rule, sizeof(q->rule), "%s", eq);
		else if (strcmp(line, "size") == 0)
			q->size = strtoull(eq, NULL, 10);
		else if (strcmp(line, "ts") == 0)
			q->ts = strtoull(eq, NULL, 10);
	}
	free(buf);
	return 0;
}

int lace_engine_qlist(lace_engine *e, lace_qentry *out, int max, int *n)
{
	DIR *d;
	struct dirent *de;

	*n = 0;
	d = opendir(e->cfg.quarantine_dir);
	if (!d)
		return -1;

	while ((de = readdir(d)) && *n < max) {
		char path[LACE_PATH_MAX + 256];
		size_t len = strlen(de->d_name);

		if (len < 6 || strcmp(de->d_name + len - 5, ".meta") != 0)
			continue;
		snprintf(path, sizeof(path), "%s/%s",
			 e->cfg.quarantine_dir, de->d_name);
		if (lace_parse_meta(path, &out[*n]) < 0)
			continue;
		snprintf(out[*n].id, sizeof(out[*n].id), "%.*s",
			 (int)(len - 5), de->d_name);
		(*n)++;
	}
	closedir(d);
	return 0;
}

static void lace_find_meta(lace_engine *e, const char *id, char *meta,
			   size_t meta_sz, char *quar, size_t quar_sz)
{
	snprintf(meta, meta_sz, "%s/%s.meta", e->cfg.quarantine_dir, id);
	snprintf(quar, quar_sz, "%s/%s.quar", e->cfg.quarantine_dir, id);
}

int lace_engine_qrestore(lace_engine *e, const char *id, char *err,
			 size_t err_sz)
{
	char meta[LACE_PATH_MAX + 128], quar[LACE_PATH_MAX + 128];
	char dest[LACE_PATH_MAX + 32];
	char sha[65] = { 0 };
	lace_qentry q;

	if (!lace_valid_id(id)) {
		snprintf(err, err_sz, "非法的隔离区 ID");
		return -1;
	}
	lace_find_meta(e, id, meta, sizeof(meta), quar, sizeof(quar));

	if (lace_parse_meta(meta, &q) < 0) {
		snprintf(err, err_sz, "找不到隔离记录");
		return -1;
	}

	/* 隔离文件可能被其它 root 级程序篡改，恢复前校验内容哈希 */
	if (q.sha256[0]) {
		if (lace_sha256_file(quar, sha, NULL) < 0) {
			snprintf(err, err_sz, "隔离文件缺失或不可读");
			return -1;
		}
		if (strcasecmp(sha, q.sha256) != 0) {
			snprintf(err, err_sz,
				 "隔离文件校验失败（可能被篡改），拒绝恢复");
			return -1;
		}
	}

	if (access(q.orig_path, F_OK) == 0)
		snprintf(dest, sizeof(dest), "%s.restored-%s", q.orig_path, id);
	else
		snprintf(dest, sizeof(dest), "%s", q.orig_path);

	if (lace_mkdir_for_file(dest) < 0) {
		snprintf(err, err_sz, "无法创建目标目录: %s", strerror(errno));
		return -1;
	}
	if (lace_copy_file(quar, dest) < 0) {
		snprintf(err, err_sz, "恢复失败: %s", strerror(errno));
		return -1;
	}
	unlink(quar);
	unlink(meta);
	return 0;
}

int lace_engine_qdelete(lace_engine *e, const char *id, char *err,
			size_t err_sz)
{
	char meta[LACE_PATH_MAX + 128], quar[LACE_PATH_MAX + 128];

	if (!lace_valid_id(id)) {
		snprintf(err, err_sz, "非法的隔离区 ID");
		return -1;
	}
	lace_find_meta(e, id, meta, sizeof(meta), quar, sizeof(quar));
	if (unlink(quar) < 0 && errno != ENOENT) {
		snprintf(err, err_sz, "删除失败: %s", strerror(errno));
		return -1;
	}
	unlink(meta);
	return 0;
}

/* ---------------- 单文件扫描 ---------------- */

int lace_engine_scan_file(lace_engine *e, const char *path, char *rule_out,
			  size_t rule_sz, char *sha_out, size_t sha_sz,
			  int quarantine)
{
	struct stat st;
	uint8_t *buf = NULL;
	char sha[65] = { 0 };
	const char *hit = NULL;
	lace_sha256_ctx ctx;
	uint8_t digest[32];
	uint64_t size;
	ssize_t n;
	int fd;

	if (rule_out && rule_sz)
		rule_out[0] = '\0';
	if (sha_out && sha_sz)
		sha_out[0] = '\0';

	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return 0;
	}
	size = (uint64_t)st.st_size;

	if (size > LACE_MAX_FILE_SIZE) {
		/* 超大文件只做流式哈希，避免占用过多内存 */
		uint8_t tmp[65536];

		lace_sha256_init(&ctx);
		for (;;) {
			n = read(fd, tmp, sizeof(tmp));
			if (n < 0) {
				if (errno == EINTR)
					continue;
				close(fd);
				return -1;
			}
			if (n == 0)
				break;
			lace_sha256_update(&ctx, tmp, (size_t)n);
		}
		close(fd);
		lace_sha256_final(&ctx, digest);
		lace_sha256_hex(digest, sha);
		hit = lace_match_buffer(e, NULL, 0, sha);
	} else {
		size_t want = (size_t)size, off = 0;

		buf = malloc(want ? want : 1);
		if (!buf) {
			close(fd);
			return -1;
		}
		while (off < want) {
			n = read(fd, buf + off, want - off);
			if (n < 0) {
				if (errno == EINTR)
					continue;
				free(buf);
				close(fd);
				return -1;
			}
			if (n == 0)
				break;
			off += (size_t)n;
		}
		close(fd);

		lace_sha256_init(&ctx);
		lace_sha256_update(&ctx, buf, off);
		lace_sha256_final(&ctx, digest);
		lace_sha256_hex(digest, sha);

		hit = lace_match_buffer(e, buf, off, sha);
		free(buf);
	}

	if (sha_out && sha_sz)
		snprintf(sha_out, sha_sz, "%s", sha);
	if (!hit)
		return 0;

	if (rule_out && rule_sz)
		snprintf(rule_out, rule_sz, "%s", hit);

	if (quarantine) {
		if (lace_quarantine_file(e, path, hit, sha, size) < 0)
			return -2; /* 命中但隔离失败 */
	}
	return 1;
}

/* ---------------- 目录递归 ---------------- */

static void lace_scan_dir(lace_engine *e, const char *dir, int depth,
			  lace_scan_result *res, int *budget)
{
	DIR *d;
	struct dirent *de;

	if (depth > LACE_MAX_DEPTH || *budget <= 0)
		return;

	d = opendir(dir);
	if (!d) {
		res->errors++;
		return;
	}

	while ((de = readdir(d)) && *budget > 0) {
		char path[LACE_PATH_MAX];
		struct stat st;
		int n;

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;

		n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
		if (n < 0 || (size_t)n >= sizeof(path))
			continue;

		if (lstat(path, &st) < 0)
			continue;

		if (S_ISDIR(st.st_mode)) {
			if (strcmp(path, e->cfg.quarantine_dir) == 0)
				continue;
			lace_scan_dir(e, path, depth + 1, res, budget);
		} else if (S_ISREG(st.st_mode)) {
			char rule[64] = { 0 };
			char sha[65] = { 0 };
			int r = lace_engine_scan_file(
				e, path, rule, sizeof(rule), sha, sizeof(sha),
				e->cfg.auto_quarantine);

			(*budget)--;
			res->files_scanned++;
			if (r == 1) {
				res->files_infected++;
				if (e->cfg.auto_quarantine)
					res->files_quarantined++;
				lace_result_hit(res, path, rule, sha,
						(unsigned long long)st.st_size,
						e->cfg.auto_quarantine);
			} else if (r == -2) {
				res->files_infected++;
				res->errors++;
				lace_result_hit(res, path, rule, sha,
						(unsigned long long)st.st_size, 0);
			} else if (r < 0) {
				res->errors++;
			}
		}
	}
	closedir(d);
}

int lace_engine_scan_path(lace_engine *e, const char *root,
			  lace_scan_result *res)
{
	struct stat st;
	int budget = LACE_MAX_SCAN_FILES;

	if (lstat(root, &st) < 0)
		return -1;

	if (S_ISREG(st.st_mode)) {
		char rule[64] = { 0 };
		char sha[65] = { 0 };
		int r = lace_engine_scan_file(e, root, rule, sizeof(rule), sha,
					      sizeof(sha),
					      e->cfg.auto_quarantine);

		res->files_scanned++;
		if (r == 1) {
			res->files_infected++;
			if (e->cfg.auto_quarantine)
				res->files_quarantined++;
			lace_result_hit(res, root, rule, sha,
					(unsigned long long)st.st_size,
					e->cfg.auto_quarantine);
		} else if (r == -2) {
			res->files_infected++;
			res->errors++;
			lace_result_hit(res, root, rule, sha,
					(unsigned long long)st.st_size, 0);
		} else if (r < 0) {
			res->errors++;
		}
		return 0;
	}

	if (!S_ISDIR(st.st_mode))
		return -1;

	lace_scan_dir(e, root, 0, res, &budget);
	return 0;
}
