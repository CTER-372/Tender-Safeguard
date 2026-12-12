/* 文件扫描引擎：规则加载、特征匹配、隔离区管理 */
#ifndef LACE_SCANNER_H
#define LACE_SCANNER_H

#include <regex.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

enum lace_rule_type {
	LACE_RULE_HEX = 0,
	LACE_RULE_TEXT,
	LACE_RULE_REGEX,
	LACE_RULE_SHA256,
};

typedef struct {
	char name[64];
	int type;
	uint8_t bytes[512];
	size_t blen;
	char text[512];
	char sha[65];
	regex_t re;
	int has_re;
} lace_rule;

typedef struct {
	int files_scanned;
	int files_infected;
	int files_quarantined;
	int errors;
	struct {
		char path[512];
		char rule[64];
		char sha[65];
		unsigned long long size;
		int quarantined;
	} hits[32];
	int n_hits;
} lace_scan_result;

typedef struct lace_engine lace_engine;

typedef struct {
	char id[64];
	char orig_path[LACE_PATH_MAX];
	char sha256[65];
	char rule[64];
	uint64_t size;
	uint64_t ts;
} lace_qentry;

lace_engine *lace_engine_new(const lace_config *cfg);
void lace_engine_free(lace_engine *e);
int lace_engine_reload(lace_engine *e);
/*
 * 应用新配置并重载规则（用于 SIGHUP / reload 热加载）。
 * 规则加载失败时保留旧规则并返回 -1；成功返回规则条数。
 */
int lace_engine_apply_config(lace_engine *e, const lace_config *cfg);
int lace_engine_rule_count(const lace_engine *e);
const char *lace_engine_qdir(const lace_engine *e);

/*
 * 扫描单个文件。返回 1=命中，0=干净，-1=错误。
 * rule_out/sha_out 可为 NULL。
 */
int lace_engine_scan_file(lace_engine *e, const char *path, char *rule_out,
			  size_t rule_sz, char *sha_out, size_t sha_sz,
			  int quarantine);

/* 递归扫描目录，结果累加到 res（调用方负责清零） */
int lace_engine_scan_path(lace_engine *e, const char *root,
			  lace_scan_result *res);

int lace_engine_qlist(lace_engine *e, lace_qentry *out, int max, int *n);
int lace_engine_qrestore(lace_engine *e, const char *id, char *err,
			 size_t err_sz);
int lace_engine_qdelete(lace_engine *e, const char *id, char *err,
			size_t err_sz);

#endif
