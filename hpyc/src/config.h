/* hpycd 配置文件（key = value，支持重复的 scan_path / protect） */
#ifndef LACE_CONFIG_H
#define LACE_CONFIG_H

#include "util.h"
#include "../include/hpyc_proto.h"

typedef struct {
	int mode; /* LACE_MODE_MONITOR / LACE_MODE_ENFORCE */

	char log_file[LACE_PATH_MAX];
	char quarantine_dir[LACE_PATH_MAX];
	char rules_file[LACE_PATH_MAX];
	char sdk_socket[LACE_PATH_MAX];
	char report_url[1024];
	char report_token[256];

	char scan_paths[8][LACE_PATH_MAX];
	int n_scan_paths;

	/* 实时监控目录（inotify，可重复出现） */
	char watch_paths[8][LACE_PATH_MAX];
	int n_watch_paths;
	int watch_recursive; /* 是否递归监控子目录 */
	int watch_max_files; /* 最大 inotify watch 数量 */

	char protect_paths[16][LACE_PATH_MAX];
	int n_protect;

	int heartbeat_sec;
	int scan_interval_sec;
	int kill_on_deny;
	int auto_quarantine;
	long long log_max_bytes; /* 单个 JSONL 日志轮转阈值，0 关闭 */
} lace_config;

void lace_config_defaults(lace_config *cfg);
int lace_config_load(lace_config *cfg, const char *path);

#endif
