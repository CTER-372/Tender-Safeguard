#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void lace_set_str(char *dst, size_t sz, const char *src)
{
	if (sz == 0)
		return;
	strncpy(dst, src, sz - 1);
	dst[sz - 1] = '\0';
}

void lace_config_defaults(lace_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->mode = LACE_MODE_ENFORCE;

	lace_set_str(cfg->log_file, sizeof(cfg->log_file),
		     "/var/log/hpyc/events.jsonl");
	lace_set_str(cfg->quarantine_dir, sizeof(cfg->quarantine_dir),
		     "/var/lib/hpyc/quarantine");
	lace_set_str(cfg->rules_file, sizeof(cfg->rules_file),
		     "/etc/hpyc/rules.hpyc");
	lace_set_str(cfg->sdk_socket, sizeof(cfg->sdk_socket),
		     "/run/hpyc/hpyc.sock");

	lace_set_str(cfg->scan_paths[0], LACE_PATH_MAX, "/tmp");
	lace_set_str(cfg->scan_paths[1], LACE_PATH_MAX, "/var/tmp");
	lace_set_str(cfg->scan_paths[2], LACE_PATH_MAX, "/dev/shm");
	cfg->n_scan_paths = 3;

	/* 实时监控默认关闭，避免默认递归监听过多目录；按需在配置中开启 */
	cfg->n_watch_paths = 0;
	cfg->watch_recursive = 1;
	cfg->watch_max_files = 8192;

	cfg->heartbeat_sec = 60;
	cfg->scan_interval_sec = 300;
	cfg->kill_on_deny = 0;
	cfg->auto_quarantine = 0;
	cfg->log_max_bytes = 64ll * 1024 * 1024;
}

int lace_config_load(lace_config *cfg, const char *path)
{
	char line[LACE_PATH_MAX];
	FILE *fp;

	fp = fopen(path, "r");
	if (!fp)
		return -1;

	while (fgets(line, sizeof(line), fp)) {
		char *key, *val, *eq, *hash;

		if (line[0] == '\0')
			continue;
		hash = strchr(line, '#');
		if (hash)
			*hash = '\0';

		key = lace_trim(line);
		if (!*key)
			continue;
		eq = strchr(key, '=');
		if (!eq)
			continue;
		*eq = '\0';
		val = lace_trim(eq + 1);
		key = lace_trim(key);

		if (strcmp(key, "mode") == 0) {
			if (strcmp(val, "monitor") == 0)
				cfg->mode = LACE_MODE_MONITOR;
			else if (strcmp(val, "enforce") == 0)
				cfg->mode = LACE_MODE_ENFORCE;
		} else if (strcmp(key, "log_file") == 0) {
			lace_set_str(cfg->log_file, sizeof(cfg->log_file), val);
		} else if (strcmp(key, "quarantine_dir") == 0) {
			lace_set_str(cfg->quarantine_dir,
				     sizeof(cfg->quarantine_dir), val);
		} else if (strcmp(key, "rules_file") == 0) {
			lace_set_str(cfg->rules_file, sizeof(cfg->rules_file),
				     val);
		} else if (strcmp(key, "sdk_socket") == 0) {
			lace_set_str(cfg->sdk_socket, sizeof(cfg->sdk_socket),
				     val);
		} else if (strcmp(key, "report_url") == 0) {
			lace_set_str(cfg->report_url, sizeof(cfg->report_url),
				     val);
		} else if (strcmp(key, "report_token") == 0) {
			lace_set_str(cfg->report_token,
				     sizeof(cfg->report_token), val);
		} else if (strcmp(key, "scan_path") == 0) {
			if (cfg->n_scan_paths < (int)(sizeof(cfg->scan_paths) /
						      LACE_PATH_MAX))
				lace_set_str(
					cfg->scan_paths[cfg->n_scan_paths++],
					LACE_PATH_MAX, val);
		} else if (strcmp(key, "watch_path") == 0) {
			if (cfg->n_watch_paths < (int)(sizeof(cfg->watch_paths) /
						       LACE_PATH_MAX))
				lace_set_str(
					cfg->watch_paths[cfg->n_watch_paths++],
					LACE_PATH_MAX, val);
		} else if (strcmp(key, "watch_recursive") == 0) {
			cfg->watch_recursive = atoi(val) != 0;
		} else if (strcmp(key, "watch_max_files") == 0) {
			cfg->watch_max_files = atoi(val);
		} else if (strcmp(key, "log_max_bytes") == 0) {
			cfg->log_max_bytes = strtoll(val, NULL, 10);
		} else if (strcmp(key, "protect") == 0) {
			if (cfg->n_protect < (int)(sizeof(cfg->protect_paths) /
						   LACE_PATH_MAX))
				lace_set_str(
					cfg->protect_paths[cfg->n_protect++],
					LACE_PATH_MAX, val);
		} else if (strcmp(key, "heartbeat_sec") == 0) {
			cfg->heartbeat_sec = atoi(val);
		} else if (strcmp(key, "scan_interval_sec") == 0) {
			cfg->scan_interval_sec = atoi(val);
		} else if (strcmp(key, "kill_on_deny") == 0) {
			cfg->kill_on_deny = atoi(val) != 0;
		} else if (strcmp(key, "auto_quarantine") == 0) {
			cfg->auto_quarantine = atoi(val) != 0;
		}
	}

	fclose(fp);

	if (cfg->scan_interval_sec < 0)
		cfg->scan_interval_sec = 0;
	if (cfg->heartbeat_sec < 0)
		cfg->heartbeat_sec = 0;
	if (cfg->watch_max_files < 64)
		cfg->watch_max_files = 64;
	if (cfg->watch_max_files > 1000000)
		cfg->watch_max_files = 1000000;
	if (cfg->log_max_bytes < 0)
		cfg->log_max_bytes = 0;
	return 0;
}
