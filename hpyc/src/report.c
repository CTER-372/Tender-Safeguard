#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "report.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "util.h"

struct lace_reporter {
	int log_fd;
	char log_path[LACE_PATH_MAX];
	unsigned long long log_max;
	unsigned long long log_written;
	char url[1024];
	char token[256];
};

lace_reporter *lace_reporter_new(const lace_config *cfg)
{
	lace_reporter *r;
	struct stat st;

	r = calloc(1, sizeof(*r));
	if (!r)
		return NULL;
	r->log_fd = -1;

	if (cfg->log_file[0]) {
		snprintf(r->log_path, sizeof(r->log_path), "%s", cfg->log_file);
		r->log_max = cfg->log_max_bytes > 0 ?
				     (unsigned long long)cfg->log_max_bytes :
				     0;
		lace_mkdir_for_file(cfg->log_file);
		r->log_fd = open(cfg->log_file,
				 O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
		if (r->log_fd < 0)
			lace_log(LACE_LOG_WARN, "report: 无法打开 %s: %s",
				 cfg->log_file, strerror(errno));
		else if (fstat(r->log_fd, &st) == 0 && st.st_size > 0)
			r->log_written = (unsigned long long)st.st_size;
	}
	snprintf(r->url, sizeof(r->url), "%s", cfg->report_url);
	snprintf(r->token, sizeof(r->token), "%s", cfg->report_token);
	return r;
}

/* 关闭旧文件、重命名为 .1、重新打开（只保留一份历史） */
static void lace_log_rotate(lace_reporter *r)
{
	char old[LACE_PATH_MAX + 8];

	if (r->log_fd >= 0)
		close(r->log_fd);
	r->log_fd = -1;
	r->log_written = 0;
	if (!r->log_path[0])
		return;

	snprintf(old, sizeof(old), "%s.1", r->log_path);
	if (rename(r->log_path, old) < 0) {
		lace_log(LACE_LOG_WARN, "report: 日志轮转失败: %s",
			 strerror(errno));
		/* 轮转失败时继续追加原文件，避免丢日志 */
	}
	r->log_fd = open(r->log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
			 0640);
	if (r->log_fd < 0)
		lace_log(LACE_LOG_WARN, "report: 重新打开 %s 失败: %s",
			 r->log_path, strerror(errno));
}

void lace_reporter_free(lace_reporter *r)
{
	if (!r)
		return;
	if (r->log_fd >= 0)
		close(r->log_fd);
	free(r);
}

int lace_report_log(lace_reporter *r, const char *json)
{
	char *line;
	int ret;
	size_t len;

	if (!r || r->log_fd < 0)
		return 0;

	if (asprintf(&line, "%s\n", json) < 0)
		return -1;
	len = strlen(line);
	ret = (int)lace_write_all(r->log_fd, line, len);
	free(line);
	if (ret < 0)
		return -1;

	r->log_written += (unsigned long long)len;
	if (r->log_max && r->log_written >= r->log_max)
		lace_log_rotate(r);
	return 0;
}

static int lace_http_post(const char *url, const char *token,
			  const char *body)
{
	char host[256], path[1024];
	const char *p, *slash;
	char port[16] = "80";
	struct addrinfo hints, *res = NULL;
	struct timeval tv = { 3, 0 };
	lace_buf req;
	int fd = -1;
	int ret = -1;

	if (strncmp(url, "http://", 7) != 0)
		return -1;

	p = url + 7;
	slash = strchr(p, '/');
	if (slash) {
		size_t hlen = (size_t)(slash - p);

		if (hlen >= sizeof(host))
			return -1;
		memcpy(host, p, hlen);
		host[hlen] = '\0';
		snprintf(path, sizeof(path), "%s", slash);
	} else {
		snprintf(host, sizeof(host), "%s", p);
		snprintf(path, sizeof(path), "/");
	}

	{
		char *colon = strchr(host, ':');

		if (colon) {
			*colon = '\0';
			snprintf(port, sizeof(port), "%s", colon + 1);
		}
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;

	if (getaddrinfo(host, port, &hints, &res) != 0)
		return -1;

	{
		struct addrinfo *ai;

		for (ai = res; ai; ai = ai->ai_next) {
			fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC,
				    ai->ai_protocol);
			if (fd < 0)
				continue;
			setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
			setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
			if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
				break;
			close(fd);
			fd = -1;
		}
	}
	freeaddrinfo(res);
	if (fd < 0)
		return -1;

	lace_buf_init(&req);
	lace_buf_appendf(&req,
			 "POST %s HTTP/1.1\r\n"
			 "Host: %s\r\n"
			 "User-Agent: hpycd/1.1\r\n"
			 "Content-Type: application/json\r\n"
			 "Content-Length: %zu\r\n"
			 "Connection: close\r\n",
			 path, host, strlen(body));
	if (token && token[0])
		lace_buf_appendf(&req, "Authorization: Bearer %s\r\n", token);
	lace_buf_appendf(&req, "\r\n%s", body);

	if (lace_write_all(fd, lace_buf_str(&req), req.len) == (ssize_t)req.len) {
		char resp[512];
		ssize_t n = recv(fd, resp, sizeof(resp) - 1, 0);

		if (n > 0) {
			int code = 0;

			resp[n] = '\0';
			if (sscanf(resp, "HTTP/%*s %d", &code) == 1 &&
			    code >= 200 && code < 300)
				ret = 0;
		}
	}

	lace_buf_free(&req);
	close(fd);
	return ret;
}

int lace_report_http(lace_reporter *r, const char *json)
{
	if (!r || !r->url[0])
		return 0;
	if (lace_http_post(r->url, r->token, json) < 0) {
		lace_log(LACE_LOG_WARN, "report: HTTP 上报失败");
		return -1;
	}
	return 0;
}
