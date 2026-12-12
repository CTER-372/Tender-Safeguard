#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int lace_log_level = LACE_LOG_INFO;

void lace_log_set_level(int level)
{
	lace_log_level = level;
}

void lace_log(int level, const char *fmt, ...)
{
	va_list ap;

	if (level > lace_log_level)
		return;

	va_start(ap, fmt);
	fputs("hpyc: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

int lace_mkdir_p(const char *path, mode_t mode)
{
	char tmp[LACE_PATH_MAX];
	size_t len;
	char *p;

	if (!path || !*path)
		return -1;
	len = strlen(path);
	if (len >= sizeof(tmp)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	memcpy(tmp, path, len + 1);

	if (tmp[len - 1] == '/')
		tmp[len - 1] = '\0';

	for (p = tmp + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		if (mkdir(tmp, mode) < 0 && errno != EEXIST)
			return -1;
		*p = '/';
	}
	if (mkdir(tmp, mode) < 0 && errno != EEXIST)
		return -1;
	return 0;
}

char *lace_trim(char *s)
{
	char *end;

	if (!s)
		return NULL;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
		s++;
	end = s + strlen(s);
	while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
			   end[-1] == '\r' || end[-1] == '\n'))
		end--;
	*end = '\0';
	return s;
}

int lace_read_file(const char *path, char **buf, size_t *len)
{
	const size_t cap = 64u * 1024u * 1024u;
	size_t used = 0, alloc = 4096;
	char *p;
	ssize_t n;
	int fd;

	*buf = NULL;
	if (len)
		*len = 0;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;

	p = malloc(alloc + 1);
	if (!p) {
		close(fd);
		return -1;
	}

	for (;;) {
		if (used == alloc) {
			char *np;

			if (alloc >= cap) {
				free(p);
				close(fd);
				errno = EFBIG;
				return -1;
			}
			alloc *= 2;
			np = realloc(p, alloc + 1);
			if (!np) {
				free(p);
				close(fd);
				return -1;
			}
			p = np;
		}
		n = read(fd, p + used, alloc - used);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(p);
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		used += (size_t)n;
	}
	close(fd);

	p[used] = '\0';
	*buf = p;
	if (len)
		*len = used;
	return 0;
}

ssize_t lace_write_all(int fd, const void *buf, size_t len)
{
	const char *p = (const char *)buf;
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, p + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += (size_t)n;
	}
	return (ssize_t)off;
}

uint64_t lace_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

void lace_json_escape(const char *in, char *out, size_t outsz)
{
	size_t o = 0;

	if (!in)
		in = "";
	for (; *in && o + 8 < outsz; in++) {
		unsigned char c = (unsigned char)*in;

		switch (c) {
		case '"':
			out[o++] = '\\';
			out[o++] = '"';
			break;
		case '\\':
			out[o++] = '\\';
			out[o++] = '\\';
			break;
		case '\n':
			out[o++] = '\\';
			out[o++] = 'n';
			break;
		case '\r':
			out[o++] = '\\';
			out[o++] = 'r';
			break;
		case '\t':
			out[o++] = '\\';
			out[o++] = 't';
			break;
		default:
			if (c < 0x20) {
				o += (size_t)snprintf(out + o, outsz - o,
						      "\\u%04x", c);
			} else {
				out[o++] = (char)c;
			}
			break;
		}
	}
	if (outsz)
		out[o < outsz ? o : outsz - 1] = '\0';
}

/* ---------------- 动态缓冲 ---------------- */

void lace_buf_init(lace_buf *b)
{
	b->p = NULL;
	b->len = 0;
	b->cap = 0;
}

void lace_buf_free(lace_buf *b)
{
	free(b->p);
	b->p = NULL;
	b->len = 0;
	b->cap = 0;
}

void lace_buf_reset(lace_buf *b)
{
	b->len = 0;
	if (b->p)
		b->p[0] = '\0';
}

int lace_buf_appendf(lace_buf *b, const char *fmt, ...)
{
	va_list ap;
	int need;

	va_start(ap, fmt);
	need = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (need < 0)
		return -1;

	if (b->len + (size_t)need + 1 > b->cap) {
		size_t ncap = b->cap ? b->cap : 256;
		char *np;

		while (ncap < b->len + (size_t)need + 1)
			ncap *= 2;
		np = realloc(b->p, ncap);
		if (!np)
			return -1;
		b->p = np;
		b->cap = ncap;
		if (!b->len)
			b->p[0] = '\0';
	}

	va_start(ap, fmt);
	vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
	va_end(ap);
	b->len += (size_t)need;
	return 0;
}

const char *lace_buf_str(const lace_buf *b)
{
	return b->p ? b->p : "";
}

/* ---------------- 文件操作 ---------------- */

int lace_copy_file(const char *src, const char *dst)
{
	char buf[65536];
	ssize_t n;
	int in, out;
	int ret = 0;

	in = open(src, O_RDONLY | O_CLOEXEC);
	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (out < 0) {
		close(in);
		return -1;
	}

	for (;;) {
		n = read(in, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			ret = -1;
			break;
		}
		if (n == 0)
			break;
		if (lace_write_all(out, buf, (size_t)n) < 0) {
			ret = -1;
			break;
		}
	}

	close(in);
	if (close(out) < 0)
		ret = -1;
	return ret;
}

int lace_mkdir_for_file(const char *path)
{
	char tmp[LACE_PATH_MAX];
	char *slash;
	size_t len;

	len = strlen(path);
	if (len >= sizeof(tmp)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	memcpy(tmp, path, len + 1);

	slash = strrchr(tmp, '/');
	if (!slash)
		return 0;
	*slash = '\0';
	if (!tmp[0])
		return 0;
	return lace_mkdir_p(tmp, 0750);
}
