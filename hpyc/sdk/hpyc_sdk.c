#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hpyc_sdk.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

struct hpyc_sdk {
	int fd;
	char recvbuf[16384];
	size_t recvlen;
};

hpyc_sdk *hpyc_sdk_open(const char *path)
{
	struct sockaddr_un addr;
	hpyc_sdk *s;

	if (!path || !*path)
		path = LACE_SDK_DEFAULT_SOCKET;
	if (strlen(path) >= sizeof(addr.sun_path)) {
		errno = ENAMETOOLONG;
		return NULL;
	}

	s = calloc(1, sizeof(*s));
	if (!s)
		return NULL;
	s->fd = -1;

	s->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s->fd < 0) {
		free(s);
		return NULL;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

	if (connect(s->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(s->fd);
		free(s);
		return NULL;
	}
	return s;
}

void hpyc_sdk_close(hpyc_sdk *s)
{
	if (!s)
		return;
	if (s->fd >= 0)
		close(s->fd);
	free(s);
}

static int hpyc_sdk_write_all(int fd, const char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		off += (size_t)n;
	}
	return 0;
}

int hpyc_sdk_request(hpyc_sdk *s, const char *json, char *out, size_t outsz)
{
	char *line;
	size_t linelen;
	int ret = -1;

	if (!s || s->fd < 0 || !json || !out || outsz == 0)
		return -1;

	if (asprintf(&line, "%s\n", json) < 0)
		return -1;
	linelen = strlen(line);
	if (hpyc_sdk_write_all(s->fd, line, linelen) < 0) {
		free(line);
		return -1;
	}
	free(line);

	for (;;) {
		char *nl;

		nl = memchr(s->recvbuf, '\n', s->recvlen);
		if (nl) {
			size_t n = (size_t)(nl - s->recvbuf);
			size_t copy = n < outsz - 1 ? n : outsz - 1;
			size_t rest = s->recvlen - n - 1;

			memcpy(out, s->recvbuf, copy);
			out[copy] = '\0';
			if (rest)
				memmove(s->recvbuf, nl + 1, rest);
			s->recvlen = rest;
			ret = 0;
			break;
		}

		if (s->recvlen >= sizeof(s->recvbuf) - 1)
			break;

		{
			ssize_t n = read(s->fd, s->recvbuf + s->recvlen,
					 sizeof(s->recvbuf) - 1 - s->recvlen);

			if (n < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (n == 0)
				break;
			s->recvlen += (size_t)n;
		}
	}
	return ret;
}

static int hpyc_sdk_simple(hpyc_sdk *s, const char *json, char *out,
			   size_t outsz)
{
	return hpyc_sdk_request(s, json, out, outsz);
}

int hpyc_sdk_ping(hpyc_sdk *s, char *out, size_t outsz)
{
	return hpyc_sdk_simple(s, "{\"cmd\":\"ping\"}", out, outsz);
}

int hpyc_sdk_status(hpyc_sdk *s, char *out, size_t outsz)
{
	return hpyc_sdk_simple(s, "{\"cmd\":\"status\"}", out, outsz);
}

static void hpyc_sdk_escape(const char *in, char *out, size_t outsz)
{
	size_t o = 0;

	if (!in)
		in = "";
	for (; *in && o + 2 < outsz; in++) {
		if (*in == '"' || *in == '\\') {
			out[o++] = '\\';
			out[o++] = *in;
		} else if ((unsigned char)*in < 0x20) {
			out[o++] = ' ';
		} else {
			out[o++] = *in;
		}
	}
	if (outsz)
		out[o] = '\0';
}

int hpyc_sdk_protect(hpyc_sdk *s, const char *target, char *out, size_t outsz)
{
	char esc[1024];
	char req[1200];

	hpyc_sdk_escape(target, esc, sizeof(esc));
	snprintf(req, sizeof(req), "{\"cmd\":\"protect\",\"target\":\"%s\"}",
		 esc);
	return hpyc_sdk_simple(s, req, out, outsz);
}

int hpyc_sdk_unprotect(hpyc_sdk *s, const char *target, char *out,
		       size_t outsz)
{
	char esc[1024];
	char req[1200];

	hpyc_sdk_escape(target, esc, sizeof(esc));
	snprintf(req, sizeof(req),
		 "{\"cmd\":\"unprotect\",\"target\":\"%s\"}", esc);
	return hpyc_sdk_simple(s, req, out, outsz);
}

int hpyc_sdk_scan(hpyc_sdk *s, const char *path, char *out, size_t outsz)
{
	char esc[4096];
	char req[4096 + 64];

	hpyc_sdk_escape(path ? path : "", esc, sizeof(esc));
	snprintf(req, sizeof(req), "{\"cmd\":\"scan\",\"path\":\"%s\"}", esc);
	return hpyc_sdk_simple(s, req, out, outsz);
}

int hpyc_sdk_events(hpyc_sdk *s, int count, char *out, size_t outsz)
{
	char req[128];

	if (count <= 0)
		count = 32;
	snprintf(req, sizeof(req), "{\"cmd\":\"events\",\"count\":%d}", count);
	return hpyc_sdk_simple(s, req, out, outsz);
}

int hpyc_sdk_memscan(hpyc_sdk *s, const char *pid, const char *hex,
		     char *out, size_t outsz)
{
	char pid_esc[64];
	char hex_esc[1200];
	char req[1400];

	hpyc_sdk_escape(pid, pid_esc, sizeof(pid_esc));
	hpyc_sdk_escape(hex, hex_esc, sizeof(hex_esc));
	snprintf(req, sizeof(req),
		 "{\"cmd\":\"memscan\",\"target\":\"%s\",\"pattern\":\"%s\"}",
		 pid_esc, hex_esc);
	return hpyc_sdk_simple(s, req, out, outsz);
}
