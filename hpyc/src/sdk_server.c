#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sdk_server.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define LACE_SRV_MAX_CLIENTS 64
#define LACE_SRV_LINE_MAX 8192

struct lace_client {
	int fd;
	pid_t peer_pid;
	char buf[LACE_SRV_LINE_MAX];
	size_t len;
};

struct lace_srv {
	char path[LACE_PATH_MAX];
	int listen_fd;
	lace_srv_handler handler;
	void *ud;
	pthread_t thread;
	volatile int running;
	int started;
	struct lace_client clients[LACE_SRV_MAX_CLIENTS];
};

static void lace_client_close(lace_srv *s, struct lace_client *c)
{
	(void)s;
	if (c->fd >= 0)
		close(c->fd);
	c->fd = -1;
	c->len = 0;
}

static void lace_client_process(lace_srv *s, struct lace_client *c)
{
	char *nl;

	while (c->fd >= 0 && (nl = memchr(c->buf, '\n', c->len)) != NULL) {
		size_t line_len = (size_t)(nl - c->buf);
		size_t rest = c->len - line_len - 1;
		lace_buf resp;

		*nl = '\0';
		if (line_len && c->buf[line_len - 1] == '\r')
			c->buf[line_len - 1] = '\0';

		lace_buf_init(&resp);
		s->handler(c->buf, &resp, s->ud, c->peer_pid);
		if (resp.p) {
			lace_buf_appendf(&resp, "\n");
			if (lace_write_all(c->fd, resp.p, resp.len) < 0)
				lace_client_close(s, c);
		}
		lace_buf_free(&resp);

		if (c->fd < 0)
			return;
		if (rest)
			memmove(c->buf, nl + 1, rest);
		c->len = rest;
		c->buf[c->len] = '\0';
	}
}

static void lace_client_read(lace_srv *s, struct lace_client *c)
{
	for (;;) {
		ssize_t n;

		if (c->len >= sizeof(c->buf) - 1) {
			lace_client_close(s, c);
			return;
		}
		n = recv(c->fd, c->buf + c->len, sizeof(c->buf) - 1 - c->len,
			 MSG_DONTWAIT);
		if (n > 0) {
			c->len += (size_t)n;
			c->buf[c->len] = '\0';
			continue;
		}
		if (n == 0) {
			lace_client_close(s, c);
			return;
		}
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			break;
		lace_client_close(s, c);
		return;
	}
	lace_client_process(s, c);
}

static void *lace_srv_thread(void *arg)
{
	lace_srv *s = (lace_srv *)arg;
	int i;

	while (s->running) {
		struct pollfd pfd;
		int r;

		pfd.fd = s->listen_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		r = poll(&pfd, 1, 200);
		if (r < 0 && errno != EINTR)
			break;

		if (r > 0 && (pfd.revents & POLLIN)) {
			for (;;) {
				int fd = accept4(s->listen_fd, NULL, NULL,
						 SOCK_NONBLOCK | SOCK_CLOEXEC);

				if (fd < 0) {
					if (errno == EINTR)
						continue;
					break;
				}
				for (i = 0; i < LACE_SRV_MAX_CLIENTS; i++) {
					if (s->clients[i].fd < 0) {
						s->clients[i].fd = fd;
						s->clients[i].len = 0;
						break;
					}
				}
				if (i < LACE_SRV_MAX_CLIENTS) {
					struct ucred cred;
					socklen_t cred_len = sizeof(cred);

					if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED,
						       &cred, &cred_len) == 0)
						s->clients[i].peer_pid = cred.pid;
					else
						s->clients[i].peer_pid = -1;
				}
				if (i == LACE_SRV_MAX_CLIENTS)
					close(fd);
			}
		}

		for (i = 0; i < LACE_SRV_MAX_CLIENTS; i++) {
			if (s->clients[i].fd >= 0)
				lace_client_read(s, &s->clients[i]);
		}
	}

	for (i = 0; i < LACE_SRV_MAX_CLIENTS; i++)
		lace_client_close(s, &s->clients[i]);
	return NULL;
}

lace_srv *lace_srv_new(const char *path, lace_srv_handler handler, void *ud)
{
	struct sockaddr_un addr;
	lace_srv *s;
	int i;

	s = calloc(1, sizeof(*s));
	if (!s)
		return NULL;
	s->listen_fd = -1;
	s->handler = handler;
	s->ud = ud;
	snprintf(s->path, sizeof(s->path), "%s", path);
	for (i = 0; i < LACE_SRV_MAX_CLIENTS; i++)
		s->clients[i].fd = -1;

	if (strlen(path) >= sizeof(addr.sun_path)) {
		lace_log(LACE_LOG_ERR, "sdk: socket 路径过长");
		free(s);
		return NULL;
	}

	lace_mkdir_for_file(path);
	unlink(path);

	s->listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			       0);
	if (s->listen_fd < 0) {
		lace_log(LACE_LOG_ERR, "sdk: socket 创建失败: %s",
			 strerror(errno));
		free(s);
		return NULL;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

	if (bind(s->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(s->listen_fd, 16) < 0) {
		lace_log(LACE_LOG_ERR, "sdk: bind/listen 失败: %s",
			 strerror(errno));
		close(s->listen_fd);
		free(s);
		return NULL;
	}
	chmod(path, 0660);
	return s;
}

int lace_srv_start(lace_srv *s)
{
	if (!s || s->started)
		return -1;
	s->running = 1;
	if (pthread_create(&s->thread, NULL, lace_srv_thread, s) != 0) {
		s->running = 0;
		return -1;
	}
	s->started = 1;
	return 0;
}

void lace_srv_stop(lace_srv *s)
{
	if (!s)
		return;
	s->running = 0;
	if (s->started) {
		pthread_join(s->thread, NULL);
		s->started = 0;
	}
}

void lace_srv_free(lace_srv *s)
{
	if (!s)
		return;
	lace_srv_stop(s);
	if (s->listen_fd >= 0)
		close(s->listen_fd);
	unlink(s->path);
	free(s);
}
