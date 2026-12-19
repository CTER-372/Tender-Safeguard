/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Tender Safeguard client for one X11 desktop session.
 *
 * Starting the X server needs capabilities the restricted session does not
 * hold (DRM master, input device access), so this command asks tender-privd,
 * which kept the full root token at boot, for one desktop session.  The
 * supervisor decides based on the account behind this connection; when the
 * session ends (the terminal inside X is closed) this command returns and the
 * caller is back in the restricted shell.
 *
 * Unlike tender-root no terminal is handed over: the desktop runs on the VGA
 * console (vt1) while the text or serial console keeps the restricted shell.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SOCKET_PATH "/run/tender-root.sock"
#define ADMINS_PATH "/etc/tender-safeguard/admins"
#define RETRY_COUNT 100
#define RETRY_NS (20 * 1000 * 1000L)

static int connect_supervisor(void)
{
	struct sockaddr_un address;
	int attempt;

	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	strncpy(address.sun_path, SOCKET_PATH, sizeof(address.sun_path) - 1);

	for (attempt = 0; attempt < RETRY_COUNT; attempt++) {
		struct timespec delay = { .tv_sec = 0, .tv_nsec = RETRY_NS };
		int fd = socket(AF_UNIX, SOCK_STREAM, 0);

		if (fd < 0)
			return -1;
		if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0)
			return fd;
		close(fd);
		if (errno != ENOENT && errno != ECONNREFUSED)
			return -1;
		nanosleep(&delay, NULL);
	}
	errno = ETIMEDOUT;
	return -1;
}

static int send_request(int socket)
{
	struct iovec iov;
	char payload = 'D';
	int result;

	iov.iov_base = &payload;
	iov.iov_len = sizeof(payload);
	result = sendmsg(socket, &(struct msghdr){
		.msg_iov = &iov,
		.msg_iovlen = 1,
	}, 0);
	return result < 0 ? -1 : 0;
}

int main(int argc, char **argv)
{
	char line[128];
	FILE *stream;
	int fd;

	if (argc > 1) {
		if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
			printf("usage: tender-desktop\n\n"
			       "Start one full root X11 desktop session (Xorg + openbox + xterm)\n"
			       "on the VGA console.  Only accounts listed in " ADMINS_PATH "\n"
			       "are accepted.  The session ends when the terminal inside X is closed.\n");
			return 0;
		}
		fprintf(stderr, "tender-desktop: unknown argument: %s\n", argv[1]);
		return 2;
	}

	signal(SIGINT, SIG_IGN);
	signal(SIGQUIT, SIG_IGN);

	fd = connect_supervisor();
	if (fd < 0) {
		fprintf(stderr, "tender-desktop: cannot reach the privilege supervisor: %s\n",
			strerror(errno));
		return 1;
	}
	stream = fdopen(fd, "r");
	if (!stream) {
		close(fd);
		return 1;
	}

	if (send_request(fd) != 0) {
		fprintf(stderr, "tender-desktop: cannot send the request: %s\n", strerror(errno));
		fclose(stream);
		return 1;
	}

	if (!fgets(line, sizeof(line), stream)) {
		fprintf(stderr, "tender-desktop: the supervisor closed the connection\n");
		fclose(stream);
		return 1;
	}
	if (strcmp(line, "granted\n") != 0) {
		fprintf(stderr, "tender-desktop: refused: this account is not an administrator (%s)\n",
			ADMINS_PATH);
		fclose(stream);
		return 1;
	}

	while (fgets(line, sizeof(line), stream)) {
		int status;

		if (sscanf(line, "exit %d", &status) == 1) {
			fclose(stream);
			return status;
		}
	}
	fclose(stream);
	return 1;
}
