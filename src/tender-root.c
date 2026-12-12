/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Tender Safeguard client for the privilege supervisor.
 *
 * The restricted session cannot regain capabilities by itself: its bounding
 * set is empty and SECBIT_NOROOT is locked.  This command therefore asks
 * tender-privd, which kept the full root token at boot, for one temporary
 * full root session on the console.  The supervisor decides based on the
 * account behind this connection; when the session ends this command returns
 * with the shell's status and the caller is back in the restricted shell.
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
	char control[CMSG_SPACE(sizeof(int))];
	struct msghdr message;
	struct cmsghdr *cmsg;
	struct iovec iov;
	char payload = 'R';
	int terminal;
	int result;

	terminal = dup(STDIN_FILENO);
	if (terminal < 0)
		return -1;

	memset(&message, 0, sizeof(message));
	memset(control, 0, sizeof(control));
	iov.iov_base = &payload;
	iov.iov_len = sizeof(payload);
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = CMSG_SPACE(sizeof(int));
	cmsg = CMSG_FIRSTHDR(&message);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &terminal, sizeof(terminal));

	result = sendmsg(socket, &message, 0);
	close(terminal);
	return result < 0 ? -1 : 0;
}

int main(int argc, char **argv)
{
	char line[128];
	FILE *stream;
	int fd;

	if (argc > 1) {
		if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
			printf("usage: tender-root\n\n"
			       "Open one temporary full root session on this console.\n"
			       "Only accounts listed in " ADMINS_PATH " are accepted.\n"
			       "Type exit to leave the session and return to the restricted shell.\n");
			return 0;
		}
		fprintf(stderr, "tender-root: unknown argument: %s\n", argv[1]);
		return 2;
	}

	signal(SIGINT, SIG_IGN);
	signal(SIGQUIT, SIG_IGN);

	fd = connect_supervisor();
	if (fd < 0) {
		fprintf(stderr, "tender-root: cannot reach the privilege supervisor: %s\n",
			strerror(errno));
		return 1;
	}
	stream = fdopen(fd, "r");
	if (!stream) {
		close(fd);
		return 1;
	}

	if (send_request(fd) != 0) {
		fprintf(stderr, "tender-root: cannot hand over the terminal: %s\n", strerror(errno));
		fclose(stream);
		return 1;
	}

	if (!fgets(line, sizeof(line), stream)) {
		fprintf(stderr, "tender-root: the supervisor closed the connection\n");
		fclose(stream);
		return 1;
	}
	if (strcmp(line, "granted\n") != 0) {
		fprintf(stderr, "tender-root: refused: this account is not an administrator (%s)\n",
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
