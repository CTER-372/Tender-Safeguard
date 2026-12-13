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

static int send_request(int socket, const char *command)
{
	char control[CMSG_SPACE(2 * sizeof(int))];
	struct msghdr message;
	struct cmsghdr *cmsg;
	struct iovec iov;
	char payload[1024];
	size_t payload_len = 1;
	int descriptors[2];
	int result;

	memset(payload, 0, sizeof(payload));
	payload[0] = command ? 'C' : 'R';
	if (command) {
		size_t length = strlen(command);
		if (length > sizeof(payload) - 2)
			return -1;
		memcpy(payload + 1, command, length);
		/* receive_descriptors() requires the NUL terminator. */
		payload_len = length + 2;
	}

	/*
	 * Pass input and output separately.  Interactive shells duplicate the
	 * same terminal for both; one-shot commands may have a serial stdin,
	 * a terminal/pipe/file for stdout, or any combination of the two.
	 */
	descriptors[0] = dup(STDIN_FILENO);
	if (descriptors[0] < 0)
		return -1;
	descriptors[1] = dup(command ? STDOUT_FILENO : STDIN_FILENO);
	if (descriptors[1] < 0) {
		close(descriptors[0]);
		return -1;
	}

	memset(&message, 0, sizeof(message));
	memset(control, 0, sizeof(control));
	iov.iov_base = payload;
	iov.iov_len = payload_len;
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = CMSG_SPACE(sizeof(descriptors));
	cmsg = CMSG_FIRSTHDR(&message);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(descriptors));
	memcpy(CMSG_DATA(cmsg), descriptors, sizeof(descriptors));

	result = sendmsg(socket, &message, 0);
	close(descriptors[0]);
	close(descriptors[1]);
	return result < 0 ? -1 : 0;
}

int main(int argc, char **argv)
{
	char line[128];
	FILE *stream;
	const char *command = NULL;
	int fd;

	if (argc > 1) {
		if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
			printf("usage: tender-root [-c COMMAND]\n\n"
			       "Open one temporary full root session on this console, or run\n"
			       "one command through the supervisor with -c.\n"
			       "Only accounts listed in " ADMINS_PATH " are accepted.\n");
			return 0;
		}
		if (strcmp(argv[1], "-c") == 0 && argc == 3) {
			command = argv[2];
		} else {
			fprintf(stderr, "usage: tender-root [-c COMMAND]\n");
			return 2;
		}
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

	if (send_request(fd, command) != 0) {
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
