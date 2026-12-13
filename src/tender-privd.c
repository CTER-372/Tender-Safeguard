/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Tender Safeguard privilege supervisor.
 *
 * Started by /init while it still holds full capabilities, so this process
 * keeps the complete root token that the interactive session gives up.  It
 * never runs user input itself: it verifies the requesting account through
 * SO_PEERCRED, and only for an account listed in
 * /etc/tender-safeguard/admins does it start one full-capability shell on the
 * console.  Requests from any other account are refused.  Every decision is
 * logged to /dev/kmsg.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <stdint.h>
#include <sys/file.h>
#include <termios.h>
#include <sys/wait.h>
#include <unistd.h>

#define SOCKET_PATH "/run/tender-root.sock"
#define ADMINS_PATH "/etc/tender-safeguard/admins"
#define PASSWD_PATH "/etc/passwd"
#define LOCK_PATH "/run/tender-root.lock"
#define MAX_ADMINS 32
#define TENDER_SO_PEERPIDFD 77
#define TENDER_PIDFD_INFO_CREDS (1ULL << 1)

struct tender_pidfd_info {
	uint64_t mask;
	uint64_t cgroupid;
	uint32_t pid;
	uint32_t tgid;
	uint32_t ppid;
	uint32_t ruid;
	uint32_t rgid;
	uint32_t euid;
	uint32_t egid;
	uint32_t suid;
	uint32_t sgid;
	uint32_t fsuid;
	uint32_t fsgid;
	int32_t exit_code;
};

#define TENDER_PIDFD_GET_INFO _IOWR(0xFF, 11, struct tender_pidfd_info)

static uid_t admins[MAX_ADMINS];
static size_t admin_count;

static void audit(const char *format, ...)
{
	char line[256];
	va_list args;
	int fd;
	int length;

	va_start(args, format);
	length = vsnprintf(line, sizeof(line), format, args);
	va_end(args);
	if (length < 0)
		return;

	fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	dprintf(fd, "<6>tender-root: %s\n", line);
	close(fd);
}

static int lookup_uid(const char *name, uid_t *uid)
{
	FILE *file = fopen(PASSWD_PATH, "r");
	char line[256];
	int found = -1;

	if (!file)
		return -1;
	while (fgets(line, sizeof(line), file)) {
		char *save = NULL;
		char *user = strtok_r(line, ":\n", &save);
		char *identity;

		if (!user)
			continue;
		if (!strtok_r(NULL, ":\n", &save))	/* password field */
			continue;
		identity = strtok_r(NULL, ":\n", &save);	/* uid field */
		if (!identity)
			continue;
		if (strcmp(user, name) != 0)
			continue;
		*uid = (uid_t)strtoul(identity, NULL, 10);
		found = 0;
		break;
	}
	fclose(file);
	return found;
}

static int load_admins(void)
{
	FILE *file = fopen(ADMINS_PATH, "r");
	char line[128];

	admin_count = 0;
	if (!file) {
		audit("admin list %s is missing; every request is denied", ADMINS_PATH);
		return -1;
	}
	while (fgets(line, sizeof(line), file) && admin_count < MAX_ADMINS) {
		char *name = strtok(line, " \t\r\n");
		uid_t uid;

		if (!name || name[0] == '#')
			continue;
		if (name[0] >= '0' && name[0] <= '9') {
			admins[admin_count++] = (uid_t)strtoul(name, NULL, 10);
			continue;
		}
		if (lookup_uid(name, &uid) != 0) {
			audit("admin %s is not a local account; ignored", name);
			continue;
		}
		admins[admin_count++] = uid;
	}
	fclose(file);
	if (admin_count == 0) {
		audit("no usable admin account; every request is denied");
		return -1;
	}
	return 0;
}

static int is_admin(uid_t uid)
{
	size_t index;

	for (index = 0; index < admin_count; index++) {
		if (admins[index] == uid)
			return 1;
	}
	return 0;
}

static int requester_is_admin(int client, const struct ucred *credential)
{
	struct tender_pidfd_info info = { .mask = TENDER_PIDFD_INFO_CREDS };
	socklen_t length = sizeof(int);
	int pidfd;
	int allowed = 0;

	if (!is_admin(credential->uid))
		return 0;
	if (getsockopt(client, SOL_SOCKET, TENDER_SO_PEERPIDFD,
		       &pidfd, &length) != 0 || length != sizeof(int)) {
		audit("cannot obtain requester pidfd for uid=%u: %s",
		      (unsigned)credential->uid, strerror(errno));
		return 0;
	}
	if (ioctl(pidfd, TENDER_PIDFD_GET_INFO, &info) == 0 &&
	    (info.mask & TENDER_PIDFD_INFO_CREDS)) {
		allowed = is_admin(info.ruid) && is_admin(info.euid) &&
			  is_admin(info.suid) && is_admin(info.fsuid);
		if (!allowed)
			audit("rejected mixed credentials pid=%d ruid=%u euid=%u "
			      "suid=%u fsuid=%u", credential->pid, info.ruid,
			      info.euid, info.suid, info.fsuid);
	} else {
		audit("cannot inspect all requester UIDs for pid=%d: %s",
		      credential->pid, strerror(errno));
	}
	close(pidfd);
	return allowed;
}

static int receive_descriptors(int client, char *command, int *one_shot,
			       int *input, int *output)
{
	ssize_t received;
	struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
	char control[CMSG_SPACE(2 * sizeof(int))];
	struct msghdr message;
	struct cmsghdr *cmsg;
	struct iovec iov;
	char payload[1024];
	int descriptors[2] = { -1, -1 };

	setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	memset(&message, 0, sizeof(message));
	memset(control, 0, sizeof(control));
	memset(payload, 0, sizeof(payload));
	iov.iov_base = payload;
	iov.iov_len = sizeof(payload);
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);

	received = recvmsg(client, &message, 0);
	if (received <= 0 || message.msg_flags & MSG_CTRUNC ||
	    (payload[0] != 'R' && payload[0] != 'C'))
		goto fail;
	if (payload[0] == 'C') {
		if (received < 2 || memchr(payload + 1, '\0', received - 1) == NULL)
			goto fail;
		snprintf(command, 1024, "%s", payload + 1);
	} else {
		command[0] = '\0';
	}
	*one_shot = payload[0] == 'C';
	for (cmsg = CMSG_FIRSTHDR(&message); cmsg; cmsg = CMSG_NXTHDR(&message, cmsg)) {
		if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
			if (cmsg->cmsg_len != CMSG_LEN(sizeof(descriptors)))
				goto fail;
			memcpy(descriptors, CMSG_DATA(cmsg), sizeof(descriptors));
			break;
		}
	}
	if (descriptors[0] < 0 || descriptors[1] < 0)
		goto fail;
	/* An interactive root shell requires a terminal on both directions. */
	if (payload[0] == 'R' &&
	    (!isatty(descriptors[0]) || !isatty(descriptors[1])))
		goto fail;
	*input = descriptors[0];
	*output = descriptors[1];
	return 0;

fail:
	if (descriptors[0] >= 0)
		close(descriptors[0]);
	if (descriptors[1] >= 0)
		close(descriptors[1]);
	return -1;
}

static int run_full_root_shell(int client, int input, int output)
{
	pid_t previous;
	pid_t child;
	int status = 0;

	previous = tcgetpgrp(input);

	child = fork();
	if (child < 0) {
		dprintf(client, "error fork %s\n", strerror(errno));
		return -1;
	}
	if (child == 0) {
		setpgid(0, 0);
		tcsetpgrp(input, getpgrp());
		dup2(input, STDIN_FILENO);
		dup2(output, STDOUT_FILENO);
		dup2(output, STDERR_FILENO);
		if (input > STDERR_FILENO)
			close(input);
		if (output > STDERR_FILENO && output != input)
			close(output);
		printf("tender-root: full root session; type exit to return to the restricted shell\n");
		fflush(stdout);
		setenv("PS1", "full-root# ", 1);
		setenv("TENDER_SHELL_MODE", "full-root", 1);
		execl("/bin/sh", "sh", "-i", (char *)NULL);
		_exit(127);
	}

	setpgid(child, child);
	dprintf(client, "granted\n");

	for (;;) {
		struct pollfd request = { .fd = client, .events = POLLIN | POLLHUP };
		pid_t finished = waitpid(child, &status, WNOHANG);
		char scratch;

		if (finished == child)
			break;
		if (poll(&request, 1, 200) > 0 &&
		    (request.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
			if (recv(client, &scratch, 1, MSG_DONTWAIT) == 0) {
				kill(child, SIGKILL);
				waitpid(child, &status, 0);
				break;
			}
		}
	}

	if (previous > 0)
		tcsetpgrp(input, previous);
	close(input);
	if (output != input)
		close(output);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static int run_root_command(int client, int input, int output, const char *command)
{
	pid_t previous = tcgetpgrp(input);
	int terminal = isatty(input);
	pid_t child;
	int status = 0;

	child = fork();
	if (child < 0) {
		dprintf(client, "error fork %s\n", strerror(errno));
		close(input);
		close(output);
		return -1;
	}
	if (child == 0) {
		/*
		 * Input and output stay on the descriptors selected by the
		 * caller.  Non-terminal stdin is replaced by /dev/null; output
		 * may independently be a terminal, pipe, or regular file.
		 */
		signal(SIGTTOU, SIG_IGN);
		if (terminal) {
			setpgid(0, 0);
			if (previous > 0 && tcsetpgrp(input, getpgrp()) != 0)
				audit("tcsetpgrp command: %s", strerror(errno));
		} else {
			int nullfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
			if (nullfd < 0 || dup2(nullfd, STDIN_FILENO) < 0)
				_exit(127);
			if (nullfd > STDERR_FILENO)
				close(nullfd);
		}
		if (terminal && dup2(input, STDIN_FILENO) < 0)
			_exit(127);
		if (dup2(output, STDOUT_FILENO) < 0 ||
		    dup2(output, STDERR_FILENO) < 0)
			_exit(127);
		if (input > STDERR_FILENO)
			close(input);
		if (output > STDERR_FILENO && output != input)
			close(output);
		setenv("TENDER_SHELL_MODE", "full-root", 1);
		execl("/bin/sh", "sh", "-c", command, (char *)NULL);
		_exit(127);
	}

	dprintf(client, "granted\n");
	while (waitpid(child, &status, 0) < 0 && errno == EINTR)
		;
	if (terminal && previous > 0)
		tcsetpgrp(input, previous);
	close(input);
	if (output != input)
		close(output);
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	return -1;
}

static void handle_request(int client)
{
	struct ucred credential;
	socklen_t length = sizeof(credential);
	int status;
	char command[1024] = {0};
	int one_shot = 0;
	int input = -1;
	int output = -1;
	int lock;

	if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credential, &length) != 0 ||
	    length != sizeof(credential) ||
	    !requester_is_admin(client, &credential)) {
		audit("denied uid=%u pid=%d", (unsigned)credential.uid, (int)credential.pid);
		dprintf(client, "denied\n");
		close(client);
		return;
	}

	/*
	 * One console supports one full root session at a time, so sessions are
	 * serialised here rather than in the accept loop: a refused request must
	 * never wait behind an active session.
	 */
	lock = open(LOCK_PATH, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	struct stat lock_stat;
	if (lock < 0 || fstat(lock, &lock_stat) != 0 ||
	    !S_ISREG(lock_stat.st_mode) || lock_stat.st_uid != 0 ||
	    (lock_stat.st_mode & 0777) != 0600) {
		audit("unsafe or missing privilege lock file: %s", strerror(errno));
		if (lock >= 0)
			close(lock);
		dprintf(client, "error lock unavailable\n");
		close(client);
		return;
	}
	if (flock(lock, LOCK_EX) != 0) {
		audit("cannot lock privilege session: %s", strerror(errno));
		close(lock);
		dprintf(client, "error lock failed\n");
		close(client);
		return;
	}

	if (receive_descriptors(client, command, &one_shot, &input, &output) < 0) {
		audit("no usable terminal for uid=%u", (unsigned)credential.uid);
		dprintf(client, "error no terminal\n");
	} else {
		audit("granted uid=%u pid=%d", (unsigned)credential.uid, (int)credential.pid);
		status = one_shot ? run_root_command(client, input, output, command)
		                  : run_full_root_shell(client, input, output);
		if (status >= 0)
			dprintf(client, "exit %d\n", status);
		audit("closed uid=%u status=%d", (unsigned)credential.uid, status);
	}

	if (lock >= 0) {
		flock(lock, LOCK_UN);
		close(lock);
	}
	close(client);
}

int main(void)
{
	struct sockaddr_un address;
	int server;

	signal(SIGTTOU, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	umask(0177);

	load_admins();

	unlink(SOCKET_PATH);
	server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (server < 0) {
		audit("socket: %s", strerror(errno));
		return 1;
	}
	memset(&address, 0, sizeof(address));
	address.sun_family = AF_UNIX;
	strncpy(address.sun_path, SOCKET_PATH, sizeof(address.sun_path) - 1);
	if (bind(server, (struct sockaddr *)&address, sizeof(address)) != 0) {
		audit("bind %s: %s", SOCKET_PATH, strerror(errno));
		return 1;
	}
	/*
	 * Any local account may ask; the answer is decided by SO_PEERCRED above,
	 * so a refused client learns nothing and changes nothing.
	 */
	chmod(SOCKET_PATH, 0666);
	if (listen(server, 4) != 0) {
		audit("listen %s: %s", SOCKET_PATH, strerror(errno));
		return 1;
	}
	audit("supervisor ready with %zu admin account(s)", admin_count);

	for (;;) {
		pid_t worker;
		int client;

		client = accept4(server, NULL, NULL, SOCK_CLOEXEC);
		if (client < 0) {
			if (errno == EINTR)
				continue;
			sleep(1);
			continue;
		}
		worker = fork();
		if (worker < 0) {
			close(client);
			sleep(1);
			continue;
		}
		if (worker == 0) {
			close(server);
			handle_request(client);
			_exit(0);
		}
		close(client);
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
	}
}
