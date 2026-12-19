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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/file.h>
#include <termios.h>
#include <sys/wait.h>
#include <unistd.h>

#define SOCKET_PATH "/run/tender-root.sock"
#define ADMINS_PATH "/etc/tender-safeguard/admins"
#define PASSWD_PATH "/etc/passwd"
#define LOCK_PATH "/run/tender-root.lock"
#define MAX_ADMINS 32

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

/*
 * The first message carries the request kind ('R' = temporary full root shell,
 * 'D' = one X11 desktop session) and, for 'R', the console tty handed over
 * through SCM_RIGHTS.  Both must arrive in the same message: on a stream
 * socket the ancillary fd is delivered with the bytes it was sent with, so a
 * separate recv() before recvmsg() would silently discard it.
 */
static int receive_request(int client, char *kind)
{
	struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
	char control[CMSG_SPACE(sizeof(int))];
	struct msghdr message;
	struct cmsghdr *cmsg;
	struct iovec iov;
	int tty = -1;

	*kind = 0;
	setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	memset(&message, 0, sizeof(message));
	memset(control, 0, sizeof(control));
	iov.iov_base = kind;
	iov.iov_len = 1;
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);

	if (recvmsg(client, &message, 0) <= 0)
		return -1;
	for (cmsg = CMSG_FIRSTHDR(&message); cmsg; cmsg = CMSG_NXTHDR(&message, cmsg)) {
		if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
			memcpy(&tty, CMSG_DATA(cmsg), sizeof(int));
			break;
		}
	}
	if (tty >= 0 && !isatty(tty)) {
		close(tty);
		tty = -1;
	}
	return tty;
}

/*
 * One full-root desktop session.  Unlike the shell path the X server runs on
 * the VGA console (vt1), not on the handed-over tty, so the serial or text
 * console keeps showing the restricted shell.  The child keeps the supervisor's
 * full capability set; Xorg needs DRM master and input device access.  The
 * session runs /usr/libexec/tender-desktop-session (startx + openbox + xterm)
 * and ends when the X server exits.
 */
static int run_desktop_session(int client)
{
	struct pollfd request = { .fd = client, .events = POLLIN | POLLHUP };
	pid_t child;
	int status = 0;

	child = fork();
	if (child < 0) {
		dprintf(client, "error fork %s\n", strerror(errno));
		return -1;
	}
	if (child == 0) {
		setpgid(0, 0);
		setenv("TENDER_SESSION", "desktop", 1);
		execl("/usr/libexec/tender-desktop-session",
		      "tender-desktop-session", (char *)NULL);
		_exit(127);
	}

	dprintf(client, "granted\n");

	for (;;) {
		pid_t finished = waitpid(child, &status, WNOHANG);
		char scratch;

		if (finished == child)
			break;
		/*
		 * The client normally stays connected until the session ends.
		 * If it dies early (e.g. the shell that ran tender-desktop was
		 * killed), tear the session down instead of leaking it.
		 */
		if (poll(&request, 1, 200) > 0 &&
		    (request.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
			if (recv(client, &scratch, 1, MSG_DONTWAIT) == 0) {
				kill(child, SIGTERM);
				for (;;) {
					finished = waitpid(child, &status, WNOHANG);
					if (finished == child)
						break;
					if (poll(&request, 1, 500) <= 0) {
						kill(child, SIGKILL);
						waitpid(child, &status, 0);
						break;
					}
				}
				break;
			}
		}
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static int run_full_root_shell(int client, int console)
{
	pid_t previous;
	pid_t child;
	int status = 0;

	previous = tcgetpgrp(console);

	child = fork();
	if (child < 0) {
		dprintf(client, "error fork %s\n", strerror(errno));
		return -1;
	}
	if (child == 0) {
		setpgid(0, 0);
		tcsetpgrp(console, getpgrp());
		dup2(console, STDIN_FILENO);
		dup2(console, STDOUT_FILENO);
		dup2(console, STDERR_FILENO);
		if (console > STDERR_FILENO)
			close(console);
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
		tcsetpgrp(console, previous);
	close(console);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static void handle_request(int client)
{
	struct ucred credential;
	socklen_t length = sizeof(credential);
	char kind;
	int status;
	int console;
	int lock;

	if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credential, &length) != 0 ||
	    length != sizeof(credential)) {
		close(client);
		return;
	}
	if (!is_admin(credential.uid)) {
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
	lock = open(LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if (lock >= 0)
		flock(lock, LOCK_EX);

	console = receive_request(client, &kind);
	if (kind == 'D') {
		/*
		 * Desktop sessions run on the VGA console (vt1), not on the
		 * console tty, so no terminal handoff is needed.
		 */
		if (console >= 0)
			close(console);
		audit("desktop granted uid=%u pid=%d", (unsigned)credential.uid, (int)credential.pid);
		status = run_desktop_session(client);
		if (status >= 0)
			dprintf(client, "exit %d\n", status);
		audit("desktop closed uid=%u status=%d", (unsigned)credential.uid, status);
	} else if (console < 0) {
		audit("no usable terminal for uid=%u", (unsigned)credential.uid);
		dprintf(client, "error no terminal\n");
	} else {
		audit("granted uid=%u pid=%d", (unsigned)credential.uid, (int)credential.pid);
		status = run_full_root_shell(client, console);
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
