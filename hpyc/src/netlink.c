#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "netlink.h"

#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "util.h"

#ifndef NLA_TYPE_MASK
#define NLA_TYPE_MASK 0x3fff
#endif
#ifndef NLA_F_NESTED
#define NLA_F_NESTED 0x8000
#endif
#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif

struct lace_nl {
	int cmd_fd;
	int evt_fd;
	uint32_t family_id;
	uint32_t mc_group;
	uint32_t seq;
};

struct lace_msg {
	char buf[1024];
	struct nlmsghdr *nlh;
	size_t cap;
};

struct lace_reply {
	int status;
	char text[256];
	uint32_t count;
	void *data;
	size_t data_len;
};

/* ---------------- 属性工具 ---------------- */

static int lace_msg_put(struct lace_msg *m, uint16_t type, const void *data,
			size_t len)
{
	size_t total = (size_t)NLA_ALIGN((int)(NLA_HDRLEN + len));
	struct nlattr *nla;

	if (m->nlh->nlmsg_len + total > m->cap)
		return -1;

	nla = (struct nlattr *)(m->buf + m->nlh->nlmsg_len);
	nla->nla_type = type;
	nla->nla_len = (uint16_t)(NLA_HDRLEN + len);
	if (len && data)
		memcpy((char *)nla + NLA_HDRLEN, data, len);
	if (total > nla->nla_len)
		memset((char *)nla + nla->nla_len, 0, total - nla->nla_len);

	m->nlh->nlmsg_len += (uint32_t)total;
	return 0;
}

static int lace_msg_init(struct lace_msg *m, const lace_nl *nl, uint16_t cmd,
			 uint16_t flags, uint32_t seq)
{
	struct genlmsghdr *gh;

	memset(m, 0, sizeof(*m));
	m->cap = sizeof(m->buf);
	m->nlh = (struct nlmsghdr *)m->buf;
	m->nlh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	m->nlh->nlmsg_type = nl->family_id;
	m->nlh->nlmsg_flags = NLM_F_REQUEST | flags;
	m->nlh->nlmsg_seq = seq;

	gh = (struct genlmsghdr *)NLMSG_DATA(m->nlh);
	gh->cmd = (uint8_t)cmd;
	gh->version = LACE_GENL_VERSION;
	return 0;
}

/* ---------------- 族与多播组解析 ---------------- */

static uint32_t lace_parse_mcast_groups(struct nlattr *groups_attr,
					const char *want)
{
	int rem = (int)groups_attr->nla_len - NLA_HDRLEN;
	struct nlattr *g = (struct nlattr *)((char *)groups_attr + NLA_HDRLEN);

	while (rem >= (int)sizeof(*g) && g->nla_len >= sizeof(*g) &&
	       g->nla_len <= rem) {
		int grem = (int)g->nla_len - NLA_HDRLEN;
		struct nlattr *ga = (struct nlattr *)((char *)g + NLA_HDRLEN);
		char gname[64] = { 0 };
		uint32_t gid = 0;

		while (grem >= (int)sizeof(*ga) &&
		       ga->nla_len >= sizeof(*ga) && ga->nla_len <= grem) {
			int alen = (int)ga->nla_len - NLA_HDRLEN;
			uint16_t type = ga->nla_type & NLA_TYPE_MASK;

			if (type == CTRL_ATTR_MCAST_GRP_NAME) {
				snprintf(gname, sizeof(gname), "%.*s", alen,
					 (char *)ga + NLA_HDRLEN);
			} else if (type == CTRL_ATTR_MCAST_GRP_ID &&
				   alen >= 4) {
				memcpy(&gid, (char *)ga + NLA_HDRLEN, 4);
			}
			grem -= NLA_ALIGN((int)ga->nla_len);
			ga = (struct nlattr *)((char *)ga +
					       NLA_ALIGN((int)ga->nla_len));
		}

		if (strcmp(gname, want) == 0)
			return gid;

		rem -= NLA_ALIGN((int)g->nla_len);
		g = (struct nlattr *)((char *)g + NLA_ALIGN((int)g->nla_len));
	}
	return 0;
}

static int lace_resolve_family(int fd, uint32_t *family_id, uint32_t *mc_group)
{
	char buf[4096];
	struct lace_msg m;
	struct sockaddr_nl dst;
	lace_nl ctrl = { .family_id = GENL_ID_CTRL };
	uint32_t seq = (uint32_t)time(NULL) ^ (uint32_t)getpid();
	struct nlmsghdr *nlh;
	ssize_t n;
	int rem;
	int found = 0;

	lace_msg_init(&m, &ctrl, CTRL_CMD_GETFAMILY, 0, seq);
	if (lace_msg_put(&m, CTRL_ATTR_FAMILY_NAME, LACE_GENL_NAME,
			 sizeof(LACE_GENL_NAME)) < 0)
		return -EMSGSIZE;

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;

	if (sendto(fd, m.buf, m.nlh->nlmsg_len, 0, (struct sockaddr *)&dst,
		   sizeof(dst)) < 0)
		return -errno;

	n = recv(fd, buf, sizeof(buf), 0);
	if (n < 0)
		return -errno;

	rem = (int)n;
	for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, rem);
	     nlh = NLMSG_NEXT(nlh, rem)) {
		struct genlmsghdr *gh;
		struct nlattr *a;
		int alen;

		if (nlh->nlmsg_seq != seq)
			continue;
		if (nlh->nlmsg_type == NLMSG_ERROR)
			return -EIO;

		gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
		alen = (int)nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
		a = (struct nlattr *)((char *)gh + GENL_HDRLEN);

		while (alen >= (int)sizeof(*a) &&
		       a->nla_len >= sizeof(*a) && a->nla_len <= alen) {
			int payload = (int)a->nla_len - NLA_HDRLEN;
			uint16_t type = a->nla_type & NLA_TYPE_MASK;

			if (type == CTRL_ATTR_FAMILY_ID && payload >= 2) {
				uint16_t id = 0;

				memcpy(&id, (char *)a + NLA_HDRLEN, 2);
				*family_id = id;
				found |= 1;
			} else if (type == CTRL_ATTR_MCAST_GROUPS) {
				uint32_t gid = lace_parse_mcast_groups(
					a, LACE_MC_GROUP);

				if (gid) {
					*mc_group = gid;
					found |= 2;
				}
			}
			alen -= NLA_ALIGN((int)a->nla_len);
			a = (struct nlattr *)((char *)a +
					      NLA_ALIGN((int)a->nla_len));
		}
	}

	if (!(found & 1))
		return -ENOENT;
	return 0;
}

/* ---------------- 打开 / 关闭 ---------------- */

lace_nl *lace_nl_open(void)
{
	struct sockaddr_nl addr;
	struct timeval tv = { 2, 0 };
	lace_nl *nl;
	int one = 1;

	nl = calloc(1, sizeof(*nl));
	if (!nl)
		return NULL;
	nl->cmd_fd = nl->evt_fd = -1;

	nl->cmd_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC,
			    NETLINK_GENERIC);
	if (nl->cmd_fd < 0)
		goto fail;

	memset(&addr, 0, sizeof(addr));
	addr.nl_family = AF_NETLINK;
	addr.nl_pid = 0; /* 由内核分配唯一端口，避免与其它实例冲突 */
	if (bind(nl->cmd_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		goto fail;

	setsockopt(nl->cmd_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	if (lace_resolve_family(nl->cmd_fd, &nl->family_id, &nl->mc_group) < 0)
		goto fail;

	nl->evt_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC,
			    NETLINK_GENERIC);
	if (nl->evt_fd < 0)
		goto fail;

	memset(&addr, 0, sizeof(addr));
	addr.nl_family = AF_NETLINK;
	addr.nl_pid = 0;
	if (bind(nl->evt_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		goto fail;

	if (nl->mc_group) {
		uint32_t gid = nl->mc_group;

		if (setsockopt(nl->evt_fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
			       &gid, sizeof(gid)) < 0) {
			lace_log(LACE_LOG_WARN,
				 "netlink: join multicast group failed: %s",
				 strerror(errno));
		}
	}

	setsockopt(nl->evt_fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one));
	return nl;

fail:
	lace_log(LACE_LOG_ERR, "netlink: open failed: %s", strerror(errno));
	lace_nl_close(nl);
	return NULL;
}

void lace_nl_close(lace_nl *nl)
{
	if (!nl)
		return;
	if (nl->cmd_fd >= 0)
		close(nl->cmd_fd);
	if (nl->evt_fd >= 0)
		close(nl->evt_fd);
	free(nl);
}

int lace_nl_fd(const lace_nl *nl)
{
	return nl ? nl->evt_fd : -1;
}

/* ---------------- 请求 / 应答 ---------------- */

static void lace_parse_reply(struct nlmsghdr *nlh, struct lace_reply *rep)
{
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
	int len = (int)nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
	struct nlattr *a = (struct nlattr *)((char *)gh + GENL_HDRLEN);

	while (len >= (int)sizeof(*a) && a->nla_len >= sizeof(*a) &&
	       a->nla_len <= len) {
		int alen = (int)a->nla_len - NLA_HDRLEN;
		uint16_t type = a->nla_type & NLA_TYPE_MASK;

		switch (type) {
		case LACE_A_REPLY:
			snprintf(rep->text, sizeof(rep->text), "%.*s", alen,
				 (char *)a + NLA_HDRLEN);
			break;
		case LACE_A_DATA:
			free(rep->data);
			rep->data = malloc((size_t)alen);
			if (rep->data) {
				memcpy(rep->data, (char *)a + NLA_HDRLEN,
				       (size_t)alen);
				rep->data_len = (size_t)alen;
			} else {
				rep->data_len = 0;
			}
			break;
		case LACE_A_COUNT:
			if (alen >= 4)
				memcpy(&rep->count, (char *)a + NLA_HDRLEN, 4);
			break;
		default:
			break;
		}

		len -= NLA_ALIGN((int)a->nla_len);
		a = (struct nlattr *)((char *)a + NLA_ALIGN((int)a->nla_len));
	}
}

static int lace_nl_transact(lace_nl *nl, uint16_t cmd, int has_pid,
			    uint32_t pid, const void *data, size_t dlen,
			    int has_count, uint32_t count,
			    struct lace_reply *rep)
{
	char buf[65536];
	struct sockaddr_nl dst;
	struct lace_msg m;
	uint32_t seq = ++nl->seq;
	ssize_t n;

	memset(rep, 0, sizeof(*rep));
	lace_msg_init(&m, nl, cmd, 0, seq);
	if (has_pid && lace_msg_put(&m, LACE_A_PID, &pid, sizeof(pid)) < 0)
		return -EMSGSIZE;
	if (data && dlen &&
	    lace_msg_put(&m, LACE_A_DATA, data, dlen) < 0)
		return -EMSGSIZE;
	if (has_count &&
	    lace_msg_put(&m, LACE_A_COUNT, &count, sizeof(count)) < 0)
		return -EMSGSIZE;

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;

	if (sendto(nl->cmd_fd, m.buf, m.nlh->nlmsg_len, 0,
		   (struct sockaddr *)&dst, sizeof(dst)) < 0)
		return -errno;

	for (;;) {
		struct nlmsghdr *nlh;
		int rem;

		n = recv(nl->cmd_fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;

		rem = (int)n;
		for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, rem);
		     nlh = NLMSG_NEXT(nlh, rem)) {
			if (nlh->nlmsg_seq != seq)
				continue;
			if (nlh->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e =
					(struct nlmsgerr *)NLMSG_DATA(nlh);

				rep->status = e->error;
				return 0;
			}
			lace_parse_reply(nlh, rep);
			return 0;
		}
	}
}

/* ---------------- 公开 API ---------------- */

int lace_nl_ping(lace_nl *nl, char *out, size_t outsz)
{
	struct lace_reply rep;
	int ret;

	ret = lace_nl_transact(nl, LACE_CMD_PING, 0, 0, NULL, 0, 0, 0, &rep);
	if (ret < 0)
		return ret;
	if (out && outsz)
		snprintf(out, outsz, "%s", rep.text);
	free(rep.data);
	return rep.status;
}

int lace_nl_version(lace_nl *nl, char *out, size_t outsz)
{
	struct lace_reply rep;
	int ret;

	ret = lace_nl_transact(nl, LACE_CMD_VERSION, 0, 0, NULL, 0, 0, 0,
			       &rep);
	if (ret < 0)
		return ret;
	if (out && outsz)
		snprintf(out, outsz, "%s", rep.text);
	free(rep.data);
	return rep.status;
}

static int lace_nl_simple_pid(lace_nl *nl, uint16_t cmd, uint32_t pid)
{
	struct lace_reply rep;
	int ret;

	ret = lace_nl_transact(nl, cmd, 1, pid, NULL, 0, 0, 0, &rep);
	if (ret < 0)
		return ret;
	free(rep.data);
	return rep.status;
}

int lace_nl_protect(lace_nl *nl, uint32_t pid, int add)
{
	return lace_nl_simple_pid(nl, add ? LACE_CMD_PROTECT_ADD :
				  LACE_CMD_PROTECT_DEL, pid);
}

int lace_nl_authorize(lace_nl *nl, uint32_t pid, int add)
{
	return lace_nl_simple_pid(nl, add ? LACE_CMD_AUTHORIZE_ADD :
				  LACE_CMD_AUTHORIZE_DEL, pid);
}

int lace_nl_protect_list(lace_nl *nl, uint32_t *pids, int max, int *n)
{
	struct lace_reply rep;
	uint32_t count;
	int ret;

	*n = 0;
	ret = lace_nl_transact(nl, LACE_CMD_PROTECT_LIST, 0, 0, NULL, 0, 0, 0,
			       &rep);
	if (ret < 0)
		return ret;
	if (rep.status < 0) {
		free(rep.data);
		return rep.status;
	}

	count = rep.count;
	if ((int)count > max)
		count = (uint32_t)max;
	if (rep.data && count &&
	    rep.data_len >= count * sizeof(uint32_t)) {
		memcpy(pids, rep.data, count * sizeof(uint32_t));
		*n = (int)count;
	}
	free(rep.data);
	return 0;
}

/* 发送已构造好的请求并等待同序号应答 */
static int lace_nl_exchange(lace_nl *nl, struct lace_msg *m,
			    struct lace_reply *rep)
{
	char buf[65536];
	struct sockaddr_nl dst;
	uint32_t seq = m->nlh->nlmsg_seq;

	memset(rep, 0, sizeof(*rep));
	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;

	if (sendto(nl->cmd_fd, m->buf, m->nlh->nlmsg_len, 0,
		   (struct sockaddr *)&dst, sizeof(dst)) < 0)
		return -errno;

	for (;;) {
		struct nlmsghdr *nlh;
		int rem;
		ssize_t n = recv(nl->cmd_fd, buf, sizeof(buf), 0);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;

		rem = (int)n;
		for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, rem);
		     nlh = NLMSG_NEXT(nlh, rem)) {
			if (nlh->nlmsg_seq != seq)
				continue;
			if (nlh->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e =
					(struct nlmsgerr *)NLMSG_DATA(nlh);

				rep->status = e->error;
				return 0;
			}
			lace_parse_reply(nlh, rep);
			return 0;
		}
	}
}

int lace_nl_set_mode(lace_nl *nl, int enforce)
{
	struct lace_msg m;
	struct lace_reply rep;
	uint32_t mode = enforce ? LACE_MODE_ENFORCE : LACE_MODE_MONITOR;
	uint32_t seq = ++nl->seq;
	int ret;

	lace_msg_init(&m, nl, LACE_CMD_SET_MODE, 0, seq);
	if (lace_msg_put(&m, LACE_A_MODE, &mode, sizeof(mode)) < 0)
		return -EMSGSIZE;

	ret = lace_nl_exchange(nl, &m, &rep);
	if (ret < 0)
		return ret;
	free(rep.data);
	return rep.status;
}

int lace_nl_mem_scan(lace_nl *nl, uint32_t pid, const uint8_t *pattern,
		     size_t plen, int max_hits,
		     struct lace_scan_hit *hits, int *n)
{
	struct lace_reply rep;
	uint32_t count;
	int ret;

	*n = 0;
	if (max_hits <= 0)
		return -EINVAL;

	ret = lace_nl_transact(nl, LACE_CMD_MEM_SCAN, 1, pid, pattern, plen,
			       1, (uint32_t)max_hits, &rep);
	if (ret < 0)
		return ret;
	if (rep.status < 0) {
		free(rep.data);
		return rep.status;
	}

	count = rep.count;
	if (count > (uint32_t)max_hits)
		count = (uint32_t)max_hits;
	if (rep.data && count &&
	    rep.data_len >= count * sizeof(struct lace_scan_hit)) {
		memcpy(hits, rep.data, count * sizeof(struct lace_scan_hit));
		*n = (int)count;
	}
	free(rep.data);
	return 0;
}

int lace_nl_drain_events(lace_nl *nl, int max, struct lace_event *evs, int *n)
{
	struct lace_reply rep;
	uint32_t count;
	int ret;

	*n = 0;
	if (max <= 0)
		return -EINVAL;

	ret = lace_nl_transact(nl, LACE_CMD_EVENT_DRAIN, 0, 0, NULL, 0, 1,
			       (uint32_t)max, &rep);
	if (ret < 0)
		return ret;
	if (rep.status < 0) {
		free(rep.data);
		return rep.status;
	}

	count = rep.count;
	if (count > (uint32_t)max)
		count = (uint32_t)max;
	if (rep.data && count &&
	    rep.data_len >= count * sizeof(struct lace_event)) {
		memcpy(evs, rep.data, count * sizeof(struct lace_event));
		*n = (int)count;
	}
	free(rep.data);
	return 0;
}

int lace_nl_recv_event(lace_nl *nl, struct lace_event *ev, int timeout_ms)
{
	struct pollfd pfd;
	int r;

	pfd.fd = nl->evt_fd;
	pfd.events = POLLIN;
	pfd.revents = 0;

	r = poll(&pfd, 1, timeout_ms);
	if (r < 0)
		return errno == EINTR ? 0 : -errno;
	if (r == 0)
		return 0;

	for (;;) {
		char buf[8192];
		struct nlmsghdr *nlh;
		ssize_t n;
		int rem;

		n = recv(nl->evt_fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return 0;
			return -errno;
		}
		if (n == 0)
			return 0;

		rem = (int)n;
		for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, rem);
		     nlh = NLMSG_NEXT(nlh, rem)) {
			struct genlmsghdr *gh;
			struct nlattr *a;
			int alen;

			if (nlh->nlmsg_type == NLMSG_ERROR ||
			    nlh->nlmsg_type != nl->family_id)
				continue;

			gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
			if (gh->cmd != LACE_CMD_EVENT_DRAIN)
				continue;

			alen = (int)nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
			a = (struct nlattr *)((char *)gh + GENL_HDRLEN);
			while (alen >= (int)sizeof(*a) &&
			       a->nla_len >= sizeof(*a) && a->nla_len <= alen) {
				if ((a->nla_type & NLA_TYPE_MASK) ==
				    LACE_A_DATA) {
					int plen = (int)a->nla_len - NLA_HDRLEN;

					if (plen >= (int)sizeof(*ev)) {
						memcpy(ev, (char *)a + NLA_HDRLEN,
						       sizeof(*ev));
						return 1;
					}
				}
				alen -= NLA_ALIGN((int)a->nla_len);
				a = (struct nlattr *)((char *)a +
						      NLA_ALIGN((int)a->nla_len));
			}
		}
		return 0;
	}
}
