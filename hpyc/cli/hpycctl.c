/* hpycctl - HPYC 命令行客户端 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../sdk/hpyc_sdk.h"

static void lacectl_usage(const char *prog)
{
	fprintf(stderr,
		"用法: %s [-s socket] <命令> [参数]\n"
		"\n"
		"命令:\n"
		"  status                     查看运行状态\n"
		"  ping                       探活\n"
		"  version                    版本\n"
		"  protect <pid|路径>         保护进程（完整性 + 反调试）\n"
		"  unprotect <pid|路径>       取消保护\n"
		"  scan [路径]                扫描文件/目录（缺省扫描配置路径）\n"
		"  memscan <pid> <hex>        在目标进程内存中搜索字节特征\n"
		"  hvprobe                    虚拟化能力探测（需 hpyc_hv_probe 模块）\n"
		"  hvstatus                   微虚拟化层状态（需 hpyc_hv_vmm 模块）\n"
		"  hvstart                    接管当前内核（需 allow_takeover=1）\n"
		"  hvselftest                 EPT 写入拦截自测\n"
		"  hvstop                     接管后无法退出，需重启虚拟机\n"
		"  events [数量]              读取最近内核事件\n"
		"  quarantine list            列出隔离区\n"
		"  quarantine restore <id>    恢复隔离文件\n"
		"  quarantine delete <id>     删除隔离文件\n"
		"  reload                     重新加载规则\n"
		"  mode <monitor|enforce>     切换运行模式\n"
		"\n"
		"  -s socket   SDK socket 路径（默认 %s）\n",
		prog, LACE_SDK_DEFAULT_SOCKET);
}

static int lace_response_ok(const char *resp)
{
	return strstr(resp, "\"ok\":false") == NULL;
}

int main(int argc, char **argv)
{
	const char *sock = LACE_SDK_DEFAULT_SOCKET;
	const char *cmd;
	hpyc_sdk *s;
	char resp[65536];
	char req[8192];
	int i = 1;
	int rc;

	while (i < argc && argv[i][0] == '-') {
		if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
			sock = argv[++i];
			i++;
		} else if (strcmp(argv[i], "-h") == 0 ||
			   strcmp(argv[i], "--help") == 0) {
			lacectl_usage(argv[0]);
			return 0;
		} else {
			break;
		}
	}

	if (i >= argc) {
		lacectl_usage(argv[0]);
		return 2;
	}
	cmd = argv[i++];

	s = hpyc_sdk_open(sock);
	if (!s) {
		fprintf(stderr, "hpycctl: 无法连接 %s\n", sock);
		return 1;
	}

	resp[0] = '\0';
	rc = -1;

	if (strcmp(cmd, "status") == 0) {
		rc = hpyc_sdk_status(s, resp, sizeof(resp));
	} else if (strcmp(cmd, "ping") == 0) {
		rc = hpyc_sdk_ping(s, resp, sizeof(resp));
	} else if (strcmp(cmd, "version") == 0) {
		rc = hpyc_sdk_request(s, "{\"cmd\":\"version\"}", resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "protect") == 0) {
		if (i >= argc) {
			fprintf(stderr, "hpycctl: protect 需要 PID 或路径\n");
			hpyc_sdk_close(s);
			return 2;
		}
		rc = hpyc_sdk_protect(s, argv[i], resp, sizeof(resp));
	} else if (strcmp(cmd, "unprotect") == 0) {
		if (i >= argc) {
			fprintf(stderr, "hpycctl: unprotect 需要 PID 或路径\n");
			hpyc_sdk_close(s);
			return 2;
		}
		rc = hpyc_sdk_unprotect(s, argv[i], resp, sizeof(resp));
	} else if (strcmp(cmd, "scan") == 0) {
		rc = hpyc_sdk_scan(s, i < argc ? argv[i] : "", resp,
				   sizeof(resp));
	} else if (strcmp(cmd, "memscan") == 0) {
		if (i + 1 >= argc) {
			fprintf(stderr, "hpycctl: memscan 需要 <pid> <hex>\n");
			hpyc_sdk_close(s);
			return 2;
		}
		rc = hpyc_sdk_memscan(s, argv[i], argv[i + 1], resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "hvprobe") == 0) {
		rc = hpyc_sdk_request(s, "{\"cmd\":\"hvprobe\"}", resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "hvstatus") == 0) {
		rc = hpyc_sdk_request(s, "{\"cmd\":\"hvstatus\"}", resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "hvstart") == 0) {
		rc = hpyc_sdk_request(s, "{\"cmd\":\"hvstart\"}", resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "hvselftest") == 0) {
		rc = hpyc_sdk_request(s, "{\"cmd\":\"hvselftest\"}", resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "hvstop") == 0) {
		rc = hpyc_sdk_request(s, "{\"cmd\":\"hvstop\"}", resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "events") == 0) {
		int n = i < argc ? atoi(argv[i]) : 32;

		rc = hpyc_sdk_events(s, n, resp, sizeof(resp));
	} else if (strcmp(cmd, "quarantine") == 0) {
		const char *op = i < argc ? argv[i++] : "list";
		const char *id = i < argc ? argv[i] : "";

		snprintf(req, sizeof(req),
			 "{\"cmd\":\"quarantine\",\"op\":\"%s\",\"id\":\"%s\"}",
			 op, id);
		rc = hpyc_sdk_request(s, req, resp, sizeof(resp));
	} else if (strcmp(cmd, "reload") == 0) {
		rc = hpyc_sdk_request(s, "{\"cmd\":\"reload\"}", resp,
				      sizeof(resp));
	} else if (strcmp(cmd, "mode") == 0) {
		if (i >= argc ||
		    (strcmp(argv[i], "monitor") != 0 &&
		     strcmp(argv[i], "enforce") != 0)) {
			fprintf(stderr, "hpycctl: mode 需要 monitor 或 enforce\n");
			hpyc_sdk_close(s);
			return 2;
		}
		snprintf(req, sizeof(req),
			 "{\"cmd\":\"mode\",\"mode\":\"%s\"}", argv[i]);
		rc = hpyc_sdk_request(s, req, resp, sizeof(resp));
	} else {
		fprintf(stderr, "hpycctl: 未知命令 %s\n", cmd);
		lacectl_usage(argv[0]);
		hpyc_sdk_close(s);
		return 2;
	}

	hpyc_sdk_close(s);

	if (rc < 0) {
		fprintf(stderr, "hpycctl: 请求失败\n");
		return 1;
	}

	printf("%s\n", resp);
	return lace_response_ok(resp) ? 0 : 1;
}
