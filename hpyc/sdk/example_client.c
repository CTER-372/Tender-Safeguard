/* HPYC SDK 示例：查询状态并保护一个进程 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hpyc_sdk.h"

int main(int argc, char **argv)
{
	const char *sock = argc > 1 ? argv[1] : LACE_SDK_DEFAULT_SOCKET;
	hpyc_sdk *s;
	char resp[65536];

	s = hpyc_sdk_open(sock);
	if (!s) {
		perror("hpyc_sdk_open");
		return 1;
	}

	if (hpyc_sdk_ping(s, resp, sizeof(resp)) == 0)
		printf("ping  -> %s\n", resp);

	if (hpyc_sdk_status(s, resp, sizeof(resp)) == 0)
		printf("status-> %s\n", resp);

	if (argc > 2) {
		if (hpyc_sdk_protect(s, argv[2], resp, sizeof(resp)) == 0)
			printf("protect(%s) -> %s\n", argv[2], resp);
	}

	hpyc_sdk_close(s);
	return 0;
}
