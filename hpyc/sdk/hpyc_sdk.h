/* HPYC SDK：通过 Unix Socket 与 hpycd 通信（JSON 行协议） */
#ifndef LACE_SDK_H
#define LACE_SDK_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct hpyc_sdk hpyc_sdk;

/* 默认 socket 路径 */
#define LACE_SDK_DEFAULT_SOCKET "/run/hpyc/hpyc.sock"

hpyc_sdk *hpyc_sdk_open(const char *path);
void hpyc_sdk_close(hpyc_sdk *s);

/*
 * 发送一行 JSON 请求并读取一行响应。
 * 返回 0 成功，-1 连接/IO 错误。
 */
int hpyc_sdk_request(hpyc_sdk *s, const char *json, char *out, size_t outsz);

/* 便捷封装 */
int hpyc_sdk_ping(hpyc_sdk *s, char *out, size_t outsz);
int hpyc_sdk_status(hpyc_sdk *s, char *out, size_t outsz);
int hpyc_sdk_protect(hpyc_sdk *s, const char *target, char *out, size_t outsz);
int hpyc_sdk_unprotect(hpyc_sdk *s, const char *target, char *out,
		       size_t outsz);
int hpyc_sdk_scan(hpyc_sdk *s, const char *path, char *out, size_t outsz);
int hpyc_sdk_events(hpyc_sdk *s, int count, char *out, size_t outsz);
/* 内核内存扫描：pid + 十六进制字节串 */
int hpyc_sdk_memscan(hpyc_sdk *s, const char *pid, const char *hex,
		     char *out, size_t outsz);

#ifdef __cplusplus
}
#endif

#endif
