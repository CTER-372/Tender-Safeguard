/* SHA-256（无外部依赖，供扫描器与完整性校验使用） */
#ifndef LACE_SHA256_H
#define LACE_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t buf[64];
	size_t buflen;
} lace_sha256_ctx;

void lace_sha256_init(lace_sha256_ctx *ctx);
void lace_sha256_update(lace_sha256_ctx *ctx, const void *data, size_t len);
void lace_sha256_final(lace_sha256_ctx *ctx, uint8_t out[32]);
void lace_sha256_hex(const uint8_t digest[32], char out[65]);

/* 返回 0 成功，-1 失败（errno 已设置） */
int lace_sha256_file(const char *path, char out_hex[65], uint64_t *size_out);

#endif
