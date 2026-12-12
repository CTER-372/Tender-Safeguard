#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const uint32_t lace_sha256_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void lace_sha256_transform(lace_sha256_ctx *ctx, const uint8_t *block)
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++) {
		w[i] = ((uint32_t)block[i * 4] << 24) |
		       ((uint32_t)block[i * 4 + 1] << 16) |
		       ((uint32_t)block[i * 4 + 2] << 8) |
		       ((uint32_t)block[i * 4 + 3]);
	}
	for (i = 16; i < 64; i++) {
		uint32_t s0 = ROTR32(w[i - 15], 7) ^
			      ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROTR32(w[i - 2], 17) ^
			      ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t S1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + lace_sha256_k[i] + w[i];
		uint32_t S0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

void lace_sha256_init(lace_sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667;
	ctx->state[1] = 0xbb67ae85;
	ctx->state[2] = 0x3c6ef372;
	ctx->state[3] = 0xa54ff53a;
	ctx->state[4] = 0x510e527f;
	ctx->state[5] = 0x9b05688c;
	ctx->state[6] = 0x1f83d9ab;
	ctx->state[7] = 0x5be0cd19;
	ctx->bitlen = 0;
	ctx->buflen = 0;
}

void lace_sha256_update(lace_sha256_ctx *ctx, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;

	ctx->bitlen += (uint64_t)len * 8u;

	while (len > 0) {
		size_t space = 64 - ctx->buflen;
		size_t take = len < space ? len : space;

		memcpy(ctx->buf + ctx->buflen, p, take);
		ctx->buflen += take;
		p += take;
		len -= take;

		if (ctx->buflen == 64) {
			lace_sha256_transform(ctx, ctx->buf);
			ctx->buflen = 0;
		}
	}
}

void lace_sha256_final(lace_sha256_ctx *ctx, uint8_t out[32])
{
	uint64_t bitlen = ctx->bitlen;
	size_t i = ctx->buflen;
	int j;

	if (i < 56) {
		ctx->buf[i++] = 0x80;
		while (i < 56)
			ctx->buf[i++] = 0;
	} else {
		ctx->buf[i++] = 0x80;
		while (i < 64)
			ctx->buf[i++] = 0;
		lace_sha256_transform(ctx, ctx->buf);
		memset(ctx->buf, 0, 56);
	}

	for (j = 0; j < 8; j++)
		ctx->buf[56 + j] = (uint8_t)(bitlen >> (56 - 8 * j));

	lace_sha256_transform(ctx, ctx->buf);

	for (j = 0; j < 8; j++) {
		out[j * 4] = (uint8_t)(ctx->state[j] >> 24);
		out[j * 4 + 1] = (uint8_t)(ctx->state[j] >> 16);
		out[j * 4 + 2] = (uint8_t)(ctx->state[j] >> 8);
		out[j * 4 + 3] = (uint8_t)(ctx->state[j]);
	}
}

void lace_sha256_hex(const uint8_t digest[32], char out[65])
{
	static const char hex[] = "0123456789abcdef";
	int i;

	for (i = 0; i < 32; i++) {
		out[i * 2] = hex[digest[i] >> 4];
		out[i * 2 + 1] = hex[digest[i] & 0x0f];
	}
	out[64] = '\0';
}

int lace_sha256_file(const char *path, char out_hex[65], uint64_t *size_out)
{
	lace_sha256_ctx ctx;
	uint8_t digest[32];
	uint8_t buf[65536];
	uint64_t total = 0;
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;

	lace_sha256_init(&ctx);
	for (;;) {
		n = read(fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		lace_sha256_update(&ctx, buf, (size_t)n);
		total += (uint64_t)n;
	}
	close(fd);

	lace_sha256_final(&ctx, digest);
	lace_sha256_hex(digest, out_hex);
	if (size_out)
		*size_out = total;
	return 0;
}
