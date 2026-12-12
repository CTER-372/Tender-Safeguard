/* 通用工具：日志、路径、缓冲区、文件读写 */
#ifndef LACE_UTIL_H
#define LACE_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define LACE_PATH_MAX 4096

enum lace_log_level {
	LACE_LOG_ERR = 0,
	LACE_LOG_WARN,
	LACE_LOG_INFO,
	LACE_LOG_DEBUG,
};

void lace_log_set_level(int level);
void lace_log(int level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

int lace_mkdir_p(const char *path, mode_t mode);
char *lace_trim(char *s);

/* 读取整个文件（NUL 结尾），成功返回 0；调用方 free(*buf) */
int lace_read_file(const char *path, char **buf, size_t *len);
ssize_t lace_write_all(int fd, const void *buf, size_t len);

uint64_t lace_now_ms(void);
void lace_json_escape(const char *in, char *out, size_t outsz);

/* 可增长字符串缓冲，用于拼装 JSON */
typedef struct {
	char *p;
	size_t len;
	size_t cap;
} lace_buf;

void lace_buf_init(lace_buf *b);
void lace_buf_free(lace_buf *b);
void lace_buf_reset(lace_buf *b);
int lace_buf_appendf(lace_buf *b, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
const char *lace_buf_str(const lace_buf *b);

int lace_copy_file(const char *src, const char *dst);
int lace_mkdir_for_file(const char *path);

#endif
