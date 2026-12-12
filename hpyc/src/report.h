/* 事件上报：本地 JSONL + 可选 HTTP POST */
#ifndef LACE_REPORT_H
#define LACE_REPORT_H

#include "config.h"

typedef struct lace_reporter lace_reporter;

lace_reporter *lace_reporter_new(const lace_config *cfg);
void lace_reporter_free(lace_reporter *r);

/* 追加一行 JSON 到本地日志 */
int lace_report_log(lace_reporter *r, const char *json);

/* 可选上报到 HTTP 服务端（仅支持 http://，无 TLS） */
int lace_report_http(lace_reporter *r, const char *json);

#endif
