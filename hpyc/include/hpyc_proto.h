/*
 * HPYC (Linux Agent for Compliance & Endpoint) - 内核/用户态共享协议
 *
 * 该文件同时被内核模块与用户态程序包含，因此只能使用两边都可用的类型。
 * 所有多字节字段在 x86_64 / arm64 上均为小端且自然对齐，双方保持一致。
 */
#ifndef LACE_PROTO_H
#define LACE_PROTO_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef __u8  lace_u8;
typedef __u16 lace_u16;
typedef __u32 lace_u32;
typedef __u64 lace_u64;
typedef __s32 lace_s32;
typedef __s64 lace_s64;
#else
#include <stdint.h>
typedef uint8_t  lace_u8;
typedef uint16_t lace_u16;
typedef uint32_t lace_u32;
typedef uint64_t lace_u64;
typedef int32_t  lace_s32;
typedef int64_t  lace_s64;
#endif

#define LACE_PROTO_MAGIC   0x4C414345u /* "HPYC" */
#define LACE_PROTO_VERSION 1
#define LACE_GENL_NAME     "HPYC"
#define LACE_GENL_VERSION  1
#define LACE_MC_GROUP      "lace_events"
#define LACE_MODULE_NAME   "hpyc_kmod"
#define LACE_MAX_PID       4096
#define LACE_PATH_LEN      256
#define LACE_COMM_LEN      16
#define LACE_MAX_PATTERN   256
#define LACE_MAX_SCAN_HITS 256

/* 运行模式 */
enum lace_mode {
	LACE_MODE_MONITOR = 0, /* 只上报，不拦截 */
	LACE_MODE_ENFORCE = 1, /* 拦截并上报 */
};

/* Generic Netlink 命令 */
enum lace_cmd {
	LACE_CMD_UNSPEC = 0,
	LACE_CMD_PING,
	LACE_CMD_VERSION,
	LACE_CMD_PROTECT_ADD,
	LACE_CMD_PROTECT_DEL,
	LACE_CMD_PROTECT_LIST,
	LACE_CMD_AUTHORIZE_ADD,
	LACE_CMD_AUTHORIZE_DEL,
	LACE_CMD_MEM_SCAN,
	LACE_CMD_EVENT_DRAIN,
	LACE_CMD_SET_MODE,
	LACE_CMD_GET_MODE,
	LACE_CMD__MAX,
};

/* Netlink 属性 */
enum lace_attr {
	LACE_A_UNSPEC = 0,
	LACE_A_PID,
	LACE_A_DATA,   /* 二进制：扫描模式 / 扫描结果 / 事件数组 */
	LACE_A_COUNT,  /* u32：命中数量 / 请求上限 */
	LACE_A_MODE,   /* u32：运行模式 */
	LACE_A_LIST,   /* u32 数组：受保护 PID 列表 */
	LACE_A_REPLY,  /* 字符串 */
	LACE_A__MAX,
};

/* 内核上报的事件类型 */
enum lace_event_type {
	LACE_EV_NONE = 0,
	LACE_EV_PTRACE,   /* 对受保护进程 ptrace */
	LACE_EV_PROCVM,   /* process_vm_readv/writev */
	LACE_EV_PIDFD,    /* pidfd_getfd */
	LACE_EV_KCMP,     /* kcmp */
	LACE_EV_MEMOPEN,  /* 打开 /proc/<pid>/mem */
	LACE_EV_EXEC,     /* execve */
	LACE_EV_MODULE,   /* init_module / finit_module */
	LACE_EV_RMMOD,    /* 卸载模块（自保护） */
	LACE_EV_EXIT,     /* 受保护进程退出 */
	LACE_EV_DENY,     /* 通用拒绝 */
};

/* 事件标志 */
#define LACE_EF_DENIED  0x00000001u
#define LACE_EF_ENFORCE 0x00000002u

/*
 * 内核 -> 用户态事件结构。保持固定长度便于直接投递/解析。
 * ts 为 ktime_get_ns() 的单调时钟纳秒。
 */
struct lace_event {
	lace_u32 type;
	lace_u32 pid;   /* 触发者 PID */
	lace_u32 tgid;  /* 触发者 TGID */
	lace_u32 flags;
	lace_u64 ts;
	lace_u64 arg0;  /* 类型相关：request / flags / addr ... */
	lace_u64 arg1;  /* 类型相关：target pid / 其它 */
	char comm[LACE_COMM_LEN];
	char path[LACE_PATH_LEN];
};

/* 内存扫描命中项 */
struct lace_scan_hit {
	lace_u64 addr;
	lace_u32 len;
	lace_u32 reserved;
};

#endif /* LACE_PROTO_H */
