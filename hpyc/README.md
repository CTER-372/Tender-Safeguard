# HPYC — Linux Endpoint Security Agent

HPYC 采用“内核传感器 + 用户态服务 + 可插拔检测 + 配置/上报”的分层架构，
是一套运行在 Linux 上的**主机安全 Agent**（进程保护 + 反调试/反注入 + 文件查杀 + 隔离 + 上报 + SDK）。

---

## 1. 架构

```
┌──────────────────────────────────────────────────────────────┐
│                        策略 / 运维面                          │
│   hpyc.conf   rules.hpyc   hpycctl   SDK(Unix Socket)        │
└───────────────────────────┬──────────────────────────────────┘
                            │ JSON 行协议
┌───────────────────────────▼──────────────────────────────────┐
│                        hpycd (用户态)                         │
│  ┌────────────┐ ┌────────────┐ ┌──────────┐ ┌─────────────┐  │
│  │ 完整性巡检  │ │ 文件扫描器  │ │ 隔离区    │ │ 事件上报     │  │
│  │ 反调试检测  │ │ 规则引擎    │ │ 恢复/删除 │ │ JSONL/HTTP  │  │
│  └────────────┘ └────────────┘ └──────────┘ └─────────────┘  │
│  ┌──────────────────┐   ┌─────────────────────────────────┐  │
│  │ Generic Netlink  │   │ Unix Socket SDK Server (线程)    │  │
│  └────────┬─────────┘   └─────────────────────────────────┘  │
└───────────┼──────────────────────────────────────────────────┘
            │ HPYC 家族：PROTECT / AUTHORIZE / MEM_SCAN / EVENTS
┌───────────▼──────────────────────────────────────────────────┐
│                     hpyc_kmod.ko (内核)                       │
│  受保护 PID 表 · 授权 PID 表 · 事件环形缓冲 · 多播推送         │
│  kretprobe: ptrace / process_vm_* / pidfd_getfd / kcmp        │
│             openat/open(/proc/<pid>/mem)                      │
│  kprobe   : execve / execveat / finit_module / init_module    │
│             do_exit                                           │
│  access_process_vm(): 目标进程内存字节特征扫描                 │
└──────────────────────────────────────────────────────────────┘
```

---

## 2. 目录

```
hpyc/
├── include/hpyc_proto.h      # 内核/用户态共享协议
├── kmod/                     # 内核模块
│   ├── hpyc_main.c           # netlink、PID 表、事件环
│   ├── hpyc_hooks.c          # syscall 探针与拦截
│   ├── hpyc_scan.c           # 进程内存扫描
│   ├── Kbuild / Makefile
├── hv/                       # 虚拟化能力探测（Phase 0，可选）
│   ├── hpyc_hv_probe.c       # 只读探测 CPUID/MSR/CR4
│   ├── Kbuild / Makefile
├── src/                      # hpycd 守护进程
│   ├── main.c                # 主循环、SDK 命令、调度
│   ├── netlink.c             # netlink 客户端
│   ├── scanner.c             # 规则引擎 + 隔离区
│   ├── watcher.c             # inotify 实时文件监控
│   ├── integrity.c           # 完整性/反调试
│   ├── sdk_server.c          # Unix Socket 服务
│   ├── report.c              # JSONL/HTTP 上报
│   ├── sha256.c / util.c / config.c
├── cli/hpycctl.c             # 命令行客户端
├── sdk/                      # C SDK + 示例
├── config/hpyc.conf          # 配置模板
├── rules/default.rules       # 特征规则
├── init/hpycd.service        # systemd 单元
├── dkms/dkms.conf            # DKMS 配置
├── scripts/install.sh        # 安装
├── scripts/uninstall.sh      # 卸载
└── tests/smoke.sh            # 冒烟测试
```

---

## 3. 兼容性

- 内核：**5.10+**（x86_64 优先；arm64 已按 `__arm64_sys_*` 适配）
- 用户态：glibc 2.28+，C11，无第三方库
- 构建：`gcc` / `make` / 内核头文件；推荐 `dkms`
- 权限：`hpycd` 需要 root（Generic Netlink 命令带 `GENL_ADMIN_PERM`）

---

## 4. 构建

```bash
cd hpyc
make            # 构建 sdk + hpycd + hpycctl + 内核模块
# 或
make user       # 仅用户态
make kmod       # 仅内核模块
```

交叉编译内核模块：

```bash
make -C kmod ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
     KDIR=/path/to/linux-headers
```

---

## 5. 安装 / 卸载

### 5.1 一键安装包（.deb，可双击安装）

```bash
# 在 Ubuntu 上安装（预编译组件已随包提供，无需 gcc）
sudo apt install ./dist/hpyc_1.1.0_amd64.deb
```

也可以直接双击 `dist/hpyc_1.1.0_amd64.deb` 用“软件”应用安装。

- 用户态组件与内核模块都随包提供已签名版本，安装时不需要任何私钥
- 内核模块按内核版本匹配（`/usr/share/hpyc/prebuilt/<内核版本>/`），
  不匹配时才回落 DKMS 现场编译（未签名）
- 安装后可在应用列表点击 **HPYC Status** 查看状态
- 若提示缺少内核头文件：`sudo apt install linux-headers-$(uname -r)` 后执行
  `sudo hpyc-build-kmod`

签名与 Secure Boot：

```bash
# 校验安装包的 detached CMS 签名
openssl cms -verify -binary -inform DER \
  -in dist/hpyc_1.1.0_amd64.deb.p7s \
  -content dist/hpyc_1.1.0_amd64.deb \
  -CAfile packaging/signing/root-ca.crt -out /dev/null

# Secure Boot 开启时，注册随包 MOK 证书（重启后在蓝色界面确认）
sudo mokutil --import /usr/share/hpyc/signing/hpyc-mok.der
```

> 私钥只保留在发布方构建机上，不随安装包分发。发布流程：
> 在构建机执行 `packaging/release.sh`，它会编译并签名内核模块与用户态组件，
> 再打包 deb 并生成 `.p7s`。

### 5.2 源码脚本安装

```bash
sudo bash ./scripts/install.sh
```

脚本会：构建用户态 → 安装到 `/usr/sbin`、`/usr/bin`、`/etc/hpyc` →
通过 DKMS 编译安装内核模块（无 DKMS 时直接构建）→ `modprobe` → 启动 systemd 服务。

卸载：

```bash
sudo bash ./scripts/uninstall.sh          # 保留配置与数据
sudo bash ./scripts/uninstall.sh --purge  # 一并删除
# 或 deb 安装的情况：
sudo apt remove hpyc
```

> 自保护：模块加载时会占用一次自身引用，`rmmod hpyc_kmod` 返回 `EBUSY`。
> 卸载前向 `/sys/module/hpyc_kmod/parameters/self_protect` 写入 `0` 释放引用
> （`scripts/uninstall.sh` 已自动处理）。

---

## 6. 使用

```bash
hpycctl status
hpycctl protect 1234              # 按 PID 保护
hpycctl protect /usr/sbin/sshd    # 按可执行文件路径保护
hpycctl unprotect 1234
hpycctl events 20                 # 最近 20 条内核事件
hpycctl scan /tmp                 # 扫描目录
hpycctl scan                      # 扫描配置中的 scan_path
hpycctl memscan 1234 4d5a9000     # 在进程内存中搜索字节特征
hpycctl hvprobe                   # 虚拟化能力探测（需 hpyc_hv_probe 模块）
hpycctl quarantine list
hpycctl quarantine restore <id>
hpycctl quarantine delete <id>
hpycctl reload                    # 热加载配置与规则（同 SIGHUP）
hpycctl mode monitor|enforce
```

> 热加载：`hpycctl reload` 或 `kill -HUP $(pidof hpycd)` 会重新读取配置文件与规则，
> 并同步运行模式。`watch_path` 相关变更需要重启服务（监听集合在启动时建立）。

配置 `config/hpyc.conf` 关键项：

| key | 说明 |
| --- | --- |
| `mode` | `monitor` 只上报 / `enforce` 拦截 |
| `protect` | 启动时自动保护的可执行文件路径（可重复） |
| `scan_path` | 定期扫描目录（可重复） |
| `scan_interval_sec` | 定期扫描周期，0 关闭 |
| `watch_path` | 实时监控目录（可重复）；新建/写入完成的文件立即扫描 |
| `watch_recursive` | 是否递归监控子目录（默认 1） |
| `watch_max_files` | 最大 inotify watch 数量（默认 8192） |
| `log_max_bytes` | JSONL 日志轮转阈值（默认 64MB，0 关闭） |
| `auto_quarantine` | 命中后自动隔离 |
| `kill_on_deny` | 拒绝事件时杀掉攻击进程 |
| `report_url` / `report_token` | 可选 HTTP 上报 |

规则格式（`rules/default.rules`）：

```
名称|类型|值
类型：hex / text / regex / sha256
```

---

## 7. 检测能力

### 内核侧（受保护进程）

- `ptrace`（ATTACH / SEIZE / 读写寄存器与内存等）
- `process_vm_readv` / `process_vm_writev`
- `pidfd_getfd`（跨进程 fd 窃取）
- `kcmp`
- 打开 `/proc/<pid>/mem`
- 审计：`execve` / `execveat` / `finit_module` / `init_module`
- 受保护进程退出时自动清理并上报

自保护通过模块引用计数实现（`rmmod` 返回 `EBUSY`），不挂钩 `delete_module`，
避免模块在自身探针回调中被卸载而产生 use-after-free。

拦截方式：入口处将参数改为非法值以阻止副作用，返回处把返回值改写为 `-EPERM`。
授权 PID（`hpycd` 自身）不受限制。

### 用户态

- 受保护进程 `exe` 路径 / SHA-256 基线校验
- `TracerPid`（被调试）
- `LD_PRELOAD` / `LD_AUDIT` 注入
- `maps` 中的 `memfd:`、`(deleted)` 可执行映射、`rwx` 映射
- 文件特征：hex / text / regex / sha256
- 实时文件监控：`watch_path` 下新建/写入完成的文件立即扫描（inotify）
- 逐文件威胁事件：命中时输出 `type=threat`（含路径 / 规则 / SHA-256 / 大小 / 是否隔离）
- 隔离区恢复前校验 SHA-256，发现被篡改则拒绝恢复
- 内核内存扫描：`access_process_vm` 搜索字节特征（命中地址回传）

---

## 8. 协议

### Generic Netlink

- family：`HPYC`，版本 1
- 多播组：`lace_events`
- 命令：`PING / VERSION / PROTECT_ADD / PROTECT_DEL / PROTECT_LIST /
  AUTHORIZE_ADD / AUTHORIZE_DEL / MEM_SCAN / EVENT_DRAIN / SET_MODE / GET_MODE`
- 属性：`PID / DATA / COUNT / MODE / LIST / REPLY`

事件结构体 `struct lace_event` 见 `include/hpyc_proto.h`。

### Unix Socket JSON 行协议

请求示例：

```json
{"cmd":"scan","path":"/tmp"}
{"cmd":"protect","target":"1234"}
{"cmd":"events","count":20}
{"cmd":"memscan","target":"1234","pattern":"4d5a9000"}
{"cmd":"quarantine","op":"list"}
{"cmd":"mode","mode":"enforce"}
```

响应统一为单行 JSON，带 `"ok":true|false`。

### C SDK

```c
#include <hpyc/hpyc_sdk.h>

hpyc_sdk *s = hpyc_sdk_open(LACE_SDK_DEFAULT_SOCKET);
char resp[4096];
hpyc_sdk_status(s, resp, sizeof(resp));
hpyc_sdk_protect(s, "1234", resp, sizeof(resp));
hpyc_sdk_close(s);
```

示例见 `sdk/example_client.c`。

---

## 9. 测试

```bash
make
bash ./tests/smoke.sh    # 非 root 也可运行（降级模式）
```

测试会生成 EICAR 样本并断言扫描结果 `"infected":1`，随后向实时监控目录写入样本，
断言产生 `"type":"threat"` 事件。

---

## 10. 安全与已知限制

1. **已验证平台**：Ubuntu 26.04 / 内核 `7.0.0-44-generic`（x86_64），已确认
   用户态与内核模块可构建、加载、运行；其它内核版本首次部署仍建议先
   `dmesg` 检查探针注册日志。
2. **探针依赖内核 ABI**：`__x64_sys_*` / `__arm64_sys_*` 的参数通过
   `struct pt_regs *` 间接传递，代码已按此处理；若内核改动包装函数签名需同步适配。
3. **未覆盖 32 位兼容调用**（x86_64 上的 `__ia32_sys_*`）。纯 32 位攻击者可绕过
   syscall 层拦截，但用户态巡检仍可发现部分行为。
4. **未使用 LSM**：拦截基于 kprobe，属于“尽力而为”，在极端时序下仍可能产生竞态。
5. **HTTP 上报仅支持明文 `http://`**，没有 TLS；生产环境请放在内网或加隧道。
6. **`access_process_vm` 扫描**有 256MB/次上限，且会短暂持有目标进程 mmap 锁。
7. **`pidfd_getfd` 为全局收紧**：只要存在受保护进程，非授权调用都会被拒绝。
8. 自保护通过模块引用计数阻止 `rmmod`，不防止其它 root 级对抗（如直接写内核内存）。
9. **实时监控受 inotify 资源限制**：受 `fs.inotify.max_user_watches` 与
   `watch_max_files` 约束；递归深度上限 16，超出后不再自动纳入新子目录。
10. **热加载边界**：`reload`/SIGHUP 会重载配置与规则并切换模式，但
    `watch_path`、`log_file`、`sdk_socket` 等监听/句柄类配置需重启进程生效；
    日志轮转只保留一份 `.1` 历史文件。

---

## 11. 许可

GPL-2.0（内核模块必须与内核许可兼容）。
