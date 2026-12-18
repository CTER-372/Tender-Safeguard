# Tender Safeguard

基于 Linux 主线 **7.4-rc6** 的 x86_64 最小发行版，包含命令行与轻量 X11/Openbox 桌面，不运行 systemd，不启动网络服务，也不使用持久化根分区。

集成 [CTER-372/Linux-panic-config](https://github.com/CTER-372/Linux-panic-config) 的 **linux-panic 2.0.0**（GPL-2.0-only，固定提交 `c62644f67e92f87613961fa93fcc3aa6efe472e2`）。正常内核启动后自动通过 kexec 预载崩溃内核；发生 panic 时，崩溃内核使用独立 initramfs 显示并保持蓝屏。`patches/linux-panic-crash-init.patch` 修复了上游标题居中时空格填充的越界读取。

同时集成 [CTER-372/HPYC](https://github.com/CTER-372/HPYC) 的非虚拟化能力（上游提交 `37cb3b6d484e9409a9b0d01eb8488899fc9c0d76`）：内建 syscall/进程与内存访问传感器、Generic Netlink 控制面、文件/内存扫描、完整性巡检、隔离、事件日志、`hpycctl` 和 C SDK。**HV/EPT/VMX 虚拟化部分未构建、未接入 ISO、未启动**（`hpyc/hv` 仅作为上游源码快照保留）。

> **授权备注**：linux-panic 2.0.0 已获得完整授权，可以完整版本内置载入本发行版。

## 构建

需要 GCC、GNU Make、bc、bison、flex、libelf、OpenSSL 开发头文件、cpio、GRUB、xorriso、mtools、dosfstools、sbsigntool、Python 3 和 curl。在 Debian/Ubuntu 上可安装：

```sh
apt-get update
apt-get install -y build-essential bc bison flex libelf-dev libssl-dev \
  cpio gzip bzip2 xz-utils patch grub-pc-bin grub-common xorriso curl \
  ca-certificates mtools dosfstools sbsigntool python3
make
```

xterm 构建所需的 X11/utempter 开发包由构建脚本自动安装。桌面依赖闭包固定在 `config/desktop-packages.txt`；需要从 `config/desktop-roots.txt` 重新解析时使用 `DESKTOP_REFRESH=1 make`，刷新后应重新完整构建和测试。

源码缓存和中间构建目录默认位于 `/tmp/tender-safeguard-cache` 与 `/tmp/tender-safeguard-build`。上游源码及 shim/GRUB 引导包固定版本并校验 SHA-256；桌面 deb 依赖固定为 `config/desktop-packages.txt` 中的版本，并由 APT 仓库签名验证。

CTER PKI 公钥证书不随仓库分发。构建前把整套证书放进 `certs/`，或用 `CERT_SRC=/path/to/certs make` 指定目录；`scripts/load-certs.sh` 会校验整条链：

- 根 CA 自签、中间 CA 由根签发、每张叶子由中间 CA 签发；
- 按叶子 EKU 生成域映射 `/etc/tender-safeguard/pki/domains.tsv`（userspace、kernel-module、privileged-domain、restricted-domain、system-extension、virtualization）；
- 生成内核 `CONFIG_SYSTEM_TRUSTED_KEYS` 信任包、IMA `x509_ima.der`，以及供固件登记的 `dist/CTER-db.pem`。

证书只用于信任根和权限域识别，**不作为可执行白名单**。构建不要求私钥：`certs/` 中缺少对应 `.key` 时签名环节自动跳过，产物为未签名镜像（仅能在关闭 Secure Boot 时启动），`make test-high-security` 也会跳过。用 `CERT_SRC=/path/to/certs make` 可替换整套 PKI。

构建产物位于 `dist/`：

- `bzImage`：主线 Linux 内核，kexec、pstore、VGA、simpledrm、VMware 虚拟设备和串口支持均内置；
- `initramfs.img`：BusyBox、kexec-tools、X11/Openbox、xterm、VMware Tools、vmwgfx 模块与自动启动 `/init`；
- `crash-initramfs.img`：上游 `crash_init.c` 静态编译的蓝屏环境；
- `tender-safeguard-x86_64.iso`：BIOS 与 UEFI 可启动 ISO，UEFI 引导链使用 Microsoft 签名 shim 和 CTER 签名 GRUB；
- `CTER-db.pem`：当前 PKI 的根 CA，用于把 CTER 信任根登记到固件 db；
- `kernel.config` 与 `SHA256SUMS`：实际内核配置和产物校验值。

`initramfs.img`（约 115 MB）和 `tender-safeguard-x86_64.iso`（约 139 MB）超过 GitHub 单文件 100 MB 限制，因此不纳入 Git；它们由 `make` 在本地生成，需要分发时作为 Release 附件上传。其余产物仍随仓库跟踪。

## 启动

直接用 QEMU 加载内核：

```sh
make run
```

或验证 ISO 启动：

```sh
make run-iso
```

默认分配 1536 MiB 内存，其中启动参数 `crashkernel=512M` 为崩溃内核预留 512 MiB。可通过 `MEMORY=2G CPUS=2 make run` 调整。`make run` 默认使用 `desktop=0` 进入文本控制台；ISO 首项在 VMware 中自动启动桌面，其他环境可用 `desktop=1` 强制启用。所有修改仅保存在内存中。QEMU 串口模式下可按 `Ctrl-a` 后按 `x` 退出。

```sh
linux-panic status
tender-root        # 打开临时完整 root 会话，exit 返回
tender-root -c 'hpycctl scan /tmp'  # 执行一次提权命令并转发输出/状态码
tender-desktop-toggle               # 在文本控制台启动桌面
```

桌面提供 Openbox 右键菜单、tint2 任务栏、xterm 和电源操作；选择“文本控制台”会关闭 Xorg 及桌面客户端。VMware 客户机启动 `VGAuthService`、`vmtoolsd`、vmblock FUSE 与桌面 `vmware-user`，用于分辨率自适应、剪贴板、拖放和主机集成；这些功能仍需在真实 VMware 主机上验证。

`READY=yes` 表示 kexec、崩溃内存、崩溃 initramfs 和预载状态均正常。

### 程序与驱动签名策略

CTER 证书保留在内核信任根中，用于标识和验证本项目的引导链、内核模块及用户态程序，但**不是用户态运行白名单**：

- 默认启动为 `ima_appraise=log`，不加载要求 `imasig` 的 IMA 评估规则；未签名及第三方用户程序仍可在用户态运行。
- 高安全模式的签名清单覆盖可执行文件和 ELF 共享库，避免动态链接程序因 `MMAP_CHECK` 缺少库签名而无法启动。
- 内核模块强制签名：`CONFIG_MODULE_SIG_FORCE` 开启，未签名、签名无效和签名被剥离的 `.ko` 一律拒绝加载；镜像自带的模块由内核构建时生成的密钥签名并受信任。
- 可加载模块的 CTER 权限域在加载时一次性判定：`scripts/gen-module-domains.py` 按模块签名证书的 EKU 生成 `/etc/tender-safeguard/module-domains.tsv`（以未签名镜像的 SHA-256 为键），内核据此把模块固定为伪 Ring 1 或伪 Ring 2；表中无匹配、验签失败或未签名一律落入受限域。判定结果写入内核日志，并通过只读的 `/proc/cter_module_domains` 导出。
- 规范表 2 的 21 项能力构成只读域矩阵（`/proc/cter_capabilities`）。受限域已在受保护入口执行准入检查：当前在 kprobes 注册入口强制第 12 项，越权返回 `EPERM`、记录模块标识、签名标签、能力编号与调用栈；同一模块 5 秒内累计 3 次越权即记录审计并自动卸载。其余受保护入口随后续工作项逐项接入同一判定。
- 未签名的内核镜像同样不被接受：UEFI 只引导 CTER 签名的引导链，`kexec_file_load` 也要求签名校验通过。
- UEFI Secure Boot 验证 CTER 引导链，但不会仅因 Secure Boot 把普通用户程序限制为 CTER 签名。
- 只有独立的 **High security** 启动项同时传入 `ima_appraise=enforce tender_ima=enforce desktop=0`，才加载原有的 BPRM/MMAP 签名评估规则。需要更严格的内核锁定时，也可由管理员显式启用相应 lockdown 策略。

### HPYC 使用

`hpycd` 在 IMA 策略处理后以完整 root 启动，其内核传感器直接内建，自身不需要执行 `modprobe`/`insmod`。

受限会话可直接查询：

```sh
hpycctl status
hpycctl ping
hpycctl version
hpycctl events 20
hpycctl quarantine list
```

扫描、保护进程、内存搜索、模式切换、规则重载以及隔离恢复/删除属于管理操作，需先进入完整 root：

```sh
tender-root
hpycctl scan /tmp
hpycctl protect /usr/sbin/hpycd
hpycctl mode enforce
hpycctl reload
exit
```

HTTP 上报默认关闭，系统也不启动网络服务。事件和隔离文件位于 `/run/hpyc`（内存 tmpfs），重启后清空；只读配置与规则位于 `/etc/hpyc/`。C SDK 静态库、头文件和示例分别安装在 `/usr/lib/libhpyc_sdk.a`、`/usr/include/hpyc/` 与 `/usr/bin/hpyc-sdk-example`。HPYC 的 `hv*` 命令和 VMX/EPT 模块不属于本发行版。

## 内核优化

配置以 `x86_64_defconfig` 为基线，由 `config/kernel.fragment` 覆盖，全部关键项在 `scripts/build.sh` 中做构建期断言——kconfig 静默丢弃任何一项都会直接构建失败。

**性能**

| 项目 | 取值 | 说明 |
| --- | --- | --- |
| 编译优化 | `CC_OPTIMIZE_FOR_PERFORMANCE` | 由 `-Os` 改为 `-O2`，优先热路径执行效率 |
| 抢占模型 | `PREEMPT` + `PREEMPT_DYNAMIC` | 桌面交互延迟优先；需要省电时可用 `preempt=voluntary` 启动 |
| 调频默认 | `CPU_FREQ_DEFAULT_GOV_SCHEDUTIL` | 原基线是 `userspace`，本发行版没有用户态调速进程，会导致 CPU 固定在某个频率 |
| 时钟 | `HZ_1000` + `NO_HZ_IDLE` | 空闲时停滴答省电，负载下保持响应 |
| 大页 | `TRANSPARENT_HUGEPAGE` + `MADVISE` | 仅对显式 `madvise()` 的应用启用，避免小内存机器被撑大 |

**内存**

| 项目 | 取值 | 说明 |
| --- | --- | --- |
| 压缩交换缓存 | `ZSWAP` + `ZSWAP_DEFAULT_ON` + lz4 | 换出的页先在内存里压缩，减少低内存机器的磁盘往返 |
| 分配器调试 | `SLUB_DEBUG` 关闭 | 去掉每次分配的调试校验与 `STACKDEPOT` 追踪开销 |
| 跟踪设施 | `FTRACE`、`UPROBES`、`FPROBE` 关闭；`KPROBES` 仅供 HPYC 内建传感器使用 | 保留 HPYC 必需的 syscall 探针，不开放其他跟踪设施；可加载模块保留，但强制签名校验 |

**移除的个人电脑不需要的功能**：`NET_9P`/`9P_FS`（虚拟机共享目录）、`NETCONSOLE`（服务器远程内核日志）。

**默认开启的安全选项**：`SECURITY_DMESG_RESTRICT`（隐藏内核指针）、`SECURITY_YAMA`（限制跨进程 ptrace）、`IO_STRICT_DEVMEM`（关闭 `/dev/mem` 的 ioport 后门，与上文 Ring 0 边界一致）。

实测对比（同一 QEMU 配置，1536 MiB 内存，含 512 MiB crashkernel 预留）：

| 指标 | 优化前 | 优化后 | 说明 |
| --- | --- | --- | --- |
| `bzImage` | 12.77 MB | 13.07 MB | `-O2` 使 text 增长约 1.7 MB |
| 内核初始化到 `/init` | 4.03 s | 2.25 s | 内核时间戳，去掉跟踪设施收益明显 |
| 启动到可用提示符 | 6.8 s | 4.3 s | 墙钟时间，多次采样一致 |
| `Slab` | 7.8 MiB | 6.7 MiB | 主要用于内核对象缓存 |
| 内核可用内存（dmesg） | 965.5 MiB | 966.4 MiB | 静态占用，text 增大被 rodata/data 缩减抵消 |

`MemFree` 在同一镜像多次运行间的波动约 15 MB，大于本次改动带来的差异，因此不作为优化结论；上表的 `Slab`、内核时间戳与 dmesg 内存行都是低噪声指标。

## 权限模型

交互会话虽然是 `uid 0`，但不持有任何 capability：

- `tender-restricted-shell` 会清空 ambient、inheritable、permitted、effective，并清空 **bounding set**、锁定 `SECBIT_NOROOT`。仅清空 capability 集不够——实验表明 uid 0 在 `execve(2)` 时会按 bounding set 重新获得全部能力，因此必须同时清空 bounding set。
- 结果是 `mount`、`kexec`、`reboot`/`poweroff`、`insmod`、`/dev/mem`、`ptrace`、改时间、BPF 等所有 Ring 0 入口在该进程树中返回 `EPERM`，且无法通过 setuid 程序恢复。
- 受限 root 没有 `CAP_DAC_OVERRIDE`，因此系统目录在构建时统一去掉写权限（`/`、`/etc`、`/boot`、`/usr` 等为只读），只有 `/tmp`、`/run`、`/dev`、`/root`、`/home` 可写。否则 `sed -i`、`mv`、`rename(2)` 只要目录可写就能替换只读文件。
- `/tmp/.X11-unix`、`/tmp/VMwareDnD`、`/run/lock` 和 `/run/user/0` 由 `/init` 在丢弃能力前创建；桌面启动时拒绝符号链接、非目录或非 root 所有的运行路径。提权会话锁同样由 `/init` 预建为 root-only，`tender-privd` 拒绝非普通文件、非 root 属主或符号链接锁。构建还会移除发行版程序的 setuid/setgid 位，避免额外的身份切换入口。
- 启动时的 `linux-panic load` 在丢弃能力之前完成，所以崩溃内核预载不受影响；之后 `linux-panic load/unload` 与 `poweroff` 需要先 `tender-root`。

完整 root 令牌由开机时以完整能力启动的常驻进程 `tender-privd` 保留（它不执行用户输入），只在下列条件全部满足时临时交出：

1. 请求方通过 `/run/tender-root.sock` 连接，`SO_PEERCRED` 给出的 uid 列在 `/etc/tender-safeguard/admins` 中（默认仅 `root`，只读 `0444`）；其他账户可以发起请求，但一律被拒绝；
2. 校验通过后，`tender-privd` 启动**一个**全能力 `sh`：无参数时为交互式 root 会话，`-c COMMAND` 时只执行指定命令；除 `SO_PEERCRED` 外，还通过 pidfd 核对 real/effective/saved/fs UID，setuid 程序造成的混合身份不能获得提权；
3. 交互会话执行 `exit` 或一次性命令结束后，权限移交结束，`tender-root` 转发子进程退出状态。一次性命令的 stdin 与 stdout/stderr 分别传递：输出可连接终端、管道或普通文件，TTY stdin 会被保留，只有非终端 stdin 使用 `/dev/null`。

`guest`（uid 1000）不在名单中，任何提升请求都会被拒绝。授予与拒绝都会写入 `/dev/kmsg`，并实时出现在控制台上；由于默认开启 `SECURITY_DMESG_RESTRICT`，完整历史需要在 `tender-root` 会话内查看：

```sh
tender-root          # 进入 full-root 会话后执行：
dmesg | grep tender-root
```

管理员名单在构建时写入且运行时只读，增删管理员需修改 `scripts/build.sh` 中 `/etc/tender-safeguard/admins` 的内容后重新构建。权限相关代码位于 `src/tender-restricted-shell.c`、`src/tender-privd.c` 与 `src/tender-root.c`。

## 自动验证

安装 `qemu-system-x86` 后运行：

```sh
make test
```

测试会启动 QEMU，依次验证：主线版本与 `READY=yes`、vmwgfx 的 CTER 权限域判定、受限域的能力矩阵、受限测试模块连续 3 次越权后被拒绝并自动卸载、受限会话 `CapEff` 为空、管理名单不可被改写、`mount`/`kexec` 被拒绝、管理员可提升为全能力会话、`guest` 被拒绝、退出后权限回落、默认策略允许未签名脚本和 ELF，最后在完整 root 会话内触发 SysRq panic 并检查崩溃内核蓝屏。日志和截图保存为 `dist/qemu-boot.log` 与 `dist/panic-screen.png`。

```sh
make test-modules        # 额外验证剥离签名并改名的第三方 .ko 被拒绝加载
make test-high-security  # 验证显式高安全模式仍拒绝未签名程序
make test-desktop        # 验证 Xorg/Openbox/xterm、HPYC 提权扫描和退出清理
make test-uefi           # 验证 Secure Boot 正负路径及默认非白名单策略
```

`make test-desktop` 会重新打包仅用于自动化的临时测试 initramfs，以提供诊断串口 shell；该镜像不会写入 `dist/initramfs.img`。测试日志与桌面截图保存在 `dist/`。

注意：测试会故意使虚拟机崩溃，但不会影响宿主机。实体机启动前应确认固件 framebuffer、显卡和 crashkernel 内存布局兼容，并先保留可恢复介质。真实 VMware 的剪贴板、拖放、共享文件夹、分辨率自适应和宿主机电源操作仍需在 VMware 主机上验证。
