# Tender Safeguard

基于 Linux 主线 **7.4-rc6** 的 x86_64 最小发行版：内核 + 静态 BusyBox 命令行用户空间 + 完整 X11 桌面会话（Xorg + openbox + xterm），不包含 systemd，不启动网络服务，也不使用持久化根分区。

集成 [CTER-372/Linux-panic-config](https://github.com/CTER-372/Linux-panic-config) 的 **linux-panic 2.0.0**（GPL-2.0-only，固定提交 `c62644f67e92f87613961fa93fcc3aa6efe472e2`）。正常内核启动后自动通过 kexec 预载崩溃内核；发生 panic 时，崩溃内核使用独立 initramfs 显示蓝屏并停机。`patches/linux-panic-crash-init.patch` 修复了上游标题居中时空格填充的越界读取。

同时集成 [CTER-372/HPYC](https://github.com/CTER-372/HPYC)（上游提交 `37cb3b6d484e9409a9b0d01eb8488899fc9c0d76`），**全量集成**：内建 syscall/进程与内存访问传感器、Generic Netlink 控制面、文件/内存扫描、完整性巡检、隔离、事件日志、`hpycctl` 和 C SDK，以及宿主微虚拟化层（probe + VMX root + EPT W^X）。HV 与内核合成为单一复合对象 `hpyc_hv`，**默认接管**：模块初始化即对所有在线 CPU 执行 VMXON + VMLAUNCH，内核代码/rodata 由 EPT 映射为 W^X；非 VMX 硬件在 CPUID 门处优雅回退普通启动。传入内核命令行 `hpyc_hv.allow_takeover=0` 可禁用接管。

**信任链**：内建 CTER-PKI（`CONFIG_CTER_PKI_LOADER`），root CA 与内核模块签名、用户态程序签名证书锚点随内核嵌入并在启动时校验。内核映像由 CTER root 密钥做 Authenticode 签名（Secure Boot 可验证），用户态程序由 CTER 用户态签名密钥签发，签名以 PKCS#7（CMS）modsig 形式追加在文件尾部，IMA（`ima_appraise=enforce`）在 exec/mmap 时强制校验——`patches/ima-bprm-mmap-modsig.patch` 让 `BPRM_CHECK`/`MMAP_CHECK` 钩子读取文件全文以定位并验证追加签名。`CONFIG_MODULES` 关闭，全部驱动内建，不存在可加载模块面。

> **授权备注**：linux-panic 2.0.0 已获得完整授权，可以完整版本内置载入本发行版。

## 构建

需要 GCC、GNU Make、bc、bison、flex、libelf、OpenSSL 开发头文件、cpio、GRUB PC、xorriso 和 curl。在 Debian/Ubuntu 上可安装：

```sh
apt-get update
apt-get install -y build-essential bc bison flex libelf-dev libssl-dev \
  cpio gzip bzip2 xz-utils patch grub-pc-bin grub-common xorriso curl ca-certificates
make
```

源码缓存和中间构建目录默认位于 `/tmp/tender-safeguard-cache` 与 `/tmp/tender-safeguard-build`。内核与 BusyBox 源码固定版本并校验 SHA-256；X11 桌面闭包（`xserver-xorg-core`、`xterm`、`openbox`、字体等）通过宿主 apt 拉取、`dpkg -x` 解开后并入 rootfs，`--no-install-recommends` 保证闭包只含硬依赖，解出的树缓存在 `WORK_DIR` 供重建复用（未固定版本）。

构建产物位于 `dist/`：

- `bzImage`：主线 Linux 内核，kexec、pstore、VGA、simpledrm 和串口支持均内置；
- `initramfs.img`：静态 BusyBox、kexec-tools 与自动预载 `/init`；
- `crash-initramfs.img`：上游 `crash_init.c` 静态编译的蓝屏环境；
- `tender-safeguard-x86_64.iso`：BIOS 可启动 ISO；
- `kernel.config` 与 `SHA256SUMS`：实际内核配置和产物校验值。

## 启动

直接用 QEMU 加载内核：

```sh
make run
```

或验证 ISO 启动：

```sh
make run-iso
```

默认分配 2048 MiB 内存，其中启动参数 `crashkernel=512M` 为崩溃内核预留 512 MiB。可通过 `MEMORY=2G CPUS=2 make run` 调整。启动后为受限 root 命令行，无密码，所有修改仅保存在内存中。QEMU 串口模式下可按 `Ctrl-a` 后按 `x` 退出。

```sh
linux-panic status
tender-root        # 打开临时完整 root 会话，exit 返回
tender-desktop     # 在 VGA 控制台（vt1）启动 X11 桌面会话
cat /proc/hpyc_hv_vmm   # state: armed（默认已接管）/ idle（allow_takeover=0 或非 VMX）
```

`READY=yes` 表示 kexec、崩溃内存、崩溃 initramfs 和预载状态均正常。`hpyc_hv_vmm` 的 `state: armed` 表示微虚拟化层已接管（默认行为），`idle` 表示按 `allow_takeover=0` 关闭或硬件无 VT-x。

### HPYC 使用

`hpycd` 在 IMA 策略加载后以完整 root 启动，内核传感器直接内建，不需要也不能执行 `modprobe`/`insmod`。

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

HTTP 上报默认关闭，系统也不启动网络服务。事件和隔离文件位于 `/run/hpyc`（内存 tmpfs），重启后清空；只读配置与规则位于 `/etc/hpyc/`。C SDK 静态库、头文件和示例分别安装在 `/usr/lib/libhpyc_sdk.a`、`/usr/include/hpyc/` 与 `/usr/bin/hpyc-sdk-example`。

### X11 桌面（tender-desktop）

`tender-desktop` 通过与 `tender-root` 相同的提权路径，由 `tender-privd` 在 **VGA 控制台 vt1** 上启动完整 X11 会话：`startx` 拉起 `Xorg :0`（modesetting 驱动，virtio-gpu 或任意 KMS 设备）＋ `openbox` 窗口管理器 ＋ `xterm` 终端。会话以监督进程保留的完整能力运行——Xorg 需要 DRM master 与输入设备访问权——而串口/文本控制台仍显示受限 shell，不受桌面会话影响：

```sh
tender-desktop      # 桌面就绪后，xterm 即桌面内的终端
```

- 同一时刻只有一个完整权限会话（root shell 或桌面）可运行，两者经 `/run/tender-root.lock` 互斥；
- 桌面会话结束时（关闭最后一个 xterm，或 X server 退出）自动归还控制台并回到受限 shell，`tender-desktop` 以会话退出码返回；
- Xorg 日志写入 `/tmp/Xorg.0.log`（rootfs 只读，`/var/log` 不可写）；所有桌面二进制与共享库在构建时以 appended modsig 形式签入文件本身（随 cpio initramfs 原样保留），`ima_appraise=enforce` 下无需额外步骤；
- 键盘/鼠标经 PS/2（i8042/atkbd）或 virtio 输入设备提供，Xorg 的 evdev 驱动直接从 `/dev/input/event*` 枚举，不依赖 udev 守护进程；
- QEMU 测试/运行使用 `-vga virtio`，让 Xorg 的 modesetting 驱动获得 DRM 设备（内核已内建 `DRM_VIRTIO_GPU` + KMS）。

### 微虚拟化层（HPYC HV）

`hpyc_hv` 随内核内建并**默认接管**：启动即所有在线 CPU 进入 VMX root，内核代码/rodata 经 EPT 映射为 W^X，任何写操作触发 VM-exit 被拦截并计数，自检页写入亦被拦截。

```sh
cat /proc/hpyc_hv_vmm         # state: armed（已接管）/ idle（未接管）
cat /proc/hpyc_hv             # 硬件能力探测结果
echo selftest > /proc/hpyc_hv_vmm_ctl   # EPT 自检：guest 页写应被拦截
```

- 内核命令行 `hpyc_hv.allow_takeover=0` 关闭接管（`state: idle`），其余硬件参数不变；
- 已接管状态下向 `/proc/hpyc_hv_vmm_ctl` 写 `off` 返回 `EBUSY`，退出接管只能重启（真实硬件或 KVM 嵌套虚拟化）；
- 接管依赖真实 VT-x/EPT：实体机与 KVM 嵌套虚拟化下正常 `armed`；无 VMX 的模拟环境在 CPUID 门返回 `EOPNOTSUPP` 并回退普通启动，不触发 #GP。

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
| 跟踪设施 | `FTRACE`、`UPROBES`、`FPROBE` 关闭；`KPROBES` 仅供 HPYC 内建传感器使用 | 保留 HPYC 必需的 syscall 探针，不开放其他跟踪设施；`CONFIG_MODULES` 仍关闭 |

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
- 启动时的 `linux-panic load` 在丢弃能力之前完成，所以崩溃内核预载不受影响；之后 `linux-panic load/unload` 与 `poweroff` 需要先 `tender-root`。

完整 root 令牌由开机时以完整能力启动的常驻进程 `tender-privd` 保留（它不执行用户输入），只在下列条件全部满足时临时交出：

1. 请求方通过 `/run/tender-root.sock` 连接，`SO_PEERCRED` 给出的 uid 列在 `/etc/tender-safeguard/admins` 中（默认仅 `root`，只读 `0444`）；其他账户可以发起请求，但一律被拒绝；
2. 校验通过后，`tender-privd` 在控制台前台启动**一个**全能力 `sh`，提示符为 `full-root# `；
3. 该会话执行 `exit` 后自动结束，控制台回到受限 shell，`tender-root` 以同样的状态码返回；
4. 请求类型 `'D'`（`tender-desktop`）则改在 VGA 控制台启动完整 X11 桌面会话（Xorg + openbox + xterm），结束后以会话退出码返回；root shell 与桌面共享同一互斥锁。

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

测试会启动 QEMU，依次验证：主线版本与 `READY=yes`、受限会话 `CapEff` 为空、管理名单不可被改写、`mount`/`kexec` 被拒绝、管理员可提升为全能力会话、`guest` 被拒绝、退出后权限回落、`tender-desktop` 在 VGA 控制台拉起 Xorg + openbox、桌面终端经串口回报 `DESKTOP_OK`、关闭会话回到受限 shell，最后在完整 root 会话内触发 SysRq panic 并检查崩溃内核蓝屏。日志与截图保存为 `dist/qemu-boot.log`、`dist/panic-screen.png` 与 `dist/desktop-screen.png`。

注意：测试会故意使虚拟机崩溃，但不会影响宿主机。实体机启动前应确认固件 framebuffer、显卡和 crashkernel 内存布局兼容，并先保留可恢复介质。
