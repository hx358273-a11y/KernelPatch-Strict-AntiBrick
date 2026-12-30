# KPM-AntiBrick-Guard

[English](README.md) | [繁体中文](README_ZH-TW.md) | [简体中文](README_ZH-CN.md)

一个严格、仅限 Root 使用的 **KernelPatch 模块（KPM）**，用来阻止 Root Shell
脚本写入 Android 设备的开机链、底层固件、Bootloader 状态、A/B 槽位中继数据与
TrustZone 设备节点。

专为 **SukiSU Nova** 与其他提供 KernelPatch KPM API（含 BTF KPM 辅助函数）的
KernelPatch／Magisk 类 KPM 宿主设计。

* 模块名称：`kpm_anti_brick_strict`
* 产物：`kpm_anti_brick_strict.kpm`
* 目标：ARM64、Linux 5.10／5.15／6.1／6.6 GKI
* 缺省模式：**ENFORCE**（只有以空白／Tab 分隔的完整 `dryrun`／`observe` 加载单词才会启动 DRYRUN）
* 作者：zako
* 授权：GPL-2.0-only

完整设计与函数对照： [docs/SPEC_ZH-TW.md](docs/SPEC_ZH-TW.md)

---

## 宿主需求

实际拦截需要目前 KernelPatch 提供的 BTF 字段查找 API
（`kp_btf_available`、`kp_btf_member_offset`）与函数包装 Hook API
（`hook_wrap`／`hook_unwrap`，实际导出 `hook_wrap`／`hook_unwrap_remove`）。
SukiSU Nova 内置的 KernelPatch 0.14.0+ 系列已具备。

本模块用 `hook_wrap()` 直接挂钩**内核内层 C 函数**：`do_filp_open`、
`vfs_ioctl`（找不到时退回 `ksys_ioctl`）、`kernel_restart`、`vfs_write`、
`do_mknodat`。它完全不挂 syscall table，也不使用 `*_hook_syscalln` 或
`kpm_transit*`。SukiSU Nova 会在 syscall handler 入口设置 Kprobe（BRK）；
inline 与 fp 的 syscall table hook 在这台宿主上都会走 `kpm_transit4` 而崩溃。
内层函数路径避开这些入口断点。

若宿主完全没有导出 BTF KPM 符号或 `hook_wrap` 符号，模块会加载失败；若是
运行期取不到 BTF 数据，模块会**强制 DRYRUN**。部分内核的内层函数符号可能
不存在；本模块会记录并只跳过该 hook，请检查 `loaded:` 行。

其他 KernelPatch 宿主（例如 APatch 组建）只有在内置的 KernelPatch 同样导出
BTF KPM 辅助函数与 `hook_wrap` API 时才能加载。

本模块已分别对以下两份原代码验证可编译：

* `ShirkNeko/SukiSU_KernelPatch_patch`（SukiSU Nova 使用）
* `bmax121/KernelPatch`

## 保护范围

规格书列出的分区已内置于模块：

* 开机与验证链：`boot`、`init_boot`、`vendor_boot`、
  `vendor_kernel_boot`、`recovery`、`vbmeta`、`vbmeta_system`、
  `vbmeta_vendor`、`dtbo`、`pvmfw`
* 启动控制与持久状态：`misc`、`para`、`frp`、`config`、
  `persistent`、`persist`、`persistbak`、`metadata`、`devinfo`、`param`、
  `seccfg`、`secdata`、`ssd`、`ocdt`
* 高通与联发科固件、基带与校准分区
* `super`
* GPT 与整颗磁盘节点：`pgpt`、`sgpt`、`sda` ... `sdh`、`mmcblk0`、
  `mmcblk0boot0`、`mmcblk0boot1`
* 受限字符设备：`/dev/qseecom`、`/dev/smcinvoke`

比对方式为精确的基底名称加上 `_a`／`_b`，或以实际打开 inode 的 `dev_t`
比对。**不使用子字符串比对**，因此 `sda` 不会误中 `sda34`，`boot` 也不会误中
无关文件。

## 防护层次

1. **写入打开**：以 `do_filp_open` hook 拦截受保护块设备的写入打开，涵盖
   `openat`／`openat2` 与内核 `filp_open`。路径会先通过内核 `O_PATH` 打开
   解析，再比对 inode 的 `dev_t` 与运行期分区表，因此符号链接、相对路径的
   `dfd`、重新创建的节点都无法绕过。
2. **破坏性区块 ioctl**：以 `vfs_ioctl` hook（找不到时退回 `ksys_ioctl`）
   过滤 `BLKDISCARD`、`BLKSECDISCARD`、`BLKZEROOUT`、`BLKPG`、`BLKRRPART`，
   使用同一套设备身分比对。
3. **设备节点创建**：以 `do_mknodat` hook 检查（符号不存在时安全跳过）；仅
   允许 `init`、`ueventd`、`vold` 创建块设备节点。其他行程不得创建块设备，
   也不得创建指向 `qseecom`／`smcinvoke` 的字符设备；其他字符设备允许。
4. **异常重开机**：以 `kernel_restart` hook 检查，任何带 edl／emergency／
   download 等危险参数的重启，对**所有调用者**（包含 `init`）一律阻挡。
5. **A/B 槽位中继数据**：以 `vfs_write` hook（涵盖 `write`／`pwrite64`；`writev`／`pwritev`／`splice` 未涵盖；写入范围与 [2048,2080) 重叠即检查）
   检查 `misc` 中的 bootloader control block。槽位优先权变更、或非目前槽位
   被修改，除非已打开 OTA 窗口，否则阻挡；来自 `post_ota.sh` 或 OTA 窗口的
   正常 `mark-boot-successful` 更新目前槽位成功旗标则允许。
6. **TrustZone 访问**：`/dev/qseecom` 与 `/dev/smcinvoke` 仅允许
   keymaster／keymint／gatekeeper／指纹／DRM HAL，受信任的厂商 TEE／QSEECom
   daemon（`qseecomd`、`teed`、`smcinvoke`），以及直接打开节点的
   `gatekeeperd`／`keystore`／`keystore2`。

## 白名单

白名单以运行档真实路径、UID 与 SELinux Context 判断：

* 内核系统行程：`init`、`ueventd`、`vold`、`update_engine`、
  `recovery`、`snapuserd`、`uncrypt`、fsck／mkfs 工具，以及
  `system_server`（以 `app_process` 路径（含 ART APEX 路径）加
  `u:r:system_server` context 判断）。
* 厂商 boot control HAL（`/vendor/bin/hw/` 路径加 `u:r:hal_boot*` context）。
* 需要 `/dev/qseecom`、`/dev/smcinvoke` 的加密 HAL。
* 受信任的厂商 TEE／QSEECom daemon（`qseecomd`、`teed`、`smcinvoke`）与
  gatekeeper／keystore daemon，但仅限字符设备。
* `ksud` 与管理器内嵌的原生 helper `.so`（管理器可能把 `libksud.so` 改名；
  只要是精确的 `/com.sukisu.nova-.../` 或 `/com.sukisu.nova.pr-.../` 套件
  `lib/` 目录下的 `.so` 即可），仅限 boot-patch 流程；仍要求 UID 0、
  `ksu` context、boot 目标、boot 子命令与 manager 祖先链。
* 原生基带／保存 daemon：`ccci_mdinit`、`rmt_storage`、`tftp_server`、
  `pd-mapper`、`nvram_daemon`、`gsm0710muxd`，仅在真实运行档精确为
  `/vendor/bin/<name>` 或 `/system/bin/<name>`、comm 同名且非 sh／toybox
  等解释器时放行；仅允许写入 `nvram`、`nvdata`、`para`、`misc`。
* SG_IO／MMC 直通：目前仅允许 `init`、`vold`、`update_engine`、`recovery`、
  `system_server`；其他行程在 DRYRUN 只记录，ENFORCE 才拦截。`/dev/sg*`、
  `/dev/bsg/*` 与唯读打开整颗磁盘都包含在内。
* Shell 与脚本解释器（`sh`、`ash`、`bash`、`mksh`、`toybox`、
  `busybox`、`python` ...）永不列入白名单。第三方 Root App 与终端机也不
  列入。

完整允许遮罩位于 [kpm_anti_brick_strict.c](kpm_anti_brick_strict.c) 的
`kp_rule_allows()`。

## SukiSU Nova boot-patch 例外

设计例外前已先查证 SukiSU Nova 原代码。目前版本的行为是：

* 管理器通过 Root Shell 运行内嵌原生 helper（通常是 `libksud.so`，部分建置会改名）
  或 `/data/adb/ksud`。
* `ksud boot-patch` 由 ksud **直接**写入所选的 `boot`／`init_boot`／
  `vendor_boot` 分区，没有调用 `magiskboot`，也没有另开 `dd`。原规格书中
  「调用 magiskboot 或 dd」的描述与目前实作不符。
* `ksud boot-patch -u` 另外可能启动
  `/data/adb/ksu/bin/bootctl set-active-boot-slot ...` 来处理 OTA。

因此模块只允许：

* 真实运行档为 `/data/adb/ksud`、`/data/adb/ksu/bin/ksud`、
  `/system/bin/ksud`，或精确的 `/com.sukisu.nova-.../lib/` 或
  `/com.sukisu.nova.pr-.../lib/` 目录下的任何原生 helper `.so`；
* UID 0；
* 目标基底名称精确为 `boot`、`init_boot`、`vendor_boot`；
* argv[1] 精确为 `boot-patch`、`boot-restore`、`boot-kernel` 或
  `uninstall`；
* 且父行程链中存在 SukiSU Nova 管理器 App 行程（`/system/bin/app_process*` 或
  `/apex/com.android.art*/bin/app_process*`、UID 1000 或 App UID（>=10000），
  行程名称／argv[0] 为 `com.sukisu.nova`、
  `com.sukisu.nova.pr` 或加上 `:service` 后缀）。该 App 行程本身必须是系统
  zygote 的子行程（`app_process`、PPid 1、cmdline 含 `--zygote`）；Root 自行
  启动并冒充名称的 `app_process` 不会放行。**或**已用 `arm boot` 打开时间窗口。

由 ksud 在开机时启动的模块脚本，其祖先是 init／ksud，不是管理器 App，因此
无法使用这个例外。若任何祖先的 cmdline 含 `/data/adb/modules`（含
`modules_update`）、`/data/adb/post-fs-data.d` 或 `/data/adb/service.d`，
或祖先是 `ksud module ...` 行程，也会拒绝管理器例外。这可挡下
`customize.sh`、`post-fs-data.sh`、`service.sh` 直接调用或 `exec` 成 ksud 的
情况。若用户从 Root Shell 手动运行，可先打开时间窗口：

```sh
ksud kpm run kpm_anti_brick_strict "arm boot 300"
```

若管理器被重新打包成其他套件名称，或 Root Shell 已成为孤儿（例如管理器
App 被终止），祖先链／套件检查就不会匹配；这种情况请使用 `arm boot`。

Root 行程仍可自行调用 ksud；这是受信任工具的操作，且被限制在开机链，不是
任意分区写入的绕过管道。

## OTA 与槽位切换

* Boot control HAL 可以打开 `misc` 写入，但槽位优先权变更必须先由用户打开
  OTA 窗口。
* `bootctl set-active-boot-slot` 与 `set-slot-as-unbootable` 仅允许在 OTA
  窗口内，或父行程是 `ksud boot-patch -u` 时运行。
* `bootctl mark-boot-successful` 仅允许由 SukiSU 的 `post_ota.sh` 脚本调用，
  或在 OTA 窗口内运行（只更新目前槽位的 success／tries 字段）。限制调用者
  可避免任意模块脚本把它当成 misc 写入工具。
* `sgdisk` 仅允许在 OTA 窗口内写入受保护的整颗磁盘。
* `update_engine` 仅在 OTA 窗口内额外允许写入固件／GPT 分区。

一般 OTA 前请先打开窗口：

```sh
ksud kpm run kpm_anti_brick_strict "arm ota 3600"
```

窗口存在于内存，重开机后消失。在 SukiSU 的一般顺序下，重开机后的
`post_ota.sh` 会在 KPM 加载前运行，所以它的 `mark-boot-successful` 不需要
窗口；若 KPM 提前加载，`post_ota.sh` 父行程检查仍会放行。

## 加载时序

SukiSU 目前 `on_post_fs_data()` 的顺序是：先运行一般
`/data/adb/post-fs-data.d/*` 脚本，再加载 `post-fs-data` 阶段 KPM，最后才
运行模块的 `post-fs-data.sh`。`service` 阶段 KPM 则在 `service.d` 与模块
`service.sh` 之前加载。

请使用 `--stage post-fs-data`。一般 `post-fs-data.d` 脚本在 KPM 加载**之前**
运行，不在本模块保护范围内（SukiSU 自己的 `post_ota.sh` 就是其中之一）。
若也要保护 `customize.sh` 的安装操作，请先安装并加载本 KPM，再安装其他模块。

## 安装

1. 从 Actions Artifact 或 Release 下载 `kpm_anti_brick_strict.kpm`。
2. 拷贝到 `/data/adb/kpm/`，并以明确模式安装：

本模块缺省为 ENFORCE。安装：

```sh
ksud kpm install /data/adb/kpm/kpm_anti_brick_strict.kpm \
  --stage post-fs-data --load
```

若要启动为 DRYRUN，请加入完整单词 `dryrun`（或 `observe`）：

```sh
ksud kpm install /data/adb/kpm/kpm_anti_brick_strict.kpm \
  --stage post-fs-data --args "dryrun" --load
```

若要设置加载／控制密钥，请在 `--args` 加入 `key=<secret>`，例如
`--args "key=<secret>"` 或 `--args "key=<secret> dryrun"`；受保护的控制
指令也要带相同的 `key=<secret>`。

之后可用下列指令修改加载参数：

```sh
ksud kpm set kpm_anti_brick_strict --args "key=<secret>"
ksud kpm reload kpm_anti_brick_strict
```

`--args` 会替换整串参数；若要使用受保护指令，请把 `key=<secret>` 也写进去。

## 运行期指令

```sh
ksud kpm run kpm_anti_brick_strict "help"
ksud kpm run kpm_anti_brick_strict "status"
ksud kpm run kpm_anti_brick_strict "enforce key=<secret>"
ksud kpm run kpm_anti_brick_strict "observe key=<secret>"
ksud kpm run kpm_anti_brick_strict "logs"
ksud kpm run kpm_anti_brick_strict "mode enforce key=<secret>"
ksud kpm run kpm_anti_brick_strict "mode dryrun key=<secret>"
ksud kpm run kpm_anti_brick_strict "reload key=<secret>"
ksud kpm run kpm_anti_brick_strict "arm ota 600 key=<secret>"
ksud kpm run kpm_anti_brick_strict "ota on 600 key=<secret>"
ksud kpm run kpm_anti_brick_strict "ota off key=<secret>"
ksud kpm run kpm_anti_brick_strict "arm boot 300 key=<secret>"
ksud kpm run kpm_anti_brick_strict "boot on 300 key=<secret>"
ksud kpm run kpm_anti_brick_strict "boot off key=<secret>"
```

## 控制密钥与 v1.0.7 行为

受保护的指令为 `enforce`、`observe`、`mode enforce`、`mode dryrun`、`reload`，
以及 `arm`／`ota`／`boot` 的打开与关闭。密钥只在加载时以
`--args "key=<secret>"` 设置，不随机生成；控制指令的 `key=<secret>` 只是
验证，不是重新设置，例如
`ksud kpm run kpm_anti_brick_strict "enforce key=<secret>"` 与
`ksud kpm run kpm_anti_brick_strict "ota off key=<secret>"`。这个 token 会在
解析前移除、绝不写入日志，模块只在内核内存保留 FNV-1a 64-bit hash；明文
与哈希值都不会出现在日志。`logs` 与 `status` 不需要密钥。每次模式切换尝试
（成功或被拒）都会在 dmesg 记录 result／reason／UID／PID／comm；完整性
不足或 `do_filp_open` 失败时的自动退回 DRYRUN 不需要密钥。

**Root 边界：** 这不是对其他 Root 行程的秘密。SukiSU 会把 KPM 加载参数写在
磁盘上，其他 Root 行程可读管理器文件与行程命令行，Root 也可通过 KPM 读取
内核内存。这个密钥只能挡住不知道它的一般 `ksud kpm run`／UI 调用；没有
硬件/TEE 支持，无法在这个宿主架构做出「Root 也读不到」的密钥。

## SG_IO/MMC 直通（先 DRYRUN）

`SG_IO`（`0x2285`）、`MMC_IOC_CMD`（`0xc048b300`）与
`MMC_IOC_MULTI_CMD`（`0xc008b301`）会在受保护／整颗磁盘、`/dev/sg*`、
`/dev/bsg/*`（包含唯读打开整颗磁盘）上检查。目前 ENFORCE 白名单为
`init`、`vold`、`update_engine`、`recovery`、`system_server`；其他行程在本次
版本只会得到 DRYRUN，之后才可改为拦截。请用
`action=IOCTL reason=passthrough-denied` 日志找出厂商服务（常见如
`storageproxyd`、`mmc`/mmc-utils、`smartctl`）；未确认前不列入白名单。

## SukiSU UI 指令

模块在 `.kpm.commands` ELF section 声明 `enforce`、`observe`、`logs`、`status`，
SukiSU 接口会显示为按钮；`mode enforce`／`mode dryrun` 仍可使用。`enforce`
与 `observe` 按钮不会带密钥，会被拒绝；请用原始参数编辑器或 `ksud` 加上
`key=<secret>`。`logs`、`status` 不需要密钥。`status` 会列出每个 Hook 的
安装状态与整体保护状态；`logs` 会在 Output
弹窗回传最近 15 笔精简事件；重复的 ALLOW 会合并为 `xN` 计数，BLOCK／DRYRUN
另外保存，不会被 ALLOW 洪水挤出。

BTF／offset／map 不完整或 `do_filp_open` hook 失败时，`mode enforce` 会被拒绝；其他 Hook 失败时维持 ENFORCE，但标示 DEGRADED 并列出失败项目。

## 日志收集脚本

将 [kpm_antibrick_log.sh](kpm_antibrick_log.sh) 安装到：

```sh
mkdir -p /data/adb/service.d
cp kpm_antibrick_log.sh /data/adb/service.d/kpm_antibrick_log.sh
chmod 755 /data/adb/service.d/kpm_antibrick_log.sh
```

脚本会轮询 `dmesg` 中的 `[KPM_ANTI_BRICK]`，把内核的 epoch `time=` 换算为
本地时间，写入：

```
/data/adb/kpm_antibrick/antibrick.log
```

日志超过 5 MiB 会轮替，保留三份旧档。脚本会追踪模块的 `load_nonce`，避免
模块重新加载或重开机后漏记。`dmesg` 是环形缓冲区；收集器启动前的纪录、
或恐慌时遗失的纪录无法补回。串行跳号时会写入提示。

内核日志格式：

```
[KPM_ANTI_BRICK] seq=N time=EPOCH action=... result=ALLOW|BLOCK|DRYRUN
reason=... target=... dev=MAJOR:MINOR path=... uid=... pid=... ppid=...
comm=... exe=... chain=... selinux=...
```

取不到的字段会写成 `unknown`。v1.0.5 改用 `task_struct` 创建父行程链（BTF `real_parent`、KernelPatch 的 pid／comm／cred 偏移），并用 `access_remote_vm` 读取 cmdline；`/proc` status 只保留为 fallback，失败会记录 `proc ... failed`，最后一次错误显示于 `status` 的 `procerr=<what> err=<errno>`。这避开 `/proc/<pid>/status` 是 `.proc_read` 文件、`kernel_read` 会回 `EINVAL` 的问题。

## 建置

需要 KernelPatch 原代码提供标头档：

```sh
git clone https://github.com/ShirkNeko/SukiSU_KernelPatch_patch KernelPatch
make TARGET_COMPILE=aarch64-linux-gnu- KP_DIR=KernelPatch
```

或使用 ARM 裸机工具链：

```sh
make TARGET_COMPILE=aarch64-none-elf- KP_DIR=KernelPatch
```

产物为 `kpm_anti_brick_strict.kpm`。GitHub Actions 会分别对 SukiSU 的
KernelPatch patch 与上游 KernelPatch 建置。

## 信任前请先验证

1. 备份 `boot`、`init_boot`、`vbmeta`、`modemst1`、`modemst2`、`persist`。
2. 第一次验证请以 `--args "dryrun"`（observe 模式）加载；缺省是 ENFORCE。检查 `status`，并确认 load 行的所需 hooks 为 1
   （ioctl 的 `vfs_ioctl`／`ksys_ioctl` 其中一个为 1），dmesg 没有
   `Unexpected kernel BRK exception`。
3. 不要写入任何受保护分区；只做读取安全的检查（例如唯读打开 `boot` 不应被
   挡；以 `O_RDWR` 打开但不写入，可被记录为 DRYRUN）。
4. 确认 partition map 与 readiness 都正常后，再切换为 `enforce`。
5. 用 `arm boot` 测试管理器的直接安装流程，并在打开 `ota` 窗口后测试 OTA。

## 已知限制

完整清单见 [docs/SPEC_ZH-TW.md](docs/SPEC_ZH-TW.md)。重要项目：

* Hook 位于内层 VFS 函数而非 syscall 入口：compat 路径可能绕过；
  `open_by_handle_at`、`writev`／`pwritev`／`splice`／`sendfile`／`copy_file_range`、mmap、挂载后文件系统层写入未涵盖，
  部分 io_uring opcode 路径也可能绕过内层 hook。
* 本模块使用 `hook_wrap`。宿主缺少 BTF 或 `hook_wrap` 符号时会加载失败；
  若目标符号不存在或 `hook_wrap` 失败，该 hook 会被跳过，`loaded:` 行显示 0。
  切换 `mode enforce` 前请先确认 hook 旗标。
* 检查与原始 open 是两个阶段；能在那之间竞速替换路径的 Root 行程，不在
  保证范围内。
* Hook 是全系统的：每次 `do_filp_open` 写入打开会多做一次 `O_PATH` 解析，
  每次 `vfs_write` 只在写入范围与 [2048,2080) 重叠时做 misc 检查，每次 `vfs_ioctl` 会检查破坏性
  指令。对大量打开／写入／ioctl 的工作负载会增加开销。
* SELinux context 为尽力而为（procfs／`security_getprocattr`）；读不到时多数
  行程仍会用路径／UID 判断，并把字段记录为 `unknown`。`system_server` 因为
  运行档与其他 App 共用，必须取得已知 context。
* 整颗磁盘与 GPT 写入由设备比对阻挡，但未解析厂商特定的 UFS boot LUN
  ioctl 内容。Boot control HAL 的槽位切换由 `misc` bootloader-control 写入
  检查处理。
* 任何 Root 行程都能通过宿主的 KPM 接口卸载或控制本模块。本模块是针对
  脚本的安全网，不是防御完全恶意的 Root／内核攻击者。
* 原规格书没有粘贴设备实际的 `ls -l /dev/block/by-name/` 输出。内置清单
  是规格书明确列出的分区。若设备还有其他高风险分区，请把精确名称加入
  `g_part_defs[]` 后重新建置。

## 安全提醒

修改底层分区可能让设备永久变砖。请保留可验证的备份。本次版本缺省为 ENFORCE。第一次开机请以 `--args "dryrun"`（observe）加载，确认 partition map 与 hook 旗标后，再用已验证的密钥切换到 ENFORCE；不要在尚未测试救援路径的设备上 enforce。设备特定分区的增补与测试请由 zako 负责。

## 授权

GPL-2.0-only。请见 [LICENSE](LICENSE)。

## 更新日志

### v1.0.7

* 编译加上 `-mgeneral-regs-only`；链接后反汇编 `.kpm`，若出现任何 `q`／`v`／`d`／`s` 浮点／SIMD 寄存器就让编译失败，避免 `va_list` 副本损坏（`vr_offs=-128`）造成 `vsnprintf` 当机。

### v1.0.6

* 缺省加载模式改为 ENFORCE；只有以空白／Tab 分隔的完整 `dryrun`／`observe` 加载单词才会选择 DRYRUN。
* 完整性／分区表不足仍会自动退回 DRYRUN。`do_filp_open` hook 失败时标示 UNPROTECTED 并退回 DRYRUN；其他 Hook 失败时维持 ENFORCE、标示 DEGRADED，并在 `status`／dmesg 列出失败项目。
* 所有模式切换指令（含 ENFORCE）、所有 OTA／boot 开关与 `reload` 都需要加载时设置的 `key=<secret>`；不随机生成密钥，也不记录明文或哈希值。`status`／`logs` 不需要密钥。
* 每次模式切换尝试都会在 dmesg 记录结果、原因、UID、PID、comm。
* `status` 列出每个 Hook 的安装状态与整体保护状态。
