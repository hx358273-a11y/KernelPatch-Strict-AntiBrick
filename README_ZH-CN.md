# KPM-AntiBrick-Guard（内核级防格机模块）

[English](README.md) | [繁體中文](README_ZH-TW.md) | [简体中文](README_ZH-CN.md)

**KPM-AntiBrick-Guard** 是一款专为 **SukiSU Nova** 与 **APatch** 设计的严格内核级防格机 **KernelPatch 模块（KPM）**。本模块直接运行于 Linux 内核系统调用（Syscall）与虚拟文件系统（VFS）层级，全方位防御恶意格机脚本、随意切换 A/B 槽位、强行回锁 Bootloader（BL）以及恶意触发 9008（EDL）变砖。

---

## 核心防护机制

* **严格白名单与执行链隔离**：
  * 仅放行核心底层系统进程（`init`、`ueventd`、`vold`、`update_engine`、`recovery`、`snapuserd`）、经过验证的 `UID 1000` 系统原生组件，以及 `ksud` 主程序本体。
  * **一刀切封杀 Shell 与脚本解释器**：严格禁止所有解释器（`sh`、`ash`、`bash`、`mksh`、`toybox`、`busybox`、`python` 等）写入高危分区——即使该 `.sh` 脚本是通过刷入模块（`customize.sh`、`post-fs-data.sh`、`service.sh`）拉起，或已取得第三方 Root 授权，一律在内核层直接拦截。
* **全分区与 A/B 槽位切换保护**：
  * 涵盖引导与验证链（`boot`、`init_boot`、`vendor_boot`、`recovery`、`vbmeta`、`dtbo`、`pvmfw`）、底层固件与基带（`xbl`、`abl`、`tz`、`modem`、`modemst1/2`、`fsg`、`nvram`、`nvdata`、`proinfo`）、动态分区（`super`）与整颗字库（`sda`–`sdg`、`mmcblk0`），自动完整覆盖 `_a` 与 `_b` 双槽位。
  * 封锁对 `misc`（BCB 控制块）与 GPT 分区表属性的非授权写入，防止恶意脚本随意切换活跃槽位（Active Slot）而触发 AVB 防回滚变砖。
* **防恶意「纯 Shell 回锁 Bootloader（BL）」**：
  * 锁死存储 BL 解锁状态的专属分区（`devinfo`、`param`、`seccfg`、`frp`、`config`、`persistent`、`misc`）写入权限，并限制非白名单进程访问 TrustZone 接口（`/dev/qseecom`、`/dev/smcinvoke`），杜绝在 Root 状态下被强行回锁 BL 导致无法开机且无法进 Fastboot 救砖的风险。
* **底层绕过手段防御**：
  * 同时挂钩 `openat` 与 `openat2`，在文件打开后直接比对目标设备号（`dev_t` / `inode->i_rdev`）与真实 VFS 路径（`d_path`），彻底防范软链接（`ln -s`）绕过。
  * 拦截非授权创建块设备节点（`mknodat`）、底层物理擦除指令（`ioctl` `BLKDISCARD` / `BLKSECDISCARD` / `BLKZEROOUT`），以及带入 `"edl"` 等异常参数的强制重启（`reboot`）。

---

## 安装与使用建议

1. 前往本仓库的 **GitHub Actions** 编译产物（Artifacts）或 **Releases** 页面下载编译好的 `kpm_anti_brick_strict.kpm`。
2. 打开 **SukiSU Nova**（或 APatch），进入 **KPM** 管理页面。
3. **建议安全测试流程**：
   * 先选择 **临时加载（跟随内核）** 加载 `kpm_anti_brick_strict.kpm`。
   * 通过 `dmesg | grep KPM_ANTI_BRICK` 确认内核日志与拦截功能运行正常且无异常。
   * 确认稳定后，再选择 **安装为内核模块**（通过 `ksud` 动态加载），即可实现开机自动防护。

---

## 注意事项与授权

* 内核层操作具备一定风险，测试前请务必备份原厂 `boot`、`init_boot`、`vbmeta` 以及基带相关分区（`modemst1`、`modemst2`、`persist`）。
* 本项目采用 **GNU General Public License v2.0 (GPL-2.0)** 开源授权。
