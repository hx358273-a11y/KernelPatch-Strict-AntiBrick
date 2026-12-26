# KPM-AntiBrick-Guard

[English](README.md) | [繁體中文](README_ZH-TW.md) | [简体中文](README_ZH-CN.md)

**KPM-AntiBrick-Guard** is a strict kernel-level anti-brick **KernelPatch Module (KPM)** designed for **SukiSU Nova** and **APatch**. It operates directly at the Linux kernel syscall and VFS layers to protect your device from malicious wipe scripts, unauthorized A/B slot switching, forced Bootloader (BL) relocking, and sudden EDL (9008) bricks.

---

## Key Protection Features

* **Strict Execution Chain Whitelist**:
  * Only allows essential native system daemons (`init`, `ueventd`, `vold`, `update_engine`, `recovery`, `snapuserd`), verified `UID 1000` system components, and the authentic `ksud` binary.
  * **Zero-Tolerance for Shell & Interpreters**: Blocks all shell scripts and interpreters (`sh`, `ash`, `bash`, `mksh`, `toybox`, `busybox`, `python`) from writing to critical partitions—even if triggered via module scripts (`customize.sh`, `post-fs-data.sh`, `service.sh`) or granted Root permissions.
* **Critical Partition & A/B Slot Lock**:
  * Protects boot and verification chains (`boot`, `init_boot`, `vendor_boot`, `recovery`, `vbmeta`, `dtbo`, `pvmfw`), baseband/firmware (`xbl`, `abl`, `tz`, `modem`, `modemst1/2`, `fsg`, `nvram`, `nvdata`, `proinfo`), dynamic partitions (`super`), and raw block devices (`sda`–`sdg`, `mmcblk0`) across both `_a` and `_b` slots.
  * Blocks unauthorized modifications to `misc` (BCB) and GPT partition attributes to prevent malicious A/B slot switching that triggers AVB Anti-Rollback bricks.
* **Anti-Bootloader (BL) Relock Defense**:
  * Locks write access to BL state partitions (`devinfo`, `param`, `seccfg`, `frp`, `config`, `persistent`, `misc`) and restricts unauthorized access to TrustZone interfaces (`/dev/qseecom`, `/dev/smcinvoke`), preventing scripts from relocking the Bootloader while rooted.
* **Anti-Bypass Hardening**:
  * Resolves real device numbers (`dev_t` / `inode->i_rdev`) and VFS paths (`d_path`) on both `openat` and `openat2` to defeat symlink (`ln -s`) tricks.
  * Blocks unauthorized device node creation (`mknodat`), raw block erase commands (`ioctl` `BLKDISCARD` / `BLKSECDISCARD` / `BLKZEROOUT`), and forced EDL reboots (`reboot("edl")`).

---

## Installation & Usage

1. Download the compiled `kpm_anti_brick_strict.kpm` from the **GitHub Actions** artifacts or **Releases** page.
2. Open **SukiSU Nova** (or APatch) and navigate to the **KPM** management tab.
3. **Recommended Testing Flow**:
   * First, use **Load (Temporary)** to load `kpm_anti_brick_strict.kpm` into the running kernel.
   * Verify stability and check `dmesg | grep KPM_ANTI_BRICK` to confirm interception logs work as expected.
   * Once verified, select **Install as Kernel Module** (dynamic loading via `ksud`) for persistent protection across reboots.

---

## Disclaimer

* Modifying kernel modules carries inherent risks. Always keep backups of your stock `boot`, `init_boot`, `vbmeta`, and baseband partitions (`modemst1`, `modemst2`, `persist`) before testing.
* This project is licensed under the **GNU General Public License v2.0 (GPL-2.0)**.
