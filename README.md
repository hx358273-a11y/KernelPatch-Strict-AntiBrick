# KPM-AntiBrick-Guard

[English](README.md) | [繁體中文](README_ZH-TW.md) | [简体中文](README_ZH-CN.md)

A strict, root-only **KernelPatch Module (KPM)** that protects the boot chain,
low-level firmware, bootloader state, A/B slot metadata and TrustZone device
nodes of an Android device from writes initiated by root shell scripts.

It is built for **SukiSU Nova** and other KernelPatch/Magisk-style KPM hosts
that expose the KernelPatch KPM API, including the BTF KPM helpers.

* KPM name: `kpm_anti_brick_strict`
* Artifact: `kpm_anti_brick_strict.kpm`
* Target: ARM64, Linux 5.10 / 5.15 / 6.1 / 6.6 GKI
* Default mode: **ENFORCE** (only exact whitespace-separated `dryrun`/`observe` load words select DRYRUN)
* Author: zako
* License: GPL-2.0-only

Detailed design and function mapping: [docs/SPEC_ZH-TW.md](docs/SPEC_ZH-TW.md)

---

## Required host

Enforcement needs the BTF-based field lookup API exported by current
KernelPatch (`kp_btf_available`, `kp_btf_member_offset`) and the function
wrapper hook API (`hook_wrap` / `hook_unwrap`, with exported `hook_wrap` and
`hook_unwrap_remove`).  This is present in SukiSU Nova's bundled KernelPatch
0.14.0+ line.

The module hooks **inner kernel C functions** with `hook_wrap()`:
`do_filp_open`, `vfs_ioctl` (fallback `ksys_ioctl`), `kernel_restart`,
`vfs_write`, and `do_mknodat`.  It never hooks syscall-table entries or uses
`*_hook_syscalln`/`kpm_transit*`.  SukiSU Nova places Kprobes (BRK breakpoints)
at syscall handler entries; both inline and fp syscall-table hooks still enter
`kpm_transit4` on this host and crash.  Hooking the inner functions avoids
those entry breakpoints.

If the host lacks the BTF KPM symbols or `hook_wrap` symbols, the module fails
to load.  If BTF data is unavailable at runtime, it **forces DRYRUN**.  Target
inner-function symbols may be missing on some kernels; the module logs and
skips only that hook.  Always check the `loaded:` line.

Other KernelPatch hosts (for example APatch builds) work only when their
bundled KernelPatch exposes the same BTF KPM helpers and `hook_wrap` API.

The module was checked against the current source of both:

* `ShirkNeko/SukiSU_KernelPatch_patch` (used by SukiSU Nova)
* `bmax121/KernelPatch`

## What is protected

The complete partition list from the design checklist is built in:

* Boot / verification: `boot`, `init_boot`, `vendor_boot`,
  `vendor_kernel_boot`, `recovery`, `vbmeta`, `vbmeta_system`,
  `vbmeta_vendor`, `dtbo`, `pvmfw`
* Boot-control and persistent state: `misc`, `para`, `frp`, `config`,
  `persistent`, `persist`, `persistbak`, `metadata`, `devinfo`, `param`,
  `seccfg`, `secdata`, `ssd`, `ocdt`
* Qualcomm and MediaTek firmware, baseband and calibration partitions
* `super`
* GPT and whole disk nodes: `pgpt`, `sgpt`, `sda` ... `sdh`, `mmcblk0`,
  `mmcblk0boot0`, `mmcblk0boot1`
* Restricted character devices: `/dev/qseecom`, `/dev/smcinvoke`

Matching is by exact base name plus `_a` / `_b`, or by the real `dev_t` of the
opened inode.  Substring matching is not used, so `sda` never matches
`sda34` and `boot` never matches an unrelated file.

## Protection layers

1. **Write opens** of protected block devices are checked by hooking
   `do_filp_open`, which covers `openat`/`openat2` and kernel `filp_open`.
   The path is resolved through a kernel `O_PATH` open and the resulting
   inode's `dev_t` is compared against the runtime partition table, so
   symlinks, relative `openat` directory fds and re-created nodes do not
   bypass the check.
2. **Destructive block ioctls** (`BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`,
   `BLKPG`, `BLKRRPART`) are filtered by hooking `vfs_ioctl` (falling back to
   `ksys_ioctl`) and the same device identity check.
3. **Device node creation** is checked by hooking `do_mknodat` (skipped safely
   if that symbol is unavailable): only `init`, `ueventd` and `vold` may
   create block-device nodes.  Other processes may not create block devices
   or character devices that point at `qseecom`/`smcinvoke`; other
   character-device nodes are allowed.
4. **Abnormal reboot** into EDL / emergency / download modes is checked by
   hooking `kernel_restart`; any dangerous command string is blocked for every
   caller, including `init`.
5. **A/B slot metadata** in the `misc` bootloader control block is inspected
   by hooking `vfs_write` (covering `write`/`pwrite64`; `writev`/`pwritev`/`splice` are not covered).  Any write range overlapping `[2048,2080)` is checked, regardless of length.  A change of slot
   priority, or a change to a non-active slot, is blocked unless an OTA window
   is armed.  A normal `mark-boot-successful` update of the active slot is
   allowed when it comes from `post_ota.sh` or an armed OTA window.
6. **TrustZone access** to `/dev/qseecom` and `/dev/smcinvoke` is limited to
   the keymaster/keymint/gatekeeper/fingerprint/DRM HALs, trusted vendor
   TEE/QSEECom daemons (`qseecomd`, `teed`, `smcinvoke`), and
   `gatekeeperd`/`keystore`/`keystore2` if they open the node directly.

## Whitelist

The whitelist uses the executable's real path, UID and SELinux context:

* Core system processes: `init`, `ueventd`, `vold`, `update_engine`,
  `recovery`, `snapuserd`, `uncrypt`, fsck/mkfs tools, and `system_server`
  (by `app_process` path, including the ART APEX path, plus
  `u:r:system_server` context).
* Vendor boot control HAL (path under `/vendor/bin/hw/` +
  `u:r:hal_boot*` context).
* Crypto HALs needed by `/dev/qseecom` and `/dev/smcinvoke`.
* Trusted vendor TEE/QSEECom daemons (`qseecomd`, `teed`, `smcinvoke`) and
  gatekeeper/keystore daemons, only for the character devices.
* `ksud` and the manager's embedded native helper `.so` (the manager may
  rename `libksud.so`; any `.so` under the exact `/com.sukisu.nova-.../` or
  `/com.sukisu.nova.pr-.../` package `lib/` directory), for the boot-patch flow
  only. UID 0, `ksu` context, boot target, boot subcommand and manager ancestry
  are still required.
* Native baseband/storage daemons: `ccci_mdinit`, `rmt_storage`,
  `tftp_server`, `pd-mapper`, `nvram_daemon`, `gsm0710muxd` only when the real
  executable is exactly `/vendor/bin/<name>` or `/system/bin/<name>`, the
  process name matches, and it is not a shell/interpreter.  They may write only
  `nvram`, `nvdata`, `para` and `misc`.
* SG_IO/MMC passthrough: currently only `init`, `vold`, `update_engine`,
  `recovery` and `system_server` are allowed; other processes are logged in
  DRYRUN and blocked in ENFORCE. `/dev/sg*`, `/dev/bsg/*` and read-only
  whole-disk opens are included.
* Shells and script interpreters (`sh`, `ash`, `bash`, `mksh`, `toybox`,
  `busybox`, `python`, ...) are never whitelisted.  Direct third-party root
  apps and terminals are not whitelisted.

The exact allow masks are in `kp_rule_allows()` in
[kpm_anti_brick_strict.c](kpm_anti_brick_strict.c).

## SukiSU Nova boot-patch exception

The current SukiSU Nova source was inspected before designing this exception.
In that version:

* The manager starts the root command through its root shell and executes its
  bundled native helper (normally `libksud.so`, but renamed in some builds) or
  `/data/adb/ksud`.
* `ksud boot-patch` writes the selected `boot` / `init_boot` / `vendor_boot`
  partition **directly** from ksud.  It does not call `magiskboot` and does not
  spawn `dd`.  The older `magiskboot` + `dd` description in the original
  checklist does not match the current implementation.
* `ksud boot-patch -u` may additionally spawn
  `/data/adb/ksu/bin/bootctl set-active-boot-slot ...` for the OTA flow.

The module therefore allows only:

* a process whose real executable is `/data/adb/ksud`,
  `/data/adb/ksu/bin/ksud`, `/system/bin/ksud`, or any native helper `.so` under
  the exact `/com.sukisu.nova-.../lib/` or `/com.sukisu.nova.pr-.../lib/`
  directory;
* UID 0;
* target base name exactly `boot`, `init_boot` or `vendor_boot`;
* argv[1] exactly `boot-patch`, `boot-restore`, `boot-kernel` or `uninstall`;
* and either
  * an ancestor app process belonging to the SukiSU Nova manager
    (`/system/bin/app_process*` or `/apex/com.android.art*/bin/app_process*`,
    UID 1000 or an app UID (>=10000), process/argv[0] name
    `com.sukisu.nova`, `com.sukisu.nova.pr`, or a `:service` suffix).  That
    app process must itself be a child of the system zygote (`app_process`,
    PPid 1, `--zygote` cmdline; a root-launched `app_process` with a spoofed
    name does not count), or
  * an explicit `arm boot` time window is in effect.

A module script launched by ksud at boot has init/ksud ancestors, not the
manager app, so it cannot use this exception.  The exception is also rejected
when any ancestor command line references `/data/adb/modules`
(including `modules_update`), `/data/adb/post-fs-data.d` or
`/data/adb/service.d`, or when an ancestor is a `ksud module ...` process.
That blocks `customize.sh`, `post-fs-data.sh` and `service.sh` even if they
`exec` into ksud and inherit the manager's ancestry.  A user who runs the command
manually from a root shell can arm it first:

```sh
ksud kpm run kpm_anti_brick_strict "arm boot 300"
```

If the manager is repackaged under a different package name, or its root shell
has been orphaned (for example after the manager app was killed), the app
ancestor/package check will not match; use `arm boot` for that session.
A root process can still invoke ksud itself; that is a trusted-tool operation
limited to the boot chain, not a general partition-write bypass.

## OTA and slot switching

* The boot control HAL may open `misc` for write, but a slot-priority change
  is blocked unless an OTA window is armed by the user.
* `bootctl set-active-boot-slot` and `set-slot-as-unbootable` are allowed only
  inside an arm window or when their parent is a `ksud boot-patch -u` process.
* `bootctl mark-boot-successful` is allowed only when it is called by the
  SukiSU `post_ota.sh` script or inside an armed OTA window.  It only updates
  the active slot's success/tries fields, but restricting the caller prevents
  arbitrary module scripts from using it as a misc writer.
* `sgdisk` is allowed to write a protected whole disk only inside an OTA window.
* `update_engine` may additionally write firmware/GPT partitions only inside an
  armed OTA window.

Before a normal OTA, arm the window and start the update:

```sh
ksud kpm run kpm_anti_brick_strict "arm ota 3600"
```

The window is in-memory and is lost on reboot.  In SukiSU's normal ordering
the post-reboot `post_ota.sh` runs before the KPM is loaded, so its
`mark-boot-successful` call does not need the window; if the KPM is loaded
earlier, the `post_ota.sh` parent check still allows it.

## Load timing

SukiSU's current `on_post_fs_data()` order is: common
`/data/adb/post-fs-data.d/*` scripts, then the `post-fs-data` KPM stage, then
module `post-fs-data.sh` scripts.  The `service` KPM stage is loaded before
`service.d` and module `service.sh` scripts.

Use `--stage post-fs-data`.  Common `post-fs-data.d` scripts run **before** the
KPM is loaded and are outside its protection (SukiSU's own `post_ota.sh` is one
of them).  Install/enable this KPM before installing untrusted modules if you
also want `customize.sh` operations covered.

## Install

1. Download `kpm_anti_brick_strict.kpm` from the Actions artifact or Release.
2. Copy it to `/data/adb/kpm/` and install it with an explicit mode:

The module defaults to ENFORCE. Install with:

```sh
ksud kpm install /data/adb/kpm/kpm_anti_brick_strict.kpm \
  --stage post-fs-data --load
```

To start in DRYRUN mode, add the exact `dryrun` (or `observe`) load word:

```sh
ksud kpm install /data/adb/kpm/kpm_anti_brick_strict.kpm \
  --stage post-fs-data --args "dryrun" --load
```

To configure a load/control key, add `key=<secret>` to `--args`, for example
`--args "key=<secret>"` or `--args "key=<secret> dryrun"`. Include the same
`key=<secret>` token in protected control commands.

The module's load argument can be changed later with:

```sh
ksud kpm set kpm_anti_brick_strict --args "key=<secret>"
ksud kpm reload kpm_anti_brick_strict
```

`--args` replaces the entire argument string; include `key=<secret>` there if
protected commands are needed.

## Runtime commands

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

## Control key and v1.0.7 behavior

Protected commands are `enforce`, `observe`, `mode enforce`, `mode dryrun`,
`reload`, and `arm`/`ota`/`boot` on/off. Set the key only at load with
`--args "key=<secret>"`; no random key is generated. A control command's
`key=<secret>` token is verification, not a new key, for example
`ksud kpm run kpm_anti_brick_strict "enforce key=<secret>"` and
`ksud kpm run kpm_anti_brick_strict "ota off key=<secret>"`. The token is removed
before parsing, never logged, and the module keeps only an FNV-1a 64-bit hash in
kernel memory; neither the plaintext nor the hash is written to logs. `status`
and `logs` do not require a key. Mode-switch attempts (allowed or refused) are
audited in dmesg with result/reason/UID/PID/comm. The automatic safety fallback
to DRYRUN on incomplete readiness or a failed `do_filp_open` hook does not need a
key.

**Root boundary:** this is not a secret from another root process. SukiSU
persists the KPM load args on disk, other root processes can read manager files
and command lines, and a root process with KPM can inspect kernel memory. The key
only prevents ordinary `ksud kpm run`/UI calls that do not know it. A root-proof
secret is not possible in this host architecture without a hardware-backed
secret.

## SG_IO/MMC passthrough (DRYRUN first)

`SG_IO` (`0x2285`), `MMC_IOC_CMD` (`0xc048b300`) and `MMC_IOC_MULTI_CMD`
(`0xc008b301`) are checked on protected/whole-disk block devices, `/dev/sg*`,
and `/dev/bsg/*`, including read-only whole-disk opens. The current ENFORCE
allowlist is `init`, `vold`, `update_engine`, `recovery` and `system_server`;
everything else is `DRYRUN` in this version and can be blocked later. Use the
`action=IOCTL reason=passthrough-denied` logs to find vendor services (commonly
`storageproxyd`, `mmc`/mmc-utils or `smartctl`); they are not in the allowlist
until confirmed.

## SukiSU UI commands

The module declares `enforce`, `observe`, `logs` and `status` in the
`.kpm.commands` ELF section, so SukiSU shows them as buttons. `mode enforce`
and `mode dryrun` remain accepted aliases. The `enforce` and `observe` buttons
send no key and are therefore refused; use the raw argument editor or `ksud` with
`key=<secret>`. `logs` and `status` need no key. `status` lists every hook and
the overall protection state; `logs` returns the latest 15 compact
anti-brick events in the Output dialog; repeated ALLOW entries are merged into
`xN` counts, while BLOCK/DRYRUN entries are retained and are not evicted by
ALLOW floods.

`mode enforce` is refused while BTF/offset readiness is incomplete or the `do_filp_open` hook is missing. Other hook failures keep ENFORCE as DEGRADED and list the failed hooks in `status`/dmesg; missing readiness/map forces DRYRUN.

## Log collector

Install [kpm_antibrick_log.sh](kpm_antibrick_log.sh) as:

```sh
mkdir -p /data/adb/service.d
cp kpm_antibrick_log.sh /data/adb/service.d/kpm_antibrick_log.sh
chmod 755 /data/adb/service.d/kpm_antibrick_log.sh
```

It polls `dmesg` for `[KPM_ANTI_BRICK]`, converts the kernel epoch `time=`
field to local time, and appends to:

```
/data/adb/kpm_antibrick/antibrick.log
```

The log is rotated above 5 MiB, keeping three old files.  The collector
tracks the module's `load_nonce` so module reloads and reboots do not hide
records.  dmesg is a ring buffer; records emitted before the collector starts,
or lost during a panic, cannot be recovered.  Sequence gaps are written to the
log.

Kernel log line format:

```
[KPM_ANTI_BRICK] seq=N time=EPOCH action=... result=ALLOW|BLOCK|DRYRUN
reason=... target=... dev=MAJOR:MINOR path=... uid=... pid=... ppid=...
comm=... exe=... chain=... selinux=...
```

Unavailable fields are written as `unknown`. v1.0.5 builds the parent chain from `task_struct` (BTF `real_parent`, KernelPatch pid/comm/cred offsets) and reads cmdlines through `access_remote_vm`; the `/proc` status read remains only as a fallback and is logged via `proc ... failed` / `status` `procerr=<what> err=<errno>`. This avoids `/proc/<pid>/status` being a `.proc_read` file for which `kernel_read` returns `-EINVAL`.

## Build

A KernelPatch source tree is needed for headers:

```sh
git clone https://github.com/ShirkNeko/SukiSU_KernelPatch_patch KernelPatch
make TARGET_COMPILE=aarch64-linux-gnu- KP_DIR=KernelPatch
```

or with the ARM bare-metal toolchain:

```sh
make TARGET_COMPILE=aarch64-none-elf- KP_DIR=KernelPatch
```

The build produces `kpm_anti_brick_strict.kpm`.  The GitHub Actions workflow
builds against both the SukiSU KernelPatch patch and upstream KernelPatch.

## Verify before trusting

1. Back up `boot`, `init_boot`, `vbmeta`, `modemst1`, `modemst2`, `persist`.
2. For the first verification load with `--args "dryrun"` (observe mode); the default is ENFORCE. Check `status` and confirm the expected hooks in the
   `loaded:` line are 1 (the ioctl pair may show either `vfs_ioctl` or
   `ksys_ioctl`), with no `Unexpected kernel BRK exception` in dmesg.
3. Do not write any protected partition. Only perform a read-safe check (for
   example, open `boot` read-only must not block; an `O_RDWR` open without a
   write may be logged as DRYRUN).
4. Switch to `enforce` only after the map and readiness report is healthy.
5. Do not perform an actual OTA, boot patch or slot switch during this test;
   observe the normal boot/service ALLOW logs instead.

## Known limitations

See [docs/SPEC_ZH-TW.md](docs/SPEC_ZH-TW.md) for the full list.  Important
items:

* Hooks are at inner VFS functions, not syscall entry points: compat-specific
  paths may bypass; `open_by_handle_at`, `writev`/`pwritev`/`splice`/`sendfile`/`copy_file_range`, mmap, and
  mount/filesystem-level writes are not covered.  Some io_uring opcode paths
  may also bypass the inner hooks.
* The module uses `hook_wrap`.  If the host lacks the BTF or `hook_wrap`
  symbols, loading fails.  If a target symbol is missing or `hook_wrap` fails,
  that hook is skipped and the `loaded:` line shows it as 0; always check the
  hook flags before trusting `mode enforce`.
* The check and the original open are separate; a root process that races the
  path between them is outside the guarantee.
* The hooks are system-wide: every `do_filp_open` write open does an extra
  `O_PATH` resolution, every `vfs_write` has a fast 32-byte count check, and
  every `vfs_ioctl` is checked for destructive commands.  This adds overhead
  for open/write/ioctl-heavy workloads.
* SELinux context is best-effort (procfs / `security_getprocattr`); if it
  cannot be read, path/UID checks remain and the field is logged as `unknown`.
* Whole-disk and GPT writes are blocked by the device check, but vendor-specific
  UFS boot-LUN ioctl payloads are not decoded.  Slot changes through the boot
  control HAL are handled by the `misc` bootloader-control write guard.
* Any root process can unload or control the KPM through the host's KPM
  interface.  This module is a safety net for scripts, not a defense against a
  fully malicious root/kernel attacker.
* The device-specific `ls -l /dev/block/by-name/` output was not supplied with
  the original checklist.  The built-in list is the explicit list from that
  checklist.  If your device has additional high-risk partitions, add their
  exact names to `g_part_defs[]` and rebuild.

## Safety

Editing low-level partitions can permanently brick a device.  Keep verified backups.  The default is now ENFORCE. For the first boot load with `--args "dryrun"` (observe mode), verify the map and hook flags, then switch to ENFORCE with the verified key; never enforce on a device whose recovery path has not been tested.  zako is responsible for device-specific partition additions
and testing.

## License

GPL-2.0-only.  See [LICENSE](LICENSE).

## Changelog

### v1.0.7

* Build with `-mgeneral-regs-only`. After linking, disassemble the `.kpm` and fail the build if any `q`/`v`/`d`/`s` floating-point/SIMD register is present. This prevents the corrupted `va_list` copy (`vr_offs=-128`) that could panic in `vsnprintf`.

### v1.0.6

* Default load mode is ENFORCE; only exact whitespace-separated `dryrun`/`observe` load tokens select DRYRUN.
* Incomplete readiness/map still forces DRYRUN. A failed `do_filp_open` hook marks UNPROTECTED and forces DRYRUN; other hook failures keep ENFORCE as DEGRADED and are listed in `status`/dmesg.
* All mode-switch commands (including ENFORCE), all OTA/boot on/off windows and `reload` require the load-time `key=<secret>`; no key is generated and no key material is logged. `status`/`logs` need no key.
* Mode-switch attempts are audited in dmesg with result, reason, UID, PID and comm.
* `status` lists each hook installation state and the overall protection state.
