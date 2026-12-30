# KPM-AntiBrick-Guard 開發規格與實作對照

本文件對應原始需求清單《KPM_AntiBrick_Claude_Checklis.txt》，用來說明
`kpm_anti_brick_strict.c` 的實際設計、系統呼叫 Hook、完整分區清單、白名單
流程、SukiSU Nova 相容性處理、日誌格式、建置方式，以及規格項目與函式的
對照。未實作或只能部分實作的項目會明確標示。

* 模組：`kpm_anti_brick_strict`
* 作者：zako
* 原始碼：`kpm_anti_brick_strict.c`
* 建置：`Makefile`、`kpm_anti_brick_strict.lds`
* CI：`.github/workflows/build.yml`
* 使用者空間收集器：`kpm_antibrick_log.sh`
* 目標：ARM64 Linux 5.10／5.15／6.1／6.6 GKI
* 宿主：SukiSU Nova（KernelPatch KPM 介面）
* 相容性建置：SukiSU 的 `SukiSU_KernelPatch_patch` 與上游
  `bmax121/KernelPatch`

---

## 0. 重要前提

1. 本模組預設為 **ENFORCE**。只有載入參數中以空白／Tab 分隔的完整
   `dryrun` 或 `observe` 單詞才會啟動 DRYRUN。分區表、BTF 偏移或初始化不完整
   時仍自動退回 DRYRUN；`do_filp_open` hook 失敗時標示 UNPROTECTED 並退回
   DRYRUN，其他 Hook 失敗維持 ENFORCE、標示 DEGRADED。
2. 模組需要 KernelPatch 匯出的 BTF KPM API：
   `kp_btf_available()`、`kp_btf_member_offset()`。若宿主沒有這兩個符號，
   模組會在 KPM 載入階段因 unknown symbol 而失敗。SukiSU Nova 目前內建的
   KernelPatch 0.14.0+ 系列已有。
3. 本模組不直接解引用 `task_struct`、`file`、`inode` 的私有欄位。current 的
   pid／comm 使用 KernelPatch 匯出的 `task_struct_offset`；`file`／`inode`
   與裝置檢查所需的偏移由執行期 BTF 取得。取不到時不猜測、不硬編，而是停止
   攔截並維持 DRYRUN。
4. 所有使用者指標都以 `_copy_from_user`／`copy_from_user` 讀取，不直接
   Dereference；使用者空間輸出用 `compat_copy_to_user()`。
5. 本模組使用 KernelPatch 的 `hook_wrap()` 掛鉤**核心內層 C 函數**：
   `do_filp_open`、`vfs_ioctl`（退回 `ksys_ioctl`）、`kernel_restart`、
   `vfs_write`、`do_mknodat`。它不使用 syscall table、`*_hook_syscalln` 或
   `kpm_transit*`。SukiSU Nova 會在 syscall handler 入口設置 Kprobe（BRK）；
   inline 與 fp 的 syscall table hook 在這台宿主上都會走 `kpm_transit4` 而
   崩潰；內層函式路徑避開這些入口斷點。

---

## 1. 已查證的 SukiSU Nova 行為

查證版本：

* `SukiSU-Ultra/SukiSU-Ultra`（SukiSU Nova）：commit
  `4d2be92086794b33afad813e7e032dab99a97623`（2026-12-19）
* `ShirkNeko/SukiSU_KernelPatch_patch`：commit
  `1c5b608916357ac86a94cc736e235db1fac4a29d`（2026-10-28）
* `bmax121/KernelPatch`：commit
  `b9ce5cb9375f84da0150f2ff5bc4781d5f46a783`（2026-12-19）

查證結果：

### 1.1 ksud 與管理器的實際路徑

* 常駐 daemon：`/data/adb/ksud`（`defs.rs::DAEMON_PATH`）。
* 符號連結：`/data/adb/ksu/bin/ksud`（`DAEMON_LINK_PATH`）。
* 管理器原始碼用 `applicationInfo.nativeLibraryDir/libksud.so`；實際
  建置可能把這個 native helper 隨機改名（例如 `libzjdnywqki.so`）。因此
  `kp_is_ksud_path()` 同時接受：
  * `/data/adb/ksud`
  * `/data/adb/ksu/bin/ksud`
  * `/system/bin/ksud`
  * `/data/app/` 開頭、位於精確的 `/com.sukisu.nova-.../lib/` 或
    `/com.sukisu.nova.pr-.../lib/` 套件目錄下的任何 `.so`
    （`kp_path_has_manager_pkg()`）；仍要求 UID 0、`ksu` context、boot
    目標、boot 子命令與 manager 祖先鏈。若管理器被重新打包成其他套件名稱，
    請改用 `/data/adb/ksud` 或先 `arm boot`。

### 1.2 boot-patch 的實際寫入方式

目前 SukiSU Nova 的 `boot_patch.rs` 會：

* 由 `ksud` 自己開啟選定的 `/dev/block/by-name/boot*`、
  `init_boot*` 或 `vendor_boot*`，直接 `O_RDWR` 寫入；
* **沒有**呼叫 `magiskboot`，也**沒有**另外啟動 `dd`；
* 管理器透過 Root Shell 執行原生 helper（通常是 `libksud.so`，部分建置會
  改名）的 `boot-patch ...` 或 `boot-kernel flash-current ...`。

所以原規格書中「ksud 呼叫內建 magiskboot 或 dd（toybox）寫入分區」的描述
與目前版本不符。本模組因此不需要放行 `dd` 或任何 Shell；只需要辨識 ksud
本體、子命令、目標分區與父行程鏈。

**系統呼叫入口 Kprobe**：SukiSU Nova 會在 `openat`／`ioctl`／`write` 等
4 參數 syscall handler 入口設置 Kprobe（BRK 斷點）。inline 與 fp 的
syscall table hook 都會進入 `kpm_transit4`，並在該宿主上造成
`Unexpected kernel BRK exception at EL1`。本模組因此完全不掛 syscall
table，改用 `hook_wrap()` 直接掛鉤 `do_filp_open`、`vfs_ioctl`／
`ksys_ioctl`、`kernel_restart`、`vfs_write`、`do_mknodat` 等內層 C 函數。

### 1.3 KPM 載入時序（重要）

查證 `userspace/ksud/src/init_event.rs::on_post_fs_data()` 的實際順序：

1. 執行一般 `/data/adb/post-fs-data.d/*` 腳本（`exec_common_scripts("post-fs-data.d")`）。
2. `kpm::booted_load()` 載入 `post-fs-data` 階段的 KPM。
3. 執行 metamodule／模組自己的 `post-fs-data.sh`（`exec_stage_script("post-fs-data")`）。

`on_services()` 的順序是：

1. `kpm::boot_load_stage(Service)` 載入 `service` 階段的 KPM。
2. 執行一般 `service.d` 與模組 `service.sh`。

因此：

* 以 `post-fs-data` 階段載入的本模組，會在模組 `post-fs-data.sh` 之前生效，
  也會在 `service.sh` 之前生效。
* 一般 `/data/adb/post-fs-data.d/*` 腳本會在 KPM 載入**之前**執行，這段時間
  不在本模組保護範圍內。SukiSU 的 `post_ota.sh` 就放在這個目錄，因此它的
  `mark-boot-successful` 通常在 KPM 載入前完成；本模組的 `post_ota.sh` 父行程
  檢查是為 KPM 已提前載入的情況（例如內嵌宿主）准备的。
* `customize.sh` 是安裝模組時在目前系統執行；要保護它，請先安裝並載入本
  KPM，再安裝其他模組。
* 惡意模組若在本次開機把腳本寫入一般 `post-fs-data.d`，下一次開機時該腳本
  會在 KPM 載入前執行；這是本模組無法覆蓋的時序窗口。

### 1.4 OTA 與 bootctl

* `ksud boot-patch -u` 在寫入 boot 後會呼叫
  `post_ota()`，直接啟動 `/data/adb/ksu/bin/bootctl`
  `set-active-boot-slot ...`（SukiSU 把命令含空格放在單一 argv 中，因此本
  模組用前綴比對，不用完全相等）。
* `post_ota()` 另外會寫出
  `/data/adb/post-fs-data.d/post_ota.sh`，下一次開機執行
  `/data/adb/ksu/bin/bootctl mark-boot-successful`。
* 因此本模組：
  * 允許 `bootctl mark-boot-successful`，但 open 階段要求父行程是
    `post_ota.sh` 或 OTA 視窗已開啟（只更新目前槽位的成功／嘗試次數）；
  * 只允許在 OTA 視窗內、或父行程是 `ksud boot-patch -u` 時執行
    `set-active-boot-slot`／`set-slot-as-unbootable`。

---

## 2. 核心內層函式 Hook 清單

本模組以 `hook_wrap()` 掛鉤內層 C 函數，**不使用 syscall table**、任何
`*_hook_syscalln` 或 `kpm_transit*`。

| 內層函式 | 回呼函式 | 用途 |
|---|---|---|
| `do_filp_open` | `before_do_filp_open()` | 讀取 `struct filename.name` 與 `struct open_flags.open_flag`，涵蓋 `openat`／`openat2` 與核心 `filp_open`；阻擋未授權的受保護分區寫入開啟與 qseecom 存取 |
| `vfs_ioctl`（找不到時退回 `ksys_ioctl`） | `before_vfs_ioctl()`／`before_ksys_ioctl()` | 阻擋受保護分區上的 `BLKDISCARD`、`BLKSECDISCARD`、`BLKZEROOUT`、`BLKPG`、`BLKRRPART`；並檢查 `SG_IO`／`MMC_IOC_CMD`／`MMC_IOC_MULTI_CMD`（DRYRUN 先記錄） |
| `kernel_restart` | `before_kernel_restart()` | 阻擋帶 `edl`／`emergency`／`sahara`／`9008`／`download` 參數的重啟 |
| `vfs_write` | `before_vfs_write()` | 檢查 `misc` bootloader_control 的槽位中繼資料寫入（涵蓋 `write`／`pwrite64`；任何與 [2048,2080) 重疊的寫入，`writev`／`pwritev`／`splice` 未涵蓋） |
| `do_mknodat` | `before_do_mknodat()` | 非白名單行程不得建立塊裝置；字元裝置僅阻擋指向 `qseecom`／`smcinvoke` 者（符號缺失時安全跳過） |

實作細節：

* `do_filp_open` 的 `filename` 是 `struct filename *`；本模組以 BTF 取得
  `filename.name` 偏移讀出 kernel 路徑，並以 BTF 取得
  `open_flags.open_flag` 偏移讀出 flags。兩者取不到時 BTF 檢查失敗並強制
  DRYRUN。
* 路徑會先透過 `filp_open(abs_path, O_PATH | O_CLOEXEC, 0)` 取得實際 inode，
  再讀取 `inode->i_mode` 與 `inode->i_rdev`，與執行期分區表 `g_parts[]` 比對。
  這個內部 O_PATH 開啟會被同一個 `do_filp_open` hook 認出 `O_PATH` 並直接
  跳過，避免遞迴。
* 相對路徑會先轉成
  `/proc/thread-self/cwd/<path>` 或
  `/proc/thread-self/fd/<dfd>/<path>`，確保 `dfd` 與核心解析一致。
* 空路徑、超過 512 位元組的路徑、讀取失敗的路徑不會被當成完整路徑。
  寫入開啟若路徑被截斷，會在 ENFORCE 模式保守地阻擋（DRYRUN 只記錄），
  避免用填充字元讓相對路徑繞過檢查；唯讀開啟則忽略該事件。
* `open_flags.open_flag` 讀不到時以保守的 `O_RDWR` 處理；`O_PATH` 完全跳過
  檢查（O_PATH 不會寫入）。
* Hook 以 `hook_wrap()` 安裝，於 `anti_brick_exit()` 以 `hook_unwrap()`
  （實際呼叫 `hook_unwrap_remove()`）解除。`do_mknodat`、`vfs_write`、
  `vfs_ioctl`/`ksys_ioctl`、`kernel_restart` 或 `do_filp_open` 任一符號不存在
  時會記錄並只跳過該 hook；`loaded:` 行的 `hooks(...)` 會顯示實際狀態。

未涵蓋的相關路徑列於第 11 節。

---

## 3. 危險分區與裝置清單

分區表定義於 `g_part_defs[]`。比對前會移除結尾的 `_a`／`_b`，但**只做精確
名稱比對**。建置執行期表時，`kp_build_part_map()` 會嘗試：

* `/dev/block/by-name/<name>`
* `/dev/block/by-name/<name>_a`
* `/dev/block/by-name/<name>_b`
* `/dev/block/bootdevice/by-name/<name>` 與上述 `_a`／`_b`
* 整顆磁碟另外嘗試 `/dev/block/<name>` 與 `/dev/<name>`

### 3.1 分類與名稱

* `CAT_BOOT`：`boot`、`init_boot`、`vendor_boot`、
  `vendor_kernel_boot`、`recovery`、`vbmeta`、`vbmeta_system`、
  `vbmeta_vendor`、`dtbo`、`pvmfw`
* `CAT_MISC`：`misc`、`para`、`frp`、`config`、`persistent`、
  `persist`、`persistbak`、`devinfo`、`param`、`seccfg`、`secdata`、
  `ssd`、`ocdt`
* `CAT_METADATA`：`metadata`
* `CAT_FW`：`xbl`、`xbl_config`、`xbl_ramdump`、`abl`、`tz`、`hyp`、
  `devcfg`、`aop`、`aop_config`、`keymaster`、`cmnlib`、`cmnlib64`、
  `qupfw`、`uefi`、`uefisecapp`、`imagefv`、`shrm`、`cpucp`、
  `featenabler`、`multiimgoem`、`multiimgqti`、`storsec`、`limits`、
  `dsp`、`bluetooth`、`preloader`、`lk`、`tee`、`tee1`、`tee2`、`gz`、
  `scp`、`sspm`、`spmfw`、`md1img`、`dpm`、`mcupm`、`pi_img`、
  `efuse`、`sec1`、`otp`、`modem`、`modemst1`、`modemst2`、`fsg`、
  `fsc`、`nvram`、`nvdata`、`nvcfg`、`protect1`、`protect2`、`proinfo`
* `CAT_SUPER`：`super`
* `CAT_DISK`：`pgpt`、`sgpt`、`sda`、`sdb`、`sdc`、`sdd`、`sde`、
  `sdf`、`sdg`、`sdh`、`mmcblk0`、`mmcblk0boot0`、`mmcblk0boot1`
* `CAT_CHAR`：`qseecom`、`smcinvoke`（以 `/dev/<name>` 的 inode `dev_t`
  與文字路徑雙重辨識）

### 3.2 為什麼不會誤中

* `kp_lookup_name_ex()` 先切出最後一段檔名，移除 `_a`／`_b`，再查
  `g_part_defs[]`；不做 `strstr()` 子字串比對。
* 因此 `sda34` 不會命中 `sda`，`bootloader` 不會命中 `boot`。
* `kp_classify_target()` 優先使用實際 inode 的 `dev_t`；文字比對只作為
  裝置表缺失時的後備。若已經確認開啟的是塊裝置，文字比對不要求路徑必須含
  `/dev/`；若尚未取得 inode，才要求 `/dev/` 以減少誤報。

### 3.3 本機分區清單尚未提供

原始需求中的
`su -c 'ls -l /dev/block/by-name/ /dev/block/bootdevice/by-name/'`
輸出是空白佔位符。本模組因此只保護規格書明確列出的名稱，沒有自行猜測
其他分區。若裝置有額外高風險分區，請把**精確名稱**加入 `g_part_defs[]`
後重建。

---

## 4. 白名單與判斷流程

### 4.1 文字版流程

```
取得目前行程資訊
  ├─ uid：current_uid()
  ├─ comm：get_task_comm(current)
  ├─ exe：/proc/thread-self/exe → filp_open(O_PATH) → d_path
  ├─ selinux：/proc/thread-self/attr/current
  │            → 失敗時 security_getprocattr(current, "selinux", "current")
  ├─ pid：task_struct_offset.pid_offset（只讀 current）
  ├─ ppid：/proc/<pid>/status 的 PPid
  └─ chain：由 /proc/<pid>/status 的 PPid 最多走 6 層，格式 comm(pid)
        ↓
目標是否為受保護分區／裝置？
  ├─ 否 → 不處理
  └─ 是 → 呼叫 kp_rule_allows()
        ↓
使用 exe + uid + SELinux context 比對
  ├─ init：允許全部
  ├─ ueventd：不允許寫分區（但允許 mknod）
  ├─ 原生基帶／儲存 daemon（ccci_mdinit、rmt_storage、tftp_server、pd-mapper、nvram_daemon、gsm0710muxd）：exe 精確為 /vendor/bin/<name> 或 /system/bin/<name>、comm 同名、非直譯器；僅允許 nvram、nvdata、para、misc
  ├─ vold：CAT_MISC | CAT_METADATA
  ├─ update_engine：CAT_BOOT | CAT_MISC | CAT_METADATA | CAT_SUPER；
  │                  OTA 視窗內另允許 CAT_FW | CAT_DISK
  ├─ recovery：CAT_BOOT | CAT_MISC | CAT_METADATA | CAT_FW | CAT_SUPER | CAT_CHAR
  ├─ snapuserd：CAT_SUPER
  ├─ uncrypt：CAT_MISC
  ├─ fsck / mkfs / tune2fs / resize2fs：CAT_METADATA
  ├─ system_server：需已知 u:r:system_server context，CAT_BOOT | CAT_MISC | CAT_METADATA | CAT_SUPER
  ├─ boot control HAL：CAT_MISC（由槽位中繼資料寫入守衛處理）
  │                      或 OTA 視窗內 CAT_MISC | CAT_DISK
  ├─ bootctl（UID 0）：mark-boot-successful 僅 post_ota.sh 父行程或 OTA 視窗允許 CAT_MISC；
  │            set-active/set-slot-as-unbootable 僅 OTA 視窗或 ksud -u
  ├─ sgdisk：僅 OTA 視窗可寫 CAT_DISK
  ├─ keymaster/keymint/gatekeeper/fingerprint/DRM HAL：CAT_CHAR
  ├─ TEE／QSEECom daemon（qseecomd、teed、smcinvoke）：CAT_CHAR
  ├─ gatekeeperd／keystore／keystore2：CAT_CHAR
  ├─ ksud / manager native helper .so：僅 boot-patch 例外（見第 5 節）
  └─ 其他：拒絕
        ↓
結果
  ├─ 允許 → ALLOW
  ├─ 不允許且 DRYRUN → DRYRUN（不改變 syscall 結果）
  └─ 不允許且 ENFORCE → BLOCK（args->ret = -EPERM，skip_origin = 1）
```

### 4.2 Context 判斷

* 若 SELinux context 無法取得，會記錄為 `unknown`；核心行程與 ksud 仍可
  用路徑判斷（避免因 procfs 暫時不可用而開不了機）。
* 若 context 已取得但與預期不符，會拒絕。例如 root shell context
  `u:r:shell` 不能冒充 `u:r:init`／`u:r:update_engine`。
* `ksud` 允許 `u:r:su`／`u:r:ksu`／`u:r:apatch` 前綴。
* 加密 HAL／TEE daemon 的 context 名稱需包含
  `keymaster`／`keymint`／`gatekeeper`／`fingerprint`／`biometric`／`drm`／
  `keystore`／`qseecom`／`smcinvoke`／`tee`；若取不到 context，才使用路徑
  後備。

### 4.3 行程白名單函式

* `kp_ctx_*()`：各行程的 SELinux context 檢查。
* `kp_is_path()`、`kp_is_ksud_path()`、`kp_is_boot_hal_path()`、
  `kp_is_crypto_hal_path()`、`kp_is_tee_daemon_path()`、
  `kp_is_keystore_daemon_path()`、`kp_is_bootctl_path()`、`kp_is_sgdisk_path()`、
  `kp_is_fsck_tool()`：執行檔真實路徑判斷。
* `kp_mknod_allowed()`：mknod 擁有者白名單（init／ueventd／vold）。
  非白名單行程：`S_IFBLK` 一律拒絕；`S_IFCHR` 只在 `dev` 對應
  `qseecom`／`smcinvoke` 或名稱命中時拒絕，其他字元裝置允許。
* `kp_rule_allows()`：開啟／ioctl 的中央判斷。

---

## 5. ksud boot-patch 一次性例外

### 5.1 條件

`kp_rule_allows()` 中的 ksud 分支要求：

1. 真實執行檔符合 `kp_is_ksud_path()`。
2. UID 為 0。
3. SELinux context 允許（不要求 context 一定存在；若 `arm boot` 視窗已開啟，
   可覆蓋 context 檢查，讓手動 root shell 也能使用）。
4. 目標基底名稱精確為 `boot`、`init_boot` 或 `vendor_boot`。
5. argv[1] 精確為 `boot-patch`、`boot-restore`、`boot-kernel` 或
   `uninstall`（由 `kp_get_current_argv1()` 讀取
   `/proc/<pid>/cmdline`）。
6. 父行程鏈中存在 SukiSU Nova 管理器 App：
   * exe 為 `/system/bin/app_process64`、`app_process32`、`app_process`，或
     `/apex/com.android.art*/bin/app_process*`；
   * UID 為 1000 或 App UID（>=10000，支援多使用者）；
   * 行程名稱／argv[0] 為 `com.sukisu.nova`、`com.sukisu.nova.pr`，或加上
     `:service` 後綴；若 `/proc/<pid>/cmdline` 的第一個 arg 是
     `com.sukisu.nova...`，會用完整名稱再做一次精確檢查，避免
     `com.sukisu.nova.evil` 這類前綴冒充；
   * 該 App 行程的父行程必須是系統 zygote（`app_process`、PPid 為 1、
     cmdline 含 `--zygote`），避免 Root 行程自行 `app_process` 冒充；
   **或**已有 `arm boot` 時間視窗。
7. 任何祖先的 cmdline 不得包含 `/data/adb/modules`（含 `modules_update`）、
   `/data/adb/post-fs-data.d` 或 `/data/adb/service.d`；任何祖先若本身是
   ksud 且 argv[1] 為 `module`，也不得使用管理器例外。這會擋下
   `customize.sh`、`post-fs-data.sh`、`service.sh` 直接呼叫或 `exec` 替換成
   ksud 的情況。

管理器 App 判斷由 `kp_ancestor_is_manager()` 完成；它透過
`/proc/<pid>/status` 的 `PPid` 走最多 8 層，使用 `/proc/<pid>/exe` 取得祖先
執行檔，並以 status 的 `Name`／`Uid` 欄位判斷；若 `/proc/<pid>/cmdline`
第一個 arg 帶有完整管理器套件名稱，會再用 `kp_manager_pkg_name()` 做精確
檢查。`kp_parent_is_zygote()` 進一步要求找到的 App 行程是 zygote 的子行程
（zygote 的 PPid 為 1、exe 為 `app_process`、cmdline 含 `--zygote`）。全程
不直接解引用其他 `task_struct`，避免行程結束時的 UAF。

### 5.2 為什麼需要父行程鏈

模組腳本（`customize.sh`、`post-fs-data.sh`、`service.sh`）由 ksud 在開機
時啟動，其祖先通常是 init／ksud，而不是 SukiSU Nova 管理器 App。因此它們
無法用管理器路徑取得例外。若使用者真的需要手動執行，可先：

```sh
ksud kpm run kpm_anti_brick_strict "arm boot 300"
```

這個視窗由 KPM 控制命令開啟，存在於記憶體，最多 3600 秒，且只授權
ksud 對 boot／init_boot／vendor_boot 的寫入。它不會放行 misc、韌體、GPT、
`super` 或 `/dev/qseecom`。若管理器的 Root Shell 已成為孤兒（管理器 App
被終止），祖先鏈中不會有 App 行程，這時就必須使用 `arm boot`。

### 5.3 為什麼沒有放行 dd／magiskboot

目前 SukiSU Nova 的 boot-patch 由 ksud 直接寫入，沒有 dd 子行程。若未來或
其他版本改成 `ksud → magiskboot → dd`，本模組會擋下 dd（dd 不在白名單）。
這種情況下需要重新查證原始碼並設計新的、限定父行程鏈與目標的例外，而不是
直接把 dd 加入白名單。

---

## 6. 槽位切換與 misc 中繼資料守衛

### 6.1 為什麼 open 檢查不夠

Boot control HAL 在正常開機時也需要寫入 `misc`（`markBootSuccessful`），
所以不能簡單封鎖 boot HAL 對 `misc` 的寫入開啟。本模組把 `misc` 的寫入分成
兩層：

1. open 檢查：boot HAL 允許開啟 `misc`；其他行程依白名單。
2. 寫入內容檢查：在 `vfs_write` hook 攔截 offset `2048`、長度 `32` 的
   `struct bootloader_control` 寫入（涵蓋 `write`／`pwrite64`）。

### 6.2 結構與 offset

* `struct bootloader_message` 大小為 2048 bytes。
* `struct bootloader_message_ab.slot_suffix` 位於 offset 2048。
* `struct bootloader_control` 為 32 bytes，欄位：
  * `slot_suffix[4]`（offset 0）
  * `magic`（offset 4，`0x42414342`）
  * `version`（offset 8，`1`）
  * `nb_slot`／`recovery_tries_remaining`／`merge_status`（offset 9–10）
  * `reserved0[1]`（offset 11）
  * `slot_info[4]`（offset 12–19，每槽 2 bytes）
  * `reserved1[8]`（offset 20–27）
  * `crc32_le`（offset 28–31）

### 6.3 允許與阻擋條件

`kp_misc_meta_ok()`：

* magic／version／CRC32 必須正確；
* offset 0–11 不變；
* offset 20–27（reserved1）不變；
* 四個槽位的 priority（slot_info byte0 低 4 bits）不變；
* 目前 active slot（priority 最高者）只允許：
  * `successful_boot` 不可由 1 變 0；
  * `tries_remaining` 不可為 0；
  * 第二個 byte 不變；
* 非 active slot 的任何 byte 變更都拒絕。

因此：

* `MarkBootSuccessful`（目前槽位 successful 0→1、tries 變 1）允許，
  但 open 階段要求呼叫者的父行程是
  `/data/adb/post-fs-data.d/post_ota.sh`，或 OTA 視窗已開啟；
* `SetActiveBootSlot`（priority 改變）拒絕，除非 OTA 視窗或
  ksud boot-patch -u 父行程；
* `SetSlotAsUnbootable`（改變 successful／tries 或非 active 槽位）拒絕，
  除非 OTA 視窗；
* 亂寫其他內容拒絕。

### 6.4 初始化與重新載入

* `kp_read_misc_ctrl()` 在模組 init 時讀取
  `/dev/block/by-name/misc`（或 bootdevice 路徑）offset 2048 的 32 bytes。
* 若 magic／version／CRC32 不合法，`g_misc_valid = false`；boot HAL 仍可寫入，
  `kp_handle_write()` 會在取得合法結構後學習並啟用守衛。
* 控制命令 `reload` 可重新掃描分區與 misc 中繼資料。

### 6.5 HAL 與 GPT／UFS boot LUN

* Boot HAL 對 `/dev/block/by-name/misc` 的 `O_WRONLY` 開啟允許，但槽位
  priority 變更由上述內容檢查阻擋。
* Boot HAL 對整顆磁碟（`CAT_DISK`）的寫入仍要求 OTA 視窗。
* UFS boot LUN 的廠商自訂 ioctl 內容沒有逐一解碼；本模組以裝置節點
  （whole disk）open 檢查 + boot HAL 路徑 + OTA 視窗作防禦。
* `bootctl` 需 UID 0；直接用 `misc` 切換槽位時，在 open 階段就被限制；
  `set-active` 需要 OTA 視窗或 ksud -u 父行程。`sgdisk` 也要求 UID 0。

---

## 7. 繞過手法對應

| 手法 | 本模組處理 |
|---|---|
| `ln -s` 到 `/dev/block/by-name/boot` | `filp_open(O_PATH)` 跟隨連結，取得實際 inode 的 `dev_t` 後比對 |
| `mknod` 自建裝置節點 | `before_do_mknodat()`：非白名單不得建立 `S_IFBLK`；`S_IFCHR` 僅阻擋指向 `qseecom`／`smcinvoke` 者 |
| `openat` 相對路徑 | `do_filp_open` 從 `filename.name` 取得路徑，轉成 `/proc/thread-self/cwd/...` 或 `/proc/thread-self/fd/<dfd>/...` 後解析 |
| `openat2` | `do_filp_open` 讀取 `open_flags.open_flag` 後走同一套檢查 |
| 整顆磁碟／GPT 覆寫 | 保護 `sda`…`sdh`、`mmcblk0`、`pgpt`、`sgpt`，並阻擋 `BLKPG`／`BLKRRPART` |
| `BLKDISCARD`／`BLKSECDISCARD`／`BLKZEROOUT` | `before_vfs_ioctl()`（退回 `before_ksys_ioctl()`）檢查 file 的 inode 是否為受保護裝置 |
| `reboot edl` | `before_kernel_restart()` 阻擋危險參數，含 init 呼叫 |
| `/dev/qseecom`、`/dev/smcinvoke` | 非白名單的寫入開啟（含符號連結）以 `dev_t` 阻擋；合法加密 HAL／TEE daemon 放行；以 ioctl 重新上鎖的路徑在 open 階段被擋 |
| `bootctl set-active-boot-slot` | open 階段要求 UID 0，且需 OTA 視窗或 ksud -u 父行程 |
| Boot control HAL `setActiveBootSlot` | `vfs_write` 的 `misc` 中繼資料檢查阻擋 priority 變更 |
| 模組腳本 `customize.sh`／`post-fs-data.sh`／`service.sh` | Shell／直譯器不在白名單；ksud 例外要求管理器祖先或 `arm boot`，且祖先 cmdline 含模組腳本路徑或 `ksud module` 時拒絕 |

---

## 8. 日誌規格

### 8.1 核心端

* 每次受保護事件（分區寫入開啟、破壞性 ioctl、裝置節點建立、異常 reboot、
  槽位中繼資料變更）無論放行或攔截，都透過 `kp_log_event()` 輸出單行。
  白名單行程對 `qseecom`／`smcinvoke` 的例行允許開啟不記錄，以免刷爆 dmesg。
* 前綴固定為 `[KPM_ANTI_BRICK]`。
* 欄位順序：

```
seq=... time=... action=... result=... reason=... target=... dev=...
path=... uid=... pid=... ppid=... comm=... exe=... chain=... selinux=...
```

* `result`：`ALLOW`／`BLOCK`／`DRYRUN`。
* `action`：`OPEN_WRITE`、`OPEN_CHAR`、`IOCTL`、`MKNOD`、`REBOOT`、
  `SLOT_META`。`SLOT_META` 的 `reason` 包含 `slot-meta-normal`（正常
  mark／active 更新）、`slot-meta-ota`、`slot-meta-ksud`、
  `slot-meta-change`（阻擋或 DRYRUN）、`boot-hal-reinit`（學習新結構）。
* 序列號以 `__atomic_add_fetch()` 遞增，因為 hook 可能並行執行。
* 取不到的欄位寫 `unknown`。
* `do_filp_open`／`do_mknodat` 的 `path` 是 `struct filename.name`；`vfs_ioctl`
  與 `vfs_write` 使用 file 的 `d_path` 解析結果，分區由 `target`／`dev`
  欄位標示；取不到時寫 `unknown`。
* 日誌緩衝區為 1024 bytes；各欄位在輸出前會截斷，以維持單行。欄位中的
  控制字元（包含換行、Tab）會替換為 `?`，防止路徑或 comm 偽造日誌行。
* 不在 hook 中直接寫檔案。

### 8.2 使用者空間

`kpm_antibrick_log.sh`：

* 輪詢 `dmesg | grep '[KPM_ANTI_BRICK]'`。
* 以 `time=<epoch>` 換算本地時間；失敗時使用目前時間，但保留原始
  `time=` 欄位。
* 寫入 `/data/adb/kpm_antibrick/antibrick.log`。
* 超過 `5242880` bytes 時輪替，保留 `.1`、`.2`、`.3` 三份。
* 以 `/proc/sys/kernel/random/boot_id` 與模組 `load_nonce` 處理重開機、
  模組重新載入，避免漏記或重複。每次輪詢都以 dmesg 中目前 `load_nonce` 的
  `loaded:` 行為邊界；重載後即使還沒有新事件，也不會重複輸出舊事件。
* 序列跳號時寫入 `[MISSING] sequence gap`。
* `dmesg` 是環形緩衝區；收集器啟動前或 panic 時遺失的紀錄無法恢復。
* 若 `loaded:` 行本身已被環形緩衝區覆蓋，模組重載後的序列重置可能無法自動
  辨識；此時可能漏掉重載後的新事件，需手動檢查 dmesg 或清除狀態重啟收集器。

### 8.3 SukiSU UI 命令與 logs

模組在 `.kpm.commands` section 宣告四筆 288-byte 記錄（name[32]、usage[96]、
help[160]）：`enforce`、`observe`、`logs`、`status`。SukiSU 介面會把它們顯示為
按鈕；`mode enforce`／`mode dryrun` 仍為別名。`logs` 由記憶體緩衝區回傳最近 15 筆摘要（`#seq action result t=target c=comm r=reason`），不執行 shell、不讀取檔案；重複的 ALLOW 以 key 合併為 `xN` 計數，BLOCK／DRYRUN 另外保存，不會被 ALLOW 洪水擠出；完整日誌仍在 dmesg。本次版本預設載入模式為 DRYRUN；要切換 ENFORCE 請用
`--args "enforce"` 或 `enforce` 指令。

控制金鑰：`enforce`、`observe`、`mode enforce`、`mode dryrun`、`reload`、
`arm`／`ota`／`boot` 的開啟與關閉都需要載入時設定的 `key=<secret>` 驗證；
載入時以 `--args "key=<secret>"` 設定，不隨機生成。控制指令的 token 只做
驗證，例如 `enforce key=<secret>`；`status`／`logs` 不需要金鑰。token 在
解析前移除、不寫日誌，核心只存 FNV-1a 64-bit hash，明文與雜湊都不會進
日誌。每次模式切換嘗試（成功或被拒）都會在 dmesg 記錄 result／reason／
UID／PID／comm。完整性不足或 `do_filp_open` 失敗時的自動退回不需要金鑰。
Root 可讀 SukiSU 保存的參數、行程命令列與 KPM 核心記憶體，故此金鑰不是防
Root 邊界；沒有硬體/TEE 支援時做不到。

SG_IO／MMC 直通：`SG_IO`（0x2285）、`MMC_IOC_CMD`、`MMC_IOC_MULTI_CMD` 在受
保護／整顆磁碟、`/dev/sg*`、`/dev/bsg/*`（含唯讀開啟整顆磁碟）上檢查；目前
ENFORCE 只放行 `init`、`vold`、`update_engine`、`recovery`、`system_server`，
其他先以 DRYRUN 記錄。實際廠商使用者（常見 `storageproxyd`、`mmc`、`smartctl`）
尚未在裝置確認。

父行程鏈：1.0.5 主要使用 `task_struct`（BTF `real_parent`、KernelPatch
pid／comm／cred 偏移）與 `get_task_mm()`／`access_remote_vm()` 讀 cmdline；
`/proc/<pid>/status` 只保留為 fallback，其 open／read／parse errno 仍以
`proc ... failed` 記錄，最後一次錯誤顯示於 `status` 的 `procerr=...`。原因是
`/proc/<pid>/status` 是 `.proc_read` 檔案，`kernel_read` 走 `read_iter` 會回
`-EINVAL`。

---

## 9. 建置與 CI

### 9.1 Makefile

* `TARGET_COMPILE`：交叉編譯前綴。
* `KP_DIR`：KernelPatch 原始碼根目錄。
* 編譯參數：
  * `-nostdinc`
  * `-fno-pic -fno-PIC -fno-pie`
  * `-fno-stack-protector`
  * `-fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions`
  * `-fno-common -fno-builtin -fno-tree-loop-distribute-patterns`
  * `-mno-outline-atomics`
* 使用 `-r` 產生可重定位 ELF，輸出 `kpm_anti_brick_strict.kpm`。
* 連結腳本 `kpm_anti_brick_strict.lds` 建立空的 `.plt`、
  `.init.plt`、`.text.ftrace_trampoline` 區段。

### 9.2 GitHub Actions

`.github/workflows/build.yml`：

* 檢出本倉庫。
* 以 matrix 檢出：
  * `ShirkNeko/SukiSU_KernelPatch_patch` 的固定 commit；
  * `bmax121/KernelPatch` 的固定 commit。
* 安裝 `gcc-aarch64-linux-gnu` 與 `make`。
* 執行 `sh -n kpm_antibrick_log.sh`。
* 編譯 KPM。
* 驗證 KPM 不含 compiler runtime（`memset`／`memcpy`）依賴；拒絕任何
  `*_hook_syscalln`／`fp_wrap_syscalln`／`inline_wrap_syscalln` 依賴，並要求
  `hook_wrap`／`hook_unwrap_remove`。
* 上傳 artifact。
* 在 tag 推送時建立 Release（僅 SukiSU 組建）。

---

## 10. 規格項目與函式對照

| 規格項目 | 主要函式／資料 |
|---|---|
| 嚴格白名單與執行鏈隔離 | `kp_rule_allows()`、`kp_is_*()`、`kp_ctx_*()`、`kp_ancestor_is_manager()` |
| 原生基帶／儲存 daemon | `kp_is_baseband_daemon()`、`kp_is_baseband_target()`、`kp_is_native_interpreter()` |
| 管理器 App／system_server 的 app_process 路徑 | `kp_is_app_process_exe()`、`kp_ctx_system_server()`、`kp_ancestor_is_manager()`、`kp_parent_is_zygote()` |
| ksud 本體與管理器原生 helper `.so` | `kp_is_ksud_path()`、`kp_path_has_manager_pkg()` |
| Shell／直譯器封殺 | `kp_rule_allows()` 無 shell 規則、`kp_get_current_exe()` 取真實路徑 |
| 第三方 Root App 封殺 | 不在白名單、UID／context 檢查 |
| boot-patch 一次性例外 | `kp_boot_subcommand()`、`kp_ksud_boot_target()`、`kp_ancestor_is_manager()`、`kp_manager_pkg_name()`、`kp_boot_arm_active()` |
| 完整分區清單 | `g_part_defs[]` |
| A/B 槽位比對 | `kp_part_add()`、`kp_classify_target()`、`kp_name_has_suffix()` |
| GPT／整顆磁碟 | `CAT_DISK` 條目、`before_do_filp_open()`、`before_vfs_ioctl()` |
| 防純 Shell 回鎖 BL | `CAT_MISC` 保護、`before_do_filp_open()`、`kp_is_crypto_hal_path()` |
| qseecom／smcinvoke 限制 | `CAT_CHAR`、`kp_classify_target()`、`kp_is_crypto_hal_path()`、`kp_is_tee_daemon_path()`、`kp_is_keystore_daemon_path()`、`kp_ctx_tee()` |
| 符號連結繞過 | `kp_open_target()`、`kp_file_target()`、inode `i_rdev` |
| open／openat2 | `before_do_filp_open()`、`kp_handle_open_path()` |
| hook 方式 | `hook_wrap()`、`hook_unwrap_remove()`、`kallsyms_lookup_name()`（內層 C 函式） |
| 自建設備節點 | `before_do_mknodat()`、`kp_handle_mknodat_path()`、`kp_mknod_allowed()` |
| 破壞性 ioctl | `before_vfs_ioctl()`／`before_ksys_ioctl()`、`kp_handle_ioctl_file()`、`kp_destructive_ioctl()` |
| 異常 reboot | `before_kernel_restart()`、`kp_reboot_arg_is_dangerous()` |
| 槽位切換（HAL／bootctl） | `kp_misc_meta_ok()`、`before_vfs_write()`、`kp_handle_vfs_write()`、`kp_is_bootctl_path()`、`kp_parent_is_ksud_ota()`、`kp_parent_is_post_ota_script()` |
| BTF 相容性 | `kp_init_offsets()`、`kp_btf_member_offset()`、`kp_file_target()` |
| 使用者指標安全 | `p_copy_from_user`、`compat_copy_to_user` |
| DRYRUN | `g_dryrun`、`anti_brick_init()`、`anti_brick_control0()` |
| 核心日誌 | `kp_log_event()`、`kp_appendf()`、`kp_snprintf()` |
| 本地時間日誌腳本 | `kpm_antibrick_log.sh` |
| 控制命令 | `anti_brick_control0()`、`kp_control_reply()` |
| 初始化／卸載 | `anti_brick_init()`、`anti_brick_exit()`、`kp_install_hooks()`、`kp_remove_hooks()` |
| Makefile | `Makefile`、`kpm_anti_brick_strict.lds` |
| CI | `.github/workflows/build.yml` |

---

## 11. 未實作或部分實作

以下項目**未實作**或只有部分防護，請勿假設已完成：

1. **32 位元 compat 與入口覆蓋**：Hook 位於內層 VFS 函數，不是 syscall
   入口；32 位元 App 的 compat 路徑可能部分繞過。對受保護塊裝置的 `mmap`
   寫入也沒有攔截。
2. **open_by_handle_at**：未 hook。Root 程式可用 file handle 開啟裝置；
   這條路徑不經過 `do_filp_open`。
3. **io_uring**：未逐一過濾。部分 opcode 可能經過 `do_filp_open`、
   `vfs_ioctl` 或 `vfs_write`，但不保證全部覆蓋。
4. **writev／pwritev／pwritev2／splice／sendfile／copy_file_range／io_uring**：`vfs_write` hook 不涵蓋這些寫入路徑。
   `misc` 槽位中繼資料守衛只檢查經過 `vfs_write` 的完整 32-byte 結構；
   其他行程若已持有 `misc` fd，可能用向量寫入。
5. **繼承 fd**：`vfs_write` 會攔截持有 misc fd 的完整 32-byte 槽位寫入，
   但仍以 comm 快速過濾常見寫入者（init、vold、update_engine、bootctl、
   shell、直譯器等）；comm 不在清單中的行程不會被檢查。其他受保護分區
   仍依賴 open 檢查，模組載入前已取得的 fd 可繞過。此守衛也只檢查
   `count == 32` 且 offset 2048 的完整結構寫入；其他長度或 offset 的部分
   寫入不會被此守衛攔截。
6. **掛載與檔案系統層寫入**：未 hook `mount`、`fsopen`、檔案系統 `write`。
   把受保護分區掛載後再寫檔案，不會被 open 檢查阻擋。
7. **GPT／UFS boot LUN 廠商 ioctl 內容**：未解析。只有裝置節點 open 檢查、
   `BLKPG`／`BLKRRPART` 等已知 ioctl、以及 boot HAL 的 OTA 視窗限制。
8. **TOCTOU**：`do_filp_open` hook 與後續以 `O_PATH` 解析是兩個階段；Root
   行程可在兩者之間替換路徑。本模組以 inode `dev_t` 降低符號連結繞過，
   但沒有 atomic open 檢查。
9. **SELinux context**：以 procfs／`security_getprocattr` 盡力取得；取不到時
   記為 `unknown`。多數行程會以路徑／UID 後備，但 `system_server` 由於
   `app_process` 路徑與其他 App 共用，必須取得已知的 `u:r:system_server`
   context，不是全面 fail-open。
10. **模組自我保護**：任何 Root 行程可透過宿主 KPM 介面卸載或送出控制命令。
    本模組沒有密碼、簽章或防卸載機制。
11. **本機分區清單**：原始需求沒有貼出實際 `ls -l` 輸出；本模組沒有自行
    猜測或加入清單以外的分區。
12. **Bootloader relock 專屬命令**：沒有解碼 qseecom／smcinvoke 的廠商
    ioctl；是以 open 白名單與 `misc`／BL 狀態分區保護為主。
13. **HAL 方法名稱**：核心層看不到 Binder/HAL 方法名稱；Boot control HAL
    的槽位切換是靠 `misc` 中繼資料內容與 OTA 視窗判斷，不是直接辨識
    `setActiveBootSlot` 方法。
14. **唯讀 qseecom／smcinvoke 符號連結**：為了效能，`before_do_filp_open()`
    對唯讀開啟只在路徑字串含 `/dev/`、`qseecom` 或 `smcinvoke` 時才解析。
    若攻擊者在 `/data` 建符號連結並以唯讀方式開啟 `/dev/qseecom`，這個 open
    可能不會被檢查；以 `O_RDWR` 開啟（ioctl 通常需要）或直接使用 `/dev` 路徑
    則會被攔截。
15. **openat2 的 resolve flags**：hook 位於 `do_filp_open`，可讀取
    `open_flags.open_flag`，但沒有完整模擬 `open_flags` 中的 resolve 欄位
    （例如 `RESOLVE_IN_ROOT`、`RESOLVE_BENEATH`）的每一種語意；裝置比對是以
    一般 VFS 解析結果為準。這可能造成保守的誤擋，或極端情況下與實際解析
    不同。
16. **device-mapper／邏輯分割區別名**：本模組以實體 by-name／whole-disk 節點的
    `dev_t` 為準，沒有遞迴追蹤 device-mapper（`dm-*`）或 `super` 內邏輯分割區
    的別名。透過 dm 節點寫入 logical partition 不會被視為寫入 `super`；這類
    寫入通常只影響系統映像，不會直接改動本模組保護的 boot／韌體分區。
17. **KPM 載入前窗口**：一般 `post-fs-data.d` 腳本在 KPM 載入前執行（見
    1.3 節）；若惡意模組把腳本寫入該目錄，下一次開機的這個窗口不在保護範圍
    內。本模組只能保護載入後的操作。
18. **misc 版面假設**：槽位中繼資料守衛假設 AOSP 的
    `struct bootloader_control` 位於 offset 2048、長度 32 bytes，且使用標準
    CRC32。不同廠商自訂的 misc 版面未解碼；若您的裝置不使用 AOSP 版面，
    請勿依賴這層守衛，並考慮用 `arm ota` 控制寫入。
19. **全系統 hook 效能**：`do_filp_open` 的寫入開啟會多做一次 `O_PATH`
    解析；`vfs_write` 會為每次寫入做快速 `count == 32` 檢查；`vfs_ioctl`
    會先檢查是否為破壞性指令。這是全系統額外開銷，可能影響大量開啟／寫入／
    ioctl 的應用程式。
20. **工具真實路徑**：白名單以 `/proc/<pid>/exe` 的真實路徑精確比對。若某個
    fsck／mkfs／sgdisk 工具其實是 `toybox` 或廠商路徑的 symlink，`exe`
    會顯示實際目標而不是 `/system/bin/fsck`、`/system/bin/sgdisk`，該路徑
    例外不會匹配。
    請先在 DRYRUN 日誌確認實際 `exe` 欄位；若您的裝置如此，請自行加入
    applet comm 例外。
21. **內層 hook 失敗**：若宿主未匯出 `hook_wrap`／`hook_unwrap_remove`，
    模組會載入失敗；若 hook_wrap chain 已滿或 hook 目標無效，該 hook 為 0。
    所需 `hooks(...)` 不為 1 時不會完整攔截；請先檢查 `loaded:` 行，勿直接
    信任 `mode enforce`。
22. **內層函式符號缺失**：`do_mknodat`，以及可能的 `vfs_write`、
    `vfs_ioctl`/`ksys_ioctl`、`kernel_restart`、`do_filp_open`，在部分核心
    可能不存在。本模組會記錄並只跳過該 hook，`loaded:` 的 `hooks(...)` 會
    顯示 0。請先確認實際符號與 hook 狀態。

---

## 12. 建議測試流程（不執行實際覆寫／清除／重啟）

1. 備份 `boot`、`init_boot`、`vbmeta`、`modemst1`、`modemst2`、`persist`。
2. 第一次驗證以 `--args "dryrun"`（observe 模式）載入（預設是 ENFORCE），執行 `ksud kpm run kpm_anti_brick_strict "status"`。
3. 確認 `btf=yes`、`ready=yes`、`parts` 大於 0、`misc_valid=yes`，且
   `loaded:` 行的所需 hooks 為 1（ioctl 的 `vfs_ioctl`／`ksys_ioctl` 其中
   一個為 1）；dmesg 沒有 `Unexpected kernel BRK exception`。
4. 只做不寫入分區的檢查：
   * 在 Root Shell 以 `O_RDWR` 開啟 `boot` 但不 write，觀察 open 的
     `result=DRYRUN`；**不要執行 `dd`、`wipe`、`BLKDISCARD` 或任何實際
     分區覆寫**。
   * `mknod /data/local/tmp/b b 8 0`（只建立節點，不寫分區）觀察
     `action=MKNOD result=DRYRUN`；測試後刪除節點。
   * **不要執行 `reboot edl`、`bootctl set-active-boot-slot`、OTA 寫入或
     會觸發當機的指令。**
5. 確認正常開機沒有誤擋（`init`／`vold`／`update_engine` 的允許日誌）。
6. 切換 `mode enforce` 後只重複第 4 步的 O_RDWR open（不 write）與 mknod；
   不要實際寫入分區。
7. 金鑰測試：`status` 顯示 `key=set`；未帶 key 的 `observe` 應拒絕；帶正確
   `key=<secret>` 的 `observe` 才切換。全程不要寫入分區。
8. `logs` 測試：確認重複 ALLOW 以 `xN` 合併，BLOCK／DRYRUN 仍保留。
9. 安裝日誌腳本，確認 `antibrick.log` 有本地時間、序列號、輪替正常。
10. 實際 OTA／slot／寫入驗證請在可拋棄裝置與完整備份下另案進行；本流程
    不包含任何實際覆寫、清除或重啟測試。

---

## 13. 版本與變更

* 1.0.7：Makefile／CI 編譯加 `-mgeneral-regs-only`；連結後反組譯 `.kpm`，若出現
  任何 `q`／`v`／`d`／`s` 浮點／SIMD 暫存器就讓編譯失敗，避免 `va_list` 副本
  損壞（`vr_offs=-128`）造成 `vsnprintf` 當機；作者 zako。
* 1.0.6：預設 ENFORCE、載入參數改完整單詞比對、Hook 保護狀態／DEGRADED／
  UNPROTECTED、所有模式切換與 OTA／boot 開關／reload 要求金鑰、模式切換
  審計日誌、status 列出 Hook 與整體保護狀態；作者 zako。
* 1.0.5：父行程鏈改以 `task_struct`（BTF `real_parent`、KernelPatch pid／comm／cred
  偏移）建立，cmdline 改用 `get_task_mm()`＋`access_remote_vm()`；避開
  `/proc/<pid>/status` 為 `.proc_read`、`kernel_read` 回 `-EINVAL` 的問題。
  `/proc` status 只保留 fallback，`status` 的 `procerr` 仍會保留最後錯誤；
  作者 zako。
* 1.0.4：改用宿主 `kernel_read` kfunc fallback（修正 `p_kernel_read` 為 NULL
  造成父行程鏈、cmdline／祖先鏈、misc slot guard 全部失效）；status 增加
  持久化的 `procerr=`；管理器原生 helper `.so` 被改名時仍可識別，維持 UID 0／
  context／boot 目標／subcommand／manager 祖先鏈檢查；作者 zako。
* 1.0.3：預設模式改回 DRYRUN；控制指令金鑰驗證；SG_IO／MMC 直通檢查；
  misc 寫入改為任何與 [2048,2080) 重疊的範圍；logs 合併重複 ALLOW 並保留
  BLOCK／DRYRUN；父行程鏈錯誤碼日誌與 thread-self fallback；作者 zako。
* 1.0.2：新增原生基帶／儲存 daemon 白名單（`ccci_mdinit`、`rmt_storage`、
  `tftp_server`、`pd-mapper`、`nvram_daemon`、`gsm0710muxd`），以完整 exe
  路徑＋comm＋非直譯器雙重驗證，僅允許寫入 `nvram`、`nvdata`、`para`、
  `misc`；作者 zako。
* 1.0.1：改用 `hook_wrap()` 掛鉤核心內層 C 函數（`do_filp_open`、
  `vfs_ioctl`/`ksys_ioctl`、`kernel_restart`、`vfs_write`、`do_mknodat`），
  移除所有 syscall table／`*_hook_syscalln`／`kpm_transit*` 路徑，避免
  SukiSU Nova 的 Kprobe（BRK）衝突；新增 `.kpm.commands` 宣告
  `enforce`／`observe`／`logs`／`status`，`logs` 保留最近 15 筆摘要；
  預設模式改為 ENFORCE；作者為 zako。
* 1.0.0：初版。包含 BTF 偏移、執行期分區表、白名單、ksud boot-patch
  例外、misc 槽位中繼資料守衛、控制命令、DRYRUN、日誌收集器、Makefile
  與 CI。
