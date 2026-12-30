# KPM-AntiBrick-Guard

[English](README.md) | [繁體中文](README_ZH-TW.md) | [简体中文](README_ZH-CN.md)

一個嚴格、僅限 Root 使用的 **KernelPatch 模組（KPM）**，用來阻止 Root Shell
腳本寫入 Android 裝置的開機鏈、底層韌體、Bootloader 狀態、A/B 槽位中繼資料與
TrustZone 裝置節點。

專為 **SukiSU Nova** 與其他提供 KernelPatch KPM API（含 BTF KPM 輔助函式）的
KernelPatch／Magisk 類 KPM 宿主設計。

* 模組名稱：`kpm_anti_brick_strict`
* 產物：`kpm_anti_brick_strict.kpm`
* 目標：ARM64、Linux 5.10／5.15／6.1／6.6 GKI
* 預設模式：**ENFORCE**（只有以空白／Tab 分隔的完整 `dryrun`／`observe` 載入單詞才會啟動 DRYRUN）
* 作者：zako
* 授權：GPL-2.0-only

完整設計與函式對照： [docs/SPEC_ZH-TW.md](docs/SPEC_ZH-TW.md)

---

## 宿主需求

實際攔截需要目前 KernelPatch 提供的 BTF 欄位查詢 API
（`kp_btf_available`、`kp_btf_member_offset`）與函式包裝 Hook API
（`hook_wrap`／`hook_unwrap`，實際匯出 `hook_wrap`／`hook_unwrap_remove`）。
SukiSU Nova 內建的 KernelPatch 0.14.0+ 系列已具備。

本模組用 `hook_wrap()` 直接掛鉤**核心內層 C 函數**：`do_filp_open`、
`vfs_ioctl`（找不到時退回 `ksys_ioctl`）、`kernel_restart`、`vfs_write`、
`do_mknodat`。它完全不掛 syscall table，也不使用 `*_hook_syscalln` 或
`kpm_transit*`。SukiSU Nova 會在 syscall handler 入口設置 Kprobe（BRK）；
inline 與 fp 的 syscall table hook 在這台宿主上都會走 `kpm_transit4` 而崩潰。
內層函式路徑避開這些入口斷點。

若宿主完全沒有匯出 BTF KPM 符號或 `hook_wrap` 符號，模組會載入失敗；若是
執行期取不到 BTF 資料，模組會**強制 DRYRUN**。部分核心的內層函式符號可能
不存在；本模組會記錄並只跳過該 hook，請檢查 `loaded:` 行。

其他 KernelPatch 宿主（例如 APatch 組建）只有在內建的 KernelPatch 同樣匯出
BTF KPM 輔助函式與 `hook_wrap` API 時才能載入。

本模組已分別對以下兩份原始碼驗證可編譯：

* `ShirkNeko/SukiSU_KernelPatch_patch`（SukiSU Nova 使用）
* `bmax121/KernelPatch`

## 保護範圍

規格書列出的分區已內建於模組：

* 開機與驗證鏈：`boot`、`init_boot`、`vendor_boot`、
  `vendor_kernel_boot`、`recovery`、`vbmeta`、`vbmeta_system`、
  `vbmeta_vendor`、`dtbo`、`pvmfw`
* 啟動控制與持久狀態：`misc`、`para`、`frp`、`config`、
  `persistent`、`persist`、`persistbak`、`metadata`、`devinfo`、`param`、
  `seccfg`、`secdata`、`ssd`、`ocdt`
* 高通與聯發科韌體、基帶與校準分區
* `super`
* GPT 與整顆磁碟節點：`pgpt`、`sgpt`、`sda` ... `sdh`、`mmcblk0`、
  `mmcblk0boot0`、`mmcblk0boot1`
* 受限字元裝置：`/dev/qseecom`、`/dev/smcinvoke`

比對方式為精確的基底名稱加上 `_a`／`_b`，或以實際開啟 inode 的 `dev_t`
比對。**不使用子字串比對**，因此 `sda` 不會誤中 `sda34`，`boot` 也不會誤中
無關檔案。

## 防護層次

1. **寫入開啟**：以 `do_filp_open` hook 攔截受保護塊裝置的寫入開啟，涵蓋
   `openat`／`openat2` 與核心 `filp_open`。路徑會先透過核心 `O_PATH` 開啟
   解析，再比對 inode 的 `dev_t` 與執行期分區表，因此符號連結、相對路徑的
   `dfd`、重新建立的節點都無法繞過。
2. **破壞性區塊 ioctl**：以 `vfs_ioctl` hook（找不到時退回 `ksys_ioctl`）
   過濾 `BLKDISCARD`、`BLKSECDISCARD`、`BLKZEROOUT`、`BLKPG`、`BLKRRPART`，
   使用同一套裝置身分比對。
3. **裝置節點建立**：以 `do_mknodat` hook 檢查（符號不存在時安全跳過）；僅
   允許 `init`、`ueventd`、`vold` 建立塊裝置節點。其他行程不得建立塊裝置，
   也不得建立指向 `qseecom`／`smcinvoke` 的字元裝置；其他字元裝置允許。
4. **異常重開機**：以 `kernel_restart` hook 檢查，任何帶 edl／emergency／
   download 等危險參數的重啟，對**所有呼叫者**（包含 `init`）一律阻擋。
5. **A/B 槽位中繼資料**：以 `vfs_write` hook（涵蓋 `write`／`pwrite64`；`writev`／`pwritev`／`splice` 未涵蓋；寫入範圍與 [2048,2080) 重疊即檢查）
   檢查 `misc` 中的 bootloader control block。槽位優先權變更、或非目前槽位
   被修改，除非已開啟 OTA 視窗，否則阻擋；來自 `post_ota.sh` 或 OTA 視窗的
   正常 `mark-boot-successful` 更新目前槽位成功旗標則允許。
6. **TrustZone 存取**：`/dev/qseecom` 與 `/dev/smcinvoke` 僅允許
   keymaster／keymint／gatekeeper／指紋／DRM HAL，受信任的廠商 TEE／QSEECom
   daemon（`qseecomd`、`teed`、`smcinvoke`），以及直接開啟節點的
   `gatekeeperd`／`keystore`／`keystore2`。

## 白名單

白名單以執行檔真實路徑、UID 與 SELinux Context 判斷：

* 核心系統行程：`init`、`ueventd`、`vold`、`update_engine`、
  `recovery`、`snapuserd`、`uncrypt`、fsck／mkfs 工具，以及
  `system_server`（以 `app_process` 路徑（含 ART APEX 路徑）加
  `u:r:system_server` context 判斷）。
* 廠商 boot control HAL（`/vendor/bin/hw/` 路徑加 `u:r:hal_boot*` context）。
* 需要 `/dev/qseecom`、`/dev/smcinvoke` 的加密 HAL。
* 受信任的廠商 TEE／QSEECom daemon（`qseecomd`、`teed`、`smcinvoke`）與
  gatekeeper／keystore daemon，但僅限字元裝置。
* `ksud` 與管理器內嵌的原生 helper `.so`（管理器可能把 `libksud.so` 改名；
  只要是精確的 `/com.sukisu.nova-.../` 或 `/com.sukisu.nova.pr-.../` 套件
  `lib/` 目錄下的 `.so` 即可），僅限 boot-patch 流程；仍要求 UID 0、
  `ksu` context、boot 目標、boot 子命令與 manager 祖先鏈。
* 原生基帶／儲存 daemon：`ccci_mdinit`、`rmt_storage`、`tftp_server`、
  `pd-mapper`、`nvram_daemon`、`gsm0710muxd`，僅在真實執行檔精確為
  `/vendor/bin/<name>` 或 `/system/bin/<name>`、comm 同名且非 sh／toybox
  等直譯器時放行；僅允許寫入 `nvram`、`nvdata`、`para`、`misc`。
* SG_IO／MMC 直通：目前僅允許 `init`、`vold`、`update_engine`、`recovery`、
  `system_server`；其他行程在 DRYRUN 只記錄，ENFORCE 才攔截。`/dev/sg*`、
  `/dev/bsg/*` 與唯讀開啟整顆磁碟都包含在內。
* Shell 與腳本直譯器（`sh`、`ash`、`bash`、`mksh`、`toybox`、
  `busybox`、`python` ...）永不列入白名單。第三方 Root App 與終端機也不
  列入。

完整允許遮罩位於 [kpm_anti_brick_strict.c](kpm_anti_brick_strict.c) 的
`kp_rule_allows()`。

## SukiSU Nova boot-patch 例外

設計例外前已先查證 SukiSU Nova 原始碼。目前版本的行為是：

* 管理器透過 Root Shell 執行內嵌原生 helper（通常是 `libksud.so`，部分建置會改名）
  或 `/data/adb/ksud`。
* `ksud boot-patch` 由 ksud **直接**寫入所選的 `boot`／`init_boot`／
  `vendor_boot` 分區，沒有呼叫 `magiskboot`，也沒有另開 `dd`。原規格書中
  「呼叫 magiskboot 或 dd」的描述與目前實作不符。
* `ksud boot-patch -u` 另外可能啟動
  `/data/adb/ksu/bin/bootctl set-active-boot-slot ...` 來處理 OTA。

因此模組只允許：

* 真實執行檔為 `/data/adb/ksud`、`/data/adb/ksu/bin/ksud`、
  `/system/bin/ksud`，或精確的 `/com.sukisu.nova-.../lib/` 或
  `/com.sukisu.nova.pr-.../lib/` 目錄下的任何原生 helper `.so`；
* UID 0；
* 目標基底名稱精確為 `boot`、`init_boot`、`vendor_boot`；
* argv[1] 精確為 `boot-patch`、`boot-restore`、`boot-kernel` 或
  `uninstall`；
* 且父行程鏈中存在 SukiSU Nova 管理器 App 行程（`/system/bin/app_process*` 或
  `/apex/com.android.art*/bin/app_process*`、UID 1000 或 App UID（>=10000），
  行程名稱／argv[0] 為 `com.sukisu.nova`、
  `com.sukisu.nova.pr` 或加上 `:service` 後綴）。該 App 行程本身必須是系統
  zygote 的子行程（`app_process`、PPid 1、cmdline 含 `--zygote`）；Root 自行
  啟動並冒充名稱的 `app_process` 不會放行。**或**已用 `arm boot` 開啟時間視窗。

由 ksud 在開機時啟動的模組腳本，其祖先是 init／ksud，不是管理器 App，因此
無法使用這個例外。若任何祖先的 cmdline 含 `/data/adb/modules`（含
`modules_update`）、`/data/adb/post-fs-data.d` 或 `/data/adb/service.d`，
或祖先是 `ksud module ...` 行程，也會拒絕管理器例外。這可擋下
`customize.sh`、`post-fs-data.sh`、`service.sh` 直接呼叫或 `exec` 成 ksud 的
情況。若使用者從 Root Shell 手動執行，可先開啟時間視窗：

```sh
ksud kpm run kpm_anti_brick_strict "arm boot 300"
```

若管理器被重新打包成其他套件名稱，或 Root Shell 已成為孤兒（例如管理器
App 被終止），祖先鏈／套件檢查就不會匹配；這種情況請使用 `arm boot`。

Root 行程仍可自行呼叫 ksud；這是受信任工具的操作，且被限制在開機鏈，不是
任意分區寫入的繞過管道。

## OTA 與槽位切換

* Boot control HAL 可以開啟 `misc` 寫入，但槽位優先權變更必須先由使用者開啟
  OTA 視窗。
* `bootctl set-active-boot-slot` 與 `set-slot-as-unbootable` 僅允許在 OTA
  視窗內，或父行程是 `ksud boot-patch -u` 時執行。
* `bootctl mark-boot-successful` 僅允許由 SukiSU 的 `post_ota.sh` 腳本呼叫，
  或在 OTA 視窗內執行（只更新目前槽位的 success／tries 欄位）。限制呼叫者
  可避免任意模組腳本把它當成 misc 寫入工具。
* `sgdisk` 僅允許在 OTA 視窗內寫入受保護的整顆磁碟。
* `update_engine` 僅在 OTA 視窗內額外允許寫入韌體／GPT 分區。

一般 OTA 前請先開啟視窗：

```sh
ksud kpm run kpm_anti_brick_strict "arm ota 3600"
```

視窗存在於記憶體，重開機後消失。在 SukiSU 的一般順序下，重開機後的
`post_ota.sh` 會在 KPM 載入前執行，所以它的 `mark-boot-successful` 不需要
視窗；若 KPM 提前載入，`post_ota.sh` 父行程檢查仍會放行。

## 載入時序

SukiSU 目前 `on_post_fs_data()` 的順序是：先執行一般
`/data/adb/post-fs-data.d/*` 腳本，再載入 `post-fs-data` 階段 KPM，最後才
執行模組的 `post-fs-data.sh`。`service` 階段 KPM 則在 `service.d` 與模組
`service.sh` 之前載入。

請使用 `--stage post-fs-data`。一般 `post-fs-data.d` 腳本在 KPM 載入**之前**
執行，不在本模組保護範圍內（SukiSU 自己的 `post_ota.sh` 就是其中之一）。
若也要保護 `customize.sh` 的安裝操作，請先安裝並載入本 KPM，再安裝其他模組。

## 安裝

1. 從 Actions Artifact 或 Release 下載 `kpm_anti_brick_strict.kpm`。
2. 複製到 `/data/adb/kpm/`，並以明確模式安裝：

本模組預設為 ENFORCE。安裝：

```sh
ksud kpm install /data/adb/kpm/kpm_anti_brick_strict.kpm \
  --stage post-fs-data --load
```

若要啟動為 DRYRUN，請加入完整單詞 `dryrun`（或 `observe`）：

```sh
ksud kpm install /data/adb/kpm/kpm_anti_brick_strict.kpm \
  --stage post-fs-data --args "dryrun" --load
```

若要設定載入／控制金鑰，請在 `--args` 加入 `key=<secret>`，例如
`--args "key=<secret>"` 或 `--args "key=<secret> dryrun"`；受保護的控制
指令也要帶相同的 `key=<secret>`。

之後可用下列指令修改載入參數：

```sh
ksud kpm set kpm_anti_brick_strict --args "key=<secret>"
ksud kpm reload kpm_anti_brick_strict
```

`--args` 會替換整串參數；若要使用受保護指令，請把 `key=<secret>` 也寫進去。

## 執行期指令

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

## 控制金鑰與 v1.0.7 行為

受保護的指令為 `enforce`、`observe`、`mode enforce`、`mode dryrun`、`reload`，
以及 `arm`／`ota`／`boot` 的開啟與關閉。金鑰只在載入時以
`--args "key=<secret>"` 設定，不隨機生成；控制指令的 `key=<secret>` 只是
驗證，不是重新設定，例如
`ksud kpm run kpm_anti_brick_strict "enforce key=<secret>"` 與
`ksud kpm run kpm_anti_brick_strict "ota off key=<secret>"`。這個 token 會在
解析前移除、絕不寫入日誌，模組只在核心記憶體保留 FNV-1a 64-bit hash；明文
與雜湊值都不會出現在日誌。`logs` 與 `status` 不需要金鑰。每次模式切換嘗試
（成功或被拒）都會在 dmesg 記錄 result／reason／UID／PID／comm；完整性
不足或 `do_filp_open` 失敗時的自動退回 DRYRUN 不需要金鑰。

**Root 邊界：** 這不是對其他 Root 行程的祕密。SukiSU 會把 KPM 載入參數寫在
磁碟上，其他 Root 行程可讀管理器檔案與行程命令列，Root 也可透過 KPM 讀取
核心記憶體。這個金鑰只能擋住不知道它的一般 `ksud kpm run`／UI 呼叫；沒有
硬體/TEE 支援，無法在這個宿主架構做出「Root 也讀不到」的密鑰。

## SG_IO/MMC 直通（先 DRYRUN）

`SG_IO`（`0x2285`）、`MMC_IOC_CMD`（`0xc048b300`）與
`MMC_IOC_MULTI_CMD`（`0xc008b301`）會在受保護／整顆磁碟、`/dev/sg*`、
`/dev/bsg/*`（包含唯讀開啟整顆磁碟）上檢查。目前 ENFORCE 白名單為
`init`、`vold`、`update_engine`、`recovery`、`system_server`；其他行程在本次
版本只會得到 DRYRUN，之後才可改為攔截。請用
`action=IOCTL reason=passthrough-denied` 日誌找出廠商服務（常見如
`storageproxyd`、`mmc`/mmc-utils、`smartctl`）；未確認前不列入白名單。

## SukiSU UI 指令

模組在 `.kpm.commands` ELF section 宣告 `enforce`、`observe`、`logs`、`status`，
SukiSU 介面會顯示為按鈕；`mode enforce`／`mode dryrun` 仍可使用。`enforce`
與 `observe` 按鈕不會帶金鑰，會被拒絕；請用原始參數編輯器或 `ksud` 加上
`key=<secret>`。`logs`、`status` 不需要金鑰。`status` 會列出每個 Hook 的
安裝狀態與整體保護狀態；`logs` 會在 Output
彈窗回傳最近 15 筆精簡事件；重複的 ALLOW 會合併為 `xN` 計數，BLOCK／DRYRUN
另外保存，不會被 ALLOW 洪水擠出。

BTF／offset／map 不完整或 `do_filp_open` hook 失敗時，`mode enforce` 會被拒絕；其他 Hook 失敗時維持 ENFORCE，但標示 DEGRADED 並列出失敗項目。

## 日誌收集腳本

將 [kpm_antibrick_log.sh](kpm_antibrick_log.sh) 安裝到：

```sh
mkdir -p /data/adb/service.d
cp kpm_antibrick_log.sh /data/adb/service.d/kpm_antibrick_log.sh
chmod 755 /data/adb/service.d/kpm_antibrick_log.sh
```

腳本會輪詢 `dmesg` 中的 `[KPM_ANTI_BRICK]`，把核心的 epoch `time=` 換算為
本地時間，寫入：

```
/data/adb/kpm_antibrick/antibrick.log
```

日誌超過 5 MiB 會輪替，保留三份舊檔。腳本會追蹤模組的 `load_nonce`，避免
模組重新載入或重開機後漏記。`dmesg` 是環形緩衝區；收集器啟動前的紀錄、
或恐慌時遺失的紀錄無法補回。序列跳號時會寫入提示。

核心日誌格式：

```
[KPM_ANTI_BRICK] seq=N time=EPOCH action=... result=ALLOW|BLOCK|DRYRUN
reason=... target=... dev=MAJOR:MINOR path=... uid=... pid=... ppid=...
comm=... exe=... chain=... selinux=...
```

取不到的欄位會寫成 `unknown`。v1.0.5 改用 `task_struct` 建立父行程鏈（BTF `real_parent`、KernelPatch 的 pid／comm／cred 偏移），並用 `access_remote_vm` 讀取 cmdline；`/proc` status 只保留為 fallback，失敗會記錄 `proc ... failed`，最後一次錯誤顯示於 `status` 的 `procerr=<what> err=<errno>`。這避開 `/proc/<pid>/status` 是 `.proc_read` 檔案、`kernel_read` 會回 `EINVAL` 的問題。

## 建置

需要 KernelPatch 原始碼提供標頭檔：

```sh
git clone https://github.com/ShirkNeko/SukiSU_KernelPatch_patch KernelPatch
make TARGET_COMPILE=aarch64-linux-gnu- KP_DIR=KernelPatch
```

或使用 ARM 裸機工具鏈：

```sh
make TARGET_COMPILE=aarch64-none-elf- KP_DIR=KernelPatch
```

產物為 `kpm_anti_brick_strict.kpm`。GitHub Actions 會分別對 SukiSU 的
KernelPatch patch 與上游 KernelPatch 建置。

## 信任前請先驗證

1. 備份 `boot`、`init_boot`、`vbmeta`、`modemst1`、`modemst2`、`persist`。
2. 第一次驗證請以 `--args "dryrun"`（observe 模式）載入；預設是 ENFORCE。檢查 `status`，並確認 load 行的所需 hooks 為 1
   （ioctl 的 `vfs_ioctl`／`ksys_ioctl` 其中一個為 1），dmesg 沒有
   `Unexpected kernel BRK exception`。
3. 不要寫入任何受保護分區；只做讀取安全的檢查（例如唯讀開啟 `boot` 不應被
   擋；以 `O_RDWR` 開啟但不寫入，可被記錄為 DRYRUN）。
4. 確認 partition map 與 readiness 都正常後，再切換為 `enforce`。
5. 用 `arm boot` 測試管理器的直接安裝流程，並在開啟 `ota` 視窗後測試 OTA。

## 已知限制

完整清單見 [docs/SPEC_ZH-TW.md](docs/SPEC_ZH-TW.md)。重要項目：

* Hook 位於內層 VFS 函數而非 syscall 入口：compat 路徑可能繞過；
  `open_by_handle_at`、`writev`／`pwritev`／`splice`／`sendfile`／`copy_file_range`、mmap、掛載後檔案系統層寫入未涵蓋，
  部分 io_uring opcode 路徑也可能繞過內層 hook。
* 本模組使用 `hook_wrap`。宿主缺少 BTF 或 `hook_wrap` 符號時會載入失敗；
  若目標符號不存在或 `hook_wrap` 失敗，該 hook 會被跳過，`loaded:` 行顯示 0。
  切換 `mode enforce` 前請先確認 hook 旗標。
* 檢查與原始 open 是兩個階段；能在那之間競速替換路徑的 Root 行程，不在
  保證範圍內。
* Hook 是全系統的：每次 `do_filp_open` 寫入開啟會多做一次 `O_PATH` 解析，
  每次 `vfs_write` 只在寫入範圍與 [2048,2080) 重疊時做 misc 檢查，每次 `vfs_ioctl` 會檢查破壞性
  指令。對大量開啟／寫入／ioctl 的工作負載會增加開銷。
* SELinux context 為盡力而為（procfs／`security_getprocattr`）；讀不到時多數
  行程仍會用路徑／UID 判斷，並把欄位記錄為 `unknown`。`system_server` 因為
  執行檔與其他 App 共用，必須取得已知 context。
* 整顆磁碟與 GPT 寫入由裝置比對阻擋，但未解析廠商特定的 UFS boot LUN
  ioctl 內容。Boot control HAL 的槽位切換由 `misc` bootloader-control 寫入
  檢查處理。
* 任何 Root 行程都能透過宿主的 KPM 介面卸載或控制本模組。本模組是針對
  腳本的安全網，不是防禦完全惡意的 Root／核心攻擊者。
* 原規格書沒有貼上裝置實際的 `ls -l /dev/block/by-name/` 輸出。內建清單
  是規格書明確列出的分區。若裝置還有其他高風險分區，請把精確名稱加入
  `g_part_defs[]` 後重新建置。

## 安全提醒

修改底層分區可能讓裝置永久變磚。請保留可驗證的備份。本次版本預設為 ENFORCE。第一次開機請以 `--args "dryrun"`（observe）載入，確認 partition map 與 hook 旗標後，再用已驗證的金鑰切換到 ENFORCE；不要在尚未測試救援路徑的裝置上 enforce。裝置特定分區的增補與測試請由 zako 負責。

## 授權

GPL-2.0-only。請見 [LICENSE](LICENSE)。

## 更新日誌

### v1.0.7

* 編譯加上 `-mgeneral-regs-only`；連結後反組譯 `.kpm`，若出現任何 `q`／`v`／`d`／`s` 浮點／SIMD 暫存器就讓編譯失敗，避免 `va_list` 副本損壞（`vr_offs=-128`）造成 `vsnprintf` 當機。

### v1.0.6

* 預設載入模式改為 ENFORCE；只有以空白／Tab 分隔的完整 `dryrun`／`observe` 載入單詞才會選擇 DRYRUN。
* 完整性／分區表不足仍會自動退回 DRYRUN。`do_filp_open` hook 失敗時標示 UNPROTECTED 並退回 DRYRUN；其他 Hook 失敗時維持 ENFORCE、標示 DEGRADED，並在 `status`／dmesg 列出失敗項目。
* 所有模式切換指令（含 ENFORCE）、所有 OTA／boot 開關與 `reload` 都需要載入時設定的 `key=<secret>`；不隨機生成金鑰，也不記錄明文或雜湊值。`status`／`logs` 不需要金鑰。
* 每次模式切換嘗試都會在 dmesg 記錄結果、原因、UID、PID、comm。
* `status` 列出每個 Hook 的安裝狀態與整體保護狀態。
