# KPM-AntiBrick-Guard（核心級防格機模組）

[English](README.md) | [繁體中文](README_ZH-TW.md) | [简体中文](README_ZH-CN.md)

**KPM-AntiBrick-Guard** 是一款專為 **SukiSU Nova** 與 **APatch** 設計的嚴格核心級防格機 **KernelPatch 模組（KPM）**。本模組直接運作於 Linux 核心系統呼叫（Syscall）與虛擬檔案系統（VFS）層級，全方位防禦惡意格機腳本、隨意切換 A/B 槽位、強行回鎖 Bootloader（BL）以及惡意觸發 9008（EDL）變磚。

---

## 核心防護機制

* **嚴格白名單與執行鏈隔離**：
  * 僅放行核心底層系統進程（`init`、`ueventd`、`vold`、`update_engine`、`recovery`、`snapuserd`）、經過驗證的 `UID 1000` 系統原生元件，以及 `ksud` 主程式本體。
  * **一刀切封殺 Shell 與腳本直譯器**：嚴格禁止所有直譯器（`sh`、`ash`、`bash`、`mksh`、`toybox`、`busybox`、`python` 等）寫入高危分區——即使該 `.sh` 腳本是透過刷入模組（`customize.sh`、`post-fs-data.sh`、`service.sh`）拉起，或已取得第三方 Root 授權，一律在核心層直接攔截。
* **全分區與 A/B 槽位切換保護**：
  * 涵蓋引導與驗證鏈（`boot`、`init_boot`、`vendor_boot`、`recovery`、`vbmeta`、`dtbo`、`pvmfw`）、底層韌體與基帶（`xbl`、`abl`、`tz`、`modem`、`modemst1/2`、`fsg`、`nvram`、`nvdata`、`proinfo`）、動態分區（`super`）與整顆字庫（`sda`–`sdg`、`mmcblk0`），自動完整覆蓋 `_a` 與 `_b` 雙槽位。
  * 封鎖對 `misc`（BCB 控制塊）與 GPT 分區表屬性的非授權寫入，防止惡意腳本隨意切換活躍槽位（Active Slot）而觸發 AVB 防回滾變磚。
* **防惡意「純 Shell 回鎖 Bootloader（BL）」**：
  * 鎖死儲存 BL 解鎖狀態的專屬分區（`devinfo`、`param`、`seccfg`、`frp`、`config`、`persistent`、`misc`）寫入權限，並限制非白名單進程存取 TrustZone 介面（`/dev/qseecom`、`/dev/smcinvoke`），杜絕在 Root 狀態下被強行回鎖 BL 導致無法開機且無法進 Fastboot 救磚的風險。
* **底層繞過手段防禦**：
  * 同時掛鉤 `openat` 與 `openat2`，在檔案開啟後直接比對目標設備號（`dev_t` / `inode->i_rdev`）與真實 VFS 路徑（`d_path`），徹底防範軟連結（`ln -s`）繞過。
  * 攔截非授權建立塊設備節點（`mknodat`）、底層物理擦除指令（`ioctl` `BLKDISCARD` / `BLKSECDISCARD` / `BLKZEROOUT`），以及帶入 `"edl"` 等異常參數的強制重啟（`reboot`）。

---

## 安裝與使用建議

1. 前往本倉庫的 **GitHub Actions** 編譯產物（Artifacts）或 **Releases** 頁面下載編譯好的 `kpm_anti_brick_strict.kpm`。
2. 打開 **SukiSU Nova**（或 APatch），進入 **KPM** 管理頁面。
3. **建議安全測試流程**：
   * 先選擇 **臨時載入（跟隨內核）** 載入 `kpm_anti_brick_strict.kpm`。
   * 透過 `dmesg | grep KPM_ANTI_BRICK` 確認核心日誌與攔截功能運作正常且無異常。
   * 確認穩定後，再選擇 **安裝為核心模組**（透過 `ksud` 動態載入），即可實現開機自動防護。

---

## 注意事項與授權

* 核心層操作具備一定風險，測試前請務必備份原廠 `boot`、`init_boot`、`vbmeta` 以及基帶相關分區（`modemst1`、`modemst2`、`persist`）。
* 本專案採用 **GNU General Public License v2.0 (GPL-2.0)** 開源授權。
