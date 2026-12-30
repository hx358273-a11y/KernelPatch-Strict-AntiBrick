// SPDX-License-Identifier: GPL-2.0-only
/*
 * kpm_anti_brick_strict.c
 *
 * Root-only KernelPatch Module (KPM) that protects the boot chain and the
 * device's low-level identity/security state from accidental or malicious
 * writes initiated by root scripts.
 *
 * Author: zako
 * Target: SukiSU Nova (KernelPatch KPM host) and APatch compatible KPM hosts.
 * Kernel: Linux 5.10 / 5.15 / 6.1 / 6.6 GKI, ARM64.
 *
 * Design notes:
 *  - Parent-chain fields use KernelPatch's task/cred/mm offset tables and
 *    BTF real_parent; ancestor cmdlines use get_task_mm()+access_remote_vm().
 *    File/inode/filename/open_flags offsets come from BTF.  Incomplete
 *    readiness (BTF/offsets/map/init) forces DRYRUN.
 *  - Default mode is ENFORCE.  Only exact whitespace-separated dryrun/observe
 *    load arguments select DRYRUN.  A failed do_filp_open hook is UNPROTECTED
 *    and forces DRYRUN; other hook failures keep ENFORCE as DEGRADED.
 *  - All mode switches and all OTA/boot/reload relaxations require the
 *    load-time key=<secret>.  Mode-switch attempts are audited with
 *    result/reason/uid/pid/comm; key material is never logged.
 *  - All user pointers are read with a kernel copy helper resolved at init;
 *    they are never dereferenced directly.
 *  - Hooks use hook_wrap() on inner kernel C functions (do_filp_open,
 *    vfs_ioctl/ksys_ioctl, kernel_restart, vfs_write, do_mknodat), never
 *    syscall-table hooks.  SukiSU Nova installs Kprobes (BRK) at syscall
 *    handler entries; both inline and fp syscall hooks still travel through
 *    kpm_transit4 on this host and crash.  Inner functions avoid those
 *    entry breakpoints.
 *  - Logs are emitted as one dmesg line with the [KPM_ANTI_BRICK] prefix.
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <linux/printk.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/cred.h>
#include <linux/mm_types.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#include <linux/kallsyms.h>
#include <asm/current.h>
#include <kputils.h>
#include <kbtf.h>

#include <uapi/asm-generic/fcntl.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm-generic/errno.h>
#include <uapi/linux/stat.h>

KPM_NAME("kpm_anti_brick_strict");
KPM_VERSION("1.0.7");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("zako");
KPM_DESCRIPTION("Strict anti-brick KPM: block unauthorized partition writes, slot switches and interpreter abuse");

/*
 * SukiSU Nova's KPM UI reads .kpm.commands.  Each record is 288 bytes:
 * name[32], usage[96], help[160].  Keep the layout packed and aligned(1).
 */
struct kpm_command_decl {
    char name[32];
    char usage[96];
    char help[160];
} __attribute__((packed));

_Static_assert(sizeof(struct kpm_command_decl) == 288, "KPM command record size");

static const struct kpm_command_decl __kpm_commands[] __attribute__((used)) __attribute__((section(".kpm.commands"))) __attribute__((aligned(1))) = {
    { "enforce", "", "Switch to ENFORCE mode (requires key=<secret>)" },
    { "observe", "", "Switch to observe/DRYRUN mode (requires key=<secret>)" },
    { "logs", "", "Show the latest 15 anti-brick log events (deduplicated ALLOW)" },
    { "status", "", "Show hooks/protection state, mode, key state, readiness, partition map and windows" },
};

/* ------------------------------------------------------------------------- */
/* Constants                                                                 */
/* ------------------------------------------------------------------------- */

#define KPM_TAG                 "[KPM_ANTI_BRICK]"
#define KP_PATH_MAX             512
#define KP_ABS_PATH_MAX         768
#define KP_EXE_MAX              256
#define KP_CTX_MAX              128
#define KP_CHAIN_MAX            256
#define KP_CMD_MAX              2048
#define KP_LOG_MAX              1024
#define KP_LOG_RING             15
#define KP_LOG_RING_LINE        112
#define KP_ARG_MAX              256
#define KP_MAX_ARGS             8
#define KP_MAX_CHAIN            6
#define KP_MAX_PARTS            512
#define KP_MAX_NAME             32
#define KP_MAX_ERRNO            4095

#define KP_AT_FDCWD             (-100)
#define KP_MISC_CTRL_OFFSET     2048U
#define KP_MISC_CTRL_SIZE       32U
#define KP_BOOT_CTRL_MAGIC      0x42414342U
#define KP_BOOT_CTRL_VERSION    1U

/*
 * Device-number decoding for the kernel's new (2.6+) dev_t encoding.
 * KernelPatch typedefs dev_t as a 32-bit value.
 */
#define KP_MAJOR(dev) ((u32)(((dev) >> 20) & 0xfffU))
#define KP_MINOR(dev) ((u32)((dev) & 0xfffffU))

/* Protected partition classes. */
enum {
    CAT_BOOT     = BIT(0),
    CAT_MISC     = BIT(1),
    CAT_METADATA = BIT(2),
    CAT_FW       = BIT(3),
    CAT_SUPER    = BIT(4),
    CAT_DISK     = BIT(5),
    CAT_CHAR     = BIT(6),
};

#define CAT_ALL_BLOCK (CAT_BOOT | CAT_MISC | CAT_METADATA | CAT_FW | CAT_SUPER | CAT_DISK)
#define CAT_ALL       (CAT_ALL_BLOCK | CAT_CHAR)

/* Destructive block ioctls (values from include/uapi/linux/fs.h). */
#define KP_IOCTL_BLKDISCARD       0x1277U /* _IO(0x12,119) */
#define KP_IOCTL_BLKDISCARDZEROES 0x127cU /* _IO(0x12,124) */
#define KP_IOCTL_BLKSECDISCARD    0x127dU /* _IO(0x12,125) */
#define KP_IOCTL_BLKZEROOUT       0x127fU /* _IO(0x12,127) */
#define KP_IOCTL_BLKPG            0x1269U /* _IO(0x12,105) */
#define KP_IOCTL_BLKRRPART        0x125fU /* _IO(0x12,95) */
#define KP_IOCTL_SG_IO            0x2285U /* _IOWR('S', 5, sg_io_hdr) */
#define KP_IOCTL_MMC_IOC_CMD      0xc048b300U /* _IOWR(179, 0, mmc_ioc_cmd) */
#define KP_IOCTL_MMC_IOC_MULTI_CMD 0xc008b301U /* _IOWR(179, 1, mmc_ioc_multi_cmd) */

/* ------------------------------------------------------------------------- */
/* Resolved kernel functions                                                 */
/* ------------------------------------------------------------------------- */

struct file;
struct task_struct;

typedef struct file *(*kp_filp_open_t)(const char *, int, umode_t);
typedef void (*kp_fput_t)(struct file *);
typedef char *(*kp_d_path_t)(const void *, char *, int);
typedef struct file *(*kp_fget_t)(int);
typedef long (*kp_kernel_read_t)(struct file *, void *, size_t, loff_t *);
typedef int (*kp_access_remote_vm_t)(struct mm_struct *, unsigned long, void *, int, unsigned int);
typedef unsigned long (*kp_copy_from_user_t)(void *, const void __user *, unsigned long);
typedef long long (*kp_time_seconds_t)(void);
typedef int (*kp_getprocattr_t)(struct task_struct *, const char *, const char *, char **);
typedef void (*kp_kfree_t)(const void *);

static kp_filp_open_t       p_filp_open;
static kp_fput_t            p_fput;
static kp_d_path_t          p_d_path;
static kp_fget_t            p_fget;
static kp_kernel_read_t     p_kernel_read;
static kp_copy_from_user_t  p_copy_from_user;
static kp_time_seconds_t    p_time_seconds;
static kp_getprocattr_t     p_getprocattr;
static kp_kfree_t           p_kfree;
static kp_access_remote_vm_t p_access_remote_vm;

/* ------------------------------------------------------------------------- */
/* BTF-derived offsets and module state                                      */
/* ------------------------------------------------------------------------- */

static long g_off_file_f_path = -1;
static long g_off_file_f_inode = -1;
static long g_off_file_f_pos = -1;
static long g_off_inode_i_mode = -1;
static long g_off_inode_i_rdev = -1;
static long g_off_filename_name = -1;
static long g_off_open_flags_open_flag = -1;
static long g_off_task_real_parent = -1;

static bool g_btf_ok;
static bool g_ready;                 /* full open/ioctl/name resolution path */
static bool g_slot_guard_supported;  /* misc metadata write guard can work */
static bool g_misc_valid;
static bool g_dryrun = false;        /* default ENFORCE; dryrun/observe load word opts into log-only */
static bool g_init_incomplete;       /* readiness/map incomplete; forces DRYRUN */
static bool g_map_ready;
static bool g_selinux_ok;
static bool g_hook_open, g_hook_mknodat, g_hook_ioctl, g_hook_reboot, g_hook_write;
static void *g_fn_do_filp_open, *g_fn_do_mknodat;
static void *g_fn_vfs_ioctl, *g_fn_ksys_ioctl;
static void *g_fn_kernel_restart, *g_fn_vfs_write;
static void *g_ioctl_hook_func, *g_ioctl_hook_before;

static u8  g_misc_ctrl[KP_MISC_CTRL_SIZE];
static u32 g_misc_prio[4];
static u32 g_misc_dev;
static bool g_misc_dev_known;

static unsigned long long g_seq;
static unsigned long long g_ota_until;
static unsigned long long g_boot_arm_until;
static u64 g_load_nonce;

struct kp_log_ring_entry {
    char line[KP_LOG_RING_LINE];
    char key[96];
    unsigned int count;
    bool is_block;
};
static struct kp_log_ring_entry g_log_ring[KP_LOG_RING];
static unsigned int g_log_ring_count;
static int g_log_ring_lock;
static int g_proc_err_count;
static const char *g_proc_err_what;
static long g_proc_err_code;
static bool g_key_set;
static u64 g_key_hash;

struct part_entry {
    u32  dev;
    u8   cat;
    bool is_char;
    bool present;
    char name[KP_MAX_NAME];
};

static struct part_entry g_parts[KP_MAX_PARTS];
static int g_part_count;

struct part_def {
    const char *name;
    u8 cat;
};

struct proc_info {
    uid_t uid;
    int   pid;
    int   ppid;
    char  comm[32];
    char  exe[KP_EXE_MAX];
    char  sctx[KP_CTX_MAX];
};

struct target_info {
    u32  dev;
    u8   cat;
    bool is_char;
    bool dev_known;
    char name[KP_MAX_NAME];
};

/* ------------------------------------------------------------------------- */
/* Small freestanding helpers                                                */
/* ------------------------------------------------------------------------- */

static size_t kp_strlen(const char *s)
{
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int kp_strcmp(const char *a, const char *b)
{
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static int kp_strncmp(const char *a, const char *b, size_t n)
{
    size_t i = 0;
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (i < n && a[i] && a[i] == b[i]) i++;
    if (i == n) return 0;
    return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
}

static void kp_strlcpy(char *dst, const char *src, size_t n)
{
    size_t i = 0;
    if (!dst || n == 0) return;
    if (!src) {
        dst[0] = 0;
        return;
    }
    while (i + 1 < n && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static char *kp_strrchr(const char *s, int c)
{
    const char *last = NULL;
    if (!s) return NULL;
    while (*s) {
        if (*s == (char)c) last = s;
        s++;
    }
    if (c == 0) return (char *)s;
    return (char *)last;
}

static char *kp_strstr(const char *hay, const char *needle)
{
    size_t n;
    if (!hay || !needle) return NULL;
    n = kp_strlen(needle);
    if (n == 0) return (char *)hay;
    while (*hay) {
        if (kp_strncmp(hay, needle, n) == 0) return (char *)hay;
        hay++;
    }
    return NULL;
}

static bool kp_starts_with(const char *s, const char *prefix)
{
    if (!s || !prefix) return false;
    return kp_strncmp(s, prefix, kp_strlen(prefix)) == 0;
}

static bool kp_ends_with(const char *s, const char *suffix)
{
    size_t ls, lf;
    if (!s || !suffix) return false;
    ls = kp_strlen(s);
    lf = kp_strlen(suffix);
    if (lf > ls) return false;
    return kp_strcmp(s + ls - lf, suffix) == 0;
}

static bool kp_is_app_process_exe(const char *exe)
{
    if (!exe || !exe[0]) return false;
    if (kp_strcmp(exe, "/system/bin/app_process64") == 0 ||
        kp_strcmp(exe, "/system/bin/app_process32") == 0 ||
        kp_strcmp(exe, "/system/bin/app_process") == 0)
        return true;
    if (kp_starts_with(exe, "/apex/com.android.art") &&
        (kp_ends_with(exe, "/bin/app_process64") ||
         kp_ends_with(exe, "/bin/app_process32") ||
         kp_ends_with(exe, "/bin/app_process")))
        return true;
    return false;
}

static bool kp_contains(const char *s, const char *needle)
{
    return kp_strstr(s, needle) != NULL;
}

static void kp_memzero(void *p, size_t n)
{
    unsigned char *b = (unsigned char *)p;
    while (n--) *b++ = 0;
}

static void kp_memcopy(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
}

static bool kp_is_err(const void *p)
{
    unsigned long v = (unsigned long)p;
    return v >= (unsigned long)-KP_MAX_ERRNO;
}

static u32 kp_get_u32(const void *p)
{
    const u8 *b = (const u8 *)p;
    return ((u32)b[0]) | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}

static void kp_appendf(char *buf, int *off, int size, const char *fmt, ...)
{
    va_list ap;
    int r;
    if (!buf || !off || *off < 0 || *off >= size) return;
    va_start(ap, fmt);
    r = vsnprintf(buf + *off, (size_t)(size - *off), fmt, ap);
    va_end(ap);
    if (r < 0) return;
    if (r >= size - *off) *off = size - 1;
    else *off += r;
}

static long kp_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return (long)r;
}

static int kp_parse_int(const char *s)
{
    int v = 0;
    if (!s || !*s) return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
    }
    return v;
}

/* ------------------------------------------------------------------------- */
/* Symbol resolution                                                         */
/* ------------------------------------------------------------------------- */

static void *kp_lookup_symbol(const char *name)
{
    unsigned long addr;
    char tmp[128];

    if (!name || !kallsyms_lookup_name) return NULL;
    addr = kallsyms_lookup_name(name);
    if (addr) return (void *)addr;

    /* Some kernels expose CFI jump tables under a .cfi_jt suffix. */
    kp_snprintf(tmp, sizeof(tmp), "%s.cfi_jt", name);
    addr = kallsyms_lookup_name(tmp);
    return (void *)addr;
}

static void kp_init_functions(void)
{
    p_filp_open = (kp_filp_open_t)kp_lookup_symbol("filp_open");
    p_fput = (kp_fput_t)kp_lookup_symbol("fput");
    p_d_path = (kp_d_path_t)kp_lookup_symbol("d_path");
    p_fget = (kp_fget_t)kp_lookup_symbol("fget");
    p_kernel_read = (kp_kernel_read_t)kp_lookup_symbol("kernel_read");
    p_time_seconds = (kp_time_seconds_t)kp_lookup_symbol("ktime_get_real_seconds");
    p_getprocattr = (kp_getprocattr_t)kp_lookup_symbol("security_getprocattr");
    p_kfree = (kp_kfree_t)kp_lookup_symbol("kfree");
    p_access_remote_vm = (kp_access_remote_vm_t)kp_lookup_symbol("access_remote_vm");

    p_copy_from_user = (kp_copy_from_user_t)kp_lookup_symbol("_copy_from_user");
    if (!p_copy_from_user)
        p_copy_from_user = (kp_copy_from_user_t)kp_lookup_symbol("copy_from_user");

    /* Inner kernel functions hooked via hook_wrap(), never syscall table hooks. */
    g_fn_do_filp_open = kp_lookup_symbol("do_filp_open");
    g_fn_do_mknodat = kp_lookup_symbol("do_mknodat");
    g_fn_vfs_ioctl = kp_lookup_symbol("vfs_ioctl");
    g_fn_ksys_ioctl = kp_lookup_symbol("ksys_ioctl");
    g_fn_kernel_restart = kp_lookup_symbol("kernel_restart");
    g_fn_vfs_write = kp_lookup_symbol("vfs_write");
}

static void kp_init_offsets(void)
{
    g_btf_ok = kp_btf_available() ? true : false;
    if (!g_btf_ok) return;

    g_off_file_f_path = kp_btf_member_offset("file", "f_path");
    g_off_file_f_inode = kp_btf_member_offset("file", "f_inode");
    g_off_file_f_pos = kp_btf_member_offset("file", "f_pos");
    g_off_inode_i_mode = kp_btf_member_offset("inode", "i_mode");
    g_off_inode_i_rdev = kp_btf_member_offset("inode", "i_rdev");
    g_off_filename_name = kp_btf_member_offset("filename", "name");
    g_off_open_flags_open_flag = kp_btf_member_offset("open_flags", "open_flag");
    g_off_task_real_parent = kp_btf_member_offset("task_struct", "real_parent");

    if (g_off_file_f_path < 0 || g_off_file_f_inode < 0 ||
        g_off_inode_i_mode < 0 || g_off_inode_i_rdev < 0 ||
        g_off_filename_name < 0 || g_off_open_flags_open_flag < 0 ||
        g_off_task_real_parent < 0) {
        g_btf_ok = false;
    }
}

/* ------------------------------------------------------------------------- */
/* Reading file / inode information through BTF offsets                      */
/* ------------------------------------------------------------------------- */

static bool kp_file_target(struct file *f, u32 *dev, u32 *mode,
                           char *resolved, int resolved_len)
{
    void *inode;

    if (!f || g_off_file_f_inode < 0 ||
        g_off_inode_i_mode < 0 || g_off_inode_i_rdev < 0) {
        return false;
    }

    inode = *(void **)((char *)f + g_off_file_f_inode);
    if (!inode) return false;

    if (mode) *mode = (u32)*(u16 *)((char *)inode + g_off_inode_i_mode);
    if (dev) *dev = *(u32 *)((char *)inode + g_off_inode_i_rdev);

    if (resolved && resolved_len > 0) {
        resolved[0] = 0;
        if (g_off_file_f_path >= 0 && p_d_path) {
            char *p = p_d_path((char *)f + g_off_file_f_path, resolved, resolved_len);
            if (p && !kp_is_err(p)) {
                if (p != resolved) {
                    int i = 0;
                    while (i + 1 < resolved_len && p[i]) {
                        resolved[i] = p[i];
                        i++;
                    }
                    resolved[i] = 0;
                }
            } else {
                resolved[0] = 0;
            }
        }
    }

    return true;
}

static bool kp_open_target(const char *abs_path, u32 *dev, u32 *mode,
                           char *resolved, int resolved_len)
{
    struct file *f;
    bool ok;

    if (!p_filp_open || !p_fput) return false;
    f = p_filp_open(abs_path, O_PATH | O_CLOEXEC, 0);
    if (kp_is_err(f)) return false;

    ok = kp_file_target(f, dev, mode, resolved, resolved_len);
    p_fput(f);
    return ok;
}

static void kp_get_current_exe(char *out, size_t n)
{
    u32 dev = 0, mode = 0;
    char tmp[KP_ABS_PATH_MAX];

    if (!out || n == 0) return;
    out[0] = 0;
    if (!g_ready) return;

    if (kp_open_target("/proc/thread-self/exe", &dev, &mode, tmp, sizeof(tmp))) {
        kp_strlcpy(out, tmp, n);
    }
}

static bool kp_kernel_read_available(void)
{
    return p_kernel_read != NULL || kfunc(kernel_read) != NULL;
}

static long kp_kernel_read(struct file *f, void *buf, size_t n, loff_t *pos)
{
    if (p_kernel_read) return p_kernel_read(f, buf, n, pos);
    return kernel_read(f, buf, n, pos);
}

static void kp_get_current_scontext(char *out, size_t n)
{
    struct file *f;
    loff_t pos = 0;
    long r;

    if (!out || n == 0) return;
    out[0] = 0;

    if (p_filp_open && p_fput && kp_kernel_read_available()) {
        f = p_filp_open("/proc/thread-self/attr/current", O_RDONLY | O_CLOEXEC, 0);
        if (!kp_is_err(f)) {
            r = kp_kernel_read(f, out, n - 1, &pos);
            p_fput(f);
            if (r > 0) {
                out[r] = 0;
                /* strip trailing newline / spaces */
                while (r > 0 && (out[r - 1] == '\n' || out[r - 1] == '\r' || out[r - 1] == ' ')) {
                    out[r - 1] = 0;
                    r--;
                }
                if (out[0]) return;
            }
        }
    }

    /* Fallback used on kernels where /proc/<tid>/attr/current is unavailable. */
    if (p_getprocattr && p_kfree) {
        char *val = NULL;
        int len = p_getprocattr(current, "selinux", "current", &val);
        if (len > 0 && val) {
            kp_strlcpy(out, val, n);
            p_kfree(val);
            if (out[0]) return;
        } else if (val) {
            p_kfree(val);
        }
    }

    kp_strlcpy(out, "unknown", n);
}

static long kp_get_current_pid(void)
{
    if (task_struct_offset.pid_offset > 0)
        return *(int *)((char *)current + task_struct_offset.pid_offset);
    return -1;
}

struct status_info {
    char name[32];
    int ppid;
    unsigned int uid;
};

static void kp_proc_error(const char *what, const char *path, long err)
{
    g_proc_err_what = what ? what : "?";
    g_proc_err_code = err;
    if (g_proc_err_count >= 8) return;
    g_proc_err_count++;
    pr_warn(KPM_TAG " proc %s failed: path=%s err=%ld\n",
            g_proc_err_what, path ? path : "?", err);
}

static long kp_read_one_path(const char *path, char *buf, size_t n)
{
    struct file *f;
    loff_t pos = 0;
    long r;

    if (!path || !buf || n < 2) return 0;
    if (!p_filp_open || !p_fput || !kp_kernel_read_available()) {
        kp_proc_error("fn-null", path, 0);
        return 0;
    }
    f = p_filp_open(path, O_RDONLY | O_CLOEXEC, 0);
    if (kp_is_err(f)) {
        kp_proc_error("open", path, (long)f);
        return 0;
    }
    r = kp_kernel_read(f, buf, n - 1, &pos);
    p_fput(f);
    if (r <= 0) {
        kp_proc_error("read", path, r);
        buf[0] = 0;
        return 0;
    }
    buf[r] = 0;
    return r;
}

static long kp_read_pid_file(long pid, const char *name, char *buf, size_t n)
{
    char path[96];
    long r;

    if (!name || !buf || n < 2) return 0;
    kp_snprintf(path, sizeof(path), "/proc/%ld/%s", pid, name);
    r = kp_read_one_path(path, buf, n);
    if (r > 0) return r;

    /* Some vendor domains cannot open /proc/<global-pid>; thread-self is
     * always this task and avoids the PID-namespace/proc-visibility mismatch. */
    if (pid == kp_get_current_pid()) {
        kp_snprintf(path, sizeof(path), "/proc/thread-self/%s", name);
        r = kp_read_one_path(path, buf, n);
        if (r > 0) return r;
    }
    return 0;
}

static long kp_read_mm_cmdline(struct mm_struct *mm, char *buf, size_t n)
{
    unsigned long start, end, len;
    int r;

    if (!mm || !buf || n < 2 || !p_access_remote_vm) return 0;
    start = *(unsigned long *)((char *)mm + mm_struct_offset.arg_start_offset);
    end = *(unsigned long *)((char *)mm + mm_struct_offset.arg_end_offset);
    if (!start || end <= start) return 0;
    len = end - start;
    if (len > n - 1) len = n - 1;
    if (len > 0x7fffffffUL) len = 0x7fffffffUL;
    r = p_access_remote_vm(mm, start, buf, (int)len, 0);
    if (r <= 0) {
        buf[0] = 0;
        return 0;
    }
    buf[r] = 0;
    return r;
}

static long kp_read_cmdline_pid(long pid, char *buf, size_t n)
{
    struct task_struct *task;
    struct mm_struct *mm;
    long r;

    if (!buf || n < 2 || pid <= 0) return 0;
    rcu_read_lock();
    task = find_task_by_vpid((pid_t)pid);
    if (!task) {
        rcu_read_unlock();
        return 0;
    }
    mm = get_task_mm(task);
    rcu_read_unlock();
    if (!mm) return 0;
    r = kp_read_mm_cmdline(mm, buf, n);
    mmput(mm);
    return r;
}

static bool kp_parse_status(const char *buf, long len, struct status_info *si)
{
    long i = 0;

    if (!buf || !si || len <= 0) return false;
    kp_memzero(si, sizeof(*si));
    si->ppid = -1;
    si->uid = ~0U;

    while (i < len) {
        const char *line = buf + i;
        long l = 0;
        while (i + l < len && line[l] != '\n') l++;

        if (kp_starts_with(line, "Name:")) {
            const char *v = line + 5;
            int j = 0;
            while (v < line + l && (*v == ' ' || *v == '\t')) v++;
            while (v < line + l && j + 1 < (int)sizeof(si->name)) {
                si->name[j++] = *v++;
            }
            si->name[j] = 0;
        } else if (kp_starts_with(line, "PPid:")) {
            const char *v = line + 5;
            int vppid = 0;
            while (v < line + l && (*v == ' ' || *v == '\t')) v++;
            while (v < line + l && *v >= '0' && *v <= '9') {
                vppid = vppid * 10 + (*v - '0');
                v++;
            }
            si->ppid = vppid;
        } else if (kp_starts_with(line, "Uid:")) {
            const char *v = line + 4;
            unsigned int uid = 0;
            while (v < line + l && (*v == ' ' || *v == '\t')) v++;
            while (v < line + l && *v >= '0' && *v <= '9') {
                uid = uid * 10U + (unsigned int)(*v - '0');
                v++;
            }
            si->uid = uid;
        }

        i += l + 1;
    }
    return si->ppid >= 0;
}

static bool kp_task_status(struct task_struct *task, struct status_info *si)
{
    struct task_struct *parent;
    const struct cred *cred;

    if (!task || !si) return false;
    kp_memzero(si, sizeof(*si));
    si->ppid = -1;
    si->uid = ~0U;
    kp_strlcpy(si->name, get_task_comm(task), sizeof(si->name));
    parent = *(struct task_struct **)((char *)task + g_off_task_real_parent);
    if (parent)
        si->ppid = *(int *)((char *)parent + task_struct_offset.pid_offset);
    cred = *(const struct cred **)((char *)task + task_struct_offset.cred_offset);
    if (cred)
        si->uid = *(unsigned int *)((char *)cred + cred_offset.uid_offset);
    return true;
}

static bool kp_get_status(long pid, struct status_info *si)
{
    struct task_struct *task;
    bool ok = false;
    char buf[512];
    long r;

    if (!si || pid <= 0) return false;
    if (g_off_task_real_parent >= 0) {
        rcu_read_lock();
        task = find_task_by_vpid((pid_t)pid);
        if (task) ok = kp_task_status(task, si);
        rcu_read_unlock();
        if (ok) return true;
    }
    r = kp_read_pid_file(pid, "status", buf, sizeof(buf));
    if (r <= 0) return false;
    if (!kp_parse_status(buf, r, si)) {
        kp_proc_error("parse", "status", r);
        return false;
    }
    return true;
}

static bool kp_get_ppid(long pid, int *ppid)
{
    struct status_info si;
    if (!ppid || !kp_get_status(pid, &si)) return false;
    *ppid = si.ppid;
    return true;
}

static void kp_build_chain(char *out, size_t n)
{
    long pid = kp_get_current_pid();
    int off = 0;
    int i;

    if (!out || n == 0) return;
    out[0] = 0;

    for (i = 0; i < KP_MAX_CHAIN && pid > 0; i++) {
        struct status_info si;
        if (!kp_get_status(pid, &si)) break;
        kp_appendf(out, &off, (int)n, "%s%s(%ld)", i ? "->" : "",
                   si.name[0] ? si.name : "?", pid);
        if (si.ppid <= 0 || si.ppid == pid) break;
        pid = si.ppid;
    }

    if (!out[0]) {
        const char *comm = get_task_comm(current);
        kp_appendf(out, &off, (int)n, "%s(%ld)",
                   (comm && comm[0]) ? comm : "?", kp_get_current_pid());
    }
    if (!out[0]) kp_strlcpy(out, "unknown", n);
}

static long kp_read_thread_cmdline(char *buf, size_t n)
{
    long pid = kp_get_current_pid();
    if (pid < 0) return 0;
    return kp_read_cmdline_pid(pid, buf, n);
}

static bool kp_cmdline_arg_is(const char *buf, long len, int index, const char *want)
{
    int idx = 0;
    long i = 0;

    if (!buf || !want || len <= 0) return false;
    while (i < len) {
        const char *arg = buf + i;
        long alen = 0;
        while (i + alen < len && arg[alen]) alen++;
        if (idx == index) {
            return kp_strcmp(arg, want) == 0;
        }
        idx++;
        i += alen + 1;
        if (idx > index + 1) break;
    }
    return false;
}

static bool kp_cmdline_has_arg(const char *buf, long len, const char *want)
{
    long i = 0;

    if (!buf || !want || len <= 0) return false;
    while (i < len) {
        const char *arg = buf + i;
        long alen = 0;
        while (i + alen < len && arg[alen]) alen++;
        if (kp_strcmp(arg, want) == 0) return true;
        i += alen + 1;
    }
    return false;
}

static bool kp_cmdline_has_substr(const char *buf, long len, const char *needle)
{
    long i = 0;

    if (!buf || !needle || len <= 0) return false;
    while (i < len) {
        const char *arg = buf + i;
        long alen = 0;
        while (i + alen < len && arg[alen]) alen++;
        if (kp_contains(arg, needle)) return true;
        i += alen + 1;
    }
    return false;
}

static void kp_get_current_argv1(char *out, size_t n)
{
    char buf[KP_PATH_MAX];
    long len;

    if (!out || n == 0) return;
    out[0] = 0;
    len = kp_read_thread_cmdline(buf, sizeof(buf));
    if (len <= 0) return;
    {
        long i = 0;
        int idx = 0;
        while (i < len) {
            const char *arg = buf + i;
            long alen = 0;
            while (i + alen < len && arg[alen]) alen++;
            if (idx == 1) {
                kp_strlcpy(out, arg, n);
                return;
            }
            idx++;
            i += alen + 1;
        }
    }
}

static void kp_get_task_exe_pid(long pid, char *out, size_t n)
{
    struct file *f;
    char path[64];
    u32 dev = 0, mode = 0;
    char resolved[KP_ABS_PATH_MAX];

    if (!out || n == 0) return;
    out[0] = 0;
    if (!p_filp_open || !p_fput || g_off_file_f_path < 0) return;
    kp_snprintf(path, sizeof(path), "/proc/%ld/exe", pid);
    f = p_filp_open(path, O_PATH | O_CLOEXEC, 0);
    if (kp_is_err(f)) return;
    if (kp_file_target(f, &dev, &mode, resolved, sizeof(resolved)))
        kp_strlcpy(out, resolved, n);
    p_fput(f);
}

static bool kp_cmdline_has_script_path(const char *cmd, long clen)
{
    return kp_cmdline_has_substr(cmd, clen, "/data/adb/modules") ||
           kp_cmdline_has_substr(cmd, clen, "/data/adb/post-fs-data.d") ||
           kp_cmdline_has_substr(cmd, clen, "/data/adb/service.d");
}

static bool kp_is_ksud_path(const char *exe);

static bool kp_ancestor_is_ksud_module(const char *exe, const char *cmd, long clen)
{
    if (!exe || !kp_is_ksud_path(exe)) return false;
    if (clen <= 0) return false;
    return kp_cmdline_arg_is(cmd, clen, 1, "module");
}

static bool kp_manager_pkg_name(const char *s)
{
    if (!s || !s[0]) return false;
    if (kp_strcmp(s, "com.sukisu.nova") == 0) return true;
    if (kp_strcmp(s, "com.sukisu.nova.pr") == 0) return true;
    if (kp_starts_with(s, "com.sukisu.nova:")) return true;
    if (kp_starts_with(s, "com.sukisu.nova.pr:")) return true;
    return false;
}

/*
 * The manager App must be a normal zygote child.  A root-launched
 * app_process with a spoofed nice name has no zygote parent and must not
 * unlock the direct-install exception.
 */
static bool kp_parent_is_zygote(long pid)
{
    int ppid = -1;
    int zppid = -1;
    char exe[KP_EXE_MAX];
    char cmd[KP_PATH_MAX];
    long len;

    if (!kp_get_ppid(pid, &ppid) || ppid <= 0) return false;
    if (!kp_get_ppid(ppid, &zppid) || zppid != 1) return false;
    kp_get_task_exe_pid(ppid, exe, sizeof(exe));
    if (!kp_is_app_process_exe(exe)) return false;
    len = kp_read_cmdline_pid(ppid, cmd, sizeof(cmd));
    return len > 0 && kp_cmdline_has_arg(cmd, len, "--zygote");
}

/*
 * The SukiSU Nova manager runs ksud/libksud.so from its root shell.  Walking
 * the process parent chain and finding the manager app process distinguishes
 * a user-initiated UI operation from a module script launched by ksud at boot
 * (whose ancestors are init/ksud, not an app process).
 */
static bool kp_ancestor_is_manager(void)
{
    long pid = kp_get_current_pid();
    struct status_info si;
    int i;

    if (pid <= 0) return false;
    if (!kp_get_status(pid, &si)) return false;

    for (i = 0; i < 8; i++) {
        char exe[KP_EXE_MAX];
        char cmd[KP_EXE_MAX];
        long clen;
        bool is_app = false;

        if (si.ppid <= 0 || si.ppid == pid) break;
        pid = si.ppid;
        if (!kp_get_status(pid, &si)) break;

        kp_get_task_exe_pid(pid, exe, sizeof(exe));
        clen = kp_read_cmdline_pid(pid, cmd, sizeof(cmd));

        /*
         * A script under /data/adb/modules (including modules_update),
         * post-fs-data.d or service.d is not a user click on the manager's
         * "direct install" action, even if a manager app is an ancestor.
         */
        if (clen > 0 && kp_cmdline_has_script_path(cmd, clen))
            return false;
        if (kp_ancestor_is_ksud_module(exe, cmd, clen))
            return false;

        if (kp_is_app_process_exe(exe))
            is_app = true;

        if (is_app && (si.uid == 1000U || si.uid >= 10000U)) {
            /*
             * Android app_process normally carries the package in argv[0].
             * If it does, require an exact manager package name; otherwise
             * fall back to the truncated comm/status name only for the
             * app_process command line.
             */
            if (clen > 0 && kp_starts_with(cmd, "com.sukisu.nova")) {
                if (kp_parent_is_zygote(pid) && kp_manager_pkg_name(cmd))
                    return true;
            } else if (clen > 0 &&
                       (kp_starts_with(cmd, "/system/bin/app_process") ||
                        kp_starts_with(cmd, "/apex/com.android.art")) &&
                       kp_parent_is_zygote(pid) &&
                       kp_manager_pkg_name(si.name)) {
                return true;
            }
        }
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* Protected partition tables                                                */
/* ------------------------------------------------------------------------- */

static const struct part_def g_part_defs[] = {
    /* Boot / verification chain */
    { "boot", CAT_BOOT },
    { "init_boot", CAT_BOOT },
    { "vendor_boot", CAT_BOOT },
    { "vendor_kernel_boot", CAT_BOOT },
    { "recovery", CAT_BOOT },
    { "vbmeta", CAT_BOOT },
    { "vbmeta_system", CAT_BOOT },
    { "vbmeta_vendor", CAT_BOOT },
    { "dtbo", CAT_BOOT },
    { "pvmfw", CAT_BOOT },

    /* Boot-control / persistent identity state */
    { "misc", CAT_MISC },
    { "para", CAT_MISC },
    { "frp", CAT_MISC },
    { "config", CAT_MISC },
    { "persistent", CAT_MISC },
    { "persist", CAT_MISC },
    { "persistbak", CAT_MISC },
    { "devinfo", CAT_MISC },
    { "param", CAT_MISC },
    { "seccfg", CAT_MISC },
    { "secdata", CAT_MISC },
    { "ssd", CAT_MISC },
    { "ocdt", CAT_MISC },

    /* Metadata / filesystem maintenance */
    { "metadata", CAT_METADATA },

    /* Qualcomm firmware */
    { "xbl", CAT_FW },
    { "xbl_config", CAT_FW },
    { "xbl_ramdump", CAT_FW },
    { "abl", CAT_FW },
    { "tz", CAT_FW },
    { "hyp", CAT_FW },
    { "devcfg", CAT_FW },
    { "aop", CAT_FW },
    { "aop_config", CAT_FW },
    { "keymaster", CAT_FW },
    { "cmnlib", CAT_FW },
    { "cmnlib64", CAT_FW },
    { "qupfw", CAT_FW },
    { "uefi", CAT_FW },
    { "uefisecapp", CAT_FW },
    { "imagefv", CAT_FW },
    { "shrm", CAT_FW },
    { "cpucp", CAT_FW },
    { "featenabler", CAT_FW },
    { "multiimgoem", CAT_FW },
    { "multiimgqti", CAT_FW },
    { "storsec", CAT_FW },
    { "limits", CAT_FW },
    { "dsp", CAT_FW },
    { "bluetooth", CAT_FW },

    /* MediaTek firmware */
    { "preloader", CAT_FW },
    { "lk", CAT_FW },
    { "tee", CAT_FW },
    { "tee1", CAT_FW },
    { "tee2", CAT_FW },
    { "gz", CAT_FW },
    { "scp", CAT_FW },
    { "sspm", CAT_FW },
    { "spmfw", CAT_FW },
    { "md1img", CAT_FW },
    { "dpm", CAT_FW },
    { "mcupm", CAT_FW },
    { "pi_img", CAT_FW },
    { "efuse", CAT_FW },
    { "sec1", CAT_FW },
    { "otp", CAT_FW },

    /* Baseband / calibration */
    { "modem", CAT_FW },
    { "modemst1", CAT_FW },
    { "modemst2", CAT_FW },
    { "fsg", CAT_FW },
    { "fsc", CAT_FW },
    { "nvram", CAT_FW },
    { "nvdata", CAT_FW },
    { "nvcfg", CAT_FW },
    { "protect1", CAT_FW },
    { "protect2", CAT_FW },
    { "proinfo", CAT_FW },

    /* Dynamic partitions */
    { "super", CAT_SUPER },

    /* Partition tables and whole disks */
    { "pgpt", CAT_DISK },
    { "sgpt", CAT_DISK },
    { "sda", CAT_DISK },
    { "sdb", CAT_DISK },
    { "sdc", CAT_DISK },
    { "sdd", CAT_DISK },
    { "sde", CAT_DISK },
    { "sdf", CAT_DISK },
    { "sdg", CAT_DISK },
    { "sdh", CAT_DISK },
    { "mmcblk0", CAT_DISK },
    { "mmcblk0boot0", CAT_DISK },
    { "mmcblk0boot1", CAT_DISK },

    /* Restricted character devices (defanged by rdev / VFS path) */
    { "qseecom", CAT_CHAR },
    { "smcinvoke", CAT_CHAR },
};

static const int g_part_def_count = (int)(sizeof(g_part_defs) / sizeof(g_part_defs[0]));

static bool kp_name_has_suffix(const char *name)
{
    size_t n;
    if (!name) return false;
    n = kp_strlen(name);
    if (n < 3) return false;
    return (name[n - 2] == '_' && (name[n - 1] == 'a' || name[n - 1] == 'b'));
}

static void kp_part_add(u32 dev, const char *name, u8 cat, bool is_char)
{
    int i;
    char clean[KP_MAX_NAME];

    if (!name || !name[0]) return;
    kp_strlcpy(clean, name, sizeof(clean));

    for (i = 0; i < g_part_count; i++) {
        if (g_parts[i].dev == dev && g_parts[i].is_char == is_char) {
            /* Prefer a name that explicitly carries the A/B slot suffix. */
            if (!kp_name_has_suffix(g_parts[i].name) && kp_name_has_suffix(clean))
                kp_strlcpy(g_parts[i].name, clean, sizeof(g_parts[i].name));
            g_parts[i].cat |= cat;
            g_parts[i].present = true;
            return;
        }
    }

    if (g_part_count >= KP_MAX_PARTS) {
        pr_warn(KPM_TAG " partition table full, dropping %s\n", clean);
        return;
    }

    g_parts[g_part_count].dev = dev;
    g_parts[g_part_count].cat = cat;
    g_parts[g_part_count].is_char = is_char;
    g_parts[g_part_count].present = true;
    kp_strlcpy(g_parts[g_part_count].name, clean, sizeof(g_parts[g_part_count].name));
    g_part_count++;
}

static struct part_entry *kp_part_find(u32 dev, bool is_char)
{
    int i;
    for (i = 0; i < g_part_count; i++) {
        if (g_parts[i].dev == dev && g_parts[i].is_char == is_char)
            return &g_parts[i];
    }
    return NULL;
}

static u8 kp_lookup_def(const char *base)
{
    int i;
    if (!base || !base[0]) return 0;
    for (i = 0; i < g_part_def_count; i++) {
        if (kp_strcmp(g_part_defs[i].name, base) == 0)
            return g_part_defs[i].cat;
    }
    return 0;
}

static bool kp_lookup_name_ex(const char *path, char *disp, size_t disp_len,
                              u8 *cat, bool *is_char, bool require_dev_path,
                              u8 accept_mask)
{
    const char *slash, *name;
    char base[KP_MAX_NAME];
    size_t len;
    u8 c;

    if (!path || !path[0]) return false;
    slash = kp_strrchr(path, '/');
    name = slash ? slash + 1 : path;
    len = kp_strlen(name);
    if (len == 0 || len >= sizeof(base)) return false;

    kp_strlcpy(base, name, sizeof(base));
    if (kp_name_has_suffix(base))
        base[kp_strlen(base) - 2] = 0;

    c = kp_lookup_def(base);
    if (!c) return false;
    if (accept_mask && !(c & accept_mask)) return false;

    /*
     * Textual matching for unresolved paths is only accepted when the path
     * really lives under /dev, preventing false positives on ordinary files
     * named "boot".  If the caller already opened the inode and verified it
     * is a device, the /dev prefix is not required.
     */
    if (require_dev_path && !kp_contains(path, "/dev/")) return false;

    if (disp && disp_len) kp_strlcpy(disp, name, disp_len);
    if (cat) *cat = c;
    if (is_char) *is_char = (c == CAT_CHAR);
    return true;
}

static bool kp_lookup_name(const char *path, char *disp, size_t disp_len,
                           u8 *cat, bool *is_char)
{
    return kp_lookup_name_ex(path, disp, disp_len, cat, is_char, true, CAT_ALL);
}

/* Scan /dev/block/by-name and the device-tree aliases, storing dev_t values. */
static void kp_try_add_block(const char *path, const char *name, u8 cat)
{
    u32 dev = 0, mode = 0;

    if (!kp_open_target(path, &dev, &mode, NULL, 0))
        return;
    if (!S_ISBLK(mode)) return;
    kp_part_add(dev, name, cat, false);
}

static void kp_try_add_char(const char *path, const char *name)
{
    u32 dev = 0, mode = 0;

    if (!kp_open_target(path, &dev, &mode, NULL, 0))
        return;
    if (!S_ISCHR(mode)) return;
    kp_part_add(dev, name, CAT_CHAR, true);
}

static void kp_build_part_map(void)
{
    static const char *const by_name_dirs[] = {
        "/dev/block/by-name/",
        "/dev/block/bootdevice/by-name/",
    };
    static const char *const slot_suffixes[] = { "", "_a", "_b" };
    char path[KP_ABS_PATH_MAX];
    int i, d, s;

    g_part_count = 0;
    g_map_ready = false;
    g_misc_dev_known = false;
    if (!g_btf_ok) return;

    for (i = 0; i < g_part_def_count; i++) {
        const struct part_def *pd = &g_part_defs[i];

        if (pd->cat == CAT_CHAR) {
            kp_snprintf(path, sizeof(path), "/dev/%s", pd->name);
            kp_try_add_char(path, pd->name);
            continue;
        }

        for (d = 0; d < (int)(sizeof(by_name_dirs) / sizeof(by_name_dirs[0])); d++) {
            int scount = (pd->cat == CAT_DISK) ? 1 : 3;
            for (s = 0; s < scount; s++) {
                kp_snprintf(path, sizeof(path), "%s%s%s", by_name_dirs[d],
                            pd->name, slot_suffixes[s]);
                kp_try_add_block(path, pd->name, pd->cat);
            }
        }

        if (pd->cat == CAT_DISK) {
            kp_snprintf(path, sizeof(path), "/dev/block/%s", pd->name);
            kp_try_add_block(path, pd->name, pd->cat);
            kp_snprintf(path, sizeof(path), "/dev/%s", pd->name);
            kp_try_add_block(path, pd->name, pd->cat);
        }
    }

    g_map_ready = (g_part_count > 0);
    g_misc_dev_known = false;
    {
        struct part_entry *me = NULL;
        int j;
        for (j = 0; j < g_part_count; j++) {
            char base[KP_MAX_NAME];
            size_t bn;
            kp_strlcpy(base, g_parts[j].name, sizeof(base));
            bn = kp_strlen(base);
            if (bn > 2 && base[bn - 2] == '_' && (base[bn - 1] == 'a' || base[bn - 1] == 'b'))
                base[bn - 2] = 0;
            if (kp_strcmp(base, "misc") == 0) {
                me = &g_parts[j];
                break;
            }
        }
        if (me) {
            g_misc_dev = me->dev;
            g_misc_dev_known = true;
        }
    }

    pr_info(KPM_TAG " partition map: %d entries, misc=%s\n",
            g_part_count, g_misc_dev_known ? "known" : "absent");
}

static bool kp_classify_by_dev(u32 dev, bool is_char,
                               char *name, size_t name_len, u8 *cat)
{
    struct part_entry *pe = kp_part_find(dev, is_char);
    if (!pe) return false;
    if (name && name_len) kp_strlcpy(name, pe->name, name_len);
    if (cat) *cat = pe->cat;
    return true;
}

/*
 * Classify a target from the opened file's dev_t, falling back to an exact
 * /dev path match when the dev_t table does not contain an entry.
 */
static bool kp_classify_target(const char *orig_path, const char *abs_path,
                               const char *resolved, bool got_file,
                               u32 dev, u32 mode, struct target_info *ti)
{
    if (!ti) return false;
    kp_memzero(ti, sizeof(*ti));
    ti->dev = dev;
    ti->dev_known = got_file;

    if (got_file) {
        if (S_ISBLK(mode)) {
            ti->is_char = false;
            if (kp_classify_by_dev(dev, false, ti->name, sizeof(ti->name), &ti->cat))
                return true;
        } else if (S_ISCHR(mode)) {
            ti->is_char = true;
            if (kp_classify_by_dev(dev, true, ti->name, sizeof(ti->name), &ti->cat))
                return true;
        } else {
            return false;
        }
    }

    if (got_file) {
        bool is_chr = S_ISCHR(mode);
        u8 accept = is_chr ? CAT_CHAR : CAT_ALL_BLOCK;
        if (orig_path && kp_lookup_name_ex(orig_path, ti->name, sizeof(ti->name),
                                           &ti->cat, &ti->is_char, false, accept))
            return true;
        if (abs_path && kp_lookup_name_ex(abs_path, ti->name, sizeof(ti->name),
                                          &ti->cat, &ti->is_char, false, accept))
            return true;
        if (resolved && kp_lookup_name_ex(resolved, ti->name, sizeof(ti->name),
                                          &ti->cat, &ti->is_char, false, accept))
            return true;
        return false;
    }

    if (kp_lookup_name(orig_path, ti->name, sizeof(ti->name), &ti->cat, &ti->is_char))
        return true;
    if (kp_lookup_name(abs_path, ti->name, sizeof(ti->name), &ti->cat, &ti->is_char))
        return true;
    if (resolved && kp_lookup_name(resolved, ti->name, sizeof(ti->name), &ti->cat, &ti->is_char))
        return true;
    return false;
}

/* ------------------------------------------------------------------------- */
/* Process identity and whitelist                                            */
/* ------------------------------------------------------------------------- */

static void kp_get_proc_info(struct proc_info *pi)
{
    const char *comm;

    if (!pi) return;
    kp_memzero(pi, sizeof(*pi));
    pi->uid = current_uid();
    pi->pid = (int)kp_get_current_pid();
    pi->ppid = -1;
    {
        int ppid = -1;
        if (kp_get_ppid(kp_get_current_pid(), &ppid))
            pi->ppid = ppid;
    }
    comm = get_task_comm(current);
    if (comm) kp_strlcpy(pi->comm, comm, sizeof(pi->comm));
    kp_get_current_exe(pi->exe, sizeof(pi->exe));
    kp_get_current_scontext(pi->sctx, sizeof(pi->sctx));
}

static bool kp_ctx_unknown(const char *sctx)
{
    return !sctx || !sctx[0] || kp_strcmp(sctx, "unknown") == 0;
}

static bool kp_ctx_prefix_any(const char *sctx, const char *const *prefixes, int n)
{
    int i;
    if (kp_ctx_unknown(sctx)) return true;
    for (i = 0; i < n; i++) {
        if (kp_starts_with(sctx, prefixes[i])) return true;
    }
    return false;
}

static bool kp_ctx_init(const char *sctx)
{
    static const char *const pfx[] = {
        "u:r:init", "u:r:vendor_init", "u:r:recovery", "u:r:charger"
    };
    return kp_ctx_prefix_any(sctx, pfx, (int)(sizeof(pfx) / sizeof(pfx[0])));
}

static bool kp_ctx_vold(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:vold" }, 1);
}

static bool kp_ctx_update_engine(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:update_engine" }, 1);
}

static bool kp_ctx_recovery(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:recovery" }, 1);
}

static bool kp_ctx_snapuserd(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:snapuserd" }, 1);
}

static bool kp_ctx_ueventd(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:ueventd" }, 1);
}

static bool kp_ctx_fsck(const char *sctx)
{
    static const char *const pfx[] = {
        "u:r:fsck", "u:r:e2fs", "u:r:mkfs", "u:r:make_f2fs", "u:r:mkfs_f2fs"
    };
    return kp_ctx_prefix_any(sctx, pfx, (int)(sizeof(pfx) / sizeof(pfx[0])));
}

static bool kp_ctx_uncrypt(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:uncrypt" }, 1);
}

static bool kp_ctx_system_server(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:system_server" }, 1);
}

static bool kp_ctx_ksud(const char *sctx)
{
    static const char *const pfx[] = { "u:r:su", "u:r:ksu", "u:r:apatch" };
    return kp_ctx_prefix_any(sctx, pfx, (int)(sizeof(pfx) / sizeof(pfx[0])));
}

static bool kp_ctx_boot_hal(const char *sctx)
{
    return kp_ctx_prefix_any(sctx, (const char *const[]){ "u:r:hal_boot" }, 1);
}

static bool kp_ctx_crypto_hal(const char *sctx)
{
    if (kp_ctx_unknown(sctx)) return true;
    return kp_contains(sctx, "keymaster") || kp_contains(sctx, "keymint") ||
           kp_contains(sctx, "gatekeeper") || kp_contains(sctx, "fingerprint") ||
           kp_contains(sctx, "biometric") || kp_contains(sctx, "drm") ||
           kp_contains(sctx, "keystore");
}

static bool kp_ctx_tee(const char *sctx)
{
    if (kp_ctx_unknown(sctx)) return true;
    if (kp_contains(sctx, "qseecom") || kp_contains(sctx, "smcinvoke") ||
        kp_contains(sctx, "tee"))
        return true;
    return kp_ctx_crypto_hal(sctx);
}

static bool kp_is_path(const char *exe, const char *p)
{
    return exe && exe[0] && kp_strcmp(exe, p) == 0;
}

static bool kp_path_has_manager_pkg(const char *path)
{
    if (!path) return false;
    return kp_contains(path, "/com.sukisu.nova-") ||
           kp_contains(path, "/com.sukisu.nova/") ||
           kp_contains(path, "/com.sukisu.nova.pr-") ||
           kp_contains(path, "/com.sukisu.nova.pr/");
}

static bool kp_is_ksud_path(const char *exe)
{
    if (!exe || !exe[0]) return false;
    if (kp_strcmp(exe, "/data/adb/ksud") == 0) return true;
    if (kp_strcmp(exe, "/data/adb/ksu/bin/ksud") == 0) return true;
    if (kp_strcmp(exe, "/system/bin/ksud") == 0) return true;
    if (kp_starts_with(exe, "/data/app/") && kp_path_has_manager_pkg(exe) &&
        kp_contains(exe, "/lib/") && kp_ends_with(exe, ".so"))
        return true;
    return false;
}

static bool kp_is_hal_exe_path(const char *exe)
{
    if (!exe || !exe[0]) return false;
    return kp_starts_with(exe, "/vendor/bin/hw/") ||
           kp_starts_with(exe, "/system/vendor/bin/hw/") ||
           kp_starts_with(exe, "/odm/bin/hw/");
}

static bool kp_is_boot_hal_path(const char *exe)
{
    if (!kp_is_hal_exe_path(exe)) return false;
    return kp_contains(exe, "android.hardware.boot");
}

static bool kp_is_crypto_hal_path(const char *exe)
{
    if (!exe || !exe[0]) return false;
    if (!kp_starts_with(exe, "/vendor/bin/hw/") &&
        !kp_starts_with(exe, "/system/vendor/bin/hw/") &&
        !kp_starts_with(exe, "/odm/bin/hw/"))
        return false;
    return kp_contains(exe, "android.hardware.keymaster") ||
           kp_contains(exe, "android.hardware.security.keymint") ||
           kp_contains(exe, "android.hardware.gatekeeper") ||
           kp_contains(exe, "android.hardware.biometrics.fingerprint") ||
           kp_contains(exe, "android.hardware.drm");
}

static bool kp_is_tee_daemon_path(const char *exe)
{
    const char *slash, *base;

    if (!exe || !exe[0]) return false;
    if (!kp_starts_with(exe, "/vendor/bin/") &&
        !kp_starts_with(exe, "/system/vendor/bin/") &&
        !kp_starts_with(exe, "/odm/bin/") &&
        !kp_starts_with(exe, "/system/bin/"))
        return false;
    slash = kp_strrchr(exe, '/');
    base = slash ? slash + 1 : exe;
    return kp_contains(base, "qseecom") || kp_contains(base, "smcinvoke") ||
           kp_starts_with(base, "tee");
}

static bool kp_is_keystore_daemon_path(const char *exe)
{
    return kp_is_path(exe, "/system/bin/gatekeeperd") ||
           kp_is_path(exe, "/system/bin/keystore") ||
           kp_is_path(exe, "/system/bin/keystore2");
}

static bool kp_is_bootctl_path(const char *exe)
{
    if (!exe || !exe[0]) return false;
    return kp_strcmp(exe, "/data/adb/ksu/bin/bootctl") == 0 ||
           kp_strcmp(exe, "/system/bin/bootctl") == 0;
}

static bool kp_is_sgdisk_path(const char *exe)
{
    return kp_is_path(exe, "/system/bin/sgdisk");
}

static bool kp_is_fsck_tool(const char *exe)
{
    if (kp_is_path(exe, "/system/bin/fsck") ||
        kp_is_path(exe, "/system/bin/fsck.f2fs") ||
        kp_is_path(exe, "/system/bin/e2fsck") ||
        kp_is_path(exe, "/system/bin/fsck.exfat") ||
        kp_is_path(exe, "/system/bin/fsck_msdos") ||
        kp_is_path(exe, "/system/bin/tune2fs") ||
        kp_is_path(exe, "/system/bin/resize2fs") ||
        kp_is_path(exe, "/system/bin/mke2fs") ||
        kp_is_path(exe, "/system/bin/mkfs.f2fs") ||
        kp_is_path(exe, "/system/bin/make_f2fs") ||
        kp_is_path(exe, "/system/bin/mkfs.ext4") ||
        kp_is_path(exe, "/system/bin/mkfs.exfat"))
        return true;
    return false;
}

static unsigned long long kp_now_seconds(void)
{
    if (!p_time_seconds) return 0;
    return (unsigned long long)p_time_seconds();
}

static bool kp_ota_active(void)
{
    if (g_ota_until == 0) return false;
    if (!p_time_seconds) return true;
    return kp_now_seconds() < g_ota_until;
}

static bool kp_boot_arm_active(void)
{
    if (g_boot_arm_until == 0) return false;
    if (!p_time_seconds) return true;
    return kp_now_seconds() < g_boot_arm_until;
}

static bool kp_boot_subcommand(const char *argv1)
{
    if (!argv1) return false;
    return kp_strcmp(argv1, "boot-patch") == 0 ||
           kp_strcmp(argv1, "boot-restore") == 0 ||
           kp_strcmp(argv1, "boot-kernel") == 0 ||
           kp_strcmp(argv1, "uninstall") == 0;
}

static bool kp_ksud_boot_target(const struct target_info *ti)
{
    char base[KP_MAX_NAME];
    size_t n;

    if (!ti || ti->is_char || !ti->name[0]) return false;
    kp_strlcpy(base, ti->name, sizeof(base));
    n = kp_strlen(base);
    if (n > 2 && base[n - 2] == '_' && (base[n - 1] == 'a' || base[n - 1] == 'b'))
        base[n - 2] = 0;
    return kp_strcmp(base, "boot") == 0 ||
           kp_strcmp(base, "init_boot") == 0 ||
           kp_strcmp(base, "vendor_boot") == 0;
}

/*
 * Parent is a ksud process running `boot-patch -u` (or --ota), i.e. the
 * legitimate post-OTA slot switch performed by ksud's bundled bootctl.
 */
static bool kp_parent_is_ksud_ota(void)
{
    long pid = kp_get_current_pid();
    int ppid = -1;
    char exe[KP_EXE_MAX];
    char cmd[KP_PATH_MAX];
    long len;

    if (pid <= 0 || !kp_get_ppid(pid, &ppid) || ppid <= 0) return false;

    kp_get_task_exe_pid(ppid, exe, sizeof(exe));
    if (!kp_is_ksud_path(exe)) return false;

    len = kp_read_cmdline_pid(ppid, cmd, sizeof(cmd));
    if (len <= 0) return false;
    if (!kp_cmdline_arg_is(cmd, len, 1, "boot-patch")) return false;
    return kp_cmdline_has_arg(cmd, len, "-u") ||
           kp_cmdline_has_arg(cmd, len, "--ota");
}

/* The SukiSU post_ota.sh script is the normal caller of mark-boot-successful. */
static bool kp_parent_is_post_ota_script(void)
{
    long pid = kp_get_current_pid();
    int ppid = -1;
    char cmd[KP_PATH_MAX];
    long len;

    if (pid <= 0 || !kp_get_ppid(pid, &ppid) || ppid <= 0) return false;
    len = kp_read_cmdline_pid(ppid, cmd, sizeof(cmd));
    if (len <= 0) return false;
    return kp_cmdline_has_substr(cmd, len, "/data/adb/post-fs-data.d/post_ota.sh");
}

/*
 * Return true when the current process is allowed to write target `ti`.
 * `reason` always receives a short static reason string.
 */
static bool kp_is_native_interpreter(const char *exe)
{
    const char *slash;
    const char *base;

    if (!exe) return false;
    slash = kp_strrchr(exe, '/');
    base = slash ? slash + 1 : exe;
    return kp_strcmp(base, "sh") == 0 ||
           kp_strcmp(base, "ash") == 0 ||
           kp_strcmp(base, "bash") == 0 ||
           kp_strcmp(base, "mksh") == 0 ||
           kp_strcmp(base, "toybox") == 0 ||
           kp_strcmp(base, "busybox") == 0 ||
           kp_strcmp(base, "python") == 0 ||
           kp_strcmp(base, "python3") == 0 ||
           kp_strcmp(base, "perl") == 0;
}

/*
 * Native baseband/storage daemons from the read-only system/vendor image.
 * Exact real exe + exact process name + not an interpreter.  A shell/toybox
 * wrapper can never satisfy this check, and a script's interpreter exe path is
 * never one of these paths.
 */
static bool kp_is_baseband_daemon(const char *exe, const char *comm)
{
    static const char *const names[] = {
        "ccci_mdinit", "rmt_storage", "tftp_server",
        "pd-mapper", "nvram_daemon", "gsm0710muxd"
    };
    char path[128];
    int i;

    if (!exe || !comm || !comm[0]) return false;
    if (kp_is_native_interpreter(exe)) return false;
    for (i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {
        if (kp_strcmp(comm, names[i]) != 0) continue;
        kp_snprintf(path, sizeof(path), "/vendor/bin/%s", names[i]);
        if (kp_strcmp(exe, path) == 0) return true;
        kp_snprintf(path, sizeof(path), "/system/bin/%s", names[i]);
        if (kp_strcmp(exe, path) == 0) return true;
    }
    return false;
}

static bool kp_is_baseband_target(const struct target_info *ti)
{
    if (!ti || ti->is_char || !ti->name[0]) return false;
    return kp_strcmp(ti->name, "nvram") == 0 ||
           kp_strcmp(ti->name, "nvdata") == 0 ||
           kp_strcmp(ti->name, "para") == 0 ||
           kp_strcmp(ti->name, "misc") == 0;
}

static bool kp_rule_allows(const struct proc_info *pi, const struct target_info *ti,
                           const char **reason)
{
    const char *exe = pi->exe;
    const char *ctx = pi->sctx;

    *reason = "no-whitelist";

    if (!exe || !exe[0]) {
        *reason = "exe-unknown";
        return false;
    }

    if (kp_is_baseband_daemon(exe, pi->comm)) {
        if (kp_is_baseband_target(ti)) {
            *reason = "baseband-native-daemon";
            return true;
        }
        *reason = "rule-denies-target:baseband";
        return false;
    }

    /* init: the trusted first user-space process, including recovery/charger. */
    if (kp_is_path(exe, "/system/bin/init") || kp_is_path(exe, "/init")) {
        if (!kp_ctx_init(ctx)) {
            *reason = "ctx-mismatch:init";
            return false;
        }
        *reason = "core:init";
        return true;
    }

    if (kp_is_path(exe, "/system/bin/ueventd")) {
        if (!kp_ctx_ueventd(ctx)) {
            *reason = "ctx-mismatch:ueventd";
            return false;
        }
        /* ueventd creates device nodes but does not write partitions. */
        *reason = "rule-denies-target:ueventd";
        return false;
    }

    if (kp_is_path(exe, "/system/bin/vold")) {
        if (!kp_ctx_vold(ctx)) {
            *reason = "ctx-mismatch:vold";
            return false;
        }
        if (ti->cat & (CAT_MISC | CAT_METADATA)) {
            *reason = "core:vold";
            return true;
        }
        *reason = "rule-denies-target:vold";
        return false;
    }

    if (kp_is_path(exe, "/system/bin/update_engine")) {
        if (!kp_ctx_update_engine(ctx)) {
            *reason = "ctx-mismatch:update_engine";
            return false;
        }
        if (ti->cat & (CAT_BOOT | CAT_MISC | CAT_METADATA | CAT_SUPER)) {
            *reason = "core:update_engine";
            return true;
        }
        if (kp_ota_active() && (ti->cat & (CAT_FW | CAT_DISK))) {
            *reason = "core:update_engine:ota-window";
            return true;
        }
        *reason = "rule-denies-target:update_engine";
        return false;
    }

    if (kp_is_path(exe, "/system/bin/recovery")) {
        if (!kp_ctx_recovery(ctx)) {
            *reason = "ctx-mismatch:recovery";
            return false;
        }
        if (ti->cat & (CAT_BOOT | CAT_MISC | CAT_METADATA | CAT_FW | CAT_SUPER | CAT_CHAR)) {
            *reason = "core:recovery";
            return true;
        }
        *reason = "rule-denies-target:recovery";
        return false;
    }

    if (kp_is_path(exe, "/system/bin/snapuserd")) {
        if (!kp_ctx_snapuserd(ctx)) {
            *reason = "ctx-mismatch:snapuserd";
            return false;
        }
        if (ti->cat & CAT_SUPER) {
            *reason = "core:snapuserd";
            return true;
        }
        *reason = "rule-denies-target:snapuserd";
        return false;
    }

    if (kp_is_path(exe, "/system/bin/uncrypt")) {
        if (!kp_ctx_uncrypt(ctx)) {
            *reason = "ctx-mismatch:uncrypt";
            return false;
        }
        if (ti->cat & CAT_MISC) {
            *reason = "core:uncrypt";
            return true;
        }
        *reason = "rule-denies-target:uncrypt";
        return false;
    }

    if (kp_is_fsck_tool(exe)) {
        if (!kp_ctx_fsck(ctx)) {
            *reason = "ctx-mismatch:fsck";
            return false;
        }
        if (ti->cat & CAT_METADATA) {
            *reason = "core:fsck";
            return true;
        }
        *reason = "rule-denies-target:fsck";
        return false;
    }

    if (kp_is_app_process_exe(exe) &&
        !kp_ctx_unknown(ctx) && kp_ctx_system_server(ctx)) {
        if (ti->cat & (CAT_BOOT | CAT_MISC | CAT_METADATA | CAT_SUPER)) {
            *reason = "core:system_server";
            return true;
        }
        *reason = "rule-denies-target:system_server";
        return false;
    }

    /*
     * SukiSU Nova's ksud/libksud.so direct boot-patch path.  The current
     * SukiSU implementation writes the selected boot image directly (there is
     * no magiskboot/dd child), so only ksud itself needs this exception.
     */
    if (kp_is_ksud_path(exe)) {
        char argv1[KP_ARG_MAX];

        if (pi->uid != 0) {
            *reason = "ksud-nonroot";
            return false;
        }
        if (!kp_ctx_ksud(ctx) && !kp_boot_arm_active()) {
            *reason = "ctx-mismatch:ksud";
            return false;
        }
        if (!kp_ksud_boot_target(ti)) {
            *reason = "ksud-target-denied";
            return false;
        }
        kp_get_current_argv1(argv1, sizeof(argv1));
        if (!kp_boot_subcommand(argv1)) {
            *reason = "ksud-subcommand-denied";
            return false;
        }
        if (!kp_ancestor_is_manager() && !kp_boot_arm_active()) {
            *reason = "ksud-not-manager-or-arm";
            return false;
        }
        *reason = "ksud:boot-patch";
        return true;
    }

    /*
     * Vendor boot_control HAL.  It only writes `misc` for slot metadata;
     * writes that actually change slot priority are filtered by the
     * misc metadata write guard.  Opening misc for O_WRONLY is therefore
     * allowed, while writes to GPT/whole-disk nodes still require an armed
     * OTA window.  If the write guard is unavailable, fall back to requiring
     * the OTA window for every boot HAL write.
     */
    if (kp_is_boot_hal_path(exe) ||
        (kp_is_hal_exe_path(exe) && !kp_ctx_unknown(ctx) && kp_ctx_boot_hal(ctx))) {
        if (!kp_ctx_boot_hal(ctx)) {
            *reason = "ctx-mismatch:boot-hal";
            return false;
        }
        if ((ti->cat & CAT_MISC) && g_slot_guard_supported) {
            *reason = "boot-hal:slot-guard";
            return true;
        }
        if (kp_ota_active() && (ti->cat & (CAT_MISC | CAT_DISK))) {
            *reason = "boot-hal:ota-window";
            return true;
        }
        *reason = "boot-hal:needs-ota";
        return false;
    }

    /*
     * Boot control helper.  mark-boot-successful only clears the "boot once"
     * state and never changes the active slot; set-active/unbootable are
     * slot changes and require the OTA window or a ksud `boot-patch -u`
     * parent chain.
     */
    if (kp_is_bootctl_path(exe)) {
        char argv1[KP_ARG_MAX];
        bool slot_change;

        if (pi->uid != 0) {
            *reason = "bootctl:not-root";
            return false;
        }
        kp_get_current_argv1(argv1, sizeof(argv1));
        if (kp_strcmp(argv1, "mark-boot-successful") == 0) {
            if (!(ti->cat & CAT_MISC)) {
                *reason = "rule-denies-target:bootctl";
                return false;
            }
            if (!kp_ota_active() && !kp_parent_is_post_ota_script()) {
                *reason = "bootctl:mark-parent-denied";
                return false;
            }
            *reason = "bootctl:mark-successful";
            return true;
        }

        slot_change = kp_starts_with(argv1, "set-active-boot-slot") ||
                      kp_starts_with(argv1, "set-slot-as-unbootable");
        if (!slot_change) {
            *reason = "bootctl:unknown-write";
            return false;
        }
        if (kp_ota_active() || kp_parent_is_ksud_ota()) {
            if (ti->cat & (CAT_MISC | CAT_DISK)) {
                *reason = "bootctl:authorized-slot-change";
                return true;
            }
            *reason = "rule-denies-target:bootctl";
            return false;
        }
        *reason = "bootctl:slot-change-denied";
        return false;
    }

    if (kp_is_sgdisk_path(exe)) {
        if (pi->uid != 0) {
            *reason = "sgdisk:not-root";
            return false;
        }
        if (kp_ota_active() && (ti->cat & CAT_DISK)) {
            *reason = "sgdisk:ota-window";
            return true;
        }
        *reason = "sgdisk:needs-ota";
        return false;
    }

    /*
     * Gatekeeper/keystore daemons normally talk to a vendor HAL through
     * binder.  If a device routes one of them directly to /dev/qseecom, keep
     * the unlock path working, but only for the character devices.
     */
    if (kp_is_keystore_daemon_path(exe)) {
        if (!kp_ctx_crypto_hal(ctx)) {
            *reason = "ctx-mismatch:keystore";
            return false;
        }
        if (ti->cat & CAT_CHAR) {
            *reason = "keystore-daemon";
            return true;
        }
        *reason = "rule-denies-target:keystore";
        return false;
    }

    /*
     * Trusted vendor TEE/QSEECom daemons are the other legitimate users of
     * /dev/qseecom and /dev/smcinvoke.  They are kept separate from the HAL
     * service itself because some vendors route the ioctl through qseecomd.
     */
    if (kp_is_tee_daemon_path(exe)) {
        if (!kp_ctx_tee(ctx)) {
            *reason = "ctx-mismatch:tee";
            return false;
        }
        if (ti->cat & CAT_CHAR) {
            *reason = "tee-daemon";
            return true;
        }
        *reason = "rule-denies-target:tee";
        return false;
    }

    /*
     * Keymaster/keymint/gatekeeper/fingerprint/DRM HALs are the only
     * processes legitimately using /dev/qseecom and /dev/smcinvoke.
     */
    if (kp_is_crypto_hal_path(exe) ||
        (kp_is_hal_exe_path(exe) && !kp_ctx_unknown(ctx) && kp_ctx_crypto_hal(ctx))) {
        if (!kp_ctx_crypto_hal(ctx)) {
            *reason = "ctx-mismatch:crypto-hal";
            return false;
        }
        if (ti->cat & CAT_CHAR) {
            *reason = "crypto-hal";
            return true;
        }
        *reason = "rule-denies-target:crypto-hal";
        return false;
    }

    return false;
}

/* Node creation is allowed only for the processes that own /dev. */
static bool kp_mknod_allowed(const struct proc_info *pi)
{
    if (kp_is_path(pi->exe, "/system/bin/ueventd") && kp_ctx_ueventd(pi->sctx))
        return true;
    if ((kp_is_path(pi->exe, "/system/bin/init") || kp_is_path(pi->exe, "/init")) &&
        kp_ctx_init(pi->sctx))
        return true;
    if (kp_is_path(pi->exe, "/system/bin/vold") && kp_ctx_vold(pi->sctx))
        return true;
    return false;
}

/* ------------------------------------------------------------------------- */
/* Logging                                                                   */
/* ------------------------------------------------------------------------- */

static void kp_sanitize_log(char *s)
{
    if (!s) return;
    while (*s) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7f) *s = '?';
        s++;
    }
}

static void kp_log_event(const char *action, const char *result, const char *reason,
                         const char *target, u32 dev, bool dev_known,
                         const char *path, const struct proc_info *pi)
{
    char line[KP_LOG_MAX];
    char chain[KP_CHAIN_MAX];
    char chainlog[120];
    char pathlog[288];
    char exelog[144];
    char ctxlog[72];
    char targetlog[32];
    char commlog[32];
    char pidbuf[24];
    char ppidbuf[24];
    char devbuf[32];
    char timebuf[32];
    int off = 0;
    unsigned long long seq;
    unsigned long long now;

    if (!action) action = "UNKNOWN";
    if (!result) result = "UNKNOWN";
    if (!reason) reason = "unknown";
    if (!target || !target[0]) target = "unknown";
    if (!path || !path[0]) path = "unknown";

    seq = __atomic_add_fetch(&g_seq, 1, __ATOMIC_RELAXED);

    if (p_time_seconds) {
        now = kp_now_seconds();
        kp_snprintf(timebuf, sizeof(timebuf), "%llu", now);
    } else {
        kp_strlcpy(timebuf, "unknown", sizeof(timebuf));
    }

    if (dev_known) kp_snprintf(devbuf, sizeof(devbuf), "%u:%u", KP_MAJOR(dev), KP_MINOR(dev));
    else kp_strlcpy(devbuf, "unknown", sizeof(devbuf));

    if (pi && pi->pid >= 0) kp_snprintf(pidbuf, sizeof(pidbuf), "%d", pi->pid);
    else kp_strlcpy(pidbuf, "unknown", sizeof(pidbuf));

    if (pi && pi->ppid >= 0) kp_snprintf(ppidbuf, sizeof(ppidbuf), "%d", pi->ppid);
    else kp_strlcpy(ppidbuf, "unknown", sizeof(ppidbuf));

    kp_build_chain(chain, sizeof(chain));
    kp_strlcpy(chainlog, chain, sizeof(chainlog));
    kp_strlcpy(pathlog, path, sizeof(pathlog));
    kp_strlcpy(targetlog, target, sizeof(targetlog));
    kp_strlcpy(commlog, (pi && pi->comm[0]) ? pi->comm : "unknown", sizeof(commlog));
    kp_strlcpy(exelog, (pi && pi->exe[0]) ? pi->exe : "unknown", sizeof(exelog));
    kp_strlcpy(ctxlog, (pi && pi->sctx[0]) ? pi->sctx : "unknown", sizeof(ctxlog));
    kp_sanitize_log(chainlog);
    kp_sanitize_log(pathlog);
    kp_sanitize_log(targetlog);
    kp_sanitize_log(commlog);
    kp_sanitize_log(exelog);
    kp_sanitize_log(ctxlog);

    line[0] = 0;
    kp_appendf(line, &off, (int)sizeof(line),
               KPM_TAG " seq=%llu time=%s action=%s result=%s reason=%s target=%s dev=%s path=%s uid=%u pid=%s ppid=%s comm=%s exe=%s chain=%s selinux=%s\n",
               seq, timebuf, action, result, reason, targetlog, devbuf, pathlog,
               pi ? (unsigned int)pi->uid : 0U, pidbuf, ppidbuf,
               commlog, exelog, chainlog, ctxlog);

    {
        char ringline[KP_LOG_RING_LINE];
        char key[96];
        bool is_block = (result[0] == 'B' || result[0] == 'D');
        bool merged = false;
        int i;
        int evict;

        kp_snprintf(ringline, sizeof(ringline),
                    "#%llu %s %s t=%.20s c=%.16s r=%.16s",
                    seq, action, result, targetlog, commlog, reason);
        kp_snprintf(key, sizeof(key), "%s|%s|%s|%s",
                    action, targetlog, commlog, reason);
        while (__atomic_test_and_set(&g_log_ring_lock, __ATOMIC_ACQUIRE)) { }

        if (!is_block) {
            for (i = 0; i < (int)g_log_ring_count; i++) {
                if (!g_log_ring[i].is_block &&
                    kp_strcmp(g_log_ring[i].key, key) == 0) {
                    if (g_log_ring[i].count < 0xffffffffU)
                        g_log_ring[i].count++;
                    kp_strlcpy(g_log_ring[i].line, ringline,
                               sizeof(g_log_ring[i].line));
                    merged = true;
                    break;
                }
            }
        }

        if (!merged) {
            bool drop = false;
            if (g_log_ring_count >= KP_LOG_RING) {
                evict = -1;
                for (i = 0; i < (int)g_log_ring_count; i++) {
                    if (!g_log_ring[i].is_block) {
                        evict = i;
                        break;
                    }
                }
                if (evict < 0) {
                    /* A new ALLOW must never evict a saved BLOCK/DRYRUN. */
                    if (!is_block) drop = true;
                    else evict = 0;
                }
                if (!drop) {
                    for (i = evict; i + 1 < (int)g_log_ring_count; i++)
                        g_log_ring[i] = g_log_ring[i + 1];
                    g_log_ring_count--;
                }
            }
            if (!drop) {
                i = (int)g_log_ring_count;
                kp_strlcpy(g_log_ring[i].line, ringline, sizeof(g_log_ring[i].line));
                kp_strlcpy(g_log_ring[i].key, key, sizeof(g_log_ring[i].key));
                g_log_ring[i].count = 1;
                g_log_ring[i].is_block = is_block;
                g_log_ring_count++;
            }
        }
        __atomic_clear(&g_log_ring_lock, __ATOMIC_RELEASE);
    }

    if (result[0] == 'B' || result[0] == 'D') pr_warn("%s", line);
    else pr_info("%s", line);
}

/* ------------------------------------------------------------------------- */
/* Path and target helpers                                                   */
/* ------------------------------------------------------------------------- */

/*
 * Build an absolute path that also works for openat()/openat2() relative
 * lookups.  /proc/thread-self/cwd and /proc/thread-self/fd/<n> make the
 * kernel resolve the same directory/file the caller is using.
 */
static int kp_make_abs_path(int dfd, const char *orig, char *abs_path, size_t abs_len)
{
    int r;
    if (!orig || !abs_path || abs_len == 0) return -EINVAL;

    if (orig[0] == '/') {
        kp_strlcpy(abs_path, orig, abs_len);
        return 0;
    }
    if (dfd == KP_AT_FDCWD) {
        r = (int)kp_snprintf(abs_path, abs_len, "/proc/thread-self/cwd/%s", orig);
    } else {
        r = (int)kp_snprintf(abs_path, abs_len, "/proc/thread-self/fd/%d/%s", dfd, orig);
    }
    if (r < 0 || (size_t)r >= abs_len) return -ENAMETOOLONG;
    return 0;
}

static bool kp_write_intent(u64 flags)
{
    if ((flags & O_ACCMODE) != O_RDONLY) return true;
    if (flags & (O_TRUNC | O_APPEND)) return true;
    return false;
}

/* ------------------------------------------------------------------------- */
/* Inner VFS / kernel function hooks                                         */
/* ------------------------------------------------------------------------- */

static void kp_handle_open_path(hook_fargs4_t *args, int dfd, const char *orig,
                                u64 flags, bool truncated)
{
    bool write_intent;
    char abs_path[KP_ABS_PATH_MAX];
    u32 dev = 0, mode = 0;
    bool got_file = false;
    struct target_info ti;
    struct proc_info pi;
    const char *reason = "unknown";
    bool allowed;
    const char *result;
    const char *action;

    if (!orig || !orig[0]) return;
    write_intent = kp_write_intent(flags);

    if (truncated) {
        if (!write_intent) return;
        kp_get_proc_info(&pi);
        if (g_dryrun)
            kp_log_event("OPEN_WRITE", "DRYRUN", "path-truncated", "unknown",
                         0, false, orig, &pi);
        else
            kp_log_event("OPEN_WRITE", "BLOCK", "path-truncated", "unknown",
                         0, false, orig, &pi);
        if (!g_dryrun) {
            args->ret = (u64)-EPERM;
            args->skip_origin = 1;
        }
        return;
    }

    {
        bool maybe_char = kp_contains(orig, "qseecom") || kp_contains(orig, "smcinvoke");
        bool dev_path = kp_contains(orig, "/dev/");
        if (!write_intent && !maybe_char && !dev_path)
            return;
    }

    if (kp_make_abs_path(dfd, orig, abs_path, sizeof(abs_path)) != 0)
        return;

    if (g_ready) {
        got_file = kp_open_target(abs_path, &dev, &mode, NULL, 0);
        if (got_file) {
            if (S_ISBLK(mode)) {
                if (!write_intent) return;
            } else if (S_ISCHR(mode)) {
                /* qseecom/smcinvoke are checked even for read-only opens. */
            } else {
                return;
            }
        }
    }

    if (!kp_classify_target(orig, abs_path, NULL,
                            got_file, dev, mode, &ti))
        return;

    /* For ordinary block devices, only writes are governed. */
    if (!ti.is_char && !write_intent) return;

    kp_get_proc_info(&pi);
    allowed = kp_rule_allows(&pi, &ti, &reason);

    if (allowed) {
        result = "ALLOW";
    } else if (g_dryrun) {
        result = "DRYRUN";
    } else {
        result = "BLOCK";
    }

    action = ti.is_char ? "OPEN_CHAR" : "OPEN_WRITE";

    /* Allowed qseecom/smcinvoke opens are routine; log only denials/dryruns. */
    if (!(allowed && ti.is_char)) {
        kp_log_event(action, result, reason, ti.name, ti.dev, ti.dev_known,
                     orig, &pi);
    }

    if (!allowed && !g_dryrun) {
        args->ret = (u64)-EPERM;
        args->skip_origin = 1;
    }
}

static void before_do_filp_open(hook_fargs3_t *args, void *udata)
{
    int dfd = (int)args->arg0;
    void *filename = (void *)args->arg1;
    const void *op = (const void *)args->arg2;
    const char *name = NULL;
    u64 flags = O_RDWR;
    char orig[KP_PATH_MAX];
    bool truncated = false;

    (void)udata;
    if (!filename) return;
    if (g_off_open_flags_open_flag >= 0 && op)
        flags = (u32)*(const int *)((char *)op + g_off_open_flags_open_flag);
    if (flags & O_PATH) return;

    if (g_off_filename_name < 0) return;
    name = *(const char * const *)((char *)filename + g_off_filename_name);
    if (!name) return;
    if (kp_strlen(name) >= sizeof(orig)) truncated = true;
    kp_strlcpy(orig, name, sizeof(orig));

    kp_handle_open_path(args, dfd, orig, flags, truncated);
}

static void kp_handle_mknodat_path(hook_fargs4_t *args, const char *name,
                                   u32 mode, u32 dev)
{
    u32 type = mode & S_IFMT;
    char orig[KP_PATH_MAX];
    char target[KP_MAX_NAME];
    struct proc_info pi;
    const char *result;
    bool allowed;

    if (type != S_IFBLK && type != S_IFCHR) return;

    if (name && kp_strlen(name) < sizeof(orig))
        kp_strlcpy(orig, name, sizeof(orig));
    else
        orig[0] = 0;

    if (orig[0]) {
        const char *slash = kp_strrchr(orig, '/');
        kp_strlcpy(target, slash ? slash + 1 : orig, sizeof(target));
    } else {
        kp_strlcpy(target, (type == S_IFBLK) ? "blockdev" : "chardev", sizeof(target));
    }

    kp_get_proc_info(&pi);
    {
        bool owner = kp_mknod_allowed(&pi);
        bool is_char = (type == S_IFCHR);
        bool protected_char = false;
        const char *reason;

        if (!owner && is_char) {
            u8 cat = 0;
            bool is_ch = false;
            if (kp_part_find(dev, true))
                protected_char = true;
            else if (orig[0] &&
                     kp_lookup_name_ex(orig, NULL, 0, &cat, &is_ch, false, CAT_CHAR) &&
                     is_ch)
                protected_char = true;
        }

        allowed = owner || (is_char && !protected_char);
        if (owner) reason = "mknod-owner";
        else if (is_char) reason = protected_char ? "mknod-protected-char" : "mknod-other-char";
        else reason = "mknod-block-denied";

        if (allowed) result = "ALLOW";
        else if (g_dryrun) result = "DRYRUN";
        else result = "BLOCK";

        kp_log_event("MKNOD", result, reason,
                     target, dev, true, orig[0] ? orig : "unknown", &pi);
    }

    if (!allowed && !g_dryrun) {
        args->ret = (u64)-EPERM;
        args->skip_origin = 1;
    }
}

static void before_do_mknodat(hook_fargs4_t *args, void *udata)
{
    int dfd = (int)args->arg0;
    void *filename = (void *)args->arg1;
    u32 mode = (u32)args->arg2;
    u32 dev = (u32)args->arg3;
    const char *name = NULL;

    (void)udata;
    (void)dfd;
    if (g_off_filename_name >= 0 && filename)
        name = *(const char * const *)((char *)filename + g_off_filename_name);
    kp_handle_mknodat_path(args, name, mode, dev);
}

static bool kp_destructive_ioctl(unsigned int cmd)
{
    return cmd == (unsigned int)KP_IOCTL_BLKDISCARD ||
           cmd == (unsigned int)KP_IOCTL_BLKDISCARDZEROES ||
           cmd == (unsigned int)KP_IOCTL_BLKSECDISCARD ||
           cmd == (unsigned int)KP_IOCTL_BLKZEROOUT ||
           cmd == (unsigned int)KP_IOCTL_BLKPG ||
           cmd == (unsigned int)KP_IOCTL_BLKRRPART;
}

static bool kp_passthrough_ioctl(unsigned int cmd)
{
    return cmd == (unsigned int)KP_IOCTL_SG_IO ||
           cmd == (unsigned int)KP_IOCTL_MMC_IOC_CMD ||
           cmd == (unsigned int)KP_IOCTL_MMC_IOC_MULTI_CMD;
}

/* Current native storage-service allowlist.  Anything else is logged in
 * DRYRUN and blocked in ENFORCE; use the new passthrough logs to extend it. */
static bool kp_passthrough_allowed(const struct proc_info *pi)
{
    const char *exe;
    const char *ctx;

    if (!pi) return false;
    exe = pi->exe;
    ctx = pi->sctx;
    if (!exe || !exe[0]) return false;
    if ((kp_is_path(exe, "/system/bin/init") || kp_is_path(exe, "/init")) &&
        kp_ctx_init(ctx)) return true;
    if (kp_is_path(exe, "/system/bin/vold") && kp_ctx_vold(ctx)) return true;
    if (kp_is_path(exe, "/system/bin/update_engine") &&
        kp_ctx_update_engine(ctx)) return true;
    if (kp_is_path(exe, "/system/bin/recovery") && kp_ctx_recovery(ctx)) return true;
    if (kp_is_app_process_exe(exe) && !kp_ctx_unknown(ctx) &&
        kp_ctx_system_server(ctx)) return true;
    return false;
}

static void kp_handle_ioctl_file(hook_fargs4_t *args, struct file *f, unsigned int cmd)
{
    u32 dev = 0, mode = 0;
    char fdpath[KP_ABS_PATH_MAX];
    struct target_info ti;
    struct proc_info pi;
    const char *reason = "unknown";
    bool allowed;
    bool passthrough;
    const char *result;
    const char *targetname;

    passthrough = kp_passthrough_ioctl(cmd);
    if (!passthrough && !kp_destructive_ioctl(cmd)) return;
    if (!g_ready || !f || kp_is_err(f)) return;

    if (!kp_file_target(f, &dev, &mode, fdpath, sizeof(fdpath))) return;
    if (!fdpath[0]) kp_strlcpy(fdpath, "unknown", sizeof(fdpath));
    if (!S_ISBLK(mode) && !S_ISCHR(mode)) return;

    if (passthrough) {
        targetname = fdpath;
        if (S_ISBLK(mode) &&
            kp_classify_target(fdpath, fdpath, NULL, true, dev, mode, &ti)) {
            targetname = ti.name;
        } else if (kp_contains(fdpath, "/dev/bsg/")) {
            targetname = "bsg";
        } else if (kp_starts_with(fdpath, "/dev/sg")) {
            targetname = "sg";
        } else if (S_ISBLK(mode)) {
            targetname = "block";
        } else {
            targetname = "char";
        }

        kp_get_proc_info(&pi);
        allowed = kp_passthrough_allowed(&pi);
        reason = allowed ? "passthrough-allow" : "passthrough-denied";
        if (allowed) result = "ALLOW";
        else result = g_dryrun ? "DRYRUN" : "BLOCK";

        kp_log_event("IOCTL", result, reason, targetname, dev, true,
                     fdpath, &pi);

        if (!allowed && !g_dryrun) {
            args->ret = (u64)-EPERM;
            args->skip_origin = 1;
        }
        return;
    }

    if (!kp_classify_target(fdpath, fdpath, NULL, true, dev, mode, &ti))
        return;

    kp_get_proc_info(&pi);
    allowed = kp_rule_allows(&pi, &ti, &reason);

    if (allowed) result = "ALLOW";
    else if (g_dryrun) result = "DRYRUN";
    else result = "BLOCK";

    kp_log_event("IOCTL", result, reason, ti.name, ti.dev, ti.dev_known,
                 fdpath, &pi);

    if (!allowed && !g_dryrun) {
        args->ret = (u64)-EPERM;
        args->skip_origin = 1;
    }
}

static void before_vfs_ioctl(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    kp_handle_ioctl_file(args, (struct file *)args->arg0,
                         (unsigned int)args->arg1);
}

static void before_ksys_ioctl(hook_fargs4_t *args, void *udata)
{
    unsigned int fd = (unsigned int)args->arg0;
    unsigned int cmd = (unsigned int)args->arg1;
    struct file *f;

    (void)udata;
    if (!g_ready || !p_fget) return;
    f = p_fget(fd);
    if (!f || kp_is_err(f)) return;
    kp_handle_ioctl_file(args, f, cmd);
    p_fput(f);
}

static bool kp_reboot_arg_is_dangerous(const char *arg)
{
    static const char *const bad[] = {
        "edl", "emergency", "sahara", "9008", "download"
    };
    char lower[KP_ARG_MAX];
    int i;
    size_t j;

    if (!arg || !arg[0]) return false;
    for (j = 0; j + 1 < sizeof(lower) && arg[j]; j++) {
        char c = arg[j];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        lower[j] = c;
    }
    lower[j] = 0;

    for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++) {
        if (kp_contains(lower, bad[i])) return true;
    }
    return false;
}

static void before_kernel_restart(hook_fargs1_t *args, void *udata)
{
    char *arg = (char *)args->arg0;
    struct proc_info pi;
    const char *result;

    (void)udata;
    if (!arg || !arg[0]) return;
    if (!kp_reboot_arg_is_dangerous(arg)) return;

    kp_get_proc_info(&pi);
    result = g_dryrun ? "DRYRUN" : "BLOCK";
    kp_log_event("REBOOT", result, "dangerous-reboot-arg", arg,
                 0, false, "kernel_restart", &pi);

    if (!g_dryrun) {
        args->ret = 0;
        args->skip_origin = 1;
    }
}

/* ------------------------------------------------------------------------- */
/* Misc slot metadata write guard                                            */
/* ------------------------------------------------------------------------- */

static u32 kp_crc32(const u8 *buf, int len)
{
    u32 crc = 0xffffffffU;
    int i, j;

    for (i = 0; i < len; i++) {
        crc ^= buf[i];
        for (j = 0; j < 8; j++) {
            if (crc & 1U) crc = (crc >> 1) ^ 0xedb88320U;
            else crc >>= 1;
        }
    }
    return ~crc;
}

static bool kp_boot_ctrl_crc_ok(const u8 *buf)
{
    return kp_crc32(buf, 28) == kp_get_u32(buf + 28);
}

static bool kp_read_misc_ctrl(void)
{
    static const char *const paths[] = {
        "/dev/block/by-name/misc",
        "/dev/block/bootdevice/by-name/misc",
    };
    struct file *f;
    loff_t pos = KP_MISC_CTRL_OFFSET;
    long r;
    int i;

    g_misc_valid = false;
    if (!p_filp_open || !p_fput || !kp_kernel_read_available()) return false;

    for (i = 0; i < (int)(sizeof(paths) / sizeof(paths[0])); i++) {
        f = p_filp_open(paths[i], O_RDONLY | O_CLOEXEC, 0);
        if (kp_is_err(f)) continue;
        pos = KP_MISC_CTRL_OFFSET;
        r = kp_kernel_read(f, g_misc_ctrl, KP_MISC_CTRL_SIZE, &pos);
        p_fput(f);
        if (r == (long)KP_MISC_CTRL_SIZE &&
            kp_get_u32(g_misc_ctrl + 4) == KP_BOOT_CTRL_MAGIC &&
            g_misc_ctrl[8] == KP_BOOT_CTRL_VERSION &&
            kp_boot_ctrl_crc_ok(g_misc_ctrl)) {
            int s;
            for (s = 0; s < 4; s++)
                g_misc_prio[s] = g_misc_ctrl[12 + s * 2] & 0x0f;
            g_misc_valid = true;
            return true;
        }
    }
    return false;
}

static bool kp_misc_meta_ok(const u8 *new_ctrl)
{
    int s;
    int active = -1;
    u32 best = 0;

    if (!g_misc_valid) return false;
    if (kp_get_u32(new_ctrl + 4) != KP_BOOT_CTRL_MAGIC) return false;
    if (new_ctrl[8] != KP_BOOT_CTRL_VERSION) return false;
    if (!kp_boot_ctrl_crc_ok(new_ctrl)) return false;

    /* slot_suffix, magic, version, slot count / merge status are unchanged by
     * mark-successful, set-active and set-unbootable. */
    for (s = 0; s < 12; s++) {
        if (new_ctrl[s] != g_misc_ctrl[s]) return false;
    }
    for (s = 20; s < 28; s++) {
        if (new_ctrl[s] != g_misc_ctrl[s]) return false;
    }

    for (s = 0; s < 4; s++) {
        u32 prio = new_ctrl[12 + s * 2] & 0x0f;
        if (prio == (g_misc_ctrl[12 + s * 2] & 0x0f)) continue;
        return false; /* active-slot priority changed */
    }

    for (s = 0; s < 4; s++) {
        u32 prio = g_misc_ctrl[12 + s * 2] & 0x0f;
        if (prio > best) {
            best = prio;
            active = s;
        }
    }
    if (active < 0) return false;

    for (s = 0; s < 4; s++) {
        if (s == active) {
            /* A successful mark only flips successful_boot 0->1 and tries. */
            u8 oldb = g_misc_ctrl[12 + s * 2];
            u8 newb = new_ctrl[12 + s * 2];
            if ((oldb & 0x80) && !(newb & 0x80)) return false;
            if ((newb & 0x70) == 0) return false; /* would mark it unbootable */
            if (g_misc_ctrl[12 + s * 2 + 1] != new_ctrl[12 + s * 2 + 1])
                return false;
            continue;
        }
        /* Any change to a non-active slot (unbootable, priority, ...). */
        if (g_misc_ctrl[12 + s * 2] != new_ctrl[12 + s * 2] ||
            g_misc_ctrl[12 + s * 2 + 1] != new_ctrl[12 + s * 2 + 1])
            return false;
    }
    return true;
}

static void kp_commit_misc_ctrl(const u8 *new_ctrl)
{
    int s;
    kp_memcopy(g_misc_ctrl, new_ctrl, KP_MISC_CTRL_SIZE);
    for (s = 0; s < 4; s++)
        g_misc_prio[s] = g_misc_ctrl[12 + s * 2] & 0x0f;
}

static bool kp_boot_hal_comm(const char *comm)
{
    if (!comm || !comm[0]) return false;
    if (kp_strncmp(comm, "android.hardware", 15) == 0) return true;
    if (kp_strstr(comm, "boot@") != NULL) return true;
    if (kp_strstr(comm, "boot_control") != NULL) return true;
    if (kp_strstr(comm, "bootctrl") != NULL) return true;
    if (kp_strstr(comm, "hal_boot") != NULL) return true;
    return false;
}

static void kp_handle_vfs_write(hook_fargs4_t *args, struct file *f,
                                const void __user *ubuf, u64 count, void *posp)
{
    u64 off = 0, end;
    u64 overlap_start, overlap_end, overlap_len;
    u32 dev = 0, mode = 0;
    char fdpath[KP_ABS_PATH_MAX];
    u8 new_ctrl[KP_MISC_CTRL_SIZE];
    struct proc_info pi;
    const char *result;
    const char *reason;
    const char *comm;
    bool allowed;
    bool ota_ok;
    bool full_ctrl;
    int i;

    if (!f || kp_is_err(f)) return;
    if (!g_slot_guard_supported || !p_copy_from_user || g_off_file_f_pos < 0)
        return;
    if (!count) return;

    if (posp) off = (u64)*(loff_t *)posp;
    else off = (u64)(*(loff_t *)((char *)f + g_off_file_f_pos));

    if (count > ~0ULL - off) end = ~0ULL;
    else end = off + count;
    if (off >= (u64)KP_MISC_CTRL_OFFSET + KP_MISC_CTRL_SIZE ||
        end <= (u64)KP_MISC_CTRL_OFFSET)
        return;

    if (!kp_file_target(f, &dev, &mode, fdpath, sizeof(fdpath))) return;
    if (!S_ISBLK(mode) || !g_misc_dev_known || dev != g_misc_dev) return;
    if (!fdpath[0]) kp_strlcpy(fdpath, "misc", sizeof(fdpath));

    overlap_start = off < (u64)KP_MISC_CTRL_OFFSET ?
                    (u64)KP_MISC_CTRL_OFFSET : off;
    overlap_end = end > (u64)KP_MISC_CTRL_OFFSET + KP_MISC_CTRL_SIZE ?
                  (u64)KP_MISC_CTRL_OFFSET + KP_MISC_CTRL_SIZE : end;
    if (overlap_end <= overlap_start) return;
    overlap_len = overlap_end - overlap_start;
    full_ctrl = off <= (u64)KP_MISC_CTRL_OFFSET &&
                end >= (u64)KP_MISC_CTRL_OFFSET + KP_MISC_CTRL_SIZE;
    comm = get_task_comm(current);

    if (!g_misc_valid) {
        if (full_ctrl && kp_boot_hal_comm(comm)) {
            if (p_copy_from_user(new_ctrl,
                                 (const u8 __user *)ubuf +
                                     ((u64)KP_MISC_CTRL_OFFSET - off),
                                 KP_MISC_CTRL_SIZE) != 0)
                return;
            if (kp_get_u32(new_ctrl + 4) == KP_BOOT_CTRL_MAGIC &&
                new_ctrl[8] == KP_BOOT_CTRL_VERSION &&
                kp_boot_ctrl_crc_ok(new_ctrl)) {
                kp_commit_misc_ctrl(new_ctrl);
                g_misc_valid = true;
                kp_get_proc_info(&pi);
                kp_log_event("SLOT_META", "ALLOW", "boot-hal-reinit", "misc",
                             g_misc_dev, true, fdpath, &pi);
            }
            return;
        }

        ota_ok = kp_ota_active();
        allowed = ota_ok;
        if (!allowed) allowed = kp_parent_is_ksud_ota();
        kp_get_proc_info(&pi);
        if (allowed) {
            result = "ALLOW";
            reason = ota_ok ? "slot-meta-ota" : "slot-meta-ksud";
        } else if (g_dryrun) {
            result = "DRYRUN";
            reason = "slot-meta-invalid";
        } else {
            result = "BLOCK";
            reason = "slot-meta-invalid";
        }
        kp_log_event("SLOT_META", result, reason, "misc", g_misc_dev, true,
                     fdpath, &pi);
        if (!allowed && !g_dryrun) {
            args->ret = (u64)-EPERM;
            args->skip_origin = 1;
        }
        return;
    }

    for (i = 0; i < KP_MISC_CTRL_SIZE; i++) new_ctrl[i] = g_misc_ctrl[i];
    if (p_copy_from_user(new_ctrl + (overlap_start - (u64)KP_MISC_CTRL_OFFSET),
                         (const u8 __user *)ubuf + (overlap_start - off),
                         (unsigned long)overlap_len) != 0)
        return;

    if (kp_misc_meta_ok(new_ctrl)) {
        kp_commit_misc_ctrl(new_ctrl);
        kp_get_proc_info(&pi);
        kp_log_event("SLOT_META", "ALLOW", "slot-meta-normal", "misc",
                     g_misc_dev, true, fdpath, &pi);
        return;
    }

    ota_ok = kp_ota_active();
    allowed = ota_ok;
    if (!allowed) allowed = kp_parent_is_ksud_ota();
    kp_get_proc_info(&pi);
    if (allowed) {
        result = "ALLOW";
        reason = ota_ok ? "slot-meta-ota" : "slot-meta-ksud";
        kp_commit_misc_ctrl(new_ctrl);
    } else if (g_dryrun) {
        result = "DRYRUN";
        reason = "slot-meta-change";
    } else {
        result = "BLOCK";
        reason = "slot-meta-change";
    }
    kp_log_event("SLOT_META", result, reason, "misc", g_misc_dev, true,
                 fdpath, &pi);
    if (!allowed && !g_dryrun) {
        args->ret = (u64)-EPERM;
        args->skip_origin = 1;
    }
}

static void before_vfs_write(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    kp_handle_vfs_write(args, (struct file *)args->arg0,
                        (const void __user *)args->arg1,
                        (u64)args->arg2, (void *)args->arg3);
}

/* ------------------------------------------------------------------------- */
/* Control command                                                           */
/* ------------------------------------------------------------------------- */

static void kp_control_reply(char *out_msg, int outlen, const char *text)
{
    if (!out_msg || outlen <= 0 || !text) return;
    {
        char buf[KP_CMD_MAX];
        int n = (int)kp_snprintf(buf, sizeof(buf), "%s", text);
        int max;
        if (n < 0) return;
        max = outlen - 1;
        if (max >= (int)sizeof(buf)) max = (int)sizeof(buf) - 1;
        if (n > max) n = max;
        buf[n] = 0;
        compat_copy_to_user(out_msg, buf, n + 1);
    }
}

static const char kp_help_text[] =
    "kpm_anti_brick_strict commands:\n"
    "  enforce                switch to ENFORCE mode (requires key=<secret>)\n"
    "  observe                switch to observe/DRYRUN mode (requires key=<secret>)\n"
    "  logs                   show the latest 15 anti-brick log events (ALLOW merged)\n"
    "  status                 show mode, hooks/protection state, readiness, partition map and windows\n"
    "  mode enforce           alias of enforce (requires key=<secret>)\n"
    "  mode dryrun            alias of observe (requires key=<secret>)\n"
    "  reload                 rescan /dev/block/by-name and rebuild the dev_t map (requires key=<secret>)\n"
    "  arm ota [seconds]      allow boot_control HAL / bootctl slot changes for N seconds (default 600, max 7200; requires key)\n"
    "  arm boot [seconds]     allow ksud boot-patch/boot-restore without manager ancestor for N seconds (default 300, max 3600; requires key)\n"
    "  ota off                clear the OTA window (requires key=<secret>)\n"
    "  boot off               clear the boot-patch window (requires key=<secret>)\n"
    "  default load mode is ENFORCE; only exact dryrun/observe load words start DRYRUN\n"
    "  protected commands require key=<secret>: enforce, observe, mode enforce, mode dryrun, reload, arm/ota/boot on/off\n"
    "  set the load key with --args 'key=<secret>' (never logged; no random key generation)\n"
    "  mode-switch attempts are audited in dmesg with result/reason/uid/pid/comm\n"
    "  status and logs do not require a key\n"
    "  help                   this text\n";

/* Hook-install/protection summary used by status and load diagnostics. */
static void kp_hooks_line(char *out, size_t n)
{
    if (!out || n == 0) return;
    kp_snprintf(out, n,
                "do_filp_open=%d do_mknodat=%d vfs_ioctl=%d ksys_ioctl=%d kernel_restart=%d vfs_write=%d",
                g_hook_open, g_hook_mknodat,
                (g_hook_ioctl && g_ioctl_hook_func == g_fn_vfs_ioctl),
                (g_hook_ioctl && g_ioctl_hook_func == g_fn_ksys_ioctl),
                g_hook_reboot, g_hook_write);
}

static void kp_failed_add(char *out, int *off, int n, const char *name)
{
    if (*off > 0) kp_appendf(out, off, n, ",");
    kp_appendf(out, off, n, "%s", name);
}

static void kp_failed_items(char *out, size_t n)
{
    int off = 0;

    if (!out || n == 0) return;
    out[0] = 0;
    if (!g_hook_open) kp_failed_add(out, &off, (int)n, "do_filp_open");
    if (!g_hook_mknodat) kp_failed_add(out, &off, (int)n, "do_mknodat");
    if (!g_hook_ioctl) kp_failed_add(out, &off, (int)n, "ioctl");
    if (!g_hook_reboot) kp_failed_add(out, &off, (int)n, "kernel_restart");
    if (!g_hook_write) kp_failed_add(out, &off, (int)n, "vfs_write");
    if (g_init_incomplete) kp_failed_add(out, &off, (int)n, "init");
}

static const char *kp_protection_state(void)
{
    if (!g_hook_open) return "UNPROTECTED";
    if (g_init_incomplete) return "INCOMPLETE";
    if (!g_hook_mknodat || !g_hook_ioctl || !g_hook_reboot || !g_hook_write)
        return "DEGRADED";
    return "PROTECTED";
}

/* Mode-switch audit in dmesg; never receives key material. */
static void kp_mode_audit(const char *target, const char *result, const char *reason)
{
    struct proc_info pi;

    kp_get_proc_info(&pi);
    kp_log_event("MODE_SWITCH", result, reason, target, 0, false, "control", &pi);
}

static u64 kp_hash_key(const char *key)
{
    u64 h = 1469598103934665603ULL;

    while (key && *key) {
        h ^= (u64)(unsigned char)*key++;
        h *= 1099511628211ULL;
    }
    return h;
}

static bool kp_key_ok(const char *key)
{
    if (!g_key_set || !key || !key[0]) return false;
    return kp_hash_key(key) == g_key_hash;
}

/* Remove a single key=<secret> token from args.  The plaintext is copied into
 * the caller's key buffer and the clean argument string never contains it. */
static bool kp_extract_key_token(const char *args, char *clean, size_t clean_len,
                                 char *key, size_t key_len, bool *key_found)
{
    const char *p = args ? args : "";
    int co = 0;
    bool found = false;

    if (!clean || clean_len < 1 || !key || key_len < 1 || !key_found) return false;
    clean[0] = 0;
    key[0] = 0;
    *key_found = false;

    while (*p) {
        const char *start;
        size_t len, i;

        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        start = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        len = (size_t)(p - start);

        if (len >= 4 && start[0] == 'k' && start[1] == 'e' &&
            start[2] == 'y' && start[3] == '=') {
            size_t vlen = len - 4;
            if (found || vlen == 0 || vlen >= key_len) return false;
            for (i = 0; i < vlen; i++) key[i] = start[4 + i];
            key[vlen] = 0;
            found = true;
            continue;
        }

        if (co + (int)len + 2 > (int)clean_len) return false;
        for (i = 0; i < len; i++) clean[co++] = start[i];
        clean[co++] = ' ';
    }
    clean[co] = 0;
    *key_found = found;
    return true;
}

static long anti_brick_control0(const char *args, char *__user out_msg, int outlen)
{
    char cmd[64];
    char arg1[64];
    char arg2[64];
    char clean_args[512];
    char key[128];
    bool key_found = false;
    bool key_ok = false;
    const char *p;
    char out[KP_CMD_MAX];
    int off = 0;

    kp_memzero(cmd, sizeof(cmd));
    kp_memzero(arg1, sizeof(arg1));
    kp_memzero(arg2, sizeof(arg2));
    if (!kp_extract_key_token(args, clean_args, sizeof(clean_args),
                              key, sizeof(key), &key_found)) {
        kp_control_reply(out_msg, outlen, "refused: malformed key arguments\n");
        return 0;
    }
    key_ok = g_key_set && key_found && kp_key_ok(key);
    kp_memzero(key, sizeof(key));
    p = clean_args;

    /* Very small tokenizer; the control surface has no quoting requirements. */
    while (*p == ' ' || *p == '\t') p++;
    {
        int i = 0;
        while (*p && *p != ' ' && *p != '\t' && i + 1 < (int)sizeof(cmd)) cmd[i++] = *p++;
        cmd[i] = 0;
    }
    while (*p == ' ' || *p == '\t') p++;
    {
        int i = 0;
        while (*p && *p != ' ' && *p != '\t' && i + 1 < (int)sizeof(arg1)) arg1[i++] = *p++;
        arg1[i] = 0;
    }
    while (*p == ' ' || *p == '\t') p++;
    {
        int i = 0;
        while (*p && *p != ' ' && *p != '\t' && i + 1 < (int)sizeof(arg2)) arg2[i++] = *p++;
        arg2[i] = 0;
    }

    out[0] = 0;

    if (kp_strcmp(cmd, "enforce") == 0) {
        kp_strlcpy(cmd, "mode", sizeof(cmd));
        kp_strlcpy(arg1, "enforce", sizeof(arg1));
    } else if (kp_strcmp(cmd, "observe") == 0) {
        kp_strlcpy(cmd, "mode", sizeof(cmd));
        kp_strlcpy(arg1, "dryrun", sizeof(arg1));
    }

    if (!cmd[0] || kp_strcmp(cmd, "help") == 0) {
        kp_control_reply(out_msg, outlen, kp_help_text);
        return 0;
    }

    if (kp_strcmp(cmd, "logs") == 0) {
        unsigned int count;
        unsigned int i;

        while (__atomic_test_and_set(&g_log_ring_lock, __ATOMIC_ACQUIRE)) { }
        count = g_log_ring_count;
        kp_appendf(out, &off, (int)sizeof(out), "recent %u events:\n", count);
        for (i = 0; i < count; i++) {
            if (g_log_ring[i].count > 1) {
                kp_appendf(out, &off, (int)sizeof(out), "x%u %s\n",
                           g_log_ring[i].count, g_log_ring[i].line);
            } else {
                kp_appendf(out, &off, (int)sizeof(out), "%s\n",
                           g_log_ring[i].line);
            }
        }
        __atomic_clear(&g_log_ring_lock, __ATOMIC_RELEASE);
        kp_control_reply(out_msg, outlen, out);
        return 0;
    }

    if (kp_strcmp(cmd, "status") == 0) {
        char hooks[160];
        char failed[128];
        const char *protection = kp_protection_state();

        kp_hooks_line(hooks, sizeof(hooks));
        kp_failed_items(failed, sizeof(failed));
        if (!failed[0]) kp_strlcpy(failed, "none", sizeof(failed));
        kp_appendf(out, &off, (int)sizeof(out),
                   "name=kpm_anti_brick_strict version=1.0.7 mode=%s protection=%s btf=%s ready=%s selinux=%s parts=%d map=%s slot_guard=%s misc_valid=%s ota=%s key=%s\n",
                   g_dryrun ? "DRYRUN" : "ENFORCE", protection,
                   g_btf_ok ? "yes" : "no",
                   g_ready ? "yes" : "no",
                   g_selinux_ok ? "yes" : "no",
                   g_part_count,
                   g_map_ready ? "ready" : "empty",
                   g_slot_guard_supported ? (g_misc_valid ? "ready" : "invalid") : "unsupported",
                   g_misc_valid ? "yes" : "no",
                   kp_ota_active() ? "armed" : "off",
                   g_key_set ? "set" : "none");
        kp_appendf(out, &off, (int)sizeof(out), "boot_arm=%s\n",
                   kp_boot_arm_active() ? "armed" : "off");
        kp_appendf(out, &off, (int)sizeof(out), "hooks(%s)\n", hooks);
        kp_appendf(out, &off, (int)sizeof(out), "failed=%s\n", failed);
        kp_appendf(out, &off, (int)sizeof(out), "procerr=%s err=%ld\n",
                   g_proc_err_what ? g_proc_err_what : "none",
                   g_proc_err_code);
        kp_control_reply(out_msg, outlen, out);
        return 0;
    }

    if (kp_strcmp(cmd, "mode") == 0) {
        const char *target = arg1;

        if (kp_strcmp(arg1, "enforce") != 0 && kp_strcmp(arg1, "dryrun") != 0) {
            kp_control_reply(out_msg, outlen, "usage: mode dryrun|enforce\n");
            return 0;
        }
        if (!g_key_set) {
            kp_mode_audit(target, "BLOCK", "mode-no-key");
            kp_control_reply(out_msg, outlen,
                             "refused: no load key configured (use --args 'key=<secret>')\n");
            return 0;
        }
        if (!key_ok) {
            kp_mode_audit(target, "BLOCK", "mode-bad-key");
            kp_control_reply(out_msg, outlen, "refused: bad or missing key\n");
            return 0;
        }
        if (kp_strcmp(arg1, "enforce") == 0) {
            if (!g_ready || !g_map_ready) {
                g_dryrun = true;
                kp_mode_audit(target, "BLOCK", "mode-incomplete");
                kp_control_reply(out_msg, outlen,
                                 "refused: BTF/offset readiness or partition map is incomplete; staying in DRYRUN\n");
                return 0;
            }
            if (!g_hook_open) {
                g_dryrun = true;
                kp_mode_audit(target, "BLOCK", "mode-unprotected");
                kp_control_reply(out_msg, outlen,
                                 "refused: do_filp_open hook is not installed; staying in DRYRUN\n");
                return 0;
            }
            g_dryrun = false;
            kp_mode_audit(target, "ALLOW", "mode-ok");
            kp_control_reply(out_msg, outlen, "mode=ENFORCE\n");
            return 0;
        }
        g_dryrun = true;
        kp_mode_audit(target, "ALLOW", "mode-ok");
        kp_control_reply(out_msg, outlen, "mode=DRYRUN\n");
        return 0;
    }

    if (kp_strcmp(cmd, "reload") == 0) {
        if (!g_key_set) {
            kp_control_reply(out_msg, outlen,
                             "refused: no load key configured (use --args 'key=<secret>')\n");
            return 0;
        }
        if (!key_ok) {
            kp_control_reply(out_msg, outlen, "refused: bad or missing key\n");
            return 0;
        }
        kp_build_part_map();
        kp_read_misc_ctrl();
        g_slot_guard_supported = (p_fget && kp_kernel_read_available() && p_filp_open && p_fput &&
                                  p_copy_from_user && g_off_file_f_pos >= 0 &&
                                  g_off_file_f_inode >= 0 && g_off_inode_i_mode >= 0 &&
                                  g_off_inode_i_rdev >= 0 && g_misc_dev_known);
        g_init_incomplete = (!g_ready || !g_map_ready);
        if (g_init_incomplete) {
            if (!g_dryrun)
                pr_warn(KPM_TAG " reload produced an empty partition map/readiness; forcing DRYRUN\n");
            g_dryrun = true;
        }
        {
            char failed[128];
            const char *protection = kp_protection_state();

            kp_failed_items(failed, sizeof(failed));
            if (!failed[0]) kp_strlcpy(failed, "none", sizeof(failed));
            kp_appendf(out, &off, (int)sizeof(out),
                       "reload: parts=%d map=%s slot_guard=%s misc_valid=%s protection=%s failed=%s\n",
                       g_part_count, g_map_ready ? "ready" : "empty",
                       g_slot_guard_supported ? "supported" : "unsupported",
                       g_misc_valid ? "yes" : "no", protection, failed);
        }
        kp_control_reply(out_msg, outlen, out);
        return 0;
    }

    if (kp_strcmp(cmd, "ota") == 0 || kp_strcmp(cmd, "boot") == 0 ||
        kp_strcmp(cmd, "arm") == 0) {
        const char *sub = arg1;
        const char *num = arg2;
        bool is_ota = (kp_strcmp(cmd, "ota") == 0);

        if (kp_strcmp(cmd, "arm") == 0) {
            if (kp_strcmp(arg1, "ota") == 0) {
                is_ota = true;
                sub = "on";
                num = arg2;
            } else if (kp_strcmp(arg1, "boot") == 0) {
                is_ota = false;
                sub = "on";
                num = arg2;
            } else {
                kp_control_reply(out_msg, outlen, "usage: arm ota [seconds] | arm boot [seconds]\n");
                return 0;
            }
        } else if (kp_strcmp(cmd, "boot") == 0) {
            is_ota = false;
        }

        if (kp_strcmp(sub, "off") == 0) {
            if (!g_key_set) {
                kp_control_reply(out_msg, outlen,
                                 "refused: no load key configured (use --args 'key=<secret>')\n");
                return 0;
            }
            if (!key_ok) {
                kp_control_reply(out_msg, outlen, "refused: bad or missing key\n");
                return 0;
            }
            if (is_ota) {
                g_ota_until = 0;
                kp_control_reply(out_msg, outlen, "ota=off\n");
            } else {
                g_boot_arm_until = 0;
                kp_control_reply(out_msg, outlen, "boot=off\n");
            }
            return 0;
        }
        if (kp_strcmp(sub, "on") == 0) {
            int sec;
            if (!g_key_set) {
                kp_control_reply(out_msg, outlen,
                                 "refused: no load key configured (use --args 'key=<secret>')\n");
                return 0;
            }
            if (!key_ok) {
                kp_control_reply(out_msg, outlen, "refused: bad or missing key\n");
                return 0;
            }
            sec = kp_parse_int(num);
            if (sec <= 0) sec = is_ota ? 600 : 300;
            if (sec > (is_ota ? 7200 : 3600)) sec = is_ota ? 7200 : 3600;
            if (p_time_seconds) {
                if (is_ota) g_ota_until = kp_now_seconds() + (unsigned long long)sec;
                else g_boot_arm_until = kp_now_seconds() + (unsigned long long)sec;
            } else {
                if (is_ota) g_ota_until = ~0ULL;
                else g_boot_arm_until = ~0ULL;
            }
            kp_appendf(out, &off, (int)sizeof(out), "%s=on seconds=%d\n",
                       is_ota ? "ota" : "boot", sec);
            kp_control_reply(out_msg, outlen, out);
            return 0;
        }
        kp_control_reply(out_msg, outlen, "usage: ota on [seconds] | ota off | boot on [seconds] | boot off\n");
        return 0;
    }

    kp_control_reply(out_msg, outlen, kp_help_text);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Module init / exit                                                        */
/* ------------------------------------------------------------------------- */

/* Full-token match: whitespace/tab separates tokens; substrings do not match. */
static bool kp_args_has_word(const char *args, const char *word)
{
    const char *p = args;
    size_t wlen, i;

    if (!args || !word || !word[0]) return false;
    wlen = kp_strlen(word);
    while (*p) {
        const char *start;
        size_t len;
        bool same = true;

        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        start = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        len = (size_t)(p - start);
        if (len != wlen) continue;
        for (i = 0; i < len; i++) {
            if (start[i] != word[i]) {
                same = false;
                break;
            }
        }
        if (same) return true;
    }
    return false;
}

static void kp_install_hooks(void)
{
    hook_err_t e;

    /*
     * Hook inner kernel C functions with hook_wrap(), never syscall table
     * hooks.  SukiSU Nova places Kprobes (BRK) at syscall handler entries;
     * syscall hooks (inline or fp) still route through kpm_transit4 on this
     * host and crash.  The inner VFS functions below avoid those entry
     * breakpoints.
     */
    if (g_fn_do_filp_open) {
        e = hook_wrap(g_fn_do_filp_open, 3, (void *)before_do_filp_open, NULL, NULL);
        if (e == 0) g_hook_open = true;
        else pr_err(KPM_TAG " hook do_filp_open failed: %d\n", (int)e);
    } else {
        pr_err(KPM_TAG " do_filp_open not found\n");
    }

    if (g_fn_do_mknodat) {
        e = hook_wrap(g_fn_do_mknodat, 4, (void *)before_do_mknodat, NULL, NULL);
        if (e == 0) g_hook_mknodat = true;
        else pr_err(KPM_TAG " hook do_mknodat failed: %d\n", (int)e);
    } else {
        pr_err(KPM_TAG " do_mknodat not found; skip mknod hook\n");
    }

    if (g_fn_vfs_ioctl) {
        e = hook_wrap(g_fn_vfs_ioctl, 3, (void *)before_vfs_ioctl, NULL, NULL);
        if (e == 0) {
            g_hook_ioctl = true;
            g_ioctl_hook_func = g_fn_vfs_ioctl;
            g_ioctl_hook_before = (void *)before_vfs_ioctl;
        } else {
            pr_err(KPM_TAG " hook vfs_ioctl failed: %d\n", (int)e);
        }
    }
    if (!g_hook_ioctl && g_fn_ksys_ioctl) {
        e = hook_wrap(g_fn_ksys_ioctl, 3, (void *)before_ksys_ioctl, NULL, NULL);
        if (e == 0) {
            g_hook_ioctl = true;
            g_ioctl_hook_func = g_fn_ksys_ioctl;
            g_ioctl_hook_before = (void *)before_ksys_ioctl;
        } else {
            pr_err(KPM_TAG " hook ksys_ioctl failed: %d\n", (int)e);
        }
    }
    if (!g_hook_ioctl)
        pr_err(KPM_TAG " vfs_ioctl/ksys_ioctl not hooked\n");

    if (g_fn_kernel_restart) {
        e = hook_wrap(g_fn_kernel_restart, 1, (void *)before_kernel_restart, NULL, NULL);
        if (e == 0) g_hook_reboot = true;
        else pr_err(KPM_TAG " hook kernel_restart failed: %d\n", (int)e);
    } else {
        pr_err(KPM_TAG " kernel_restart not found; skip restart hook\n");
    }

    if (g_fn_vfs_write) {
        e = hook_wrap(g_fn_vfs_write, 4, (void *)before_vfs_write, NULL, NULL);
        if (e == 0) g_hook_write = true;
        else pr_err(KPM_TAG " hook vfs_write failed: %d\n", (int)e);
    } else {
        pr_err(KPM_TAG " vfs_write not found; skip write hook\n");
    }
}

static void kp_remove_hooks(void)
{
    if (g_hook_open) {
        hook_unwrap(g_fn_do_filp_open, (void *)before_do_filp_open, NULL);
        g_hook_open = false;
    }
    if (g_hook_mknodat) {
        hook_unwrap(g_fn_do_mknodat, (void *)before_do_mknodat, NULL);
        g_hook_mknodat = false;
    }
    if (g_hook_ioctl) {
        hook_unwrap(g_ioctl_hook_func, g_ioctl_hook_before, NULL);
        g_hook_ioctl = false;
        g_ioctl_hook_func = NULL;
        g_ioctl_hook_before = NULL;
    }
    if (g_hook_reboot) {
        hook_unwrap(g_fn_kernel_restart, (void *)before_kernel_restart, NULL);
        g_hook_reboot = false;
    }
    if (g_hook_write) {
        hook_unwrap(g_fn_vfs_write, (void *)before_vfs_write, NULL);
        g_hook_write = false;
    }
}

static long anti_brick_init(const char *args, const char *event, void *__user reserved)
{
    char load_args[512];
    char load_key[128];
    bool load_key_found = false;
    const char *pargs;

    if (!kp_extract_key_token(args, load_args, sizeof(load_args),
                              load_key, sizeof(load_key), &load_key_found)) {
        load_args[0] = 0;
        load_key[0] = 0;
        load_key_found = false;
        pr_warn(KPM_TAG " malformed load args; key not configured\n");
    }
    if (load_key_found) {
        g_key_hash = kp_hash_key(load_key);
        g_key_set = true;
    }
    kp_memzero(load_key, sizeof(load_key));
    pargs = load_args;

    (void)event;
    (void)reserved;

    g_seq = 0;
    g_ota_until = 0;
    g_boot_arm_until = 0;
    g_load_nonce = get_random_u64();
    if (!g_load_nonce)
        g_load_nonce = (u64)kp_now_seconds() ^ (u64)(unsigned long)current;
    /* Default ENFORCE.  Only exact whitespace-separated dryrun/observe
     * tokens select DRYRUN.  The key token was already removed above. */
    g_dryrun = kp_args_has_word(pargs, "dryrun") ||
               kp_args_has_word(pargs, "observe");

    kp_init_functions();
    kp_init_offsets();

    g_ready = g_btf_ok && p_filp_open && p_fput && p_d_path && p_fget &&
              g_off_file_f_path >= 0 && g_off_file_f_inode >= 0 &&
              g_off_inode_i_mode >= 0 && g_off_inode_i_rdev >= 0 &&
              g_off_filename_name >= 0 && g_off_open_flags_open_flag >= 0 &&
              g_off_task_real_parent >= 0 && p_access_remote_vm &&
              task_struct_offset.mm_offset > 0 && task_struct_offset.cred_offset > 0 &&
              cred_offset.uid_offset >= 0 && mm_struct_offset.arg_start_offset >= 0 &&
              mm_struct_offset.arg_end_offset >= 0 &&
              task_struct_offset.pid_offset > 0 &&
              task_struct_offset.comm_offset > 0;

    kp_build_part_map();
    kp_read_misc_ctrl();

    g_slot_guard_supported = (p_fget && kp_kernel_read_available() && p_filp_open && p_fput &&
                              p_copy_from_user && g_off_file_f_pos >= 0 &&
                              g_off_file_f_inode >= 0 && g_off_inode_i_mode >= 0 &&
                              g_off_inode_i_rdev >= 0 && g_misc_dev_known);

    {
        char ctx[KP_CTX_MAX];
        kp_get_current_scontext(ctx, sizeof(ctx));
        g_selinux_ok = !kp_ctx_unknown(ctx);
    }

    g_init_incomplete = (!g_ready || !g_map_ready);
    if (g_init_incomplete) {
        if (!g_dryrun)
            pr_warn(KPM_TAG " BTF/offset readiness or partition map incomplete; forcing DRYRUN\n");
        g_dryrun = true;
    }

    kp_install_hooks();
    if (!g_hook_open) {
        if (!g_dryrun)
            pr_warn(KPM_TAG " do_filp_open hook failed; forcing DRYRUN (UNPROTECTED)\n");
        g_dryrun = true;
    }

    {
        char hooks[160];
        char failed[128];
        const char *protection;

        kp_hooks_line(hooks, sizeof(hooks));
        kp_failed_items(failed, sizeof(failed));
        if (!failed[0]) kp_strlcpy(failed, "none", sizeof(failed));
        protection = kp_protection_state();
        pr_info(KPM_TAG
                " loaded: mode=%s protection=%s failed=%s btf=%d ready=%d selinux=%d parts=%d map=%d "
                "slot_guard=%d misc_valid=%d load_nonce=%016llx key=%d hooks(%s)\n",
                g_dryrun ? "DRYRUN" : "ENFORCE", protection, failed,
                g_btf_ok, g_ready, g_selinux_ok, g_part_count, g_map_ready,
                g_slot_guard_supported, g_misc_valid, g_load_nonce, g_key_set, hooks);
        if (kp_strcmp(protection, "PROTECTED") != 0)
            pr_warn(KPM_TAG " protection=%s failed=%s hooks(%s)\n",
                    protection, failed, hooks);
    }
    return 0;
}

static long anti_brick_exit(void *__user reserved)
{
    (void)reserved;
    kp_remove_hooks();
    pr_info(KPM_TAG " unloaded\n");
    return 0;
}

KPM_INIT(anti_brick_init);
KPM_CTL0(anti_brick_control0);
KPM_EXIT(anti_brick_exit);
