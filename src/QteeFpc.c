/* SPDX-License-Identifier: Apache-2.0 */
/*
 * QteeFpc.c - Native Windows 11 ARM64 SM8550 QTEE SMCInvoke + SHMBridge + RPMB +
 * FPC1553 ("fpcsheng") + Keymaster64 Gatekeeper client for Xiaomi Pad 6S Pro (sheng).
 *
 * Combines:
 *   - Bare-metal SM8550 QTEE SMCInvoke / SHMBridge / RPMB transport from SharkyWoA QcomDevAuth.c
 *   - FPC1553 QTEE protocol & Keymaster64 Gatekeeper CBOR flow from xiaomi-sheng-fingerprint
 */
#include "win_nt_min.h"
#include "win_file_log.h"
#include "sm8550_mmio.h"
#include "QcomTeeWire.h"
#include "QcomRpmh.h"
#include "QteeFpc.h"

#define FPC_CMD_DB_BASE        0x81C60000ULL
#define FPC_CMD_DB_SIZE        0x20000U
#define FPC_RSC_SIZE           0x10000U
#define FPC_TCS_BASE           0xD00U
#define FPC_TCS_INDEX          2U

#define FPC_LOG_PATH           L"\\SystemRoot\\System32\\drivers\\winsheng_fpc.log"
#define FPC_LOG_MAX_BYTES      65536U
#define FPC_TA_ELF_PATH        L"\\SystemRoot\\System32\\drivers\\fpcsheng.elf"
#define FPC_TA_MBN_PATH        L"\\SystemRoot\\System32\\drivers\\fpcsheng.mbn"
#define FPC_DB_FILE_PATH       L"\\SystemRoot\\System32\\drivers\\winsheng_fpc.db"
#define FPC_DB_TMP_PATH        L"\\SystemRoot\\System32\\drivers\\winsheng_fpc.db.tmp"
#define FPC_DB_BAK_PATH        L"\\SystemRoot\\System32\\drivers\\winsheng_fpc.db.bak"
#define FPC_POOL_TAG           0x43504657U /* 'WFPC' */

#define FPC_FILE_RENAME_CLASS    10UL
#define FPC_DELETE_ACCESS        0x00010000UL
#define FPC_FILE_READ_ATTRIBUTES 0x00000080UL

typedef struct _FPC_FILE_RENAME_INFO {
    BOOLEAN ReplaceIfExists;
    UCHAR   Pad[7];
    HANDLE  RootDirectory;
    ULONG   FileNameLength;
    WCHAR   FileName[128];
} FPC_FILE_RENAME_INFO;

DLLIMPORT NTSTATUS NTAPI ZwSetInformationFile(
    HANDLE FileHandle,
    PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    ULONG FileInformationClass);

/* QSEEComCompatAppLoader ops (fpc_qtee_compat.h) */
#define QTEE_LOADER_OP_LOAD_REGION  0U
#define QTEE_LOADER_OP_LOOKUP       2U

/* FPC1553 routes & ops (fpc_protocol.h) */
#define FPC_ROUTE_HW_AUTH           3U
#define FPC_ROUTE_DB                4U
#define FPC_ROUTE_SENSOR            10U
#define FPC_ROUTE_BIOMETRIC         11U

#define FPC_SENSOR_INIT             0U
#define FPC_SENSOR_CHECK_FINGER_LOST 1U
#define FPC_SENSOR_FINGER_LOST_SETUP 2U
#define FPC_SENSOR_FINGER_DOWN_SETUP 3U
#define FPC_SENSOR_CAPTURE          4U
#define FPC_SENSOR_DEEP_SLEEP       5U
#define FPC_SENSOR_IRQ_QUALIFICATION 11U
#define FPC_SENSOR_ZONE_COUNT       15U

#define FPC_BIO_INIT                0U
#define FPC_BIO_BEGIN_ENROLL        1U
#define FPC_BIO_ENROLL              2U
#define FPC_BIO_END_ENROLL          3U
#define FPC_BIO_IDENTIFY            4U
#define FPC_BIO_UPDATE_TEMPLATE     5U
#define FPC_BIO_LOAD_EMPTY_DB       7U
#define FPC_BIO_ENUMERATE_IDS       8U
#define FPC_BIO_DELETE_TEMPLATE     9U
#define FPC_BIO_SET_ACTIVE_GROUP    10U
#define FPC_BIO_GET_DATABASE_ID     11U
#define FPC_BIO_LOAD_INSTANCE_DATA  19U
#define FPC_BIO_SET_GID             20U
#define FPC_BIO_IS_TEMPLATE_NICE    21U

#define FPC_AUTH_SET_CHALLENGE      1U
#define FPC_AUTH_GET_ENROLL_CHALLENGE 2U
#define FPC_AUTH_AUTHORIZE_ENROLL   3U
#define FPC_AUTH_GET_AUTH_RESULT    4U
#define FPC_AUTH_UNWRAP_TOKEN_KEY   5U

#define FPC_DB_GET_SIZE             6U
#define FPC_DB_OPEN                 14U
#define FPC_DB_CLOSE                15U
#define FPC_DB_READ                 16U
#define FPC_DB_WRITE                17U

#define FPC_FIELD_U32_OFFSET        0x10U
#define FPC_FIELD_U32_2_OFFSET      0x14U
#define FPC_FIELD_BYTES_OFFSET      0x18U
#define FPC_COMMAND_SIZE            64U
#define FPC_SMALL_SHARED_SIZE       4096U
#define FPC_DB_CHUNK_SIZE           0x3FF80U /* 256 KiB chunk (fits safely in 256 KiB DMA buf) */
#define FPC_DB_DMA_BYTES            (256U * 1024U)
#define FPC_DB_OVERHEAD             0x80U

/* Keymaster64 + Gatekeeper commands */
#define KEYMASTER_SHARED_SIZE       0xA000U
#define KEYMASTER_GET_VERSION       0x200U
#define KEYMASTER_GET_AUTH_TOKEN_KEY 0x205U
#define KEYMASTER_SET_VERSION       0x207U
#define GATEKEEPER_ENROLL_COMMAND   0x21001U
#define GATEKEEPER_VERIFY_COMMAND   0x21002U
#define GATEKEEPER_HAT_SIZE         69U

/* Windows Storage RPMB IOCTLs */
#define IOCTL_STORAGE_QUERY_PROPERTY    0x002D1400UL
#define IOCTL_STORAGE_RPMB_COMMAND      0x002D1C98UL
#define STORAGE_ADAPTER_RPMB_PROPERTY   16UL
#define PROPERTY_STANDARD_QUERY         0UL
#define RPMB_REQ_READ_COUNTER           0x0002U
#define RPMB_REQ_AUTH_DATA_WRITE        0x0003U
#define RPMB_REQ_AUTH_DATA_READ         0x0004U

#define SCM_INTERRUPTED             1LL
#define SCM_BUSY                    (-12LL)

#define FPC_INBUF_BYTES             (64U * 1024U)
#define FPC_OUTBUF_BYTES            4096U
#define FPC_RPMB_BYTES              QTEE_RPMB_BUF_ALLOC

/* Non-secure QTEE object IDs */
#define RPMB_MEM_ID                 (QTEE_OBJ_NS_BIT | 1U)
#define RPMB_CBO_ID                 (QTEE_OBJ_NS_BIT | 2U)
#define RPMB_MAP_ID                 (QTEE_OBJ_NS_BIT | 3U)
#define FPC_SMALL_MEM_ID            (QTEE_OBJ_NS_BIT | 4U)
#define FPC_SMALL_MAP_ID            (QTEE_OBJ_NS_BIT | 5U)
#define FPC_DB_MEM_ID               (QTEE_OBJ_NS_BIT | 6U)
#define FPC_DB_MAP_ID               (QTEE_OBJ_NS_BIT | 7U)
#define FPC_TA_MEM_ID               (QTEE_OBJ_NS_BIT | 8U)
#define FPC_TA_MAP_ID               (QTEE_OBJ_NS_BIT | 9U)

typedef struct _FPC_SCM_RES {
    int64_t  x0;
    uint64_t x1;
    uint64_t x2;
    uint64_t x3;
} FPC_SCM_RES;

typedef struct _FPC_DMA {
    PVOID    va;
    uint64_t pa;
    uint32_t size;
    uint64_t shm_handle;
    BOOLEAN  has_shm;
} FPC_DMA;

typedef struct _STORAGE_PROPERTY_QUERY_MIN {
    ULONG PropertyId;
    ULONG QueryType;
    UCHAR AdditionalParameters[4];
} STORAGE_PROPERTY_QUERY_MIN;

typedef struct _STORAGE_RPMB_DESCRIPTOR_MIN {
    ULONG Version;
    ULONG Size;
    ULONG SizeInBytes;
    ULONG MaxReliableWriteSizeInBytes;
    ULONG FrameFormat;
} STORAGE_RPMB_DESCRIPTOR_MIN;

/* A real power transition or TA failure always overrides display-only wake. */
#define FPC_RESUME_DISPLAY 2L

typedef struct _FPC_STATE {
    volatile LONG busy;
    volatile LONG resume_pending;
    volatile LONG suspended;
    volatile LONG down_armed;
    volatile ULONG arm_serial;
    volatile LONG disp_off;
    volatile LONG in_s0ix;
    KEVENT        standby_wake_ev;
    BOOLEAN       ready;
    BOOLEAN       deferred_end_enroll;
    FPC_DEV_EXT  *enrolling;
    uint32_t      ended_fid; /* END succeeded, export/save may need retry */
    BOOLEAN       shm_probed;
    BOOLEAN       shm_enabled;
    BOOLEAN       rpmb_registered;
    BOOLEAN       rpmb_inited;
    BOOLEAN       bio_inited;
    BOOLEAN       db_loaded;
    BOOLEAN       db_pruned;
    BOOLEAN       hw_auth_inited;
    BOOLEAN       gk_enrolled;
    HANDLE        rpmb_handle;
    uint32_t      rpmb_sectors;
    uint32_t      rpmb_rel_wr;
    FPC_DMA       in_buf;
    FPC_DMA       out_buf;
    FPC_DMA       rpmb_buf;
    FPC_DMA       small_buf;
    FPC_DMA       db_buf;
    FPC_DMA       ta_buf;
    uint8_t      *rpmb_scratch;
    uint32_t      client_env;
    uint32_t      reg_cbo;
    uint32_t      app_loader;
    uint32_t      fpc_app;
    uint32_t      km_app;
    uint32_t      ldob9_addr;
    uint8_t       gk_handle[256];
    uint32_t      gk_handle_len;
    uint32_t      last_valid_cnt;
    uint32_t      low_qual_streak;
    int32_t       last_err;
    uint32_t      last_qres;
} FPC_STATE;

static FPC_STATE g_fpc;

static void fpc_lock(void) {
    while (__sync_val_compare_and_swap(&g_fpc.busy, 0, 1) != 0) {
        ws_sleep_ms(1);
    }
}

static void fpc_unlock(void) {
    __sync_lock_release(&g_fpc.busy);
}

static BOOLEAN fpc_active(void) {
    return !__atomic_load_n(&g_fpc.suspended, __ATOMIC_ACQUIRE) &&
           !__atomic_load_n(&g_fpc.in_s0ix, __ATOMIC_ACQUIRE) &&
           !__atomic_load_n(&g_fpc.disp_off, __ATOMIC_ACQUIRE);
}

/* A display transition can occur during a blocking open or size query.
 * Recheck before truncating or appending, without blocking the callback. */
void qtee_fpc_log(const char *msg) {
    if (!msg || !fpc_active()) return;
    ULONG len = (ULONG)ws_strlen(msg);
    if (len == 0) return;

    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    RtlInitUnicodeString(&us, FPC_LOG_PATH);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    NTSTATUS st = ZwCreateFile(
        &h, FILE_APPEND_DATA | FPC_FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st) || !h) return;

    FILE_STANDARD_INFORMATION fsi;
    memset(&fsi, 0, sizeof(fsi));
    if (fpc_active() &&
        NT_SUCCESS(ZwQueryInformationFile(h, &iosb, &fsi, sizeof(fsi), FileStandardInformation)) &&
        fsi.EndOfFile.QuadPart >= (LONGLONG)FPC_LOG_MAX_BYTES) {
        ZwClose(h);
        if (!fpc_active()) return;
        h = NULL;
        st = ZwCreateFile(
            &h, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        if (!NT_SUCCESS(st) || !h) return;
    }

    if (fpc_active()) {
        (void)ZwWriteFile(h, NULL, NULL, NULL, &iosb, (PVOID)msg, len, NULL, NULL);
    }
    ZwClose(h);
}

void qtee_fpc_log_kv(const char *prefix, int64_t v1, uint64_t v2) {
    if (!fpc_active()) return;
    char line[192];
    size_t pos = 0;
    ws_append_str(line, sizeof(line), &pos, "qpc=");
    ws_append_i64(line, sizeof(line), &pos, KeQueryPerformanceCounter(NULL).QuadPart);
    ws_append_str(line, sizeof(line), &pos, " ");
    ws_append_str(line, sizeof(line), &pos, prefix);
    ws_append_i64(line, sizeof(line), &pos, v1);
    ws_append_str(line, sizeof(line), &pos, " aux=0x");
    ws_append_u64(line, sizeof(line), &pos, v2, 1);
    ws_append_str(line, sizeof(line), &pos, "\r\n");
    qtee_fpc_log(line);
}

static void fpc_log(const char *msg) {
    if (fpc_active()) qtee_fpc_log(msg);
}

static void fpc_log_kv(const char *prefix, int64_t v1, uint64_t v2) {
    qtee_fpc_log_kv(prefix, v1, v2);
}

static uint64_t fpc_day_ms(void) {
    LARGE_INTEGER freq = { .QuadPart = 0 };
    LARGE_INTEGER perf = KeQueryPerformanceCounter(&freq);
    uint64_t ticks_per_ms = (freq.QuadPart >= 1000LL) ? (uint64_t)(freq.QuadPart / 1000LL) : 19200ULL;
    return ((uint64_t)perf.QuadPart / ticks_per_ms) % 86400000ULL;
}

static void flush_range(const void *ptr, size_t len) {
    if (!ptr || !len) return;
    uintptr_t addr = (uintptr_t)ptr & ~(uintptr_t)63U;
    uintptr_t end = (uintptr_t)ptr + len;
    for (; addr < end; addr += 64U) {
        __asm__ volatile("dc civac, %0" :: "r"(addr) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static FPC_SCM_RES scm_call(uint32_t fn, uint32_t arginfo,
                            uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    FPC_SCM_RES res = { -1, 0, 0, 0 };
    for (unsigned busy = 0; busy < 24U; ++busy) {
        uint64_t cur_fn = fn;
        uint64_t session = 0ULL;
        for (unsigned intr = 0; intr < 200000U; ++intr) {
            register uint64_t r0 __asm__("x0") = cur_fn;
            register uint64_t r1 __asm__("x1") = arginfo;
            register uint64_t r2 __asm__("x2") = a0;
            register uint64_t r3 __asm__("x3") = a1;
            register uint64_t r4 __asm__("x4") = a2;
            register uint64_t r5 __asm__("x5") = a3;
            register uint64_t r6 __asm__("x6") = session;
            __asm__ volatile(".inst 0xd4000003" /* smc #0 */
                             : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6)
                             :
                             : "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
            res.x0 = (int64_t)r0;
            res.x1 = r1;
            res.x2 = r2;
            res.x3 = r3;
            if (res.x0 != SCM_INTERRUPTED) break;
            cur_fn = (uint64_t)SCM_INTERRUPTED;
            session = r6;
        }
        if (res.x0 != SCM_BUSY) break;
        ws_sleep_ms(30);
    }
    return res;
}

static BOOLEAN alloc_dma(FPC_DMA *d, uint32_t size) {
    PHYSICAL_ADDRESS lo = { .QuadPart = 0 };
    PHYSICAL_ADDRESS hi32 = { .QuadPart = 0xFFFFFFFFLL };
    PHYSICAL_ADDRESS hi64 = { .QuadPart = 0x7FFFFFFFFFFFFFFFLL };
    PHYSICAL_ADDRESS bound = { .QuadPart = 0 };
    size = (size + 4095U) & ~4095U;
    PVOID va = MmAllocateContiguousMemorySpecifyCache(size, lo, hi32, bound, MmCached);
    if (!va) {
        va = MmAllocateContiguousMemorySpecifyCache(size, lo, hi64, bound, MmCached);
    }
    if (!va) return FALSE;
    PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(va);
    if (!pa.QuadPart || ((uint64_t)pa.QuadPart & 4095ULL)) {
        MmFreeContiguousMemorySpecifyCache(va, size, MmCached);
        return FALSE;
    }
    memset(va, 0, size);
    flush_range(va, size);
    d->va = va;
    d->pa = (uint64_t)pa.QuadPart;
    d->size = size;
    d->shm_handle = 0;
    d->has_shm = FALSE;
    return TRUE;
}

static void free_dma(FPC_DMA *d) {
    if (!d || !d->va) return;
    if (d->has_shm) {
        uint32_t arginfo = qcom_scm_args4(1, QCOM_SCM_ARG_VAL, 0, 0, 0);
        (void)scm_call(QCOM_SCM_FN_SHM_DELETE, arginfo, d->shm_handle, 0, 0, 0);
        d->has_shm = FALSE;
    }
    MmFreeContiguousMemorySpecifyCache(d->va, d->size, MmCached);
    memset(d, 0, sizeof(*d));
}

static BOOLEAN register_shm(FPC_DMA *d) {
    if (!fpc_active()) return FALSE;
    if (!g_fpc.shm_enabled || d->has_shm) return TRUE;
    uint32_t arginfo = qcom_scm_args4(4, QCOM_SCM_ARG_VAL, QCOM_SCM_ARG_VAL, QCOM_SCM_ARG_VAL, QCOM_SCM_ARG_VAL);
    FPC_SCM_RES r = scm_call(QCOM_SCM_FN_SHM_CREATE, arginfo,
                             d->pa | QCOM_SCM_PERM_RW,
                             d->pa | QCOM_SCM_PERM_RW,
                             (uint64_t)d->size | (1ULL << QCOM_SHM_BRIDGE_VM_SHIFT),
                             QCOM_SCM_VMID_HLOS);
    if (r.x0 != 0 || r.x1 != 0) {
        g_fpc.last_err = (int32_t)(r.x0 ? r.x0 : (int64_t)r.x1);
        return FALSE;
    }
    d->shm_handle = r.x2;
    d->has_shm = TRUE;
    return TRUE;
}

/* ---- Battle-tested Read-Only Storport UFS RPMB listener (from QcomDevAuth.c) ---- */
static int rpmb_init_device(void) {
    static const WCHAR *const kPaths[] = {
        L"\\??\\Scsi0:",
        L"\\??\\Scsi1:",
        L"\\??\\Scsi2:",
        L"\\Device\\RaidPort0",
        L"\\Device\\RaidPort1",
        L"\\Device\\RaidPort2",
        L"\\Device\\ScsiPort0",
        L"\\Device\\ScsiPort1",
    };
    if (g_fpc.rpmb_inited && g_fpc.rpmb_handle) return 0;

    for (unsigned i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); ++i) {
        if (!fpc_active()) return -1;
        UNICODE_STRING us;
        OBJECT_ATTRIBUTES oa;
        IO_STATUS_BLOCK iosb;
        HANDLE h = NULL;
        RtlInitUnicodeString(&us, kPaths[i]);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        NTSTATUS st = ZwCreateFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                                   &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        if (!NT_SUCCESS(st)) {
            if (!fpc_active()) return -1;
            st = ZwCreateFile(&h, GENERIC_READ | SYNCHRONIZE,
                              &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        }
        if (!NT_SUCCESS(st) || !h) continue;

        STORAGE_PROPERTY_QUERY_MIN q;
        STORAGE_RPMB_DESCRIPTOR_MIN desc;
        memset(&q, 0, sizeof(q));
        memset(&desc, 0, sizeof(desc));
        q.PropertyId = STORAGE_ADAPTER_RPMB_PROPERTY;
        q.QueryType = PROPERTY_STANDARD_QUERY;
        if (!fpc_active()) { ZwClose(h); return -1; }
        st = ZwDeviceIoControlFile(h, NULL, NULL, NULL, &iosb,
                                   IOCTL_STORAGE_QUERY_PROPERTY,
                                   &q, sizeof(q), &desc, sizeof(desc));
        if (!NT_SUCCESS(st) || desc.SizeInBytes < QTEE_RPMB_BLK_SIZE) {
            ZwClose(h);
            continue;
        }

        /* Verify IOCTL_STORAGE_RPMB_COMMAND works on this Storport handle with raw 512B frame */
        uint8_t *probe_in = (uint8_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, QTEE_RPMB_BLK_SIZE * 2U, FPC_POOL_TAG);
        if (!probe_in) { ZwClose(h); return -12; }
        uint8_t *probe_out = probe_in + QTEE_RPMB_BLK_SIZE;
        memset(probe_in, 0, QTEE_RPMB_BLK_SIZE * 2U);
        probe_in[510] = 0x00U;
        probe_in[511] = (uint8_t)RPMB_REQ_READ_COUNTER;
        if (!fpc_active()) { ExFreePoolWithTag(probe_in, FPC_POOL_TAG); ZwClose(h); return -1; }
        memset(&iosb, 0, sizeof(iosb));
        st = ZwDeviceIoControlFile(h, NULL, NULL, NULL, &iosb,
                                   IOCTL_STORAGE_RPMB_COMMAND,
                                   probe_in, QTEE_RPMB_BLK_SIZE,
                                   probe_out, QTEE_RPMB_BLK_SIZE);
        ExFreePoolWithTag(probe_in, FPC_POOL_TAG);
        if (NT_SUCCESS(st) && iosb.Information >= QTEE_RPMB_BLK_SIZE) {
            uint32_t sectors = desc.SizeInBytes / QTEE_RPMB_BLK_SIZE;
            uint32_t rel_wr = desc.MaxReliableWriteSizeInBytes / QTEE_RPMB_BLK_SIZE;
            if (rel_wr == 0U) rel_wr = 1U;
            if (rel_wr > 32U) rel_wr = 32U;
            g_fpc.rpmb_handle = h;
            g_fpc.rpmb_sectors = sectors;
            g_fpc.rpmb_rel_wr = rel_wr;
            g_fpc.rpmb_inited = TRUE;
            fpc_log_kv("WinShengFpc: rpmb_init OK sectors=", g_fpc.rpmb_sectors, ((uint64_t)i << 32) | g_fpc.rpmb_rel_wr);
            return 0;
        }
        ZwClose(h);
    }
    fpc_log("WinShengFpc: rpmb_init FAILED (no Storport RPMB adapter found)\r\n");
    return -1;
}

static int handle_rpmb_dispatch(void) {
    if (!g_fpc.rpmb_buf.va) return -1;
    flush_range(g_fpc.rpmb_buf.va, FPC_RPMB_BYTES);
    uint32_t cmd_id = 0;
    memcpy(&cmd_id, g_fpc.rpmb_buf.va, 4U);
    int32_t log_st = 0;
    if (cmd_id == QTEE_RPMB_CMD_INIT) {
        struct qtee_rpmb_init_req req;
        memcpy(&req, g_fpc.rpmb_buf.va, sizeof(req));
        int rc = g_fpc.rpmb_inited ? 0 : rpmb_init_device();
        log_st = rc;
        if (req.version <= 1U) {
            struct qtee_rpmb_init_res_v1 res;
            memset(&res, 0, sizeof(res));
            res.cmd_id = req.cmd_id;
            res.version = 1U;
            res.status = rc;
            res.num_sectors = (rc == 0) ? g_fpc.rpmb_sectors : 0U;
            res.rel_wr_count = (rc == 0) ? g_fpc.rpmb_rel_wr : 0U;
            memcpy(g_fpc.rpmb_buf.va, &res, sizeof(res));
        } else {
            struct qtee_rpmb_init_res_v2 res;
            memset(&res, 0, sizeof(res));
            res.cmd_id = req.cmd_id;
            res.version = 2U;
            res.status = rc;
            res.num_sectors = (rc == 0) ? g_fpc.rpmb_sectors : 0U;
            res.rel_wr_count = (rc == 0) ? g_fpc.rpmb_rel_wr : 0U;
            res.dev_type = QTEE_RPMB_DEV_UFS;
            memcpy(g_fpc.rpmb_buf.va, &res, sizeof(res));
        }
    } else if (cmd_id == QTEE_RPMB_CMD_PARTITION) {
        struct qtee_rpmb_part_req req;
        memcpy(&req, g_fpc.rpmb_buf.va, sizeof(req));
        struct qtee_rpmb_part_res res;
        memset(&res, 0, sizeof(res));
        res.cmd_id = req.cmd_id;
        res.status = 0;
        res.num_partitions = 1U;
        res.rsp_buff_offset = sizeof(res);
        memcpy(g_fpc.rpmb_buf.va, &res, sizeof(res));
        ((uint8_t *)g_fpc.rpmb_buf.va)[sizeof(res)] = 0U;
    } else if (cmd_id == QTEE_RPMB_CMD_READ && g_fpc.rpmb_handle && g_fpc.rpmb_scratch) {
        struct qtee_rpmb_rw_req req;
        memcpy(&req, g_fpc.rpmb_buf.va, sizeof(req));
        struct qtee_rpmb_rw_res res;
        memset(&res, 0, sizeof(res));
        res.cmd_id = req.cmd_id;
        res.res_buff_offset = sizeof(res);
        res.version = req.version;

        int rc = 0;
        const uint32_t rel = g_fpc.rpmb_rel_wr ? g_fpc.rpmb_rel_wr : 1U;
        const uint32_t blk_cnt = req.num_sectors;
        const uint32_t num_trans = blk_cnt ? ((blk_cnt + rel - 1U) / rel) : 0U;
        const uint32_t req_need = num_trans * QTEE_RPMB_BLK_SIZE;
        const uint32_t rsp_bytes = blk_cnt * QTEE_RPMB_BLK_SIZE;

        if (!blk_cnt || rsp_bytes > QTEE_RPMB_MAX_DATA_LEN ||
            req_need > QTEE_RPMB_MAX_DATA_LEN ||
            req.req_buff_offset > FPC_RPMB_BYTES ||
            req_need > FPC_RPMB_BYTES - req.req_buff_offset ||
            sizeof(res) + rsp_bytes > FPC_RPMB_BYTES) {
            rc = -10;
        }
        if (rc == 0) {
            memcpy(g_fpc.rpmb_scratch,
                   (const uint8_t *)g_fpc.rpmb_buf.va + req.req_buff_offset,
                   req_need);
            uint8_t *dst = (uint8_t *)g_fpc.rpmb_buf.va + sizeof(res);
            uint32_t rem = blk_cnt;
            for (uint32_t i = 0; i < num_trans; ++i) {
                const uint32_t chunk = (rem > rel) ? rel : rem;
                const uint32_t in_bytes = chunk * QTEE_RPMB_BLK_SIZE;
                uint8_t *req_frame = g_fpc.rpmb_scratch + i * QTEE_RPMB_BLK_SIZE;
                uint16_t req_type = (uint16_t)(((uint16_t)req_frame[510] << 8) | req_frame[511]);
                if (req_type != RPMB_REQ_READ_COUNTER && req_type != RPMB_REQ_AUTH_DATA_READ) {
                    rc = -13;
                    break;
                }
                IO_STATUS_BLOCK iosb;
                memset(&iosb, 0, sizeof(iosb));
                if (!fpc_active()) { rc = -11; break; }
                NTSTATUS st = ZwDeviceIoControlFile(g_fpc.rpmb_handle, NULL, NULL, NULL, &iosb,
                                                    IOCTL_STORAGE_RPMB_COMMAND,
                                                    req_frame, QTEE_RPMB_BLK_SIZE,
                                                    dst, in_bytes);
                if (!NT_SUCCESS(st) || iosb.Information < in_bytes) {
                    rc = -11;
                    break;
                }
                dst += in_bytes;
                rem -= chunk;
            }
        }
        res.status = rc;
        res.res_buff_len = (rc == 0) ? rsp_bytes : 0U;
        log_st = rc;
        memcpy(g_fpc.rpmb_buf.va, &res, sizeof(res));
    } else if (cmd_id == QTEE_RPMB_CMD_WRITE && g_fpc.rpmb_handle && g_fpc.rpmb_scratch) {
        struct qtee_rpmb_rw_req req;
        memcpy(&req, g_fpc.rpmb_buf.va, sizeof(req));
        struct qtee_rpmb_rw_res res;
        memset(&res, 0, sizeof(res));
        res.cmd_id = req.cmd_id;
        res.res_buff_offset = sizeof(res);
        res.version = req.version;

        int rc = 0;
        uint32_t rel = g_fpc.rpmb_rel_wr ? g_fpc.rpmb_rel_wr : 1U;
        if (req.rel_wr_count > 0U && req.rel_wr_count < rel) rel = req.rel_wr_count;
        const uint32_t blk_cnt = req.num_sectors;
        const uint32_t req_need = blk_cnt * QTEE_RPMB_BLK_SIZE;

        if (!blk_cnt || req_need > QTEE_RPMB_MAX_DATA_LEN ||
            req.req_buff_offset > FPC_RPMB_BYTES ||
            req_need > FPC_RPMB_BYTES - req.req_buff_offset ||
            sizeof(res) + QTEE_RPMB_BLK_SIZE > FPC_RPMB_BYTES) {
            rc = -10;
        }
        if (rc == 0) {
            memcpy(g_fpc.rpmb_scratch,
                   (const uint8_t *)g_fpc.rpmb_buf.va + req.req_buff_offset,
                   req_need);
            uint8_t *dst = (uint8_t *)g_fpc.rpmb_buf.va + sizeof(res);
            uint32_t done = 0;
            while (done < blk_cnt) {
                const uint32_t chunk = (blk_cnt - done > rel) ? rel : (blk_cnt - done);
                uint8_t *frames = g_fpc.rpmb_scratch + done * QTEE_RPMB_BLK_SIZE;
                uint16_t req_type = (uint16_t)(((uint16_t)frames[510] << 8) | frames[511]);
                if (req_type != RPMB_REQ_AUTH_DATA_WRITE) {
                    rc = -13;
                    break;
                }
                IO_STATUS_BLOCK iosb;
                memset(&iosb, 0, sizeof(iosb));
                if (!fpc_active()) { rc = -11; break; }
                NTSTATUS st = ZwDeviceIoControlFile(g_fpc.rpmb_handle, NULL, NULL, NULL, &iosb,
                                                    IOCTL_STORAGE_RPMB_COMMAND,
                                                    frames, chunk * QTEE_RPMB_BLK_SIZE,
                                                    dst, QTEE_RPMB_BLK_SIZE);
                if (!NT_SUCCESS(st) || iosb.Information < QTEE_RPMB_BLK_SIZE) {
                    fpc_log_kv("WinShengFpc: rpmb_wr fail st=", (int32_t)st, ((uint64_t)chunk << 32) | (uint32_t)iosb.Information);
                    rc = -11;
                    break;
                }
                done += chunk;
            }
        }
        res.status = rc;
        res.res_buff_len = (rc == 0) ? QTEE_RPMB_BLK_SIZE : 0U;
        log_st = rc;
        memcpy(g_fpc.rpmb_buf.va, &res, sizeof(res));
    } else {
        struct qtee_rpmb_rw_res res;
        memset(&res, 0, sizeof(res));
        res.cmd_id = cmd_id;
        res.status = -1;
        log_st = -1;
        memcpy(g_fpc.rpmb_buf.va, &res, sizeof(res));
    }
    fpc_log_kv("WinShengFpc: rpmb_dispatch cmd=", cmd_id, (uint32_t)log_st);
    flush_range(g_fpc.rpmb_buf.va, FPC_RPMB_BYTES);
    return 0;
}

static void handle_callback(void) {
    struct qtee_msg_callback *cb = (struct qtee_msg_callback *)g_fpc.out_buf.va;
    const uint32_t cxt = cb->cxt;
    const uint32_t op = cb->op & QTEE_OP_MASK;
    const uint32_t counts = cb->counts;
    const unsigned nib = qtee_num_ib(counts);
    const unsigned nob = qtee_num_ob(counts);
    const unsigned nio = qtee_num_io(counts);
    const unsigned noo = qtee_num_oo(counts);

    uint32_t cb_end = qtee_align8((uint32_t)(sizeof(struct qtee_msg_callback) +
                                             (nib + nob + nio + noo) * sizeof(union qtee_msg_arg)));
    for (unsigned i = 0; i < nib + nob; ++i) {
        const uint32_t off = cb->args[i].b.offset;
        const uint32_t sz = cb->args[i].b.size;
        if (off <= FPC_OUTBUF_BYTES && sz <= FPC_OUTBUF_BYTES - off) {
            const uint32_t end = qtee_align8(off + sz);
            if (end > cb_end) cb_end = end;
        }
    }

    uint32_t result = QTEE_MSG_ERROR_INVALID;
    if (op == QTEE_OP_RETAIN || op == QTEE_OP_RELEASE) {
        result = QTEE_MSG_OK;
    } else if (cxt == QTEE_OBJ_PRIMORDIAL) {
        if (op == QTEE_PRIM_OP_MAP_REGION && nob >= 1U && nio >= 1U && noo >= 1U) {
            const uint32_t off = cb->args[nib].b.offset;
            const uint32_t sz = cb->args[nib].b.size;
            const uint32_t mem_obj = cb->args[nib + nob].o;
            FPC_DMA *dma = NULL;
            uint32_t map_id = 0;
            if (mem_obj == RPMB_MEM_ID)           { dma = &g_fpc.rpmb_buf;  map_id = RPMB_MAP_ID; }
            else if (mem_obj == FPC_SMALL_MEM_ID) { dma = &g_fpc.small_buf; map_id = FPC_SMALL_MAP_ID; }
            else if (mem_obj == FPC_DB_MEM_ID)    { dma = &g_fpc.db_buf;    map_id = FPC_DB_MAP_ID; }
            else if (mem_obj == FPC_TA_MEM_ID)    { dma = &g_fpc.ta_buf;    map_id = FPC_TA_MAP_ID; }
            if (dma && dma->va && off <= FPC_OUTBUF_BYTES &&
                sizeof(struct qtee_mapping_info) <= sz && sz <= FPC_OUTBUF_BYTES - off) {
                struct qtee_mapping_info info;
                info.paddr = dma->pa;
                info.len = dma->size;
                info.perms = QCOM_SCM_PERM_RW;
                memcpy((uint8_t *)g_fpc.out_buf.va + off, &info, sizeof(info));
                cb->args[nib].b.size = sizeof(info);
                cb->args[nib + nob + nio].o = map_id;
                result = QTEE_MSG_OK;
            }
        } else if (op == QTEE_PRIM_OP_YIELD) {
            ws_sleep_ms(1);
            result = QTEE_MSG_OK;
        } else if (op == QTEE_PRIM_OP_SLEEP) {
            if (nib >= 1U && cb->args[0].b.size >= 4U && cb->args[0].b.offset <= FPC_OUTBUF_BYTES - 4U) {
                uint32_t ms = 0;
                memcpy(&ms, (const uint8_t *)g_fpc.out_buf.va + cb->args[0].b.offset, 4U);
                if (ms > 5000U) ms = 5000U;
                ws_sleep_ms(ms);
                result = QTEE_MSG_OK;
            }
        }
    } else if (cxt == RPMB_CBO_ID) {
        if (op == QTEE_CBO_OP_REQUEST) {
            (void)handle_rpmb_dispatch();
            for (unsigned i = 0; i < nob; ++i) {
                const uint32_t off = cb->args[nib + i].b.offset;
                const uint32_t sz = cb->args[nib + i].b.size;
                if (off <= FPC_OUTBUF_BYTES && sz <= FPC_OUTBUF_BYTES - off && sz) {
                    memset((uint8_t *)g_fpc.out_buf.va + off, 0, sz);
                }
                cb->args[nib + i].b.size = (sz == 4U) ? 4U : 0U;
            }
            for (unsigned i = 0; i < noo; ++i)
                cb->args[nib + nob + nio + i].o = QTEE_OBJ_NULL;
            result = QTEE_MSG_OK;
        } else if (op == QTEE_CBO_OP_WAIT) {
            result = QTEE_MSG_OK;
        }
    }

    if (result != QTEE_MSG_OK) {
        fpc_log_kv("WinShengFpc: unhandled cb cxt=", cxt, op);
    }
    cb->result = result;
    if (cb_end < FPC_OUTBUF_BYTES) {
        memset((uint8_t *)g_fpc.out_buf.va + cb_end, 0, FPC_OUTBUF_BYTES - cb_end);
    }
}

/* Both callers must admit the request before starting the exchange.
 * Once started it must finish any outstanding secure callbacks. */
static int qtee_invoke_admitted(uint32_t cxt, uint32_t op,
                       const struct qtee_buf_desc *ib, unsigned nib,
                       const struct qtee_buf_desc *ob, unsigned nob, uint32_t *ob_sizes,
                       const uint32_t *io, unsigned nio,
                       uint32_t *oo, unsigned noo,
                       uint32_t *qres_out) {
    const uint32_t used = qtee_pack_invoke(g_fpc.in_buf.va, FPC_INBUF_BYTES,
                                           cxt, op, ib, nib, ob, nob, io, nio, noo);
    if (!used) return -1;
    const uint32_t in_size = (used + 4095U) & ~4095U;
    memset(g_fpc.out_buf.va, 0, FPC_OUTBUF_BYTES);
    flush_range(g_fpc.in_buf.va, in_size);
    flush_range(g_fpc.out_buf.va, FPC_OUTBUF_BYTES);

    const uint32_t inv_args = qcom_scm_args4(4, QCOM_SCM_ARG_RW, QCOM_SCM_ARG_VAL,
                                             QCOM_SCM_ARG_RW, QCOM_SCM_ARG_VAL);
    const uint32_t cb_args = qcom_scm_args4(2, QCOM_SCM_ARG_RW, QCOM_SCM_ARG_VAL, 0, 0);

    FPC_SCM_RES r = scm_call(QCOM_SCM_FN_QTEE_INVOKE, inv_args,
                             g_fpc.in_buf.pa, in_size,
                             g_fpc.out_buf.pa, FPC_OUTBUF_BYTES);
    for (unsigned iter = 0; iter < 512U; ++iter) {
        flush_range(g_fpc.out_buf.va, FPC_OUTBUF_BYTES);
        if (r.x0 != 0) {
            g_fpc.last_err = (int32_t)r.x0;
            return -2;
        }
        if (r.x1 != QTEE_RES_INBOUND_REQ) {
            flush_range(g_fpc.in_buf.va, in_size);
            if (qres_out) *qres_out = (uint32_t)r.x2;
            if (r.x2 != QTEE_MSG_OK) {
                g_fpc.last_qres = (uint32_t)r.x2;
                return -3;
            }
            return qtee_unpack_invoke(g_fpc.in_buf.va, in_size, ob, nob, ob_sizes, oo, noo) == 0 ? 0 : -4;
        }
        handle_callback();
        flush_range(g_fpc.out_buf.va, FPC_OUTBUF_BYTES);
        r = scm_call(QCOM_SCM_FN_QTEE_CB_RSP, cb_args, g_fpc.out_buf.pa, FPC_OUTBUF_BYTES, 0, 0);
    }
    return -5;
}

static int qtee_invoke(uint32_t cxt, uint32_t op,
                       const struct qtee_buf_desc *ib, unsigned nib,
                       const struct qtee_buf_desc *ob, unsigned nob, uint32_t *ob_sizes,
                       const uint32_t *io, unsigned nio,
                       uint32_t *oo, unsigned noo,
                       uint32_t *qres_out) {
    if (op != QTEE_OP_RELEASE && !fpc_active()) return -112;
    return qtee_invoke_admitted(cxt, op, ib, nib, ob, nob, ob_sizes, io, nio, oo, noo, qres_out);
}

static int qsee_lookup(const char *name, uint32_t *app_out) {
    uint32_t nlen = 0;
    while (name[nlen]) ++nlen;
    uint32_t arch = 0, ob_sz = 0, qres = 0;
    const struct qtee_buf_desc ib[1] = { { name, NULL, nlen } };
    const struct qtee_buf_desc ob[1] = { { NULL, &arch, sizeof(arch) } };
    return qtee_invoke(g_fpc.app_loader, QTEE_LOADER_OP_LOOKUP, ib, 1, ob, 1, &ob_sz, NULL, 0, app_out, 1, &qres);
}

typedef struct {
    FPC_DEV_EXT *ext;
    ULONG epoch, serial;
} FPC_STALE_REARM;

static int fpc_transfer_dma_locked(FPC_DMA *dma, uint32_t mem_id, uint32_t shared_size,
                                   const FPC_STALE_REARM *rearm) {
    flush_range(dma->va, dma->size);
    uint8_t req[FPC_COMMAND_SIZE];
    uint8_t rsp[FPC_COMMAND_SIZE];
    uint8_t req_out[FPC_COMMAND_SIZE];
    uint8_t rsp_out[FPC_COMMAND_SIZE];
    memset(req, 0, sizeof(req));
    memset(rsp, 0, sizeof(rsp));
    memset(req_out, 0, sizeof(req_out));
    memset(rsp_out, 0, sizeof(rsp_out));
    memcpy(req, &shared_size, 4U);

    uint32_t offsets[1] = { 4U };
    uint32_t is64 = 1U;
    const struct qtee_buf_desc ib[4] = {
        { req, NULL, sizeof(req) },
        { rsp, NULL, sizeof(rsp) },
        { offsets, NULL, sizeof(offsets) },
        { &is64, NULL, sizeof(is64) },
    };
    const struct qtee_buf_desc ob[2] = {
        { NULL, req_out, sizeof(req_out) },
        { NULL, rsp_out, sizeof(rsp_out) },
    };
    const uint32_t io[4] = { mem_id, QTEE_OBJ_NULL, QTEE_OBJ_NULL, QTEE_OBJ_NULL };
    uint32_t ob_sizes[2] = { 0, 0 };
    uint32_t qres = 0;
    int rc;
    if (rearm) {
        /* Sole display-off command. Require the exact sensor packet in the
         * pre-existing small buffer. Never permit capture or database I/O. */
        uint32_t header[2];
        if (dma != &g_fpc.small_buf || mem_id != FPC_SMALL_MEM_ID ||
            shared_size != FPC_SMALL_SHARED_SIZE) return -112;
        memcpy(header, dma->va, sizeof(header));
        if (header[0] != FPC_ROUTE_SENSOR || header[1] != FPC_SENSOR_FINGER_DOWN_SETUP ||
            __atomic_load_n(&g_fpc.suspended, __ATOMIC_ACQUIRE) ||
            !__atomic_load_n(&g_fpc.in_s0ix, __ATOMIC_ACQUIRE) ||
            !__atomic_load_n(&g_fpc.disp_off, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE) ||
            !fpc_stale_rearm_current(rearm->ext, rearm->epoch, rearm->serial)) return -112;
        __atomic_store_n(&g_fpc.down_armed, 0, __ATOMIC_RELEASE);
        rc = qtee_invoke_admitted(g_fpc.fpc_app, QTEE_COMPAT_OP_SEND_REQ, ib, 4, ob, 2, ob_sizes,
                                  io, 4, NULL, 0, &qres);
    } else {
        rc = qtee_invoke(g_fpc.fpc_app, QTEE_COMPAT_OP_SEND_REQ, ib, 4, ob, 2, ob_sizes,
                         io, 4, NULL, 0, &qres);
    }
    flush_range(dma->va, dma->size);
    if (rc != 0 || ob_sizes[1] < 4U) {
        static uint32_t s_xfer_err_log = 0;
        if (s_xfer_err_log < 12U) {
            fpc_log_kv("WinShengFpc: fpc_xfer fail rc=", rc, ((uint64_t)qres << 32) | (uint32_t)g_fpc.last_err);
            s_xfer_err_log++;
        }
        return -5;
    }
    int32_t status = -5;
    memcpy(&status, rsp_out, 4U);
    return status;
}

static int fpc_transfer_dma(FPC_DMA *dma, uint32_t mem_id, uint32_t shared_size) {
    return fpc_transfer_dma_locked(dma, mem_id, shared_size, NULL);
}

static void fpc_pkt_init(void *buf, uint32_t route, uint32_t op) {
    memset(buf, 0, FPC_SMALL_SHARED_SIZE);
    memcpy((uint8_t *)buf + 0, &route, 4U);
    memcpy((uint8_t *)buf + 4, &op, 4U);
}

static int fpc_small_cmd(uint32_t route, uint32_t op) {
    fpc_pkt_init(g_fpc.small_buf.va, route, op);
    return fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE);
}

static int fpc_sensor_cmd_locked(uint32_t op, uint32_t *detail, const FPC_STALE_REARM *rearm) {
    if (!rearm) {
        if (!fpc_active()) return -112;
        __atomic_store_n(&g_fpc.down_armed, 0, __ATOMIC_RELEASE);
    }
    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_SENSOR, op);
    uint64_t ts = fpc_day_ms();
    memcpy((uint8_t *)g_fpc.small_buf.va + 8, &ts, 8U);
    int st = fpc_transfer_dma_locked(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE, rearm);
    if (op == FPC_SENSOR_FINGER_DOWN_SETUP && st == 0) {
        __atomic_add_fetch(&g_fpc.arm_serial, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fpc.down_armed, 1, __ATOMIC_RELEASE);
    }
    if (st >= 0 && detail) {
        memcpy(detail, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 4U);
    }
    return st;
}

static int fpc_sensor_cmd(uint32_t op, uint32_t *detail) {
    return fpc_sensor_cmd_locked(op, detail, NULL);
}

/* Never wait on a parked WBF request or start a new session in standby.
 * The worker owns a short D0/S0 transaction until this returns. */
int qtee_fpc_rearm_stale(FPC_DEV_EXT *ext, ULONG epoch, ULONG serial) {
    if (__sync_val_compare_and_swap(&g_fpc.busy, 0, 1) != 0) return -16;
    int rc = -112;
    if (g_fpc.ready && g_fpc.fpc_app && g_fpc.small_buf.va &&
        fpc_stale_rearm_current(ext, epoch, serial)) {
        const FPC_STALE_REARM rearm = { ext, epoch, serial };
        rc = fpc_sensor_cmd_locked(FPC_SENSOR_FINGER_DOWN_SETUP, NULL, &rearm);
        if (rc && !qtee_fpc_wake_armed()) qtee_fpc_notify_resume();
    }
    fpc_unlock();
    return rc;
}

/* ---- Keymaster64 + minimal CBOR Gatekeeper (zero-dependency) ---- */
static int km_send(const void *req, uint32_t req_len, void *rsp, uint32_t rsp_len, uint32_t *rsp_out_len) {
    if (!g_fpc.km_app || req_len >= KEYMASTER_SHARED_SIZE) return -22;
    uint8_t *shared = (uint8_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, KEYMASTER_SHARED_SIZE, FPC_POOL_TAG);
    if (!shared) return -12;
    memset(shared, 0, KEYMASTER_SHARED_SIZE);
    uint32_t rsp_off = (req_len + 3U) & ~3U;
    if (rsp_len > KEYMASTER_SHARED_SIZE - rsp_off) rsp_len = KEYMASTER_SHARED_SIZE - rsp_off;
    memcpy(shared, req, req_len);
    uint8_t *shared_rsp = shared + rsp_off;
    uint32_t is64 = 1U;
    uint8_t empty = 0U;
    const struct qtee_buf_desc ib[4] = {
        { shared, NULL, req_len },
        { shared_rsp, NULL, rsp_len },
        { &empty, NULL, 0U },
        { &is64, NULL, sizeof(is64) },
    };
    const struct qtee_buf_desc ob[2] = {
        { NULL, shared, req_len },
        { NULL, shared_rsp, rsp_len },
    };
    const uint32_t io[4] = { QTEE_OBJ_NULL, QTEE_OBJ_NULL, QTEE_OBJ_NULL, QTEE_OBJ_NULL };
    uint32_t ob_sizes[2] = { 0, 0 };
    uint32_t qres = 0;
    int rc = qtee_invoke(g_fpc.km_app, QTEE_COMPAT_OP_SEND_REQ, ib, 4, ob, 2, ob_sizes, io, 4, NULL, 0, &qres);
    if (rc == 0) {
        uint32_t copy_n = ob_sizes[1] < rsp_len ? ob_sizes[1] : rsp_len;
        memcpy(rsp, shared_rsp, copy_n);
        if (rsp_out_len) *rsp_out_len = copy_n;
    }
    ExFreePoolWithTag(shared, FPC_POOL_TAG);
    return rc;
}

static size_t cbor_put_hdr(uint8_t *out, uint8_t major, uint64_t val) {
    uint8_t m = (uint8_t)(major << 5);
    if (val < 24U) { out[0] = (uint8_t)(m | val); return 1; }
    if (val <= 0xFFU) { out[0] = (uint8_t)(m | 24U); out[1] = (uint8_t)val; return 2; }
    if (val <= 0xFFFFU) {
        out[0] = (uint8_t)(m | 25U);
        out[1] = (uint8_t)(val >> 8); out[2] = (uint8_t)val;
        return 3;
    }
    if (val <= 0xFFFFFFFFULL) {
        out[0] = (uint8_t)(m | 26U);
        out[1] = (uint8_t)(val >> 24); out[2] = (uint8_t)(val >> 16);
        out[3] = (uint8_t)(val >> 8);  out[4] = (uint8_t)val;
        return 5;
    }
    out[0] = (uint8_t)(m | 27U);
    for (int i = 0; i < 8; ++i) out[1 + i] = (uint8_t)(val >> (56 - i * 8));
    return 9;
}

static int cbor_read_hdr(const uint8_t *buf, size_t len, size_t *pos, uint8_t *major, uint64_t *val) {
    if (*pos >= len) return -1;
    uint8_t b = buf[(*pos)++];
    *major = b >> 5;
    uint8_t ai = b & 0x1FU;
    if (ai < 24U) { *val = ai; return 0; }
    size_t n = (ai == 24U) ? 1 : (ai == 25U) ? 2 : (ai == 26U) ? 4 : (ai == 27U) ? 8 : 0;
    if (!n || *pos + n > len) return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) v = (v << 8) | buf[(*pos)++];
    *val = v;
    return 0;
}

static int km_init_and_hw_auth(void) {
    if (g_fpc.hw_auth_inited) return 0;
    uint32_t get_ver = KEYMASTER_GET_VERSION;
    uint32_t set_ver[6] = { KEYMASTER_SET_VERSION, 4, 5, 4, 5, 0 };
    uint8_t rsp[1024];
    uint32_t rsp_len = 0;
    if (km_send(&get_ver, sizeof(get_ver), rsp, sizeof(rsp), &rsp_len) != 0) return -1;
    if (km_send(set_ver, sizeof(set_ver), rsp, sizeof(rsp), &rsp_len) != 0) return -2;

    /* Fetch encapsulated auth token key and unwrap inside fpcsheng */
    uint8_t req[64];
    memset(req, 0, sizeof(req));
    uint32_t cmd[2] = { KEYMASTER_GET_AUTH_TOKEN_KEY, 2U };
    memcpy(req, cmd, sizeof(cmd));
    memset(rsp, 0, sizeof(rsp));
    if (km_send(req, sizeof(req), rsp, sizeof(rsp), &rsp_len) != 0 || rsp_len < 12U) return -3;
    int32_t st = 0;
    uint32_t off = 0, sz = 0;
    memcpy(&st, rsp + 0, 4U);
    memcpy(&off, rsp + 4, 4U);
    memcpy(&sz, rsp + 8, 4U);
    if (st != 0 || !sz || off > rsp_len || sz > rsp_len - off || sz > FPC_SMALL_SHARED_SIZE - FPC_FIELD_BYTES_OFFSET) return -4;

    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_HW_AUTH, FPC_AUTH_UNWRAP_TOKEN_KEY);
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_2_OFFSET, &sz, 4U);
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_BYTES_OFFSET, rsp + off, sz);
    if (fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, sz + FPC_FIELD_BYTES_OFFSET) != 0) return -5;

    g_fpc.hw_auth_inited = TRUE;
    fpc_log("WinShengFpc: keymaster64 + hw_auth unwrap OK\r\n");
    return 0;
}

static void fpc_rpmb_acquire_temp(void) {
    if (g_fpc.reg_cbo || !g_fpc.client_env) return;
    if (!g_fpc.rpmb_inited) (void)rpmb_init_device();
    for (unsigned attempt = 0; attempt < 4U; ++attempt) {
        uint32_t qres = 0;
        const uint32_t uid = QTEE_UID_REG_LISTENER_CBO;
        const struct qtee_buf_desc ib = { &uid, NULL, sizeof(uid) };
        if (qtee_invoke(g_fpc.client_env, QTEE_CLIENT_ENV_OP_OPEN, &ib, 1, NULL, 0, NULL,
                        NULL, 0, &g_fpc.reg_cbo, 1, &qres) == 0 && g_fpc.reg_cbo) {
            const uint32_t svc = QTEE_RPMB_SERVICE_ID;
            const struct qtee_buf_desc ib2 = { &svc, NULL, sizeof(svc) };
            const uint32_t io[2] = { RPMB_CBO_ID, RPMB_MEM_ID };
            int rrc = qtee_invoke(g_fpc.reg_cbo, QTEE_REG_CBO_OP_REGISTER, &ib2, 1, NULL, 0, NULL, io, 2, NULL, 0, &qres);
            if (rrc == 0) {
                g_fpc.rpmb_registered = TRUE;
                return;
            }
            (void)qtee_invoke(g_fpc.reg_cbo, QTEE_OP_RELEASE, NULL, 0, NULL, 0, NULL, NULL, 0, NULL, 0, NULL);
            g_fpc.reg_cbo = 0;
            if (attempt + 1U < 4U) {
                ws_sleep_ms(100);
            } else {
                fpc_log_kv("WinShengFpc: temp RPMB reg skipped (already held) qres=", rrc, qres);
            }
        } else {
            break;
        }
    }
}

static void fpc_rpmb_release_temp(void) {
    if (g_fpc.reg_cbo) {
        (void)qtee_invoke(g_fpc.reg_cbo, QTEE_OP_RELEASE, NULL, 0, NULL, 0, NULL, NULL, 0, NULL, 0, NULL);
        g_fpc.reg_cbo = 0;
    }
    g_fpc.rpmb_registered = FALSE;
}

static int gk_authorize_enrollment_inner(void) {
    static const uint32_t kGkUserId = 0x57534650U; /* 'WSFP': Windows-only non-zero user_id (never touches Android user 0!) */
    static const uint8_t kSecret[32] = {
        0x57,0x53,0x46,0x50,0x43,0x31,0x35,0x35,0x33,0x53,0x48,0x45,0x4E,0x47,0x57,0x49,
        0x4E,0x31,0x31,0x41,0x52,0x4D,0x36,0x34,0x47,0x4B,0x53,0x45,0x43,0x52,0x45,0x54
    };
    uint8_t req[512];
    uint8_t *rsp = (uint8_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000U, FPC_POOL_TAG);
    if (!rsp) return -12;
    uint32_t rsp_len = 0;

    /* 1. Ensure a Gatekeeper handle exists (enroll once per boot) */
    if (!g_fpc.gk_enrolled) {
        size_t p = 4;
        uint32_t cmd = GATEKEEPER_ENROLL_COMMAND;
        memcpy(req, &cmd, 4U);
        /* CBOR map(2): { 3: kGkUserId, 8: bstr(kSecret) } */
        p += cbor_put_hdr(req + p, 5, 2);
        p += cbor_put_hdr(req + p, 0, 3); p += cbor_put_hdr(req + p, 0, kGkUserId);
        p += cbor_put_hdr(req + p, 0, 8); p += cbor_put_hdr(req + p, 2, sizeof(kSecret));
        memcpy(req + p, kSecret, sizeof(kSecret)); p += sizeof(kSecret);

        uint64_t r0 = 0;
        memcpy(&r0, req, 8U);
        fpc_log_kv("WinShengFpc: gk_enroll req_len=", (int64_t)p, r0);
        int km_rc = km_send(req, (uint32_t)p, rsp, 0x4000U, &rsp_len);
        if (km_rc != 0 || rsp_len < 8U) {
            fpc_log_kv("WinShengFpc: gk_enroll km_send fail=", km_rc, rsp_len);
            ExFreePoolWithTag(rsp, FPC_POOL_TAG);
            return -10;
        }
        int32_t st = 0; uint32_t pay_len = 0;
        memcpy(&st, rsp, 4U); memcpy(&pay_len, rsp + 4, 4U);
        fpc_log_kv("WinShengFpc: gk_enroll st=", st, ((uint64_t)pay_len << 32) | rsp_len);
        if (st != 0 || pay_len > rsp_len - 8U) {
            ExFreePoolWithTag(rsp, FPC_POOL_TAG);
            return -11;
        }

        size_t pos = 0; uint8_t maj = 0; uint64_t cnt = 0;
        if (cbor_read_hdr(rsp + 8, pay_len, &pos, &maj, &cnt) != 0 || maj != 5) {
            ExFreePoolWithTag(rsp, FPC_POOL_TAG);
            return -12;
        }
        for (uint64_t i = 0; i < cnt; ++i) {
            uint64_t key = 0, vlen = 0; uint8_t km = 0, vm = 0;
            if (cbor_read_hdr(rsp + 8, pay_len, &pos, &km, &key) != 0) break;
            if (cbor_read_hdr(rsp + 8, pay_len, &pos, &vm, &vlen) != 0) break;
            if (key == 6 && vm == 2 && vlen <= sizeof(g_fpc.gk_handle) && vlen <= (uint64_t)(pay_len - pos)) {
                memcpy(g_fpc.gk_handle, rsp + 8 + pos, (size_t)vlen);
                g_fpc.gk_handle_len = (uint32_t)vlen;
                g_fpc.gk_enrolled = TRUE;
                break;
            }
            if (vm == 2 || vm == 3) {
                if (vlen > (uint64_t)(pay_len - pos)) break;
                pos += (size_t)vlen;
            }
        }
        if (!g_fpc.gk_enrolled) {
            ExFreePoolWithTag(rsp, FPC_POOL_TAG);
            return -13;
        }
    }

    /* 2. Request enrollment challenge from fpcsheng */
    if (fpc_small_cmd(FPC_ROUTE_HW_AUTH, FPC_AUTH_GET_ENROLL_CHALLENGE) != 0) {
        ExFreePoolWithTag(rsp, FPC_POOL_TAG);
        return -14;
    }
    uint64_t challenge = 0;
    memcpy(&challenge, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 8U);

    /* 3. Verify with Gatekeeper -> obtain 69-byte HAT */
    size_t p = 4;
    uint32_t cmd = GATEKEEPER_VERIFY_COMMAND;
    memcpy(req, &cmd, 4U);
    /* CBOR map(4): { 3: kGkUserId, 4: challenge, 6: gk_handle, 9: kSecret } */
    p += cbor_put_hdr(req + p, 5, 4);
    p += cbor_put_hdr(req + p, 0, 3); p += cbor_put_hdr(req + p, 0, kGkUserId);
    p += cbor_put_hdr(req + p, 0, 4); p += cbor_put_hdr(req + p, 0, challenge);
    p += cbor_put_hdr(req + p, 0, 6); p += cbor_put_hdr(req + p, 2, g_fpc.gk_handle_len);
    memcpy(req + p, g_fpc.gk_handle, g_fpc.gk_handle_len); p += g_fpc.gk_handle_len;
    p += cbor_put_hdr(req + p, 0, 9); p += cbor_put_hdr(req + p, 2, sizeof(kSecret));
    memcpy(req + p, kSecret, sizeof(kSecret)); p += sizeof(kSecret);

    if (km_send(req, (uint32_t)p, rsp, 0x4000U, &rsp_len) != 0 || rsp_len < 8U) {
        ExFreePoolWithTag(rsp, FPC_POOL_TAG);
        return -15;
    }
    int32_t st = 0; uint32_t pay_len = 0;
    memcpy(&st, rsp, 4U); memcpy(&pay_len, rsp + 4, 4U);
    fpc_log_kv("WinShengFpc: gk_verify st=", st, ((uint64_t)pay_len << 32) | rsp_len);
    if (st != 0 || pay_len > rsp_len - 8U) {
        ExFreePoolWithTag(rsp, FPC_POOL_TAG);
        return -16;
    }

    uint8_t hat[GATEKEEPER_HAT_SIZE];
    memset(hat, 0, sizeof(hat));
    uint64_t ver = 0, ch = 0, uid = 0, aid = 0, atype = 0, ts = 0;
    BOOLEAN got_hmac = FALSE;
    size_t pos = 0; uint8_t maj = 0; uint64_t cnt = 0;
    if (cbor_read_hdr(rsp + 8, pay_len, &pos, &maj, &cnt) != 0 || maj != 5) {
        ExFreePoolWithTag(rsp, FPC_POOL_TAG);
        return -17;
    }
    for (uint64_t i = 0; i < cnt; ++i) {
        uint64_t key = 0, val = 0; uint8_t km = 0, vm = 0;
        if (cbor_read_hdr(rsp + 8, pay_len, &pos, &km, &key) != 0) break;
        if (cbor_read_hdr(rsp + 8, pay_len, &pos, &vm, &val) != 0) break;
        if (vm == 0) {
            if (key == 11) ver = val;
            else if (key == 4) ch = val;
            else if (key == 12) uid = val;
            else if (key == 13) aid = val;
            else if (key == 14) atype = val;
            else if (key == 15) ts = val;
        } else if (vm == 2 || vm == 3) {
            if (val > (uint64_t)(pay_len - pos)) break;
            if (key == 16 && vm == 2 && val == 32) {
                memcpy(hat + 37, rsp + 8 + pos, 32);
                got_hmac = TRUE;
            }
            pos += (size_t)val;
        }
    }
    ExFreePoolWithTag(rsp, FPC_POOL_TAG);
    if (!got_hmac) return -18;
    hat[0] = (uint8_t)ver;
    memcpy(hat + 1, &ch, 8U);
    memcpy(hat + 9, &uid, 8U);
    memcpy(hat + 17, &aid, 8U);
    uint32_t at32 = (uint32_t)atype;
    memcpy(hat + 25, &at32, 4U);
    memcpy(hat + 29, &ts, 8U);

    /* 4. Pass HAT to fpcsheng FPC_AUTH_AUTHORIZE_ENROLL */
    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_HW_AUTH, FPC_AUTH_AUTHORIZE_ENROLL);
    uint32_t hat_sz = GATEKEEPER_HAT_SIZE;
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_2_OFFSET, &hat_sz, 4U);
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_BYTES_OFFSET, hat, GATEKEEPER_HAT_SIZE);
    int rc = fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, GATEKEEPER_HAT_SIZE + FPC_FIELD_BYTES_OFFSET);
    fpc_log_kv("WinShengFpc: authorize_enroll rc=", rc, 0);
    return rc;
}

static int gk_authorize_enrollment(void) {
    fpc_rpmb_acquire_temp();
    int rc = gk_authorize_enrollment_inner();
    fpc_rpmb_release_temp();
    return rc;
}

static BOOLEAN fpc_enable_ldob9(void) {
    if (!fpc_active()) return FALSE;
    if (g_fpc.ldob9_addr == 0U) {
        PHYSICAL_ADDRESS db_pa = { .QuadPart = (LONGLONG)FPC_CMD_DB_BASE };
        volatile void *db = MmMapIoSpace(db_pa, FPC_CMD_DB_SIZE, MmNonCached);
        uint32_t *snap = (uint32_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, FPC_CMD_DB_SIZE, FPC_POOL_TAG);
        if (!db || !snap) {
            if (db) MmUnmapIoSpace((PVOID)db, FPC_CMD_DB_SIZE);
            if (snap) ExFreePoolWithTag(snap, FPC_POOL_TAG);
            return FALSE;
        }
        for (uint32_t i = 0; i < FPC_CMD_DB_SIZE / 4U; ++i)
            snap[i] = mmio_read32(db, i * 4U);
        MmUnmapIoSpace((PVOID)db, FPC_CMD_DB_SIZE);

        QcomRpmhResource rail;
        int frc = qcom_cmd_db_find((const uint8_t *)snap, FPC_CMD_DB_SIZE, "ldob9", &rail);
        ExFreePoolWithTag(snap, FPC_POOL_TAG);
        if (frc != 0 || rail.address == 0U) {
            fpc_log_kv("WinShengFpc: cmd-db ldob9 missing rc=", frc, 0);
            return FALSE;
        }
        g_fpc.ldob9_addr = rail.address;
    }

    uint32_t rail_addr = g_fpc.ldob9_addr;
    PHYSICAL_ADDRESS rsc_pa = { .QuadPart = (LONGLONG)SM8550_PA_APPS_RSC };
    volatile void *rsc_base = MmMapIoSpace(rsc_pa, FPC_RSC_SIZE, MmNonCached);
    if (!rsc_base) return FALSE;

    QcomRscLayout layout = qcom_rsc_layout(mmio_read32(rsc_base, 0));
    volatile void *rsc = (volatile uint8_t *)rsc_base + FPC_TCS_BASE;
    uint32_t base = FPC_TCS_INDEX * layout.tcs_stride;
    uint32_t irq = 1U << FPC_TCS_INDEX;

    BOOLEAN ok = FALSE;
    for (unsigned retry = 0; retry < 40U && !ok && fpc_active(); ++retry) {
        if (!(mmio_read32(rsc, base + layout.status) & 1U) ||
            mmio_read32(rsc, base + layout.cmd_enable) != 0) {
            ws_sleep_ms(5);
            continue;
        }
        uint32_t address[3] = { rail_addr + 8U, rail_addr, rail_addr + 4U };
        uint32_t value[3]   = { 7U, 3300U, 1U }; /* NPM mode, 3300 mV, enable */
        uint32_t irq_en = mmio_read32(rsc, 0);
        mmio_write32(rsc, 0, irq_en | irq);
        QcomRpmhWrite writes[16];
        unsigned cnt = qcom_rpmh_active_request(&layout, FPC_TCS_INDEX, address, value, 3, writes, 16);
        for (unsigned i = 0; i < cnt; ++i)
            mmio_write32(rsc, writes[i].offset, writes[i].value);
        for (unsigned a = 0; a < 30U; ++a) {
            if ((mmio_read32(rsc, layout.irq_status) & irq) &&
                (mmio_read32(rsc, base + layout.status) & 1U)) {
                ok = TRUE;
                break;
            }
            ws_sleep_ms(1);
        }
        /* Always finish/reset TCS even on timeout so cmd_enable never stays wedged */
        cnt = qcom_rpmh_finish(&layout, FPC_TCS_INDEX, writes, 16);
        for (unsigned i = 0; i < cnt; ++i)
            mmio_write32(rsc, writes[i].offset, writes[i].value);
        mmio_write32(rsc, 0, (mmio_read32(rsc, 0) & ~irq) | (irq_en & irq));
    }
    MmUnmapIoSpace((PVOID)rsc_base, FPC_RSC_SIZE);
    if (!ok) {
        fpc_log_kv("WinShengFpc: RPMh ldob9 3.3V vote FAIL addr=", rail_addr, 0);
    }
    return ok;
}

static int fpc_power_and_reset(FPC_DEV_EXT *ext) {
    if (!fpc_active()) return -112;
    __atomic_store_n(&g_fpc.down_armed, 0, __ATOMIC_RELEASE);
    if (!fpc_set_reset(ext, TRUE, FALSE)) return -5;
    if (!fpc_enable_ldob9()) return -5;
    ws_sleep_ms(10);
    if (!fpc_set_reset(ext, FALSE, TRUE)) return -5;
    ws_sleep_ms(1);
    if (!fpc_set_reset(ext, FALSE, FALSE)) return -5;
    ws_sleep_ms(6);
    if (!fpc_set_reset(ext, FALSE, TRUE)) return -5;
    ws_sleep_ms(6);
    fpc_log_kv("WinShengFpc: IRQ after ldob9+reset=", fpc_read_irq(ext), 0);
    int s_rc = fpc_sensor_cmd(FPC_SENSOR_INIT, NULL);
    fpc_log_kv("WinShengFpc: sensor_init rc=", s_rc, 0);
    fpc_log_kv("WinShengFpc: IRQ after sensor_init=", fpc_read_irq(ext), 0);
    (void)fpc_sensor_cmd(FPC_SENSOR_DEEP_SLEEP, NULL);
    return s_rc;
}

static int32_t qtee_fpc_bio_init_locked(void);

/* Caller holds fpc_lock. Keep failed END pending until acknowledged or
 * the entire TA session is released. Never issue an SMC during standby. */
static int finish_discard_locked(void) {
    if (!g_fpc.deferred_end_enroll) return 0;
    if (!fpc_active() || !g_fpc.ready) return -112;
    int rc = fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_END_ENROLL);
    if (!rc) g_fpc.deferred_end_enroll = FALSE;
    return rc;
}

static BOOLEAN qtee_fpc_ensure_ready_locked(FPC_DEV_EXT *ext) {
    if (!fpc_active()) return FALSE;
    if (g_fpc.ready) return finish_discard_locked() == 0;

    fpc_log("WinShengFpc: qtee_fpc_ensure_ready start\r\n");

    if (!g_fpc.rpmb_inited) {
        (void)rpmb_init_device();
    }
    if (!g_fpc.rpmb_scratch) {
        g_fpc.rpmb_scratch = (uint8_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, QTEE_RPMB_MAX_DATA_LEN, FPC_POOL_TAG);
        if (!g_fpc.rpmb_scratch) { fpc_log("WinShengFpc: alloc rpmb_scratch fail\r\n"); return FALSE; }
    }
    if (!g_fpc.in_buf.va && !alloc_dma(&g_fpc.in_buf, FPC_INBUF_BYTES)) { fpc_log("WinShengFpc: alloc in_buf fail\r\n"); return FALSE; }
    if (!g_fpc.out_buf.va && !alloc_dma(&g_fpc.out_buf, FPC_OUTBUF_BYTES)) { fpc_log("WinShengFpc: alloc out_buf fail\r\n"); return FALSE; }
    if (!g_fpc.rpmb_buf.va && !alloc_dma(&g_fpc.rpmb_buf, FPC_RPMB_BYTES)) { fpc_log("WinShengFpc: alloc rpmb_buf fail\r\n"); return FALSE; }
    if (!g_fpc.small_buf.va && !alloc_dma(&g_fpc.small_buf, FPC_SMALL_SHARED_SIZE)) { fpc_log("WinShengFpc: alloc small_buf fail\r\n"); return FALSE; }
    if (!g_fpc.db_buf.va && !alloc_dma(&g_fpc.db_buf, FPC_DB_DMA_BYTES)) { fpc_log("WinShengFpc: alloc db_buf fail\r\n"); return FALSE; }
    fpc_log("WinShengFpc: DMA buffers OK\r\n");

    if (!fpc_active()) return FALSE;
    if (!g_fpc.shm_probed) {
        FPC_SCM_RES en = scm_call(QCOM_SCM_FN_SHM_ENABLE, 0, 0, 0, 0, 0);
        if (en.x0 != 0) { fpc_log_kv("WinShengFpc: shm_enable fail=", en.x0, 0); return FALSE; }
        g_fpc.shm_enabled = (en.x1 != QCOM_SHM_BRIDGE_NOTSUPP) ? TRUE : FALSE;
        g_fpc.shm_probed = TRUE;
    }
    if (g_fpc.shm_enabled) {
        if (!register_shm(&g_fpc.in_buf) || !register_shm(&g_fpc.out_buf) ||
            !register_shm(&g_fpc.rpmb_buf) || !register_shm(&g_fpc.small_buf) ||
            !register_shm(&g_fpc.db_buf)) {
            fpc_log_kv("WinShengFpc: register_shm fail=", g_fpc.last_err, 0);
            return FALSE;
        }
    }

    uint32_t qres = 0;
    if (!g_fpc.client_env) {
        const uint32_t cred = QTEE_OBJ_NULL;
        if (qtee_invoke(QTEE_OBJ_ROOT, QTEE_ROOT_OP_REG_WITH_CRED, NULL, 0, NULL, 0, NULL,
                        &cred, 1, &g_fpc.client_env, 1, &qres) != 0 || !g_fpc.client_env) {
            fpc_log_kv("WinShengFpc: client_env fail=", g_fpc.last_err, qres);
            return FALSE;
        }
    }
    /* Do NOT register QTEE_RPMB_SERVICE_ID (0x2000) permanently at boot:
     * NanosicKeyboard (QcomDevAuth.c) requires global listener 0x2000 for MiAuth keyboard auth!
     * WinShengFpc only acquires 0x2000 transiently inside gk_authorize_enrollment(). */
    if (!g_fpc.app_loader) {
        const uint32_t uid = QTEE_UID_QSEECOM_LOADER;
        const struct qtee_buf_desc ib = { &uid, NULL, sizeof(uid) };
        if (qtee_invoke(g_fpc.client_env, QTEE_CLIENT_ENV_OP_OPEN, &ib, 1, NULL, 0, NULL,
                        NULL, 0, &g_fpc.app_loader, 1, &qres) != 0 || !g_fpc.app_loader) {
            fpc_log_kv("WinShengFpc: app_loader fail=", g_fpc.last_err, qres);
            return FALSE;
        }
    }

    /* Lookup or load fpcsheng TA */
    if (!g_fpc.fpc_app) {
        if (qsee_lookup("fpcsheng", &g_fpc.fpc_app) != 0 || !g_fpc.fpc_app) {
            uint8_t *fw = NULL;
            size_t fw_sz = 0;
            if (!fpc_active()) return FALSE;
            NTSTATUS fst = ws_read_file_alloc(FPC_TA_ELF_PATH, FPC_POOL_TAG, &fw, &fw_sz);
            if (fpc_active() && (!NT_SUCCESS(fst) || !fw)) {
                fst = ws_read_file_alloc(FPC_TA_MBN_PATH, FPC_POOL_TAG, &fw, &fw_sz);
            }
            if (!NT_SUCCESS(fst) || !fw || !fw_sz) {
                fpc_log("WinShengFpc: ERROR fpcsheng.elf / fpcsheng.mbn not found in System32\\drivers\\\r\n");
                return FALSE;
            }
            if (!fpc_active() || !alloc_dma(&g_fpc.ta_buf, (uint32_t)fw_sz) || !register_shm(&g_fpc.ta_buf)) {
                free_dma(&g_fpc.ta_buf);
                ExFreePoolWithTag(fw, FPC_POOL_TAG);
                fpc_log("WinShengFpc: ERROR alloc_dma for fpcsheng TA failed\r\n");
                return FALSE;
            }
            memcpy(g_fpc.ta_buf.va, fw, fw_sz);
            flush_range(g_fpc.ta_buf.va, g_fpc.ta_buf.size);
            ExFreePoolWithTag(fw, FPC_POOL_TAG);

            static const char kFpcName[] = "fpcsheng";
            const struct qtee_buf_desc ib[1] = { { kFpcName, NULL, sizeof(kFpcName) - 1U } };
            const uint32_t io[1] = { FPC_TA_MEM_ID };
            int lrc = qtee_invoke(g_fpc.app_loader, QTEE_LOADER_OP_LOAD_REGION,
                                  ib, 1, NULL, 0, NULL, io, 1, &g_fpc.fpc_app, 1, &qres);
            free_dma(&g_fpc.ta_buf);
            if (lrc != 0 || !g_fpc.fpc_app) {
                fpc_log_kv("WinShengFpc: loadFromRegion fpcsheng fail=", lrc, qres);
                return FALSE;
            }
            fpc_log("WinShengFpc: loaded fpcsheng TA via loadFromRegion OK!\r\n");
        } else {
            fpc_log("WinShengFpc: attached to already-running fpcsheng TA!\r\n");
        }
    }

    /* Lookup keymaster64 (already loaded in QTEE at boot) */
    if (!g_fpc.km_app) {
        if (qsee_lookup("keymaster64", &g_fpc.km_app) == 0 && g_fpc.km_app) {
            (void)km_init_and_hw_auth();
        } else {
            fpc_log("WinShengFpc: WARN keymaster64 lookup failed (native enroll may fail)\r\n");
        }
    }

    /* Power on ldob9 (vreg_l9b_3p3 = 3.3V) and run fpc1553_hw_reset sequence */
    int s_rc = fpc_power_and_reset(ext);
    if (s_rc != 0) {
        fpc_log_kv("WinShengFpc: sensor_init failed during ensure_ready rc=", s_rc, 0);
        return FALSE;
    }

    int b_rc = qtee_fpc_bio_init_locked();
    fpc_log_kv("WinShengFpc: bio_init rc=", b_rc, 0);
    if (b_rc != 0) {
        return FALSE;
    }

    g_fpc.ready = TRUE;
    return finish_discard_locked() == 0;
}

BOOLEAN qtee_fpc_ensure_ready(FPC_DEV_EXT *ext) {
    fpc_lock();
    /* Status/reset queries can report a parked session without waking it. */
    BOOLEAN ok = (g_fpc.ready && !fpc_active()) || qtee_fpc_ensure_ready_locked(ext);
    fpc_unlock();
    return ok;
}

/* Initialize before registering any callbacks or exposing the device. */
void qtee_fpc_init_wake_event(void) {
    KeInitializeEvent(&g_fpc.standby_wake_ev, SynchronizationEvent, FALSE);
}

void qtee_fpc_wake_waiters(void) {
    KeSetEvent(&g_fpc.standby_wake_ev, IO_NO_INCREMENT, FALSE);
}

void qtee_fpc_set_suspended(BOOLEAN suspended) {
    __atomic_store_n(&g_fpc.suspended, suspended, __ATOMIC_RELEASE);
    qtee_fpc_wake_waiters();
}

BOOLEAN qtee_fpc_wake_armed(void) {
    return __atomic_load_n(&g_fpc.down_armed, __ATOMIC_ACQUIRE) != 0;
}

ULONG qtee_fpc_arm_serial(void) {
    return __atomic_load_n(&g_fpc.arm_serial, __ATOMIC_ACQUIRE);
}

void qtee_fpc_notify_display_resume(void) {
    (void)__sync_val_compare_and_swap(&g_fpc.resume_pending, 0, FPC_RESUME_DISPLAY);
    qtee_fpc_wake_waiters();
}

void qtee_fpc_notify_resume(void) {
    __atomic_store_n(&g_fpc.resume_pending, 1, __ATOMIC_SEQ_CST);
    qtee_fpc_wake_waiters();
}

void qtee_fpc_set_s0ix(BOOLEAN in_s0ix) {
    __atomic_store_n(&g_fpc.in_s0ix, in_s0ix ? 1 : 0, __ATOMIC_SEQ_CST);
    qtee_fpc_wake_waiters();
}

void qtee_fpc_set_display_off(BOOLEAN disp_off) {
    __atomic_store_n(&g_fpc.disp_off, disp_off, __ATOMIC_SEQ_CST);
    if (!disp_off) qtee_fpc_wake_waiters();
}

static void qtee_fpc_reset_session_locked(void) {
    if (g_fpc.enrolling) fpc_set_enrolling(g_fpc.enrolling, FALSE);
    __atomic_store_n(&g_fpc.down_armed, 0, __ATOMIC_RELEASE);
    if (g_fpc.in_buf.va && g_fpc.out_buf.va) {
        uint32_t objs[5] = { g_fpc.fpc_app, g_fpc.km_app, g_fpc.app_loader, g_fpc.reg_cbo, g_fpc.client_env };
        for (unsigned i = 0; i < 5U; ++i) {
            if (objs[i]) (void)qtee_invoke(objs[i], QTEE_OP_RELEASE, NULL, 0, NULL, 0, NULL, NULL, 0, NULL, 0, NULL);
        }
    }
    free_dma(&g_fpc.ta_buf);
    free_dma(&g_fpc.db_buf);
    free_dma(&g_fpc.small_buf);
    free_dma(&g_fpc.rpmb_buf);
    free_dma(&g_fpc.out_buf);
    free_dma(&g_fpc.in_buf);
    if (g_fpc.rpmb_scratch) { ExFreePoolWithTag(g_fpc.rpmb_scratch, FPC_POOL_TAG); g_fpc.rpmb_scratch = NULL; }
    if (g_fpc.rpmb_handle) { ZwClose(g_fpc.rpmb_handle); g_fpc.rpmb_handle = NULL; }
    uint32_t saved_ldob9 = g_fpc.ldob9_addr;
    /* Preserve busy lock + cached cmd-db ldob9 address while clearing all session state */
    memset((uint8_t *)&g_fpc + offsetof(FPC_STATE, ready), 0, sizeof(g_fpc) - offsetof(FPC_STATE, ready));
    g_fpc.ldob9_addr = saved_ldob9;
}

void qtee_fpc_shutdown(void) {
    fpc_lock();
    qtee_fpc_reset_session_locked();
    __atomic_store_n(&g_fpc.resume_pending, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_fpc.suspended, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fpc.in_s0ix, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fpc.disp_off, 0, __ATOMIC_RELEASE);
    fpc_unlock();
}

static BOOLEAN fpc_recover_after_resume_locked(FPC_DEV_EXT *ext) {
    fpc_log("WinShengFpc: resume recovery start (ldob9 + reset + QTEE check)\r\n");
    int prc = fpc_power_and_reset(ext);
    if (prc == 0) {
        fpc_log("WinShengFpc: resume recovery OK (sensor initialized)\r\n");
        return TRUE;
    }
    if (!fpc_active()) return FALSE;
    fpc_log_kv("WinShengFpc: resume sensor_init failed -> full QTEE reconnect rc=", prc, g_fpc.last_qres);
    qtee_fpc_reset_session_locked();
    BOOLEAN ok = qtee_fpc_ensure_ready_locked(ext);
    fpc_log_kv("WinShengFpc: resume QTEE reconnect ok=", ok ? 1 : 0, 0);
    return ok;
}

/* Both paths consume resume work under fpc_lock. A fresh initialization
 * already votes the rail and resets the sensor. */
static BOOLEAN fpc_ready_after_resume_locked(FPC_DEV_EXT *ext, ULONG *idle_delay_ms) {
    if (!fpc_active()) return FALSE;
    LONG resume = __atomic_exchange_n(&g_fpc.resume_pending, 0, __ATOMIC_SEQ_CST);
    if (!g_fpc.ready) return qtee_fpc_ensure_ready_locked(ext);
    /* The idle worker can run before WBF. Preserve a confirmed down IRQ
     * until its original deadline, without overwriting a power transition. */
    if (!g_fpc.deferred_end_enroll && idle_delay_ms && resume == FPC_RESUME_DISPLAY) {
        *idle_delay_ms = fpc_wake_contact_remaining_ms(ext);
        if (*idle_delay_ms) {
            (void)__sync_val_compare_and_swap(&g_fpc.resume_pending, 0, FPC_RESUME_DISPLAY);
            return TRUE;
        }
    }
    return (!resume || fpc_recover_after_resume_locked(ext)) && finish_discard_locked() == 0;
}

/* PASSIVE_LEVEL, display on only. A capture owns the sensor even while
 * dropping fpc_lock for its finger-lost / finger-down waits. Idle detection
 * needs no image, enrollment, RPMB registration or running WBF service. */
BOOLEAN qtee_fpc_prepare_wake(FPC_DEV_EXT *ext, ULONG *delay_ms) {
    *delay_ms = 0;
    fpc_lock();
    BOOLEAN ok = TRUE;
    if (fpc_active() && !fpc_capture_busy(ext)) {
        ok = fpc_ready_after_resume_locked(ext, delay_ms);
        if (ok && !*delay_ms && !qtee_fpc_wake_armed()) {
            int rc = fpc_sensor_cmd(FPC_SENSOR_FINGER_DOWN_SETUP, NULL);
            ok = rc == 0;
            if (!ok) {
                fpc_log_kv("WinShengFpc: idle down_setup failed rc=", rc, 0);
                __atomic_store_n(&g_fpc.resume_pending, 1, __ATOMIC_RELEASE);
            }
        }
    }
    fpc_unlock();
    return ok;
}

int32_t qtee_fpc_sensor_init(FPC_DEV_EXT *ext) {
    fpc_lock();
    if (!qtee_fpc_ensure_ready_locked(ext)) { fpc_unlock(); return -5; }
    int rc = fpc_sensor_cmd(FPC_SENSOR_INIT, NULL);
    (void)fpc_sensor_cmd(FPC_SENSOR_DEEP_SLEEP, NULL);
    fpc_unlock();
    return rc;
}

int32_t qtee_fpc_sensor_deep_sleep(void) {
    fpc_lock();
    if (!g_fpc.ready) { fpc_unlock(); return 0; }
    int rc = fpc_sensor_cmd(FPC_SENSOR_DEEP_SLEEP, NULL);
    fpc_unlock();
    return rc;
}

#define FPC_RC_RESUMED (-111)

static int wait_gpio_irq_high(FPC_DEV_EXT *ext, volatile LONG *cancel_flag,
                              volatile const BOOLEAN *irp_cancel, uint32_t timeout_ms) {
    /* Brief microsecond check (up to 200us) catches immediate IRQ right after FINGER_LOST_SETUP */
    for (unsigned fast = 0; fast < 4U; ++fast) {
        if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) return -7;
        if (__atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE) != 0) return FPC_RC_RESUMED;
        if (!fpc_active()) return -112;
        if (fpc_read_irq(ext)) return 0;
        KeStallExecutionProcessor(50U);
    }

    LARGE_INTEGER freq = { .QuadPart = 0 };
    LARGE_INTEGER prev = KeQueryPerformanceCounter(&freq);
    int64_t jump_thresh = (freq.QuadPart > 0) ? (freq.QuadPart * 3LL) : 0LL; /* 3000 ms */
    uint32_t elapsed = 1;
    while (elapsed < timeout_ms) {
        if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) return -7;
        if (__atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE) != 0) return FPC_RC_RESUMED;
        if (!fpc_active()) return -112;
        if (fpc_read_irq(ext)) return 0;
        uint32_t step = 5U;
        ws_sleep_ms(step);
        elapsed += step;
        if (jump_thresh > 0) {
            LARGE_INTEGER now = KeQueryPerformanceCounter(NULL);
            int64_t delta = now.QuadPart - prev.QuadPart;
            prev = now;
            if (delta < 0 || delta > jump_thresh) {
                fpc_log_kv("WinShengFpc: QPC sleep-jump detected delta_ms=",
                           (delta > 0) ? (delta * 1000LL / freq.QuadPart) : -1LL, 0);
                return FPC_RC_RESUMED;
            }
        }
    }
    return -110;
}

/* Release fpc_lock while sleeping for GPIO IRQ so RESET / GET_SENSOR_STATUS / shutdown never deadlock. */
static int wait_gpio_irq_high_unlocking(FPC_DEV_EXT *ext, volatile LONG *cancel_flag,
                                        volatile const BOOLEAN *irp_cancel, uint32_t timeout_ms) {
    fpc_unlock();
    int rc = wait_gpio_irq_high(ext, cancel_flag, irp_cancel, timeout_ms);
    fpc_lock();
    if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) return -7;
    if (!fpc_active()) return -112;
    if (!g_fpc.ready) return -5;
    if (__atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE)) return FPC_RC_RESUMED;
    return rc;
}

/* A single QPC budget covers every enrollment lift, IRQ and retry.
 * Zero deadline leaves unattended identification waits unchanged. */
static uint32_t capture_budget(int64_t deadline, uint32_t limit) {
    if (!deadline) return limit;
    LARGE_INTEGER freq;
    int64_t left = deadline - KeQueryPerformanceCounter(&freq).QuadPart;
    if (left <= 0 || freq.QuadPart <= 0) return 0;
    int64_t ms = (left * 1000 + freq.QuadPart - 1) / freq.QuadPart;
    return ms < limit ? (uint32_t)ms : limit;
}

static int wait_finger_lost_wet(FPC_DEV_EXT *ext, volatile LONG *cancel_flag,
                                volatile const BOOLEAN *irp_cancel, uint32_t timeout_ms,
                                BOOLEAN strict_zero, BOOLEAN verbose, int64_t deadline) {
    for (unsigned iter = 0; iter < 32U; ++iter) {
        /* Enrollment requires a clean lift (zones < 2 for first 8 checks, then < 4 for moisture tolerance).
         * Unlock retry requires zones < 2 for first 5 checks, then falls back to zones < 5 for wet residue. */
        uint32_t max_zones = strict_zero ? ((iter < 8U) ? 2U : 4U) : ((iter < 5U) ? 2U : 5U);
        if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) return -7;
        uint32_t budget = capture_budget(deadline, timeout_ms);
        if (!budget) return -110;
        int rc = fpc_sensor_cmd(FPC_SENSOR_FINGER_LOST_SETUP, NULL);
        if (verbose && iter == 0) {
            fpc_log_kv("WinShengFpc: cap lost_setup rc=", rc,
                       fpc_read_irq(ext));
        }
        if (rc != 0) return rc;

        rc = wait_gpio_irq_high_unlocking(ext, cancel_flag, irp_cancel, budget);
        if (rc != 0) {
            if (verbose) fpc_log_kv("WinShengFpc: cap lost_wait_irq rc=", rc, 0);
            return rc;
        }

        int qual = 0;
        unsigned q_tries = 0;
        do {
            if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) return -7;
            qual = fpc_sensor_cmd(FPC_SENSOR_IRQ_QUALIFICATION, NULL);
            if (qual < 0) {
                if (verbose) fpc_log_kv("WinShengFpc: cap lost_qual rc=", qual, 0);
                return qual;
            }
            if (qual == 0) {
                if (q_tries < 4U) KeStallExecutionProcessor(50U);
                else ws_sleep_ms(5);
            }
        } while (qual == 0 && ++q_tries < 100U);

        uint32_t zones = 0;
        rc = fpc_sensor_cmd(FPC_SENSOR_ZONE_COUNT, &zones);
        if (verbose && iter == 0) {
            fpc_log_kv("WinShengFpc: cap lost_zones rc=", rc, zones);
        }
        if (rc != 0) return rc;
        if (zones > 12U) return -34;
        if (zones < max_zones) {
            return 0;
        }
        ws_sleep_ms(10);
    }
    return -110;
}

static int fpc_sensor_capture_locked(BOOLEAN wait_for_finger, uint32_t *detail_out) {
    if (!fpc_active()) return -112;
    __atomic_store_n(&g_fpc.down_armed, 0, __ATOMIC_RELEASE);
    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_SENSOR, FPC_SENSOR_CAPTURE);
    uint64_t ts = fpc_day_ms();
    memcpy((uint8_t *)g_fpc.small_buf.va + 8, &ts, 8U);
    ((uint8_t *)g_fpc.small_buf.va)[FPC_FIELD_U32_OFFSET] = wait_for_finger ? 1U : 0U;
    int rc = fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE);
    if (rc >= 0 && detail_out) {
        memcpy(detail_out, (uint8_t *)g_fpc.small_buf.va + 0x18U, 4U);
    }
    return rc;
}

static BOOLEAN fpc_capture_cancelled(volatile LONG *flag, volatile const BOOLEAN *irp_cancel) {
    return (flag && __atomic_load_n(flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel);
}

/* WBF CAPTURE_DATA only, with fpc_lock held. Refresh the rail but do not
 * reset away the pending down IRQ. A new sensor capture is mandatory. */
static int fpc_capture_wake_locked(FPC_DEV_EXT *ext, volatile LONG *cancel_flag,
                                   volatile const BOOLEAN *irp_cancel, uint32_t *detail) {
    ULONG epoch = 0;
    if (!fpc_begin_wake_capture(ext, &epoch)) return -5;
    uint32_t det = 0;
    int rc = -5;
    if (__sync_val_compare_and_swap(&g_fpc.resume_pending, FPC_RESUME_DISPLAY, 0) == FPC_RESUME_DISPLAY &&
        !fpc_capture_cancelled(cancel_flag, irp_cancel) && fpc_enable_ldob9()) {
        ws_sleep_ms(3);
        if (!fpc_capture_cancelled(cancel_flag, irp_cancel) &&
            !__atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE) &&
            fpc_wake_capture_current(ext, epoch, TRUE))
            rc = fpc_sensor_capture_locked(TRUE, &det);
    }
    if (rc == 0 && fpc_wake_capture_current(ext, epoch, FALSE))
        (void)fpc_sensor_cmd(FPC_SENSOR_DEEP_SLEEP, NULL);
    if (!fpc_end_wake_transaction(ext, epoch) || fpc_capture_cancelled(cancel_flag, irp_cancel) ||
        !fpc_active() || __atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g_fpc.resume_pending, 1, __ATOMIC_RELEASE);
        return -7;
    }
    if (rc != 0) {
        /* Partial, lost or expired contact. Recalibrate before the next down. */
        __atomic_store_n(&g_fpc.resume_pending, 1, __ATOMIC_RELEASE);
        return -5;
    }
    if (detail) *detail = det;
    return 0;
}

int32_t qtee_fpc_capture_finger(FPC_DEV_EXT *ext, volatile LONG *cancel_flag,
                                volatile const BOOLEAN *irp_cancel,
                                BOOLEAN allow_wake_capture,
                                BOOLEAN strict_lift,
                                uint32_t timeout_ms, uint32_t *capture_detail) {
    if (capture_detail) *capture_detail = 0;
    fpc_lock();

    int rc = -5;
    unsigned hw_errs = 0, retries = 0;
    int64_t deadline = 0;
    if (strict_lift) {
        LARGE_INTEGER freq;
        int64_t now = KeQueryPerformanceCounter(&freq).QuadPart;
        deadline = now + freq.QuadPart * timeout_ms / 1000;
    }

restart_capture:
    if (!capture_budget(deadline, timeout_ms)) { rc = -110; goto capture_done; }
    if (!fpc_active()) {
        /* Modern Standby S0ix: park BEFORE wait_finger_lost_wet so screen-off never
         * fails wait_finger_lost_wet with rc=-112 or hammers QTEE SMCs/GPIO polling. */
        fpc_unlock();
        while (!fpc_active()) {
            if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) ||
                (irp_cancel && *irp_cancel)) {
                fpc_lock();
                rc = -7;
                goto capture_done;
            }
            uint32_t park_ms = capture_budget(deadline, 5000U);
            if (!park_ms) { fpc_lock(); rc = -110; goto capture_done; }
            LARGE_INTEGER s0_to;
            s0_to.QuadPart = -10000LL * park_ms;
            (void)KeWaitForSingleObject(&g_fpc.standby_wake_ev, Executive, KernelMode, FALSE, &s0_to);
        }
        fpc_lock();
    }
    if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) {
        rc = -7;
        goto capture_done;
    }
    if (!g_fpc.deferred_end_enroll && allow_wake_capture && !strict_lift && g_fpc.ready && fpc_active() &&
        __atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE) == FPC_RESUME_DISPLAY) {
        rc = fpc_capture_wake_locked(ext, cancel_flag, irp_cancel, capture_detail);
        if (rc == 0 || rc == -7) {
            fpc_unlock();
            return fpc_capture_cancelled(cancel_flag, irp_cancel) ? -7 : rc;
        }
    }
    if (!fpc_ready_after_resume_locked(ext, NULL)) {
        if (!fpc_active()) goto restart_capture;
        fpc_unlock();
        return -5;
    }

    /* Always run wait_finger_lost_wet before FINGER_DOWN_SETUP (matches xiaomi-sheng-fingerprint):
     * wakes sensor from deep sleep, clears stale IRQ, and calibrates FPC1553 capacitive baseline & gain.
     * Skipping this causes progressive image quality drift (qual 0x2B -> 0x0D, rej=6) across unlocks! */
    {
        unsigned lost_errs = 0;
        for (;;) {
            if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) {
                rc = -7;
                goto capture_done;
            }
            if (!fpc_active()) {
                goto restart_capture;
            }
            int lrc = wait_finger_lost_wet(ext, cancel_flag, irp_cancel, timeout_ms, strict_lift, FALSE, deadline);
            if (lrc == 0) break;
            if (lrc == -7) {
                rc = -7;
                goto capture_done;
            }
            if (!g_fpc.ready) { fpc_unlock(); return -5; }
            if (lrc == -112 || !fpc_active()) {
                /* Entered display-off / Modern Standby: park cleanly at restart_capture until wake. */
                goto restart_capture;
            }
            if (lrc == FPC_RC_RESUMED) {
                (void)__sync_val_compare_and_swap(&g_fpc.resume_pending, 0, 1);
                goto restart_capture;
            }
            if (lrc == -110 && strict_lift) { rc = lrc; goto capture_done; }
            if (lrc == -110) continue; /* Finger still resting on sensor: keep waiting for lift */
            fpc_log_kv("WinShengFpc: cap lost_wet err, full ldob9+reset rc=", lrc, lost_errs);
            int prc = fpc_power_and_reset(ext);
            if (!fpc_active()) goto restart_capture;
            if (prc != 0) {
                fpc_log_kv("WinShengFpc: QTEE session dead during lost_wet, reconnecting prc=", prc, g_fpc.last_qres);
                qtee_fpc_reset_session_locked();
                if (!qtee_fpc_ensure_ready_locked(ext)) {
                    fpc_unlock();
                    return -5;
                }
            }
            ws_sleep_ms(50);
            if (++lost_errs >= 5U) { fpc_unlock(); return lrc; }
        }
    }

    rc = -5;
    for (;;) {
        if ((cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) || (irp_cancel && *irp_cancel)) { rc = -7; break; }
        if (!g_fpc.ready) { rc = -5; break; }
        if (!fpc_active()) {
            goto restart_capture;
        }
        if (__atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE) != 0) {
            goto restart_capture;
        }
        uint32_t budget = capture_budget(deadline, timeout_ms);
        if (!budget) { rc = -110; break; }
        rc = fpc_sensor_cmd(FPC_SENSOR_FINGER_DOWN_SETUP, NULL);
        if (!fpc_active()) goto restart_capture;
        if (rc != 0) {
            fpc_log_kv("WinShengFpc: cap down_setup err, full ldob9+reset rc=", rc, hw_errs);
            int prc = fpc_power_and_reset(ext);
            if (!fpc_active()) goto restart_capture;
            if (prc != 0) {
                fpc_log_kv("WinShengFpc: QTEE session dead during down_setup, reconnecting prc=", prc, g_fpc.last_qres);
                qtee_fpc_reset_session_locked();
                if (!qtee_fpc_ensure_ready_locked(ext)) { rc = -5; break; }
            }
            ws_sleep_ms(30);
            if (++hw_errs >= 5U) break;
            goto restart_capture;
        }

        hw_errs = 0;
        rc = wait_gpio_irq_high_unlocking(ext, cancel_flag, irp_cancel, budget);
        if (rc == -7) break;
        if (!g_fpc.ready) { rc = -5; break; }
        if (rc == FPC_RC_RESUMED) {
            (void)__sync_val_compare_and_swap(&g_fpc.resume_pending, 0, 1);
            goto restart_capture;
        }
        if (rc == -112) goto restart_capture;
        if (rc == -110 && strict_lift) break;
        if (rc == -110) continue; /* Idle timeout with no finger: keep waiting silently */
        if (rc != 0) break;

        if (!fpc_active() || __atomic_load_n(&g_fpc.resume_pending, __ATOMIC_ACQUIRE))
            goto restart_capture;

        uint32_t det = 0;
        rc = fpc_sensor_capture_locked(TRUE, &det);
        if (rc == -112) goto restart_capture;
        if (rc >= 0 && capture_detail) *capture_detail = det;
        if (rc == 0) break;
        if (strict_lift && (rc == 1 || rc == 3) && ++retries >= 8U) break;
        if (rc == 1) continue; /* TA requests immediate retry */
        if (rc == 3) {
            /* Partial/false trigger: recalibrate no-finger baseline and wait silently (never bounce UI) */
            (void)wait_finger_lost_wet(ext, cancel_flag, irp_cancel, 2000U, FALSE, FALSE, deadline);
            ws_sleep_ms(20);
            continue;
        }
        fpc_log_kv("WinShengFpc: cap_exit rc=", rc, det);
        break;
    }
capture_done:
    /* Cancellation of a parked IRP must never disarm finger detect. The
     * monitor restores idle detection after the capture releases ownership. */
    if (fpc_active() && g_fpc.ready && !qtee_fpc_wake_armed()) {
        (void)fpc_sensor_cmd(FPC_SENSOR_DEEP_SLEEP, NULL);
    }
    fpc_unlock();
    return fpc_capture_cancelled(cancel_flag, irp_cancel) ? -7 : rc;
}

static int db_open(uint32_t mode, uint32_t size) {
    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_DB, FPC_DB_OPEN);
    memcpy((uint8_t *)g_fpc.small_buf.va + 0x18U, &mode, 4U);
    memcpy((uint8_t *)g_fpc.small_buf.va + 0x1CU, &size, 4U);
    return fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE);
}

static BOOLEAN fpc_write_file_full(const WCHAR *path, const uint8_t *data, uint32_t size,
                                   BOOLEAN atomic_rename_to_primary, BOOLEAN write_through) {
    if (!fpc_active() || !path || !data || !size) return FALSE;
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    RtlInitUnicodeString(&us, path);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    ULONG access = GENERIC_WRITE | SYNCHRONIZE | (atomic_rename_to_primary ? FPC_DELETE_ACCESS : 0UL);
    ULONG opts = FILE_SYNCHRONOUS_IO_NONALERT | (write_through ? FILE_WRITE_THROUGH : 0UL);
    NTSTATUS st = ZwCreateFile(
        &h, access, &oa, &iosb, NULL,
        FILE_ATTRIBUTE_NORMAL, 0,
        FILE_OVERWRITE_IF,
        opts, NULL, 0);
    if (!NT_SUCCESS(st) || !h) return FALSE;

    uint32_t off = 0;
    while (off < size) {
        if (!fpc_active()) { ZwClose(h); return FALSE; }
        ULONG chunk = (size - off) > 65536U ? 65536U : (size - off);
        LARGE_INTEGER bo; bo.QuadPart = (LONGLONG)off;
        st = ZwWriteFile(h, NULL, NULL, NULL, &iosb, (PVOID)(data + off), chunk, &bo, NULL);
        if (!NT_SUCCESS(st) || iosb.Information == 0) {
            ZwClose(h);
            return FALSE;
        }
        off += (uint32_t)iosb.Information;
    }
    if (!fpc_active()) { ZwClose(h); return FALSE; }
    if (write_through) {
        (void)ZwFlushBuffersFile(h, &iosb);
    }

    BOOLEAN ok = TRUE;
    if (atomic_rename_to_primary) {
        FPC_FILE_RENAME_INFO ri;
        memset(&ri, 0, sizeof(ri));
        ri.ReplaceIfExists = TRUE;
        ri.RootDirectory = NULL;
        size_t wlen = 0;
        while (FPC_DB_FILE_PATH[wlen] && wlen < 127U) {
            ri.FileName[wlen] = FPC_DB_FILE_PATH[wlen];
            wlen++;
        }
        ri.FileNameLength = (ULONG)(wlen * sizeof(WCHAR));
        ULONG total_len = (ULONG)(offsetof(FPC_FILE_RENAME_INFO, FileName) + ri.FileNameLength);
        if (!fpc_active()) { ZwClose(h); return FALSE; }
        st = ZwSetInformationFile(h, &iosb, &ri, total_len, FPC_FILE_RENAME_CLASS);
        if (!NT_SUCCESS(st)) {
            fpc_log_kv("WinShengFpc: db atomic rename fail st=", (int32_t)st, 0);
            ok = FALSE;
        }
    }
    ZwClose(h);
    return ok;
}

static BOOLEAN fpc_save_db_file(const uint8_t *data, uint32_t size) {
    if (!data || !size) return FALSE;
    BOOLEAN ok = fpc_write_file_full(FPC_DB_TMP_PATH, data, size, TRUE, TRUE);
    if (!ok) {
        /* Fallback to direct write if NTFS rename was declined */
        ok = fpc_write_file_full(FPC_DB_FILE_PATH, data, size, FALSE, TRUE);
    }
    if (ok) {
        /* Refresh secondary backup copy without blocking write-through to keep unlocks snappy */
        (void)fpc_write_file_full(FPC_DB_BAK_PATH, data, size, FALSE, FALSE);
    } else {
        fpc_log_kv("WinShengFpc: ERROR failed to save winsheng_fpc.db bytes=", size, 0);
    }
    return ok;
}

static int db_load_locked(const uint8_t *db_blob, uint32_t db_size) {
    if (!db_blob || !db_size) return -22;
    int rc = db_open(1U, db_size);
    uint32_t rem = db_size;
    while (rc == 0 && rem > 0) {
        uint32_t chunk = rem > FPC_DB_CHUNK_SIZE ? FPC_DB_CHUNK_SIZE : rem;
        memset(g_fpc.db_buf.va, 0, chunk + FPC_DB_OVERHEAD);
        uint32_t route = FPC_ROUTE_DB, op = FPC_DB_WRITE;
        memcpy((uint8_t *)g_fpc.db_buf.va + 0, &route, 4U);
        memcpy((uint8_t *)g_fpc.db_buf.va + 4, &op, 4U);
        memcpy((uint8_t *)g_fpc.db_buf.va + 0x14U, &chunk, 4U);
        memcpy((uint8_t *)g_fpc.db_buf.va + FPC_FIELD_BYTES_OFFSET, db_blob + (db_size - rem), chunk);
        int st = fpc_transfer_dma(&g_fpc.db_buf, FPC_DB_MEM_ID, chunk + FPC_DB_OVERHEAD);
        if (st < 0 || (uint32_t)st != rem - chunk) { rc = -5; break; }
        rem = (uint32_t)st;
    }
    if (rc == 0) (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_IS_TEMPLATE_NICE);
    (void)fpc_small_cmd(FPC_ROUTE_DB, FPC_DB_CLOSE);
    if (rc == 0) {
        g_fpc.db_loaded = TRUE;
        fpc_log_kv("WinShengFpc: multi-finger DB loaded bytes=", db_size, 0);
    }
    return rc;
}

static int db_export_locked(uint8_t **db_blob_out, uint32_t *db_size_out) {
    *db_blob_out = NULL;
    *db_size_out = 0;
    int rc = fpc_small_cmd(FPC_ROUTE_DB, FPC_DB_GET_SIZE);
    if (rc != 0) return rc;
    uint32_t total = 0;
    memcpy(&total, (uint8_t *)g_fpc.small_buf.va + 0x14U, 4U);
    if (!total || total > (8U * 1024U * 1024U)) return -27;

    uint8_t *out = (uint8_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, total, FPC_POOL_TAG);
    if (!out) return -12;

    rc = db_open(0U, total);
    uint32_t rem = total;
    while (rc == 0 && rem > 0) {
        uint32_t chunk = rem > FPC_DB_CHUNK_SIZE ? FPC_DB_CHUNK_SIZE : rem;
        memset(g_fpc.db_buf.va, 0, chunk + FPC_DB_OVERHEAD);
        uint32_t route = FPC_ROUTE_DB, op = FPC_DB_READ;
        memcpy((uint8_t *)g_fpc.db_buf.va + 0, &route, 4U);
        memcpy((uint8_t *)g_fpc.db_buf.va + 4, &op, 4U);
        memcpy((uint8_t *)g_fpc.db_buf.va + 0x14U, &chunk, 4U);
        int st = fpc_transfer_dma(&g_fpc.db_buf, FPC_DB_MEM_ID, chunk + FPC_DB_OVERHEAD);
        if (st < 0 || (uint32_t)st != rem - chunk) { rc = -5; break; }
        memcpy(out + (total - rem), (uint8_t *)g_fpc.db_buf.va + FPC_FIELD_BYTES_OFFSET, chunk);
        rem = (uint32_t)st;
    }
    (void)fpc_small_cmd(FPC_ROUTE_DB, FPC_DB_CLOSE);
    if (rc != 0) {
        ExFreePoolWithTag(out, FPC_POOL_TAG);
        return rc;
    }
    *db_blob_out = out;
    *db_size_out = total;
    return 0;
}

static void fpc_log_enrolled_count(const char *tag) {
    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_BIOMETRIC, FPC_BIO_ENUMERATE_IDS);
    uint32_t cap = 25U;
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, &cap, 4U);
    int rc = fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE);
    uint32_t cnt = 0;
    if (rc == 0) {
        memcpy(&cnt, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 4U);
    }
    fpc_log_kv(tag, rc, cnt);
}

static int32_t qtee_fpc_bio_init_locked(void) {
    if (!fpc_active()) return -112;
    if (g_fpc.bio_inited) return 0;
    int rc = fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_INIT);
    if (rc == 0) {
        fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_BIOMETRIC, FPC_BIO_SET_GID);
        uint32_t gid = 0;
        memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, &gid, 4U);
        (void)fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE);

        /* Factory HAL / libfprint exact order:
         * 1) Load persisted DB (primary, or fallback to .bak if corrupted, else LOAD_EMPTY_DB)
         * 2) SET_ACTIVE_GROUP
         * 3) LOAD_INSTANCE_DATA */
        BOOLEAN loaded = FALSE;
        uint8_t *disk_db = NULL;
        size_t disk_sz = 0;
        if (fpc_active() && NT_SUCCESS(ws_read_file_alloc(FPC_DB_FILE_PATH, FPC_POOL_TAG, &disk_db, &disk_sz)) &&
            disk_db && disk_sz > 0) {
            if (db_load_locked(disk_db, (uint32_t)disk_sz) == 0) {
                loaded = TRUE;
            }
            ExFreePoolWithTag(disk_db, FPC_POOL_TAG);
            disk_db = NULL;
        }
        if (!loaded && fpc_active() &&
            NT_SUCCESS(ws_read_file_alloc(FPC_DB_BAK_PATH, FPC_POOL_TAG, &disk_db, &disk_sz)) &&
            disk_db && disk_sz > 0) {
            if (db_load_locked(disk_db, (uint32_t)disk_sz) == 0) {
                loaded = TRUE;
                fpc_log("WinShengFpc: recovered DB from winsheng_fpc.db.bak!\r\n");
                (void)fpc_save_db_file(disk_db, (uint32_t)disk_sz);
            }
            ExFreePoolWithTag(disk_db, FPC_POOL_TAG);
            disk_db = NULL;
        }
        if (!fpc_active()) return -112;
        if (!loaded) {
            (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_LOAD_EMPTY_DB);
        }
        int ag_rc = fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_SET_ACTIVE_GROUP);
        int li_rc = fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_LOAD_INSTANCE_DATA);
        (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_GET_DATABASE_ID);
        fpc_log_kv("WinShengFpc: bio_init active_grp=", ag_rc, (uint64_t)(uint32_t)li_rc);
        if (!fpc_active()) return -112;
        g_fpc.bio_inited = TRUE;
        fpc_log_enrolled_count("WinShengFpc: bio_init enum_ids rc=");
    }
    return rc;
}

int32_t qtee_fpc_bio_init(void) {
    fpc_lock();
    if (!g_fpc.fpc_app) { fpc_unlock(); return -5; }
    int32_t rc = qtee_fpc_bio_init_locked();
    fpc_unlock();
    return rc;
}

int32_t qtee_fpc_begin_enroll(FPC_DEV_EXT *ext) {
    fpc_lock();
    if (!fpc_active() || !g_fpc.ready || g_fpc.enrolling || finish_discard_locked()) { fpc_unlock(); return -5; }
    if (!g_fpc.km_app) {
        if (qsee_lookup("keymaster64", &g_fpc.km_app) == 0 && g_fpc.km_app) {
            (void)km_init_and_hw_auth();
        }
    }
    if (!g_fpc.db_loaded) {
        (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_LOAD_EMPTY_DB);
        (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_SET_ACTIVE_GROUP);
    }
    /* Ensure full 3.3V NPM rail + freshly calibrated sensor AFE before enrollment */
    (void)fpc_enable_ldob9();
    ws_sleep_ms(3);
    (void)fpc_sensor_cmd(FPC_SENSOR_INIT, NULL);
    (void)fpc_sensor_cmd(FPC_SENSOR_DEEP_SLEEP, NULL);
    g_fpc.low_qual_streak = 0;
    int auth_rc = gk_authorize_enrollment();
    int rc = (auth_rc != 0) ? auth_rc : fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_BEGIN_ENROLL);
    if (rc != 0) {
        /* Retry once after clearing any stale enroll session */
        (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_END_ENROLL);
        auth_rc = gk_authorize_enrollment();
        rc = (auth_rc != 0) ? auth_rc : fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_BEGIN_ENROLL);
    }
    if (!rc) {
        g_fpc.enrolling = ext;
        fpc_set_enrolling(ext, TRUE);
    }
    fpc_unlock();
    return rc;
}

int32_t qtee_fpc_enroll_sample(uint32_t *remaining_out) {
    if (!remaining_out) return -5;
    fpc_lock();
    if (!fpc_active() || !g_fpc.ready) { fpc_unlock(); return -5; }
    if (!g_fpc.enrolling || g_fpc.ended_fid) { fpc_unlock(); return -5; }
    int rc = fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_ENROLL);
    if (rc >= 0) {
        memcpy(remaining_out, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 4U);
    }
    fpc_log_kv("WinShengFpc: enroll_tap rc=", rc, *remaining_out);
    fpc_unlock();
    return rc;
}

int32_t qtee_fpc_discard_enroll(void) {
    fpc_lock();
    if (g_fpc.enrolling) {
        g_fpc.deferred_end_enroll = !g_fpc.ended_fid;
        g_fpc.ended_fid = 0;
        fpc_set_enrolling(g_fpc.enrolling, FALSE);
        g_fpc.enrolling = NULL;
    }
    int rc = finish_discard_locked();
    fpc_unlock();
    return rc;
}

int32_t qtee_fpc_end_enroll_and_export(uint32_t *finger_id_out, uint8_t **db_blob_out, uint32_t *db_size_out) {
    if (!finger_id_out || !db_blob_out || !db_size_out) return -5;
    *finger_id_out = 0; *db_blob_out = NULL; *db_size_out = 0;
    fpc_lock();
    if (!fpc_active() || !g_fpc.ready) { fpc_unlock(); return -5; }
    if (!g_fpc.enrolling) { fpc_unlock(); return -5; }
    int rc = 0;
    if (!g_fpc.ended_fid) {
        rc = fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_END_ENROLL);
        if (rc != 0) { fpc_unlock(); return rc; }
        memcpy(&g_fpc.ended_fid, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 4U);
        if (!g_fpc.ended_fid) { fpc_unlock(); return -5; }
    }
    *finger_id_out = g_fpc.ended_fid;

    uint8_t *full_db = NULL;
    uint32_t full_sz = 0;
    rc = db_export_locked(&full_db, &full_sz);
    if (rc == 0 && full_db && full_sz) {
        uint8_t *tag = ExAllocatePool2(POOL_FLAG_NON_PAGED, FPC_DB_MARKER_SIZE, FPC_POOL_TAG);
        if (!tag) {
            rc = -12;
        } else if (!fpc_save_db_file(full_db, full_sz)) {
            ExFreePoolWithTag(tag, FPC_POOL_TAG);
            rc = -5;
        } else {
            g_fpc.db_loaded = TRUE;
            g_fpc.db_pruned = FALSE;
            fpc_log_enrolled_count("WinShengFpc: end_enroll enum_ids rc=");
            memset(tag, 0, FPC_DB_MARKER_SIZE);
            memcpy(tag, "WSFPCDB1", 8U);
            memcpy(tag + 8U, finger_id_out, 4U);
            memcpy(tag + 12U, &full_sz, 4U);
            *db_blob_out = tag;
            *db_size_out = FPC_DB_MARKER_SIZE;
            g_fpc.ended_fid = 0;
            fpc_set_enrolling(g_fpc.enrolling, FALSE);
            g_fpc.enrolling = NULL;
        }
        ExFreePoolWithTag(full_db, FPC_POOL_TAG);
    }
    fpc_unlock();
    return rc;
}

static void prune_ghost_templates_locked(const uint32_t *valid_fids, uint32_t valid_cnt) {
    if (!valid_fids || valid_cnt == 0) return;
    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_BIOMETRIC, FPC_BIO_ENUMERATE_IDS);
    uint32_t cap = 25U;
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, &cap, 4U);
    if (fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE) != 0) return;
    uint32_t cnt = 0;
    memcpy(&cnt, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 4U);
    if (cnt == 0 || cnt > 25U) return;
    uint32_t ta_ids[25];
    memcpy(ta_ids, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_BYTES_OFFSET, cnt * sizeof(uint32_t));

    uint32_t deleted = 0;
    for (uint32_t i = 0; i < cnt; ++i) {
        BOOLEAN keep = FALSE;
        for (uint32_t j = 0; j < valid_cnt; ++j) {
            if (ta_ids[i] == valid_fids[j]) { keep = TRUE; break; }
        }
        if (!keep) {
            fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_BIOMETRIC, FPC_BIO_DELETE_TEMPLATE);
            memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, &ta_ids[i], 4U);
            if (fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE) == 0) {
                deleted++;
            }
        }
    }
    if (deleted > 0) {
        uint8_t *upd = NULL;
        uint32_t upd_sz = 0;
        if (db_export_locked(&upd, &upd_sz) == 0 && upd && upd_sz) {
            (void)fpc_save_db_file(upd, upd_sz);
            ExFreePoolWithTag(upd, FPC_POOL_TAG);
        }
        fpc_log_kv("WinShengFpc: pruned ghost templates=", deleted, valid_cnt);
    }
    g_fpc.db_pruned = TRUE;
}

typedef struct _FPC_ID_STATS {
    uint32_t fid;
    uint32_t cov;
    uint32_t qual;
    uint32_t is_finger;
    uint32_t util;
    uint32_t rej;
    uint32_t score;
} FPC_ID_STATS;

static int identify_once_locked(FPC_ID_STATS *st) {
    memset(st, 0, sizeof(*st));

    /* Match libfprint run_one_identify(): set a fresh HW auth challenge before identify */
    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_HW_AUTH, FPC_AUTH_SET_CHALLENGE);
    uint64_t ch = (uint64_t)KeQueryPerformanceCounter(NULL).QuadPart | 1ULL;
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, &ch, 8U);
    (void)fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE);

    fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_BIOMETRIC, FPC_BIO_IDENTIFY);
    uint32_t disable_update = 0U; /* Enable native FPC1553 adaptive template learning */
    memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, &disable_update, 4U);
    int rc = fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, FPC_SMALL_SHARED_SIZE);
    if (rc == 0) {
        memcpy(&st->fid,       (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 4U);
        memcpy(&st->cov,       (uint8_t *)g_fpc.small_buf.va + 0x18U, 4U);
        memcpy(&st->qual,      (uint8_t *)g_fpc.small_buf.va + 0x1CU, 4U);
        memcpy(&st->is_finger, (uint8_t *)g_fpc.small_buf.va + 0x24U, 4U);
        memcpy(&st->util,      (uint8_t *)g_fpc.small_buf.va + 0x28U, 4U);
        memcpy(&st->rej,       (uint8_t *)g_fpc.small_buf.va + 0x2CU, 4U);
        memcpy(&st->score,     (uint8_t *)g_fpc.small_buf.va + 0x34U, 4U);
    }
    return rc;
}

static void save_db_locked_best_effort(const char *reason_log) {
    uint8_t *upd = NULL;
    uint32_t upd_sz = 0;
    if (db_export_locked(&upd, &upd_sz) == 0 && upd && upd_sz) {
        if (fpc_save_db_file(upd, upd_sz) && reason_log) {
            fpc_log_kv(reason_log, upd_sz, 0);
        }
        ExFreePoolWithTag(upd, FPC_POOL_TAG);
    }
}

int32_t qtee_fpc_identify_loaded(volatile uint8_t *tlmm_va,
                                 const uint8_t *fallback_db, uint32_t fallback_sz,
                                 const uint32_t *valid_fids, uint32_t valid_cnt,
                                 BOOLEAN allow_prune,
                                 uint32_t *matched_finger_id,
                                 uint32_t *reject_detail_out) {
    (void)tlmm_va;
    if (!matched_finger_id) return -5;
    *matched_finger_id = 0;
    if (reject_detail_out) *reject_detail_out = 0;
    fpc_lock();
    if (!fpc_active() || !g_fpc.ready) { fpc_unlock(); return -5; }

    if (finish_discard_locked()) { fpc_unlock(); return -5; }

    /* Fallback for legacy WBF records enrolled before winsheng_fpc.db existed */
    if (!g_fpc.db_loaded && fallback_db && fallback_sz > 64U) {
        if (db_load_locked(fallback_db, fallback_sz) == 0) {
            (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_SET_ACTIVE_GROUP);
            (void)fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_LOAD_INSTANCE_DATA);
        }
    }

    FPC_ID_STATS st;
    int rc = identify_once_locked(&st);
    if (rc == 4) {
        /* Match libfprint run_one_identify(): rc==4 signals internal DB update */
        save_db_locked_best_effort("WinShengFpc: id rc=4 DB saved bytes=");
    }

    if (rc == 0) {
        *matched_finger_id = st.fid;
        fpc_log_kv("WinShengFpc: id fid=", *matched_finger_id,
                   ((uint64_t)(st.rej & 0xFFU) << 40) | ((uint64_t)(st.cov & 0xFFU) << 32) |
                   ((uint64_t)(st.qual & 0xFFU) << 24) | (st.score & 0xFFFFFFU));
        if (*matched_finger_id != 0) {
            g_fpc.low_qual_streak = 0;
            /* Drain HW auth result just like libfprint run_one_identify() */
            fpc_pkt_init(g_fpc.small_buf.va, FPC_ROUTE_HW_AUTH, FPC_AUTH_GET_AUTH_RESULT);
            uint32_t hat_sz = GATEKEEPER_HAT_SIZE;
            memcpy((uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_2_OFFSET, &hat_sz, 4U);
            (void)fpc_transfer_dma(&g_fpc.small_buf, FPC_SMALL_MEM_ID, GATEKEEPER_HAT_SIZE + FPC_FIELD_BYTES_OFFSET);
        } else {
            if (reject_detail_out) {
                /* Report BAD_CAPTURE (retry hint without burning failed-attempt lockout) when TA
                 * explicitly flags low image quality (rej==2), smeared/fast touch (rej==6), or
                 * partial coverage (<85%). Genuine clear wrong-finger images (rej==1) stay UNKNOWN_ID. */
                if (st.cov < 85U) {
                    *reject_detail_out = 9U; /* WINBIO_FP_TOO_SHORT */
                } else if (st.rej == 6U) {
                    *reject_detail_out = 5U; /* WINBIO_FP_TOO_FAST */
                } else if (st.rej == 2U) {
                    *reject_detail_out = 7U; /* WINBIO_FP_POOR_QUALITY */
                }
            }
            if (st.qual < 0x1AU) {
                g_fpc.low_qual_streak++;
            } else if (st.qual >= 0x24U) {
                g_fpc.low_qual_streak = 0;
            }
        }
        /* TA state machine requires UPDATE_TEMPLATE whenever matched OR (util==1 || is_finger!=0),
         * otherwise the next FPC_BIO_IDENTIFY fails with rc=-249577372!
         * Persist adaptive template learning whenever TA reports changed!=0 on a match. */
        if (*matched_finger_id != 0 || st.util == 1U || st.is_finger != 0U) {
            if (fpc_small_cmd(FPC_ROUTE_BIOMETRIC, FPC_BIO_UPDATE_TEMPLATE) == 0 && *matched_finger_id != 0) {
                uint32_t changed = 0;
                memcpy(&changed, (uint8_t *)g_fpc.small_buf.va + FPC_FIELD_U32_OFFSET, 4U);
                if (changed != 0) {
                    save_db_locked_best_effort("WinShengFpc: adaptive DB updated bytes=");
                }
            }
        }
    } else {
        fpc_log_kv("WinShengFpc: id_err rc=", rc, 0);
        if (rc == -5) {
            __atomic_store_n(&g_fpc.resume_pending, 1, __ATOMIC_SEQ_CST);
        }
    }

    /* Auto-recalibrate ldob9 + sensor AFE if 3 consecutive captures had severely degraded contrast (qual < 0x1A) */
    if (g_fpc.low_qual_streak >= 3U) {
        (void)fpc_enable_ldob9();
        ws_sleep_ms(3);
        int irc = fpc_sensor_cmd(FPC_SENSOR_INIT, NULL);
        (void)fpc_sensor_cmd(FPC_SENSOR_DEEP_SLEEP, NULL);
        fpc_log_kv("WinShengFpc: auto-recalibrate sensor_init rc=", irc, g_fpc.low_qual_streak);
        g_fpc.low_qual_streak = 0;
    }

    /* Prune deleted ghost templates ONLY on full-gallery Identify (never on single-subject Verify!) */
    if (allow_prune && g_fpc.db_loaded && valid_fids && valid_cnt > 0 &&
        (!g_fpc.db_pruned || valid_cnt != g_fpc.last_valid_cnt)) {
        prune_ghost_templates_locked(valid_fids, valid_cnt);
        g_fpc.last_valid_cnt = valid_cnt;
    }
    fpc_unlock();
    return rc;
}

void qtee_fpc_free_blob(void *ptr) {
    if (ptr) ExFreePoolWithTag(ptr, FPC_POOL_TAG);
}
