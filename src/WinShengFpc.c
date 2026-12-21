/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WinShengFpc.c - Native Windows 11 ARM64 WDM WBDI Fingerprint Driver
 * for Xiaomi Pad 6S Pro 12.4 (sheng, SM8550, FPC1553).
 *
 * Exposes GUID_DEVINTERFACE_BIOMETRIC_READER for Windows Biometric Framework (WbioSrvc)
 * and handles both standard WBDI IOCTLs and vendor IOCTL_BFP_* commands from
 * WinShengFpcEngine.dll, backed by SM8550 QTEE ("fpcsheng" + "keymaster64").
 */
#include <string.h>
#include "win_nt_min.h"
#include "win_file_log.h"
#include "sm8550_mmio.h"
#include "sm8550_tlmm.h"
#include "WinShengFpc.h"
#include "QteeFpc.h"

#define FPC_VERSION "1.0.50.5"
#define IRP_MJ_CLEANUP 0x12U
#define SL_PENDING_RETURNED 0x01U
DLLIMPORT VOID NTAPI IoAcquireCancelSpinLock(PKIRQL);
DLLIMPORT VOID NTAPI IoReleaseCancelSpinLock(KIRQL);
DLLIMPORT NTSTATUS NTAPI IoCreateSystemThread(PVOID, PHANDLE, ULONG, POBJECT_ATTRIBUTES,
                                             HANDLE, PVOID, PKSTART_ROUTINE, PVOID);
_Static_assert(offsetof(IRP, CancelRoutine) == 0x68, "ARM64 IRP cancellation ABI");
#define FPC_DRV_POOL 0x44504657U /* 'WFPD' */

/* GUID_CONSOLE_DISPLAY_STATE = {6fe69556-704a-47a0-8f24-c28d936fda47} (0=all displays off / Modern Standby, 1=on, 2=dim) */
static const uint8_t kGuidConsoleDisplayState[16] = {
    0x56, 0x95, 0xE6, 0x6F, 0x4A, 0x70, 0xA0, 0x47,
    0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47
};

/* Additional ntoskrnl imports for WBDI device interface registration */
DLLIMPORT BOOLEAN NTAPI IoForwardIrpSynchronously(PDEVICE_OBJECT DeviceObject, PIRP Irp);
DLLIMPORT NTSTATUS NTAPI IoRegisterDeviceInterface(
    PDEVICE_OBJECT PhysicalDeviceObject,
    const WS_GUID *InterfaceClassGuid,
    PUNICODE_STRING ReferenceString,
    PUNICODE_STRING SymbolicLinkName);

DLLIMPORT NTSTATUS NTAPI IoSetDeviceInterfaceState(
    PUNICODE_STRING SymbolicLinkName,
    BOOLEAN Enable);

DLLIMPORT void NTAPI RtlFreeUnicodeString(PUNICODE_STRING UnicodeString);

DLLIMPORT NTSTATUS NTAPI ZwWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout);

/* Cumulative, so an interrupted log write loses no counts. */
typedef struct {
    ULONG off, armed, blocked, d3, sleep, stale;
    ULONG polls, high, bounce, held, cooldown, notified, arm_fail;
    ULONG rearm, cleared, rearm_fail, rearm_skip;
} FPC_WAKE_STATS;

struct _FPC_DEV_EXT {
    PDEVICE_OBJECT    fdo;
    PDEVICE_OBJECT    pdo;
    PDEVICE_OBJECT    lower_dev;
    UNICODE_STRING    iface_name;
    BOOLEAN           iface_registered;
    /* Serializes power/PnP state changes with each TLMM transaction. */
    KSPIN_LOCK        state_lock;
    BOOLEAN           started;
    volatile uint8_t *tlmm_va;
    volatile LONG     active_io;
    volatile LONG     removing;
    volatile LONG     capture_in_flight;
    volatile LONG     cancel_flag;
    KEVENT            session_gate, capture_exit;
    ULONG             generation;
    PVOID             capture_owner, enroll_owner;
    BOOLEAN           enroll_complete;
    BOOLEAN           in_sleep;
    BOOLEAN           in_d3;
    BOOLEAN           in_s0ix;
    PVOID             disp_reg;
    /* Wake-on-touch: low-power S0ix monitor thread + ShengKeys wake bridge */
    PVOID             wake_thread;
    KEVENT            wake_event;
    KEVENT            wake_exited;
    BOOLEAN           wake_stopping;
    BOOLEAN           wake_latched;
    ULONG             wake_epoch;
    /* A high sampled at OFF is distinct from a touch already notified. */
    ULONG             stale_epoch, stale_serial;
    int64_t           stale_start;
    UCHAR             stale_attempts;
    BOOLEAN           stale_rearmed, stale_low;
    ULONG             contact_epoch;
    ULONG             contact_serial;
    int64_t           contact_deadline;
    BOOLEAN           wake_transaction;
    BOOLEAN           forwarding_power;
    PIRP              deferred_power[2]; /* one SET_POWER per type */
    FPC_WAKE_STATS    wake_stats;
    PCALLBACK_OBJECT  wake_cb_obj;
    uint32_t          nonce_seq;
    BFP_CAPTURE_TOKEN last_token;
    BOOLEAN           has_capture;
    BOOLEAN           enroll_active;
    uint32_t          last_enroll_rem;
    int64_t           last_cap_tick;
};

/* Caller holds state_lock. Taking it on power-down drains the current
 * register access before the IRP can reach the bus. Never sleep under it. */
static BOOLEAN fpc_mmio_allowed(FPC_DEV_EXT *ext) {
    return ext->started && !ext->removing && !ext->in_d3 && !ext->in_sleep && ext->tlmm_va;
}

BOOLEAN fpc_capture_busy(FPC_DEV_EXT *ext) {
    return __atomic_load_n(&ext->capture_in_flight, __ATOMIC_ACQUIRE) != 0;
}

BOOLEAN fpc_read_irq(FPC_DEV_EXT *ext) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    BOOLEAN high = fpc_mmio_allowed(ext) && sm8550_gpio_read(ext->tlmm_va, SHENG_GPIO_FPC_IRQ);
    KeReleaseSpinLock(&ext->state_lock, irql);
    return high;
}

BOOLEAN fpc_set_reset(FPC_DEV_EXT *ext, BOOLEAN configure, BOOLEAN high) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    BOOLEAN allowed = fpc_mmio_allowed(ext) && !ext->in_s0ix;
    if (allowed) {
        if (configure) {
            sm8550_gpio_cfg(ext->tlmm_va, SHENG_GPIO_FPC_IRQ, 0U, 0U, TLMM_PULL_DOWN, FALSE);
            sm8550_gpio_cfg(ext->tlmm_va, SHENG_GPIO_FPC_RESET, 0U, 0U, TLMM_PULL_NONE, TRUE);
        }
        sm8550_gpio_write(ext->tlmm_va, SHENG_GPIO_FPC_RESET, high);
    }
    KeReleaseSpinLock(&ext->state_lock, irql);
    return allowed;
}

static BOOLEAN fpc_io_enter(FPC_DEV_EXT *ext, ULONG *generation) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    BOOLEAN allowed = (ext->started || !generation) && !ext->removing;
    if (generation) *generation = ext->generation;
    if (allowed) __atomic_add_fetch(&ext->active_io, 1, __ATOMIC_SEQ_CST);
    KeReleaseSpinLock(&ext->state_lock, irql);
    return allowed;
}

static void fpc_io_leave(FPC_DEV_EXT *ext) {
    __atomic_sub_fetch(&ext->active_io, 1, __ATOMIC_SEQ_CST);
}

/* QTEE owns the lifetime of an enrollment, including reconnect. */
void fpc_set_enrolling(FPC_DEV_EXT *ext, BOOLEAN active) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    __atomic_store_n(&ext->enroll_active, active, __ATOMIC_RELEASE);
    KeReleaseSpinLock(&ext->state_lock, irql);
}

static BOOLEAN enrolling(FPC_DEV_EXT *ext) {
    return __atomic_load_n(&ext->enroll_active, __ATOMIC_ACQUIRE);
}

/* Caller holds state_lock. Do not arm a newly created thread until we
 * have a joinable reference, even if the display was already off at START. */
static BOOLEAN fpc_wake_monitor_allowed(FPC_DEV_EXT *ext) {
    return !ext->wake_stopping && ext->wake_thread && ext->wake_cb_obj &&
           ext->in_s0ix && fpc_mmio_allowed(ext);
}

/* No file I/O or blocking waits in the power setting callback. */
static NTSTATUS fpc_disp_callback(const void *SettingGuid, PVOID Value, ULONG ValueLength, PVOID Context) {
    (void)SettingGuid;
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)Context;
    if (!ext || !Value || ValueLength < sizeof(ULONG)) return STATUS_SUCCESS;
    BOOLEAN off = *(const ULONG *)Value == 0U;
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    if (ext->in_s0ix != off) {
        ++ext->wake_epoch;
        /* Publish recovery before releasing parked captures. */
        if (!off) qtee_fpc_notify_display_resume();
        qtee_fpc_set_s0ix(off);
        qtee_fpc_set_display_off(off);
        ext->in_s0ix = off;
        ext->stale_start = 0;
        ext->stale_attempts = 0;
        ext->stale_rearmed = ext->stale_low = FALSE;
        if (off) {
            ext->contact_deadline = 0;
            ++ext->wake_stats.off;
            if (qtee_fpc_wake_armed()) ++ext->wake_stats.armed;
            if (ext->in_d3) ++ext->wake_stats.d3;
            if (ext->in_sleep) ++ext->wake_stats.sleep;
            if (!fpc_wake_monitor_allowed(ext)) {
                ++ext->wake_stats.blocked;
            } else {
                /* A pre-existing IRQ (e.g. the power-button press or a
                 * finger-lost IRQ) must not turn the display straight back on.
                 * A real low here also releases a latch from the prior sleep. */
                ext->wake_latched = sm8550_gpio_read(ext->tlmm_va, SHENG_GPIO_FPC_IRQ);
                if (ext->wake_latched) {
                    ++ext->wake_stats.stale;
                    if (qtee_fpc_wake_armed() && !ext->enroll_active) {
                        LARGE_INTEGER freq = { .QuadPart = 0 };
                        ext->stale_epoch = ext->wake_epoch;
                        ext->stale_serial = qtee_fpc_arm_serial();
                        ext->stale_start = KeQueryPerformanceCounter(&freq).QuadPart;
                    }
                }
            }
        }
        KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
    }
    KeReleaseSpinLock(&ext->state_lock, irql);
    return STATUS_SUCCESS;
}

static void copy_ascii_to_utf16(uint16_t *dst, size_t max_chars, const char *src) {
    size_t i = 0;
    while (src[i] && i + 1 < max_chars) {
        dst[i] = (uint16_t)(uint8_t)src[i];
        ++i;
    }
    dst[i] = 0;
}

/* Only the immediately following OFF -> ON transition may continue a
 * debounced contact. Any power, PnP or sensor mode change invalidates it.
 * The hint carries no sample or match result. Caller holds state_lock. */
static ULONG fpc_contact_locked(FPC_DEV_EXT *ext) {
    if (!ext->contact_deadline || ext->contact_epoch + 1U != ext->wake_epoch ||
        ext->in_s0ix || !fpc_mmio_allowed(ext) || ext->enroll_active ||
        !qtee_fpc_wake_armed() || qtee_fpc_arm_serial() != ext->contact_serial)
        return 0;
    LARGE_INTEGER freq = { .QuadPart = 0 };
    int64_t left = ext->contact_deadline - KeQueryPerformanceCounter(&freq).QuadPart;
    if (left <= 0 || freq.QuadPart <= 0 || !sm8550_gpio_read(ext->tlmm_va, SHENG_GPIO_FPC_IRQ))
        return 0;
    /* A zero timeout means an indefinite wait to the monitor. Round up. */
    return (ULONG)((left * 1000LL + freq.QuadPart - 1) / freq.QuadPart);
}

ULONG fpc_wake_contact_remaining_ms(FPC_DEV_EXT *ext) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    ULONG remaining = fpc_contact_locked(ext);
    KeReleaseSpinLock(&ext->state_lock, irql);
    return remaining;
}

BOOLEAN fpc_begin_wake_capture(FPC_DEV_EXT *ext, ULONG *epoch) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    BOOLEAN take = !ext->wake_transaction && fpc_contact_locked(ext);
    if (take) {
        ext->wake_transaction = TRUE;
        *epoch = ext->wake_epoch;
    }
    KeReleaseSpinLock(&ext->state_lock, irql);
    return take;
}

BOOLEAN fpc_wake_capture_current(FPC_DEV_EXT *ext, ULONG epoch, BOOLEAN require_contact) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    BOOLEAN valid = ext->wake_transaction && epoch == ext->wake_epoch &&
                    !ext->in_s0ix && fpc_mmio_allowed(ext) &&
                    (!require_contact || fpc_contact_locked(ext));
    KeReleaseSpinLock(&ext->state_lock, irql);
    return valid;
}

/* Normally GPIO-only. A latched detector at OFF can hide every future
 * touch. Refresh that detector only during the initial D0/S0 interval. */
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102L)
#define FPC_WAKE_POLL_MS       50U
#define FPC_WAKE_DEBOUNCE_MS   10U
#define FPC_WAKE_COOLDOWN_MS 3000U
#define FPC_WAKE_RETRIES        3U
#define FPC_STALE_FIRST_MS     400U
#define FPC_STALE_RETRY_MS    1200U
#define FPC_STALE_LIMIT_MS    2000U

/* Caller holds state_lock. Never refresh an IRQ from a notified touch,
 * an enrollment, another arm, or a previous D0/S0 interval. */
static BOOLEAN fpc_stale_locked(FPC_DEV_EXT *ext, ULONG epoch, ULONG serial) {
    return ext->stale_start && ext->stale_epoch == epoch && ext->wake_epoch == epoch &&
           ext->wake_latched && !ext->contact_deadline && !ext->enroll_active &&
           fpc_wake_monitor_allowed(ext) && qtee_fpc_wake_armed() &&
           ext->stale_serial == serial && qtee_fpc_arm_serial() == serial;
}

static BOOLEAN fpc_stale_due_locked(FPC_DEV_EXT *ext, ULONG ms) {
    LARGE_INTEGER freq = { .QuadPart = 0 };
    int64_t ticks = KeQueryPerformanceCounter(&freq).QuadPart - ext->stale_start;
    return freq.QuadPart > 0 && ticks >= freq.QuadPart * ms / 1000LL &&
           ticks <= freq.QuadPart * FPC_STALE_LIMIT_MS / 1000LL;
}

/* Recheck after obtaining the QTEE lock. Power-down closes the gate
 * immediately and forwards the IRP once the admitted command finishes. */
BOOLEAN fpc_stale_rearm_current(FPC_DEV_EXT *ext, ULONG epoch, ULONG serial) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    BOOLEAN valid = ext->wake_transaction && fpc_stale_locked(ext, epoch, serial) &&
                    fpc_stale_due_locked(ext, FPC_STALE_FIRST_MS) &&
                    sm8550_gpio_read(ext->tlmm_va, SHENG_GPIO_FPC_IRQ);
    KeReleaseSpinLock(&ext->state_lock, irql);
    return valid;
}

static void fpc_log_wake_stats(const FPC_WAKE_STATS *stats) {
    char line[448];
    size_t pos = 0;
    ws_append_str(line, sizeof(line), &pos, "WinShengFpc v" FPC_VERSION " DISP_ON wake totals");
#define WAKE_COUNT(field) do { \
    ws_append_str(line, sizeof(line), &pos, " " #field "="); \
    ws_append_u64(line, sizeof(line), &pos, stats->field, 0); \
} while (0)
    WAKE_COUNT(off);
    WAKE_COUNT(armed);
    WAKE_COUNT(blocked);
    WAKE_COUNT(d3);
    WAKE_COUNT(sleep);
    WAKE_COUNT(stale);
    WAKE_COUNT(polls);
    WAKE_COUNT(high);
    WAKE_COUNT(bounce);
    WAKE_COUNT(held);
    WAKE_COUNT(cooldown);
    WAKE_COUNT(notified);
    WAKE_COUNT(arm_fail);
    WAKE_COUNT(rearm);
    WAKE_COUNT(cleared);
    WAKE_COUNT(rearm_fail);
    WAKE_COUNT(rearm_skip);
#undef WAKE_COUNT
    ws_append_str(line, sizeof(line), &pos, "\r\n");
    qtee_fpc_log(line);
}

static VOID fpc_wake_monitor_thread(PVOID Context) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)Context;
    BOOLEAN confirming = FALSE;
    BOOLEAN reported_arm = FALSE;
    ULONG logged = 0, retries = 0;
    ULONG confirming_serial = 0;
    int64_t last_wake_qpc = 0;
    LARGE_INTEGER freq = { .QuadPart = 0 };
    (void)KeQueryPerformanceCounter(&freq);
    int64_t cooldown_ticks = freq.QuadPart * FPC_WAKE_COOLDOWN_MS / 1000LL;

    for (;;) {
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        /* An in-flight capture may still be completing DOWN_SETUP. With
         * no owner and no arm, sleep until the next power/PnP event. */
        BOOLEAN monitoring = fpc_wake_monitor_allowed(ext) &&
                             (fpc_capture_busy(ext) || qtee_fpc_wake_armed());
        BOOLEAN stopping = ext->wake_stopping;
        BOOLEAN awake = !stopping && ext->wake_thread && !ext->in_s0ix && fpc_mmio_allowed(ext);
        ULONG epoch = ext->wake_epoch;
        BOOLEAN held = ext->wake_latched;
        FPC_WAKE_STATS stats;
        BOOLEAN flush = awake && logged != ext->wake_stats.off;
        if (flush) stats = ext->wake_stats;
        KeReleaseSpinLock(&ext->state_lock, irql);
        if (stopping) break;

        ULONG delay = 0;
        if (monitoring) {
            delay = confirming ? FPC_WAKE_DEBOUNCE_MS : FPC_WAKE_POLL_MS;
            if (held || !qtee_fpc_wake_armed()) delay = 100U;
        } else {
            confirming = FALSE;
            if (flush) {
                fpc_log_wake_stats(&stats);
                logged = stats.off;
            }
            /* Bounded retries for early boot / transient TA or rail failure.
             * All waits (including retry) are interrupted by power or PnP. */
            if (awake && !fpc_capture_busy(ext)) {
                if (!qtee_fpc_prepare_wake(ext, &delay)) {
                    irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
                    ++ext->wake_stats.arm_fail;
                    KeReleaseSpinLock(&ext->state_lock, irql);
                    if (retries < FPC_WAKE_RETRIES) delay = 1000U << retries++;
                } else if (!reported_arm && qtee_fpc_wake_armed()) {
                    qtee_fpc_log("WinShengFpc v" FPC_VERSION " finger-down detection armed\r\n");
                    reported_arm = TRUE;
                }
            }
        }

        LARGE_INTEGER timeout = { .QuadPart = -10000LL * delay };
        NTSTATUS wait = KeWaitForSingleObject(&ext->wake_event, Executive, KernelMode,
                                              FALSE, delay ? &timeout : NULL);
        irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        if (!monitoring || !fpc_wake_monitor_allowed(ext) ||
            epoch != ext->wake_epoch || wait != STATUS_TIMEOUT) {
            KeReleaseSpinLock(&ext->state_lock, irql);
            if (wait != STATUS_TIMEOUT) retries = 0;
            confirming = FALSE;
            continue;
        }
        ULONG serial = qtee_fpc_arm_serial();
        BOOLEAN high = sm8550_gpio_read(ext->tlmm_va, SHENG_GPIO_FPC_IRQ);
        ++ext->wake_stats.polls;
        if (high) {
            ++ext->wake_stats.high;
            ext->stale_low = FALSE;
            if (ext->wake_latched) ++ext->wake_stats.held;
            if (!ext->wake_transaction && !ext->forwarding_power && ext->stale_attempts < 2 &&
                fpc_stale_locked(ext, epoch, serial) &&
                fpc_stale_due_locked(ext, ext->stale_attempts ? FPC_STALE_RETRY_MS : FPC_STALE_FIRST_MS)) {
                ++ext->stale_attempts;
                ext->wake_transaction = TRUE;
                KeReleaseSpinLock(&ext->state_lock, irql);
                int rc = qtee_fpc_rearm_stale(ext, epoch, serial);
                irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
                if (!rc) {
                    ++ext->wake_stats.rearm;
                    if (ext->wake_epoch == epoch) {
                        ext->stale_serial = serial + 1U;
                        ext->stale_rearmed = TRUE;
                    }
                } else if (rc == -16 || rc == -112) {
                    ++ext->wake_stats.rearm_skip;
                } else {
                    ++ext->wake_stats.rearm_fail;
                    ext->stale_attempts = 2;
                }
                KeReleaseSpinLock(&ext->state_lock, irql);
                (void)fpc_end_wake_transaction(ext, epoch);
                confirming = FALSE;
                continue;
            }
        } else {
            /* Ignore a momentary IRQ drop caused by DOWN_SETUP itself.
             * No timeout, successful command or held high can emit a wake. */
            if (ext->stale_rearmed && !ext->stale_low) {
                ext->stale_low = TRUE;
            } else {
                if (ext->stale_rearmed) ++ext->wake_stats.cleared;
                ext->stale_start = 0;
                ext->stale_rearmed = ext->wake_latched = FALSE;
            }
            ext->contact_deadline = 0;
            if (confirming) ++ext->wake_stats.bounce;
        }
        BOOLEAN candidate = high && !ext->wake_latched && qtee_fpc_wake_armed() &&
                            serial == qtee_fpc_arm_serial();
        KeReleaseSpinLock(&ext->state_lock, irql);
        if (!candidate || !confirming || confirming_serial != serial) {
            confirming_serial = serial;
            confirming = candidate;
            continue;
        }
        confirming = FALSE;
        LARGE_INTEGER now = KeQueryPerformanceCounter(NULL);

        /* Revalidate after debounce, even if OFF/ON/OFF coalesced. REMOVE
         * holds the callback reference until this thread has exited. */
        irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        BOOLEAN notify = fpc_wake_monitor_allowed(ext) && epoch == ext->wake_epoch &&
                         qtee_fpc_wake_armed() && serial == qtee_fpc_arm_serial() && !ext->wake_latched;
        if (notify && last_wake_qpc && now.QuadPart - last_wake_qpc < cooldown_ticks) {
            ++ext->wake_stats.cooldown;
            notify = FALSE;
        }
        if (notify) {
            ext->wake_latched = TRUE;
            ++ext->wake_stats.notified;
            /* Publish before notifying ShengKeys. The display callback may
             * run synchronously, before ExNotifyCallback returns. */
            ext->contact_epoch = epoch;
            ext->contact_serial = serial;
            ext->contact_deadline = freq.QuadPart > 0 ?
                now.QuadPart + freq.QuadPart * FPC_WAKE_CONTACT_MS / 1000LL : 0;
        }
        KeReleaseSpinLock(&ext->state_lock, irql);
        if (!notify) continue;
        ExNotifyCallback(ext->wake_cb_obj, (PVOID)(ULONG_PTR)WINSHENG_FPC_WAKE_ARG_TOUCH, NULL);
        last_wake_qpc = now.QuadPart;
    }
    KeSetEvent(&ext->wake_exited, IO_NO_INCREMENT, FALSE);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void fpc_start_wake_monitor(FPC_DEV_EXT *ext) {
    if (ext->wake_thread || !ext->wake_cb_obj || !ext->disp_reg) return;
    KeInitializeEvent(&ext->wake_exited, NotificationEvent, FALSE);
    ext->wake_stopping = FALSE;
    HANDLE th = NULL;
    NTSTATUS st = PsCreateSystemThread(&th, SYNCHRONIZE, NULL, NULL, NULL,
                                       fpc_wake_monitor_thread, ext);
    if (!NT_SUCCESS(st)) {
        qtee_fpc_log_kv("WinShengFpc: wake thread creation failed st=", st, 0);
        return;
    }

    PVOID thread = NULL;
    st = ObReferenceObjectByHandle(th, SYNCHRONIZE, NULL, KernelMode, &thread, NULL);
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    if (NT_SUCCESS(st)) {
        ext->wake_thread = thread;
    } else {
        ext->wake_stopping = TRUE;
    }
    KeReleaseSpinLock(&ext->state_lock, irql);
    if (!NT_SUCCESS(st)) {
        KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
        (void)KeWaitForSingleObject(&ext->wake_exited, Executive, KernelMode, FALSE, NULL);
        /* The event marks the last extension access. Join on the still-open
         * kernel handle as well so driver code cannot unload during exit. */
        (void)ZwWaitForSingleObject(th, FALSE, NULL);
        qtee_fpc_log_kv("WinShengFpc: wake thread reference failed st=", st, 0);
    }
    ZwClose(th);
}

static NTSTATUS complete_irp(PIRP irp, NTSTATUS status, ULONG_PTR info) {
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static void session_enter(FPC_DEV_EXT *ext) {
    KeWaitForSingleObject(&ext->session_gate, Executive, KernelMode, FALSE, NULL);
}

static void session_leave(FPC_DEV_EXT *ext) {
    KeSetEvent(&ext->session_gate, IO_NO_INCREMENT, FALSE);
}

/* session_gate serializes admission and enrollment IOCTLs. The worker
 * never takes it, so RESET/CLEANUP can hold it throughout cancellation. */
static void cancel_capture(FPC_DEV_EXT *ext) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    ++ext->generation; /* odd until the old worker has drained */
    __atomic_store_n(&ext->cancel_flag, 1, __ATOMIC_RELEASE);
    KeReleaseSpinLock(&ext->state_lock, irql);
    qtee_fpc_wake_waiters();
    while (fpc_capture_busy(ext))
        KeWaitForSingleObject(&ext->capture_exit, Executive, KernelMode, FALSE, NULL);
    irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    ++ext->generation;
    KeReleaseSpinLock(&ext->state_lock, irql);
    ext->capture_owner = NULL;
    ext->has_capture = FALSE;
    memset(&ext->last_token, 0, sizeof(ext->last_token));
}

static int discard_enrollment(FPC_DEV_EXT *ext) {
    int rc = qtee_fpc_discard_enroll(); /* failed END remains queued in QTEE */
    ext->enroll_owner = NULL;
    ext->enroll_complete = ext->has_capture = FALSE;
    ext->last_enroll_rem = 0;
    qtee_fpc_log_kv("WinShengFpc: DISCARD_ENROLL rc=", rc, rc != 0);
    return rc;
}

static NTSTATUS dispatch_create_close(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)dev->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    if (sp->MajorFunction == IRP_MJ_CREATE &&
        __atomic_load_n(&ext->removing, __ATOMIC_ACQUIRE) != 0) {
        return complete_irp(irp, STATUS_NO_SUCH_DEVICE, 0);
    }
    if (sp->MajorFunction != IRP_MJ_CREATE && fpc_io_enter(ext, NULL)) {
        session_enter(ext);
        BOOLEAN cap = ext->capture_owner && ext->capture_owner == sp->FileObject;
        BOOLEAN enroll = ext->enroll_owner && ext->enroll_owner == sp->FileObject;
        if (cap || enroll) cancel_capture(ext);
        if (enroll) {
            discard_enrollment(ext);
            KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
        }
        session_leave(ext);
        qtee_fpc_log_kv(sp->MajorFunction == IRP_MJ_CLEANUP ?
                        "WinShengFpc: CLEANUP capture=" : "WinShengFpc: CLOSE capture=", cap, enroll);
        fpc_io_leave(ext);
    }
    return complete_irp(irp, STATUS_SUCCESS, 0);
}

/* The ordinary capture path accepts a missing purpose for compatibility.
 * A wake capture must have an explicit verification or identification request. */
static BOOLEAN fpc_wake_request(const WS_WINBIO_CAPTURE_PARAMETERS *p, ULONG size) {
    return p && size >= sizeof(*p) && p->PayloadSize >= sizeof(*p) && p->PayloadSize <= size &&
           (p->Purpose == WINBIO_PURPOSE_VERIFY || p->Purpose == WINBIO_PURPOSE_IDENTIFY);
}

/* The cancel callback only signals. One worker owns the IRP until
 * detaching the callback under the cancel spin lock, then completes it. */
static VOID cancel_irp(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = dev->DeviceExtension;
    __atomic_store_n(&ext->cancel_flag, 1, __ATOMIC_RELEASE);
    qtee_fpc_wake_waiters();
    IoReleaseCancelSpinLock(irp->CancelIrql);
}

static VOID capture_worker(PVOID context) {
    PIRP irp = context;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    FPC_DEV_EXT *ext = sp->DeviceObject->DeviceExtension;
    ULONG in_len = sp->Parameters.DeviceIoControl.InputBufferLength;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;
    ULONG needed = offsetof(WS_WINBIO_CAPTURE_DATA, CaptureDataBytes) + sizeof(BFP_CAPTURE_BIR);
    uint8_t purpose = WINBIO_PURPOSE_IDENTIFY;
    uint8_t flags = WINBIO_DATA_FLAG_RAW;
    if (in_len >= sizeof(WS_WINBIO_CAPTURE_PARAMETERS) && buf) {
        WS_WINBIO_CAPTURE_PARAMETERS *cp = (WS_WINBIO_CAPTURE_PARAMETERS *)buf;
        purpose = cp->Purpose;
        flags = cp->Flags;
    }
    uint32_t detail = 0;

    BOOLEAN is_enroll = enrolling(ext) || (purpose & (WINBIO_PURPOSE_ENROLL |
        WINBIO_PURPOSE_ENROLL_FOR_VERIFICATION | WINBIO_PURPOSE_ENROLL_FOR_IDENTIFICATION));
    BOOLEAN allow_wake = !is_enroll && fpc_wake_request(buf, in_len);

    int32_t rc = qtee_fpc_capture_finger(ext, &ext->cancel_flag,
                                         (volatile const BOOLEAN *)&irp->Cancel,
                                         allow_wake, is_enroll, 30000U, &detail);
    if (rc != -7) {
        ext->last_cap_tick = KeQueryPerformanceCounter(NULL).QuadPart;
    }
    if (rc != 0 && rc != -7) {
        ws_sleep_ms(30);
    }

    KIRQL cancel_irql;
    IoAcquireCancelSpinLock(&cancel_irql);
    __atomic_exchange_n(&irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST);
    BOOLEAN cancelled = irp->Cancel;
    IoReleaseCancelSpinLock(cancel_irql);
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    if (cancelled || __atomic_load_n(&ext->cancel_flag, __ATOMIC_ACQUIRE)) rc = -7;
    WS_WINBIO_CAPTURE_DATA *out = (WS_WINBIO_CAPTURE_DATA *)buf;
    memset(out, 0, needed);
    out->PayloadSize = needed;
    if (rc == 0) {
        out->WinBioHresult = WS_S_OK;
        out->SensorStatus = WINBIO_SENSOR_ACCEPT;
        out->CaptureDataSize = (uint32_t)sizeof(BFP_CAPTURE_BIR);
        BFP_CAPTURE_BIR *cbir = (BFP_CAPTURE_BIR *)out->CaptureDataBytes;
        cbir->Bir.HeaderBlock.Offset = (uint32_t)offsetof(BFP_CAPTURE_BIR, Header);
        cbir->Bir.HeaderBlock.Size = (uint32_t)sizeof(WS_WINBIO_BIR_HEADER);
        cbir->Bir.StandardDataBlock.Offset = (uint32_t)offsetof(BFP_CAPTURE_BIR, Token);
        cbir->Bir.StandardDataBlock.Size = (uint32_t)sizeof(BFP_CAPTURE_TOKEN);
        cbir->Header.ValidFields = WINBIO_BIR_FIELD_BIOMETRIC_TYPE | WINBIO_BIR_FIELD_BIOMETRIC_SUBTYPE |
            WINBIO_BIR_FIELD_CBEFF_HEADER_VERSION | WINBIO_BIR_FIELD_PATRON_HEADER_VERSION |
            WINBIO_BIR_FIELD_BIOMETRIC_PURPOSE | WINBIO_BIR_FIELD_QUALITY;
        cbir->Header.HeaderVersion = 0x11;
        cbir->Header.PatronHeaderVersion = 0x11;
        cbir->Header.DataFlags = flags;
        cbir->Header.Type = WINBIO_TYPE_FINGERPRINT;
        cbir->Header.Subtype = WINBIO_SUBTYPE_NO_INFORMATION;
        cbir->Header.Purpose = purpose;
        cbir->Header.DataQuality = 100;
        cbir->Header.BiometricDataFormat.Owner = 0;
        cbir->Header.BiometricDataFormat.Type = 0;

        ext->nonce_seq++;
        cbir->Token.PayloadSize = (uint32_t)sizeof(BFP_CAPTURE_TOKEN);
        cbir->Token.Purpose = purpose;
        cbir->Token.Nonce = kBfpCaptureFormat;
        cbir->Token.Nonce.Data1 ^= ext->nonce_seq;
        cbir->Token.Nonce.Data2 ^= (uint16_t)(ext->last_cap_tick & 0xFFFFLL);
        ext->last_token = cbir->Token;
        ext->has_capture = TRUE;
    } else if (rc == -7) {
        out->WinBioHresult = WS_WINBIO_E_CANCELED;
        out->SensorStatus = WINBIO_SENSOR_READY;
    } else {
        out->WinBioHresult = WS_WINBIO_E_BAD_CAPTURE;
        out->SensorStatus = WINBIO_SENSOR_REJECT;
        out->RejectDetail = WINBIO_FP_POOR_QUALITY;
    }
    __atomic_store_n(&ext->capture_in_flight, 0, __ATOMIC_RELEASE);
    KeSetEvent(&ext->capture_exit, IO_NO_INCREMENT, FALSE);
    if (!ext->in_s0ix) KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&ext->state_lock, irql);
    complete_irp(irp, cancelled ? STATUS_CANCELLED : STATUS_SUCCESS, cancelled ? 0 : needed);
    qtee_fpc_log_kv("WinShengFpc: CAPTURE rc=", rc, purpose);
    fpc_io_leave(ext);
}

/* Release session_gate before completing an IRP (completion can reenter). */
static NTSTATUS ioctl_result(PIRP irp, NTSTATUS status, ULONG_PTR bytes) {
    irp->IoStatus.Information = bytes;
    return status;
}

static NTSTATUS start_capture(FPC_DEV_EXT *ext, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    if (!ext->started || ext->removing) {
        KeReleaseSpinLock(&ext->state_lock, irql);
        return ioctl_result(irp, STATUS_NO_SUCH_DEVICE, 0);
    }
    ext->capture_owner = sp->FileObject;
    ext->has_capture = FALSE;
    __atomic_store_n(&ext->cancel_flag, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ext->capture_in_flight, 1, __ATOMIC_RELEASE);
    KeReleaseSpinLock(&ext->state_lock, irql);

    IoAcquireCancelSpinLock(&irql);
    if (irp->Cancel) {
        IoReleaseCancelSpinLock(irql);
        __atomic_store_n(&ext->capture_in_flight, 0, __ATOMIC_RELEASE);
        return ioctl_result(irp, STATUS_CANCELLED, 0);
    }
    /* IoSetCancelRoutine in the freestanding WDM ABI. */
    __atomic_exchange_n(&irp->CancelRoutine, (PVOID)cancel_irp, __ATOMIC_SEQ_CST);
    sp->Control |= SL_PENDING_RETURNED;
    IoReleaseCancelSpinLock(irql);

    HANDLE thread;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    __atomic_add_fetch(&ext->active_io, 1, __ATOMIC_SEQ_CST);
    NTSTATUS st = IoCreateSystemThread(ext->fdo, &thread, SYNCHRONIZE, &oa, NULL, NULL, capture_worker, irp);
    if (NT_SUCCESS(st)) {
        ZwClose(thread);
    } else {
        IoAcquireCancelSpinLock(&irql);
        __atomic_exchange_n(&irp->CancelRoutine, NULL, __ATOMIC_SEQ_CST);
        IoReleaseCancelSpinLock(irql);
        __atomic_store_n(&ext->capture_in_flight, 0, __ATOMIC_RELEASE);
        fpc_io_leave(ext);
        return ioctl_result(irp, st, 0);
    }
    return STATUS_PENDING;
}

static NTSTATUS dispatch_ioctl_inner(FPC_DEV_EXT *ext, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;

    switch (code) {
    case IOCTL_BIOMETRIC_GET_ATTRIBUTES: {
        if (out_len < sizeof(uint32_t)) return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t needed = (uint32_t)sizeof(WS_WINBIO_SENSOR_ATTRIBUTES);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return ioctl_result(irp, STATUS_SUCCESS, sizeof(needed));
        }
        WS_WINBIO_SENSOR_ATTRIBUTES *a = (WS_WINBIO_SENSOR_ATTRIBUTES *)buf;
        memset(a, 0, sizeof(*a));
        a->PayloadSize = needed;
        a->WinBioHresult = WS_S_OK;
        a->WinBioVersion.MajorVersion = 1;
        a->WinBioVersion.MinorVersion = 0;
        a->SensorType = WINBIO_TYPE_FINGERPRINT;
        a->SensorSubType = 2; /* WINBIO_FP_SENSOR_SUBTYPE_TOUCH */
        a->Capabilities = WINBIO_CAPABILITY_SENSOR | WINBIO_CAPABILITY_PROCESSING;
        copy_ascii_to_utf16(a->ManufacturerName, WINBIO_MAX_STRING_LEN, "Xiaomi / FPC");
        copy_ascii_to_utf16(a->ModelName, WINBIO_MAX_STRING_LEN, "FPC1553 (sheng SM8550)");
        copy_ascii_to_utf16(a->SerialNumber, WINBIO_MAX_STRING_LEN, "SHENG-FPC1553-001");
        a->FirmwareVersion.MajorVersion = 1;
        a->FirmwareVersion.MinorVersion = 0;
        a->SupportedFormatEntries = 1;
        a->SupportedFormat[0].Owner = 0; /* WINBIO_NO_FORMAT_OWNER_AVAILABLE */
        a->SupportedFormat[0].Type = 0;  /* WINBIO_NO_FORMAT_TYPE_AVAILABLE */
        return ioctl_result(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BIOMETRIC_RESET: {
        if (out_len < sizeof(uint32_t)) return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        WS_WINBIO_BLANK_PAYLOAD *reply = buf;
        reply->PayloadSize = sizeof(*reply);
        if (out_len < sizeof(*reply)) return ioctl_result(irp, STATUS_SUCCESS, sizeof(uint32_t));
        cancel_capture(ext);
        int rc = discard_enrollment(ext);
        BOOLEAN ready = qtee_fpc_ensure_ready(ext);
        reply->WinBioHresult = !rc && ready ? WS_S_OK : WS_WINBIO_E_DEVICE_FAILURE;
        qtee_fpc_log_kv("WinShengFpc: RESET discard=", rc, ready);
        return ioctl_result(irp, STATUS_SUCCESS, sizeof(*reply));
    }

    case IOCTL_BIOMETRIC_CALIBRATE: {
        if (out_len < sizeof(uint32_t)) return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t needed = (uint32_t)sizeof(WS_WINBIO_CALIBRATION_INFO);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return ioctl_result(irp, STATUS_SUCCESS, sizeof(needed));
        }
        WS_WINBIO_CALIBRATION_INFO *c = (WS_WINBIO_CALIBRATION_INFO *)buf;
        memset(c, 0, sizeof(*c));
        c->PayloadSize = needed;
        c->WinBioHresult = WS_S_OK;
        return ioctl_result(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BIOMETRIC_GET_SENSOR_STATUS: {
        if (out_len < sizeof(uint32_t)) return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t needed = (uint32_t)sizeof(WS_WINBIO_DIAGNOSTICS);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return ioctl_result(irp, STATUS_SUCCESS, sizeof(needed));
        }
        BOOLEAN ok = qtee_fpc_ensure_ready(ext);
        WS_WINBIO_DIAGNOSTICS *d = (WS_WINBIO_DIAGNOSTICS *)buf;
        memset(d, 0, sizeof(*d));
        d->PayloadSize = needed;
        d->WinBioHresult = WS_S_OK;
        d->SensorStatus = ok ? WINBIO_SENSOR_READY : WINBIO_SENSOR_FAILURE;
        return ioctl_result(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BIOMETRIC_CAPTURE_DATA: {
        uint32_t needed = (uint32_t)(offsetof(WS_WINBIO_CAPTURE_DATA, CaptureDataBytes) + sizeof(BFP_CAPTURE_BIR));
        if (out_len < sizeof(uint32_t)) return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return ioctl_result(irp, STATUS_SUCCESS, sizeof(needed));
        }
        if (fpc_capture_busy(ext) || (enrolling(ext) && ext->enroll_owner != sp->FileObject)) {
            WS_WINBIO_CAPTURE_DATA *busy = buf;
            memset(busy, 0, needed);
            busy->PayloadSize = needed;
            busy->WinBioHresult = WS_WINBIO_E_DATA_COLLECTION_IN_PROGRESS;
            busy->SensorStatus = WINBIO_SENSOR_BUSY;
            qtee_fpc_log_kv("WinShengFpc: CAPTURE busy=", 1, 0);
            return ioctl_result(irp, STATUS_SUCCESS, needed);
        }
        return start_capture(ext, irp);
    }

    case IOCTL_BFP_GET_SENSOR_INFO: {
        if (out_len < sizeof(BFP_SENSOR_INFO)) return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        BFP_SENSOR_INFO *si = (BFP_SENSOR_INFO *)buf;
        memset(si, 0, sizeof(*si));
        si->PayloadSize = (uint32_t)sizeof(*si);
        si->Width = 80;
        si->Height = 208;
        si->MaxEnrollments = BFP_MAX_CANDIDATES;
        return ioctl_result(irp, STATUS_SUCCESS, sizeof(*si));
    }

    case IOCTL_BFP_BEGIN_ENROLL: {
        if (fpc_capture_busy(ext)) return ioctl_result(irp, STATUS_DEVICE_BUSY, 0);
        if ((enrolling(ext) || ext->enroll_owner) && discard_enrollment(ext))
            return ioctl_result(irp, STATUS_UNSUCCESSFUL, 0);
        ext->has_capture = ext->enroll_complete = FALSE;
        ext->capture_owner = NULL;
        ext->last_enroll_rem = BFP_ENROLL_SAMPLES;
        int rc = qtee_fpc_begin_enroll(ext);
        qtee_fpc_log_kv("WinShengFpc: BEGIN_ENROLL rc=", rc, 0);
        if (rc) return ioctl_result(irp, STATUS_UNSUCCESSFUL, 0);
        ext->enroll_owner = sp->FileObject;
        return ioctl_result(irp, STATUS_SUCCESS, 0);
    }

    case IOCTL_BFP_UPDATE_ENROLL: {
        BFP_ENROLL_STATUS *st = buf;
        if (out_len < sizeof(*st)) return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        memset(st, 0, sizeof(*st));
        st->PayloadSize = sizeof(*st);
        st->WinBioHresult = WS_WINBIO_E_INVALID_DEVICE_STATE;
        uint32_t rem = 0;
        int rc = -22;
        if (enrolling(ext) && !ext->enroll_complete && ext->enroll_owner == sp->FileObject &&
            !fpc_capture_busy(ext) && ext->has_capture && ext->capture_owner == sp->FileObject) {
            ext->has_capture = FALSE;
            rc = qtee_fpc_enroll_sample(&rem);
            if (rc < 0) {
                st->WinBioHresult = WS_WINBIO_E_DEVICE_FAILURE;
            } else if (!rc && !rem) {
                ext->last_enroll_rem = 0;
                ext->enroll_complete = TRUE;
                st->WinBioHresult = WS_S_OK;
            } else if (rem && rem < ext->last_enroll_rem) {
                /* Even rc=8 can advance the mosaic. Zero alone never completes it. */
                ext->last_enroll_rem = rem;
                st->WinBioHresult = WS_WINBIO_I_MORE_DATA;
            } else {
                st->WinBioHresult = WS_WINBIO_E_BAD_CAPTURE;
                st->RejectDetail = rc == 8 ? WINBIO_FP_MERGE_FAILURE :
                                   rc == 9 ? WINBIO_FP_TOO_SKEWED : WINBIO_FP_POOR_QUALITY;
            }
        }
        st->Remaining = ext->last_enroll_rem;
        qtee_fpc_log_kv("WinShengFpc: UPDATE_ENROLL rc=", rc,
                        ((uint64_t)(uint32_t)st->WinBioHresult << 32) | rem);
        return ioctl_result(irp, STATUS_SUCCESS, sizeof(*st));
    }

    case IOCTL_BFP_COMMIT_ENROLL: {
        if (!enrolling(ext) || !ext->enroll_complete || ext->enroll_owner != sp->FileObject ||
            fpc_capture_busy(ext)) {
            qtee_fpc_log_kv("WinShengFpc: COMMIT_ENROLL invalid state=", 1, 0);
            return ioctl_result(irp, STATUS_DEVICE_NOT_READY, 0);
        }
        if (out_len < sizeof(BFP_ENROLL_COMMIT) + FPC_DB_MARKER_SIZE)
            return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t fid = 0, db_sz = 0;
        uint8_t *db_blob = NULL;
        int32_t rc = qtee_fpc_end_enroll_and_export(&fid, &db_blob, &db_sz);
        qtee_fpc_log_kv("WinShengFpc: COMMIT_ENROLL rc=", rc, db_sz);
        if (rc || !db_blob || db_sz != FPC_DB_MARKER_SIZE) {
            qtee_fpc_free_blob(db_blob);
            return ioctl_result(irp, STATUS_UNSUCCESSFUL, 0);
        }
        ext->enroll_owner = NULL;
        ext->enroll_complete = ext->has_capture = FALSE;
        uint32_t total = (uint32_t)sizeof(BFP_ENROLL_COMMIT) + db_sz;
        BFP_ENROLL_COMMIT *cm = (BFP_ENROLL_COMMIT *)buf;
        cm->PayloadSize = total;
        cm->TemplateId = fid;
        cm->FingerId = fid;
        cm->DatabaseBytes = db_sz;
        memcpy((uint8_t *)buf + sizeof(BFP_ENROLL_COMMIT), db_blob, db_sz);
        qtee_fpc_free_blob(db_blob);
        return ioctl_result(irp, STATUS_SUCCESS, total);
    }

    case IOCTL_BFP_DISCARD_ENROLL: {
        if (enrolling(ext) && ext->enroll_owner != sp->FileObject)
            return ioctl_result(irp, STATUS_INVALID_PARAMETER, 0);
        if (fpc_capture_busy(ext)) {
            if (ext->capture_owner != sp->FileObject) return ioctl_result(irp, STATUS_DEVICE_BUSY, 0);
            cancel_capture(ext);
        }
        int rc = discard_enrollment(ext);
        return ioctl_result(irp, rc ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS, 0);
    }

    case IOCTL_BFP_VALIDATE_CAPTURE: {
        if (in_len != sizeof(BFP_CAPTURE_TOKEN) || fpc_capture_busy(ext) ||
            ext->capture_owner != sp->FileObject || !ext->has_capture) {
            return ioctl_result(irp, STATUS_INVALID_PARAMETER, 0);
        }
        BFP_CAPTURE_TOKEN *tok = (BFP_CAPTURE_TOKEN *)buf;
        if (memcmp(tok, &ext->last_token, sizeof(*tok)) != 0) {
            return ioctl_result(irp, STATUS_INVALID_PARAMETER, 0);
        }
        return ioctl_result(irp, STATUS_SUCCESS, 0);
    }

    case IOCTL_BFP_IDENTIFY: {
        if (in_len < sizeof(BFP_MATCH_REQUEST) || out_len < sizeof(BFP_IDENTIFY_RESULT)) {
            return ioctl_result(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        if (fpc_capture_busy(ext) || ext->capture_owner != sp->FileObject || !ext->has_capture) {
            return ioctl_result(irp, STATUS_INVALID_PARAMETER, 0);
        }
        /* Copy input buffer before writing output (METHOD_BUFFERED shares SystemBuffer) */
        uint8_t *in_copy = (uint8_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, in_len, FPC_DRV_POOL);
        if (!in_copy) return ioctl_result(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        memcpy(in_copy, buf, in_len);

        BFP_MATCH_REQUEST *req = (BFP_MATCH_REQUEST *)in_copy;
        if (memcmp(&req->Token.Nonce, &ext->last_token.Nonce, sizeof(WS_GUID)) != 0) {
            ExFreePoolWithTag(in_copy, FPC_DRV_POOL);
            return ioctl_result(irp, STATUS_INVALID_PARAMETER, 0);
        }
        /* Consume capture token immediately so the TA sample cannot be replayed */
        ext->has_capture = FALSE;
        memset(&ext->last_token, 0, sizeof(ext->last_token));

        BFP_IDENTIFY_RESULT res;
        memset(&res, 0, sizeof(res));
        res.PayloadSize = (uint32_t)sizeof(res);

        /* Single native multi-finger identify against the preloaded QTEE DB! */
        const uint8_t *fb_blob = NULL;
        uint32_t fb_sz = 0;
        uint32_t valid_fids[BFP_MAX_CANDIDATES];
        uint32_t valid_cnt = 0;
        uint32_t off = (uint32_t)sizeof(BFP_MATCH_REQUEST);
        for (uint32_t idx = 0; idx < req->CandidateCount && off <= in_len && (in_len - off) >= sizeof(BFP_MATCH_CANDIDATE); ++idx) {
            BFP_MATCH_CANDIDATE cand;
            memcpy(&cand, in_copy + off, sizeof(cand));
            off += (uint32_t)sizeof(cand);
            if (cand.DatabaseBytes == 0 || cand.DatabaseBytes > (in_len - off)) break;
            if (idx == 0) {
                fb_blob = in_copy + off;
                fb_sz = cand.DatabaseBytes;
            }
            if (valid_cnt < BFP_MAX_CANDIDATES) {
                valid_fids[valid_cnt++] = cand.FingerId;
            }
            off += cand.DatabaseBytes;
        }
        BOOLEAN allow_prune = ((req->Flags & BFP_MATCH_FLAG_ALLOW_PRUNE) != 0U);
        uint32_t matched_fid = 0;
        uint32_t reject_detail = 0;
        if (qtee_fpc_identify_loaded(ext->tlmm_va, fb_blob, fb_sz, valid_fids, valid_cnt, allow_prune,
                                     &matched_fid, &reject_detail) == 0) {
            if (matched_fid != 0) {
                for (uint32_t idx = 0; idx < valid_cnt; ++idx) {
                    if (valid_fids[idx] == matched_fid) {
                        res.Matched = 1;
                        res.FingerId = matched_fid;
                        res.TemplateId = matched_fid;
                        res.CandidateIndex = idx;
                        break;
                    }
                }
            } else {
                res.RejectDetail = reject_detail;
            }
        }
        ExFreePoolWithTag(in_copy, FPC_DRV_POOL);
        memcpy(buf, &res, sizeof(res));
        return ioctl_result(irp, STATUS_SUCCESS, sizeof(res));
    }

    default:
        return ioctl_result(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

static NTSTATUS dispatch_ioctl(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)dev->DeviceExtension;
    ULONG generation;
    if (!fpc_io_enter(ext, &generation)) {
        return complete_irp(irp, STATUS_NO_SUCH_DEVICE, 0);
    }
    ULONG code = IoGetCurrentIrpStackLocation(irp)->Parameters.DeviceIoControl.IoControlCode;
    session_enter(ext);
    BOOLEAN stale = generation != ext->generation &&
                    (code == IOCTL_BIOMETRIC_CAPTURE_DATA || code == IOCTL_BFP_BEGIN_ENROLL);
    NTSTATUS st = stale ? STATUS_CANCELLED : dispatch_ioctl_inner(ext, irp);
    session_leave(ext);
    if (st != STATUS_PENDING) {
        BOOLEAN marked = (IoGetCurrentIrpStackLocation(irp)->Control & SL_PENDING_RETURNED) != 0;
        complete_irp(irp, st, stale ? 0 : irp->IoStatus.Information);
        if (marked) st = STATUS_PENDING; /* worker creation failed after marking */
    }
    /* A capture may have owned resume work when the worker last ran.
     * Enrollment and auto-recalibration also change sensor mode. */
    if ((code == IOCTL_BIOMETRIC_CAPTURE_DATA && st != STATUS_PENDING) ||
        code == IOCTL_BFP_BEGIN_ENROLL || code == IOCTL_BFP_DISCARD_ENROLL ||
        code == IOCTL_BFP_IDENTIFY || code == IOCTL_BIOMETRIC_RESET ||
        (code == IOCTL_BIOMETRIC_GET_SENSOR_STATUS && !qtee_fpc_wake_armed())) {
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        if (!ext->in_s0ix && !fpc_capture_busy(ext))
            KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
        KeReleaseSpinLock(&ext->state_lock, irql);
    }
    fpc_io_leave(ext);
    return st;
}

static NTSTATUS dispatch_pnp(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)dev->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    UCHAR minor = sp->MinorFunction;

    if (minor == IRP_MN_START_DEVICE) {
        NTSTATUS st = IoForwardIrpSynchronously(ext->lower_dev, irp) ? irp->IoStatus.Status : STATUS_UNSUCCESSFUL;
        if (NT_SUCCESS(st)) {
            if (!ext->tlmm_va) {
                PHYSICAL_ADDRESS pa = { .QuadPart = (LONGLONG)SM8550_PA_TLMM };
                ext->tlmm_va = (volatile uint8_t *)MmMapIoSpace(pa, SM8550_SZ_TLMM, MmNonCached);
                if (!ext->tlmm_va) return complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
            }
            if (!ext->disp_reg) {
                NTSTATUS disp_st = PoRegisterPowerSettingCallback(NULL, kGuidConsoleDisplayState, fpc_disp_callback, ext, &ext->disp_reg);
                qtee_fpc_log_kv("WinShengFpc: DISP cb reg st=", disp_st, ext->disp_reg != NULL);
            }
            KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
            ext->started = TRUE;
            ++ext->wake_epoch;
            qtee_fpc_set_suspended(!fpc_mmio_allowed(ext));
            KeReleaseSpinLock(&ext->state_lock, irql);
            BOOLEAN ready = qtee_fpc_ensure_ready(ext);
            fpc_start_wake_monitor(ext);
            qtee_fpc_log_kv("WinShengFpc v" FPC_VERSION " START ready=", ready,
                            (ext->disp_reg ? 1U : 0U) | (ext->wake_cb_obj ? 2U : 0U) |
                            (ext->wake_thread ? 4U : 0U));
            /* Re-arm after STOP/START even without a new display callback. */
            KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
            if (ext->iface_registered) {
                (void)IoSetDeviceInterfaceState(&ext->iface_name, TRUE);
            }
        }
        return complete_irp(irp, st, irp->IoStatus.Information);
    }

    if (minor == IRP_MN_STOP_DEVICE || minor == IRP_MN_SURPRISE_REMOVAL ||
        minor == IRP_MN_REMOVE_DEVICE) {
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        ext->started = FALSE;
        ++ext->wake_epoch;
        qtee_fpc_set_suspended(TRUE);
        qtee_fpc_notify_resume();
        if (minor != IRP_MN_STOP_DEVICE) __atomic_store_n(&ext->removing, 1, __ATOMIC_RELEASE);
        if (minor == IRP_MN_REMOVE_DEVICE) ext->wake_stopping = TRUE;
        __atomic_store_n(&ext->cancel_flag, 1, __ATOMIC_RELEASE);
        KeReleaseSpinLock(&ext->state_lock, irql);
        KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
        qtee_fpc_wake_waiters();
        /* Drain the admitted sensor command, never a parked WBF wait. */
        for (;;) {
            irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
            BOOLEAN busy = ext->wake_transaction || ext->forwarding_power;
            KeReleaseSpinLock(&ext->state_lock, irql);
            if (!busy) break;
            ws_sleep_ms(1);
        }
        if (ext->iface_registered) {
            (void)IoSetDeviceInterfaceState(&ext->iface_name, FALSE);
        }
    }

    if (minor == IRP_MN_REMOVE_DEVICE) {
        /* Failed references are joined synchronously in fpc_start_wake_monitor. */
        if (ext->wake_thread) {
            (void)KeWaitForSingleObject(ext->wake_thread, Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(ext->wake_thread);
            ext->wake_thread = NULL;
        }
        if (ext->wake_cb_obj) {
            ObDereferenceObject(ext->wake_cb_obj);
            ext->wake_cb_obj = NULL;
        }
        /* Never free the extension under a pending power completion or IOCTL. */
        while (__atomic_load_n(&ext->active_io, __ATOMIC_ACQUIRE) != 0) {
            ws_sleep_ms(5);
        }
        if (ext->disp_reg) {
            PoUnregisterPowerSettingCallback(ext->disp_reg);
            ext->disp_reg = NULL;
        }
        if (ext->iface_registered) {
            RtlFreeUnicodeString(&ext->iface_name);
            ext->iface_registered = FALSE;
        }
        qtee_fpc_shutdown();
        if (ext->tlmm_va) {
            MmUnmapIoSpace((PVOID)ext->tlmm_va, SM8550_SZ_TLMM);
            ext->tlmm_va = NULL;
        }
        IoSkipCurrentIrpStackLocation(irp);
        NTSTATUS st = IoCallDriver(ext->lower_dev, irp);
        IoDetachDevice(ext->lower_dev);
        IoDeleteDevice(dev);
        return st;
    }

    IoSkipCurrentIrpStackLocation(irp);
    return IoCallDriver(ext->lower_dev, irp);
}

/* The minimal NT headers do not provide the WDM stack-copy macros. */
#define SL_INVOKE_ON_CANCEL  0x20U
#define SL_INVOKE_ON_SUCCESS 0x40U
#define SL_INVOKE_ON_ERROR   0x80U

static void fpc_forward_deferred_power(FPC_DEV_EXT *ext, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    PIO_STACK_LOCATION next = sp - 1;
    memcpy(next, sp, offsetof(IO_STACK_LOCATION, CompletionRoutine));
    next->Control = 0; /* keep SL_PENDING_RETURNED on our own stack */
    PoStartNextPowerIrp(irp);
    (void)PoCallDriver(ext->lower_dev, irp);
}

BOOLEAN fpc_end_wake_transaction(FPC_DEV_EXT *ext, ULONG epoch) {
    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
    PIRP device = ext->deferred_power[DevicePowerState];
    PIRP system = ext->deferred_power[SystemPowerState];
    ext->deferred_power[DevicePowerState] = ext->deferred_power[SystemPowerState] = NULL;
    BOOLEAN current = ext->wake_epoch == epoch && fpc_mmio_allowed(ext);
    if (current) ext->contact_deadline = 0;
    ext->wake_transaction = FALSE;
    ext->forwarding_power = device || system;
    KeReleaseSpinLock(&ext->state_lock, irql);
    if (device || system) {
        /* Keep STOP behind both submissions without holding state_lock
         * across a potentially synchronous lower driver call. */
        if (device) fpc_forward_deferred_power(ext, device);
        if (system) fpc_forward_deferred_power(ext, system);
        irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        ext->forwarding_power = FALSE;
        KeReleaseSpinLock(&ext->state_lock, irql);
    }
    return current;
}

static NTSTATUS fpc_power_up_complete(PDEVICE_OBJECT dev, PIRP irp, PVOID context) {
    (void)dev;
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)context;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    if (irp->PendingReturned) sp->Control |= SL_PENDING_RETURNED;
    if (NT_SUCCESS(irp->IoStatus.Status)) {
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        BOOLEAN *down = sp->Parameters.Power.Type == DevicePowerState ? &ext->in_d3 : &ext->in_sleep;
        if (*down) {
            *down = FALSE;
            ++ext->wake_epoch;
            qtee_fpc_notify_resume();
            qtee_fpc_set_suspended(!fpc_mmio_allowed(ext));
            KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
        }
        KeReleaseSpinLock(&ext->state_lock, irql);
    }
    fpc_io_leave(ext);
    return STATUS_SUCCESS;
}

static NTSTATUS dispatch_power(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)dev->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    ULONG type = sp->Parameters.Power.Type;
    BOOLEAN complete_up = FALSE;
    if (sp->MinorFunction == IRP_MN_SET_POWER && (type == DevicePowerState || type == SystemPowerState)) {
        BOOLEAN down = sp->Parameters.Power.State != (type == DevicePowerState ? PowerDeviceD0 : 1U /* Working */);
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&ext->state_lock);
        if (down) {
            if (type == DevicePowerState) ext->in_d3 = TRUE;
            else ext->in_sleep = TRUE;
            ++ext->wake_epoch;
            if (ext->in_s0ix) {
                if (type == DevicePowerState) ++ext->wake_stats.d3;
                else ++ext->wake_stats.sleep;
            }
            qtee_fpc_set_suspended(TRUE);
            KeSetEvent(&ext->wake_event, IO_NO_INCREMENT, FALSE);
            /* Gate new accesses immediately. Let a wake command already
             * in the TA finish before forwarding D/S power-down to the bus. */
            if (ext->wake_transaction && !ext->deferred_power[type]) {
                sp->Control |= SL_PENDING_RETURNED;
                ext->deferred_power[type] = irp;
                KeReleaseSpinLock(&ext->state_lock, irql);
                return STATUS_PENDING;
            }
        } else if (!ext->removing) {
            /* Keep the gate closed until the bus actually completes D0/S0. */
            __atomic_add_fetch(&ext->active_io, 1, __ATOMIC_SEQ_CST);
            complete_up = TRUE;
        }
        KeReleaseSpinLock(&ext->state_lock, irql);
    }
    PoStartNextPowerIrp(irp);
    if (complete_up) {
        PIO_STACK_LOCATION next = sp - 1;
        memcpy(next, sp, offsetof(IO_STACK_LOCATION, CompletionRoutine));
        next->Control = SL_INVOKE_ON_CANCEL | SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR;
        next->CompletionRoutine = (PVOID)fpc_power_up_complete;
        next->Context = ext;
    } else {
        IoSkipCurrentIrpStackLocation(irp);
    }
    return PoCallDriver(ext->lower_dev, irp);
}

static NTSTATUS add_device(PDRIVER_OBJECT drv, PDEVICE_OBJECT pdo) {
    PDEVICE_OBJECT fdo = NULL;
    NTSTATUS st = IoCreateDevice(drv, sizeof(FPC_DEV_EXT), NULL, FILE_DEVICE_BIOMETRIC,
                                 FILE_DEVICE_SECURE_OPEN, FALSE, &fdo);
    if (!NT_SUCCESS(st)) return st;

    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)fdo->DeviceExtension;
    memset(ext, 0, sizeof(*ext));
    KeInitializeSpinLock(&ext->state_lock);
    KeInitializeEvent(&ext->session_gate, SynchronizationEvent, TRUE);
    KeInitializeEvent(&ext->capture_exit, SynchronizationEvent, FALSE);
    KeInitializeEvent(&ext->wake_event, SynchronizationEvent, FALSE);
    ext->fdo = fdo;
    ext->pdo = pdo;
    ext->lower_dev = IoAttachDeviceToDeviceStack(fdo, pdo);
    if (!ext->lower_dev) {
        IoDeleteDevice(fdo);
        return STATUS_NO_SUCH_DEVICE;
    }
    if (NT_SUCCESS(IoRegisterDeviceInterface(pdo, &kGuidDevInterfaceBiometricReader, NULL, &ext->iface_name))) {
        ext->iface_registered = TRUE;
    }
    {
        /* Open (or create) the shared wake callback object; ShengKeys.sys listens
         * on the same name, so start order between the two drivers is irrelevant. */
        UNICODE_STRING u;
        OBJECT_ATTRIBUTES oa;
        RtlInitUnicodeString(&u, WINSHENG_FPC_WAKE_CB_NAME);
        InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
        if (!NT_SUCCESS(ExCreateCallback(&ext->wake_cb_obj, &oa, TRUE, TRUE))) {
            ext->wake_cb_obj = NULL;
            qtee_fpc_log("WinShengFpc: ShengFpcWake callback create FAILED (wake bridge off)\r\n");
        }
    }
    fdo->Flags |= DO_BUFFERED_IO | DO_POWER_PAGABLE;
    fdo->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

static void driver_unload(PDRIVER_OBJECT drv) {
    (void)drv;
    qtee_fpc_shutdown();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg_path) {
    (void)reg_path;
    qtee_fpc_init_wake_event();
    qtee_fpc_log("=== WinShengFpc v" FPC_VERSION " DriverEntry (SM8550 FPC1553 WBDI + wake-on-touch) ===\r\n");
    drv->DriverExtension->AddDevice = add_device;
    drv->DriverUnload = driver_unload;
    drv->MajorFunction[IRP_MJ_CREATE] = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_CLEANUP] = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_CLOSE] = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch_ioctl;
    drv->MajorFunction[IRP_MJ_PNP] = dispatch_pnp;
    drv->MajorFunction[IRP_MJ_POWER] = dispatch_power;
    return STATUS_SUCCESS;
}
