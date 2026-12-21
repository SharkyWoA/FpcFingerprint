/* SPDX-License-Identifier: Apache-2.0 */
/*
 * QteeFpc.h - Native SM8550 QTEE SMCInvoke + SHMBridge + RPMB + FPC1553 TA
 * + Keymaster64 Gatekeeper client for Xiaomi Pad 6S Pro (sheng).
 */
#ifndef QTEE_FPC_H
#define QTEE_FPC_H

#include <stdint.h>
#include <stddef.h>
#include "win_nt_min.h"

/* Keep TLMM accesses inside the device power/PnP lock. */
typedef struct _FPC_DEV_EXT FPC_DEV_EXT;
BOOLEAN fpc_capture_busy(FPC_DEV_EXT *ext);
ULONG   fpc_wake_contact_remaining_ms(FPC_DEV_EXT *ext);
BOOLEAN fpc_begin_wake_capture(FPC_DEV_EXT *ext, ULONG *epoch);
BOOLEAN fpc_wake_capture_current(FPC_DEV_EXT *ext, ULONG epoch, BOOLEAN require_contact);
BOOLEAN fpc_end_wake_transaction(FPC_DEV_EXT *ext, ULONG epoch);
BOOLEAN fpc_stale_rearm_current(FPC_DEV_EXT *ext, ULONG epoch, ULONG serial);
int     qtee_fpc_rearm_stale(FPC_DEV_EXT *ext, ULONG epoch, ULONG serial);
BOOLEAN fpc_read_irq(FPC_DEV_EXT *ext);
BOOLEAN fpc_set_reset(FPC_DEV_EXT *ext, BOOLEAN configure, BOOLEAN high);
void    qtee_fpc_init_wake_event(void);

/* Safe capped diagnostic logging (PASSIVE_LEVEL only, protected drivers dir) */
void    qtee_fpc_log(const char *msg);
void    qtee_fpc_log_kv(const char *prefix, int64_t val, uint64_t aux);

/* Initialize QTEE session (SMCInvoke, SHMBridge, RPMB listener, fpcsheng TA, keymaster64). */
BOOLEAN qtee_fpc_ensure_ready(FPC_DEV_EXT *ext);
#define FPC_WAKE_CONTACT_MS 1500U
BOOLEAN qtee_fpc_prepare_wake(FPC_DEV_EXT *ext, ULONG *delay_ms);
BOOLEAN qtee_fpc_wake_armed(void);
ULONG   qtee_fpc_arm_serial(void);
void    qtee_fpc_notify_display_resume(void);
void    qtee_fpc_set_suspended(BOOLEAN suspended);
void    qtee_fpc_notify_resume(void);
void    qtee_fpc_set_display_off(BOOLEAN disp_off);
void    qtee_fpc_set_s0ix(BOOLEAN in_s0ix);
void    qtee_fpc_wake_waiters(void);
void    qtee_fpc_shutdown(void);

/* Shared wake-on-touch IPC contract (also included by QcomPower/ShengKeys.c). */
#include "WinShengFpcWakeIpc.h"

/* Sensor operations */
int32_t qtee_fpc_sensor_init(FPC_DEV_EXT *ext);
int32_t qtee_fpc_sensor_deep_sleep(void);
int32_t qtee_fpc_capture_finger(FPC_DEV_EXT *ext, volatile LONG *cancel_flag,
                                volatile const BOOLEAN *irp_cancel,
                                BOOLEAN allow_wake_capture,
                                BOOLEAN strict_lift,
                                uint32_t timeout_ms, uint32_t *capture_detail);

/* Biometric / Enrollment / Identification operations */
int32_t qtee_fpc_bio_init(void);
void    fpc_set_enrolling(FPC_DEV_EXT *ext, BOOLEAN active);
int32_t qtee_fpc_begin_enroll(FPC_DEV_EXT *ext);
int32_t qtee_fpc_enroll_sample(uint32_t *remaining_out);
int32_t qtee_fpc_end_enroll_and_export(uint32_t *finger_id_out, uint8_t **db_blob_out, uint32_t *db_size_out);
#define FPC_DB_MARKER_SIZE 64U
int32_t qtee_fpc_discard_enroll(void);
int32_t qtee_fpc_identify_loaded(volatile uint8_t *tlmm_va,
                                 const uint8_t *fallback_db, uint32_t fallback_sz,
                                 const uint32_t *valid_fids, uint32_t valid_cnt,
                                 BOOLEAN allow_prune,
                                 uint32_t *matched_finger_id,
                                 uint32_t *reject_detail_out);

void    qtee_fpc_free_blob(void *ptr);

#endif /* QTEE_FPC_H */
