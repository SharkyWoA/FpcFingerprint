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

#define FPC_DRV_POOL 0x44504657U /* 'WFPD' */

/* GUID_LOW_POWER_EPOCH = {81cd32e0-7833-44f3-8737-7081f38d1f70} (Modern Standby S0ix) */
static const uint8_t kGuidLowPowerEpoch[16] = {
    0xE0, 0x32, 0xCD, 0x81, 0x33, 0x78, 0xF3, 0x44,
    0x87, 0x37, 0x70, 0x81, 0xF3, 0x8D, 0x1F, 0x70
};

/* GUID_CONSOLE_DISPLAY_STATE = {6fe69556-704a-47a0-8f24-c28d936fda47} (0=off, 1=on, 2=dim) */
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

typedef struct _FPC_DEV_EXT {
    PDEVICE_OBJECT    fdo;
    PDEVICE_OBJECT    pdo;
    PDEVICE_OBJECT    lower_dev;
    UNICODE_STRING    iface_name;
    BOOLEAN           iface_registered;
    BOOLEAN           started;
    volatile uint8_t *tlmm_va;
    volatile LONG     active_io;
    volatile LONG     removing;
    volatile LONG     capture_in_flight;
    volatile LONG     cancel_flag;
    volatile LONG     in_sleep;
    volatile LONG     in_d3;
    volatile LONG     in_s0ix;
    volatile LONG     disp_off;
    PVOID             lpe_reg;
    PVOID             disp_reg;
    uint32_t          nonce_seq;
    BFP_CAPTURE_TOKEN last_token;
    BOOLEAN           has_capture;
    BOOLEAN           enroll_active;
    uint32_t          last_enroll_rem;
    int64_t           last_cap_tick;
} FPC_DEV_EXT;

static BOOLEAN fpc_io_enter(FPC_DEV_EXT *ext) {
    if (__atomic_load_n(&ext->removing, __ATOMIC_ACQUIRE) != 0) return FALSE;
    __atomic_add_fetch(&ext->active_io, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ext->removing, __ATOMIC_ACQUIRE) != 0) {
        __atomic_sub_fetch(&ext->active_io, 1, __ATOMIC_SEQ_CST);
        return FALSE;
    }
    return TRUE;
}

static void fpc_io_leave(FPC_DEV_EXT *ext) {
    __atomic_sub_fetch(&ext->active_io, 1, __ATOMIC_SEQ_CST);
}

/* Power setting callbacks can execute at elevated IRQL or during storage D3 transitions:
 * NEVER perform file I/O or blocking waits here — atomic state updates only! */
static NTSTATUS fpc_lpe_callback(const void *SettingGuid, PVOID Value, ULONG ValueLength, PVOID Context) {
    (void)SettingGuid;
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)Context;
    if (!ext || !Value || ValueLength < sizeof(ULONG)) return STATUS_SUCCESS;
    ULONG entering = *(const ULONG *)Value;
    if (entering) {
        __atomic_store_n(&ext->in_s0ix, 1, __ATOMIC_RELEASE);
        qtee_fpc_set_s0ix(TRUE);
    } else {
        __atomic_store_n(&ext->in_s0ix, 0, __ATOMIC_RELEASE);
        qtee_fpc_set_s0ix(FALSE);
        qtee_fpc_notify_resume();
    }
    return STATUS_SUCCESS;
}

static NTSTATUS fpc_disp_callback(const void *SettingGuid, PVOID Value, ULONG ValueLength, PVOID Context) {
    (void)SettingGuid;
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)Context;
    if (!ext || !Value || ValueLength < sizeof(ULONG)) return STATUS_SUCCESS;
    ULONG state = *(const ULONG *)Value; /* 0 = off, 1 = on, 2 = dim */
    if (state == 0U) {
        if (__atomic_exchange_n(&ext->disp_off, 1, __ATOMIC_SEQ_CST) == 0) {
            qtee_fpc_set_display_off(TRUE);
        }
    } else {
        if (__atomic_exchange_n(&ext->disp_off, 0, __ATOMIC_SEQ_CST) != 0) {
            qtee_fpc_set_display_off(FALSE);
        }
    }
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

static NTSTATUS complete_irp(PIRP irp, NTSTATUS status, ULONG_PTR info) {
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS dispatch_create_close(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)dev->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    if (sp->MajorFunction == IRP_MJ_CREATE &&
        __atomic_load_n(&ext->removing, __ATOMIC_ACQUIRE) != 0) {
        return complete_irp(irp, STATUS_NO_SUCH_DEVICE, 0);
    }
    return complete_irp(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS dispatch_ioctl_inner(FPC_DEV_EXT *ext, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;

    switch (code) {
    case IOCTL_BIOMETRIC_GET_ATTRIBUTES: {
        if (out_len < sizeof(uint32_t)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t needed = (uint32_t)sizeof(WS_WINBIO_SENSOR_ATTRIBUTES);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return complete_irp(irp, STATUS_SUCCESS, sizeof(needed));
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
        return complete_irp(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BIOMETRIC_RESET: {
        if (out_len < sizeof(uint32_t)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t needed = (uint32_t)sizeof(WS_WINBIO_DIAGNOSTICS);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return complete_irp(irp, STATUS_SUCCESS, sizeof(needed));
        }
        /* Cancel any in-flight capture and wait briefly for it to exit cleanly */
        __atomic_store_n(&ext->cancel_flag, 1, __ATOMIC_SEQ_CST);
        qtee_fpc_wake_waiters();
        for (unsigned w = 0; w < 40U && __atomic_load_n(&ext->capture_in_flight, __ATOMIC_ACQUIRE) != 0; ++w) {
            ws_sleep_ms(5);
        }
        if (ext->enroll_active) {
            qtee_fpc_discard_enroll();
            ext->enroll_active = FALSE;
        }
        ext->has_capture = FALSE;
        memset(&ext->last_token, 0, sizeof(ext->last_token));
        __atomic_store_n(&ext->cancel_flag, 0, __ATOMIC_SEQ_CST);

        BOOLEAN ok = qtee_fpc_ensure_ready(ext->tlmm_va);
        WS_WINBIO_DIAGNOSTICS *d = (WS_WINBIO_DIAGNOSTICS *)buf;
        memset(d, 0, sizeof(*d));
        d->PayloadSize = needed;
        d->WinBioHresult = ok ? WS_S_OK : WS_WINBIO_E_DEVICE_FAILURE;
        d->SensorStatus = ok ? WINBIO_SENSOR_READY : WINBIO_SENSOR_FAILURE;
        return complete_irp(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BIOMETRIC_CALIBRATE: {
        if (out_len < sizeof(uint32_t)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t needed = (uint32_t)sizeof(WS_WINBIO_CALIBRATION_INFO);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return complete_irp(irp, STATUS_SUCCESS, sizeof(needed));
        }
        WS_WINBIO_CALIBRATION_INFO *c = (WS_WINBIO_CALIBRATION_INFO *)buf;
        memset(c, 0, sizeof(*c));
        c->PayloadSize = needed;
        c->WinBioHresult = WS_S_OK;
        return complete_irp(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BIOMETRIC_GET_SENSOR_STATUS: {
        if (out_len < sizeof(uint32_t)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t needed = (uint32_t)sizeof(WS_WINBIO_DIAGNOSTICS);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return complete_irp(irp, STATUS_SUCCESS, sizeof(needed));
        }
        BOOLEAN ok = qtee_fpc_ensure_ready(ext->tlmm_va);
        WS_WINBIO_DIAGNOSTICS *d = (WS_WINBIO_DIAGNOSTICS *)buf;
        memset(d, 0, sizeof(*d));
        d->PayloadSize = needed;
        d->WinBioHresult = WS_S_OK;
        d->SensorStatus = ok ? WINBIO_SENSOR_READY : WINBIO_SENSOR_FAILURE;
        return complete_irp(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BIOMETRIC_CAPTURE_DATA: {
        uint32_t needed = (uint32_t)(offsetof(WS_WINBIO_CAPTURE_DATA, CaptureDataBytes) + sizeof(BFP_CAPTURE_BIR));
        if (out_len < sizeof(uint32_t)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        if (out_len < needed) {
            memcpy(buf, &needed, sizeof(needed));
            return complete_irp(irp, STATUS_SUCCESS, sizeof(needed));
        }
        if (__atomic_exchange_n(&ext->capture_in_flight, 1, __ATOMIC_SEQ_CST) != 0) {
            WS_WINBIO_CAPTURE_DATA *busy_out = (WS_WINBIO_CAPTURE_DATA *)buf;
            memset(busy_out, 0, needed);
            busy_out->PayloadSize = needed;
            busy_out->WinBioHresult = WS_WINBIO_E_DEVICE_BUSY;
            busy_out->SensorStatus = WINBIO_SENSOR_BUSY;
            return complete_irp(irp, STATUS_SUCCESS, needed);
        }

        uint8_t purpose = WINBIO_PURPOSE_IDENTIFY;
        uint8_t flags = WINBIO_DATA_FLAG_RAW;
        if (in_len >= sizeof(WS_WINBIO_CAPTURE_PARAMETERS) && buf) {
            WS_WINBIO_CAPTURE_PARAMETERS *cp = (WS_WINBIO_CAPTURE_PARAMETERS *)buf;
            purpose = cp->Purpose;
            flags = cp->Flags;
        }
        __atomic_store_n(&ext->cancel_flag, 0, __ATOMIC_SEQ_CST);
        ext->has_capture = FALSE;
        uint32_t detail = 0;

        /* Enrollment uses strict_lift=TRUE (zones==0 + 25ms settle) for crisp distinct samples;
         * unlock uses relaxed wet baseline calibration (strict_lift=FALSE) in QteeFpc.c. */
        BOOLEAN is_enroll = ((purpose & WINBIO_PURPOSE_ENROLL) != 0);

        int32_t rc = qtee_fpc_capture_finger(ext->tlmm_va, &ext->cancel_flag,
                                             (volatile const BOOLEAN *)&irp->Cancel,
                                             TRUE, is_enroll, 30000U, &detail);
        if (rc != -7) {
            ext->last_cap_tick = KeQueryPerformanceCounter(NULL).QuadPart;
        }
        if (rc != 0 && rc != -7) {
            ws_sleep_ms(30);
        }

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
            cbir->Header.ValidFields = 0x001Fu;
            cbir->Header.HeaderVersion = 1;
            cbir->Header.PatronHeaderVersion = 1;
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
        return complete_irp(irp, STATUS_SUCCESS, needed);
    }

    case IOCTL_BFP_GET_SENSOR_INFO: {
        if (out_len < sizeof(BFP_SENSOR_INFO)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        BFP_SENSOR_INFO *si = (BFP_SENSOR_INFO *)buf;
        memset(si, 0, sizeof(*si));
        si->PayloadSize = (uint32_t)sizeof(*si);
        si->Width = 80;
        si->Height = 208;
        si->MaxEnrollments = BFP_MAX_CANDIDATES;
        return complete_irp(irp, STATUS_SUCCESS, sizeof(*si));
    }

    case IOCTL_BFP_BEGIN_ENROLL: {
        int32_t rc = qtee_fpc_begin_enroll();
        qtee_fpc_log_kv("WinShengFpc: BEGIN_ENROLL rc=", rc, 0);
        if (rc != 0) return complete_irp(irp, STATUS_UNSUCCESSFUL, 0);
        ext->enroll_active = TRUE;
        ext->last_enroll_rem = 0xFFFFFFFFU;
        return complete_irp(irp, STATUS_SUCCESS, 0);
    }

    case IOCTL_BFP_UPDATE_ENROLL: {
        if (out_len < sizeof(BFP_ENROLL_STATUS)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t rem = 0;
        int32_t rc = qtee_fpc_enroll_sample(&rem);
        ext->has_capture = FALSE;
        BFP_ENROLL_STATUS *st = (BFP_ENROLL_STATUS *)buf;
        memset(st, 0, sizeof(*st));
        st->PayloadSize = (uint32_t)sizeof(*st);
        st->Remaining = rem;
        if (rc < 0) {
            st->WinBioHresult = WS_WINBIO_E_BAD_CAPTURE;
            st->RejectDetail = WINBIO_FP_POOR_QUALITY;
        } else if (rc == 0 || rem == 0) {
            ext->last_enroll_rem = 0;
            st->WinBioHresult = WS_S_OK;
        } else if (rem < ext->last_enroll_rem) {
            /* TA accepted the sample and progressed (even if rc==8): always advance progress ring! */
            ext->last_enroll_rem = rem;
            st->WinBioHresult = WS_WINBIO_I_MORE_DATA;
        } else {
            /* rc==8: duplicate/same spot; rc==9: moved too far from stitched mosaic (no overlap) */
            st->WinBioHresult = WS_WINBIO_E_BAD_CAPTURE;
            if (rc == 8) st->RejectDetail = WINBIO_FP_MERGE_FAILURE;
            else if (rc == 9) st->RejectDetail = WINBIO_FP_TOO_SKEWED;
            else st->RejectDetail = WINBIO_FP_POOR_QUALITY;
        }
        return complete_irp(irp, STATUS_SUCCESS, sizeof(*st));
    }

    case IOCTL_BFP_COMMIT_ENROLL: {
        if (out_len < sizeof(BFP_ENROLL_COMMIT)) return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        uint32_t fid = 0, db_sz = 0;
        uint8_t *db_blob = NULL;
        int32_t rc = qtee_fpc_end_enroll_and_export(&fid, &db_blob, &db_sz);
        qtee_fpc_log_kv("WinShengFpc: COMMIT_ENROLL rc=", rc, ((uint64_t)fid << 32) | db_sz);
        ext->enroll_active = FALSE;
        ext->has_capture = FALSE;
        if (rc != 0 || !db_blob || !db_sz) {
            qtee_fpc_free_blob(db_blob);
            return complete_irp(irp, STATUS_UNSUCCESSFUL, 0);
        }
        uint32_t total = (uint32_t)sizeof(BFP_ENROLL_COMMIT) + db_sz;
        if (out_len < total) {
            qtee_fpc_free_blob(db_blob);
            return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        BFP_ENROLL_COMMIT *cm = (BFP_ENROLL_COMMIT *)buf;
        cm->PayloadSize = total;
        cm->TemplateId = fid;
        cm->FingerId = fid;
        cm->DatabaseBytes = db_sz;
        memcpy((uint8_t *)buf + sizeof(BFP_ENROLL_COMMIT), db_blob, db_sz);
        qtee_fpc_free_blob(db_blob);
        return complete_irp(irp, STATUS_SUCCESS, total);
    }

    case IOCTL_BFP_DISCARD_ENROLL: {
        if (ext->enroll_active) {
            qtee_fpc_discard_enroll();
            ext->enroll_active = FALSE;
        }
        ext->has_capture = FALSE;
        return complete_irp(irp, STATUS_SUCCESS, 0);
    }

    case IOCTL_BFP_VALIDATE_CAPTURE: {
        if (in_len < sizeof(BFP_CAPTURE_TOKEN) || !ext->has_capture) {
            return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
        }
        BFP_CAPTURE_TOKEN *tok = (BFP_CAPTURE_TOKEN *)buf;
        if (memcmp(&tok->Nonce, &ext->last_token.Nonce, sizeof(WS_GUID)) != 0) {
            return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
        }
        return complete_irp(irp, STATUS_SUCCESS, 0);
    }

    case IOCTL_BFP_IDENTIFY: {
        if (in_len < sizeof(BFP_MATCH_REQUEST) || out_len < sizeof(BFP_IDENTIFY_RESULT)) {
            return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        if (!ext->has_capture) {
            return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
        }
        /* Copy input buffer before writing output (METHOD_BUFFERED shares SystemBuffer) */
        uint8_t *in_copy = (uint8_t *)ExAllocatePool2(POOL_FLAG_NON_PAGED, in_len, FPC_DRV_POOL);
        if (!in_copy) return complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        memcpy(in_copy, buf, in_len);

        BFP_MATCH_REQUEST *req = (BFP_MATCH_REQUEST *)in_copy;
        if (memcmp(&req->Token.Nonce, &ext->last_token.Nonce, sizeof(WS_GUID)) != 0) {
            ExFreePoolWithTag(in_copy, FPC_DRV_POOL);
            return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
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
        return complete_irp(irp, STATUS_SUCCESS, sizeof(res));
    }

    default:
        return complete_irp(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

static NTSTATUS dispatch_ioctl(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)dev->DeviceExtension;
    if (!fpc_io_enter(ext)) {
        return complete_irp(irp, STATUS_NO_SUCH_DEVICE, 0);
    }
    NTSTATUS st = dispatch_ioctl_inner(ext, irp);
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
            __atomic_store_n(&ext->removing, 0, __ATOMIC_SEQ_CST);
            if (!ext->tlmm_va) {
                PHYSICAL_ADDRESS pa = { .QuadPart = (LONGLONG)SM8550_PA_TLMM };
                ext->tlmm_va = (volatile uint8_t *)MmMapIoSpace(pa, SM8550_SZ_TLMM, MmNonCached);
            }
            if (ext->iface_registered) {
                (void)IoSetDeviceInterfaceState(&ext->iface_name, TRUE);
            }
            if (!ext->lpe_reg) {
                NTSTATUS lpe_st = PoRegisterPowerSettingCallback(NULL, kGuidLowPowerEpoch, fpc_lpe_callback, ext, &ext->lpe_reg);
                qtee_fpc_log_kv("WinShengFpc: LPE cb reg st=", (int64_t)lpe_st, (uint64_t)(uintptr_t)ext->lpe_reg);
            }
            if (!ext->disp_reg) {
                NTSTATUS disp_st = PoRegisterPowerSettingCallback(NULL, kGuidConsoleDisplayState, fpc_disp_callback, ext, &ext->disp_reg);
                qtee_fpc_log_kv("WinShengFpc: DISP cb reg st=", (int64_t)disp_st, (uint64_t)(uintptr_t)ext->disp_reg);
            }
            ext->started = TRUE;
            qtee_fpc_log("WinShengFpc: IRP_MN_START_DEVICE OK (GUID_DEVINTERFACE_BIOMETRIC_READER enabled)\r\n");
            (void)qtee_fpc_ensure_ready(ext->tlmm_va);
        }
        return complete_irp(irp, st, irp->IoStatus.Information);
    }

    if (minor == IRP_MN_STOP_DEVICE || minor == IRP_MN_SURPRISE_REMOVAL) {
        __atomic_store_n(&ext->cancel_flag, 1, __ATOMIC_SEQ_CST);
        qtee_fpc_wake_waiters();
        if (ext->iface_registered) {
            (void)IoSetDeviceInterfaceState(&ext->iface_name, FALSE);
        }
        IoSkipCurrentIrpStackLocation(irp);
        return IoCallDriver(ext->lower_dev, irp);
    }

    if (minor == IRP_MN_REMOVE_DEVICE) {
        __atomic_store_n(&ext->removing, 1, __ATOMIC_SEQ_CST);
        __atomic_store_n(&ext->cancel_flag, 1, __ATOMIC_SEQ_CST);
        qtee_fpc_wake_waiters();
        if (ext->iface_registered) {
            (void)IoSetDeviceInterfaceState(&ext->iface_name, FALSE);
        }
        /* Wait for all in-flight IOCTLs to drain before unmapping MMIO or deleting FDO */
        for (unsigned w = 0; w < 1000U && __atomic_load_n(&ext->active_io, __ATOMIC_ACQUIRE) > 0; ++w) {
            ws_sleep_ms(5);
        }
        if (ext->lpe_reg) {
            PoUnregisterPowerSettingCallback(ext->lpe_reg);
            ext->lpe_reg = NULL;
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

static NTSTATUS dispatch_power(PDEVICE_OBJECT dev, PIRP irp) {
    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)dev->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    if (sp->MinorFunction == IRP_MN_SET_POWER) {
        if (sp->Parameters.Power.Type == SystemPowerState) {
            if (sp->Parameters.Power.State != 1U /* PowerSystemWorking */) {
                __atomic_store_n(&ext->in_sleep, 1, __ATOMIC_RELEASE);
            } else if (__atomic_exchange_n(&ext->in_sleep, 0, __ATOMIC_SEQ_CST) != 0) {
                qtee_fpc_notify_resume();
            }
        } else if (sp->Parameters.Power.Type == DevicePowerState) {
            if (sp->Parameters.Power.State != PowerDeviceD0) {
                __atomic_store_n(&ext->in_d3, 1, __ATOMIC_RELEASE);
            } else if (__atomic_exchange_n(&ext->in_d3, 0, __ATOMIC_SEQ_CST) != 0) {
                qtee_fpc_notify_resume();
            }
        }
    }
    PoStartNextPowerIrp(irp);
    IoSkipCurrentIrpStackLocation(irp);
    return PoCallDriver(ext->lower_dev, irp);
}

static NTSTATUS add_device(PDRIVER_OBJECT drv, PDEVICE_OBJECT pdo) {
    PDEVICE_OBJECT fdo = NULL;
    NTSTATUS st = IoCreateDevice(drv, sizeof(FPC_DEV_EXT), NULL, FILE_DEVICE_BIOMETRIC,
                                 FILE_DEVICE_SECURE_OPEN, FALSE, &fdo);
    if (!NT_SUCCESS(st)) return st;

    FPC_DEV_EXT *ext = (FPC_DEV_EXT *)fdo->DeviceExtension;
    memset(ext, 0, sizeof(*ext));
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
    qtee_fpc_log("=== WinShengFpc v1.0.47.0 DriverEntry (SM8550 FPC1553 WBDI) ===\r\n");
    drv->DriverExtension->AddDevice = add_device;
    drv->DriverUnload = driver_unload;
    drv->MajorFunction[IRP_MJ_CREATE] = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_CLOSE] = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch_ioctl;
    drv->MajorFunction[IRP_MJ_PNP] = dispatch_pnp;
    drv->MajorFunction[IRP_MJ_POWER] = dispatch_power;
    return STATUS_SUCCESS;
}
