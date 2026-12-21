/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WinShengFpcEngine.c - Native Windows 11 ARM64 WBF Engine Adapter DLL
 * for WinShengFpc.sys (Xiaomi Pad 6S Pro / SM8550 / FPC1553).
 *
 * Pure C, zero WDK dependency (compiles cleanly with Clang/Zig to ARM64 DLL).
 * Exports WbioQueryEngineInterface for WbioSrvc.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "WinShengFpc.h"

typedef int32_t  HRESULT;
typedef uint32_t DWORD;
typedef int32_t  BOOL;
typedef uint8_t  BOOLEAN;
typedef void    *HANDLE;
typedef void    *LPVOID;
typedef uint32_t ULONG;
typedef uint64_t SIZE_T;

#define TRUE  1
#define FALSE 0
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define HEAP_ZERO_MEMORY 0x00000008u
#define HRESULT_FROM_WIN32(x) ((HRESULT)(x) <= 0 ? (HRESULT)(x) : (HRESULT)(((x) & 0x0000FFFFu) | 0x80070000u))

#define BFP_INITIAL_MATCH_BUF_BYTES  (64u * 1024u)
#define BFP_COMMIT_BUF_BYTES         (64u * 1024u)

/* Minimal kernel32.dll imports */
__declspec(dllimport) BOOL   __stdcall DeviceIoControl(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, DWORD *, LPVOID);
__declspec(dllimport) DWORD  __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllimport) LPVOID __stdcall HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL   __stdcall HeapFree(HANDLE, DWORD, LPVOID);

typedef struct {
    uintptr_t Internal, InternalHigh;
    DWORD Offset, OffsetHigh;
    HANDLE hEvent;
} WS_OVERLAPPED;
_Static_assert(sizeof(WS_OVERLAPPED) == 32, "ARM64 OVERLAPPED");
__declspec(dllimport) HANDLE __stdcall CreateEventW(LPVOID, BOOL, BOOL, const uint16_t *);
__declspec(dllimport) BOOL __stdcall GetOverlappedResult(HANDLE, WS_OVERLAPPED *, DWORD *, BOOL);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);

/* ---- Minimal WBF Engine / Storage Interface ABI (winbio_adapter.h, Win10/11 ARM64) ---- */
#define WINBIO_ENGINE_INTERFACE_VERSION_1 0x00000001u
#define WINBIO_ID_TYPE_SID                3u

typedef struct _WS_WINBIO_IDENTITY {
    uint32_t Type;
    union {
        uint32_t Null;
        uint32_t Wildcard;
        WS_GUID  TemplateGuid;
        struct {
            uint32_t Size;
            uint8_t  Data[68];
        } AccountSid;
    } Value;
} WS_WINBIO_IDENTITY;

typedef struct _WS_WINBIO_STORAGE_RECORD {
    WS_WINBIO_IDENTITY *Identity;
    uint8_t             SubFactor;
    uint32_t           *IndexVector;
    SIZE_T              IndexElementCount;
    uint8_t            *TemplateBlob;
    SIZE_T              TemplateBlobSize;
    uint8_t            *PayloadBlob;
    SIZE_T              PayloadBlobSize;
} WS_WINBIO_STORAGE_RECORD;

typedef struct _WS_WINBIO_PIPELINE WS_WINBIO_PIPELINE;

typedef struct _WS_WINBIO_ADAPTER_INTERFACE_VERSION {
    uint16_t MajorVersion;
    uint16_t MinorVersion;
} WS_WINBIO_ADAPTER_INTERFACE_VERSION;

/* Minimal StorageInterface vtable (matching Windows winbio_adapter.h field order) */
typedef struct _WS_WINBIO_STORAGE_INTERFACE {
    WS_WINBIO_ADAPTER_INTERFACE_VERSION Version;
    uint32_t Type;
    SIZE_T   Size;
    WS_GUID  AdapterId;
    void *Attach;
    void *Detach;
    void *ClearContext;
    void *CreateDatabase;
    void *EraseDatabase;
    void *OpenDatabase;
    void *CloseDatabase;
    void *GetDataFormat;
    void *GetDatabaseSize;
    HRESULT (__stdcall *AddRecord)(WS_WINBIO_PIPELINE *, WS_WINBIO_STORAGE_RECORD *);
    void *DeleteRecordSet;
    HRESULT (__stdcall *QueryBySubject)(WS_WINBIO_PIPELINE *, WS_WINBIO_IDENTITY *, uint8_t);
    HRESULT (__stdcall *QueryByContent)(WS_WINBIO_PIPELINE *, uint8_t, uint32_t *, SIZE_T);
    void *GetRecordCount;
    HRESULT (__stdcall *FirstRecord)(WS_WINBIO_PIPELINE *);
    HRESULT (__stdcall *NextRecord)(WS_WINBIO_PIPELINE *);
    HRESULT (__stdcall *GetCurrentRecord)(WS_WINBIO_PIPELINE *, WS_WINBIO_STORAGE_RECORD *);
    void *ControlUnit;
    void *ControlUnitPrivileged;
} WS_WINBIO_STORAGE_INTERFACE;

struct _WS_WINBIO_PIPELINE {
    HANDLE SensorHandle;
    HANDLE EngineHandle;
    HANDLE StorageHandle;
    void  *SensorInterface;
    void  *EngineInterface;
    WS_WINBIO_STORAGE_INTERFACE *StorageInterface;
    void  *SensorContext;
    void  *EngineContext;
    void  *StorageContext;
    void  *FrameworkInterface;
};

typedef struct _WS_ENGINE_CTX {
    BOOLEAN           enroll_active;
    BOOLEAN           has_token;
    BOOLEAN           enroll_complete;
    HRESULT           last_enroll_hr;
    uint32_t          last_reject_detail;
    BFP_ENROLL_COMMIT *pending_record; /* retry AddRecord without repeating TA END */
    BFP_CAPTURE_TOKEN last_token;
} WS_ENGINE_CTX;

static HRESULT send_vendor(WS_WINBIO_PIPELINE *p, ULONG code, void *in_buf, DWORD in_sz, void *out_buf, DWORD out_sz, DWORD *ret_sz) {
    DWORD local_ret = 0;
    if (ret_sz) *ret_sz = 0;
    if (!p || !p->SensorHandle || p->SensorHandle == INVALID_HANDLE_VALUE) return WS_WINBIO_E_DEVICE_FAILURE;
    WS_OVERLAPPED ov = {0};
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) return WS_WINBIO_E_DEVICE_FAILURE;
    /* A synchronous completion already supplies the byte count. Never
     * resubmit a state-changing command after an ambiguous failure. */
    BOOL ok = DeviceIoControl(p->SensorHandle, code, in_buf, in_sz, out_buf, out_sz, &local_ret, &ov);
    DWORD err = ok ? 0 : GetLastError();
    if (err == 997U /* ERROR_IO_PENDING */) {
        ok = GetOverlappedResult(p->SensorHandle, &ov, &local_ret, TRUE);
        err = ok ? 0 : GetLastError();
    }
    CloseHandle(ov.hEvent);
    if (!ok) return err ? HRESULT_FROM_WIN32(err) : WS_WINBIO_E_DEVICE_FAILURE;
    if (local_ret > out_sz || (code != IOCTL_BFP_COMMIT_ENROLL && local_ret != out_sz))
        return WS_WINBIO_E_DEVICE_FAILURE;
    if (out_sz) {
        DWORD payload;
        if (!out_buf || local_ret < sizeof(payload)) return WS_WINBIO_E_DEVICE_FAILURE;
        memcpy(&payload, out_buf, sizeof(payload));
        if (payload != local_ret) return WS_WINBIO_E_DEVICE_FAILURE;
    }
    if (ret_sz) *ret_sz = local_ret;
    return WS_S_OK;
}

static HRESULT __stdcall EngAttach(WS_WINBIO_PIPELINE *p) {
    if (!p) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WS_ENGINE_CTX));
    if (!ctx) return WS_E_OUTOFMEMORY;
    p->EngineContext = ctx;
    return WS_S_OK;
}

static void reset_context(WS_ENGINE_CTX *ctx) {
    if (ctx->pending_record) {
        memset(ctx->pending_record, 0, ctx->pending_record->PayloadSize);
        HeapFree(GetProcessHeap(), 0, ctx->pending_record);
    }
    memset(ctx, 0, sizeof(*ctx));
}

static HRESULT __stdcall EngDiscardEnrollment(WS_WINBIO_PIPELINE *p) {
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = p->EngineContext;
    if (ctx->enroll_active && !ctx->pending_record) {
        HRESULT hr = send_vendor(p, IOCTL_BFP_DISCARD_ENROLL, NULL, 0, NULL, 0, NULL);
        if (hr < 0) {
            ctx->has_token = ctx->enroll_complete = FALSE;
            ctx->last_reject_detail = 0;
            return ctx->last_enroll_hr = hr;
        }
    }
    reset_context(ctx);
    return WS_S_OK;
}

static HRESULT __stdcall EngClearContext(WS_WINBIO_PIPELINE *p) {
    return EngDiscardEnrollment(p);
}

static HRESULT __stdcall EngDetach(WS_WINBIO_PIPELINE *p) {
    if (!p) return WS_E_INVALIDARG;
    if (!p->EngineContext) return WS_S_OK;
    HRESULT hr = EngClearContext(p);
    if (hr < 0) reset_context(p->EngineContext); /* file cleanup is the final backstop */
    HeapFree(GetProcessHeap(), 0, p->EngineContext);
    p->EngineContext = NULL;
    return hr;
}

static HRESULT __stdcall EngQueryPreferredFormat(WS_WINBIO_PIPELINE *p, WS_WINBIO_REGISTERED_FORMAT *std_fmt, WS_GUID *vendor_fmt) {
    (void)p;
    if (!std_fmt || !vendor_fmt) return WS_E_INVALIDARG;
    std_fmt->Owner = 0;
    std_fmt->Type = 0;
    *vendor_fmt = kBfpCaptureFormat;
    return WS_S_OK;
}

static HRESULT __stdcall EngQueryIndexVectorSize(WS_WINBIO_PIPELINE *p, SIZE_T *cnt) {
    (void)p;
    if (!cnt) return WS_E_INVALIDARG;
    *cnt = 1;
    return WS_S_OK;
}

static HRESULT __stdcall EngQueryHashAlgorithms(WS_WINBIO_PIPELINE *p, SIZE_T *cnt, SIZE_T *buf_sz, uint8_t **alg) {
    (void)p;
    if (!cnt || !buf_sz || !alg) return WS_E_INVALIDARG;
    *cnt = 0;
    *buf_sz = 0;
    *alg = NULL;
    return WS_S_OK;
}

static HRESULT __stdcall EngSetHashAlgorithm(WS_WINBIO_PIPELINE *p, SIZE_T sz, uint8_t *buf) {
    (void)p; (void)buf;
    return (sz == 0) ? WS_S_OK : WS_E_NOTIMPL;
}

static HRESULT __stdcall EngQuerySampleHint(WS_WINBIO_PIPELINE *p, SIZE_T *hint) {
    (void)p;
    if (!hint) return WS_E_INVALIDARG;
    *hint = BFP_ENROLL_SAMPLES; /* FPC1553 side-mounted sensor TA starts at remaining=26 (0x1A) */
    return WS_S_OK;
}

static HRESULT __stdcall EngAcceptSampleData(WS_WINBIO_PIPELINE *p, WS_WINBIO_BIR *bir, SIZE_T bir_sz, uint8_t purpose, uint32_t *reject_detail) {
    (void)purpose; /* the sensor may refine the framework purpose */
    if (reject_detail) *reject_detail = 0;
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = p->EngineContext;
    ctx->has_token = FALSE;
    memset(&ctx->last_token, 0, sizeof(ctx->last_token));
    BFP_CAPTURE_BIR *cb = (BFP_CAPTURE_BIR *)bir;
    if (!cb || bir_sz < sizeof(*cb) ||
        cb->Bir.HeaderBlock.Offset != offsetof(BFP_CAPTURE_BIR, Header) ||
        cb->Bir.HeaderBlock.Size != sizeof(cb->Header) ||
        cb->Bir.StandardDataBlock.Offset != offsetof(BFP_CAPTURE_BIR, Token) ||
        cb->Bir.StandardDataBlock.Size != sizeof(cb->Token) ||
        cb->Token.PayloadSize != sizeof(cb->Token) ||
        cb->Header.Purpose != cb->Token.Purpose)
        return WS_E_INVALIDARG;
    HRESULT hr = send_vendor(p, IOCTL_BFP_VALIDATE_CAPTURE, &cb->Token, sizeof(cb->Token), NULL, 0, NULL);
    if (hr >= 0) {
        ctx->last_token = cb->Token;
        ctx->has_token = TRUE;
    }
    return hr;
}

static HRESULT __stdcall EngExportEngineData(WS_WINBIO_PIPELINE *p, uint8_t flags, WS_WINBIO_BIR **bir, SIZE_T *bir_sz) {
    (void)p; (void)flags;
    if (bir) *bir = NULL;
    if (bir_sz) *bir_sz = 0;
    return WS_E_NOTIMPL;
}

static HRESULT match_records(WS_WINBIO_PIPELINE *p, WS_WINBIO_IDENTITY *subject, uint8_t subfactor,
                             WS_WINBIO_IDENTITY *out_id, uint8_t *out_sub, BOOLEAN *matched, uint32_t *reject_out) {
    *matched = FALSE;
    if (reject_out) *reject_out = 0;
    memset(out_id, 0, sizeof(*out_id));
    *out_sub = WINBIO_SUBTYPE_NO_INFORMATION;
    if (!p || !p->EngineContext || !p->StorageInterface) return WS_E_INVALIDARG;

    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    if (!ctx->has_token) return WS_WINBIO_E_BAD_CAPTURE;

    uint32_t idx_vec[1] = { 0 };
    HRESULT hr = subject
        ? p->StorageInterface->QueryBySubject(p, subject, subfactor)
        : p->StorageInterface->QueryByContent(p, subfactor, idx_vec, 1);
    if (hr == WS_WINBIO_E_DATABASE_NO_RESULTS || hr == WS_WINBIO_E_DATABASE_NO_SUCH_RECORD) {
        ctx->has_token = FALSE;
        return WS_S_OK;
    }
    if (hr < 0) return hr;

    typedef struct { WS_WINBIO_IDENTITY id; uint8_t sub; BFP_ENROLLMENT_RECORD rec; } CAND_ID;
    HANDLE heap = GetProcessHeap();
    DWORD req_cap = BFP_INITIAL_MATCH_BUF_BYTES;
    uint8_t *req = (uint8_t *)HeapAlloc(heap, HEAP_ZERO_MEMORY, req_cap);
    CAND_ID *cands = (CAND_ID *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(CAND_ID) * BFP_MAX_CANDIDATES);
    if (!req || !cands) {
        if (req) HeapFree(heap, 0, req);
        if (cands) HeapFree(heap, 0, cands);
        return WS_E_OUTOFMEMORY;
    }

    BFP_MATCH_REQUEST hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.Token = ctx->last_token;
    /* Only allow ghost-template pruning on full-gallery Identify (never on single-subject Verify!). */
    if (subject == NULL && subfactor == WINBIO_SUBTYPE_ANY) {
        hdr.Flags = BFP_MATCH_FLAG_ALLOW_PRUNE;
    }
    DWORD bytes = (DWORD)sizeof(hdr);
    hr = p->StorageInterface->FirstRecord(p);
    while (hr >= 0) {
        WS_WINBIO_STORAGE_RECORD rec;
        memset(&rec, 0, sizeof(rec));
        hr = p->StorageInterface->GetCurrentRecord(p, &rec);
        if (hr < 0) break;
        if (hdr.CandidateCount < BFP_MAX_CANDIDATES && rec.Identity &&
            rec.PayloadBlob && rec.PayloadBlobSize == sizeof(BFP_ENROLLMENT_RECORD) &&
            rec.TemplateBlob && rec.TemplateBlobSize > 0 &&
            rec.TemplateBlobSize <= BFP_MAX_DATABASE_BYTES) {
            SIZE_T need = (SIZE_T)bytes + sizeof(BFP_MATCH_CANDIDATE) + rec.TemplateBlobSize;
            if (need > req_cap && need <= BFP_MAX_DATABASE_BYTES) {
                uint8_t *grown = (uint8_t *)HeapAlloc(heap, HEAP_ZERO_MEMORY, BFP_MAX_DATABASE_BYTES);
                if (!grown) {
                    hr = WS_E_OUTOFMEMORY;
                    break;
                }
                memcpy(grown, req, bytes);
                HeapFree(heap, 0, req);
                req = grown;
                req_cap = BFP_MAX_DATABASE_BYTES;
            }
            if (need <= req_cap) {
                CAND_ID *ci = &cands[hdr.CandidateCount];
                ci->id = *rec.Identity;
                ci->sub = rec.SubFactor;
                memcpy(&ci->rec, rec.PayloadBlob, sizeof(ci->rec));
                BFP_MATCH_CANDIDATE mc;
                mc.FingerId = ci->rec.FingerId;
                mc.DatabaseBytes = (uint32_t)rec.TemplateBlobSize;
                memcpy(req + bytes, &mc, sizeof(mc));
                bytes += (DWORD)sizeof(mc);
                memcpy(req + bytes, rec.TemplateBlob, mc.DatabaseBytes);
                bytes += mc.DatabaseBytes;
                hdr.CandidateCount++;
            }
        }
        hr = p->StorageInterface->NextRecord(p);
    }
    if (hr == WS_WINBIO_E_DATABASE_NO_MORE_RECORDS || hr == WS_WINBIO_E_DATABASE_NO_RESULTS ||
        hr == WS_WINBIO_E_DATABASE_NO_SUCH_RECORD) hr = WS_S_OK;

    if (hr >= 0 && hdr.CandidateCount > 0) {
        memcpy(req, &hdr, sizeof(hdr));
        BFP_IDENTIFY_RESULT res;
        memset(&res, 0, sizeof(res));
        hr = send_vendor(p, IOCTL_BFP_IDENTIFY, req, bytes, &res, sizeof(res), NULL);
        if (hr >= 0 && res.Matched == 1 && res.CandidateIndex < hdr.CandidateCount) {
            *out_id = cands[res.CandidateIndex].id;
            *out_sub = cands[res.CandidateIndex].sub;
            *matched = TRUE;
        } else if (hr >= 0 && res.RejectDetail != 0 && reject_out) {
            *reject_out = res.RejectDetail;
        }
    }
    ctx->has_token = FALSE;
    memset(&ctx->last_token, 0, sizeof(ctx->last_token));
    HeapFree(heap, 0, req);
    HeapFree(heap, 0, cands);
    return hr;
}

static HRESULT __stdcall EngVerifyFeatureSet(WS_WINBIO_PIPELINE *p, WS_WINBIO_IDENTITY *id, uint8_t sub,
                                             BOOLEAN *match, uint8_t **payload, SIZE_T *payload_sz,
                                             uint8_t **hash, SIZE_T *hash_sz, uint32_t *reject) {
    if (payload) *payload = NULL;
    if (payload_sz) *payload_sz = 0;
    if (hash) *hash = NULL;
    if (hash_sz) *hash_sz = 0;
    if (reject) *reject = 0;
    if (!p || !id || !match) return WS_E_INVALIDARG;
    WS_WINBIO_IDENTITY found_id;
    uint8_t found_sub = 0;
    uint32_t rej_det = 0;
    HRESULT hr = match_records(p, id, sub, &found_id, &found_sub, match, &rej_det);
    if (hr >= 0 && !(*match)) {
        if (rej_det != 0) {
            if (reject) *reject = rej_det;
            return WS_WINBIO_E_BAD_CAPTURE;
        }
        return WS_WINBIO_E_NO_MATCH;
    }
    return hr;
}

static HRESULT __stdcall EngIdentifyFeatureSet(WS_WINBIO_PIPELINE *p, WS_WINBIO_IDENTITY *id,
                                               uint8_t *out_sub, uint8_t **payload, SIZE_T *payload_sz,
                                               uint8_t **hash, SIZE_T *hash_sz, uint32_t *reject) {
    if (payload) *payload = NULL;
    if (payload_sz) *payload_sz = 0;
    if (hash) *hash = NULL;
    if (hash_sz) *hash_sz = 0;
    if (reject) *reject = 0;
    if (!p || !id || !out_sub || !p->StorageInterface) {
        return WS_E_INVALIDARG;
    }
    BOOLEAN matched = FALSE;
    uint32_t rej_det = 0;
    HRESULT hr = match_records(p, NULL, WINBIO_SUBTYPE_ANY, id, out_sub, &matched, &rej_det);
    if (hr < 0) return hr;
    if (matched) return WS_S_OK;
    if (rej_det != 0) {
        if (reject) *reject = rej_det;
        return WS_WINBIO_E_BAD_CAPTURE;
    }
    return WS_WINBIO_E_UNKNOWN_ID;
}

static HRESULT __stdcall EngCreateEnrollment(WS_WINBIO_PIPELINE *p) {
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    if (ctx->enroll_active) {
        HRESULT hr = EngDiscardEnrollment(p);
        if (hr < 0) return hr;
    }
    reset_context(ctx);
    BFP_BEGIN_ENROLL req = { (uint32_t)sizeof(req), WINBIO_SUBTYPE_NO_INFORMATION };
    HRESULT hr = send_vendor(p, IOCTL_BFP_BEGIN_ENROLL, &req, sizeof(req), NULL, 0, NULL);
    if (hr >= 0) {
        ctx->enroll_active = TRUE;
        ctx->last_enroll_hr = WS_WINBIO_I_MORE_DATA;
    }
    return hr;
}

static HRESULT __stdcall EngUpdateEnrollment(WS_WINBIO_PIPELINE *p, uint32_t *reject) {
    if (reject) *reject = 0;
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    if (!ctx->enroll_active || ctx->enroll_complete || ctx->pending_record)
        return WS_WINBIO_E_INVALID_DEVICE_STATE;
    ctx->last_reject_detail = 0;
    if (!ctx->has_token) return ctx->last_enroll_hr = WS_WINBIO_E_INVALID_DEVICE_STATE;
    ctx->has_token = FALSE;
    BFP_ENROLL_STATUS st = {0};
    HRESULT hr = send_vendor(p, IOCTL_BFP_UPDATE_ENROLL, NULL, 0, &st, sizeof(st), NULL);
    if (hr < 0) return ctx->last_enroll_hr = hr;
    hr = st.WinBioHresult;
    if ((hr == WS_S_OK && (st.Remaining || st.RejectDetail)) ||
        (hr > 0 && (hr != WS_WINBIO_I_MORE_DATA || !st.Remaining)))
        hr = WS_WINBIO_E_DEVICE_FAILURE;
    if (hr == WS_WINBIO_E_BAD_CAPTURE) {
        ctx->last_reject_detail = st.RejectDetail ? st.RejectDetail : WINBIO_FP_POOR_QUALITY;
        if (reject) *reject = ctx->last_reject_detail;
    }
    ctx->enroll_complete = hr == WS_S_OK;
    return ctx->last_enroll_hr = hr;
}

static HRESULT __stdcall EngGetEnrollmentStatus(WS_WINBIO_PIPELINE *p, uint32_t *reject) {
    if (reject) *reject = 0;
    if (!p) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = p->EngineContext;
    if (!ctx || !ctx->enroll_active) return WS_WINBIO_E_INVALID_DEVICE_STATE;
    if (reject) *reject = ctx->last_reject_detail;
    if (ctx->enroll_complete) return WS_S_OK;
    return ctx->last_enroll_hr ? ctx->last_enroll_hr : WS_WINBIO_I_MORE_DATA;
}

static HRESULT __stdcall EngGetEnrollmentHash(WS_WINBIO_PIPELINE *p, uint8_t **hash, SIZE_T *hash_sz) {
    (void)p;
    if (hash) *hash = NULL;
    if (hash_sz) *hash_sz = 0;
    return WS_E_NOTIMPL;
}

static HRESULT __stdcall EngCheckForDuplicate(WS_WINBIO_PIPELINE *p, WS_WINBIO_IDENTITY *id, uint8_t *sub, BOOLEAN *dup) {
    (void)p;
    if (id) memset(id, 0, sizeof(*id));
    if (sub) *sub = WINBIO_SUBTYPE_NO_INFORMATION;
    if (dup) *dup = FALSE;
    return WS_S_OK;
}

static HRESULT __stdcall EngCommitEnrollment(WS_WINBIO_PIPELINE *p, WS_WINBIO_IDENTITY *id, uint8_t sub, uint8_t *payload, SIZE_T payload_sz) {
    (void)payload; (void)payload_sz;
    if (!p || !p->EngineContext || !p->StorageInterface || !id) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    if (!ctx->enroll_active || !ctx->enroll_complete) return WS_WINBIO_E_INVALID_DEVICE_STATE;
    BFP_ENROLL_COMMIT *cm = ctx->pending_record;
    if (!cm) {
        cm = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BFP_COMMIT_BUF_BYTES);
        if (!cm) return WS_E_OUTOFMEMORY;
        DWORD bytes = 0;
        HRESULT hr = send_vendor(p, IOCTL_BFP_COMMIT_ENROLL, NULL, 0, cm, BFP_COMMIT_BUF_BYTES, &bytes);
        if (hr < 0 || bytes <= sizeof(*cm) || cm->DatabaseBytes != bytes - sizeof(*cm) ||
            !cm->FingerId || !cm->TemplateId) {
            HeapFree(GetProcessHeap(), 0, cm);
            return hr < 0 ? hr : WS_WINBIO_E_DEVICE_FAILURE;
        }
        ctx->pending_record = cm;
    }
    BFP_ENROLLMENT_RECORD rec = { cm->TemplateId, cm->FingerId };
    uint32_t index = 0;
    WS_WINBIO_STORAGE_RECORD srec = {
        .Identity = id, .SubFactor = sub, .IndexVector = &index, .IndexElementCount = 1,
        .TemplateBlob = (uint8_t *)(cm + 1), .TemplateBlobSize = cm->DatabaseBytes,
        .PayloadBlob = (uint8_t *)&rec, .PayloadBlobSize = sizeof(rec)
    };
    HRESULT hr = p->StorageInterface->AddRecord(p, &srec);
    if (hr >= 0) reset_context(ctx);
    return hr;
}

static HRESULT __stdcall EngControlUnit(WS_WINBIO_PIPELINE *p, uint32_t c, uint8_t *i, SIZE_T is, uint8_t *o, SIZE_T os, SIZE_T *rs, uint32_t *od) {
    (void)p; (void)c; (void)i; (void)is; (void)o; (void)os; (void)rs; (void)od;
    return WS_E_NOTIMPL;
}

static HRESULT __stdcall EngControlUnitPriv(WS_WINBIO_PIPELINE *p, uint32_t c, uint8_t *i, SIZE_T is, uint8_t *o, SIZE_T os, SIZE_T *rs, uint32_t *od) {
    (void)p; (void)c; (void)i; (void)is; (void)o; (void)os; (void)rs; (void)od;
    return WS_E_NOTIMPL;
}

typedef struct _WS_WINBIO_ENGINE_INTERFACE {
    uint32_t Version;
    uint32_t Type;
    SIZE_T   Size;
    WS_GUID  AdapterId;
    void *Attach;
    void *Detach;
    void *ClearContext;
    void *QueryPreferredFormat;
    void *QueryIndexVectorSize;
    void *QueryHashAlgorithms;
    void *SetHashAlgorithm;
    void *QuerySampleHint;
    void *AcceptSampleData;
    void *ExportEngineData;
    void *VerifyFeatureSet;
    void *IdentifyFeatureSet;
    void *CreateEnrollment;
    void *UpdateEnrollment;
    void *GetEnrollmentStatus;
    void *GetEnrollmentHash;
    void *CheckForDuplicate;
    void *CommitEnrollment;
    void *DiscardEnrollment;
    void *ControlUnit;
    void *ControlUnitPrivileged;
} WS_WINBIO_ENGINE_INTERFACE;

static WS_WINBIO_ENGINE_INTERFACE g_EngineInterface = {
    .Version = WINBIO_ENGINE_INTERFACE_VERSION_1,
    .Type = 2, /* WINBIO_ADAPTER_TYPE_ENGINE */
    .Size = sizeof(WS_WINBIO_ENGINE_INTERFACE),
    .AdapterId = { 0x57534650u, 0x1553u, 0x454Eu, { 0x47, 0x49, 0x4E, 0x45, 0x30, 0x30, 0x30, 0x31 } },
    .Attach = (void *)EngAttach,
    .Detach = (void *)EngDetach,
    .ClearContext = (void *)EngClearContext,
    .QueryPreferredFormat = (void *)EngQueryPreferredFormat,
    .QueryIndexVectorSize = (void *)EngQueryIndexVectorSize,
    .QueryHashAlgorithms = (void *)EngQueryHashAlgorithms,
    .SetHashAlgorithm = (void *)EngSetHashAlgorithm,
    .QuerySampleHint = (void *)EngQuerySampleHint,
    .AcceptSampleData = (void *)EngAcceptSampleData,
    .ExportEngineData = (void *)EngExportEngineData,
    .VerifyFeatureSet = (void *)EngVerifyFeatureSet,
    .IdentifyFeatureSet = (void *)EngIdentifyFeatureSet,
    .CreateEnrollment = (void *)EngCreateEnrollment,
    .UpdateEnrollment = (void *)EngUpdateEnrollment,
    .GetEnrollmentStatus = (void *)EngGetEnrollmentStatus,
    .GetEnrollmentHash = (void *)EngGetEnrollmentHash,
    .CheckForDuplicate = (void *)EngCheckForDuplicate,
    .CommitEnrollment = (void *)EngCommitEnrollment,
    .DiscardEnrollment = (void *)EngDiscardEnrollment,
    .ControlUnit = (void *)EngControlUnit,
    .ControlUnitPrivileged = (void *)EngControlUnitPriv,
};

__declspec(dllexport) HRESULT __stdcall WbioQueryEngineInterface(WS_WINBIO_ENGINE_INTERFACE **EngineInterface) {
    if (!EngineInterface) return WS_E_INVALIDARG;
    *EngineInterface = &g_EngineInterface;
    return WS_S_OK;
}

BOOL __stdcall DllMain(HANDLE mod, DWORD reason, LPVOID reserved) {
    (void)mod; (void)reason; (void)reserved;
    return TRUE;
}
