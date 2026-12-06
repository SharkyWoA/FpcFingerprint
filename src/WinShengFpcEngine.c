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

/* Minimal kernel32.dll imports */
__declspec(dllimport) BOOL   __stdcall DeviceIoControl(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, DWORD *, LPVOID);
__declspec(dllimport) DWORD  __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllimport) LPVOID __stdcall HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL   __stdcall HeapFree(HANDLE, DWORD, LPVOID);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char *, DWORD, DWORD, LPVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   __stdcall WriteFile(HANDLE, const void *, DWORD, DWORD *, LPVOID);
__declspec(dllimport) BOOL   __stdcall CloseHandle(HANDLE);
__declspec(dllimport) DWORD  __stdcall SetFilePointer(HANDLE, int32_t, int32_t *, DWORD);

static void eng_log(const char *msg) {
    (void)msg;
}

static void eng_log_hr(const char *tag, HRESULT hr, uint32_t aux) {
    (void)tag; (void)hr; (void)aux;
}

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
    BOOLEAN  enroll_active;
    uint8_t  enroll_subfactor;
    uint32_t remaining;
    uint32_t finger_id;
    uint32_t template_id;
    uint8_t *commit_blob;
    uint32_t commit_bytes;
} WS_ENGINE_CTX;

static HRESULT send_vendor(WS_WINBIO_PIPELINE *p, ULONG code, void *in_buf, DWORD in_sz, void *out_buf, DWORD out_sz, DWORD *ret_sz) {
    DWORD local_ret = 0;
    if (ret_sz) *ret_sz = 0;
    if (!p || !p->SensorHandle || p->SensorHandle == INVALID_HANDLE_VALUE) return WS_WINBIO_E_DEVICE_FAILURE;
    if (!DeviceIoControl(p->SensorHandle, code, in_buf, in_sz, out_buf, out_sz, &local_ret, NULL)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }
    if (ret_sz) *ret_sz = local_ret;
    return WS_S_OK;
}

static void free_commit(WS_ENGINE_CTX *ctx) {
    if (ctx && ctx->commit_blob) {
        memset(ctx->commit_blob, 0, ctx->commit_bytes);
        HeapFree(GetProcessHeap(), 0, ctx->commit_blob);
        ctx->commit_blob = NULL;
        ctx->commit_bytes = 0;
    }
}

static HRESULT __stdcall EngAttach(WS_WINBIO_PIPELINE *p) {
    eng_log("=== WinShengFpcEngine v1.0.27.0 EngAttach ===\r\n");
    if (!p) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WS_ENGINE_CTX));
    if (!ctx) return WS_E_OUTOFMEMORY;
    p->EngineContext = ctx;
    return WS_S_OK;
}

static HRESULT __stdcall EngDetach(WS_WINBIO_PIPELINE *p) {
    if (!p) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    if (ctx) {
        free_commit(ctx);
        HeapFree(GetProcessHeap(), 0, ctx);
        p->EngineContext = NULL;
    }
    return WS_S_OK;
}

static HRESULT __stdcall EngClearContext(WS_WINBIO_PIPELINE *p) {
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    free_commit(ctx);
    ctx->enroll_active = FALSE;
    ctx->remaining = 0;
    return WS_S_OK;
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
    *hint = 26; /* FPC1553 side-mounted sensor TA starts at remaining=26 (0x1A) */
    return WS_S_OK;
}

static HRESULT __stdcall EngAcceptSampleData(WS_WINBIO_PIPELINE *p, WS_WINBIO_BIR *bir, SIZE_T bir_sz, uint8_t purpose, uint32_t *reject_detail) {
    if (reject_detail) *reject_detail = 0;
    if (!p || !bir || bir_sz < sizeof(BFP_CAPTURE_BIR)) {
        eng_log_hr("EngAcceptSampleData BADARG", WS_E_INVALIDARG, (uint32_t)bir_sz);
        return WS_E_INVALIDARG;
    }
    BFP_CAPTURE_BIR *cb = (BFP_CAPTURE_BIR *)bir;
    HRESULT hr = send_vendor(p, IOCTL_BFP_VALIDATE_CAPTURE, &cb->Token, sizeof(cb->Token), NULL, 0, NULL);
    eng_log_hr("EngAcceptSampleData", hr, purpose);
    return hr;
}

static HRESULT __stdcall EngExportEngineData(WS_WINBIO_PIPELINE *p, uint8_t flags, WS_WINBIO_BIR **bir, SIZE_T *bir_sz) {
    (void)p; (void)flags; (void)bir; (void)bir_sz;
    return WS_E_NOTIMPL;
}

static HRESULT match_records(WS_WINBIO_PIPELINE *p, WS_WINBIO_IDENTITY *subject, uint8_t subfactor,
                             WS_WINBIO_IDENTITY *out_id, uint8_t *out_sub, BOOLEAN *matched) {
    *matched = FALSE;
    memset(out_id, 0, sizeof(*out_id));
    *out_sub = WINBIO_SUBTYPE_NO_INFORMATION;
    uint32_t idx_vec[1] = { 0 };
    HRESULT hr = subject
        ? p->StorageInterface->QueryBySubject(p, subject, subfactor)
        : p->StorageInterface->QueryByContent(p, subfactor, idx_vec, 1);
    if (hr == WS_WINBIO_E_DATABASE_NO_RESULTS || hr == WS_WINBIO_E_DATABASE_NO_SUCH_RECORD) return WS_S_OK;
    if (hr < 0) return hr;

    typedef struct { WS_WINBIO_IDENTITY id; uint8_t sub; BFP_ENROLLMENT_RECORD rec; } CAND_ID;
    uint8_t *req = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BFP_MAX_DATABASE_BYTES);
    CAND_ID *cands = (CAND_ID *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CAND_ID) * BFP_MAX_CANDIDATES);
    if (!req || !cands) {
        if (req) HeapFree(GetProcessHeap(), 0, req);
        if (cands) HeapFree(GetProcessHeap(), 0, cands);
        return WS_E_OUTOFMEMORY;
    }

    BFP_MATCH_REQUEST hdr;
    memset(&hdr, 0, sizeof(hdr));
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
            bytes + sizeof(BFP_MATCH_CANDIDATE) + rec.TemplateBlobSize <= BFP_MAX_DATABASE_BYTES) {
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
        }
    }
    HeapFree(GetProcessHeap(), 0, req);
    HeapFree(GetProcessHeap(), 0, cands);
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
    HRESULT hr = match_records(p, id, sub, &found_id, &found_sub, match);
    if (hr >= 0 && !(*match)) return WS_WINBIO_E_NO_MATCH;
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
        eng_log_hr("EngIdentifyFeatureSet BADARG", WS_E_INVALIDARG, 0);
        return WS_E_INVALIDARG;
    }
    BOOLEAN matched = FALSE;
    HRESULT hr = match_records(p, NULL, WINBIO_SUBTYPE_ANY, id, out_sub, &matched);
    HRESULT ret = (hr < 0) ? hr : (matched ? WS_S_OK : WS_WINBIO_E_UNKNOWN_ID);
    eng_log_hr("EngIdentifyFeatureSet", ret, matched ? 1U : 0U);
    return ret;
}

static HRESULT __stdcall EngCreateEnrollment(WS_WINBIO_PIPELINE *p) {
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    free_commit(ctx);
    BFP_BEGIN_ENROLL req = { (uint32_t)sizeof(req), WINBIO_SUBTYPE_NO_INFORMATION };
    HRESULT hr = send_vendor(p, IOCTL_BFP_BEGIN_ENROLL, &req, sizeof(req), NULL, 0, NULL);
    eng_log_hr("EngCreateEnrollment", hr, 0);
    if (hr >= 0) {
        ctx->enroll_active = TRUE;
        ctx->remaining = 12;
    }
    return hr;
}

static HRESULT __stdcall EngUpdateEnrollment(WS_WINBIO_PIPELINE *p, uint32_t *reject) {
    if (reject) *reject = 0;
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    BFP_ENROLL_STATUS st;
    memset(&st, 0, sizeof(st));
    HRESULT hr = send_vendor(p, IOCTL_BFP_UPDATE_ENROLL, NULL, 0, &st, sizeof(st), NULL);
    if (hr < 0) {
        eng_log_hr("EngUpdateEnrollment IOCTL_FAIL", hr, 0);
        return hr;
    }
    ctx->remaining = st.Remaining;
    if (st.WinBioHresult == WS_WINBIO_E_BAD_CAPTURE && reject) {
        *reject = st.RejectDetail ? st.RejectDetail : WINBIO_FP_POOR_QUALITY;
    }
    eng_log_hr("EngUpdateEnrollment", st.WinBioHresult, st.Remaining);
    return st.WinBioHresult;
}

static HRESULT __stdcall EngGetEnrollmentStatus(WS_WINBIO_PIPELINE *p, uint32_t *reject) {
    if (reject) *reject = 0;
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    return (ctx->remaining > 0) ? WS_WINBIO_I_MORE_DATA : WS_S_OK;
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
    if (!p || !p->EngineContext || !id) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    DWORD cap = (DWORD)(sizeof(BFP_ENROLL_COMMIT) + BFP_MAX_DATABASE_BYTES);
    uint8_t *out = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap);
    if (!out) return WS_E_OUTOFMEMORY;
    DWORD ret_sz = 0;
    HRESULT hr = send_vendor(p, IOCTL_BFP_COMMIT_ENROLL, NULL, 0, out, cap, &ret_sz);
    if (hr >= 0 && ret_sz > sizeof(BFP_ENROLL_COMMIT)) {
        BFP_ENROLL_COMMIT cm;
        memcpy(&cm, out, sizeof(cm));
        BFP_ENROLLMENT_RECORD rec = { cm.TemplateId, cm.FingerId };
        uint32_t idx_vec[1] = { 0 };
        WS_WINBIO_STORAGE_RECORD srec;
        memset(&srec, 0, sizeof(srec));
        srec.Identity = id;
        srec.SubFactor = sub;
        srec.IndexVector = idx_vec;
        srec.IndexElementCount = 1;
        srec.TemplateBlob = out + sizeof(BFP_ENROLL_COMMIT);
        srec.TemplateBlobSize = cm.DatabaseBytes;
        srec.PayloadBlob = (uint8_t *)&rec;
        srec.PayloadBlobSize = sizeof(rec);
        hr = p->StorageInterface->AddRecord(p, &srec);
        eng_log_hr("EngCommitEnrollment AddRecord", hr, cm.DatabaseBytes);
    } else {
        eng_log_hr("EngCommitEnrollment IOCTL", hr, ret_sz);
    }
    HeapFree(GetProcessHeap(), 0, out);
    ctx->enroll_active = FALSE;
    return hr;
}

static HRESULT __stdcall EngDiscardEnrollment(WS_WINBIO_PIPELINE *p) {
    if (!p || !p->EngineContext) return WS_E_INVALIDARG;
    WS_ENGINE_CTX *ctx = (WS_ENGINE_CTX *)p->EngineContext;
    free_commit(ctx);
    ctx->enroll_active = FALSE;
    return send_vendor(p, IOCTL_BFP_DISCARD_ENROLL, NULL, 0, NULL, 0, NULL);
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
