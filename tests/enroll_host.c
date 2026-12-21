/* SPDX-License-Identifier: Apache-2.0 */
/* Run the actual WDM dispatch and engine against deterministic TA and I/O replies. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "WinShengFpc.c"
#undef TRUE
#undef FALSE
#include "WinShengFpcEngine.c"

static FPC_DEV_EXT ex = {.started = TRUE};
static DEVICE_OBJECT dev = {.DeviceExtension = &ex};
static int owner, other, sample_rc, discard_rc, commit_rc, commits, discards, saves;
static DWORD remaining, error, pending_bytes, fault;
static PKSTART_ROUTINE worker;
static PIRP pending;
static uint8_t marker[FPC_DB_MARKER_SIZE];
static int lock, cancel_lock, gate, fail_create;

KIRQL KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK p) { assert(!lock); lock = 1; return 0; }
void KeReleaseSpinLock(PKSPIN_LOCK p, KIRQL k) { assert(lock); lock = 0; }
void IoAcquireCancelSpinLock(PKIRQL k) { assert(!cancel_lock); cancel_lock = 1; *k = 0; }
void IoReleaseCancelSpinLock(KIRQL k) { assert(cancel_lock); cancel_lock = 0; }
void IofCompleteRequest(PIRP i, UCHAR priority) { assert(!lock && !cancel_lock); }
NTSTATUS IoCreateSystemThread(PVOID o, PHANDLE h, ULONG a, POBJECT_ATTRIBUTES oa,
                              HANDLE proc, PVOID id, PKSTART_ROUTINE fn, PVOID arg) {
    assert(!pending && o == &dev && (oa->Attributes & OBJ_KERNEL_HANDLE));
    if (fail_create) return STATUS_INSUFFICIENT_RESOURCES;
    *h = &dev;
    worker = fn;
    pending = arg;
    return 0;
}
static void run_worker(void) {
    PIRP irp = pending;
    pending = NULL;
    worker(irp);
    assert(!irp->CancelRoutine);
}
NTSTATUS ZwClose(HANDLE h) { return 0; }
NTSTATUS KeWaitForSingleObject(PVOID e, ULONG r, UCHAR m, BOOLEAN a, PLARGE_INTEGER t) {
    if (e == &ex.session_gate) { assert(!gate); gate = 1; }
    else { assert(e == &ex.capture_exit && gate && pending && ex.cancel_flag); run_worker(); }
    return 0;
}
LONG KeSetEvent(PKEVENT e, KPRIORITY p, BOOLEAN b) {
    if (e == &ex.session_gate) { assert(gate); gate = 0; }
    return 0;
}
NTSTATUS KeDelayExecutionThread(UCHAR m, BOOLEAN a, PLARGE_INTEGER t) { return 0; }
LARGE_INTEGER KeQueryPerformanceCounter(PLARGE_INTEGER f) { return (LARGE_INTEGER){0}; }
PVOID ExAllocatePool2(ULONG64 flags, SIZE_T n, ULONG tag) { return calloc(1,n); }
void ExFreePoolWithTag(PVOID p, ULONG tag) { free(p); }
void qtee_fpc_log_kv(const char *s, int64_t n, uint64_t aux) {}
void qtee_fpc_wake_waiters(void) {}
BOOLEAN qtee_fpc_wake_armed(void) { return FALSE; }
BOOLEAN qtee_fpc_ensure_ready(FPC_DEV_EXT *e) { assert(!fpc_capture_busy(e)); return TRUE; }
int32_t qtee_fpc_capture_finger(FPC_DEV_EXT *e, volatile LONG *flag, volatile const BOOLEAN *cancel,
                                BOOLEAN wake, BOOLEAN strict, uint32_t ms, uint32_t *detail) {
    assert(fpc_capture_busy(e) && strict && !wake);
    return 0; /* simulate success racing cancellation */
}
int32_t qtee_fpc_begin_enroll(FPC_DEV_EXT *e) {
    assert(gate && !e->enroll_active);
    fpc_set_enrolling(e,TRUE);
    return 0;
}
int32_t qtee_fpc_enroll_sample(uint32_t *rem) { *rem = remaining; return sample_rc; }
int32_t qtee_fpc_discard_enroll(void) {
    ++discards;
    fpc_set_enrolling(&ex,FALSE);
    return discard_rc;
}
int32_t qtee_fpc_end_enroll_and_export(uint32_t *fid, uint8_t **db, uint32_t *size) {
    ++commits;
    if (commit_rc) return commit_rc;
    *fid = 42;
    *db = marker;
    *size = sizeof(marker);
    fpc_set_enrolling(&ex,FALSE);
    return 0;
}
void qtee_fpc_free_blob(void *p) {}
int32_t qtee_fpc_identify_loaded(volatile uint8_t *v, const uint8_t *b, uint32_t n,
        const uint32_t *ids, uint32_t count, BOOLEAN prune, uint32_t *fid, uint32_t *reject) {
    assert(0);
    return -1;
}

static IRP cap;
static IO_STACK_LOCATION stack;
static union { uint64_t align; uint8_t bytes[128]; } data;
static void start(void) {
    cap = (IRP){0};
    stack = (IO_STACK_LOCATION){.FileObject=&owner, .DeviceObject=&dev};
    cap.Tail.CurrentStackLocation = &stack;
    cap.AssociatedIrp.SystemBuffer = data.bytes;
    WS_WINBIO_CAPTURE_PARAMETERS *params = (void *)data.bytes;
    params->Purpose = WINBIO_PURPOSE_ENROLL;
    params->PayloadSize = sizeof(*params);
    stack.Parameters.DeviceIoControl.IoControlCode = IOCTL_BIOMETRIC_CAPTURE_DATA;
    stack.Parameters.DeviceIoControl.InputBufferLength = sizeof(*params);
    stack.Parameters.DeviceIoControl.OutputBufferLength = sizeof(data.bytes);
    assert(dispatch_ioctl(&dev,&cap) == STATUS_PENDING);
    if (!fail_create) assert(cap.CancelRoutine);
}
static NTSTATUS call(DWORD code, void *buf, DWORD in, DWORD out, DWORD *bytes) {
    IO_STACK_LOCATION sp = {.FileObject=&owner,.DeviceObject=&dev};
    IRP irp = {0};
    irp.Tail.CurrentStackLocation = &sp;
    irp.AssociatedIrp.SystemBuffer = buf;
    sp.Parameters.DeviceIoControl.IoControlCode = code;
    sp.Parameters.DeviceIoControl.InputBufferLength = in;
    sp.Parameters.DeviceIoControl.OutputBufferLength = out;
    NTSTATUS st = dispatch_ioctl(&dev,&irp);
    *bytes = irp.IoStatus.Information;
    return st;
}
static void cleanup(void *file, UCHAR major) {
    IO_STACK_LOCATION sp = {.FileObject=file,.MajorFunction=major};
    IRP irp = {0};
    irp.Tail.CurrentStackLocation = &sp;
    assert(!dispatch_create_close(&dev,&irp));
}
HANDLE GetProcessHeap(void) { return &owner; }
LPVOID HeapAlloc(HANDLE h, DWORD flags, SIZE_T n) { return calloc(1,n); }
BOOL HeapFree(HANDLE h, DWORD flags, LPVOID p) { free(p); return TRUE; }
HANDLE CreateEventW(LPVOID a, BOOL manual, BOOL signalled, const uint16_t *name) {
    assert(manual && !signalled);
    return &dev;
}
BOOL CloseHandle(HANDLE h) { assert(h == &dev); return TRUE; }
DWORD GetLastError(void) { return error; }
BOOL GetOverlappedResult(HANDLE h, WS_OVERLAPPED *ov, DWORD *n, BOOL wait) {
    assert(wait && ov->hEvent == &dev);
    *n = pending_bytes;
    return TRUE;
}
BOOL DeviceIoControl(HANDLE h, DWORD code, LPVOID in, DWORD ni, LPVOID out, DWORD no, DWORD *n, LPVOID ov) {
    assert(((WS_OVERLAPPED *)ov)->hEvent == &dev);
    if (fault && no) {
        memset(out,0,no);
        *n = fault == 1 ? 0 : no;
        if (fault == 3) { *(DWORD *)out = no-1; *n = no-1; }
        return TRUE;
    }
    if (call(code,out ? out : in,ni,no,n)) { error = 31; return FALSE; }
    if (!no) return TRUE;
    pending_bytes = *n;
    *n = 0;
    error = 997;
    return FALSE;
}
static HRESULT add(WS_WINBIO_PIPELINE *p, WS_WINBIO_STORAGE_RECORD *r) {
    assert(r->TemplateBlobSize == sizeof(marker));
    return ++saves == 1 ? WS_WINBIO_E_DEVICE_FAILURE : WS_S_OK;
}
static WS_WINBIO_STORAGE_INTERFACE storage = {.AddRecord=add};
static WS_WINBIO_PIPELINE p = {.SensorHandle=&owner,.StorageInterface=&storage};
static void accept(void) {
    start();
    run_worker();
    WS_WINBIO_CAPTURE_DATA *out = (void *)data.bytes;
    BFP_CAPTURE_BIR *b = (void *)out->CaptureDataBytes;
    assert(!out->WinBioHresult && b->Header.HeaderVersion == 0x11 &&
           b->Header.PatronHeaderVersion == 0x11 && b->Header.ValidFields == 0x17c0);
    assert(!EngAcceptSampleData(&p,(void *)out->CaptureDataBytes,out->CaptureDataSize,4,NULL));
}
static void tap(int rc, DWORD rem, HRESULT expected, DWORD detail) {
    sample_rc = rc;
    remaining = rem;
    accept();
    DWORD reject = 99;
    assert(EngUpdateEnrollment(&p,&reject) == expected && reject == detail);
    reject = 99;
    assert(EngGetEnrollmentStatus(&p,&reject) == expected && reject == detail);
}
int main(void) {
    ex.fdo = &dev;
    WS_WINBIO_IDENTITY id = {0};
    assert(!EngAttach(&p));
    assert(EngGetEnrollmentStatus(&p,NULL) == WS_WINBIO_E_INVALID_DEVICE_STATE);
    assert(!EngCreateEnrollment(&p));
    assert(EngCommitEnrollment(&p,&id,1,NULL,0) < 0 && !commits);
    tap(8,26,WS_WINBIO_E_BAD_CAPTURE,10);
    for (int n=25; n>=3; --n) {
        tap(n == 14 ? 8 : 1,n,WS_WINBIO_I_MORE_DATA,0);
        if (n == 17) tap(9,n,WS_WINBIO_E_BAD_CAPTURE,8);
        if (n == 3) tap(8,n,WS_WINBIO_E_BAD_CAPTURE,10);
    }
    tap(9,0,WS_WINBIO_E_BAD_CAPTURE,8);
    tap(-5,0,WS_WINBIO_E_DEVICE_FAILURE,0);
    assert(EngUpdateEnrollment(&p,NULL) == WS_WINBIO_E_INVALID_DEVICE_STATE);
    accept();
    assert(EngAcceptSampleData(&p,NULL,0,4,NULL) < 0 && EngUpdateEnrollment(&p,NULL) < 0);
    for (fault=1; fault<=3; ++fault) tap(0,0,WS_WINBIO_E_DEVICE_FAILURE,0);
    fault = 0;
    puts("PASS 25->3 progress, rc=8/9, TA errors, consumed tokens, short/zero UPDATE and status");
    tap(0,0,WS_S_OK,0);
    for (fault=1; fault<=3; ++fault) assert(EngCommitEnrollment(&p,&id,1,NULL,0) < 0 && !saves);
    fault = 0;
    commit_rc = -5;
    assert(EngCommitEnrollment(&p,&id,1,NULL,0) < 0 && ex.enroll_active);
    commit_rc = 0;
    assert(EngCommitEnrollment(&p,&id,1,NULL,0) < 0 && saves == 1);
    assert(!EngCommitEnrollment(&p,&id,1,NULL,0) && saves == 2 && commits == 2);
    assert(EngGetEnrollmentStatus(&p,NULL) == WS_WINBIO_E_INVALID_DEVICE_STATE);
    puts("PASS rc=0/rem=0, malformed COMMIT, persistence retry and AddRecord retry without second END");
    assert(!EngCreateEnrollment(&p));
    DWORD bytes;
    BFP_ENROLL_STATUS st;
    assert(!call(IOCTL_BFP_UPDATE_ENROLL,&st,0,sizeof(st),&bytes) && st.WinBioHresult < 0);
    fail_create = 1;
    start();
    assert(!cap.CancelRoutine && !ex.capture_in_flight && !ex.active_io &&
           cap.IoStatus.Status == STATUS_INSUFFICIENT_RESOURCES);
    fail_create = 0;
    start();
    uint32_t busy[32];
    assert(!call(IOCTL_BIOMETRIC_CAPTURE_DATA,busy,0,sizeof(busy),&bytes));
    assert((int32_t)busy[1] == WS_WINBIO_E_DATA_COLLECTION_IN_PROGRESS);
    WS_WINBIO_BLANK_PAYLOAD reset;
    assert(!call(IOCTL_BIOMETRIC_RESET,&reset,0,4,&bytes) && bytes==4 && reset.PayloadSize==8 && pending);
    assert(!call(IOCTL_BIOMETRIC_RESET,&reset,0,8,&bytes) && bytes==8 && !reset.WinBioHresult);
    assert(!pending && !ex.has_capture && !ex.enroll_active && !ex.active_io);
    assert(!EngClearContext(&p) && !EngCreateEnrollment(&p));
    start();
    cap.Cancel = TRUE;
    IoAcquireCancelSpinLock(&cap.CancelIrql);
    ((VOID (*)(PDEVICE_OBJECT,PIRP))cap.CancelRoutine)(&dev,&cap);
    run_worker();
    assert(cap.IoStatus.Status == STATUS_CANCELLED && !ex.has_capture);
    start();
    cleanup(&other,IRP_MJ_CLEANUP);
    assert(pending && ex.enroll_active);
    cleanup(&owner,IRP_MJ_CLEANUP);
    assert(!pending && !ex.enroll_active && !ex.has_capture);
    cleanup(&owner,IRP_MJ_CLOSE);
    puts("PASS 8-byte RESET, capture contention, cancellation and owner-only cleanup");
    assert(!EngClearContext(&p) && !EngCreateEnrollment(&p));
    int before = discards;
    assert(!call(IOCTL_BFP_BEGIN_ENROLL,NULL,0,0,&bytes) && discards==before+1);
    discard_rc = -112;
    assert(EngDiscardEnrollment(&p)<0 && EngGetEnrollmentStatus(&p,NULL)<0);
    discard_rc = 0;
    assert(!EngClearContext(&p) && EngGetEnrollmentStatus(&p,NULL)==WS_WINBIO_E_INVALID_DEVICE_STATE);
    assert(!EngCreateEnrollment(&p) && !EngDetach(&p) && !ex.enroll_active && !p.EngineContext);
    puts("PASS stale BEGIN, failed DISCARD, ClearContext and Detach");
}
