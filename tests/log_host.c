/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <stdio.h>
#include "QteeFpc.c"
LARGE_INTEGER KeQueryPerformanceCounter(PLARGE_INTEGER f) {
    if (f) f->QuadPart = 1000;
    return (LARGE_INTEGER){.QuadPart=200};
}
static int opens, writes, closes, transition;
void RtlInitUnicodeString(PUNICODE_STRING u, const WCHAR *w) {}
NTSTATUS ZwCreateFile(PHANDLE h, ULONG a, POBJECT_ATTRIBUTES o, PIO_STATUS_BLOCK i, PLARGE_INTEGER l, ULONG f,
                      ULONG s, ULONG d, ULONG c, PVOID b, ULONG n) {
    assert(fpc_active());
    ++opens;
    *h = &opens;
    if (transition == 1) g_fpc.in_s0ix = 1;
    return 0;
}
NTSTATUS ZwQueryInformationFile(HANDLE h, PIO_STATUS_BLOCK i, PVOID p, ULONG n, ULONG c) {
    assert(fpc_active());
    if (transition == 2 || transition == 3) g_fpc.disp_off = 1;
    if (transition >= 3) ((PFILE_STANDARD_INFORMATION)p)->EndOfFile.QuadPart = FPC_LOG_MAX_BYTES;
    return 0;
}
NTSTATUS ZwWriteFile(HANDLE h, HANDLE e, PVOID a, PVOID c, PIO_STATUS_BLOCK i, PVOID b, ULONG n,
                     PLARGE_INTEGER p, PULONG k) {
    assert(fpc_active());
    ++writes;
    return 0;
}
NTSTATUS ZwClose(HANDLE h) {
    ++closes;
    return 0;
}
int main(void) {
    assert(capture_budget(0, 30000) == 30000); /* unattended */
    assert(capture_budget(350, 30000) == 150 && capture_budget(200, 30000) == 0);
    g_fpc.suspended = 1;
    qtee_fpc_log("D3");
    g_fpc.suspended = 0;
    g_fpc.disp_off = 1;
    qtee_fpc_log("test");
    g_fpc.in_s0ix = 1;
    g_fpc.disp_off = 0;
    qtee_fpc_log_kv("test", 1, 2);
    assert(!opens && !writes);
    for (transition = 1; transition <= 3; transition++) {
        g_fpc.in_s0ix = g_fpc.disp_off = 0;
        qtee_fpc_log("test");
        assert(opens == transition && !writes && closes == opens);
    }
    g_fpc.in_s0ix = g_fpc.disp_off = 0;
    qtee_fpc_log("test");
    assert(opens == 5 && writes == 1 && closes == 5);
    puts("PASS logging suppressed in S0ix, display off, and transitions during open, query and rollover");
}
