/* SPDX-License-Identifier: Apache-2.0 */
/* Deterministic monitor waits with fake Windows events, power IRPs and GPIO. */
#include <assert.h>
#include <stdio.h>
#include "sm8550_tlmm.h"

static int locked, reads, notices, exited, joined, closed, signals, resume;
static BOOLEAN gpio, armed;
static int log_count, arm_logs, prepares, failures;
static BOOLEAN mock_read(volatile void *base, uint32_t pin) {
    assert(locked && base && pin == SHENG_GPIO_FPC_IRQ);
    ++reads;
    return gpio;
}
#define sm8550_gpio_read mock_read
#include "WinShengFpc.c"

static FPC_DEV_EXT ex;
static int tick, scenario, phase, interrupt_stage, fail_ref, object;
static int contact_case, display_resume, power_starts, forwards;
enum stale_test {
    STALE_HELD, STALE_RELEASE, STALE_GLITCH, STALE_BUSY, STALE_FAILURE,
    STALE_D3, STALE_ON, STALE_ENROLL, STALE_SERIAL, STALE_LATE, STALE_SLEEP, STALE_DURING_D3
};
static enum stale_test stale_case;
static int rearm_calls;
static ULONG arm_serial;
static PIRP forwarded;
static PKSTART_ROUTINE worker;
static DEVICE_OBJECT dev = {.DeviceExtension = &ex};
static NTSTATUS power(ULONG type, ULONG state, NTSTATUS result) {
    IO_STACK_LOCATION stack[3] = {0};
    IRP irp = {0};
    irp.Tail.CurrentStackLocation = &stack[1];
    stack[1].MinorFunction = IRP_MN_SET_POWER;
    stack[1].Parameters.Power.Type = type;
    stack[1].Parameters.Power.State = state;
    assert(dispatch_power(&dev, &irp) == STATUS_PENDING);
    if (state == 1) {
        assert(ex.active_io == 1 && !fpc_wake_monitor_allowed(&ex));
        assert(stack[0].CompletionRoutine == (PVOID)fpc_power_up_complete);
        assert(stack[0].Control == 0xe0);
        irp.PendingReturned = 1;
        irp.IoStatus.Status = result;
        fpc_power_up_complete(&dev, &irp, stack[0].Context);
        assert(!ex.active_io && (stack[1].Control & 1));
    }
    return result;
}
static void pnp(UCHAR minor) {
    IO_STACK_LOCATION stack[2] = {0};
    IRP irp = {0};
    irp.Tail.CurrentStackLocation = stack;
    stack->MinorFunction = minor;
    assert(dispatch_pnp(&dev, &irp) == STATUS_SUCCESS);
}
KIRQL KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK p) {
    assert(!locked && p == &ex.state_lock);
    locked = 1;
    return 0;
}
void KeReleaseSpinLock(PKSPIN_LOCK p, KIRQL k) {
    assert(locked);
    locked = 0;
}
void KeInitializeEvent(PKEVENT e, ULONG t, BOOLEAN b) {
    assert(e == &ex.wake_exited && !b && t == NotificationEvent);
    exited = 0;
}
LONG KeSetEvent(PKEVENT e, KPRIORITY p, BOOLEAN b) {
    if (e == &ex.wake_exited)
        exited = 1;
    else {
        assert(e == &ex.wake_event);
        signals++;
    }
    return 0;
}
NTSTATUS PsTerminateSystemThread(NTSTATUS st) {
    assert(exited && !locked);
    return 0;
}
NTSTATUS PsCreateSystemThread(PHANDLE h, ULONG a, PVOID o, HANDLE p, PVOID id, PKSTART_ROUTINE fn, PVOID c) {
    assert(a == SYNCHRONIZE && c == &ex);
    worker = fn;
    *h = &object;
    return 0;
}
NTSTATUS ObReferenceObjectByHandle(HANDLE h, ULONG a, PVOID t, UCHAR m, PVOID *out, PVOID info) {
    assert(h == &object && a == SYNCHRONIZE);
    if (fail_ref) return STATUS_UNSUCCESSFUL;
    *out = &object;
    return 0;
}
NTSTATUS ZwWaitForSingleObject(HANDLE h, BOOLEAN alert, PLARGE_INTEGER tm) {
    assert(h == &object && exited && !closed && !alert && !tm);
    joined = 1;
    return 0;
}
NTSTATUS ZwClose(HANDLE h) {
    assert(h == &object && (!fail_ref || joined));
    closed = 1;
    return 0;
}
static void display(ULONG v) { fpc_disp_callback(NULL, &v, sizeof(v), &ex); }
static void check_contact(void) {
    ULONG epoch = 0;
    assert(phase == 3 && !fpc_wake_contact_remaining_ms(&ex));
    display(1); /* Synchronous resume inside the wake notification. */
    assert(display_resume == 1 && !resume && fpc_wake_contact_remaining_ms(&ex) == FPC_WAKE_CONTACT_MS);
    switch (contact_case) {
    case 1:
        tick += FPC_WAKE_CONTACT_MS - 1;
        assert(fpc_wake_contact_remaining_ms(&ex) == 1);
        ++tick;
        break;
    case 2: ++arm_serial; break;
    case 3: ex.enroll_active = TRUE; break;
    case 4: gpio = FALSE; break;
    case 5: display(0); display(1); break;
    }
    if (contact_case >= 1 && contact_case <= 5) {
        assert(!fpc_wake_contact_remaining_ms(&ex) && !fpc_begin_wake_capture(&ex, &epoch));
        return;
    }
    assert(fpc_begin_wake_capture(&ex, &epoch) && !fpc_begin_wake_capture(&ex, &epoch));
    assert(fpc_wake_capture_current(&ex, epoch, TRUE));
    if (!contact_case) {
        assert(fpc_end_wake_transaction(&ex, epoch) && !fpc_wake_contact_remaining_ms(&ex));
        assert(!fpc_begin_wake_capture(&ex, &epoch));
        return;
    }
    ULONG type = contact_case == 6 ? DevicePowerState : SystemPowerState;
    ULONG state = type == DevicePowerState ? PowerDeviceD3 : 3;
    IO_STACK_LOCATION stack[3] = {0};
    IRP irp = {0};
    irp.Tail.CurrentStackLocation = &stack[1];
    stack[1].MinorFunction = IRP_MN_SET_POWER;
    stack[1].Parameters.Power.Type = type;
    stack[1].Parameters.Power.State = state;
    assert(dispatch_power(&dev, &irp) == STATUS_PENDING);
    assert(type == DevicePowerState ? ex.in_d3 : ex.in_sleep);
    assert(!power_starts && !forwards && (stack[1].Control & SL_PENDING_RETURNED));
    assert(!fpc_wake_capture_current(&ex, epoch, FALSE) && !fpc_read_irq(&ex));
    assert(!fpc_end_wake_transaction(&ex, epoch) && !ex.wake_transaction && !ex.deferred_power[type]);
    assert(!ex.forwarding_power && power_starts == 1 && forwards == 1 && forwarded == &irp);
    assert(stack[0].MinorFunction == IRP_MN_SET_POWER && !stack[0].Control);
    assert(stack[0].Parameters.Power.Type == type && stack[0].Parameters.Power.State == state);
}
void ExNotifyCallback(PVOID o, PVOID a, PVOID b) {
    assert(!locked && fpc_wake_monitor_allowed(&ex) && o == ex.wake_cb_obj && (ULONG_PTR)a == 1);
    notices++;
    if (scenario == 13) check_contact();
    if (scenario == 14) {
        assert((stale_case == STALE_RELEASE || stale_case == STALE_BUSY) && notices == 1);
        assert(ex.wake_stats.cleared == 1 && phase == (stale_case == STALE_BUSY ? 16 : 8));
    }
}
static IRP rearm_irp;
static IO_STACK_LOCATION rearm_stack[3];
int qtee_fpc_rearm_stale(FPC_DEV_EXT *e, ULONG epoch, ULONG serial) {
    assert(scenario == 14 && !locked && e == &ex && ex.wake_transaction);
    assert(gpio && armed && !e->enroll_active && serial == arm_serial);
    assert(fpc_stale_rearm_current(e, epoch, serial));
    assert(!fpc_stale_rearm_current(e, epoch + 1U, serial));
    assert(!fpc_stale_rearm_current(e, epoch, serial + 1U));
    assert(rearm_calls < 2 && tick == (rearm_calls ? 1200 : 400));
    ++rearm_calls;
    if (stale_case == STALE_BUSY && rearm_calls == 1) return -16;
    if (stale_case == STALE_FAILURE) {
        armed = FALSE;
        return -5;
    }
    if (stale_case == STALE_DURING_D3) {
        rearm_irp.Tail.CurrentStackLocation = &rearm_stack[1];
        rearm_stack[1].MinorFunction = IRP_MN_SET_POWER;
        rearm_stack[1].Parameters.Power.Type = DevicePowerState;
        rearm_stack[1].Parameters.Power.State = PowerDeviceD3;
        assert(dispatch_power(&dev, &rearm_irp) == STATUS_PENDING);
        assert(ex.in_d3 && !power_starts && !forwards && !fpc_stale_rearm_current(e, epoch, serial));
        return -16;
    }
    ++arm_serial;
    return 0;
}

static void stale_poll(int ms) {
    assert(!ex.wake_transaction);
    int start = stale_case == STALE_BUSY ? 12 : 4;
    if ((stale_case == STALE_RELEASE || stale_case == STALE_BUSY) && phase > start) {
        int sample = phase - start;
        if (sample <= 2) {
            assert(ms == 100 && !ex.wake_stats.cleared);
            gpio = FALSE;
        } else if (sample <= 4) {
            assert(ms == (sample == 3 ? 50 : 10) && ex.wake_stats.cleared == 1 && !notices);
        } else {
            assert(notices == 1);
            ex.wake_stopping = TRUE;
        }
        return;
    }
    assert(!notices && ms == 100);
    if (phase == 4) {
        switch (stale_case) {
        case STALE_D3: power(DevicePowerState, PowerDeviceD3, 0); break;
        case STALE_SLEEP: power(SystemPowerState, 3, 0); break;
        case STALE_ON: display(1); break;
        case STALE_ENROLL: ex.enroll_active = TRUE; break;
        case STALE_SERIAL: ++arm_serial; break;
        case STALE_LATE: tick += 2100; break;
        default: break;
        }
    }
    if (stale_case == STALE_GLITCH && (phase == 5 || phase == 13)) gpio = FALSE;
    if (phase == 40) ex.wake_stopping = TRUE;
}
static void transition(void) {
    switch (scenario) {
    case 1:
        power(DevicePowerState, PowerDeviceD3, 0);
        break;
    case 2:
        power(SystemPowerState, 3, 0);
        break;
    case 3:
        pnp(IRP_MN_STOP_DEVICE);
        break;
    case 4:
        pnp(IRP_MN_SURPRISE_REMOVAL);
        break;
    case 5: {
        ULONG v = 1;
        fpc_disp_callback(NULL, &v, sizeof(v), &ex);
        break;
    }
    case 6:
        ex.tlmm_va = NULL;
        break;
    case 7:
        ex.wake_stopping = TRUE;
        break;
    case 8:
        display(1);
        display(0);
        break;
    }
}
LARGE_INTEGER KeQueryPerformanceCounter(PLARGE_INTEGER freq) {
    if (freq)
        freq->QuadPart = 1000;
    else if (scenario && interrupt_stage == 3)
        transition();
    return (LARGE_INTEGER){.QuadPart = tick + 1};
}
NTSTATUS KeWaitForSingleObject(PVOID o, ULONG r, UCHAR m, BOOLEAN a, PLARGE_INTEGER t) {
    assert(!locked && !a);
    if (o == &ex.wake_exited || o == &object) {
        assert(!t && signals && ex.wake_stopping && ex.wake_cb_obj && ex.tlmm_va);
        worker(&ex);
        assert(exited);
        if (o == &object) joined = 1;
        return 0;
    }
    assert(o == &ex.wake_event);
    if (!t) {
        assert(!fpc_wake_monitor_allowed(&ex) || (!armed && !fpc_capture_busy(&ex)));
        if (scenario == 9 && !ex.wake_stats.off) {
            assert(prepares == 3 && armed && !log_count);
            gpio = FALSE;
            display(0);
            return 0;
        }
        ex.wake_stopping = TRUE;
        return 0;
    }
    assert(++phase < 200);
    int ms = (int)(-t->QuadPart / 10000);
    tick += ms;
    gpio = TRUE;
    if (scenario == 9) {
        if (phase <= 2) {
            assert(!ex.in_s0ix && ms == (phase == 1 ? 1000 : 2000));
        } else if (phase == 5) {
            assert(notices == 1 && !log_count);
            display(1);
            return 0;
        }
    } else if (scenario == 10) {
        /* Stale high at OFF, release, then a fresh short contact. */
        if (phase == 2) {
            assert(!notices);
            gpio = FALSE;
        }
        if (phase == 5) {
            assert(notices == 1);
            ex.wake_stopping = TRUE;
        }
    } else if (scenario == 11) {
        if (phase == 4) ex.wake_stopping = TRUE;
    } else if (scenario == 12) {
        assert(!ex.in_s0ix && phase <= 3 && ms == (1000 << (phase - 1)));
    } else if (scenario == 13) {
        assert(phase <= 3 && !notices);
        if (phase == 2) ++arm_serial; /* Require two samples from the same arm. */
    } else if (scenario == 14) {
        stale_poll(ms);
    } else if (scenario) {
        if (phase > 2) {
            ex.wake_stopping = TRUE;
            return 0;
        }
        assert(ms == (phase == 1 ? 50 : 10));
        if (phase == interrupt_stage) transition();
    } else {
        if (phase == 2) gpio = FALSE;
        if (phase == 3) assert(!notices && ms == 50);
        if (phase == 5) assert(notices == 1 && ms == 100);
        if (phase == 40) {
            assert(notices == 1);
            gpio = FALSE;
        }
        if (phase == 43) {
            assert(notices == 2);
            ex.wake_stopping = TRUE;
        }
    }
    return STATUS_TIMEOUT;
}
BOOLEAN qtee_fpc_wake_armed(void) { return armed; }
ULONG qtee_fpc_arm_serial(void) { return arm_serial; }
void qtee_fpc_set_suspended(BOOLEAN b) {}
BOOLEAN qtee_fpc_prepare_wake(FPC_DEV_EXT *e, ULONG *delay_ms) {
    assert(!locked && !e->in_s0ix && fpc_mmio_allowed(e) && !fpc_capture_busy(e));
    *delay_ms = 0;
    armed = ++prepares > failures;
    return armed;
}
void qtee_fpc_log(const char *msg) {
    assert(!locked && !ex.in_s0ix);
    if (__builtin_strstr(msg, "DISP_ON wake totals"))
        ++log_count;
    else {
        assert(__builtin_strstr(msg, "detection armed"));
        ++arm_logs;
    }
    puts(msg);
}
void qtee_fpc_notify_resume(void) { resume++; }
void qtee_fpc_notify_display_resume(void) { display_resume++; }
void qtee_fpc_wake_waiters(void) {}
void qtee_fpc_set_s0ix(BOOLEAN b) {}
void qtee_fpc_set_display_off(BOOLEAN b) {}
NTSTATUS PoCallDriver(PDEVICE_OBJECT d, PIRP i) {
    assert(!locked);
    ++forwards;
    assert(!ex.wake_transaction && forwards == power_starts);
    if (scenario == 13) assert(ex.forwarding_power);
    forwarded = i;
    return STATUS_PENDING;
}
void PoStartNextPowerIrp(PIRP i) { assert(!locked && !ex.wake_transaction); ++power_starts; }
NTSTATUS IofCallDriver(PDEVICE_OBJECT d, PIRP i) {
    assert(!locked);
    return 0;
}
void IofCompleteRequest(PIRP i, UCHAR b) {}
void ObfDereferenceObject(PVOID o) { assert(joined); }
void IoDetachDevice(PDEVICE_OBJECT d) {}
void IoDeleteDevice(PDEVICE_OBJECT d) { assert(joined && !ex.tlmm_va && !ex.wake_cb_obj); }
void MmUnmapIoSpace(PVOID v, SIZE_T n) { assert(joined && !ex.wake_cb_obj); }
void qtee_fpc_shutdown(void) {}
NTSTATUS KeDelayExecutionThread(UCHAR m, BOOLEAN a, PLARGE_INTEGER t) {
    assert(0);
    return 0;
}
NTSTATUS IoSetDeviceInterfaceState(PUNICODE_STRING u, BOOLEAN on) { return 0; }
void RtlFreeUnicodeString(PUNICODE_STRING u) {}
NTSTATUS PoUnregisterPowerSettingCallback(PVOID h) { return 0; }
NTSTATUS PoRegisterPowerSettingCallback(PDEVICE_OBJECT d, const void *g, PPOWER_SETTING_CALLBACK cb, PVOID c,
                                        PVOID *h) {
    return 0;
}
BOOLEAN IoForwardIrpSynchronously(PDEVICE_OBJECT d, PIRP i) { return 1; }
PVOID MmMapIoSpace(PHYSICAL_ADDRESS a, SIZE_T n, ULONG c) { return &object; }
BOOLEAN qtee_fpc_ensure_ready(FPC_DEV_EXT *e) { return 1; }
void qtee_fpc_log_kv(const char *s, int64_t a, uint64_t b) {}
static void setup(void) {
    tick = phase = reads = notices = signals = joined = exited = closed = resume = 0;
    prepares = failures = log_count = arm_logs = 0;
    display_resume = power_starts = forwards = 0;
    arm_serial = 1;
    forwarded = NULL;
    armed = TRUE;
    ex = (FPC_DEV_EXT){.disp_reg = &object,
                       .started = 1,
                       .in_s0ix = 1,
                       .tlmm_va = (void *)&object,
                       .wake_thread = &object,
                       .wake_cb_obj = (void *)&dev};
}
int main(void) {
    WS_WINBIO_CAPTURE_PARAMETERS p = { .PayloadSize = sizeof(p), .Purpose = WINBIO_PURPOSE_VERIFY };
    assert(fpc_wake_request(&p, sizeof(p)));
    p.Purpose = WINBIO_PURPOSE_IDENTIFY;
    assert(fpc_wake_request(&p, sizeof(p)));
    assert(!fpc_wake_request(NULL, 0) && !fpc_wake_request(&p, sizeof(p) - 1));
    p.PayloadSize = sizeof(p) + 1;
    assert(!fpc_wake_request(&p, sizeof(p)));
    p.PayloadSize = sizeof(p);
    p.Purpose |= WINBIO_PURPOSE_ENROLL;
    assert(!fpc_wake_request(&p, sizeof(p)));
    puts("PASS only complete verification and identification requests can use a wake touch");
    setup();
    fpc_wake_monitor_thread(&ex);
    assert(exited && notices == 2 && ex.wake_stats.notified == 2 && reads == 42);
    assert(ex.wake_stats.bounce == 1 && ex.wake_stats.held && ex.wake_stats.high == 40);
    puts("PASS bounce, held-high through cooldown, low re-arm");
    for (scenario = 1; scenario <= 7; ++scenario)
        for (interrupt_stage = 1; interrupt_stage <= 3; ++interrupt_stage) {
            setup();
            fpc_wake_monitor_thread(&ex);
            assert(!notices && exited && reads == interrupt_stage - 1);
            if (scenario <= 4) assert(!fpc_read_irq(&ex) && !fpc_set_reset(&ex, 1, 0));
        }
    puts("PASS 21 transitions at poll, debounce and pre-notify");
    setup();
    scenario = 8;
    interrupt_stage = 3;
    fpc_wake_monitor_thread(&ex);
    assert(!notices && ex.wake_stats.stale == 1);
    puts("PASS coalesced display transitions invalidate debounce");
    scenario = 13;
    interrupt_stage = 0;
    for (contact_case = 0; contact_case <= 7; ++contact_case) {
        setup();
        fpc_wake_monitor_thread(&ex);
        assert(exited && notices == 1);
    }
    puts("PASS one-shot contact, expiry, re-arm, enrollment, lift, display cycle and deferred D3/sleep");
    setup();
    scenario = 9;
    ex.in_s0ix = FALSE;
    armed = FALSE;
    failures = 2;
    fpc_wake_monitor_thread(&ex);
    assert(log_count == 1 && arm_logs == 1 && ex.wake_stats.arm_fail == 2 && ex.wake_stats.armed == 1);
    puts("PASS WBF idle, bounded awake retry, counters flushed only on display-on");
    setup();
    scenario = 12;
    ex.in_s0ix = FALSE;
    armed = FALSE;
    failures = 10;
    fpc_wake_monitor_thread(&ex);
    assert(!log_count && !arm_logs && prepares == 4 && ex.wake_stats.arm_fail == 4);
    puts("PASS no recurring timer after bounded retries");
    setup();
    scenario = 10;
    ex.in_s0ix = FALSE;
    gpio = TRUE;
    display(0);
    fpc_wake_monitor_thread(&ex);
    assert(ex.wake_stats.stale && ex.wake_stats.held && notices == 1);
    puts("PASS ignore pre-existing high until release");
    scenario = 14;
    for (stale_case = STALE_HELD; stale_case <= STALE_DURING_D3; ++stale_case) {
        setup();
        rearm_calls = 0;
        ex.in_s0ix = FALSE;
        gpio = TRUE;
        display(0);
        fpc_wake_monitor_thread(&ex);
        assert(exited && ex.wake_stats.stale == 1 && !ex.wake_transaction);
        assert(notices == (stale_case == STALE_RELEASE || stale_case == STALE_BUSY));
        assert(ex.wake_stats.cleared == (ULONG)notices);
        switch (stale_case) {
        case STALE_HELD: case STALE_GLITCH:
            assert(rearm_calls == 2 && ex.wake_stats.rearm == 2);
            break;
        case STALE_RELEASE: case STALE_BUSY:
            assert(rearm_calls == (stale_case == STALE_BUSY ? 2 : 1) && ex.wake_stats.rearm == 1);
            break;
        case STALE_FAILURE:
            assert(rearm_calls == 1 && !armed && ex.wake_stats.rearm_fail == 1);
            break;
        case STALE_DURING_D3:
            assert(rearm_calls == 1 && power_starts == 1 && forwards == 1 && forwarded == &rearm_irp);
            assert(!ex.forwarding_power && !ex.deferred_power[DevicePowerState]);
            break;
        default:
            assert(!rearm_calls && !ex.wake_stats.rearm);
            break;
        }
    }
    puts("PASS bounded stale IRQ repair, stable low, fresh touch debounce, busy retry and TA failure");
    puts("PASS stale repair blocked by power, display, enrollment, serial changes and late polling");
    setup();
    scenario = 11;
    armed = FALSE;
    fpc_wake_monitor_thread(&ex);
    assert(!prepares && !notices && !phase && !reads);
    setup();
    armed = FALSE;
    ex.capture_in_flight = 1;
    fpc_wake_monitor_thread(&ex);
    assert(!prepares && !notices && ex.wake_stats.high == 3);
    puts("PASS no setup or wake on unarmed high during standby");
    setup();
    power(DevicePowerState, 4, 0);
    power(SystemPowerState, 3, 0);
    assert(ex.wake_stats.d3 == 1 && ex.wake_stats.sleep == 1);
    power(DevicePowerState, 1, STATUS_UNSUCCESSFUL);
    assert(ex.in_d3);
    power(DevicePowerState, 1, 0);
    assert(!fpc_wake_monitor_allowed(&ex));
    power(SystemPowerState, 1, 0);
    assert(fpc_wake_monitor_allowed(&ex) && resume == 2);
    puts("PASS D3/sleep, failed and pending D0, S0 completion");
    setup();
    ex.wake_thread = NULL;
    fail_ref = 1;
    fpc_start_wake_monitor(&ex);
    assert(joined && closed && !ex.wake_thread && ex.wake_stopping && !reads);
    puts("PASS reference failure event and handle join");
    fail_ref = 0;
    joined = closed = 0;
    pnp(IRP_MN_STOP_DEVICE);
    int n = signals;
    pnp(IRP_MN_START_DEVICE);
    assert(signals > n && fpc_wake_monitor_allowed(&ex));
    pnp(IRP_MN_REMOVE_DEVICE);
    assert(joined && closed && !ex.wake_thread && !ex.wake_cb_obj);
    puts("PASS retry on screen-off START, REMOVE joins before release");
}
