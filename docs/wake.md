# FPC1553 screen-off wake on sheng

## Collect a trace on WIN-SHENG

Run in native ARM64 PowerShell after booting the new driver. Read the protected log directly. The installer copies the legacy Public log to WinSheng's logs directory, so both copies can show the same old version.

```powershell
$dir = "$env:SystemRoot\System32\drivers"
Get-Service WbioSrvc
Get-Item "$dir\WinShengFpc.sys", "$dir\fpcsheng.elf" -ErrorAction Continue
Get-Content "$dir\winsheng_fpc.log" -Tail 80
```

1. Check for the new version at DriverEntry, START or DISP_ON. The display flags start at zero. An early file open can fail silently, and the next append at 64 KiB overwrites the old log. START normally shows `ready=1 aux=0x7`. The mask bits are 1 for display registration, 2 for the callback object and 4 for the referenced worker. A successful PnP start alone does not establish sensor readiness.
2. With the cover open, let the screen time out without touching the power button. Wait several seconds. Hold the sensor for half a second without pressing it. If needed, wake manually, then read the log again. Repeat with a brief tap and with a longer standby interval. Compare successive **cumulative** totals within one device lifetime.
3. Keep an enrolled finger on the sensor through display wake. Check that Windows Hello can unlock without a second touch. Repeat with an unenrolled finger and confirm that the session stays locked. Test enrollment and cancellation separately.

## Using the wake touch

The monitor records the time limit and sensor state when it confirms a touch. For up to 1.5 seconds from that confirmation, the idle worker leaves the detector armed for Windows Hello. The window does not restart when the screen turns on. The monitor stores no image or match result.

After the display turns on, a WBF verification or identification request can make one fresh capture while the same detector is armed, the IRQ is still high and the device remains in D0/S0. Windows Hello still requires a successful fingerprint match. Enrollment continues to require a lift. A late request, a released finger, a sensor reset or a partial capture returns to normal calibration and may require touching again. A power transition or cancellation during capture discards the result.

| Change in DISP_ON wake totals | Interpretation |
| --- | --- |
| `off` | Console display entered OFF. Dim counts as on. This signal alone cannot establish physical S0ix residency. |
| `armed`, `arm_fail` | OFF entries with a successful finger-down setup still recorded, and failed idle preparation attempts. Check TA load, ldob9, sensor init and down_setup errors. Software cannot verify rail retention during standby. |
| `blocked`, `d3`, `sleep` | Monitor unavailable at OFF, device away from D0, or system away from working state. The latter two count conditions at OFF and transitions while off. MMIO stays gated until successful power-up. |
| `stale`, `held` | IRQ already high at OFF, or subsequent high samples suppressed until release. Test both a power-button press and a display timeout. |
| `rearm`, `cleared` | Successful refresh commands for a pre-existing high, and intervals with a stable low after refresh. A command alone does not confirm release. |
| `rearm_skip`, `rearm_fail` | Busy or interrupted attempts, and sensor errors. A failed transfer leaves recovery to the next active window. |
| `polls`, `high`, `bounce` | GPIO 40 samples, high samples, and highs that went low before confirmation. With polling but no highs, compare a long hold against a tap. Confirm rail and IRQ timing with a hardware trace if both fail. |
| `cooldown`, `notified` | Confirmations suppressed within three seconds, and calls to ExNotifyCallback. There is no delivery acknowledgement. |

## Limits and ordering

PnP START attempts QTEE initialization independently of WBF. Sensor init ends in deep sleep. While awake, the worker issues FINGER_DOWN_SETUP under the QTEE lock when capture does not own the sensor. Idle failures get interruptible retries at 1, 2 and 4 seconds. A parked capture leaves an existing arm intact. A cold start with the display already off, or OFF during reset, finger-lost calibration or image acquisition, can leave that interval unarmed. Recovery waits for an awake D0/S0 window.

If IRQ is already high at OFF and stays high, an armed sensor can miss every subsequent touch. The worker may repeat FINGER_DOWN_SETUP in the existing session at 400 and 1200 ms, with a cutoff at 2 seconds. It requires uninterrupted D0/S0, the same display interval and detector, and an available QTEE lock. Enrollment, power transitions and pending recovery block the request. The monitor never loads firmware, resets the sensor or captures an image. After a successful refresh, two low samples are required before a newly debounced high can wake the display. Check that holding the power button contact through screen-off does not wake the tablet again.

The root device has no interrupt resource or autonomous platform wake route here. This driver samples GPIO while Windows schedules the worker. The nominal 50 ms poll and 10 ms confirmation can miss pulses shorter than 60 ms depending on phase, and scheduling can extend that window. A latched high is sampled at 100 ms. Verify standby power on the tablet. The monitor leaves the shared TLMM interrupt configuration untouched.

Both drivers create or open the permanent `\Callback\ShengFpcWake` object. Startup order is flexible. A notification before registration is lost. ShengKeys 2.3.1.0 checks the touch argument, stopping state, lid state including pending close, and a two-second throttle before queuing System Wake Up. If `notified` increases without a wake, check the listener, cover and HID path.
