# FpcFingerprint (`WinShengFpc`)

> [!CAUTION]
> **分发声明：请勿将本项目及其发布文件发布或转载至酷安，严禁使用任何中国的网盘进行分发。**

Native ARM64 Windows 11 WBDI Fingerprint Driver (`WinShengFpc.sys`) and Windows Biometric Framework (WBF) Engine Adapter (`WinShengFpcEngine.dll`) for the side-mounted FPC1553 sensor on **Xiaomi Pad 6S Pro 12.4 (`sheng`, Qualcomm SM8550)**.

## Architecture

- **`WinShengFpc.sys`**: Freestanding ARM64 WDM WBDI driver (`ROOT\SHENG_FPC`) exposing `GUID_DEVINTERFACE_BIOMETRIC_READER` to `WbioSrvc`.
  - Controls `GPIO 40` (IRQ) and `GPIO 41` (active-low RESET) via SM8550 TLMM, plus `ldob9` (`3.3V` NPM) via AOP `cmd-db` + `APPS_RSC` RPMh.
  - Communicates directly with Qualcomm QTEE (`fpcsheng` TA and `keymaster64` Gatekeeper) over SMCInvoke + SHMBridge, acquiring RPMB listener `0x2000` only transiently during enrollment authorization to coexist cleanly with `NanosicKeyboard`.
  - Persists the encrypted multi-finger template database atomically to `C:\Windows\System32\drivers\winsheng_fpc.db` (with `.bak` fallback) and writes capped (64 KiB) diagnostic logs to `C:\Windows\System32\drivers\winsheng_fpc.log`.
- **`WinShengFpcEngine.dll`**: WBF Engine Adapter (`C:\Windows\System32\WinBioPlugins\WinShengFpcEngine.dll`, built with `FORCE_INTEGRITY`) bridging `WbioSrvc` to vendor `IOCTL_BFP_*` commands.

## Firmware Requirement

`fpcsheng.elf` (or `fpcsheng.mbn`) is proprietary Xiaomi/FPC/Qualcomm firmware and is **not** distributed in this repository. Copy it from your device's vendor firmware partition to:

```text
C:\Windows\System32\drivers\fpcsheng.elf
```

## Build & Install

Requires `SM8550Kit` (`SM8550KIT_DIR` env var or `../SM8550Kit`) and Zig/Clang:

```powershell
python build_fpc.py
```

The packaged driver (`WinShengFpc.sys`, `WinShengFpcEngine.dll`, `WinShengFpc.inf`, `WinShengFpc.cat`, and `install_on_tablet.bat`) is generated under `out/WinShengFpc_pkg/`.

Part of [`SharkyWoA/SharkyWoA-sheng`](https://github.com/SharkyWoA/SharkyWoA-sheng).

## License

This project is free software: you can redistribute it and/or modify it under the terms of the **GNU Affero General Public License** as published by the Free Software Foundation, either **version 3** of the License, or (at your option) any later version (`AGPL-3.0-or-later`).

This program is distributed in the hope that it will be useful, but **WITHOUT ANY WARRANTY**; without even the implied warranty of **MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE**. See the [LICENSE](LICENSE) file for the full GNU Affero General Public License v3.0 text.
