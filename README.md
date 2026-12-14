# FpcFingerprint

English | [中文](README.zh-CN.md)

> [!CAUTION]
> **分发声明：请勿将本项目及其发布文件发布或转载至酷安，严禁使用任何中国的网盘进行分发。**

Windows 11 ARM64 WBDI fingerprint driver (`WinShengFpc.sys`) and WBF Engine Adapter (`WinShengFpcEngine.dll`) for FPC1553 on Xiaomi Pad 6S Pro (`sheng`).

## Features

- Native Windows Hello fingerprint enrollment and unlock via QTEE TA (`fpcsheng.elf` required from device firmware)
- S0ix display-off capture parking and atomic template database persistence

Built as part of [SharkyWoA-sheng](https://github.com/SharkyWoA/SharkyWoA-sheng).

## License

Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE).
