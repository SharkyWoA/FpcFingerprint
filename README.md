# FpcFingerprint

> [!CAUTION]
> **分发声明：请勿将本项目及其发布文件发布或转载至酷安，严禁使用任何中国的网盘进行分发。**

> [!NOTE]
> **Status / 状态：Placeholder（占位仓库 / WIP）** — 本仓库用于承接小米平板 6S Pro (`sheng`, SM8550) 侧边指纹传感器在 Windows 11 ARM64 下的独立驱动开发（WBDI / Windows Hello），目前尚未开始正式代码提交。

FPC (`fpc1020` / FPC1553) side-mounted fingerprint sensor driver (WBDI / Windows Hello Biometric) for Windows 11 ARM64 on Xiaomi Pad 6S Pro (`sheng`, Qualcomm SM8550).

## Planned Scope

- Standalone fingerprint sensor driver separated from `QcomSensors` TLMM IRQ/reset bring-up (`GPIO 40` IRQ / `GPIO 41` active-low RESET)
- Sensor transport / TEE or SPI interface bring-up & Windows Biometric Driver Interface (WBDI) integration for Windows Hello

Part of [`SharkyWoA/SharkyWoA-sheng`](https://github.com/SharkyWoA/SharkyWoA-sheng).

## License

This project is free software: you can redistribute it and/or modify it under the terms of the **GNU Affero General Public License** as published by the Free Software Foundation, either **version 3** of the License, or (at your option) any later version (`AGPL-3.0-or-later`).

This program is distributed in the hope that it will be useful, but **WITHOUT ANY WARRANTY**; without even the implied warranty of **MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE**. See the [LICENSE](LICENSE) file for the full GNU Affero General Public License v3.0 text.
