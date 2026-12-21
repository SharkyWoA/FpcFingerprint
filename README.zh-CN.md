# FpcFingerprint

[English](README.md) | 中文

> [!CAUTION]
> **分发声明：请勿将本项目及其发布文件发布或转载至酷安，严禁使用任何中国的网盘进行分发。**

小米平板 6S Pro（`sheng`）FPC1553 指纹传感器的 Windows 11 ARM64 WBDI 内核驱动（`WinShengFpc.sys`）与 WBF 引擎适配器（`WinShengFpcEngine.dll`）。

## 主要功能

- 经 QTEE TA 实现原生 Windows Hello 指纹录入与解锁（需从设备固件提取 `fpcsheng.elf`）
- 配合 ShengKeys [息屏唤醒](docs/wake.md)，手指保持接触时可一次完成唤醒和 Windows Hello 验证
- 息屏时暂停指纹采集，继续监测唤醒信号。指纹模板库采用原子更新。

作为子模块集成于 [SharkyWoA-sheng](https://github.com/SharkyWoA/SharkyWoA-sheng)。

## 许可证

本项目采用 **GNU Affero General Public License v3.0 或更高版本（`AGPL-3.0-or-later`）** 开源，详见 [LICENSE](LICENSE)。
