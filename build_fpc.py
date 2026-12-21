#!/usr/bin/env python3
"""
build_fpc.py - Cross-compile WinShengFpc.sys (ARM64 WDM WBDI) and WinShengFpcEngine.dll
(ARM64 WBF Engine Adapter) using portable Zig (Clang + LLD + dlltool), generate catalog,
and package for Xiaomi Pad 6S Pro (sheng, Windows 11 ARM64).
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
from pathlib import Path


def find_zig(dev_root: Path) -> Path:
    for p in (dev_root / "tools").glob("zig-*/zig.exe"):
        if p.is_file():
            return p
    z = shutil.which("zig")
    if z:
        return Path(z)
    raise FileNotFoundError("zig.exe not found under _fp_dev/tools/zig-*/")


def make_import_lib(zig: Path, out_dir: Path, dll_name: str, symbols: list[str]) -> Path:
    base = dll_name.rsplit(".", 1)[0]
    def_path = out_dir / f"{base}.def"
    lib_path = out_dir / f"{base}.lib"
    lines = [f"LIBRARY {dll_name}", "EXPORTS"] + [f"  {s}" for s in symbols]
    def_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    subprocess.check_call([str(zig), "dlltool", "-m", "arm64", "-d", str(def_path), "-l", str(lib_path)])
    return lib_path


def verify_pe_arm64(path: Path, expect_subsystem: int) -> None:
    data = path.read_bytes()
    if data[:2] != b"MZ":
        raise RuntimeError(f"{path}: missing MZ")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise RuntimeError(f"{path}: missing PE")
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
    if machine != 0xAA64 or opt_magic != 0x20B or subsystem != expect_subsystem:
        raise RuntimeError(
            f"{path}: bad PE header machine=0x{machine:04X} magic=0x{opt_magic:04X} subsystem={subsystem}"
        )
    print(f"[OK] Verified ARM64 PE32+: {path.name} ({len(data):,} bytes, subsystem={subsystem})")


DRIVER_VERSION = "1.0.50.5"


def main() -> int:
    fpc_dir = Path(__file__).resolve().parent
    dev_root = fpc_dir.parent
    kit_root = Path(__import__("os").environ.get("SM8550KIT_DIR", str(dev_root / "SM8550Kit")))
    kit_inc = kit_root / "include"
    out_dir = fpc_dir / "out"
    obj_dir = out_dir / "obj"
    pkg_dir = out_dir / "WinShengFpc_pkg"
    obj_dir.mkdir(parents=True, exist_ok=True)
    saved_ta = None
    ta_in_pkg = pkg_dir / "fpcsheng.elf"
    if ta_in_pkg.is_file():
        saved_ta = ta_in_pkg.read_bytes()
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    pkg_dir.mkdir(parents=True, exist_ok=True)

    zig = find_zig(dev_root)
    print(f"[INFO] Using Zig/Clang toolchain: {zig}")

    # 1. Build import lib for ntoskrnl.exe (kernel)
    nt_syms = [
        "MmMapIoSpace", "MmUnmapIoSpace", "MmAllocateContiguousMemorySpecifyCache",
        "MmFreeContiguousMemorySpecifyCache", "MmGetPhysicalAddress",
        "ZwCreateFile", "ZwReadFile", "ZwWriteFile", "ZwFlushBuffersFile",
        "ZwDeviceIoControlFile", "ZwClose", "ZwQueryInformationFile", "ZwSetInformationFile",
        "KeDelayExecutionThread", "KeStallExecutionProcessor", "KeQueryPerformanceCounter",
        "KeInitializeEvent", "KeSetEvent", "KeWaitForSingleObject", "ZwWaitForSingleObject",
        "KeInitializeSpinLock", "KeAcquireSpinLockRaiseToDpc", "KeReleaseSpinLock",
        "IoAcquireCancelSpinLock", "IoReleaseCancelSpinLock", "IoCreateSystemThread",
        "IoCreateDevice", "IoDeleteDevice", "IoAttachDeviceToDeviceStack", "IoDetachDevice",
        "IoForwardIrpSynchronously", "IofCallDriver", "IofCompleteRequest",
        "IoRegisterDeviceInterface", "IoSetDeviceInterfaceState",
        "PoCallDriver", "PoStartNextPowerIrp",
        "PoRegisterPowerSettingCallback", "PoUnregisterPowerSettingCallback",
        "RtlInitUnicodeString", "RtlFreeUnicodeString",
        "ExAllocatePool2", "ExFreePoolWithTag",
        "PsCreateSystemThread", "PsTerminateSystemThread",
        "ObReferenceObjectByHandle", "ObfDereferenceObject",
        "ExCreateCallback", "ExNotifyCallback",
    ]
    nt_lib = make_import_lib(zig, obj_dir, "ntoskrnl.exe", nt_syms)

    # 2. Compile WinShengFpc.sys (freestanding ARM64 kernel driver)
    k_cflags = [
        str(zig), "cc",
        "-target", "aarch64-windows-gnu",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
        "-O2", "-Wall", "-Wextra",
        f"-I{kit_inc}",
        f"-I{fpc_dir / 'src'}",
    ]
    k_objs = []
    for src in (fpc_dir / "src" / "WinShengFpc.c", fpc_dir / "src" / "QteeFpc.c", fpc_dir / "src" / "QcomRpmh.c"):
        obj = obj_dir / (src.stem + ".obj")
        print(f"[CC] {src.name} -> {obj.name}")
        subprocess.check_call(k_cflags + ["-c", str(src), "-o", str(obj)])
        k_objs.append(str(obj))

    sys_out = pkg_dir / "WinShengFpc.sys"
    print(f"[LD] Linking {sys_out.name} via lld-link (exact SM8550Kit WDM flags)...")
    subprocess.check_call([
        str(zig), "lld-link",
        "/NOLOGO", "/DRIVER:WDM", "/SUBSYSTEM:NATIVE,10.00", "/OSVERSION:10.0",
        "/BASE:0x1C0000000", "/DYNAMICBASE", "/HIGHENTROPYVA", "/FIXED:NO",
        "/NXCOMPAT", "/TSAWARE:NO", "/INTEGRITYCHECK", "/INCREMENTAL:NO",
        "/ENTRY:DriverEntry",
        f"/OUT:{sys_out}",
        *k_objs,
        str(nt_lib),
    ])
    verify_pe_arm64(sys_out, expect_subsystem=1)

    # 3. Compile WinShengFpcEngine.dll (ARM64 WBF Engine Adapter DLL with full CRT, kernel32, and FORCE_INTEGRITY)
    eng_src = fpc_dir / "src" / "WinShengFpcEngine.c"
    dll_out = pkg_dir / "WinShengFpcEngine.dll"
    print(f"[CC+LD] {eng_src.name} -> {dll_out.name} (ARM64 shared DLL + UCRT/kernel32 + FORCE_INTEGRITY)...")
    subprocess.check_call([
        str(zig), "cc",
        "-target", "aarch64-windows-gnu",
        "-shared", "-O2", "-Wall", "-Wextra",
        f"-I{kit_inc}",
        f"-I{fpc_dir / 'src'}",
        str(eng_src),
        "-lkernel32",
        "-o", str(dll_out),
    ])
    verify_pe_arm64(dll_out, expect_subsystem=2)
    # Set IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x0080) in OptionalHeader.DllCharacteristics
    # before Authenticode signing (Set-AuthenticodeSignature recomputes PE CheckSum & signs it).
    dll_bytes = bytearray(dll_out.read_bytes())
    dll_pe = struct.unpack_from("<I", dll_bytes, 0x3C)[0]
    dll_chars = struct.unpack_from("<H", dll_bytes, dll_pe + 24 + 70)[0] | 0x0080
    struct.pack_into("<H", dll_bytes, dll_pe + 24 + 70, dll_chars)
    dll_out.write_bytes(bytes(dll_bytes))
    print(f"[OK] Set WinShengFpcEngine.dll DllCharacteristics=0x{dll_chars:04X} (FORCE_INTEGRITY enabled!)")

    # Clean linker-emitted .pdb/.lib from pkg_dir before catalog generation
    for extra in list(pkg_dir.glob("*.pdb")) + list(pkg_dir.glob("*.lib")):
        extra.unlink(missing_ok=True)

    # 4. Copy INF & generate/reuse test signing cert via Git's openssl.exe
    shutil.copy2(fpc_dir / "WinShengFpc.inf", pkg_dir / "WinShengFpc.inf")

    openssl_candidates = [
        shutil.which("openssl"),
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    ]
    openssl_exe = next((p for p in openssl_candidates if p and Path(p).is_file()), None)
    cert_dir = out_dir / "cert"
    cert_dir.mkdir(parents=True, exist_ok=True)
    key_pem = cert_dir / "winsheng_fpc_test.key"
    cert_pem = cert_dir / "winsheng_fpc_test.pem"
    cert_der = cert_dir / "winsheng_fpc_test.cer"
    cert_pfx = cert_dir / "winsheng_fpc_test.pfx"

    if openssl_exe:
        env = dict(**__import__("os").environ)
        env["PATH"] = str(Path(openssl_exe).parent) + ";" + env.get("PATH", "")
        if not (key_pem.is_file() and cert_pem.is_file() and cert_der.is_file() and cert_pfx.is_file()):
            cnf = cert_dir / "codesign.cnf"
            cnf.write_text(
                "[req]\n"
                "distinguished_name = dn\n"
                "x509_extensions = v3_codesign\n"
                "prompt = no\n"
                "[dn]\n"
                "CN = WinShengFpcTest2026\n"
                "[v3_codesign]\n"
                "basicConstraints = CA:FALSE\n"
                "keyUsage = digitalSignature\n"
                "extendedKeyUsage = codeSigning\n",
                encoding="ascii",
            )
            subprocess.check_call([
                openssl_exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_pem), "-out", str(cert_pem),
                "-days", "3650", "-sha256", "-config", str(cnf),
            ], env=env)
            subprocess.check_call([openssl_exe, "x509", "-in", str(cert_pem), "-outform", "DER", "-out", str(cert_der)], env=env)
            subprocess.check_call([
                openssl_exe, "pkcs12", "-export", "-out", str(cert_pfx),
                "-inkey", str(key_pem), "-in", str(cert_pem), "-passout", "pass:winsheng",
            ], env=env)
        shutil.copy2(cert_der, pkg_dir / "winsheng_fpc_test.cer")

        # Embedded Authenticode-sign WinShengFpc.sys and WinShengFpcEngine.dll via PowerShell (also updates PE CheckSum!)
        ps_sign = (
            f"$pw = ConvertTo-SecureString 'winsheng' -AsPlainText -Force; "
            f"$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{cert_pfx}', $pw); "
            f"$r1 = Set-AuthenticodeSignature -FilePath '{sys_out}' -Certificate $cert -HashAlgorithm SHA256; "
            f"$r2 = Set-AuthenticodeSignature -FilePath '{dll_out}' -Certificate $cert -HashAlgorithm SHA256; "
            f"Write-Host ('[OK] Embedded-signed .sys (' + $r1.Status + ') and .dll (' + $r2.Status + ')')"
        )
        subprocess.check_call(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_sign])

        # 5. Generate & CMS-sign WinShengFpc.cat via SM8550Kit make_cat.py (covers signed .sys, .dll, .inf)
        make_cat = kit_root / "tools" / "make_cat.py"
        if make_cat.is_file():
            subprocess.check_call([
                sys.executable, str(make_cat),
                str(pkg_dir), str(pkg_dir / "WinShengFpc.cat"),
                str(cert_pem), str(key_pem),
            ], env=env)
    else:
        print("[WARN] openssl.exe not found; skipping test-signing and .cat generation.")

    # 6. Write tablet installation & clean-upgrade helper script
    install_bat = pkg_dir / "install_on_tablet.bat"
    install_bat.write_text(
        "@echo off\r\n"
        "setlocal EnableExtensions\r\n"
        "net session >nul 2>&1\r\n"
        "if errorlevel 1 (\r\n"
        "    powershell -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "    exit /b 0\r\n"
        ")\r\n"
        "cd /d \"%~dp0\"\r\n"
        f"echo === WinShengFpc v{DRIVER_VERSION} Clean Upgrade Installer ===\r\n"
        "echo [1/6] Stopping WbioSrvc (force-kill if stuck) and removing old WinShengFpc devices/DriverStore...\r\n"
        "net stop WbioSrvc >nul 2>&1\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \""
        "$s = Get-CimInstance Win32_Service -Filter \\\"Name='WbioSrvc'\\\" -ErrorAction SilentlyContinue; "
        "if ($s -and $s.ProcessId -gt 0) { Stop-Process -Id $s.ProcessId -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500 }; "
        "Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.HardwareID -contains 'ROOT\\SHENG_FPC' } | ForEach-Object { Write-Host ('  removing ' + $_.InstanceId); pnputil /remove-device $_.InstanceId /force | Out-Null }; "
        "$lines = pnputil /enum-drivers; $cur = $null; "
        "foreach ($l in $lines) { "
        "  if ($l -match '(oem\\d+\\.inf)') { $cur = $Matches[1] } "
        "  if ($cur -and ($l -match 'winshengfpc\\.inf')) { Write-Host ('  deleting old ' + $cur); pnputil /delete-driver $cur /uninstall /force | Out-Null; $cur = $null } "
        "}\"\r\n"
        "del /F /Q C:\\Windows\\System32\\drivers\\winsheng_fpc.log C:\\Users\\Public\\winsheng_fpc.log >nul 2>&1\r\n"
        "echo [2/6] Copying fpcsheng.elf and WinShengFpcEngine.dll (rename-if-locked)...\r\n"
        "if exist fpcsheng.elf copy /Y fpcsheng.elf C:\\Windows\\System32\\drivers\\fpcsheng.elf >nul\r\n"
        "if not exist C:\\Windows\\System32\\WinBioPlugins mkdir C:\\Windows\\System32\\WinBioPlugins\r\n"
        "if exist C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll (\r\n"
        "    del /F /Q C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll.old >nul 2>&1\r\n"
        "    move /Y C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll.old >nul 2>&1\r\n"
        ")\r\n"
        "copy /Y \"%~dp0WinShengFpcEngine.dll\" C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll\r\n"
        "echo [3/6] Installing test certificate...\r\n"
        "if exist winsheng_fpc_test.cer (\r\n"
        "    certutil -addstore -f ROOT winsheng_fpc_test.cer >nul\r\n"
        "    certutil -addstore -f TrustedPublisher winsheng_fpc_test.cer >nul\r\n"
        ")\r\n"
        f"echo [4/6] Installing WinShengFpc.inf v{DRIVER_VERSION} and creating ROOT\\SHENG_FPC...\r\n"
        "pnputil /add-driver \"%~dp0WinShengFpc.inf\" /install\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0create_root_dev.ps1\"\r\n"
        "echo [5/6] Restarting WbioSrvc...\r\n"
        "net start WbioSrvc >nul 2>&1\r\n"
        "timeout /t 2 /nobreak >nul\r\n"
        "echo [6/6] Verification:\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \""
        "$p='C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll'; "
        "Write-Host ('  EngineDLL size=' + (Get-Item $p).Length); "
        "Add-Type 'using System;using System.Runtime.InteropServices;public class L{[DllImport(\\\"kernel32.dll\\\",SetLastError=true,CharSet=CharSet.Unicode)]public static extern IntPtr LoadLibrary(string s);}'; "
        "$h=[L]::LoadLibrary($p); Write-Host ('  LoadLibrary=' + $h + ' err=' + [Runtime.InteropServices.Marshal]::GetLastWin32Error()); "
        "Get-WinEvent -LogName 'Microsoft-Windows-Biometrics/Operational' -MaxEvents 4 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ('  [Wbio ' + $_.Id + '] ' + ($_.Message -replace '\\r?\\n',' ')) }\"\r\n"
        "echo.\r\n"
        "pause\r\n",
        encoding="ascii",
    )

    create_dev_ps1 = pkg_dir / "create_root_dev.ps1"
    create_dev_ps1.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        "$existing = Get-PnpDevice -InstanceId 'ROOT\\BIOMETRIC\\*' -ErrorAction SilentlyContinue | Where-Object { $_.HardwareID -contains 'ROOT\\SHENG_FPC' }\n"
        "if ($existing) { Write-Host '[OK] ROOT\\SHENG_FPC already exists.'; exit 0 }\n"
        "Add-Type -TypeDefinition @'\n"
        "using System;\n"
        "using System.Runtime.InteropServices;\n"
        "public class DevCreator {\n"
        "  [DllImport(\"setupapi.dll\", SetLastError=true, CharSet=CharSet.Unicode)]\n"
        "  public static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid ClassGuid, IntPtr hwndParent);\n"
        "  [DllImport(\"setupapi.dll\", SetLastError=true, CharSet=CharSet.Unicode)]\n"
        "  public static extern bool SetupDiCreateDeviceInfo(IntPtr DeviceInfoSet, string DeviceName, ref Guid ClassGuid, string DeviceDescription, IntPtr hwndParent, uint CreationFlags, ref SP_DEVINFO_DATA DeviceInfoData);\n"
        "  [DllImport(\"setupapi.dll\", SetLastError=true, CharSet=CharSet.Unicode)]\n"
        "  public static extern bool SetupDiSetDeviceRegistryProperty(IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, uint Property, byte[] PropertyBuffer, uint PropertyBufferSize);\n"
        "  [DllImport(\"setupapi.dll\", SetLastError=true)]\n"
        "  public static extern bool SetupDiCallClassInstaller(uint InstallFunction, IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData);\n"
        "  [DllImport(\"setupapi.dll\", SetLastError=true)]\n"
        "  public static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);\n"
        "  [StructLayout(LayoutKind.Sequential)]\n"
        "  public struct SP_DEVINFO_DATA { public uint cbSize; public Guid ClassGuid; public uint DevInst; public IntPtr Reserved; }\n"
        "  public static void Create(string hwId) {\n"
        "    Guid cls = new Guid(\"53D29EF7-377C-4D14-864B-EB3A85769359\");\n"
        "    IntPtr set = SetupDiCreateDeviceInfoList(ref cls, IntPtr.Zero);\n"
        "    var data = new SP_DEVINFO_DATA(); data.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVINFO_DATA));\n"
        "    if (!SetupDiCreateDeviceInfo(set, \"Biometric\", ref cls, \"Xiaomi Pad 6S Pro FPC1553\", IntPtr.Zero, 1, ref data))\n"
        "      throw new System.ComponentModel.Win32Exception();\n"
        "    byte[] bytes = System.Text.Encoding.Unicode.GetBytes(hwId + \"\\0\\0\");\n"
        "    if (!SetupDiSetDeviceRegistryProperty(set, ref data, 1, bytes, (uint)bytes.Length))\n"
        "      throw new System.ComponentModel.Win32Exception();\n"
        "    if (!SetupDiCallClassInstaller(0x19, set, ref data))\n"
        "      throw new System.ComponentModel.Win32Exception();\n"
        "    SetupDiDestroyDeviceInfoList(set);\n"
        "  }\n"
        "}\n"
        "'@\n"
        "[DevCreator]::Create('ROOT\\SHENG_FPC')\n"
        "pnputil /scan-devices\n"
        "Write-Host '[OK] Created ROOT\\SHENG_FPC and triggered PnP scan.'\n",
        encoding="utf-8",
    )

    reload_bat = pkg_dir / "reload_driver.bat"
    reload_bat.write_text(
        "@echo off\r\n"
        "setlocal EnableExtensions\r\n"
        "net session >nul 2>&1\r\n"
        "if errorlevel 1 (\r\n"
        "    powershell -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "    exit /b 0\r\n"
        ")\r\n"
        "cd /d \"%~dp0\"\r\n"
        "echo === WinShengFpc Hot-Reload (No Reboot) ===\r\n"
        "net stop WbioSrvc >nul 2>&1\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \""
        "$s = Get-CimInstance Win32_Service -Filter \\\"Name='WbioSrvc'\\\" -ErrorAction SilentlyContinue; "
        "if ($s -and $s.ProcessId -gt 0) { Stop-Process -Id $s.ProcessId -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 400 }; "
        "$d = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.HardwareID -contains 'ROOT\\SHENG_FPC' }; "
        "if ($d) { $d | ForEach-Object { Write-Host ('  restarting ' + $_.InstanceId); pnputil /restart-device $_.InstanceId } } else { Write-Host '  [WARN] ROOT\\SHENG_FPC not found, run install_on_tablet.bat first.' }\"\r\n"
        "if exist \"%~dp0WinShengFpcEngine.dll\" (\r\n"
        "    del /F /Q C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll.old >nul 2>&1\r\n"
        "    move /Y C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll.old >nul 2>&1\r\n"
        "    copy /Y \"%~dp0WinShengFpcEngine.dll\" C:\\Windows\\System32\\WinBioPlugins\\WinShengFpcEngine.dll >nul\r\n"
        ")\r\n"
        "del /F /Q C:\\Windows\\System32\\drivers\\winsheng_fpc.log C:\\Users\\Public\\winsheng_fpc.log >nul 2>&1\r\n"
        "net start WbioSrvc >nul 2>&1\r\n"
        "timeout /t 2 /nobreak >nul\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \""
        "Get-WinEvent -LogName 'Microsoft-Windows-Biometrics/Operational' -MaxEvents 3 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ('  [Wbio ' + $_.Id + '] ' + ($_.Message -replace '\\r?\\n',' ')) }\"\r\n"
        "echo [OK] Hot-reload complete! No reboot needed.\r\n"
        "pause\r\n",
        encoding="ascii",
    )

    grab_bat = pkg_dir / "grab_logs.bat"
    grab_bat.write_text(
        "@echo off\r\n"
        "cd /d \"%~dp0\"\r\n"
        "if exist C:\\Windows\\System32\\drivers\\winsheng_fpc.log copy /Y C:\\Windows\\System32\\drivers\\winsheng_fpc.log \"%~dp0winsheng_fpc.log\"\r\n"
        "echo [OK] Copied logs to %~dp0\r\n"
        "pause\r\n",
        encoding="ascii",
    )

    if saved_ta is not None:
        (pkg_dir / "fpcsheng.elf").write_bytes(saved_ta)
        print(f"[OK] Preserved fpcsheng.elf ({len(saved_ta):,} bytes)")

    print(f"\n[OK] Package built at: {pkg_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
