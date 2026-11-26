# 🌉 LegacyBridge — Windows 7 / 32-bit & 16-bit Compatibility Suite

![Status: Experimental](https://img.shields.io/badge/Status-Experimental%20%2F%20Utility-f59e0b?style=flat)
![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11-3b82f6?style=flat)
![Language: C#](https://img.shields.io/badge/Language-C%23%20WinForms-68217a?style=flat)

> **⚠️ Experimental Windows Compatibility Tool:** Diagnostic GUI wrapper built in C# (`LegacyBridge.cs`) to diagnose and launch legacy 16-bit, DirectDraw, and Windows 7/XP 32-bit applications on modern 64-bit Windows 10/11 without full virtual machines.

---

## ✨ What It Solves

- **16-Bit Installers & Executables**: Pairs with external `Engine/winevdm/` (`otvdm.exe`) when present.
- **DirectDraw / 256-Color Games**: Pairs with external `Wrappers/cnc-ddraw/` to render through Direct3D 11 / OpenGL at native resolutions.
- **High-DPI & Compatibility Layer Shims**: Applies Windows 7 SP1 compatibility flags, DPI overrides, and administrator manifest shims.
- **Windows Sandbox Integration**: Generates disposable `.wsb` configs for kernel-driver or legacy DRM isolation.

---

## 🛠️ Build from Source

Compile `LegacyBridge.cs` with the built-in .NET Framework C# compiler (`csc.exe`) on Windows:

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /out:LegacyBridge.exe /win32manifest:app.manifest LegacyBridge.cs
```

*(Compiled binaries and external `Engine/` / `Wrappers/` / `Runtimes/` bundles are excluded from git; see `README_QUICK_START.txt` for runtime usage.)*
