===============================================================================
       LegacyBridge - Windows 7 / 32-bit & 16-bit Compatibility Suite
===============================================================================

Designed specifically to run legacy 32-bit Windows 7, Windows XP, and 16-bit 
applications on modern 64-bit Windows 10 and Windows 11 without requiring 
heavy, complicated Virtual Machines.

-------------------------------------------------------------------------------
1. QUICK START (3 EASY STEPS)
-------------------------------------------------------------------------------
1. Open "LegacyBridge.exe" (or double-click "Run_Diagnostic_And_Fixer.bat").
2. Drag and drop your old application's .exe (or installer Setup.exe) onto the
   window, or click "Browse...".
3. The tool will automatically inspect the file and display the exact diagnosis:
   - Click "▶ TEST RUN APPLICATION NOW" to test it with optimal fixes applied.
   - Click "⭐ Create 1-Click Desktop Shortcut for Father" to place an icon on
     his Desktop that always launches the app seamlessly with all fixes active!

-------------------------------------------------------------------------------
2. WHY DO OLD APPS FAIL ON MODERN 64-BIT WINDOWS 10 / 11?
-------------------------------------------------------------------------------
Here are the 5 root causes why apps that worked on 32-bit Windows 7 fail today,
and how LegacyBridge solves each one:

[1] THE APP (OR ITS INSTALLER) IS ACTUALLY 16-BIT CODE:
    - Reason: 32-bit Windows 7 still had NTVDM (Virtual DOS Machine), allowing
      it to run 16-bit Windows 3.1/95 binaries and early InstallShield installers.
      64-bit Windows physically lacks NTVDM, showing: "This app can't run on your PC".
    - Solution: LegacyBridge bundles WineVDM (OTVDM). It translates 16-bit calls 
      directly into 32-bit Windows calls in real-time. No VM needed!

[2] LEGACY DIRECTDRAW / 256-COLOR GRAPHICS INCOMPATIBILITY:
    - Reason: Windows 10/11 WDDM display drivers dropped hardware support for 
      DirectDraw (DirectX 1 to 7) and 8-bit/16-bit color palettes. Games crash,
      show rainbow/black screens, or run at an unplayable 1 frame per second.
    - Solution: LegacyBridge includes "cnc-ddraw". Clicking "Inject DirectDraw
      Wrapper" drops a modern translation layer that renders the app through 
      Direct3D 11 or OpenGL in crisp high resolution (1080p/4K) at 60 FPS.

[3] HIGH DPI SCALING & STRICT UAC PERMISSIONS:
    - Reason: Old apps were built for 96 DPI displays and assumed write access to
      C:\Program Files\. On modern 1080p/4K screens, text is blurry or microscopic,
      and UAC blocks configuration saves.
    - Solution: LegacyBridge configures the Windows 7 SP1 Compatibility Layer,
      High-DPI GDI scaling, and administrator elevation shims.

[4] MISSING LEGACY RUNTIMES & ACTIVEX CONTROLS:
    - Reason: Windows 10/11 does not pre-install DirectX 9.0c, DirectPlay,
      .NET 3.5, or Visual Basic 6 OCX controls (like MSCOMCTL.OCX).
    - Solution: The "Runtimes" folder contains 1-click batch scripts to enable
      DirectPlay, .NET 3.5, and register 32-bit OCX/DLL files into SysWOW64.

[5] 32-BIT KERNEL DRIVERS OR SECUROM/SAFEDISC DRM:
    - Reason: 64-bit Windows kernels strictly prohibit loading 32-bit kernel drivers.
    - Solution: If an app relies on 32-bit kernel drivers, click "Run in Disposable 
      Windows Sandbox" for an isolated, zero-overhead virtual environment that 
      mounts the app folder in seconds.

-------------------------------------------------------------------------------
3. SHARING WITH YOUR FATHER OR ANOTHER PC
-------------------------------------------------------------------------------
You have two great ways to share:

OPTION A (Recommended for a single app):
- In LegacyBridge, click "Export Standalone Portable Folder".
- It creates a dedicated folder containing the target app, all necessary 
  compatibility wrappers, and a "START_<AppName>.bat" launcher.
- Put this exported folder on a USB flash drive or email it. Your father can 
  just double-click the "START" file anywhere!

OPTION B (The full toolkit):
- Copy or zip this entire "LegacyBridge" folder and give it to him.
- It contains everything self-contained:
  * LegacyBridge.exe  - Main graphical launcher & inspector
  * Engine\winevdm\   - Complete 16-bit WineVDM engine
  * Wrappers\cnc-ddraw\ - Complete DirectDraw 60 FPS HD wrapper
  * Runtimes\         - Feature enabling & OCX registration scripts

Everything is 100% portable, requires no external installations, and leaves
no unnecessary clutter on the computer.
===============================================================================
