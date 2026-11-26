using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Drawing;
using System.Diagnostics;
using System.Windows.Forms;
using Microsoft.Win32;

namespace LegacyBridge
{
    public enum AppArch
    {
        Unknown,
        Dos16,
        Win16NE,
        Win32x86,
        Win64x64,
        NonExecutable
    }

    public class AppAnalysisResult
    {
        public string FilePath { get; set; }
        public string FileName { get; set; }
        public AppArch Architecture { get; set; }
        public string Subsystem { get; set; }
        public bool UsesDirectDraw { get; set; }
        public bool UsesDirect3D { get; set; }
        public bool UsesVB6 { get; set; }
        public bool UsesVCPlusPlus { get; set; }
        public bool UsesLegacyDB { get; set; }
        public bool HasManifest { get; set; }
        public List<string> ImportedDlls { get; set; }
        public List<string> MissingDependencies { get; set; }
        public string CurrentCompatLayer { get; set; }
        public bool HasDirectDrawWrapper { get; set; }

        public AppAnalysisResult()
        {
            ImportedDlls = new List<string>();
            MissingDependencies = new List<string>();
        }
    }

    public static class PeScanner
    {
        public static AppAnalysisResult AnalyzeFile(string path)
        {
            var res = new AppAnalysisResult
            {
                FilePath = path,
                FileName = Path.GetFileName(path),
                Architecture = AppArch.Unknown,
                Subsystem = "Unknown"
            };

            if (!File.Exists(path)) return res;

            byte[] data;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    data = new byte[Math.Min(fs.Length, 10 * 1024 * 1024)]; // Read up to 10MB
                    fs.Read(data, 0, data.Length);
                }
            }
            catch
            {
                return res;
            }

            if (data.Length < 64 || data[0] != 0x4D || data[1] != 0x5A) // "MZ"
            {
                res.Architecture = AppArch.NonExecutable;
                return res;
            }

            uint e_lfanew = BitConverter.ToUInt32(data, 0x3C);
            if (e_lfanew >= data.Length - 4)
            {
                res.Architecture = AppArch.Dos16;
                res.Subsystem = "16-bit DOS";
                return res;
            }

            ushort sig16 = BitConverter.ToUInt16(data, (int)e_lfanew);
            if (sig16 == 0x454E) // "NE" - 16-bit Windows / OS/2
            {
                res.Architecture = AppArch.Win16NE;
                res.Subsystem = "16-bit Windows (NE)";
                ScanDllNamesFast(data, res);
                CheckMissing(res, path);
                return res;
            }

            uint sig32 = BitConverter.ToUInt32(data, (int)e_lfanew);
            if (sig32 == 0x00004550) // "PE\0\0"
            {
                int coffOffset = (int)e_lfanew + 4;
                ushort machine = BitConverter.ToUInt16(data, coffOffset);
                if (machine == 0x014C) res.Architecture = AppArch.Win32x86;
                else if (machine == 0x8664) res.Architecture = AppArch.Win64x64;
                else res.Architecture = AppArch.Unknown;

                ushort optHeaderSize = BitConverter.ToUInt16(data, coffOffset + 16);
                int optHeaderOffset = coffOffset + 20;

                if (optHeaderSize >= 70 && optHeaderOffset + 70 <= data.Length)
                {
                    ushort subSys = BitConverter.ToUInt16(data, optHeaderOffset + 68);
                    if (subSys == 2) res.Subsystem = "Windows GUI";
                    else if (subSys == 3) res.Subsystem = "Windows Console";
                    else res.Subsystem = "Subsystem " + subSys;
                }

                // Extract imports
                ExtractPeImports(data, (int)e_lfanew, coffOffset, optHeaderOffset, res);
            }
            else
            {
                res.Architecture = AppArch.Dos16;
                res.Subsystem = "16-bit DOS (MZ)";
            }

            // Also run fast string scanner as fallback to catch packed or delayed imports
            ScanDllNamesFast(data, res);
            CheckMissing(res, path);

            // Check if local ddraw.dll exists
            string dir = Path.GetDirectoryName(path);
            if (File.Exists(Path.Combine(dir, "ddraw.dll")))
            {
                res.HasDirectDrawWrapper = true;
            }

            // Check current registry compat layer
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"))
                {
                    if (key != null)
                    {
                        var val = key.GetValue(path);
                        if (val != null) res.CurrentCompatLayer = val.ToString();
                    }
                }
            }
            catch { }

            return res;
        }

        private static void ExtractPeImports(byte[] data, int peOffset, int coffOffset, int optOffset, AppAnalysisResult res)
        {
            try
            {
                ushort magic = BitConverter.ToUInt16(data, optOffset);
                bool isPE32Plus = (magic == 0x020B);
                int importDirOffsetInOpt = isPE32Plus ? 112 + 16 : 96 + 16;
                if (optOffset + importDirOffsetInOpt + 8 > data.Length) return;

                uint importRva = BitConverter.ToUInt32(data, optOffset + importDirOffsetInOpt);
                uint importSize = BitConverter.ToUInt32(data, optOffset + importDirOffsetInOpt + 4);
                if (importRva == 0 || importSize == 0) return;

                ushort numSections = BitConverter.ToUInt16(data, coffOffset + 2);
                ushort optHeaderSize = BitConverter.ToUInt16(data, coffOffset + 16);
                int sectionHeadersOffset = coffOffset + 20 + optHeaderSize;

                Func<uint, int> rvaToFileOffset = (rva) =>
                {
                    for (int i = 0; i < numSections; i++)
                    {
                        int secOff = sectionHeadersOffset + (i * 40);
                        if (secOff + 40 > data.Length) break;
                        uint vSize = BitConverter.ToUInt32(data, secOff + 8);
                        uint vAddr = BitConverter.ToUInt32(data, secOff + 12);
                        uint rawSize = BitConverter.ToUInt32(data, secOff + 16);
                        uint rawPtr = BitConverter.ToUInt32(data, secOff + 20);

                        uint size = Math.Max(vSize, rawSize);
                        if (rva >= vAddr && rva < vAddr + size)
                        {
                            return (int)(rva - vAddr + rawPtr);
                        }
                    }
                    return -1;
                };

                int importDescFileOffset = rvaToFileOffset(importRva);
                if (importDescFileOffset < 0 || importDescFileOffset >= data.Length) return;

                int curDesc = importDescFileOffset;
                while (curDesc + 20 <= data.Length)
                {
                    uint nameRva = BitConverter.ToUInt32(data, curDesc + 12);
                    if (nameRva == 0) break; // End of imports

                    int nameOffset = rvaToFileOffset(nameRva);
                    if (nameOffset > 0 && nameOffset < data.Length)
                    {
                        int len = 0;
                        while (nameOffset + len < data.Length && data[nameOffset + len] != 0 && len < 100) len++;
                        if (len > 0)
                        {
                            string dllName = Encoding.ASCII.GetString(data, nameOffset, len).ToLowerInvariant();
                            if (!res.ImportedDlls.Contains(dllName)) res.ImportedDlls.Add(dllName);
                        }
                    }
                    curDesc += 20;
                }
            }
            catch { }
        }

        private static void ScanDllNamesFast(byte[] data, AppAnalysisResult res)
        {
            var stringBuilder = new StringBuilder();
            for (int i = 0; i < data.Length; i++)
            {
                byte b = data[i];
                if ((b >= 33 && b <= 126)) // Printable ASCII
                {
                    stringBuilder.Append((char)b);
                }
                else
                {
                    if (stringBuilder.Length >= 5)
                    {
                        string s = stringBuilder.ToString().ToLowerInvariant();
                        if (s.EndsWith(".dll") || s.EndsWith(".ocx") || s.EndsWith(".sys"))
                        {
                            int lastSlash = Math.Max(s.LastIndexOf('\\'), s.LastIndexOf('/'));
                            if (lastSlash >= 0) s = s.Substring(lastSlash + 1);
                            if (s.Length >= 4 && s.Length <= 40 && !res.ImportedDlls.Contains(s))
                            {
                                res.ImportedDlls.Add(s);
                            }
                        }
                    }
                    stringBuilder.Length = 0;
                }
            }

            // Categorize findings
            foreach (var d in res.ImportedDlls)
            {
                if (d.Contains("ddraw")) res.UsesDirectDraw = true;
                if (d.Contains("d3d8") || d.Contains("d3d9") || d.Contains("d3dx9")) res.UsesDirect3D = true;
                if (d.Contains("msvbvm") || d.Contains("vbrun")) res.UsesVB6 = true;
                if (d.Contains("msvcr") || d.Contains("msvcp") || d.Contains("vcruntime")) res.UsesVCPlusPlus = true;
                if (d.Contains("dao3") || d.Contains("msjet") || d.Contains("bde32")) res.UsesLegacyDB = true;
            }
        }

        private static void CheckMissing(AppAnalysisResult res, string exePath)
        {
            string appDir = Path.GetDirectoryName(exePath);
            string sysWow64 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64");
            string system32 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32");

            foreach (var dll in res.ImportedDlls)
            {
                // Only check third party / legacy runtimes
                if (dll == "kernel32.dll" || dll == "user32.dll" || dll == "gdi32.dll" || 
                    dll == "advapi32.dll" || dll == "shell32.dll" || dll == "ole32.dll" || 
                    dll == "oleaut32.dll" || dll == "comctl32.dll" || dll == "comdlg32.dll" || 
                    dll == "winmm.dll" || dll == "wsock32.dll" || dll == "ws2_32.dll" || 
                    dll == "ntdll.dll" || dll == "version.dll" || dll == "shlwapi.dll" || 
                    dll == "imm32.dll" || dll == "msvcrt.dll")
                {
                    continue;
                }

                bool foundInApp = File.Exists(Path.Combine(appDir, dll));
                bool foundInSysWow64 = File.Exists(Path.Combine(sysWow64, dll));
                bool foundInSys32 = File.Exists(Path.Combine(system32, dll));

                if (!foundInApp && !foundInSysWow64 && !foundInSys32)
                {
                    res.MissingDependencies.Add(dll);
                }
            }
        }
    }

    public class MainForm : Form
    {
        private TextBox txtFilePath;
        private Button btnBrowse;
        private Panel dropPanel;
        private Label lblDropText;
        private RichTextBox txtDiagnosis;
        private Button btnTestRun;
        private Button btnCreateShortcut;
        private Button btnInjectDDraw;
        private Button btnApplyCompat;
        private Button btnExportPackage;
        private Button btnSandbox;
        private Button btnInstallWineVDM;
        private Button btnEnableDirectPlay;
        private Button btnEnableNetFx35;
        private Label lblStatusHeader;
        private Label lblArchitecture;
        private Label lblGraphics;
        private Label lblMissing;
        private TextBox txtLog;

        private AppAnalysisResult currentAnalysis;
        private string appBaseDir;
        private string initialPathToLoad;

        public MainForm(string initialPath = null)
        {
            appBaseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            initialPathToLoad = initialPath;
            InitializeComponent();
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            if (!string.IsNullOrEmpty(initialPathToLoad) && File.Exists(initialPathToLoad))
            {
                SelectFile(initialPathToLoad);
            }
        }

        private void InitializeComponent()
        {
            this.Text = "LegacyBridge v1.0 — Windows 7 (32-bit) Compatibility & Launcher Suite";
            this.Size = new Size(920, 780);
            this.MinimumSize = new Size(900, 750);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.Font = new Font("Segoe UI", 9F, FontStyle.Regular, GraphicsUnit.Point);
            this.BackColor = Color.FromArgb(246, 248, 251);

            // Header Banner
            Panel pnlHeader = new Panel
            {
                Dock = DockStyle.Top,
                Height = 70,
                BackColor = Color.FromArgb(24, 43, 73),
                Padding = new Padding(18, 12, 18, 10)
            };
            Label lblTitle = new Label
            {
                Text = "LegacyBridge 🚀",
                Font = new Font("Segoe UI Semibold", 15F, FontStyle.Bold),
                ForeColor = Color.White,
                AutoSize = true,
                Location = new Point(18, 10)
            };
            Label lblSub = new Label
            {
                Text = "Run Windows 7 32-bit, XP, and 16-bit apps on Windows 10/11 64-bit without complex Virtual Machines",
                Font = new Font("Segoe UI", 9F),
                ForeColor = Color.FromArgb(195, 214, 240),
                AutoSize = true,
                Location = new Point(20, 38)
            };
            pnlHeader.Controls.Add(lblTitle);
            pnlHeader.Controls.Add(lblSub);
            this.Controls.Add(pnlHeader);

            // Main Container
            Panel pnlMain = new Panel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(15)
            };
            this.Controls.Add(pnlMain);
            pnlHeader.SendToBack();

            // Top File Selection Area
            Label lblSelect = new Label
            {
                Text = "Step 1: Select or Drag & Drop the old Application / Setup Executable (.exe):",
                Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold),
                Location = new Point(15, 80),
                AutoSize = true
            };
            pnlMain.Controls.Add(lblSelect);

            txtFilePath = new TextBox
            {
                Location = new Point(18, 106),
                Width = 720,
                Height = 26,
                Font = new Font("Segoe UI", 9.5F)
            };
            pnlMain.Controls.Add(txtFilePath);

            btnBrowse = new Button
            {
                Text = "📁 Browse...",
                Location = new Point(748, 104),
                Width = 135,
                Height = 30,
                Font = new Font("Segoe UI Semibold", 9F),
                BackColor = Color.White,
                FlatStyle = FlatStyle.System
            };
            btnBrowse.Click += BtnBrowse_Click;
            pnlMain.Controls.Add(btnBrowse);

            // Drag & drop dropzone panel
            dropPanel = new Panel
            {
                Location = new Point(18, 142),
                Width = 865,
                Height = 48,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = Color.FromArgb(238, 242, 248),
                AllowDrop = true
            };
            lblDropText = new Label
            {
                Text = "📂 Drag & Drop any .exe, .bat, or .lnk file here for instant diagnosis",
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleCenter,
                ForeColor = Color.FromArgb(70, 90, 120),
                Font = new Font("Segoe UI", 9.5F, FontStyle.Bold)
            };
            dropPanel.Controls.Add(lblDropText);
            dropPanel.DragEnter += DropPanel_DragEnter;
            dropPanel.DragDrop += DropPanel_DragDrop;
            pnlMain.Controls.Add(dropPanel);

            // Analysis & Status Group
            GroupBox grpAnalysis = new GroupBox
            {
                Text = "Step 2: Automated Compatibility Inspection & Diagnostic",
                Location = new Point(18, 198),
                Width = 865,
                Height = 185,
                Font = new Font("Segoe UI Semibold", 9F, FontStyle.Bold),
                BackColor = Color.White
            };
            pnlMain.Controls.Add(grpAnalysis);

            lblStatusHeader = new Label
            {
                Text = "No application selected. Select an executable to begin diagnostic.",
                Location = new Point(15, 24),
                Width = 835,
                Height = 20,
                Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold),
                ForeColor = Color.FromArgb(90, 100, 115)
            };
            grpAnalysis.Controls.Add(lblStatusHeader);

            lblArchitecture = new Label
            {
                Text = "Architecture: —",
                Location = new Point(15, 48),
                Width = 400,
                Height = 20,
                Font = new Font("Segoe UI", 9F)
            };
            grpAnalysis.Controls.Add(lblArchitecture);

            lblGraphics = new Label
            {
                Text = "Graphics API: —",
                Location = new Point(430, 48),
                Width = 420,
                Height = 20,
                Font = new Font("Segoe UI", 9F)
            };
            grpAnalysis.Controls.Add(lblGraphics);

            lblMissing = new Label
            {
                Text = "Missing Dependencies: —",
                Location = new Point(15, 72),
                Width = 835,
                Height = 20,
                Font = new Font("Segoe UI", 9F)
            };
            grpAnalysis.Controls.Add(lblMissing);

            txtDiagnosis = new RichTextBox
            {
                Location = new Point(15, 96),
                Width = 835,
                Height = 78,
                ReadOnly = true,
                BorderStyle = BorderStyle.None,
                BackColor = Color.FromArgb(245, 247, 250),
                Font = new Font("Segoe UI", 9F)
            };
            grpAnalysis.Controls.Add(txtDiagnosis);

            // Actions Group
            GroupBox grpActions = new GroupBox
            {
                Text = "Step 3: One-Click Solutions & Launchers",
                Location = new Point(18, 390),
                Width = 865,
                Height = 190,
                Font = new Font("Segoe UI Semibold", 9F, FontStyle.Bold),
                BackColor = Color.White
            };
            pnlMain.Controls.Add(grpActions);

            // Primary Big Run Button
            btnTestRun = new Button
            {
                Text = "▶ TEST RUN APPLICATION NOW",
                Location = new Point(15, 26),
                Width = 270,
                Height = 44,
                Font = new Font("Segoe UI Bold", 10.5F),
                BackColor = Color.FromArgb(34, 139, 34),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnTestRun.FlatAppearance.BorderSize = 0;
            btnTestRun.Click += BtnTestRun_Click;
            grpActions.Controls.Add(btnTestRun);

            // Shortcut Button
            btnCreateShortcut = new Button
            {
                Text = "⭐ Create 1-Click Desktop Shortcut for Father",
                Location = new Point(295, 26),
                Width = 285,
                Height = 44,
                Font = new Font("Segoe UI Semibold", 9.5F),
                BackColor = Color.FromArgb(0, 102, 204),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnCreateShortcut.FlatAppearance.BorderSize = 0;
            btnCreateShortcut.Click += BtnCreateShortcut_Click;
            grpActions.Controls.Add(btnCreateShortcut);

            // Export Portable Package Button
            btnExportPackage = new Button
            {
                Text = "📦 Export Standalone Portable Folder",
                Location = new Point(590, 26),
                Width = 260,
                Height = 44,
                Font = new Font("Segoe UI Semibold", 9.5F),
                BackColor = Color.FromArgb(108, 92, 231),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnExportPackage.FlatAppearance.BorderSize = 0;
            btnExportPackage.Click += BtnExportPackage_Click;
            grpActions.Controls.Add(btnExportPackage);

            // Secondary Action Row
            btnInjectDDraw = new Button
            {
                Text = "🎨 Inject DirectDraw Wrapper (Fix Graphics / 1 FPS)",
                Location = new Point(15, 78),
                Width = 270,
                Height = 34,
                Font = new Font("Segoe UI", 9F),
                BackColor = Color.White,
                FlatStyle = FlatStyle.System
            };
            btnInjectDDraw.Click += BtnInjectDDraw_Click;
            grpActions.Controls.Add(btnInjectDDraw);

            btnApplyCompat = new Button
            {
                Text = "⚙ Apply Win 7 + High-DPI Registry Compatibility",
                Location = new Point(295, 78),
                Width = 285,
                Height = 34,
                Font = new Font("Segoe UI", 9F),
                BackColor = Color.White,
                FlatStyle = FlatStyle.System
            };
            btnApplyCompat.Click += BtnApplyCompat_Click;
            grpActions.Controls.Add(btnApplyCompat);

            btnSandbox = new Button
            {
                Text = "🛡 Run in Disposable Windows Sandbox",
                Location = new Point(590, 78),
                Width = 260,
                Height = 34,
                Font = new Font("Segoe UI", 9F),
                BackColor = Color.White,
                FlatStyle = FlatStyle.System
            };
            btnSandbox.Click += BtnSandbox_Click;
            grpActions.Controls.Add(btnSandbox);

            // Row 3: Global System Integrations
            Label lblSysTools = new Label
            {
                Text = "System-Wide Legacy Setup (One-Time Options):",
                Location = new Point(15, 122),
                AutoSize = true,
                Font = new Font("Segoe UI Semibold", 8.5F, FontStyle.Bold),
                ForeColor = Color.FromArgb(100, 110, 125)
            };
            grpActions.Controls.Add(lblSysTools);

            btnInstallWineVDM = new Button
            {
                Text = "🛠 Enable 16-bit Support Globally in Windows",
                Location = new Point(15, 142),
                Width = 270,
                Height = 32,
                Font = new Font("Segoe UI", 8.5F),
                FlatStyle = FlatStyle.System
            };
            btnInstallWineVDM.Click += BtnInstallWineVDM_Click;
            grpActions.Controls.Add(btnInstallWineVDM);

            btnEnableDirectPlay = new Button
            {
                Text = "🎮 Enable DirectPlay (DirectX 5-8)",
                Location = new Point(295, 142),
                Width = 285,
                Height = 32,
                Font = new Font("Segoe UI", 8.5F),
                FlatStyle = FlatStyle.System
            };
            btnEnableDirectPlay.Click += BtnEnableDirectPlay_Click;
            grpActions.Controls.Add(btnEnableDirectPlay);

            btnEnableNetFx35 = new Button
            {
                Text = "🔌 Enable .NET 3.5 / 2.0 Feature",
                Location = new Point(590, 142),
                Width = 260,
                Height = 32,
                Font = new Font("Segoe UI", 8.5F),
                FlatStyle = FlatStyle.System
            };
            btnEnableNetFx35.Click += BtnEnableNetFx35_Click;
            grpActions.Controls.Add(btnEnableNetFx35);

            // Log output text box at bottom
            txtLog = new TextBox
            {
                Location = new Point(18, 590),
                Width = 865,
                Height = 120,
                Multiline = true,
                ScrollBars = ScrollBars.Vertical,
                ReadOnly = true,
                BackColor = Color.FromArgb(20, 24, 30),
                ForeColor = Color.FromArgb(120, 220, 140),
                Font = new Font("Consolas", 8.5F)
            };
            pnlMain.Controls.Add(txtLog);

            Log("LegacyBridge initialized. Ready to inspect and run legacy applications.");
            Log("Engine Path: " + Path.Combine(appBaseDir, "Engine", "winevdm"));
            Log("Wrapper Path: " + Path.Combine(appBaseDir, "Wrappers", "cnc-ddraw"));
        }

        private void Log(string message)
        {
            string line = string.Format("[{0:HH:mm:ss}] {1}\r\n", DateTime.Now, message);
            txtLog.AppendText(line);
        }

        private void DropPanel_DragEnter(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
                e.Effect = DragDropEffects.Copy;
            else
                e.Effect = DragDropEffects.None;
        }

        private void DropPanel_DragDrop(object sender, DragEventArgs e)
        {
            string[] files = (string[])e.Data.GetData(DataFormats.FileDrop);
            if (files != null && files.Length > 0)
            {
                SelectFile(files[0]);
            }
        }

        private void BtnBrowse_Click(object sender, EventArgs e)
        {
            using (var ofd = new OpenFileDialog())
            {
                ofd.Filter = "Executable & Shortcut files (*.exe;*.lnk;*.bat)|*.exe;*.lnk;*.bat|All Files (*.*)|*.*";
                ofd.Title = "Select Legacy Application to Inspect and Run";
                if (ofd.ShowDialog() == DialogResult.OK)
                {
                    SelectFile(ofd.FileName);
                }
            }
        }

        private void SelectFile(string path)
        {
            // Resolve shortcut if .lnk
            if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                    dynamic shell = Activator.CreateInstance(shellType);
                    dynamic shortcut = shell.CreateShortcut(path);
                    string target = shortcut.TargetPath;
                    if (File.Exists(target)) path = target;
                }
                catch { }
            }

            txtFilePath.Text = path;
            Log("Scanning: " + path);

            currentAnalysis = PeScanner.AnalyzeFile(path);
            UpdateDiagnosticUI(currentAnalysis);
        }

        private void UpdateDiagnosticUI(AppAnalysisResult a)
        {
            lblStatusHeader.Text = "Target: " + a.FileName + " (" + a.Architecture.ToString() + ")";
            lblStatusHeader.ForeColor = Color.FromArgb(20, 40, 80);

            // Architecture label
            if (a.Architecture == AppArch.Win16NE || a.Architecture == AppArch.Dos16)
            {
                lblArchitecture.Text = "Architecture: 16-bit (" + a.Architecture.ToString() + ") — ⚠️ Incompatible natively with 64-bit Windows";
                lblArchitecture.ForeColor = Color.DarkRed;
            }
            else if (a.Architecture == AppArch.Win32x86)
            {
                lblArchitecture.Text = "Architecture: 32-bit (x86 WOW64) — Supported natively on Windows 10/11";
                lblArchitecture.ForeColor = Color.DarkGreen;
            }
            else
            {
                lblArchitecture.Text = "Architecture: " + a.Architecture.ToString();
                lblArchitecture.ForeColor = Color.Black;
            }

            // Graphics label
            if (a.UsesDirectDraw)
            {
                lblGraphics.Text = "Graphics: Legacy DirectDraw detected (" + (a.HasDirectDrawWrapper ? "Wrapper present" : "Needs Wrapper") + ")";
                lblGraphics.ForeColor = a.HasDirectDrawWrapper ? Color.DarkGreen : Color.DarkOrange;
            }
            else if (a.UsesDirect3D)
            {
                lblGraphics.Text = "Graphics: Legacy Direct3D 8/9";
                lblGraphics.ForeColor = Color.Black;
            }
            else
            {
                lblGraphics.Text = "Graphics: Standard Windows GDI / Native GUI";
                lblGraphics.ForeColor = Color.Black;
            }

            // Missing dependencies
            if (a.MissingDependencies.Count > 0)
            {
                lblMissing.Text = "Missing Dependencies: " + string.Join(", ", a.MissingDependencies.ToArray());
                lblMissing.ForeColor = Color.DarkRed;
            }
            else
            {
                lblMissing.Text = "Missing Dependencies: None detected (All imported libraries exist)";
                lblMissing.ForeColor = Color.DarkGreen;
            }

            // Diagnostic summary text
            var sb = new StringBuilder();
            if (a.Architecture == AppArch.Win16NE || a.Architecture == AppArch.Dos16)
            {
                sb.AppendLine("DIAGNOSIS: This is a 16-bit application or installer.");
                sb.AppendLine("ROOT CAUSE: Modern 64-bit Windows does not have NTVDM. Double-clicking throws 'This app can't run on your PC'.");
                sb.AppendLine("SOLUTION: LegacyBridge will launch this smoothly via WineVDM (no full VM required). Click 'Test Run' or 'Create Shortcut'!");
            }
            else if (a.UsesDirectDraw)
            {
                sb.AppendLine("DIAGNOSIS: This is a 32-bit application using legacy DirectDraw.");
                sb.AppendLine("ROOT CAUSE: Windows 10/11 graphics drivers dropped native 8-bit/16-bit color palettes, causing black screens or 1 FPS lag.");
                sb.AppendLine("SOLUTION: Use 'Inject DirectDraw Wrapper (cnc-ddraw)' to render in high-res 60 FPS with modern DirectX 11/OpenGL!");
            }
            else if (a.UsesVB6)
            {
                sb.AppendLine("DIAGNOSIS: This is a 32-bit Visual Basic 6 application.");
                sb.AppendLine("ROOT CAUSE: May require elevated administrative rights and specific registered ActiveX OCX controls.");
                sb.AppendLine("SOLUTION: LegacyBridge automatically configures Windows 7 compatibility shims and elevation.");
            }
            else
            {
                sb.AppendLine("DIAGNOSIS: 32-bit Windows application.");
                sb.AppendLine("RECOMMENDED: Run with Windows 7 Compatibility Layer + High DPI scaling to avoid tiny blurry text and permission blocks.");
            }

            txtDiagnosis.Text = sb.ToString();
            Log("Analysis complete: " + a.Architecture.ToString() + ", DirectDraw=" + a.UsesDirectDraw + ", Missing=" + a.MissingDependencies.Count);
        }

        private void BtnTestRun_Click(object sender, EventArgs e)
        {
            if (currentAnalysis == null || !File.Exists(currentAnalysis.FilePath))
            {
                MessageBox.Show("Please select an executable file first.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            try
            {
                if (currentAnalysis.Architecture == AppArch.Win16NE || currentAnalysis.Architecture == AppArch.Dos16)
                {
                    // Run with WineVDM
                    string winevdmExe = Path.Combine(appBaseDir, "Engine", "winevdm", "otvdmw.exe");
                    if (!File.Exists(winevdmExe)) winevdmExe = Path.Combine(appBaseDir, "Engine", "winevdm", "otvdm.exe");

                    if (!File.Exists(winevdmExe))
                    {
                        MessageBox.Show("WineVDM engine not found at: " + winevdmExe, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }

                    Log("Launching 16-bit app via WineVDM: " + currentAnalysis.FilePath);
                    var psi = new ProcessStartInfo
                    {
                        FileName = winevdmExe,
                        Arguments = "\"" + currentAnalysis.FilePath + "\"",
                        WorkingDirectory = Path.GetDirectoryName(currentAnalysis.FilePath)
                    };
                    Process.Start(psi);
                    Log("Application launched successfully via WineVDM.");
                }
                else
                {
                    // 32-bit: Launch with __COMPAT_LAYER environment variable set
                    Log("Launching 32-bit app with Windows 7 Compatibility + High DPI shims...");
                    var psi = new ProcessStartInfo
                    {
                        FileName = currentAnalysis.FilePath,
                        WorkingDirectory = Path.GetDirectoryName(currentAnalysis.FilePath),
                        UseShellExecute = false
                    };
                    psi.EnvironmentVariables["__COMPAT_LAYER"] = "WIN7RTM RUNASADMIN HIGHDPIAWARE GDIDPISCALING";
                    Process.Start(psi);
                    Log("Process started with active shims.");
                }
            }
            catch (Exception ex)
            {
                Log("Error launching application: " + ex.Message);
                MessageBox.Show("Failed to launch application: " + ex.Message, "Launch Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BtnInjectDDraw_Click(object sender, EventArgs e)
        {
            if (currentAnalysis == null || !File.Exists(currentAnalysis.FilePath))
            {
                MessageBox.Show("Please select an executable file first.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string appDir = Path.GetDirectoryName(currentAnalysis.FilePath);
            string ddrawSrc = Path.Combine(appBaseDir, "Wrappers", "cnc-ddraw", "ddraw.dll");
            string iniSrc = Path.Combine(appBaseDir, "Wrappers", "cnc-ddraw", "ddraw.ini");
            string configSrc = Path.Combine(appBaseDir, "Wrappers", "cnc-ddraw", "cnc-ddraw config.exe");

            try
            {
                File.Copy(ddrawSrc, Path.Combine(appDir, "ddraw.dll"), true);
                if (File.Exists(iniSrc)) File.Copy(iniSrc, Path.Combine(appDir, "ddraw.ini"), true);
                if (File.Exists(configSrc)) File.Copy(configSrc, Path.Combine(appDir, "cnc-ddraw config.exe"), true);

                Log("Injected cnc-ddraw (ddraw.dll, ddraw.ini, cnc-ddraw config.exe) into: " + appDir);
                MessageBox.Show("cnc-ddraw DirectDraw wrapper successfully injected into app folder!\n\nThis solves 1 FPS lag, color corruption, and fullscreen crashes on Windows 10/11.", "DirectDraw Fix Applied", MessageBoxButtons.OK, MessageBoxIcon.Information);

                // Re-scan
                SelectFile(currentAnalysis.FilePath);
            }
            catch (Exception ex)
            {
                Log("Error injecting DirectDraw wrapper: " + ex.Message);
                MessageBox.Show("Failed to inject wrapper: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BtnApplyCompat_Click(object sender, EventArgs e)
        {
            if (currentAnalysis == null || !File.Exists(currentAnalysis.FilePath))
            {
                MessageBox.Show("Please select an executable file first.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            try
            {
                using (var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"))
                {
                    key.SetValue(currentAnalysis.FilePath, "~ WIN7RTM RUNASADMIN HIGHDPIAWARE GDIDPISCALING");
                }
                Log("Set Windows Registry AppCompatFlags for: " + currentAnalysis.FilePath);
                MessageBox.Show("Compatibility layer registered for this executable:\n- Windows 7 SP1\n- Run as Administrator\n- High DPI Awareness & GDI Scaling", "Success", MessageBoxButtons.OK, MessageBoxIcon.Information);
                SelectFile(currentAnalysis.FilePath);
            }
            catch (Exception ex)
            {
                Log("Failed to write compatibility registry: " + ex.Message);
                MessageBox.Show("Error: " + ex.Message, "Registry Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BtnCreateShortcut_Click(object sender, EventArgs e)
        {
            if (currentAnalysis == null || !File.Exists(currentAnalysis.FilePath))
            {
                MessageBox.Show("Please select an executable file first.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            try
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
                string appDir = Path.GetDirectoryName(currentAnalysis.FilePath);
                string appNameNoExt = Path.GetFileNameWithoutExtension(currentAnalysis.FilePath);

                // Generate companion launcher script in app directory
                string launcherBat = Path.Combine(appDir, "Run_" + appNameNoExt + ".bat");
                var sb = new StringBuilder();
                sb.AppendLine("@echo off");
                sb.AppendLine(":: Auto-generated by LegacyBridge for 1-Click Launching");
                sb.AppendLine("cd /d \"%~dp0\"");

                if (currentAnalysis.Architecture == AppArch.Win16NE || currentAnalysis.Architecture == AppArch.Dos16)
                {
                    string winevdmExe = Path.Combine(appBaseDir, "Engine", "winevdm", "otvdmw.exe");
                    sb.AppendLine("start \"\" \"" + winevdmExe + "\" \"%~dp0" + Path.GetFileName(currentAnalysis.FilePath) + "\"");
                }
                else
                {
                    sb.AppendLine("set __COMPAT_LAYER=WIN7RTM RUNASADMIN HIGHDPIAWARE GDIDPISCALING");
                    sb.AppendLine("start \"\" \"%~dp0" + Path.GetFileName(currentAnalysis.FilePath) + "\"");
                }
                File.WriteAllText(launcherBat, sb.ToString());

                // Create Desktop Shortcut via WScript.Shell
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                dynamic shell = Activator.CreateInstance(shellType);
                string shortcutPath = Path.Combine(desktop, appNameNoExt + " (Legacy).lnk");
                dynamic shortcut = shell.CreateShortcut(shortcutPath);

                if (currentAnalysis.Architecture == AppArch.Win16NE || currentAnalysis.Architecture == AppArch.Dos16)
                {
                    string winevdmExe = Path.Combine(appBaseDir, "Engine", "winevdm", "otvdmw.exe");
                    shortcut.TargetPath = winevdmExe;
                    shortcut.Arguments = "\"" + currentAnalysis.FilePath + "\"";
                }
                else
                {
                    shortcut.TargetPath = currentAnalysis.FilePath;
                }

                shortcut.WorkingDirectory = appDir;
                shortcut.IconLocation = currentAnalysis.FilePath + ", 0";
                shortcut.Description = "Launch " + appNameNoExt + " via LegacyBridge";
                shortcut.Save();

                // Also ensure compatibility registry is written
                BtnApplyCompat_Click(sender, e);

                Log("Created 1-Click Desktop Shortcut: " + shortcutPath);
                Log("Created Launcher script: " + launcherBat);
                MessageBox.Show("1-Click Shortcut successfully created on your Desktop!\n\nYour father can simply double-click the icon on his Desktop, and it will always run with all fixes applied.", "Shortcut Created", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                Log("Error creating shortcut: " + ex.Message);
                MessageBox.Show("Error: " + ex.Message, "Shortcut Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BtnExportPackage_Click(object sender, EventArgs e)
        {
            if (currentAnalysis == null || !File.Exists(currentAnalysis.FilePath))
            {
                MessageBox.Show("Please select an executable file first.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            using (var fbd = new FolderBrowserDialog())
            {
                fbd.Description = "Select destination folder to export the standalone portable package (e.g. USB drive or folder):";
                if (fbd.ShowDialog() == DialogResult.OK)
                {
                    try
                    {
                        string appName = Path.GetFileNameWithoutExtension(currentAnalysis.FilePath);
                        string targetDir = Path.Combine(fbd.SelectedPath, appName + "_Portable");
                        Directory.CreateDirectory(targetDir);

                        // Copy entire app directory
                        string sourceAppDir = Path.GetDirectoryName(currentAnalysis.FilePath);
                        foreach (var file in Directory.GetFiles(sourceAppDir, "*.*", SearchOption.AllDirectories))
                        {
                            string rel = file.Substring(sourceAppDir.Length).TrimStart('\\', '/');
                            string destFile = Path.Combine(targetDir, rel);
                            Directory.CreateDirectory(Path.GetDirectoryName(destFile));
                            File.Copy(file, destFile, true);
                        }

                        // If 16-bit, bundle WineVDM locally
                        if (currentAnalysis.Architecture == AppArch.Win16NE || currentAnalysis.Architecture == AppArch.Dos16)
                        {
                            string wineDir = Path.Combine(appBaseDir, "Engine", "winevdm");
                            string destWine = Path.Combine(targetDir, "WineVDM");
                            Directory.CreateDirectory(destWine);
                            foreach (var file in Directory.GetFiles(wineDir, "*.*", SearchOption.AllDirectories))
                            {
                                string rel = file.Substring(wineDir.Length).TrimStart('\\', '/');
                                string destFile = Path.Combine(destWine, rel);
                                Directory.CreateDirectory(Path.GetDirectoryName(destFile));
                                File.Copy(file, destFile, true);
                            }

                            // Create 1-click launcher
                            string launcher = Path.Combine(targetDir, "START_" + appName + ".bat");
                            File.WriteAllText(launcher, "@echo off\r\ncd /d \"%~dp0\"\r\nstart \"\" \"%~dp0WineVDM\\otvdmw.exe\" \"%~dp0" + Path.GetFileName(currentAnalysis.FilePath) + "\"\r\n");
                        }
                        else
                        {
                            // 32-bit: bundle cnc-ddraw if DirectDraw is used or requested
                            if (currentAnalysis.UsesDirectDraw || currentAnalysis.HasDirectDrawWrapper)
                            {
                                string ddrawSrc = Path.Combine(appBaseDir, "Wrappers", "cnc-ddraw", "ddraw.dll");
                                string iniSrc = Path.Combine(appBaseDir, "Wrappers", "cnc-ddraw", "ddraw.ini");
                                File.Copy(ddrawSrc, Path.Combine(targetDir, "ddraw.dll"), true);
                                if (File.Exists(iniSrc)) File.Copy(iniSrc, Path.Combine(targetDir, "ddraw.ini"), true);
                            }

                            // Create 1-click launcher
                            string launcher = Path.Combine(targetDir, "START_" + appName + ".bat");
                            File.WriteAllText(launcher, "@echo off\r\ncd /d \"%~dp0\"\r\nset __COMPAT_LAYER=WIN7RTM RUNASADMIN HIGHDPIAWARE GDIDPISCALING\r\nstart \"\" \"%~dp0" + Path.GetFileName(currentAnalysis.FilePath) + "\"\r\n");
                        }

                        Log("Exported standalone portable package to: " + targetDir);
                        MessageBox.Show("Standalone package created at:\n" + targetDir + "\n\nYou can copy this entire folder to any USB drive or computer and run 'START_" + appName + ".bat' with zero installation!", "Export Complete", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        Process.Start("explorer.exe", "\"" + targetDir + "\"");
                    }
                    catch (Exception ex)
                    {
                        Log("Export error: " + ex.Message);
                        MessageBox.Show("Export failed: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        private void BtnSandbox_Click(object sender, EventArgs e)
        {
            if (currentAnalysis == null || !File.Exists(currentAnalysis.FilePath))
            {
                MessageBox.Show("Please select an executable file first.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            try
            {
                string appDir = Path.GetDirectoryName(currentAnalysis.FilePath);
                string wsbFile = Path.Combine(appDir, "RunInSandbox.wsb");

                string wsbContent = string.Format(
@"<Configuration>
  <VGpu>Enable</VGpu>
  <Networking>Enable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{0}</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\App</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c start """" ""C:\Users\WDAGUtilityAccount\Desktop\App\{1}""</Command>
  </LogonCommand>
</Configuration>", appDir, Path.GetFileName(currentAnalysis.FilePath));

                File.WriteAllText(wsbFile, wsbContent);
                Log("Generated Windows Sandbox profile: " + wsbFile);

                Process.Start(new ProcessStartInfo
                {
                    FileName = wsbFile,
                    UseShellExecute = true
                });
                Log("Launched Windows Sandbox.");
            }
            catch (Exception ex)
            {
                Log("Error launching Windows Sandbox: " + ex.Message);
                MessageBox.Show("Failed to launch Windows Sandbox.\nMake sure Windows Sandbox feature is enabled in Windows Features.\n\nError: " + ex.Message, "Sandbox Notice", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void BtnInstallWineVDM_Click(object sender, EventArgs e)
        {
            string infPath = Path.Combine(appBaseDir, "Engine", "winevdm", "installw.inf");
            if (!File.Exists(infPath))
            {
                MessageBox.Show("installw.inf not found at: " + infPath, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "rundll32.exe",
                    Arguments = "setupapi.dll,InstallHinfSection DefaultInstall 132 \"" + infPath + "\"",
                    Verb = "runas",
                    UseShellExecute = true
                };
                Process.Start(psi);
                Log("Installed WineVDM globally via installw.inf.");
                MessageBox.Show("WineVDM registered globally!\n\nAll 16-bit Windows programs and installers can now be opened directly by double-clicking them in Windows Explorer, just like on 32-bit Windows 7.", "WineVDM Registered", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                Log("Error installing WineVDM globally: " + ex.Message);
            }
        }

        private void BtnEnableDirectPlay_Click(object sender, EventArgs e)
        {
            try
            {
                Log("Enabling DirectPlay via DISM (requires administrator)...");
                var psi = new ProcessStartInfo
                {
                    FileName = "dism.exe",
                    Arguments = "/online /enable-feature /featurename:DirectPlay /all /norestart",
                    Verb = "runas",
                    UseShellExecute = true
                };
                Process.Start(psi);
                Log("DirectPlay DISM command sent.");
            }
            catch (Exception ex)
            {
                Log("Error enabling DirectPlay: " + ex.Message);
            }
        }

        private void BtnEnableNetFx35_Click(object sender, EventArgs e)
        {
            try
            {
                Log("Enabling .NET Framework 3.5 via DISM (requires administrator)...");
                var psi = new ProcessStartInfo
                {
                    FileName = "dism.exe",
                    Arguments = "/online /enable-feature /featurename:NetFx3 /all /norestart",
                    Verb = "runas",
                    UseShellExecute = true
                };
                Process.Start(psi);
                Log(".NET 3.5 DISM command sent.");
            }
            catch (Exception ex)
            {
                Log("Error enabling .NET 3.5: " + ex.Message);
            }
        }

        [STAThread]
        public static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string init = (args != null && args.Length > 0) ? args[0] : null;
            Application.Run(new MainForm(init));
        }
    }
}
