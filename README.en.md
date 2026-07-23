# System Threat Scanner

A Windows system security scanner built with Python + CustomTkinter, focused on detecting common malware persistence mechanisms and abnormal system state. Ships with a modern GUI, HTML report export, and a single-file exe for easy distribution.

![Platform](https://img.shields.io/badge/platform-Windows-blue)
![Python](https://img.shields.io/badge/python-3.12+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

[中文说明](README.md) · **English**

---

## Screenshots

On launch, the app shows stat cards and a scan result list. Pick a specific module from the left sidebar, or click **Scan All** to run every check in sequence.

---

## Features

### Ten Built-in Scan Modules

| # | Module | What it checks |
|---|--------|---------------|
| 1 | 🔍 Hidden Process Scan | Running processes whose executables have `Hidden` / `System` file attributes |
| 2 | 📋 Registry Startup | `HKLM/HKCU` `Run` / `RunOnce` (including WOW64) |
| 3 | ⏱ Scheduled Tasks | Tasks outside Microsoft paths, hidden tasks flagged |
| 4 | ⚙ Service Anomalies | Service executables in non-standard paths (user dir, temp, etc.) |
| 5 | 🔗 WMI Persistence | `__EventFilter` / `__EventConsumer` / `__FilterToConsumerBinding` |
| 6 | 🧬 DLL Injection | Non-trusted DLLs loaded into critical system processes |
| 7 | 🌐 Network Connections | Suspicious outbound: risky processes, high-risk ports, ESTABLISHED sockets |
| 8 | 📡 Hosts File | Security-sensitive domains being hijacked or redirected to loopback |
| 9 | 🧩 Browser Extensions | Chrome / Edge / Brave / Firefox — high-permission extensions flagged |
| 10 | 💠 PowerShell Persistence | `IEX`, Base64, Defender-exclusion patterns in profile files |

Every result is classified by severity: **Safe / Suspicious / Dangerous**, colored green / amber / red.

### User Interface

- **Soft Paper light theme** — easy-on-eyes palette
- **Sidebar navigation** — click a module to scan only that item; bottom button runs all
- **Clickable stat cards** — top row (Total / Safe / Suspicious / Dangerous) filters the list by severity; click again to clear
- **Right-click on any row**:
  - Copy name / detail / path
  - Open containing folder (auto-highlights the file)
  - Search on VirusTotal
  - Add to / remove from whitelist
- **Row hover highlight**, selection state stays visible
- **HTML report export** — one click, saved to Desktop, standalone and shareable

### Whitelist System

- Confirmed-safe items can be whitelisted locally, stored in `%LOCALAPPDATA%\yinhu\whitelist.json`
- Whitelisted items are auto-downgraded to **Safe** in future scans, with `[Whitelisted]` appended to the detail
- Remove any time via the right-click menu

### Admin Privilege Handling

- Detected on startup; if not elevated, shows an orange banner noting that some results may be incomplete
- Banner includes a **Restart as Admin** button (one-click UAC prompt)
- Also usable in restricted (non-elevated) mode — no forced UAC popup

### Single-file exe

- Packaged with PyInstaller as one `yinhu.exe` (~18 MB)
- Embedded custom icon (shield + magnifier + checkmark)
- Bundled UAC admin manifest — double-clicking triggers the elevation prompt
- Copy to any Windows machine and run — no Python environment required

---

## Quick Start

### Option A: Run the exe directly (recommended)

Download `yinhu.exe` from the [Releases page](https://github.com/Jyman/gui-scanner/releases) and double-click. UAC will prompt automatically.

### Option B: Run from source

Requires [uv](https://docs.astral.sh/uv/).

```bash
# Clone
git clone https://github.com/Jyman/gui-scanner.git
cd gui-scanner

# Install dependencies
uv sync

# Launch the GUI
uv run python -m yinhu
```

On Windows machines where the user folder contains non-ASCII characters, use `run.bat` in the project root to bypass GBK encoding issues.

### Option C: Build the exe yourself

```bash
uv add --dev pyinstaller
uv run python -m PyInstaller yinhu.spec --clean --noconfirm
```

Output: `dist/yinhu.exe`.

---

## Project Layout

```
.
├── src/yinhu/
│   ├── __main__.py            # Entry point
│   ├── app.py                 # Startup flow + admin detection
│   ├── whitelist.py           # Whitelist persistence
│   ├── ui/
│   │   ├── main_window.py     # Main window
│   │   ├── scan_panel.py      # Result list
│   │   ├── context_menu.py    # Custom right-click menu
│   │   └── theme.py           # Palette + fonts
│   ├── scanners/
│   │   ├── base.py            # Scanner / ScanResult / Severity
│   │   ├── process.py
│   │   ├── registry.py
│   │   ├── tasks.py
│   │   ├── services.py
│   │   ├── wmi.py
│   │   ├── dll_injection.py
│   │   ├── network.py
│   │   ├── hosts.py
│   │   ├── browser_extensions.py
│   │   └── powershell_profile.py
│   └── report/html_export.py  # HTML report generation
├── assets/yinhu.ico           # App icon (multi-resolution)
├── generate_icon.py           # Icon generator script
├── yinhu.spec                 # PyInstaller config
├── hidden_scanner.ps1         # Original PowerShell script (reference)
├── run.bat                    # Windows launcher
├── pyproject.toml
└── README.md
```

---

## Detection Details

### Hidden Process Scan
Enumerates all running processes, reads the NTFS attributes of each executable (`FILE_ATTRIBUTE_HIDDEN` / `FILE_ATTRIBUTE_SYSTEM`). Any process with either bit set is flagged **Dangerous**.

### Registry Startup
Covers six classic autorun locations:
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` / `RunOnce`
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` / `RunOnce`
- `HKLM\SOFTWARE\WOW6432Node\...\Run` / `RunOnce`

Resolves each value's target executable path (handles quoting, env vars, `PATH` lookup) and checks its file attributes.

### Scheduled Tasks
Calls `Get-ScheduledTask` via PowerShell, filters out Microsoft-built-in paths. Remaining tasks are flagged **Suspicious**; explicitly hidden tasks are **Dangerous**.

### Service Anomalies
Enumerates Win32 services, flags any whose executable path is not under `C:\Windows`, `C:\Program Files`, or `C:\Program Files (x86)` (e.g. `AppData`, `Temp`, `Users` subdirectories), rated by location sensitivity.

### WMI Persistence
Queries `__EventFilter`, `__EventConsumer`, and `__FilterToConsumerBinding` in the `root\subscription` namespace. Any non-default entry is flagged **Dangerous** — classic fileless backdoor territory.

### DLL Injection
For key processes like `explorer.exe`, `lsass.exe`, `svchost.exe`, `chrome.exe`, `msedge.exe`, enumerates loaded modules and flags DLLs outside system directories and Program Files.

### Network Connections
Uses `psutil` to list all `ESTABLISHED` sockets, flagging:
- Connections initiated by suspicious binaries (`powershell.exe`, `rundll32.exe`, `mshta.exe`, `certutil.exe`, …) — **Dangerous**
- Destination ports 4444, 5555, 6666, 31337, 1080, etc. — known backdoor ports — **Dangerous**
- External public IP connections — **Suspicious**

### Hosts File
Parses `C:\Windows\System32\drivers\etc\hosts`; entries pointing at security-vendor domains, Microsoft update domains, or popular sites are flagged, especially loopback (`127.0.0.1`) redirects.

### Browser Extensions
Reads Chromium-family (`Chrome / Edge / Brave / Chromium`) `User Data\<profile>\Extensions` manifests, and Firefox's `extensions.json`. Extensions requesting `<all_urls>`, `tabs`, `webRequest`, `cookies`, `debugger` and similar high-privilege scopes are flagged **Suspicious**.

### PowerShell Profile
Scans profile files under `Documents\WindowsPowerShell\` and `Documents\PowerShell\` with regex matching:
- `IEX` / `Invoke-Expression` (dynamic execution)
- Base64-encoded commands
- `Add-MpPreference ExclusionPath` (Defender bypass)
- `Set-MpPreference -Disable*` (Defender kill)
- `Register-ScheduledTask`, registry-autorun writes, etc.

Any hit → **Dangerous**.

---

## HTML Report

Click **Export Report** in the sidebar to generate an HTML file on the desktop, named `system_threat_report_<timestamp>.html`. Contents:
- Top summary cards
- Full result table, color-coded by severity
- Columns: Source, Name, Detail

---

## Tech Stack

- **Python 3.12+**
- **CustomTkinter** — modern Tk UI framework
- **psutil** — cross-platform process / network enumeration
- **Pillow** — icon generation
- **PyInstaller** — exe packaging
- Standard library: `winreg`, `subprocess`, `ctypes` (admin detection)

---

## Known Limitations

- Windows only — depends on `winreg` and Windows APIs
- Some checks require admin privileges (WMI, services, network); expect reduced coverage in restricted mode
- DLL injection detection is heuristic (path-based allow-listing), not true memory scanning — well-disguised injections may be missed
- HTML reports are not encrypted and contain local system info — do not share indiscriminately

---

## Roadmap

- [ ] Scan progress bar and cancelable scans
- [ ] Scheduled background scans
- [ ] One-click remediation: kill process, remove startup entry, quarantine file
- [ ] Digital signature verification
- [ ] Scan diff (alert on newly-added persistence items)
- [ ] Sigma rule import

Issues and PRs welcome.

---

## Friend Links

- [LINUX DO](https://linux.do/) — Chinese-language technology community

---

## License

MIT
