# Installing the security CLI binaries

Talos ships **70 tools**. ~64 are pure-Python and work the moment the venv is set up.
**6 wrap real command-line programs** that must be installed on the operating system —
a Python virtualenv *cannot* contain them (they're native C/Perl programs, not pip
packages). This file is how you install those 6.

| Tool in the UI    | Binary    | Extra dependency                                   |
|-------------------|-----------|----------------------------------------------------|
| Nmap Scan         | `nmap`    | Npcap driver (bundled by the installer) for SYN/OS scans; `-sT` connect/service scans work without it |
| YARA Scan         | `yara`    | —                                                  |
| Nikto Web Scan    | `nikto`   | Perl (`strawberryperl` on Windows)                 |
| Masscan           | `masscan` | Npcap driver                                       |
| sslscan Audit     | `sslscan` | —                                                  |
| (whois)           | `whois`   | optional — the RDAP-based Domain Profiler already covers WHOIS without it |

> Talos **auto-detects** these whether they're on `PATH`, installed by Chocolatey
> (`C:\ProgramData\chocolatey\bin`), in their standard install dir, **or dropped into
> the project's `tools\` folder**. Missing binaries just show a friendly "install X"
> message — the app never crashes.

---

## Windows — Chocolatey  (recommended, installs all at once)

Open **PowerShell as Administrator** (Win → type *PowerShell* → right-click → **Run as administrator**):

```powershell
choco install -y nmap yara nikto strawberryperl sslscan whois masscan
```

Then **open a new terminal** (so PATH refreshes) and verify:

```powershell
nmap --version ; yara --version ; whois -h whois.iana.org example.com
```

## Windows — winget  (nmap only)

```powershell
winget install Insecure.Nmap
```
winget doesn't carry yara / nikto / sslscan / masscan — use Chocolatey or portable for those.

## Windows — portable  (no admin; lives inside the project)

Drop the `.exe` files into **`D:\AI_BruteForce_Detector\tools\`** — Talos checks that folder automatically.

- **YARA**   → https://github.com/VirusTotal/yara/releases — `yara-*-win64.zip`, copy `yara64.exe` as `tools\yara.exe`
- **whois**  → https://learn.microsoft.com/sysinternals/downloads/whois — `whois.exe` into `tools\`
- **sslscan**→ https://github.com/rbsec/sslscan/releases — Windows build into `tools\`
- **nmap**   → https://nmap.org/download — self-installer, or the win32 zip (connect scans work; SYN/OS need Npcap)
- **nikto**  → https://github.com/sullo/nikto — it's `nikto.pl` (needs Perl installed)
- **masscan**→ https://github.com/robertdavidgraham/masscan — needs Npcap; use a prebuilt Windows release

---

## Linux

```bash
# Debian / Ubuntu
sudo apt-get update && sudo apt-get install -y nmap yara nikto masscan sslscan whois
# Fedora / RHEL
sudo dnf install -y nmap yara nikto masscan sslscan whois
```

## macOS (Homebrew)

```bash
brew install nmap yara nikto sslscan whois masscan
```

---

## OCR for scanned PDFs  (Resource Library)

The **Resource Library** OCRs scanned / image-only PDFs **out of the box — no system
binary required.** The pure-pip packages `rapidocr-onnxruntime` + `pypdfium2` + `pillow`
(in `requirements.txt`) bundle everything, including the OCR models, so it works offline
the moment the venv is installed.

Tuning (`.env`): `OCR_ENABLED` (default true), `OCR_DPI` (300), `OCR_MAX_PAGES` (100).
If you happen to already have the **Tesseract** binary installed it is auto-used as a
fallback (`TESSERACT_PATH=...`, `OCR_LANG=eng+fra`), but it is **not needed**.

---

## One-shot

The starter scripts do **all of the above automatically** for your OS:

```bash
bash start.sh        # Linux / macOS / Git Bash  (Windows: installs via Chocolatey w/ UAC)
```
```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1    # Windows native
```

## After installing

If Talos was already running, restart it so it inherits the updated PATH (or just rely on
auto-detect, which also scans `tools\` and the Chocolatey bin):

```powershell
python run.py        # venv active → http://127.0.0.1:8000
```
