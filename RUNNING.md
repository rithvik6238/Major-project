# ▶️ Running Talos — Setup & Run Guide

Everything you need to set up the virtual environment, install dependencies, and
run the **Talos AI Security Assistant** on http://127.0.0.1:8000.

> **TL;DR (Windows):** open **PowerShell** in the project folder and run
> `powershell -ExecutionPolicy Bypass -File setup.ps1` — it does *everything*
> (venv → packages → optional CLI tools → launch). Then open http://127.0.0.1:8000.

---

## 0. Prerequisites

| Need | Notes |
|------|-------|
| **Python 3.11+** | `python --version`. Get it from https://python.org |
| **A Cerebras API key** | Required for the AI chat. Free at https://cloud.cerebras.ai — put it in `.env` |
| Git for Windows *(optional)* | Only if you want to run the `.sh` script on Windows (provides Git Bash) |
| Chocolatey *(optional)* | Only for the 6 binary tools (nmap/yara/…). See `INSTALL_BINARIES.md` |

---

## 1. One-command setup (recommended)

These scripts create the venv, install **all** Python packages, create `.env`, and start the server.

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1
```

**Linux / macOS / Git Bash:**
```bash
bash start.sh
```
> On Windows, `.sh` needs **Git Bash** (not WSL). If `bash` opens WSL, use the full path:
> `& "C:\Program Files\Git\bin\bash.exe" start.sh`

Skip to [§5 Open the app](#5-open-the-app) once it's running.

---

## 2. Manual setup (step by step)

### 2.1 Create the virtual environment
```bash
python -m venv venv
```
This makes a `venv\` folder that holds all the project's Python packages, isolated
from your system Python.

### 2.2 Activate the venv
Pick the line for **your shell** (you'll see `(venv)` appear in the prompt):

| Shell | Command |
|-------|---------|
| **PowerShell** | `.\venv\Scripts\Activate.ps1` |
| **Windows CMD** | `venv\Scripts\activate.bat` |
| **Git Bash** (Windows) | `source venv/Scripts/activate` |
| **Linux / macOS** | `source venv/bin/activate` |

> **PowerShell blocks the script?** Run this once in the window, then activate again:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
> ```

To leave the venv later, just type `deactivate`.

### 2.3 Install the dependencies
With the venv **active**:
```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```
This installs FastAPI, the Cerebras SDK, the ML stack, and all the
security-tool libraries (codext, yara-python, zxcvbn, netaddr, …).

### 2.4 Configure your secrets
```powershell
copy .env.example .env      # Windows
# cp .env.example .env      # Linux / macOS
```
Open `.env` and set at least:
```ini
CEREBRAS_API_KEY=your-cerebras-key-here
```
Everything else is optional (alerts, admin password — see the
comments in `.env.example`). **Never commit `.env`** — it's gitignored.

---

## 3. Run the app

With the venv **active**:
```bash
python run.py
```
…or **without** activating, point straight at the venv interpreter:
```powershell
.\venv\Scripts\python.exe run.py
```

You'll see:
```
Talos AI Security Assistant
-> http://127.0.0.1:8000
INFO: Application startup complete.
```
The server **auto-reloads** when you edit code. Press **Ctrl+C** to stop it.

---

## 4. (Optional) Install the 6 CLI binary tools

Most of the **83 tools** are pure-Python and work immediately. Six wrap real CLI
programs (nmap, yara, masscan, nikto, sslscan, whois). To enable them, follow
**`INSTALL_BINARIES.md`** — on Windows it's one admin command:
```powershell
choco install -y nmap yara nikto strawberryperl sslscan whois masscan
```
Until then, those tools just show a friendly *"install X"* message — nothing breaks.

---

## 5. Open the app

Go to **http://127.0.0.1:8000**.

- **No sign-in required** — the app opens directly in local mode.
- **Tools** tab 🧰 — browse all **83 security tools**; click any tool to open its
  workspace (animation + inputs + run).
- **Assistant / Learn / Research** — chat with the AI, learn mode, paper search.
- **Admin dashboard** — http://127.0.0.1:8000/admin (separate HTTP login using
  `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`). Shows blocked IPs + attack feed.

---

## 6. Run the tests
```bash
.\venv\Scripts\python.exe -m pytest tests/ -q     # Windows (venv not active)
# or, with venv active:  pytest tests/ -q
```
You should see `18 passed`. To exercise **every** security tool:
```bash
.\venv\Scripts\python.exe scripts\test_all_tools.py
```

---

## 7. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `Activate.ps1 cannot be loaded` (PowerShell) | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned`, then activate |
| `bash start.sh` runs Linux/WSL, paths look wrong | Use **Git Bash**: `& "C:\Program Files\Git\bin\bash.exe" start.sh` |
| `/usr/bin/env: not recognized` | You ran a `.sh` file in PowerShell — call `bash` explicitly (see above) |
| A new tool says *"… unavailable"* | The app isn't running from the venv. Use `.\venv\Scripts\python.exe run.py` |
| `Address already in use` / port 8000 busy | Another instance is running — stop it (Ctrl+C) or close the other terminal |
| AI chat says no key | Set `CEREBRAS_API_KEY` in `.env` and restart |
| `nmap/yara/... not installed` in a tool | Expected — run the Chocolatey command in §4 (admin) |

---

## Quick reference

```powershell
# from scratch
python -m venv venv
.\venv\Scripts\Activate.ps1            # PowerShell  (or activate.bat / source …)
pip install -r requirements.txt
copy .env.example .env                 # then set CEREBRAS_API_KEY
python run.py                          # -> http://127.0.0.1:8000

# every day after that
.\venv\Scripts\Activate.ps1
python run.py
```
