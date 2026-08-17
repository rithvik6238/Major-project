#!/usr/bin/env bash
# ===========================================================================
#  Talos - ONE-SHOT setup + launch.  Just run it:
#
#     bash start.sh          # from PowerShell or CMD on Windows
#     ./start.sh             # from Git Bash / Linux / macOS (after: chmod +x start.sh)
#
#  Does EVERYTHING:
#    1) creates the Python virtualenv (venv/)
#    2) installs every Python package from requirements.txt
#    3) creates .env from .env.example if missing
#    4) installs the security CLI binaries (nmap, yara, whois, nikto, masscan,
#       sslscan) - Windows via Chocolatey (auto-elevates: APPROVE the UAC prompt),
#       Linux via apt/dnf, macOS via brew
#    5) launches the app on http://127.0.0.1:8000
# ===========================================================================
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || PY=python

echo "==> [1/5] Python virtualenv (venv)"
[ -d venv ] || "$PY" -m venv venv
if [ -x venv/Scripts/python.exe ]; then VPY="venv/Scripts/python.exe"; else VPY="venv/bin/python"; fi

echo "==> [2/5] Installing Python packages"
"$VPY" -m pip install --upgrade pip setuptools wheel
"$VPY" -m pip install -r requirements.txt

echo "==> [3/5] .env"
[ -f .env ] || { cp .env.example .env; echo "    created .env from .env.example - remember to fill in your keys"; }

echo "==> [4/5] Security CLI binaries"
BINS="nmap yara whois nikto strawberryperl masscan sslscan"
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*|*NT*)
    if command -v choco >/dev/null 2>&1; then
      echo "    Windows: launching elevated Chocolatey install - APPROVE the UAC prompt (separate window)"
      powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-Command','choco install -y $BINS'" || echo "    (skipped - UAC declined; app still runs, missing-binary tools say 'install X')"
    else
      echo "    Chocolatey not found. Install it from https://chocolatey.org/install then, in an ADMIN shell: choco install -y $BINS"
    fi
    ;;
  Linux)
    if   command -v apt-get >/dev/null 2>&1; then sudo apt-get update && sudo apt-get install -y nmap yara masscan nikto sslscan whois dnsutils traceroute iputils-ping openssl || true
    elif command -v dnf     >/dev/null 2>&1; then sudo dnf install -y nmap yara masscan nikto sslscan whois bind-utils traceroute iputils openssl || true
    else echo "    No apt/dnf found - install nmap/yara/... with your package manager."; fi
    ;;
  Darwin)
    if command -v brew >/dev/null 2>&1; then brew install nmap yara masscan nikto sslscan whois bind traceroute openssl || true
    else echo "    Homebrew not found - get it from https://brew.sh then: brew install nmap yara nikto sslscan whois"; fi
    ;;
  *) echo "    Unknown OS - skipping CLI tools (app still runs; missing-binary tools say 'install X')." ;;
esac

echo "==> [5/5] Starting Talos -> http://127.0.0.1:8000   (Ctrl+C to stop)"
exec "$VPY" run.py
