# ---------------------------------------------------------------------------
#  Talos - one-shot setup + launch  (Windows / PowerShell)
#    Right-click > "Run with PowerShell", or:  powershell -ExecutionPolicy Bypass -File setup.ps1
#  Creates venv, installs all Python packages, installs the security CLI
#  binaries (nmap/yara/...) via Chocolatey (asks for admin once), then runs.
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

Write-Host "==> Talos setup (Windows)" -ForegroundColor Cyan

# 1) virtualenv ------------------------------------------------------------
if (-not (Test-Path venv)) {
  Write-Host "==> Creating virtualenv (venv)"
  python -m venv venv
}
$vpy = Join-Path $PSScriptRoot 'venv\Scripts\python.exe'

# 2) python packages -------------------------------------------------------
Write-Host "==> Installing Python packages"
& $vpy -m pip install --upgrade pip setuptools wheel
& $vpy -m pip install -r requirements.txt

# 3) .env ------------------------------------------------------------------
if (-not (Test-Path .env)) {
  Write-Host "==> Creating .env from .env.example  (fill in your keys!)" -ForegroundColor Yellow
  Copy-Item .env.example .env
}

# 4) security CLI binaries via Chocolatey (self-elevates if needed) --------
$bins = @('nmap','yara','masscan','nikto','sslscan','whois','strawberryperl')
if (Get-Command choco -ErrorAction SilentlyContinue) {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
             ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($isAdmin) {
    Write-Host "==> Installing security binaries via Chocolatey"
    foreach ($b in $bins) { Write-Host "    choco install $b"; choco install -y $b }
  } else {
    Write-Host "==> Requesting admin to install nmap/yara/... (UAC prompt)" -ForegroundColor Yellow
    $list = $bins -join "','"
    $cmd  = "foreach (`$p in '$list') { choco install -y `$p }; Write-Host 'Done. You can close this window.'; pause"
    Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile","-ExecutionPolicy","Bypass","-Command",$cmd
    Write-Host "   (Install runs in the elevated window; the app will start now regardless.)"
  }
} else {
  Write-Host "!! Chocolatey not found. Install it from https://chocolatey.org/install then re-run," -ForegroundColor Yellow
  Write-Host "   or install nmap/yara manually. The app still runs; missing-binary tools say 'install X'."
}

# 5) launch ----------------------------------------------------------------
Write-Host "==> Starting Talos  ->  http://127.0.0.1:8000" -ForegroundColor Green
& $vpy run.py
