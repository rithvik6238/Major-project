"""One-time Firebase project setup via Admin REST APIs (uses the service account).

  - create a Web App (if none) and fetch its client config
  - enable Email/Password sign-in

Writes the web config to firebase_web_config.json (served by /api/auth/config).
Run:  python scripts/firebase_setup.py
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402
import google.auth.transport.requests as gar  # noqa: E402
from google.oauth2 import service_account  # noqa: E402

from app.config import get_settings  # noqa: E402

s = get_settings()
PID = s.firebase_project_id or "sybersecurity"
FB = "https://firebase.googleapis.com/v1beta1"
IDT = "https://identitytoolkit.googleapis.com/admin/v2"

creds = service_account.Credentials.from_service_account_file(
    s.firebase_credentials, scopes=["https://www.googleapis.com/auth/cloud-platform"])
creds.refresh(gar.Request())
H = {"Authorization": f"Bearer {creds.token}", "Content-Type": "application/json"}


def get_or_create_web_app() -> str | None:
    r = httpx.get(f"{FB}/projects/{PID}/webApps", headers=H, timeout=30)
    r.raise_for_status()
    apps = r.json().get("apps", [])
    if apps:
        return apps[0]["appId"]
    print("creating web app…")
    r = httpx.post(f"{FB}/projects/{PID}/webApps", headers=H,
                   json={"displayName": "Talos Web"}, timeout=30)
    r.raise_for_status()
    op = r.json()
    name = op.get("name")
    for _ in range(30):
        if op.get("done"):
            break
        time.sleep(2)
        op = httpx.get(f"{FB}/{name}", headers=H, timeout=30).json()
    app_id = (op.get("response") or {}).get("appId")
    if not app_id:
        apps = httpx.get(f"{FB}/projects/{PID}/webApps", headers=H, timeout=30).json().get("apps", [])
        app_id = apps[0]["appId"] if apps else None
    return app_id


def enable_email_password():
    body = {"signIn": {"email": {"enabled": True, "passwordRequired": True}}}
    r = httpx.patch(f"{IDT}/projects/{PID}/config", headers=H,
                    params={"updateMask": "signIn.email.enabled,signIn.email.passwordRequired"},
                    json=body, timeout=30)
    return r.status_code, r.text[:200]


def main():
    app_id = get_or_create_web_app()
    print("web appId:", app_id)
    cfg = httpx.get(f"{FB}/projects/{PID}/webApps/{app_id}/config", headers=H, timeout=30).json()
    Path("firebase_web_config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    masked = {k: (v[:8] + "…" if k == "apiKey" and isinstance(v, str) else v) for k, v in cfg.items()}
    print("wrote firebase_web_config.json:", json.dumps(masked))
    code, txt = enable_email_password()
    print("enable email/password:", code, txt)


if __name__ == "__main__":
    main()
