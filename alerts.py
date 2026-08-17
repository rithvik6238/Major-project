"""Email alerts — credentials now come from environment (.env), never hardcoded.

Set ALERT_EMAIL and ALERT_EMAIL_PASSWORD in your .env to enable.
(Previously this file contained a hardcoded Gmail app password — removed.)
"""
import smtplib
from email.mime.text import MIMEText

from app.config import get_settings


def send_email_alert(ip: str, attempts: int) -> bool:
    """Send a brute-force alert email. Returns True if sent, False if disabled/failed."""
    s = get_settings()
    if not s.email_enabled:
        print("Email alerts disabled (set ALERT_EMAIL / ALERT_EMAIL_PASSWORD in .env).")
        return False

    body = (
        "ALERT!\n\n"
        "Suspicious login activity detected.\n\n"
        f"IP Address: {ip}\n"
        f"Failed Attempts: {attempts}\n"
    )
    msg = MIMEText(body)
    msg["Subject"] = "Brute Force Attack Alert"
    msg["From"] = s.alert_email
    msg["To"] = s.alert_email

    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15) as server:
            server.starttls()
            server.login(s.alert_email, s.alert_email_password)
            server.send_message(msg)
        print("Email alert sent.")
        return True
    except Exception as e:  # noqa: BLE001
        print(f"Email alert failed: {e}")
        return False
