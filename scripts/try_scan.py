"""Smoke-test the scanner against a safe public target."""
import asyncio
import json
import sys
from pathlib import Path

# Windows consoles default to cp1252 and can't print emoji; force UTF-8.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.scanner import scan  # noqa: E402


async def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(f"Scanning {target} ...\n")
    report = await scan(target)
    print(report.summary())
    print(f"IP: {report.ip}  |  duration: {report.duration_ms} ms")
    print(f"checks: {report.checks_run}")
    if report.errors:
        print(f"errors: {report.errors}")
    print("\nFindings:")
    for f in report.sorted_findings():
        print(f"  {f.severity.emoji} [{f.severity.value.upper():8}] {f.title}")
    # also confirm the compact dict serializes
    json.dumps(report.to_compact_dict())
    print("\ncompact dict OK")


asyncio.run(main())
