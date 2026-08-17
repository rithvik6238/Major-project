"""Inspect full message shape for the reasoning models."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cerebras.cloud.sdk import Cerebras  # noqa: E402
from app.config import get_settings  # noqa: E402

settings = get_settings()
client = Cerebras(api_key=settings.cerebras_api_key)

for model in (settings.default_model, settings.fallback_model):
    print(f"\n=== {model} ===")
    try:
        r = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Say hello in one short sentence."}],
            max_completion_tokens=500,
        )
        msg = r.choices[0].message
        print("  finish_reason:", r.choices[0].finish_reason)
        print("  message keys :", list(msg.model_dump().keys()))
        print("  content      :", repr(msg.content)[:300])
        print("  reasoning    :", repr(getattr(msg, "reasoning", "<no attr>"))[:300])
    except Exception as e:  # noqa: BLE001
        print("  ERROR:", type(e).__name__, e)
