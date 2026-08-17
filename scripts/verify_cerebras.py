"""Quick connectivity + capability probe for the Cerebras SDK.

Run:  python scripts/verify_cerebras.py
Verifies: import path, API key, both model names, and tool-calling shape.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cerebras.cloud.sdk import Cerebras  # noqa: E402

from app.config import get_settings  # noqa: E402

settings = get_settings()
client = Cerebras(api_key=settings.cerebras_api_key)

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_weather",
            "description": "Get the current weather for a city.",
            "parameters": {
                "type": "object",
                "properties": {"city": {"type": "string"}},
                "required": ["city"],
            },
        },
    }
]

for model in (settings.default_model, settings.fallback_model):
    print(f"\n=== Model: {model} ===")
    try:
        # 1) plain completion
        r = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Reply with exactly: OK"}],
            max_completion_tokens=20,
        )
        print("  plain    :", repr(r.choices[0].message.content))

        # 2) tool calling
        r2 = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "What's the weather in Paris?"}],
            tools=TOOLS,
            tool_choice="auto",
            max_completion_tokens=200,
        )
        tcs = r2.choices[0].message.tool_calls
        if tcs:
            tc = tcs[0]
            print("  tool call:", tc.function.name, tc.function.arguments)
        else:
            print("  tool call: (model returned no tool call)",
                  repr(r2.choices[0].message.content))
    except Exception as e:  # noqa: BLE001
        print(f"  ERROR: {type(e).__name__}: {e}")

print("\nDone.")
