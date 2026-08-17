"""End-to-end test of the AI agent loop (chat -> tool calling -> answer)."""
import asyncio
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.ai.agent import run_agent  # noqa: E402


async def main():
    prompt = sys.argv[1] if len(sys.argv) > 1 else "Is example.com secure? Scan it."
    print(f"USER: {prompt}\n" + "=" * 60)
    answering = False
    async for event in run_agent(prompt):
        t = event["type"]
        if t == "status":
            print(f"[status] {event['data']}")
        elif t == "tool_call":
            print(f"[tool_call] {event['data']['name']}({event['data']['arguments']})")
        elif t == "tool_result":
            print(f"[tool_result] {event['data']['name']}: {event['data']['summary']}")
        elif t == "reasoning_delta":
            print(f"\033[2m{event['data']}\033[0m", end="", flush=True)
        elif t == "answer_delta":
            if not answering:
                print("\n" + "=" * 60 + "\nASSISTANT (streaming):\n")
                answering = True
            print(event["data"], end="", flush=True)
        elif t == "message_done":
            if not answering:  # nothing streamed (e.g. step-limit message)
                print("\n" + "=" * 60 + f"\nASSISTANT (model={event.get('model')}):\n")
                print(event["data"])
            else:
                print(f"\n\n[model={event.get('model')}]")
        elif t == "error":
            print(f"[ERROR] {event['data']}")


asyncio.run(main())
