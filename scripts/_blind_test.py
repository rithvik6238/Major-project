"""Throwaway: upload PBA, then ask BLIND questions (no book name) via the live /api/chat."""
import json
import httpx

BASE = "http://127.0.0.1:8000"
PATH = r"C:\Users\induc\Downloads\Practical Binary Analysis 1st Edition (2019).pdf"

# Pure technical questions — NO book name, NO "from my resources" hint.
QUESTIONS = [
    "Explain the difference between linear disassembly and recursive disassembly, "
    "and the trade-offs of each.",
    "What is dynamic taint analysis and what are its main challenges?",
]


def ask(c, q):
    print("=" * 72)
    print("Q:", q)
    tools, answer = [], ""
    with c.stream("POST", f"{BASE}/api/chat",
                  json={"message": q, "history": [], "mode": "assistant"}) as resp:
        for line in resp.iter_lines():
            if not line or not line.startswith("data: "):
                continue
            ev = json.loads(line[6:])
            t = ev.get("type")
            if t == "tool_call":
                tools.append(ev["data"]["name"])
                print("  TOOL_CALL:", ev["data"]["name"], ev["data"].get("arguments"))
            elif t == "tool_result":
                print("  TOOL_RESULT:", ev["data"]["name"], "->", ev["data"].get("summary"))
            elif t == "message_done":
                answer = ev.get("data") or ""
    print("\nANSWER:\n", answer[:1500])
    print("\n[tools used:", tools, "]\n")


with httpx.Client(timeout=600) as c:
    data = open(PATH, "rb").read()
    r = c.post(f"{BASE}/api/resources/upload",
               files={"file": ("Practical Binary Analysis.pdf", data, "application/pdf")})
    j = r.json()
    print("UPLOAD", r.status_code, {k: j.get(k) for k in
          ("book_id", "title", "pages", "paragraphs", "ocr_pages", "duplicate")})
    print("library:", [b["title"] for b in c.get(f"{BASE}/api/resources").json()["books"]])
    print()
    for q in QUESTIONS:
        ask(c, q)
