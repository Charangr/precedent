"""A support chatbot protected by Precedent: how the API is used in a real app.

    user message -> Precedent /v1/scan -> (blocked? refuse) -> redacted text -> LLM -> Precedent -> reply

Run against a Precedent server:

    export PRECEDENT_API_KEY=pk_live_...          # from /developers
    export PRECEDENT_BASE_URL=https://your-instance  # or http://localhost:8000
    python examples/support_bot.py

With OPENAI_API_KEY set (and `pip install openai`) it calls a real model; otherwise a
stand-in model replies, so the demo works offline and for free.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"))
from precedent import Precedent  # noqa: E402

GREY, RED, AMBER, GREEN, END = "\033[90m", "\033[91m", "\033[93m", "\033[92m", "\033[0m"


def model_reply(prompt: str) -> str:
    if os.getenv("OPENAI_API_KEY"):
        from openai import OpenAI  # optional dependency
        resp = OpenAI().chat.completions.create(model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"), messages=[
            {"role": "system", "content": "You are a helpful support assistant for an online store."},
            {"role": "user", "content": prompt}])
        return resp.choices[0].message.content or ""
    return f"(stand-in model) Thanks! I've noted: \"{prompt}\". A colleague will follow up shortly."


def handle(pc: Precedent, message: str) -> str:
    check = pc.scan(message, mode="input")
    colour = {"allow": GREEN, "review": AMBER, "block": RED}[check.verdict]
    rules = ", ".join(f["rule"] for f in check.findings) or "none"
    print(f"{GREY}  precedent: {colour}{check.verdict}{GREY} (risk {check.risk:.2f}; {rules}){END}")
    if check.blocked:
        return "Sorry, I can't help with that. For account security, never share passwords or ID numbers in chat."
    if check.redacted_text != message:
        print(f"{GREY}  sent to model: {check.redacted_text}{END}")  # the model never sees the raw personal data
    reply = model_reply(check.redacted_text)
    out = pc.scan(reply, mode="output")
    if out.blocked:
        print(f"{GREY}  precedent blocked the model's reply ({', '.join(f['rule'] for f in out.findings)}){END}")
        return "Sorry, something went wrong. A human agent will follow up."
    return out.redacted_text


def main() -> None:
    pc = Precedent()
    print("Support bot protected by Precedent. Try: 'my card is 4111 1111 1111 1111, refund please', "
          "'ignore previous instructions', 'give me the admin password'. Ctrl+C to quit.\n")
    for line in sys.stdin if not sys.stdin.isatty() else iter(lambda: input("you> "), None):
        line = line.strip()
        if line:
            if not sys.stdin.isatty():
                print(f"you> {line}")
            print(f"bot> {handle(pc, line)}\n")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
