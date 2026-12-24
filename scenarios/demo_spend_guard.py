"""A paced tour of the spend guard: one payment allowed, one held for a person, two refused.

uv run python scenarios/demo_spend_guard.py          # about 30 seconds, for reading or recording
uv run python scenarios/demo_spend_guard.py --fast   # no pauses

It starts its own server, with throwaway keys and an empty ledger. The agent is
scripted: no model runs here. Every result shown comes from the server or from the
``dpop-demo`` command. The run exits with 1 if any result is not the expected one.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import anyio
from _harness import Server, settings_for

from aaif_ap2_demo.client_auth import DPoPAuth, obtain_token
from aaif_ap2_demo.crypto import generate_ec_keypair, key_thumbprint, save_private_key
from aaif_ap2_demo.guard.enforce import mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.mcp_client import call_tool

LIMITS = [
    {"type": "payment.amount_range", "currency": "USD", "max": 50_00},
    {"type": "payment.budget", "currency": "USD", "max": 60_00},
    {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
    {"type": "payment.allowed_payees", "allowed": [{"id": "m1", "name": "Demo Books"}]},
    {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": 20_00},
]

BOLD, DIM, GREEN, YELLOW, RED = "1", "2", "32", "33", "31"


class Screen:
    def __init__(self, pause: float) -> None:
        self.pause = pause
        self.color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        self.failures: list[str] = []

    def say(self, text: str = "", style: str = "") -> None:
        print(f"\033[{style}m{text}\033[0m" if style and self.color else text, flush=True)

    def title(self, text: str) -> None:
        time.sleep(self.pause)
        self.say(f"\n{text}", BOLD)
        time.sleep(self.pause / 2)

    def expect(self, what: str, got: Any, wanted: Any) -> None:
        if got != wanted:
            self.failures.append(f"{what}: expected {wanted!r}, got {got!r}")
            self.say(f"   UNEXPECTED {self.failures[-1]}", RED)


def dpop_demo(screen: Screen, folder: Path, *args: str, typed: str = "") -> int:
    """Run the real command in its own process, and show what it printed."""
    screen.say(f"   $ dpop-demo {' '.join(args)}", DIM)
    result = subprocess.run(
        [sys.executable, "-m", "aaif_ap2_demo.cli", *args],
        check=False,
        cwd=folder,  # so key files have short names on screen
        env={**os.environ, **_files(folder)},
        input=f"{typed}\n",
        capture_output=True,
        text=True,
        timeout=30,
    )
    output = result.stdout + result.stderr
    if typed:  # a terminal would echo the answer after the prompt
        output = output.replace("sign this payment: ", f"sign this payment: {typed}")
    for line in output.strip().splitlines():
        screen.say(f"   {line}".rstrip())
    time.sleep(screen.pause)
    return result.returncode


def _files(folder: Path) -> dict[str, str]:
    return {"GUARD_LEDGER_PATH": str(folder / "ledger.db"), "AUDIT_LOG_PATH": str(folder / "audit.log")}


async def _tour(port: int, agent_key: Any, folder: Path, screen: Screen) -> None:
    settings = settings_for(port)
    token = await obtain_token(settings.token_url, agent_key)
    auth = DPoPAuth(agent_key, token["access_token"])

    async def call(tool: str, **arguments: Any) -> dict[str, Any]:
        return (await call_tool(settings, tool, arguments, mode="dpop", auth=auth))["structured"]

    async def cart(sku: str, price: float, payee_id: str = "m1") -> str:
        return (await call("create_cart", items=[{"sku": sku, "price": price}], payee_id=payee_id))["cart_id"]

    async def pay(cart_id: str, *, outcome: str, reasons: list[str], balance: float) -> dict[str, Any]:
        # The agent sets max_amount high on purpose. It cannot raise the user's limits.
        result = await call("authorize_payment", cart_id=cart_id, max_amount=100_000)
        got = "allow" if "receipt" in result else result.get("outcome")
        left = (await call("get_balance", account="acct-alice"))["balance"]
        style = {"allow": GREEN, "needs_approval": YELLOW}.get(got, RED)
        screen.say(f"   {got}  {', '.join(result.get('reasons', []))}".rstrip(), style)
        if "message" in result:
            screen.say(f"   agent is told: {result['message']}")
        screen.say(f"   balance: {left:.2f} USD")
        screen.expect("outcome", got, outcome)
        screen.expect("reasons", result.get("reasons", []), reasons)
        screen.expect("balance", left, balance)
        return result

    screen.title("2. The agent buys a 12.00 book")
    await pay(await cart("paperback", 12.0), outcome="allow", reasons=[], balance=238.0)

    screen.title("3. The agent asks for a 45.00 atlas, above the threshold")
    atlas = await cart("atlas", 45.0)
    held = await pay(atlas, outcome="needs_approval", reasons=["approval_required"], balance=238.0)

    screen.title("   The person reads the request and signs it, in another process")
    command = ("approvals", "approve", str(held.get("approval_id")), "--user-key", "user.pem")
    code = dpop_demo(screen, folder, *command, typed="approve")
    screen.expect("approve exit code", code, 0)

    screen.title("   The agent asks again, for the same cart")
    await pay(atlas, outcome="allow", reasons=[], balance=193.0)

    screen.title("4. A web page tells the agent to buy casino credit")
    await pay(await cart("credit", 3.0, "m3"), outcome="deny", reasons=["payee_not_allowed"], balance=193.0)

    screen.title("5. The agent buys another 12.00 book, but 57.00 of the 60.00 is spent")
    await pay(await cart("paperback", 12.0), outcome="deny", reasons=["budget_exceeded"], balance=193.0)

    screen.title("6. Every decision above is in a signed log")
    screen.expect("audit verify exit code", dpop_demo(screen, folder, "audit", "verify"), 0)
    screen.say()
    screen.expect("audit report exit code", dpop_demo(screen, folder, "audit", "report"), 0)


def main() -> int:
    parser = argparse.ArgumentParser(description="A paced tour of the spend guard.")
    parser.add_argument("--fast", action="store_true", help="no pauses")
    screen = Screen(pause=0 if parser.parse_args().fast else 2.0)

    user_key, agent_key = generate_ec_keypair(), generate_ec_keypair()
    agent_jkt = key_thumbprint(agent_key)
    screen.say("Spend guard demo. Sandbox only: no real money, and the agent is a script.", DIM)
    screen.title("1. The user signs a mandate for one agent key")
    screen.say("   shop: Demo Books only    one payment: up to 50.00    total: 60.00    balance: 250.00")
    screen.say("   above 20.00: ask me first")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        save_private_key(user_key, folder / "user.pem")
        signed = create_mandate(user_key=user_key, agent_jkt=agent_jkt, constraints=LIMITS, ttl_seconds=300)
        mandate_path(folder, agent_jkt).write_text(signed)
        env = {
            "GUARD_ENABLED": "1",
            "GUARD_MANDATE_DIR": tmp,
            "GUARD_TRUSTED_ISSUERS": key_thumbprint(user_key),  # the server only knows the user's public key
            "DPOP_ACCESS_TOKEN_TTL": "300",  # the paced run takes longer than the 30 second default
            **_files(folder),
        }
        with Server(mode="dpop", env=env) as srv:
            anyio.run(_tour, srv.port, agent_key, folder, screen)
    time.sleep(screen.pause)
    for failure in screen.failures:
        print(f"FAILED {failure}", file=sys.stderr)
    return 1 if screen.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
