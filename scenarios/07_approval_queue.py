"""Scenario 7 -- a payment above the user's threshold waits for a person.

The mandate allows up to 50.00 per payment, but anything above 40.00 needs a
person. The agent asks for 45.00 and has to wait. The person approves with
``dpop-demo approvals approve`` and the user key, in a separate process. The
approval pays that cart once. It is worth nothing for another cart at the same
price, and the agent's own key cannot give one.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import anyio
from _harness import REPO_ROOT, Reporter, Server, settings_for

from aaif_ap2_demo.client_auth import DPoPAuth, obtain_token
from aaif_ap2_demo.crypto import generate_ec_keypair, key_thumbprint, save_private_key
from aaif_ap2_demo.guard.enforce import mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.mcp_client import call_tool, list_tools

LIMITS = [
    {"type": "payment.amount_range", "currency": "USD", "max": 50_00},
    {"type": "payment.budget", "currency": "USD", "max": 200_00},
    {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
    {"type": "payment.allowed_payees", "allowed": [{"id": "m1", "name": "Demo Books"}]},
    {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": 40_00},
]


def approve(ledger: Path, approval_id: str, key_file: Path) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "aaif_ap2_demo.cli", "approvals", "approve", approval_id, "--yes"]
    return subprocess.run(
        [*command, "--user-key", str(key_file)],
        check=False,
        cwd=REPO_ROOT,
        env={**os.environ, "GUARD_LEDGER_PATH": str(ledger)},
        capture_output=True,
        text=True,
        timeout=30,
    )


async def _body(port: int, agent_key, folder: Path, rep: Reporter) -> None:
    settings = settings_for(port)
    token = await obtain_token(settings.token_url, agent_key)
    auth = DPoPAuth(agent_key, token["access_token"])

    async def call(tool: str, **arguments):
        return (await call_tool(settings, tool, arguments, mode="dpop", auth=auth))["structured"]

    async def new_cart(sku: str) -> str:
        return (await call("create_cart", items=[{"sku": sku, "price": 45.0}], payee_id="m1"))["cart_id"]

    async def pay(cart_id: str):
        return await call("authorize_payment", cart_id=cart_id, max_amount=100)

    async def status(cart_id: str) -> str:
        return (await call("payment_status", cart_id=cart_id))["status"]

    async def balance() -> float:
        return (await call("get_balance", account="acct-alice"))["balance"]

    atlas = await new_cart("atlas")
    asked = await pay(atlas)
    seen, held = await status(atlas), await balance()
    rep.check(
        "45.00 is above the threshold, so it waits",
        expected="needs_approval, pending, balance 250.0",
        got=f"{asked.get('outcome')}, {seen}, balance {held}",
        passed=asked.get("outcome") == "needs_approval" and seen == "pending" and held == 250.0,
    )

    tools = await list_tools(settings, mode="dpop", auth=auth)
    tried = approve(folder / "ledger.db", asked["approval_id"], folder / "agent.pem")
    seen = await status(atlas)
    rep.check(
        "the agent cannot approve: no tool for it, and its own key is refused",
        expected="no approve tool, command fails, still pending",
        got=f"tools={tools}, exit={tried.returncode} ({tried.stderr.strip()}), {seen}",
        passed=not any("approve" in t for t in tools) and tried.returncode != 0 and seen == "pending",
    )

    rep.step("the person approves with the user key")
    approved = approve(folder / "ledger.db", asked["approval_id"], folder / "user.pem")
    seen = await status(atlas)

    swapped = await new_cart("gift card")
    other = await pay(swapped)
    after_swap = await balance()
    rep.check(
        "a swapped cart at the same price and merchant cannot use the approval",
        expected="first cart approved, swapped cart needs_approval, balance 250.0",
        got=f"exit={approved.returncode}, {seen}, swapped {other.get('outcome')}, balance {after_swap}",
        passed=seen == "approved" and other.get("outcome") == "needs_approval" and after_swap == 250.0,
    )

    first, again = await pay(atlas), await pay(atlas)
    after = await balance()
    rep.check(
        "the approved cart is paid, once",
        expected=f"receipt naming {asked['approval_id']}, same receipt on retry, balance 205.0",
        got=f"approval_id={first.get('receipt', {}).get('approval_id')}, same={first == again}, balance {after}",
        passed=first.get("receipt", {}).get("approval_id") == asked["approval_id"]
        and first == again
        and after == 205.0,
    )

    seen, retry, final = await status(swapped), await pay(swapped), await balance()
    rep.check(
        "the swapped cart still fails after the approval is used",
        expected="pending, needs_approval, balance 205.0",
        got=f"{seen}, {retry.get('outcome')}, balance {final}",
        passed=seen == "pending" and retry.get("outcome") == "needs_approval" and final == 205.0,
    )


def main() -> int:
    rep = Reporter("07 approval: a person decides above the threshold, for one exact cart")
    user_key, agent_key = generate_ec_keypair(), generate_ec_keypair()
    agent_jkt = key_thumbprint(agent_key)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        save_private_key(user_key, folder / "user.pem")
        save_private_key(agent_key, folder / "agent.pem")
        signed = create_mandate(user_key=user_key, agent_jkt=agent_jkt, constraints=LIMITS, ttl_seconds=300)
        mandate_path(folder, agent_jkt).write_text(signed)
        env = {
            "GUARD_ENABLED": "1",
            "GUARD_MANDATE_DIR": tmp,
            "GUARD_TRUSTED_ISSUERS": key_thumbprint(user_key),
            "GUARD_LEDGER_PATH": str(folder / "ledger.db"),  # shared with the person's command
        }
        with Server(mode="dpop", env=env) as srv:
            anyio.run(_body, srv.port, agent_key, folder, rep)
    return rep.done()


if __name__ == "__main__":
    raise SystemExit(main())
