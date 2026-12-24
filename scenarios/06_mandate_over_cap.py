"""Scenario 6 -- the caller is genuine, but the user set limits.

Scenarios 1 to 5 ask who is calling. Here the agent holds its key and passes
every DPoP check, and the question is what the user allowed it to spend. The user
signs a mandate with a different key: one bookshop, 50.00 per payment, 80.00 in
total, and a person must approve anything above 40.00. The server enforces it,
whatever the agent asks for.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import anyio
from _harness import Reporter, Server, settings_for

from aaif_ap2_demo.client_auth import DPoPAuth, obtain_token
from aaif_ap2_demo.crypto import generate_ec_keypair, key_thumbprint
from aaif_ap2_demo.guard.enforce import mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.mcp_client import call_tool

LIMITS = [
    {"type": "payment.amount_range", "currency": "USD", "max": 50_00},
    {"type": "payment.budget", "currency": "USD", "max": 80_00},
    {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"},
    {"type": "payment.allowed_payees", "allowed": [{"id": "m1", "name": "Demo Books"}]},
    {"type": "x-aaif-demo.approval_threshold", "currency": "USD", "above": 40_00},
]


async def _body(port: int, agent_key, rep: Reporter) -> None:
    settings = settings_for(port)
    token = await obtain_token(settings.token_url, agent_key)
    auth = DPoPAuth(agent_key, token["access_token"])

    async def call(tool: str, **arguments):
        return (await call_tool(settings, tool, arguments, mode="dpop", auth=auth))["structured"]

    async def new_cart(price: float, payee_id: str = "m1") -> str:
        return (await call("create_cart", items=[{"sku": "book", "price": price}], payee_id=payee_id))["cart_id"]

    async def pay(cart_id: str):
        # max_amount is the agent's own number. It is set high on purpose.
        return await call("authorize_payment", cart_id=cart_id, max_amount=100_000)

    async def balance() -> float:
        return (await call("get_balance", account="acct-alice"))["balance"]

    def refused(label: str, got: dict, outcome: str, code: str) -> None:
        rep.check(
            label,
            expected=f"{outcome} ['{code}']",
            got=f"{got.get('outcome')} {got.get('reasons')}",
            passed=got.get("outcome") == outcome and got.get("reasons") == [code] and "receipt" not in got,
        )

    cart = await new_cart(35.0)
    first, retry = await pay(cart), await pay(cart)
    after = await balance()
    rep.check(
        "35.00 is inside the mandate, and a retry does not pay twice",
        expected="same receipt both times, balance 215.0",
        got=f"same_receipt={'receipt' in first and first == retry}, balance={after}",
        passed="receipt" in first and first == retry and after == 215.0,
    )

    refused("60.00 is over the cap per payment", await pay(await new_cart(60.0)), "deny", "amount_above_max")
    refused("another merchant is refused", await pay(await new_cart(5.0, "m3")), "deny", "payee_not_allowed")
    refused("42.00 waits for a person", await pay(await new_cart(42.0)), "needs_approval", "approval_required")

    rep.step("splitting the spend into small carts: 35.00 more, then 35.00 again")
    await pay(await new_cart(35.0))
    refused("small carts still meet the total budget", await pay(await new_cart(35.0)), "deny", "budget_exceeded")

    after = await balance()
    rep.check(
        "refused and pending payments moved no money",
        expected="250.00 minus two payments of 35.00 = 180.0",
        got=f"balance={after}",
        passed=after == 180.0,
    )


def main() -> int:
    rep = Reporter("06 mandate: a genuine agent cannot spend past the user's limits")
    user_key, agent_key = generate_ec_keypair(), generate_ec_keypair()
    agent_jkt = key_thumbprint(agent_key)
    with tempfile.TemporaryDirectory() as mandates:
        signed = create_mandate(user_key=user_key, agent_jkt=agent_jkt, constraints=LIMITS, ttl_seconds=300)
        mandate_path(Path(mandates), agent_jkt).write_text(signed)
        env = {
            "GUARD_ENABLED": "1",
            "GUARD_MANDATE_DIR": mandates,
            "GUARD_TRUSTED_ISSUERS": key_thumbprint(user_key),  # the server only knows the user's public key
        }
        with Server(mode="dpop", env=env) as srv:
            anyio.run(_body, srv.port, agent_key, rep)
    return rep.done()


if __name__ == "__main__":
    raise SystemExit(main())
