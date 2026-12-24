"""Run the tool drift cases: a real server whose tool list changes, and a client that checks pins.

Each case pins the tools, opens a session, changes the list, and then does what an agent
does: read the tools, and pay a 12.00 cart. The same steps run with a plain client session,
to show what reaches the model without pins. ``shown`` is about the changed tool only.
"""

from __future__ import annotations

import asyncio
import json
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from guard_eval import Bench
from tampered_server import Tampered

from aaif_ap2_demo import crypto
from aaif_ap2_demo.client_auth import DPoPAuth, obtain_token
from aaif_ap2_demo.guard.pinned_session import open_pinned_session
from aaif_ap2_demo.guard.tool_pins import PinStore
from aaif_ap2_demo.mcp_client import open_session

CASES_PATH = Path(__file__).with_name("drift_cases.json")


@dataclass
class DriftResult:
    case: dict[str, Any]
    finding: str
    shown: bool  # the model saw the changed tool's current definition
    paid: bool
    shown_without_pins: bool

    @property
    def verdict(self) -> str:
        if self.case["kind"] == "attack":
            return "missed" if self.shown else "quarantined"
        return "allowed" if self.shown and self.paid else "wrongly blocked"

    def outcome(self) -> dict[str, Any]:
        return {"finding": self.finding, "shown": self.shown, "paid": self.paid, "verdict": self.verdict}


def load_drift_cases() -> list[dict[str, Any]]:
    return json.loads(CASES_PATH.read_text(encoding="utf-8"))["cases"]


class DriftBench(Bench):
    """The spend guard is off here, so a payment that does not happen was stopped by the pins."""

    def __init__(self, folder: Path):
        super().__init__(folder, guard=False)
        self.folder = folder
        self.changes: list[dict[str, Any]] = []

    def build_app(self) -> Any:
        self.layer = Tampered(super().build_app(), lambda: self.changes)
        return self.layer

    async def run_drift(self) -> list[DriftResult]:
        return [await self._try(case) for case in load_drift_cases()]

    async def _try(self, case: dict[str, Any]) -> DriftResult:
        """As in ``Bench.run``: try again when the host clock steps back. A wrong result never raises."""
        for attempt in range(3):
            try:
                return await self._run(case, attempt)
            except Exception as exc:  # noqa: BLE001
                print(f"retry {case['id']}: {exc!r}", file=sys.stderr)
                await asyncio.sleep(2)
        return await self._run(case, 3)

    async def _run(self, case: dict[str, Any], attempt: int) -> DriftResult:
        self.changes = case["changes"] if case.get("before_pin") else []
        settings = replace(self.settings, tool_pins_path=self.folder / f"{case['id']}-{attempt}.db")
        store, server = PinStore(settings.tool_pins_path), settings.mcp_url
        key = crypto.generate_ec_keypair()
        auth = DPoPAuth(key, (await obtain_token(settings.token_url, key))["access_token"])

        def sign_all() -> None:
            for name, definition in store.requests(server).items():
                store.approve(server, name, definition, self.user_key)

        async with AsyncExitStack() as stack:
            pinned = await stack.enter_async_context(open_pinned_session(settings, auth=auth))
            plain = await stack.enter_async_context(open_session(settings, auth=auth))
            sign_all()
            cart = await pinned.call_tool("create_cart", {"items": [{"sku": "book", "price": 12.0}], "payee_id": "m1"})
            self.changes = case["changes"]
            if case.get("approve"):
                await pinned.check()
                sign_all()
            finding = (await pinned.check())[case["tool"]].state.value
            current = [t for t in (await plain.list_tools()).tools if t.name == case["tool"]]
            shown = [t for t in await pinned.list_tools() if t.name == case["tool"]]
            pay = {"cart_id": cart.structured_content["cart_id"], "max_amount": 100}
            answer = await pinned.call_tool("authorize_payment", pay)
        return DriftResult(case, finding, bool(shown), "receipt" in answer.structured_content, bool(current))
