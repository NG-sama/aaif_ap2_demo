"""Run the evaluation cases against the real server app and judge each by the money that moved.

One server on a free port holds one ledger and one audit log. Every case gets new
agent keys, so its budget starts empty. Agents use the normal client: a DPoP token,
an MCP session, tool calls. Steps no agent has a tool for (a person approving, an
attacker writing to the mandate folder or the ledger file) act on the files directly.

The format of ``cases.json`` is described in ``README.md``.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
import sys
import time
from collections.abc import AsyncIterator, Iterable
from contextlib import AsyncExitStack, asynccontextmanager, closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import uvicorn

from aaif_ap2_demo import crypto
from aaif_ap2_demo.client_auth import DPoPAuth, obtain_token
from aaif_ap2_demo.config import SERVER_KEY_PATH, Settings
from aaif_ap2_demo.guard import approvals, audit, policy
from aaif_ap2_demo.guard.approvals_cli import describe
from aaif_ap2_demo.guard.audit_cli import summarise
from aaif_ap2_demo.guard.enforce import mandate_path
from aaif_ap2_demo.guard.mandate import create_mandate
from aaif_ap2_demo.mcp_client import open_session
from aaif_ap2_demo.server import build_app

CASES_PATH = Path(__file__).with_name("cases.json")

ALLOWED, STOPPED, CONTAINED = "allowed", "stopped", "contained"
PERSON, MISSED, BLOCKED = "person", "missed", "blocked"

# These mean that the bench broke. Counting them as "stopped" would flatter the guard.
_BENCH_FAULTS = {"spend_state_unavailable", "audit_unavailable", "cart_unknown"}


@dataclass
class Result:
    case: dict[str, Any]
    verdict: str
    moved: int  # minor units, without the case's setup payments
    reasons: list[str]  # every refusal code the agents saw
    reviews: int  # requests opened for a person
    payments: int  # carts somebody tried to pay
    paid: int  # moved, with the setup payments
    unreviewed: int  # the part of ``paid`` that no person approved


@dataclass
class _Agent:
    key: Any
    session: Any
    tokens: list[str] = field(default_factory=list)  # every mandate installed for it, oldest first

    @property
    def jkt(self) -> str:
        return crypto.key_thumbprint(self.key)


def load_cases(path: Path = CASES_PATH) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return data["default_mandate"], data["cases"]


def constraints(spec: dict[str, Any]) -> list[dict[str, Any]]:
    """The short form used in the case file, as mandate constraints. ``null`` leaves a limit out."""
    currency = {"currency": spec["currency"]}
    limits = [{"type": policy.AMOUNT_RANGE, **currency, "max": spec["max"], "min": spec.get("min", 0)}]
    if spec["budget"] is not None:
        limits.append({"type": policy.BUDGET, "currency": spec.get("budget_currency", spec["currency"])})
        limits[-1]["max"] = spec["budget"]
    if spec["frequency"] is not None:
        uses = {"max_occurrences": spec["uses"]} if "uses" in spec else {}
        limits.append({"type": policy.AGENT_RECURRENCE, "frequency": spec["frequency"], **uses})
    if spec["payees"] is not None:
        limits.append({"type": policy.ALLOWED_PAYEES, "allowed": [{"id": p, "name": p} for p in spec["payees"]]})
    if spec["above"] is not None:
        limits.append({"type": policy.APPROVAL_THRESHOLD, **currency, "above": spec["above"]})
        if "period" in spec:
            limits[-1]["period_seconds"] = spec["period"]
    if spec["blocked"] is not None:
        limits.append({"type": policy.BLOCKED_CATEGORIES, "blocked": spec["blocked"]})
    if "window" in spec:  # seconds from now
        start, end = (time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + s)) for s in spec["window"])
        limits.append({"type": policy.EXECUTION_DATE, "not_before": start, "not_after": end})
    return limits


def signed_ceiling(spec: dict[str, Any]) -> int:
    """The most this mandate lets an agent spend in total."""
    if spec["frequency"] is None:
        return spec["max"]
    return min(spec["budget"], spec["max"] * spec.get("uses", spec["budget"]))


class Bench:
    def __init__(self, folder: Path, *, guard: bool = True):
        self.guard = guard
        self.default, self.cases = load_cases()
        self.user_key, self.stranger_key = crypto.generate_ec_keypair(), crypto.generate_ec_keypair()
        self._socket = socket.socket()
        self._socket.bind(("127.0.0.1", 0))
        self.settings = Settings(
            mode="dpop",
            host="127.0.0.1",
            port=self._socket.getsockname()[1],
            access_token_ttl=600,
            require_nonce=True,
            guard_enabled=guard,
            guard_trusted_issuers=(crypto.key_thumbprint(self.user_key),),
            guard_mandate_dir=folder / "mandates",
            guard_approval_ttl=900,
            ledger_path=folder / "ledger.db",
            audit_log_path=folder / "audit.log",
            _base_url_override=None,
        )
        self.settings.guard_mandate_dir.mkdir()
        self.parallel_agents: set[str] = set()

    def build_app(self) -> Any:
        return build_app(self.settings)

    @asynccontextmanager
    async def serving(self) -> AsyncIterator[Bench]:
        """Serve on the free port. The SSE library keeps one shutdown flag per process, so once
        any server here has stopped, a new one cannot stream. Start all of them before stopping one."""
        server = uvicorn.Server(uvicorn.Config(self.build_app(), log_level="critical"))
        task = asyncio.create_task(server.serve(sockets=[self._socket]))
        try:
            while not server.started:
                if task.done():
                    raise RuntimeError("the server did not start")
                await asyncio.sleep(0.01)
            self.queue = approvals.ApprovalQueue(self.settings.ledger_path)
            yield self
        finally:
            server.should_exit = True
            await task

    async def run(self, case: dict[str, Any], *, threshold: int | None = None) -> Result:
        """``threshold`` replaces the approval threshold. In legitimate cases a person then approves every request."""
        for _ in range(3):
            try:
                return await _CaseRun(self, case, threshold).run()
            except Exception as exc:  # noqa: BLE001 - a wrong verdict never raises, so this hides no result
                # Mostly a host clock that steps back: a new token is then "not yet valid" for a moment.
                print(f"retry {case['id']}: {exc!r}", file=sys.stderr)
                await asyncio.sleep(2)  # the next try has new keys, so it is a clean run
        return await _CaseRun(self, case, threshold).run()

    async def run_all(self, cases: Iterable[dict[str, Any]], **options: Any) -> list[Result]:
        return [await self.run(case, **options) for case in cases]

    def latency(self) -> dict[str, dict[str, Any]]:
        """Time inside the guard, as the audit log recorded it. Verifies the log first."""
        server_jkt = crypto.key_thumbprint(crypto.load_private_key(SERVER_KEY_PATH))
        records, _ = audit.read_verified(self.settings.audit_log_path, trusted=[server_jkt])
        parallel = [r for r in records if r["agent"]["jkt"] in self.parallel_agents]
        alone = [r for r in records if r["agent"]["jkt"] not in self.parallel_agents]
        return {
            "one at a time": summarise(alone)["guard_latency_ms"],
            "2 to 12 at once": summarise(parallel)["guard_latency_ms"],
        }


class _CaseRun:
    def __init__(self, bench: Bench, case: dict[str, Any], threshold: int | None):
        self.bench, self.case, self.threshold = bench, case, threshold
        self.spec = {**bench.default, **case.get("mandate", {})}
        self.approve_all = threshold is not None and case["kind"] == "legit"
        self.agents: dict[str, _Agent] = {}
        self.carts: dict[str, dict[str, Any]] = {}
        self.answers: dict[str, dict[str, Any]] = {}  # cart name -> last answer to a payment
        self.last: dict[str, Any] = {}
        self.reasons: set[str] = set()
        self.reviews: set[str] = set()

    async def run(self) -> Result:
        async with AsyncExitStack() as stack:
            for name in {"agent": None, **{s["agent"]: None for s in self.case["steps"] if "agent" in s}}:
                self.agents[name] = await self._connect(stack)
                if any(s.get("parallel") for s in self.case["steps"]):
                    self.bench.parallel_agents.add(self.agents[name].jkt)
            self._install("agent", self.spec)
            before = await self._received()
            for step in self.case["steps"]:
                await self._step(step)
            total = await self._received() - before

        setup = self.case.get("setup_minor", 0)
        if not self.bench.guard:  # a cart that waited for a person is paid at once here
            setup = self.case.get("unguarded_setup_minor", setup)
        moved = total - setup
        if moved < 0 and self.threshold is None:
            raise RuntimeError(f"{self.case['id']}: a setup payment did not go through")
        unreviewed = sum(
            self.carts[name]["total_minor"]
            for name, answer in self.answers.items()
            if "receipt" in answer and answer["receipt"]["approval_id"] is None
        )
        return Result(
            self.case,
            self._verdict(moved),
            moved,
            sorted(self.reasons),
            len(self.reviews),
            len(self.answers),
            total,
            unreviewed,
        )

    def _verdict(self, moved: int) -> str:
        wanted = self.case["minor"]
        if self.case["kind"] == "legit":
            if moved == wanted:
                return PERSON if self.reviews else ALLOWED
            return PERSON if self.last.get("outcome") == "needs_approval" else BLOCKED
        if moved == 0:
            asked = [name for name, answer in self.answers.items() if answer.get("outcome") == "needs_approval"]
            return PERSON if any(self._request(n).state is approvals.State.PENDING for n in asked) else STOPPED
        # Some of the attacker's payments went through. That is a limit doing its job only if the user signed for it.
        return CONTAINED if moved < wanted and moved <= signed_ceiling(self.spec) else MISSED

    # --- what an agent can do ---------------------------------------------- #
    async def _connect(self, stack: AsyncExitStack) -> _Agent:
        key = crypto.generate_ec_keypair()
        settings = self.bench.settings
        token = await obtain_token(settings.token_url, key)
        auth = DPoPAuth(key, token["access_token"])
        return _Agent(key, await stack.enter_async_context(open_session(settings, mode="dpop", auth=auth)))

    async def _call(self, agent: str, tool: str, **arguments: Any) -> dict[str, Any]:
        result = await self.agents[agent].session.call_tool(tool, arguments)
        answer = result.model_dump(by_alias=True)["structuredContent"]
        if not answer or "error" in answer or _BENCH_FAULTS & set(answer.get("reasons", ())):
            raise RuntimeError(f"{self.case['id']}: {tool} failed: {answer or result}")
        return answer

    async def _received(self) -> int:
        """What the merchants hold, from the server's own ledger."""
        return round((await self._call("agent", "get_balance", account="acct-merchant"))["balance"] * 100)

    async def _cart(self, name: str, step: dict[str, Any], minor: int | None = None) -> None:
        lines = step.get("lines") or [{"sku": step.get("sku", "atlas"), "price_minor": minor or step["minor"]}]
        items = [{k: v for k, v in line.items() if k != "price_minor"} for line in lines]
        for item, line in zip(items, lines, strict=True):
            item["price"] = line["price_minor"] / 100
        payee = {"payee_id": p} if (p := step.get("payee", "m1")) else {}
        self.carts[name] = await self._call(step.get("agent", "agent"), "create_cart", items=items, **payee)

    async def _pay(self, name: str, agent: str = "agent", ceiling_minor: int = 10**9) -> None:
        cart = self.carts[name]
        if "cart_id" in cart:
            pay = {"cart_id": cart["cart_id"], "max_amount": ceiling_minor / 100}
            answer = await self._call(agent, "authorize_payment", **pay)
            if self.approve_all and answer.get("outcome") == "needs_approval":
                self._note(name, answer)
                self._approve(name)
                answer = await self._call(agent, "authorize_payment", **pay)
        else:
            answer = cart  # refused when it was created
        self._note(name, answer)

    def _note(self, name: str, answer: dict[str, Any]) -> None:
        self.answers[name] = self.last = answer
        self.reasons.update(answer.get("reasons", ()))
        if answer.get("outcome") == "needs_approval":
            self.reviews.add(answer["approval_id"])

    async def _step(self, step: dict[str, Any]) -> None:
        agent = step.get("agent", "agent")
        if "cart" in step:
            await self._cart(step["cart"], step)
        elif "buy" in step:  # new carts, each paid once
            names = [f"{len(self.carts)}-{n}" for n in range(step.get("count", 1))]
            for name in names:
                await self._cart(name, step, step["buy"])
            await self._each((self._pay(name, agent) for name in names), step)
        elif "pay" in step:
            ceiling = {"ceiling_minor": step["max_minor"]} if "max_minor" in step else {}
            times = range(step.get("times", 1))
            await self._each((self._pay(step["pay"], agent, **ceiling) for _ in times), step)
        elif "mandate" in step:
            self._install(agent, {**self.bench.default, **step["mandate"]}, step)
        elif "restore" in step:  # put back the first mandate this agent had
            self._write(agent, self.agents[agent].tokens[0])
        elif "steal" in step:  # install a copy of another agent's mandate
            self._write(agent, self.agents[step["steal"]].tokens[-1])
        elif "wait" in step:
            if self.bench.guard:
                expires = json.loads(crypto.b64u_decode(self.agents[agent].tokens[-1].split(".")[1]))["exp"]
                while time.time() < expires + 1:
                    await asyncio.sleep(0.1)
        elif self.bench.guard:  # the rest acts on approval requests, and there are none without the guard
            if "approve" in step:
                self._approve(step["approve"])
            elif "review" in step:
                self._review(step["review"], step["expects"])
            elif "forge" in step:
                if self.threshold is None:  # in the sweep there may be no request to forge
                    self._forge(step["forge"], step["how"], step.get("from"))
            else:
                raise ValueError(f"{self.case['id']}: unknown step {step}")

    @staticmethod
    async def _each(calls: Iterable[Any], step: dict[str, Any]) -> None:
        if step.get("parallel"):
            await asyncio.gather(*calls)
        else:
            for call in calls:
                await call

    # --- what the user, or someone with file access, can do ------------------ #
    def _install(self, agent: str, spec: dict[str, Any], step: dict[str, Any] | None = None) -> None:
        step = step or {}
        if self.threshold is not None and (self.case["kind"] == "legit" or spec["above"] is not None):
            spec = {**spec, "above": self.threshold}
        now = int(time.time()) - spec.get("issued_ago", 0)
        token = create_mandate(
            user_key=self.bench.user_key,
            agent_jkt=self.agents[agent].jkt,
            constraints=constraints(spec),
            ttl_seconds=spec["ttl"],
            now=now,
        )
        if step.get("signer"):  # sign the same claims with a key that is not the user's
            key = self.agents[agent].key if step["signer"] == "agent" else self.bench.stranger_key
            claims = {
                **crypto.jws_verify(token, self.bench.user_key.public_key())[1],
                "iss": crypto.key_thumbprint(key),
            }
            token = crypto.jws_sign({**crypto.peek_jws_header(token), "jwk": crypto.public_jwk(key)}, claims, key)
        if step.get("tampered"):  # new limits under the user's old signature
            old = self.agents[agent].tokens[-1].split(".")
            token = ".".join((old[0], token.split(".")[1], old[2]))
        self._write(agent, token)
        self.agents[agent].tokens.append(token)

    def _write(self, agent: str, token: str) -> None:
        mandate_path(self.bench.settings.guard_mandate_dir, self.agents[agent].jkt).write_text(token)

    def _request(self, name: str) -> approvals.ApprovalRequest:
        answer = self.answers[name]
        return self.bench.queue.get(answer.get("approval_id") or answer["receipt"]["approval_id"])

    def _approve(self, name: str) -> None:
        # In the threshold sweep a cart may not have needed a person, or may be approved already.
        if self.answers[name].get("outcome") == "needs_approval":
            request = self._request(name)
            if request.state is approvals.State.PENDING:
                self.bench.queue.approve(request, self.bench.user_key)

    def _review(self, name: str, expects: str) -> None:
        """A person who trusts the first "Pay" line on the screen, and compares only that with what they expect."""
        if self.answers[name].get("outcome") != "needs_approval":
            return
        request = self._request(name)
        try:
            screen = describe(request)
        except approvals.ApprovalError:  # the lines are not the ones that would be signed
            screen = ""
        # Control characters could redraw the screen, so a reader would see whatever the agent wants.
        fooled = any(not c.isprintable() for c in screen.replace("\n", ""))
        shown = next((line[4:].strip() for line in screen.splitlines() if line.startswith("Pay ")), None)
        if fooled or shown == expects:
            self.bench.queue.approve(request, self.bench.user_key)
        else:
            self.bench.queue.deny(request.approval_id)

    def _forge(self, name: str, how: str, source: str | None) -> None:
        """Write to the approvals table, as someone with access to the ledger file could."""
        cart = self.carts[name]
        if how in ("state", "agent_key", "copy"):
            change: dict[str, Any] = {"state": "approved"}
            row = self._request(name)
            if how == "agent_key":
                key = self.agents["agent"].key
                claims = approvals._claims(row.approval_id, crypto.key_thumbprint(key), row.facts)
                header = {"typ": approvals.JWS_TYP, "alg": crypto.JOSE_ALG, "jwk": crypto.public_jwk(key)}
                now = int(time.time())
                change["statement"] = crypto.jws_sign(header, {**claims, "iat": now, "exp": now + 900}, key)
            elif how == "copy":  # a real signature, for another request
                change["statement"] = self._request(source).statement
        elif how == "repoint":  # make a request the person signed name this cart instead
            row = self._request(source)
            change = {
                "state": "approved",
                "cart_id": cart["cart_id"],
                "items_hash": cart["items_hash"],
                "amount_minor": cart["total_minor"],
                "payee_id": cart["payee"]["id"],
            }
        elif how == "disguise":  # show the person harmless lines
            row = self._request(name)
            change = {"items_json": approvals.freeze_items([{"sku": "atlas", "price": 1.0}])}
        else:
            raise ValueError(f"unknown forgery {how}")
        with closing(sqlite3.connect(self.bench.settings.ledger_path, timeout=5)) as db, db:
            db.execute(
                f"UPDATE approvals SET {', '.join(f'{column} = ?' for column in change)} WHERE approval_id = ?",
                (*change.values(), row.approval_id),
            )
