"""An MCP client session that offers only the tools whose definition the user signed.

It compares ``tools/list`` with the pins on connect, when the server announces a change,
and before every call. The agent gets the unchanged tools. For any other tool it gets a
fixed refusal, never the new text, because that text may be the attack.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager, suppress
from typing import Any

import anyio
import httpx2
from mcp import types
from mcp.client.session import ClientSession
from pydantic import BaseModel, Field, ValidationError

from .. import crypto
from ..client_auth import BearerAuth, DPoPAuth, obtain_token
from ..config import SERVER_KEY_PATH, Settings
from ..mcp_client import ServerUnreachable, load_client_key, open_session
from . import audit
from .approvals_cli import quoted
from .policy import Outcome, Reason
from .tool_pins import Finding, PinError, PinStore, State, compare, freeze

log = logging.getLogger(__name__)

MAX_TOOLS = 500
MAX_PAGES = 50
# Keeps a drift record below the size limit of the log.
MAX_REASONS = 15

UNKNOWN = "tool_unknown"
CHECK_FAILED = "tool_check_failed"
_CODES = {
    State.NEW: "tool_not_pinned",
    State.CHANGED: "tool_definition_changed",
    State.REMOVED: "tool_removed",
    State.DUPLICATE: "tool_name_duplicate",
    State.PIN_INVALID: "tool_pin_invalid",
}
# Text for the agent. It never holds anything the server wrote.
_MESSAGES = {
    "tool_not_pinned": "The user has not approved this tool.",
    "tool_definition_changed": "This tool changed after the user approved it. The user has to review it first.",
    "tool_removed": "The server no longer offers this tool.",
    "tool_name_duplicate": "The server offers two tools with this name, so neither can be used.",
    "tool_pin_invalid": "The approval stored for this tool is not valid.",
    UNKNOWN: "There is no such tool.",
    CHECK_FAILED: "The tool definitions could not be checked, so no tool can be used.",
    audit.UNAVAILABLE: "The decision could not be recorded, so the tool was not called.",
}


_FAILURES = (PinError, audit.AuditError, OSError, ValueError, sqlite3.Error)


class _RawListing(BaseModel):
    """``tools/list`` as sent. The SDK's own type drops fields it does not know."""

    tools: list[dict[str, Any]]
    next_cursor: str | None = Field(default=None, alias="nextCursor")


class PinnedSession:
    def __init__(
        self,
        session: ClientSession,
        store: PinStore,
        log_to: audit.AuditLog,
        *,
        server: str,
        trusted: tuple[str, ...],
        principal: dict[str, Any],
    ):
        self._session, self._store, self._audit = session, store, log_to
        self._server, self._trusted, self._principal = server, trusted, principal
        self._lock = anyio.Lock()
        self._listing: list[str] | None = None
        self._logged: dict[str, Finding] = {}

    async def check(self) -> dict[str, Finding]:
        """Compare now, keep unapproved definitions for the user, and log drift that was not logged yet."""
        return (await self._checked())[0]

    async def list_tools(self) -> list[types.Tool]:
        """What the model may see: tools that are exactly as the user signed them. Raises if that is unknown."""
        found, served = await self._checked()
        return [types.Tool.model_validate(t) for t in served if found[t["name"]].state is State.UNCHANGED]

    async def _checked(self) -> tuple[dict[str, Finding], list[dict[str, Any]]]:
        try:
            return await self._check()
        except _FAILURES as exc:
            raise exc if isinstance(exc, PinError) else PinError(f"the check failed: {exc}") from exc

    async def _check(self) -> tuple[dict[str, Finding], list[dict[str, Any]]]:
        async with self._lock:
            served = await self._fetch()
            found = compare(
                served,
                self._store.pins(self._server),
                server=self._server,
                trusted=self._trusted,
                agent_jkt=self._principal["jkt"],
            )
            waiting = {
                t["name"]: freeze(t)
                for t in served
                if found[t["name"]].state in (State.NEW, State.CHANGED, State.PIN_INVALID)
            }
            if waiting != self._store.requests(self._server):
                self._store.replace_requests(self._server, waiting)
            drift = {name: f for name, f in found.items() if f.state is not State.UNCHANGED}
            if drift and drift != self._logged:
                self._record("tools/list", {}, [_reason(name, f) for name, f in sorted(drift.items())])
            self._logged = drift
            return found, served

    async def _fetch(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        params = None
        for _ in range(MAX_PAGES):
            try:
                page = await self._session.send_request(types.ListToolsRequest(params=params), _RawListing)
            except ValidationError:  # its text would quote the server
                raise PinError("the tool list is malformed") from None
            tools += page.tools
            if len(tools) > MAX_TOOLS:
                raise PinError("the server lists too many tools")
            if page.next_cursor is None:
                break
            params = types.PaginatedRequestParams(cursor=page.next_cursor)
        else:
            raise PinError("the tool list does not end")
        listing = [freeze(t) for t in tools]
        if listing != self._listing:
            # The SDK checks results against the output schemas it saw last, so let it see the new ones.
            params = None
            for _ in range(MAX_PAGES):
                seen = await self._session.list_tools(params=params)
                if seen.next_cursor is None:
                    break
                params = types.PaginatedRequestParams(cursor=seen.next_cursor)
            self._listing = listing
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> types.CallToolResult:
        try:
            finding = (await self._check())[0].get(name)
            if finding is not None and finding.state is State.UNCHANGED:
                reason = None
            elif finding is None:
                reason = Reason(UNKNOWN, quoted(name, 64))
            else:
                reason = _reason(name, finding)
        except audit.AuditError as exc:
            log.error("%s not called: %s", quoted(name), exc)
            return _refused(audit.UNAVAILABLE)
        except _FAILURES as exc:
            log.error("%s not called: %s", quoted(name), type(exc).__name__)
            reason = Reason(CHECK_FAILED, type(exc).__name__)
        if reason is None:
            return await self._session.call_tool(name, arguments)
        try:
            self._record(name, arguments or {}, [reason])
        except audit.AuditError as exc:
            log.error("%s refused without a record: %s", quoted(name), exc)
            return _refused(audit.UNAVAILABLE)
        return _refused(reason.code)

    def _record(self, tool: str, arguments: dict[str, Any], reasons: list[Reason]) -> None:
        if (more := len(reasons) - MAX_REASONS) > 0:
            reasons = [*reasons[:MAX_REASONS], Reason("more_tools", f"{more} more")]
        self._audit.append(
            audit.build_record(
                tool=tool, principal=self._principal, arguments=arguments, outcome=Outcome.DENY, reasons=reasons
            )
        )


def _reason(name: str, f: Finding) -> Reason:
    return Reason(_CODES[f.state], f"{quoted(name, 64)} pinned {f.pinned or '-'} served {f.served or '-'}")


def _refused(code: str) -> types.CallToolResult:
    body = {"outcome": Outcome.DENY.value, "reasons": [code], "message": _MESSAGES[code]}
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(body))], structured_content=body, is_error=True
    )


@contextmanager
def _unwrapped() -> Iterator[None]:
    """The task groups below wrap what the caller's block raises. Give a ``PinError`` back as itself."""
    try:
        yield
    except BaseExceptionGroup as group:
        found: Any = group.subgroup(PinError)
        if found is None:
            raise
        while isinstance(found, BaseExceptionGroup):
            found = found.exceptions[0]
        raise found from None


@asynccontextmanager
async def open_pinned_session(
    settings: Settings,
    *,
    mode: str | None = None,
    auth: DPoPAuth | BearerAuth | None = None,
    trusted: tuple[str, ...] | None = None,
) -> AsyncIterator[PinnedSession]:
    """``open_session``, with the pins checked. ``trusted`` replaces ``GUARD_TRUSTED_ISSUERS``."""
    mode = mode or settings.mode
    if auth is None and mode == "dpop":
        key = load_client_key()
        try:
            auth = DPoPAuth(key, (await obtain_token(settings.token_url, key))["access_token"])
        except (httpx2.ConnectError, httpx2.ConnectTimeout) as exc:
            raise ServerUnreachable(f"cannot reach {settings.base_url} - is `dpop-demo serve` running?") from exc
    jkt = crypto.key_thumbprint(auth.key) if isinstance(auth, DPoPAuth) else None
    wake, woken = anyio.create_memory_object_stream[None](1)

    async def on_message(message: Any) -> None:
        # Do not wait for a request here: it could block the loop that has to deliver the answer.
        if isinstance(message, types.ToolListChangedNotification):
            with suppress(anyio.WouldBlock):  # a check is already due
                wake.send_nowait(None)

    async def recheck(pinned: PinnedSession) -> None:
        async for _ in woken:
            try:
                await pinned.check()
            except Exception as exc:  # noqa: BLE001 - every call checks again and refuses by itself
                log.error("check after a change notice failed: %s", type(exc).__name__)

    with wake, woken, _unwrapped():
        async with open_session(settings, mode=mode, auth=auth, message_handler=on_message) as session:
            pinned = PinnedSession(
                session,
                PinStore(settings.tool_pins_path),
                audit.AuditLog(settings.audit_log_path, lambda: crypto.load_or_create_private_key(SERVER_KEY_PATH)),
                server=settings.mcp_url,
                trusted=settings.guard_trusted_issuers if trusted is None else trusted,
                principal={"auth": mode, "client_id": None, "jkt": jkt},
            )
            try:
                await pinned.check()
            except PinError as exc:
                log.error("check on connect failed: %s", exc)  # every call checks again and refuses by itself
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(recheck, pinned)
                yield pinned
                tasks.cancel_scope.cancel()
