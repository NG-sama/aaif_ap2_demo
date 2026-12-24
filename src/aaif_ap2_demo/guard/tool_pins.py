"""Pins for MCP tool definitions: what the user approved, and whether the server still serves it.

A pin is a statement signed by the user's key over one server URL, one tool name and the
fingerprint of the whole definition. The client checks it, because the server is the party
that could change a tool after it was approved. ``pinned_session`` applies the result.

The database also holds the last unapproved definition an agent was served, so the user
signs what the agent met and not what the server shows to someone who asks later. No row
is trusted: ``compare`` checks every signature again.
"""

from __future__ import annotations

import json
import time
import unicodedata
from collections import Counter
from collections.abc import Collection, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .. import crypto
from .audit import canonical, digest
from .ledger import connect
from .mandate import MandateError, check_signature

# Its own type, so a mandate or a payment approval can never be read as a pin.
JWS_TYP = "aaif-demo-tool-pin+jwt"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS pins (
    server TEXT NOT NULL, name TEXT NOT NULL, definition TEXT NOT NULL, statement TEXT NOT NULL,
    PRIMARY KEY (server, name)
) STRICT;
CREATE TABLE IF NOT EXISTS requests (
    server TEXT NOT NULL, name TEXT NOT NULL, definition TEXT NOT NULL,
    PRIMARY KEY (server, name)
) STRICT;
"""


class PinError(ValueError):
    """The definitions cannot be checked, or the person's action cannot be carried out."""


class State(StrEnum):
    UNCHANGED = "unchanged"
    NEW = "new"
    CHANGED = "changed"
    REMOVED = "removed"
    DUPLICATE = "duplicate"  # one name, two definitions: a call by name could mean either
    PIN_INVALID = "pin_invalid"


@dataclass(frozen=True)
class Pin:
    definition: str  # for the diff only; the fingerprint in ``statement`` decides
    statement: str

    def is_signed(self, server: str, name: str, trusted: Collection[str]) -> bool:
        """Whether the user signed the stored definition itself, so it can stand as "before" in a diff."""
        return _signed_fingerprint(self, server, name, trusted, None) == _hash(self.definition)


@dataclass(frozen=True)
class Finding:
    state: State
    served: str | None = None  # fingerprints
    pinned: str | None = None


# --------------------------------------------------------------------------- #
# The decision
# --------------------------------------------------------------------------- #
def freeze(definition: Mapping[str, Any]) -> str:
    """Every field as served, unknown ones too. Sorted keys, so key order does not matter. No Unicode clean-up."""
    try:
        return canonical(definition).decode("ascii")
    except (ValueError, TypeError, RecursionError) as exc:
        raise PinError("a tool definition cannot be encoded") from exc


def fingerprint(definition: Mapping[str, Any]) -> str:
    return _hash(freeze(definition))


def _hash(frozen: str) -> str:
    return digest(frozen.encode("ascii"))


def compare(
    served: Sequence[Mapping[str, Any]],
    pins: Mapping[str, Pin],
    *,
    server: str,
    trusted: Collection[str],
    agent_jkt: str | None,
) -> dict[str, Finding]:
    """What the server lists now, against what the user signed. Only ``UNCHANGED`` may be used."""
    if not all(isinstance(t, Mapping) and isinstance(t.get("name"), str) for t in served):
        raise PinError("the server listed a tool without a name")
    count = Counter(t["name"] for t in served)
    found: dict[str, Finding] = {}
    for tool in served:
        name, now = tool["name"], fingerprint(tool)
        if count[name] > 1:
            found[name] = Finding(State.DUPLICATE)
        elif name not in pins:
            found[name] = Finding(State.NEW, now)
        else:
            signed = _signed_fingerprint(pins[name], server, name, trusted, agent_jkt)
            state = State.PIN_INVALID if signed is None else State.UNCHANGED if signed == now else State.CHANGED
            found[name] = Finding(state, now, signed)
    for name in pins.keys() - count.keys():
        signed = _signed_fingerprint(pins[name], server, name, trusted, agent_jkt)
        found[name] = Finding(State.REMOVED, None, signed)
    return found


def _signed_fingerprint(
    pin: Pin, server: str, name: str, trusted: Collection[str], agent_jkt: str | None
) -> str | None:
    """The fingerprint the user signed for this tool, or None if the statement does not count."""
    try:
        payload, signer = check_signature(pin.statement, typ=JWS_TYP)
    except MandateError:
        return None
    # As with mandates: the agent's key cannot approve, even if someone put it in the trusted set.
    if signer not in trusted or signer == agent_jkt or not isinstance(payload, dict):
        return None
    signed = payload.get("fingerprint")
    if not isinstance(signed, str) or type(payload.get("iat")) is not int:
        return None
    return signed if payload == {**_claims(signer, server, name, signed), "iat": payload["iat"]} else None


def _claims(issuer: str, server: str, name: str, signed: str) -> dict[str, Any]:
    return {"iss": issuer, "decision": "approve", "server": server, "tool": name, "fingerprint": signed}


# --------------------------------------------------------------------------- #
# Storage
# --------------------------------------------------------------------------- #
class PinStore:
    """Raises ``sqlite3.Error`` if storage fails."""

    def __init__(self, path: Path):
        self._path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(connect(path)) as db:
            db.executescript(_SCHEMA)

    def pins(self, server: str) -> dict[str, Pin]:
        with closing(connect(self._path)) as db:
            rows = db.execute("SELECT name, definition, statement FROM pins WHERE server = ?", (server,))
            return {name: Pin(definition, statement) for name, definition, statement in rows}

    def requests(self, server: str) -> dict[str, str]:
        """The definitions that wait for the user, by tool name."""
        with closing(connect(self._path)) as db:
            return dict(db.execute("SELECT name, definition FROM requests WHERE server = ?", (server,)))

    def replace_requests(self, server: str, definitions: Mapping[str, str]) -> None:
        with closing(connect(self._path)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM requests WHERE server = ?", (server,))
            db.executemany("INSERT INTO requests VALUES (?, ?, ?)", [(server, n, d) for n, d in definitions.items()])
            db.execute("COMMIT")

    def approve(self, server: str, name: str, definition: str, user_key: ec.EllipticCurvePrivateKey) -> None:
        """Sign exactly the definition that was shown."""
        claims = _claims(crypto.key_thumbprint(user_key), server, name, _hash(definition))
        header = {"typ": JWS_TYP, "alg": crypto.JOSE_ALG, "jwk": crypto.public_jwk(user_key)}
        statement = crypto.jws_sign(header, {**claims, "iat": int(time.time())}, user_key)
        with closing(connect(self._path)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR REPLACE INTO pins VALUES (?, ?, ?, ?)", (server, name, definition, statement))
            db.execute(
                "DELETE FROM requests WHERE server = ? AND name = ? AND definition = ?", (server, name, definition)
            )
            db.execute("COMMIT")


# --------------------------------------------------------------------------- #
# The diff a person reads
# --------------------------------------------------------------------------- #
def describe_change(before: str | None, after: str) -> str:
    """Every difference between two frozen definitions, in printable ASCII.

    The server wrote this text. It stays JSON-escaped, so it cannot start a line, move the
    cursor or hide a character. Long values are wrapped, not cut: the person signs all of it.
    """
    old = dict(_leaves(json.loads(before))) if before else {}
    new = dict(_leaves(json.loads(after)))
    lines: list[str] = []
    for path in sorted(old.keys() | new.keys()):
        if old.get(path) == new.get(path):
            continue
        lines.append(f"  {path}")
        a, b = old.get(path), new.get(path)
        start = end = 0
        if a is not None and b is not None:
            start, end = _common_ends(a, b)
        for sign, text in (("-", a), ("+", b)):
            if text is not None:
                lines += _wrapped(sign, text, start, end)
    if odd := _odd_characters([v for k, v in new.items() if old.get(k) != v]):
        lines += ["  Characters outside plain ASCII in the new text:", *(f"    {line}" for line in odd)]
    return "\n".join(lines) or "  no difference"


def _leaves(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """(path, JSON text) of each value. Keys are the server's text too, so paths are escaped JSON as well."""
    if isinstance(value, dict | list) and value:
        pairs = value.items() if isinstance(value, dict) else enumerate(value)
        for key, child in pairs:
            yield from _leaves(child, f"{path}[{json.dumps(key)}]")
    else:
        yield path, json.dumps(value)


def _common_ends(a: str, b: str) -> tuple[int, int]:
    """How many characters to leave out at the start and the end, keeping some context."""
    shortest = min(len(a), len(b))
    start = next((n for n in range(shortest) if a[n] != b[n]), shortest)
    end = next((n for n in range(shortest - start) if a[-1 - n] != b[-1 - n]), shortest - start)
    return max(0, start - 30), max(0, end - 30)


def _wrapped(sign: str, text: str, start: int, end: int, width: int = 90) -> list[str]:
    shown = text[start : len(text) - end]
    if start:
        shown = f"({start} same) ...{shown}"
    if end:
        shown = f"{shown}... ({end} same)"
    return [f"    {sign} {shown[n : n + width]}" for n in range(0, len(shown), width)]


def _odd_characters(leaves: list[str]) -> list[str]:
    text = "".join(value for leaf in leaves if isinstance(value := json.loads(leaf), str))
    return [
        f"U+{ord(char):04X} {unicodedata.name(char, 'UNNAMED')} x{n}"
        for char, n in sorted(Counter(c for c in text if not 0x20 <= ord(c) < 0x7F).items())
    ]
