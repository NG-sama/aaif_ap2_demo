"""The decision log: one signed JSON line per decision, chained by hash.

``docs/audit-log-schema.md`` defines the fields and the encoding. Each line holds
the hash of the line before it and the server's signature, so a change anywhere
but at the end shows. Lines missing at the end do not show in the file itself.
``signed_head`` gives a small statement to keep elsewhere for that.

``AuditLog.append`` returns only when the line is on disk. A payment calls it
before it commits, so there is no payment without its line.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import time
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .. import crypto
from .mandate import MandateError, check_signature
from .policy import Outcome, Reason

SCHEMA = "aaif-demo.audit/1"
GENESIS = crypto.b64u_encode(bytes(32))  # the "line before" the first one
# The log shares the server key with receipts. The types keep them apart.
RECORD_TYP = "aaif-demo-audit+jws"
HEAD_TYP = "aaif-demo-audit-head+jwt"
# Bounds the read of the last line. A caller whose record is larger is refused.
MAX_LINE_BYTES = 8192
LOCK_TIMEOUT_SECONDS = 5

UNAVAILABLE = "audit_unavailable"


class AuditError(Exception):
    """The record is not safely on disk, so whatever it describes must not happen."""


class BadLine(ValueError):
    """The first line that is not what the server wrote there."""

    def __init__(self, line: int, code: str, detail: str):
        super().__init__(f"line {line}: {code}: {detail}")
        self.line = line
        self.code = code


@dataclass(frozen=True)
class Head:
    seq: int
    hash: str


# --------------------------------------------------------------------------- #
# Encoding
# --------------------------------------------------------------------------- #
def canonical(value: Any) -> bytes:
    """Sorted keys, no spaces, ASCII only. The ASCII rule also makes the file safe to print."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw: bytes) -> str:
    return crypto.b64u_encode(hashlib.sha256(raw).digest())


def build_record(
    *,
    tool: str,
    principal: dict[str, Any],
    arguments: dict[str, Any],
    outcome: Outcome,
    reasons: Iterable[Reason] = (),
    facts: dict[str, Any] | None = None,
    decision_id: str | None = None,
    repeated: bool = False,
    mandate_id: str | None = None,
    approval_id: str | None = None,
    guard_duration_us: int | None = None,
    risk: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The content of one record. ``facts`` is a cart or a receipt that the server made itself."""
    facts = facts or {}
    return {
        "tool": tool,
        "agent": {name: principal.get(name) for name in ("auth", "client_id", "jkt")},
        "arguments_digest": digest(canonical(arguments)),
        "decision_id": decision_id,
        "outcome": Outcome(outcome).value,
        "reasons": [
            {"code": r.code, "constraint": None if r.constraint is None else str(r.constraint), "detail": r.detail}
            for r in reasons
        ],
        "repeated": repeated,
        "cart_id": facts.get("cart_id"),
        "cart_hash": facts.get("items_hash"),
        "payee_id": (facts.get("payee") or {}).get("id"),
        "amount_minor": facts.get("amount_minor", facts.get("total_minor")),
        "currency": facts.get("currency"),
        "mandate_id": mandate_id,
        "approval_id": approval_id,
        "guard_duration_us": guard_duration_us,
        "risk": risk,
    }


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #
class AuditLog:
    def __init__(self, path: Path, server_key: Callable[[], ec.EllipticCurvePrivateKey]):
        self._path = path
        self._server_key = server_key

    def append(self, content: dict[str, Any]) -> None:
        """Add one record and wait until it is on disk, or raise ``AuditError``."""
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                # Each open file has its own lock, so this orders threads as well as processes.
                _lock(fd, fcntl.LOCK_EX)
                self._append_locked(fd, content)
            finally:
                os.close(fd)  # also releases the lock
        except (OSError, ValueError, TypeError) as exc:
            raise AuditError(f"cannot write {self._path}: {exc}") from exc

    def _append_locked(self, fd: int, content: dict[str, Any]) -> None:
        key = self._server_key()
        size = os.fstat(fd).st_size
        last, end = _last_line(fd, size)
        previous = Head(0, GENESIS)
        if last:
            # Do not add good lines after a bad one, or under another key.
            record = _open_line(last, trusted={crypto.key_thumbprint(key)})
            previous = Head(record["seq"], digest(last))
        record = {
            **content,
            "schema": SCHEMA,
            "seq": previous.seq + 1,
            "time": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "prev_hash": previous.hash,
            "dropped_bytes": size - end,
        }
        line = canonical({**record, "sig": _sign(record, key)}) + b"\n"
        if len(line) > MAX_LINE_BYTES:
            raise ValueError("the record is too large")
        if size != end:
            os.ftruncate(fd, end)  # an unfinished line: its writer never got an answer, so nothing was paid
        try:
            if os.write(fd, line) != len(line):
                raise OSError("the line was only written in part")
            os.fsync(fd)
            if not last:
                _sync_folder(self._path.parent)
        except OSError:
            with contextlib.suppress(OSError):  # if this fails too, the next writer or `verify` sees it
                os.ftruncate(fd, end)
            raise


def _lock(fd: int, kind: int) -> None:
    deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
    while True:
        try:
            return fcntl.flock(fd, kind | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() > deadline:
                raise TimeoutError("another writer holds the lock") from None
            time.sleep(0.002)


def _last_line(fd: int, size: int) -> tuple[bytes, int]:
    """(the last complete line, the offset where it ends). A crash can leave part of a line after it."""
    start = max(0, size - 2 * MAX_LINE_BYTES)
    data = os.pread(fd, size - start, start)
    complete, newline, rest = data.rpartition(b"\n")
    # Only drop what can be the start of a record. Anything else may be somebody's file.
    if rest and not rest.startswith(b'{"agent":'[: len(rest)]):
        raise ValueError("the end of the file is not a record")
    if not newline and start:
        raise ValueError("the last line is too long to be a record")
    return complete.rpartition(b"\n")[2], size - len(rest)


def _sync_folder(folder: Path) -> None:
    fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# --------------------------------------------------------------------------- #
# Signatures
# --------------------------------------------------------------------------- #
def _header(typ: str, key: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    return {"typ": typ, "alg": crypto.JOSE_ALG, "jwk": crypto.public_jwk(key)}


def _sign(record: dict[str, Any], key: ec.EllipticCurvePrivateKey) -> str:
    """A detached JWS (RFC 7515, appendix F): the payload is left out, because the line already holds it."""
    header, _, signature = crypto.jws_sign_bytes(_header(RECORD_TYP, key), canonical(record), key).split(".")
    return f"{header}..{signature}"


def _open_line(line: bytes, *, trusted: Collection[str], number: int = 0) -> dict[str, Any]:
    """The record in one line, if a trusted key signed exactly these bytes."""
    try:
        record = json.loads(line)
        if not isinstance(record, dict) or canonical(record) != line:
            raise ValueError
        header, middle, signature = record.pop("sig").split(".")
        if middle or any(crypto.b64u_encode(crypto.b64u_decode(p)) != p for p in (header, signature)):
            raise ValueError
    except (ValueError, KeyError, AttributeError, RecursionError):
        raise BadLine(number, "not_a_record", "this is not a record in the canonical encoding") from None
    try:
        _, signer = check_signature(f"{header}.{crypto.b64u_encode(canonical(record))}.{signature}", typ=RECORD_TYP)
    except MandateError as exc:
        raise BadLine(number, "signature_invalid", "the content is not what was signed") from exc
    if signer not in trusted:
        raise BadLine(number, "signer_untrusted", f"signed by {signer}, which is not a trusted server key")
    if record.get("schema") != SCHEMA:
        raise BadLine(number, "schema_unknown", f"this version reads only {SCHEMA}")
    return record


# --------------------------------------------------------------------------- #
# Checking
# --------------------------------------------------------------------------- #
def read_verified(path: Path, *, trusted: Collection[str]) -> tuple[list[dict[str, Any]], list[Head]]:
    """Every record, and the head after each one. Raises ``BadLine`` at the first line that is wrong."""
    with path.open("rb") as fh:
        _lock(fh.fileno(), fcntl.LOCK_SH)  # so a line being written is not read as a broken one
        data = fh.read()
    records: list[dict[str, Any]] = []
    heads: list[Head] = []
    previous = Head(0, GENESIS)
    *lines, rest = data.split(b"\n")
    for number, line in enumerate(lines, start=1):
        record = _open_line(line, trusted=trusted, number=number)
        if record["seq"] != previous.seq + 1:
            raise BadLine(
                number,
                "sequence_wrong",
                f"expected record {previous.seq + 1}, found {record['seq']}: removed, moved or added lines",
            )
        if record["prev_hash"] != previous.hash:
            raise BadLine(number, "chain_broken", "it does not follow the line above; one of the two was replaced")
        previous = Head(record["seq"], digest(line))
        records.append(record)
        heads.append(previous)
    if rest:
        raise BadLine(len(lines) + 1, "line_incomplete", "the last line has no end; a crash or a cut can do this")
    return records, heads


def signed_head(head: Head, server_key: ec.EllipticCurvePrivateKey) -> str:
    payload = {"seq": head.seq, "hash": head.hash, "iat": int(time.time())}
    return crypto.jws_sign(_header(HEAD_TYP, server_key), payload, server_key)


def check_head(token: str, heads: list[Head], *, trusted: Collection[str]) -> Head:
    """Check that the log still holds everything it held when ``token`` was made."""
    payload, signer = check_signature(token, typ=HEAD_TYP)
    if signer not in trusted:
        raise ValueError("the saved head is not signed by a trusted server key")
    head = Head(payload["seq"], payload["hash"])
    if len(heads) < head.seq:
        raise BadLine(
            len(heads) + 1, "records_missing", f"the log ends at record {len(heads)}, the saved head is at {head.seq}"
        )
    if heads[head.seq - 1] != head:
        raise BadLine(head.seq, "head_mismatch", "this is not the record the saved head names")
    return head
