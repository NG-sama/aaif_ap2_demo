"""Server-side DPoP nonce management (RFC 9449 section 8 / 9).

The resource server (and token endpoint) can demand that proofs include a
server-chosen ``nonce``. This lets the server pin the freshness window itself
instead of trusting the client's clock. The client learns the value from a
``DPoP-Nonce`` response header on a ``401 use_dpop_nonce`` challenge, then
retries.

Time is split into periods of ``ttl_seconds``. We accept the nonce of the current
period and of the one before it, so a proof built moments before a rotation still
passes. A nonce is therefore good for at least one TTL and never for more than
two, however long the server sits idle. ``accepts`` is the only place that
decides this; proof verification calls it instead of comparing values itself.
"""

from __future__ import annotations

import secrets
import time


class NonceManager:
    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl = ttl_seconds
        self._current = secrets.token_urlsafe(16)
        self._previous: str | None = None
        self._period_start = time.time()

    def _maybe_rotate(self, now: float) -> None:
        # Rotation is lazy, so several periods can pass between two calls.
        elapsed = int((now - self._period_start) // self._ttl)
        if elapsed < 1:
            return
        # After a skipped period, the last nonce is too old to be the previous one.
        self._previous = self._current if elapsed == 1 else None
        self._current = secrets.token_urlsafe(16)
        # Advance by whole periods: a late call must not extend the old nonce.
        self._period_start += elapsed * self._ttl

    def current(self, now: float | None = None) -> str:
        now = time.time() if now is None else now
        self._maybe_rotate(now)
        return self._current

    def accepts(self, value: object, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        self._maybe_rotate(now)
        return isinstance(value, str) and value in (self._current, self._previous)
