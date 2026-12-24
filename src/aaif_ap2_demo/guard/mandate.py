"""Signed spending mandates: the user's key names the agent's key and the limits.

The claims follow the open Payment Mandate of AP2 v0.2 (``mandate.payment.open.1``)
but this is not an AP2 implementation. It is a plain ES256 JWS, not an SD-JWT, and
``cnf`` holds the RFC 7638 thumbprint that DPoP already uses, not a full JWK.

The signer's public key travels in the JWS header, as in a DPoP proof. That key
proves nothing by itself: the caller must supply the thumbprints it trusts.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .. import crypto

VCT_OPEN_PAYMENT = "mandate.payment.open.1"
JWS_TYP = "aaif-demo-mandate+jwt"
MAX_TOKEN_CHARS = 16_384
# Tolerates small clock steps between signer and verifier. Expiry gets no leeway.
IAT_LEEWAY_SECONDS = 5

MALFORMED = "mandate_malformed"
WRONG_TYPE = "mandate_wrong_type"
UNSUPPORTED_CLAIM = "mandate_unsupported_claim"
BAD_SIGNATURE = "mandate_bad_signature"
SELF_SIGNED = "mandate_self_signed"
UNTRUSTED_ISSUER = "mandate_untrusted_issuer"
NOT_YET_VALID = "mandate_not_yet_valid"
EXPIRED = "mandate_expired"

_CLAIMS = {"vct", "jti", "iss", "cnf", "constraints", "iat", "exp"}


class MandateError(ValueError):
    """The mandate must not be used. ``code`` is stable; the message is not."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code


@dataclass(frozen=True)
class Mandate:
    """A verified mandate. Outside tests, only ``verify_mandate`` should build one.

    ``constraints`` is still raw JSON. ``policy.evaluate`` decides whether each
    one is understood, and denies if not.
    """

    mandate_id: str
    issuer_jkt: str
    agent_jkt: str
    constraints: tuple[Any, ...]
    iat: int
    exp: int


def create_mandate(
    *,
    user_key: ec.EllipticCurvePrivateKey,
    agent_jkt: str,
    constraints: Sequence[dict[str, Any]],
    ttl_seconds: int,
    now: int | None = None,
) -> str:
    """Sign a mandate with the user's key and return the compact JWS."""
    now = int(time.time()) if now is None else now
    payload = {
        "vct": VCT_OPEN_PAYMENT,
        "jti": secrets.token_urlsafe(16),
        "iss": crypto.key_thumbprint(user_key),
        "cnf": {"jkt": agent_jkt},
        "constraints": list(constraints),
        "iat": now,
        "exp": now + ttl_seconds,
    }
    _parse_claims(payload, signer_jkt=payload["iss"])
    header = {"typ": JWS_TYP, "alg": crypto.JOSE_ALG, "jwk": crypto.public_jwk(user_key)}
    return crypto.jws_sign(header, payload, user_key)


def verify_mandate(token: str, *, trusted_issuers: Collection[str], now: int | None = None) -> Mandate:
    """Return the verified mandate, or raise ``MandateError``.

    ``trusted_issuers`` holds user key thumbprints. It must come from the
    server's own configuration, never from the caller.
    """
    now = int(time.time()) if now is None else now
    payload, signer_jkt = check_signature(token, typ=JWS_TYP)
    mandate = _parse_claims(payload, signer_jkt=signer_jkt, trusted_issuers=trusted_issuers)
    if mandate.iat > now + IAT_LEEWAY_SECONDS:
        raise MandateError(NOT_YET_VALID, "iat is in the future")
    if now >= mandate.exp:
        raise MandateError(EXPIRED, "exp has passed")
    return mandate


def check_signature(token: Any, *, typ: str) -> tuple[Any, str]:
    """(payload, signer thumbprint) of a JWS that carries its own key. Whether to trust that key is up to the caller."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS or token.count(".") != 2:
        raise MandateError(MALFORMED, "not a compact JWS")
    try:
        header = crypto.peek_jws_header(token)
        # An exact header match also refuses `crit` and anything else we would ignore.
        if set(header) != {"typ", "alg", "jwk"} or (header["typ"], header["alg"]) != (typ, crypto.JOSE_ALG):
            raise MandateError(MALFORMED, "unexpected JWS header")
        key = crypto.jwk_to_public_key(header["jwk"])
    except MandateError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        raise MandateError(MALFORMED, "unreadable JWS header") from exc
    try:
        _, payload = crypto.jws_verify(token, key)
    except crypto.JWSError as exc:
        raise MandateError(BAD_SIGNATURE, str(exc)) from exc
    except (ValueError, RecursionError) as exc:
        raise MandateError(MALFORMED, "unreadable payload") from exc
    return payload, crypto.key_thumbprint(key)


def _parse_claims(payload: Any, *, signer_jkt: str, trusted_issuers: Collection[str] | None = None) -> Mandate:
    if not isinstance(payload, dict):
        raise MandateError(MALFORMED, "payload is not an object")
    cnf = payload.get("cnf")
    agent_jkt = cnf.get("jkt") if isinstance(cnf, dict) and len(cnf) == 1 else None
    if not _is_text(agent_jkt):
        raise MandateError(MALFORMED, "cnf must hold exactly one jkt")
    # Checked before trust, so a wrongly trusted agent key still cannot grant itself limits.
    if signer_jkt == agent_jkt:
        raise MandateError(SELF_SIGNED, "the agent's key signed its own mandate")
    if trusted_issuers is not None and signer_jkt not in trusted_issuers:
        raise MandateError(UNTRUSTED_ISSUER, "signing key is not a trusted user key")

    if payload.get("vct") != VCT_OPEN_PAYMENT:
        raise MandateError(WRONG_TYPE, f"vct must be {VCT_OPEN_PAYMENT}")
    # AP2 lets an open mandate pin payee, amount and more at the top level.
    # Ignoring a pinned value would widen what the user signed.
    if extra := set(payload) - _CLAIMS:
        raise MandateError(UNSUPPORTED_CLAIM, f"claims not enforced here: {sorted(extra)}")
    if payload.get("iss") != signer_jkt:
        raise MandateError(MALFORMED, "iss does not name the signing key")
    jti, constraints, iat, exp = (payload.get(k) for k in ("jti", "constraints", "iat", "exp"))
    if not _is_text(jti):
        raise MandateError(MALFORMED, "jti (mandate id) is missing")
    if not isinstance(constraints, list):
        raise MandateError(MALFORMED, "constraints must be an array")
    if type(iat) is not int or type(exp) is not int or exp <= iat:
        raise MandateError(MALFORMED, "iat and exp must be integers, with exp after iat")
    return Mandate(jti, signer_jkt, agent_jkt, tuple(constraints), iat, exp)


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and value != ""
