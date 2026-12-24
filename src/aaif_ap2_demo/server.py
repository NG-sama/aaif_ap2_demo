"""The toy MCP payments server + the toy token endpoint, in one ASGI app.

Routes
------
``POST /token``   -- DPoP token endpoint. Client sends a ``DPoP`` proof header
                     (``htm=POST``, ``htu`` = this URL, no ``ath``) and a JSON
                     body ``{"client_id", "scope"}``. Issues a short-lived
                     access token bound to the proof key's thumbprint.
``GET  /``        -- human-readable description of the active mode.
``GET  /.well-known/oauth-protected-resource`` -- minimal RFC 9728-ish metadata.
``ANY  /mcp``     -- the MCP Streamable-HTTP endpoint, guarded by
                     :class:`DpopAuthMiddleware`.

Payments tools (an AP2-flavoured toy)
------------------------------------
``get_balance``       read            (needs ``payments:read``)
``create_cart``       prepare         (needs ``payments:read``) -- freezes payee,
                                      items and price, and hashes the items.
``authorize_payment`` consequential   (needs ``payments:write``) -- pays a cart
                                      once and returns a signed receipt naming
                                      the principal, or a structured refusal.
``payment_status``    read            (needs ``payments:read``) -- where the
                                      caller's payment stands. No tool approves.
``whoami``            read            -- echoes the resolved principal.
"""

from __future__ import annotations

import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from mcp.server.mcpserver import Context, MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import crypto, dpop
from .audit import append_event
from .auth_middleware import AuthState, DpopAuthMiddleware, decode_principal
from .config import (
    DEV_KEYS_DIR,
    ERR_INVALID_DPOP_PROOF,
    ERR_USE_DPOP_NONCE,
    READ_SCOPE,
    WRITE_SCOPE,
    Settings,
    load_settings,
)
from .payments import MERCHANTS, PaymentDesk
from .tokens import mint_access_token


class ToolAuthError(Exception):
    """Raised inside a tool when the principal lacks the required scope."""


def _principal_from_ctx(ctx: Context) -> dict[str, Any]:
    headers = ctx.headers or {}
    principal = decode_principal(headers.get("x-mcp-principal"))
    if principal is None:
        raise ToolAuthError("no authenticated principal on this request")
    return principal


def _require_scope(principal: dict[str, Any], scope: str) -> None:
    granted = set(str(principal.get("scope", "")).split())
    if scope not in granted:
        raise ToolAuthError(f"principal is missing required scope {scope!r}")


def _receipt_signing_key() -> ec.EllipticCurvePrivateKey:
    return crypto.load_or_create_private_key(DEV_KEYS_DIR / "rs_receipt_key.pem")


# ------------------------------------------------------------------------- #
def build_mcp(settings: Settings) -> MCPServer:
    mcp: MCPServer = MCPServer(
        "ap2-toy-payments",
        instructions="Toy payments tools for the DPoP vs. bearer prototype.",
    )

    desk = PaymentDesk(settings, _receipt_signing_key)
    payees = ", ".join(f"{m['id']} ({m['name']})" for m in MERCHANTS.values())

    @mcp.tool(description="Return the balance of an account (needs payments:read).")
    def get_balance(account: str, ctx: Context) -> dict[str, Any]:
        try:
            principal = _principal_from_ctx(ctx)
            _require_scope(principal, READ_SCOPE)
        except ToolAuthError as exc:
            return {"error": str(exc)}
        result = {"account": account, "balance": desk.balance(account), "currency": "USD"}
        append_event(tool="get_balance", principal=principal, arguments={"account": account}, result=result)
        return result

    @mcp.tool(
        description="Freeze line items (price in dollars, whole qty) and a payee into a cart. "
        f"payee_id is one of: {payees}. Needs payments:read."
    )
    def create_cart(items: list[dict[str, Any]], ctx: Context, payee_id: str | None = None) -> dict[str, Any]:
        try:
            principal = _principal_from_ctx(ctx)
            _require_scope(principal, READ_SCOPE)
        except ToolAuthError as exc:
            return {"error": str(exc)}
        cart = desk.create_cart(items, payee_id)
        arguments = {"items": items, "payee_id": payee_id}
        append_event(tool="create_cart", principal=principal, arguments=arguments, result=cart)
        return cart

    @mcp.tool(
        description="Pay a cart, up to max_amount dollars. Consequential: needs payments:write. "
        "Returns a signed receipt naming the caller. A repeat for a paid cart returns the same receipt. "
        "Otherwise returns outcome (deny or needs_approval), reason codes and a message; no money moved. "
        "After needs_approval, a person decides outside this server: poll payment_status, or call this again."
    )
    def authorize_payment(cart_id: str, max_amount: float, ctx: Context) -> dict[str, Any]:
        try:
            principal = _principal_from_ctx(ctx)
            _require_scope(principal, WRITE_SCOPE)
        except ToolAuthError as exc:
            return {"error": str(exc)}
        result, record = desk.authorize(principal, cart_id, max_amount)
        arguments = {"cart_id": cart_id, "max_amount": max_amount}
        append_event(tool="authorize_payment", principal=principal, arguments=arguments, result=record)
        return result

    @mcp.tool(
        description="Where your payment of a cart stands: paid, pending, approved, denied, expired or "
        "not_requested. Changes nothing. Needs payments:read."
    )
    def payment_status(cart_id: str, ctx: Context) -> dict[str, Any]:
        try:
            principal = _principal_from_ctx(ctx)
            _require_scope(principal, READ_SCOPE)
        except ToolAuthError as exc:
            return {"error": str(exc)}
        result = desk.status(principal, cart_id)
        append_event(tool="payment_status", principal=principal, arguments={"cart_id": cart_id}, result=result)
        return result

    @mcp.tool(description="Echo the principal the server resolved for this call.")
    def whoami(ctx: Context) -> dict[str, Any]:
        try:
            principal = _principal_from_ctx(ctx)
        except ToolAuthError as exc:
            return {"error": str(exc)}
        append_event(tool="whoami", principal=principal, arguments={}, result=principal)
        return principal

    return mcp


# ------------------------------------------------------------------------- #
# Custom (unauthenticated) routes
# ------------------------------------------------------------------------- #
def _token_route(settings: Settings, state: AuthState):
    async def issue_token(request: Request) -> JSONResponse:
        proof = request.headers.get("dpop")
        if not proof:
            return _dpop_error(ERR_INVALID_DPOP_PROOF, "missing DPoP proof header", 400)

        current_nonce = state.nonces.current()
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 - a missing or bad body falls back to defaults
            body = {}
        client_id = str(body.get("client_id") or "toy-agent")
        scope = str(body.get("scope") or f"{READ_SCOPE} {WRITE_SCOPE}")

        try:
            jkt = dpop.verify_proof(
                proof,
                htm="POST",
                htu=settings.token_url,
                replay_cache=state.replay_cache,
                leeway=settings.proof_leeway,
                expected_ath=None,  # no access token presented at the token endpoint
                require_nonce=settings.require_nonce,
                current_nonce=current_nonce,
            )
        except dpop.UseDPoPNonce as exc:
            if settings.require_nonce and not state.nonces.accepts(_peek_nonce(proof)):
                return _dpop_error(ERR_USE_DPOP_NONCE, str(exc), 401, nonce=current_nonce)
            return _dpop_error(ERR_INVALID_DPOP_PROOF, str(exc), 400)
        except dpop.DPoPError as exc:
            return _dpop_error(exc.code, str(exc), 400)

        token = mint_access_token(
            jkt=jkt,
            client_id=client_id,
            scope=scope,
            audience=settings.mcp_url,
            issuer=settings.issuer,
            ttl_seconds=settings.access_token_ttl,
        )
        return JSONResponse(
            {
                "access_token": token,
                "token_type": "DPoP",
                "expires_in": settings.access_token_ttl,
                "scope": scope,
            }
        )

    return issue_token


def _index_route(settings: Settings):
    async def index(_: Request) -> JSONResponse:
        return JSONResponse(
            {
                "service": "ap2-toy-payments",
                "mode": settings.mode,
                "mcp_endpoint": settings.mcp_url,
                "token_endpoint": settings.token_url if settings.mode == "dpop" else None,
                "access_token_ttl": settings.access_token_ttl,
                "require_nonce": settings.require_nonce,
                "guard_enabled": settings.guard_enabled,
                "note": "bearer mode accepts a static key; dpop mode requires proof-of-possession",
            }
        )

    return index


def _prm_route(settings: Settings):
    async def protected_resource_metadata(_: Request) -> JSONResponse:
        return JSONResponse(
            {
                "resource": settings.mcp_url,
                "authorization_servers": [settings.issuer],
                "bearer_methods_supported": ["header"],
                "dpop_signing_alg_values_supported": [crypto.JOSE_ALG],
            }
        )

    return protected_resource_metadata


def _dpop_error(code: str, description: str, status: int, *, nonce: str | None = None) -> JSONResponse:
    headers = {"WWW-Authenticate": f'DPoP error="{code}", error_description="{description}"'}
    if nonce is not None:
        headers["DPoP-Nonce"] = nonce
    return JSONResponse({"error": code, "error_description": description}, status_code=status, headers=headers)


def _peek_nonce(proof: str) -> str | None:
    try:
        return json.loads(crypto.b64u_decode(proof.split(".")[1])).get("nonce")
    except Exception:  # noqa: BLE001 - best-effort read of untrusted input
        return None


# ------------------------------------------------------------------------- #
def build_app(settings: Settings | None = None):
    settings = settings or load_settings()
    state = AuthState(settings)
    mcp = build_mcp(settings)

    if settings.mode == "dpop":
        mcp.custom_route("/token", methods=["POST"])(_token_route(settings, state))
    mcp.custom_route("/", methods=["GET"])(_index_route(settings))
    mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])(_prm_route(settings))

    inner = mcp.streamable_http_app(streamable_http_path="/mcp", host=settings.host)
    return DpopAuthMiddleware(inner, settings, state)


def serve(settings: Settings | None = None) -> None:
    import uvicorn

    settings = settings or load_settings()
    uvicorn.run(build_app(settings), host=settings.host, port=settings.port, log_level="warning")


if __name__ == "__main__":  # pragma: no cover
    serve()
