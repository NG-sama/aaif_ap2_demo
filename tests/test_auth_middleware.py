import asyncio

import pytest

from aaif_ap2_demo import tokens
from aaif_ap2_demo.auth_middleware import AuthState, DpopAuthMiddleware
from aaif_ap2_demo.config import Settings

KEY = "test-static-key"


def _status(settings: Settings, headers: list[tuple[bytes, bytes]]) -> int:
    """Send one request through the middleware. The app behind it answers 200."""

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})

    sent = []

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "path": "/mcp", "method": "POST", "headers": headers}
    asyncio.run(DpopAuthMiddleware(app, settings, AuthState(settings))(scope, None, send))
    return sent[0]["status"]


@pytest.mark.parametrize(
    ("credential", "expected"),
    [
        pytest.param(KEY.encode(), 200, id="right-key"),
        pytest.param(b"test-static-kez", 401, id="wrong-key"),
        pytest.param(b"test-static", 401, id="shorter"),
        pytest.param(KEY.encode() + b"x", 401, id="longer"),
        pytest.param("test-static-kéy".encode(), 401, id="non-ascii-utf8"),
        pytest.param(b"\xff", 401, id="non-ascii-not-utf8"),
    ],
)
def test_static_bearer_key(credential, expected):
    settings = Settings(mode="bearer", static_api_key=KEY)
    assert _status(settings, [(b"authorization", b"Bearer " + credential)]) == expected


def test_dpop_mode_non_ascii_access_token():
    settings = Settings(mode="dpop")
    headers = [(b"authorization", b"DPoP \xff.\xff.\xff"), (b"dpop", b"x")]
    assert _status(settings, headers) == 401


@pytest.mark.parametrize("proof", [b"\xff.\xff.\xff", b"garbage"])
def test_dpop_mode_unreadable_proof(proof):
    settings = Settings(mode="dpop")
    token = tokens.mint_access_token(
        jkt="x", client_id="c", scope="", audience=settings.mcp_url, issuer=settings.issuer, ttl_seconds=30
    )
    headers = [(b"authorization", b"DPoP " + token.encode()), (b"dpop", proof)]
    assert _status(settings, headers) == 401
