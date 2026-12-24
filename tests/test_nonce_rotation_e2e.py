"""Nonce rotation through the real ASGI app, for both endpoints that check proofs."""

import asyncio
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx2
import pytest

from aaif_ap2_demo import crypto, dpop, nonce
from aaif_ap2_demo.client_auth import DPoPAuth
from aaif_ap2_demo.config import Settings
from aaif_ap2_demo.server import build_app
from aaif_ap2_demo.tokens import mint_access_token

TTL = 300  # NonceManager default
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


class Clock:
    """Drives nonce rotation only; proofs and tokens keep the real time."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.step = 0.0  # added after every read, to rotate in the middle of a request

    def time(self) -> float:
        now = self.now
        self.now += self.step
        return now


class Harness:
    def __init__(self, client: httpx2.AsyncClient, settings: Settings) -> None:
        self.client = client
        self.settings = settings
        self.key = crypto.generate_ec_keypair()
        self.token = mint_access_token(
            jkt=crypto.key_thumbprint(self.key),
            client_id="test",
            scope="payments:read",
            audience=settings.mcp_url,
            issuer=settings.issuer,
            ttl_seconds=600,
            now=int(time.time()) - 60,
        )

    async def post(self, path: str, nonce: object = None) -> httpx2.Response:
        url = self.settings.base_url + path
        if path == "/token":
            proof = dpop.create_proof(self.key, "POST", url, nonce=nonce)
            return await self.client.post(url, json={}, headers={"DPoP": proof})
        proof = dpop.create_proof(self.key, "POST", url, nonce=nonce, access_token=self.token)
        headers = {**MCP_HEADERS, "Authorization": f"DPoP {self.token}", "DPoP": proof}
        return await self.client.post(url, json=INITIALIZE, headers=headers)


@asynccontextmanager
async def running_app():
    settings = Settings(mode="dpop", host="127.0.0.1", port=8080, require_nonce=True, _base_url_override=None)
    app = build_app(settings)
    async with (
        app.app.router.lifespan_context(app.app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as client,
    ):
        yield Harness(client, settings)


@pytest.fixture
def clock(monkeypatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(nonce, "time", SimpleNamespace(time=clock.time))
    return clock


def challenge_nonce(resp: httpx2.Response) -> str:
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "use_dpop_nonce"
    assert 'error="use_dpop_nonce"' in resp.headers["www-authenticate"]
    return resp.headers["dpop-nonce"]


both_endpoints = pytest.mark.parametrize("path", ["/mcp", "/token"])


@both_endpoints
def test_previous_nonce_passes_until_the_next_rotation(clock, path):
    async def run():
        async with running_app() as h:
            first = challenge_nonce(await h.post(path))
            clock.now += TTL
            assert (await h.post(path, first)).status_code == 200
            clock.now += TTL
            assert challenge_nonce(await h.post(path, first)) != first

    asyncio.run(run())


@both_endpoints
def test_stale_nonce_after_idle_is_challenged_and_the_retry_passes(clock, path):
    async def run():
        async with running_app() as h:
            first = challenge_nonce(await h.post(path))
            clock.now += 10 * TTL
            fresh = challenge_nonce(await h.post(path, first))
            assert fresh != first
            assert (await h.post(path, fresh)).status_code == 200

    asyncio.run(run())


@both_endpoints
@pytest.mark.parametrize("bad_nonce", ["unknown", ["not", "a", "string"]])
def test_unknown_nonce_is_challenged(clock, path, bad_nonce):
    async def run():
        async with running_app() as h:
            fresh = challenge_nonce(await h.post(path, bad_nonce))
            assert (await h.post(path, fresh)).status_code == 200

    asyncio.run(run())


@both_endpoints
def test_rotation_between_check_and_challenge_sends_the_newest_nonce(clock, path):
    async def run():
        async with running_app() as h:
            clock.step = TTL  # every clock read inside this request lands in a new period
            fresh = challenge_nonce(await h.post(path, "unknown"))
            clock.step = 0
            # The clock now sits one period after the challenge was built. An older
            # nonce would already be two periods old here.
            assert (await h.post(path, fresh)).status_code == 200

    asyncio.run(run())


def test_client_recovers_from_a_stale_nonce_without_help(clock):
    async def run():
        async with running_app() as h:
            first = challenge_nonce(await h.post("/mcp"))
            auth = DPoPAuth(h.key, h.token, nonce=first)
            for idle in (0, TTL, TTL, 5 * TTL):
                clock.now += idle
                resp = await h.client.post(h.settings.mcp_url, json=INITIALIZE, headers=MCP_HEADERS, auth=auth)
                assert resp.status_code == 200, resp.text

    asyncio.run(run())
