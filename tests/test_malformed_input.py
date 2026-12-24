"""Input that parses but has the wrong shape must be refused, never raise."""

import asyncio
import json
import time

import httpx2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from aaif_ap2_demo import crypto, dpop, tokens
from aaif_ap2_demo.config import Settings
from aaif_ap2_demo.replay_cache import SeenJTICache
from aaif_ap2_demo.server import build_app

SETTINGS = Settings(mode="dpop")
KEY = crypto.generate_ec_keypair()
JWK = crypto.public_jwk(KEY)


def _segment(value) -> str:
    """``bytes`` go on the wire as they are; anything else as JSON."""
    return crypto.b64u_encode(value if isinstance(value, bytes) else json.dumps(value).encode())


def _sign(header, payload, key=KEY) -> str:
    """Like ``crypto.jws_sign``, for segments of any shape. The signature is valid."""
    signing_input = f"{_segment(header)}.{_segment(payload)}"
    der = key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    return f"{signing_input}.{crypto.b64u_encode(crypto._der_to_raw(der))}"


def _header(**over):
    return {"typ": dpop.PROOF_TYP, "alg": crypto.JOSE_ALG, "jwk": JWK} | over


def _claims(url: str, /, **over):
    return {"jti": "jti-1", "htm": "POST", "htu": url, "iat": int(time.time())} | over


NOT_OBJECTS = {
    "array": [1],
    "string": "typ",
    "number": 7,
    "null": None,
    "deeply-nested": b"[" * 100_000,
    "too-many-digits": b"1" * 5000,
}

BAD_JWKS = {
    "not-an-object": "jwk",
    "empty": {},
    "no-x": {k: v for k, v in JWK.items() if k != "x"},
    "no-y": {k: v for k, v in JWK.items() if k != "y"},
    "x-number": JWK | {"x": 1},
    "y-list": JWK | {"y": ["a"]},
    "x-null": JWK | {"x": None},
    "off-curve": JWK | {"y": JWK["x"]},
    "coordinate-too-large": JWK | {"x": crypto.b64u_encode(b"\xff" * 40)},
    "kty-surrogate": JWK | {"kty": "\ud800"},
    "crv-newline": JWK | {"crv": "a\r\nb"},
}

BAD_CLAIMS = {
    "iat-string": {"iat": str(int(time.time()))},
    "iat-bool": {"iat": True},
    "iat-nan": {"iat": float("nan")},
    "iat-infinity": {"iat": float("inf")},
    "iat-huge-int": {"iat": 10**400},
    "iat-list": {"iat": [1]},
    "jti-list": {"jti": ["a"]},
    "jti-number": {"jti": 1},
    "htm-list": {"htm": ["POST"]},
    "htu-list": {"htu": ["x"]},
    "ath-list": {"ath": ["a"]},
    "ath-null": {"ath": None},
    "nonce-list": {"nonce": ["a"]},
    "nonce-object": {"nonce": {}},
    "nonce-number": {"nonce": 1},
}


def _bad_proofs(htu: str) -> dict[str, str]:
    cases = {f"header-{name}": _sign(value, _claims(htu)) for name, value in NOT_OBJECTS.items()}
    cases |= {f"payload-{name}": _sign(_header(), value) for name, value in NOT_OBJECTS.items()}
    cases |= {f"jwk-{name}": _sign(_header(jwk=value), _claims(htu)) for name, value in BAD_JWKS.items()}
    cases |= {name: _sign(_header(), _claims(htu, **over)) for name, over in BAD_CLAIMS.items()}
    return cases


PROOF_IDS = list(_bad_proofs("x"))


@pytest.mark.parametrize("case", PROOF_IDS)
def test_bad_proof_is_invalid(case):
    htu = SETTINGS.mcp_url
    with pytest.raises(dpop.InvalidProof):
        dpop.verify_proof(_bad_proofs(htu)[case], htm="POST", htu=htu, replay_cache=SeenJTICache(300))


def _access_token(**over):
    return tokens.mint_access_token(
        jkt=crypto.key_thumbprint(KEY),
        client_id="c",
        scope="payments:read",
        audience=SETTINGS.mcp_url,
        issuer=SETTINGS.issuer,
        ttl_seconds=30,
        **over,
    )


def _post(path: str, headers: dict[str, str], *, require_nonce: bool) -> httpx2.Response:
    async def run():
        app = build_app(Settings(mode="dpop", require_nonce=require_nonce))
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=SETTINGS.base_url) as client:
            return await client.post(path, json={}, headers=headers)

    return asyncio.run(run())


@pytest.mark.parametrize("require_nonce", [False, True])
@pytest.mark.parametrize("case", PROOF_IDS)
@pytest.mark.parametrize(("path", "status"), [("/mcp", 401), ("/token", 400)])
def test_bad_proof_over_http(path, status, case, require_nonce):
    headers = {"DPoP": _bad_proofs(SETTINGS.base_url + path)[case]}
    if path == "/mcp":
        headers["Authorization"] = f"DPoP {_access_token()}"
    resp = _post(path, headers, require_nonce=require_nonce)
    assert (resp.status_code, resp.json()["error"]) == (status, "invalid_dpop_proof")


@pytest.mark.parametrize(("path", "status"), [("/mcp", 401), ("/token", 400)])
def test_replayed_non_latin1_jti_over_http(path, status):
    """A replay error must not copy the jti into a response header."""

    async def run():
        app = build_app(Settings(mode="dpop"))
        token = _access_token()
        claims = _claims(SETTINGS.base_url + path, jti="\u20ac", ath=crypto.access_token_hash(token))
        headers = {"DPoP": _sign(_header(), claims), "Authorization": f"DPoP {token}"}
        async with (
            app.app.router.lifespan_context(app.app),
            httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=SETTINGS.base_url) as client,
        ):
            await client.post(path, json={}, headers=headers)
            return await client.post(path, json={}, headers=headers)

    resp = asyncio.run(run())
    assert (resp.status_code, resp.json()["error"]) == (status, "invalid_dpop_proof")


def _token_claims(**over):
    now = int(time.time())
    base = {"sub": "c", "aud": SETTINGS.mcp_url, "nbf": now, "exp": now + 30, "scope": "", "cnf": {"jkt": "k"}}
    return base | over


BAD_TOKEN_CLAIMS = {
    "exp-missing": {"exp": None},
    "exp-string": {"exp": "9999999999"},
    "exp-bool": {"exp": True},
    "exp-nan": {"exp": float("nan")},
    "exp-infinity": {"exp": float("inf")},
    "exp-huge-int": {"exp": 10**400},
    "nbf-string": {"nbf": "0"},
    "nbf-nan": {"nbf": float("nan")},
    "nbf-null": {"nbf": None},
    "sub-missing": {"sub": None},
    "sub-list": {"sub": ["c"]},
    "scope-list": {"scope": ["payments:write"]},
    "cnf-number": {"cnf": 1},
    "cnf-string": {"cnf": "jkt"},
    "cnf-list": {"cnf": ["jkt"]},
    "cnf-empty": {"cnf": {}},
    "jkt-list": {"cnf": {"jkt": ["k"]}},
}


def _bad_tokens() -> dict[str, str]:
    """All signed by the AS, so only the shape can refuse them."""
    header = {"typ": "at+jwt", "alg": crypto.JOSE_ALG}
    key = tokens.as_signing_key()
    cases = {f"header-{name}": _sign(value, _token_claims(), key) for name, value in NOT_OBJECTS.items()}
    cases |= {f"payload-{name}": _sign(header, value, key) for name, value in NOT_OBJECTS.items()}
    cases |= {name: _sign(header, _token_claims(**over), key) for name, over in BAD_TOKEN_CLAIMS.items()}
    return cases


TOKEN_IDS = [f"{part}-{name}" for part in ("header", "payload") for name in NOT_OBJECTS] + list(BAD_TOKEN_CLAIMS)


@pytest.mark.parametrize("case", TOKEN_IDS)
def test_bad_access_token(case):
    token = _bad_tokens()[case]
    with pytest.raises(tokens.TokenError):
        tokens.verify_access_token(token, audience=SETTINGS.mcp_url)
    resp = _post("/mcp", {"Authorization": f"DPoP {token}", "DPoP": "x"}, require_nonce=False)
    assert (resp.status_code, resp.json()["error"]) == (401, "invalid_token")


def test_non_ascii_access_token_is_a_token_error():
    with pytest.raises(tokens.TokenError):
        tokens.verify_access_token("\xff.\xff.AAAA", audience=SETTINGS.mcp_url)
