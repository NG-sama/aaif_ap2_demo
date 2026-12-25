import json

import pytest

from aaif_ap2_demo import cli, crypto
from aaif_ap2_demo.guard import mandate as m

NOW = 1_800_000_000
USER, AGENT, OTHER = (crypto.generate_ec_keypair() for _ in range(3))
USER_JKT, AGENT_JKT, OTHER_JKT = (crypto.key_thumbprint(k) for k in (USER, AGENT, OTHER))
CAP = {"type": "payment.amount_range", "currency": "USD", "max": 5000}


def _payload(**over):
    claims = {
        "vct": "mandate.payment.open.1",
        "jti": "mandate-1",
        "iss": USER_JKT,
        "cnf": {"jkt": AGENT_JKT},
        "constraints": [CAP],
        "iat": NOW,
        "exp": NOW + 600,
    }
    claims.update(over)
    return {k: v for k, v in claims.items() if v is not None}


def _sign(payload, key=USER, **header):
    return crypto.jws_sign({"typ": m.JWS_TYP, "alg": "ES256", "jwk": crypto.public_jwk(key), **header}, payload, key)


def _code(token, trusted=frozenset({USER_JKT}), now=NOW):
    with pytest.raises(m.MandateError) as exc:
        m.verify_mandate(token, trusted_issuers=trusted, now=now)
    return exc.value.code


def test_create_and_verify_roundtrip():
    token = m.create_mandate(user_key=USER, agent_jkt=AGENT_JKT, constraints=[CAP], ttl_seconds=600, now=NOW)
    got = m.verify_mandate(token, trusted_issuers={USER_JKT}, now=NOW)
    assert (got.issuer_jkt, got.agent_jkt, got.constraints) == (USER_JKT, AGENT_JKT, (CAP,))
    assert (got.iat, got.exp) == (NOW, NOW + 600)
    assert got.mandate_id


def test_agent_cannot_sign_its_own_mandate():
    token = _sign(_payload(iss=AGENT_JKT), key=AGENT)
    assert _code(token) == "mandate_self_signed"
    # Still refused if the agent's key was added to the trusted set by mistake.
    assert _code(token, trusted={USER_JKT, AGENT_JKT}) == "mandate_self_signed"


def test_create_refuses_self_signed_mandate():
    with pytest.raises(m.MandateError) as exc:
        m.create_mandate(user_key=USER, agent_jkt=USER_JKT, constraints=[CAP], ttl_seconds=600, now=NOW)
    assert exc.value.code == "mandate_self_signed"


def test_untrusted_signer_is_refused():
    assert _code(_sign(_payload(iss=OTHER_JKT), key=OTHER)) == "mandate_untrusted_issuer"
    # Claiming to be the user does not help when another key signed.
    assert _code(_sign(_payload(), key=OTHER)) == "mandate_untrusted_issuer"
    assert _code(_sign(_payload()), trusted=set()) == "mandate_untrusted_issuer"


def test_issuer_claim_must_name_the_signing_key():
    assert _code(_sign(_payload(iss=OTHER_JKT))) == "mandate_malformed"


def test_changed_limits_break_the_signature():
    head, _, sig = _sign(_payload()).split(".")
    raised = _payload(constraints=[{**CAP, "max": 999_999}])
    forged = f"{head}.{crypto.b64u_encode(json.dumps(raised).encode())}.{sig}"
    assert _code(forged) == "mandate_bad_signature"


def test_user_key_in_header_with_agent_signature_is_refused():
    assert _code(_sign(_payload(), key=AGENT, jwk=crypto.public_jwk(USER))) == "mandate_bad_signature"


@pytest.mark.parametrize(
    ("now", "code"),
    [
        (NOW + 599, None),
        (NOW + 600, "mandate_expired"),
        (NOW - m.IAT_LEEWAY_SECONDS, None),
        (NOW - m.IAT_LEEWAY_SECONDS - 1, "mandate_not_yet_valid"),
    ],
)
def test_time_boundaries(now, code):
    token = _sign(_payload())
    if code is None:
        assert m.verify_mandate(token, trusted_issuers={USER_JKT}, now=now)
    else:
        assert _code(token, now=now) == code


@pytest.mark.parametrize(
    ("claims", "code"),
    [
        ({"vct": "mandate.payment.1"}, "mandate_wrong_type"),
        ({"vct": None}, "mandate_wrong_type"),
        ({"jti": None}, "mandate_malformed"),
        ({"jti": ""}, "mandate_malformed"),
        ({"cnf": None}, "mandate_malformed"),
        ({"cnf": {}}, "mandate_malformed"),
        ({"cnf": {"jkt": 7}}, "mandate_malformed"),
        ({"constraints": None}, "mandate_malformed"),
        ({"constraints": {}}, "mandate_malformed"),
        ({"iat": None}, "mandate_malformed"),
        ({"exp": None}, "mandate_malformed"),
        ({"exp": True}, "mandate_malformed"),
        ({"exp": NOW + 0.5}, "mandate_malformed"),
        ({"exp": NOW}, "mandate_malformed"),
        # AP2 lets an open mandate pin a payee here. We do not enforce it, so we must not accept it.
        ({"payee": {"id": "m1", "name": "M"}}, "mandate_unsupported_claim"),
    ],
)
def test_bad_claims(claims, code):
    assert _code(_sign(_payload(**claims))) == code


@pytest.mark.parametrize("header", [{"typ": "dpop+jwt"}, {"alg": "none"}, {"crit": ["b64"]}, {"jwk": "x"}, {"jwk": {}}])
def test_bad_header(header):
    assert _code(_sign(_payload(), **header)) == "mandate_malformed"


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c", "é.é.é", None, "[" * 5000, "x" * (m.MAX_TOKEN_CHARS + 1)])
def test_garbage_tokens_are_refused_not_crashed(token):
    assert _code(token) == "mandate_malformed"


def test_payload_that_is_not_an_object():
    # The JWS layer may refuse this first. What matters is that it is refused with a code.
    assert _code(_sign(["not", "an", "object"])) in ("mandate_malformed", "mandate_bad_signature")


# --- CLI ------------------------------------------------------------------- #
def _run_cli(capsys, *args):
    cli.main(["mandate", *map(str, args)])
    return capsys.readouterr().out


def test_cli_create_show_verify(tmp_path, capsys):
    user, agent, path = tmp_path / "user.pem", tmp_path / "agent.pem", tmp_path / "m.jws"
    crypto.save_private_key(AGENT, agent)
    limits = ["--currency", "USD", "--max", 5000, "--payee", "m1=Demo", "--approval-above", 2000, "--block-mcc", "7995"]
    path.write_text(_run_cli(capsys, "create", "--user-key", user, "--agent-key", agent, *limits))

    shown = json.loads(_run_cli(capsys, "show", path))
    assert shown["verified"] is False
    assert len(shown["claims"]["constraints"]) == 4

    verified = json.loads(_run_cli(capsys, "verify", path, "--user-key", user))
    assert verified["verified"] is True
    assert verified["agent_jkt"] == AGENT_JKT

    with pytest.raises(SystemExit) as exc:
        cli.main(["mandate", "verify", str(path), f"--trust={OTHER_JKT}"])
    assert "mandate_untrusted_issuer" in str(exc.value)


def test_cli_verify_does_not_create_a_missing_user_key(tmp_path):
    path, user = tmp_path / "m.jws", tmp_path / "user.pem"
    path.write_text(_sign(_payload()))
    with pytest.raises(SystemExit):
        cli.main(["mandate", "verify", str(path), "--user-key", str(user)])
    assert not user.exists()


def test_cli_verify_refuses_limits_the_policy_cannot_enforce(tmp_path):
    path = tmp_path / "m.jws"
    now = int(m.time.time())
    path.write_text(_sign(_payload(constraints=[CAP, {"type": "payment.new"}], iat=now, exp=now + 60)))
    with pytest.raises(SystemExit) as exc:
        cli.main(["mandate", "verify", str(path), f"--trust={USER_JKT}"])
    assert "constraint_unknown" in str(exc.value)


def test_cli_create_refuses_bad_limits_before_making_a_key(tmp_path):
    user = tmp_path / "user.pem"
    args = ["--user-key", str(user), f"--agent-jkt={AGENT_JKT}", "--currency", "USD", "--max", "10", "--min", "20"]
    with pytest.raises(SystemExit) as exc:
        cli.main(["mandate", "create", *args])
    assert "constraint_malformed" in str(exc.value)
    assert not user.exists()


def test_cli_create_signs_an_approval_period(tmp_path, capsys):
    args = ["--user-key", tmp_path / "user.pem", f"--agent-jkt={AGENT_JKT}", "--currency", "USD", "--max", 5000]
    path = tmp_path / "m.jws"
    path.write_text(_run_cli(capsys, "create", *args, "--approval-above", 2000, "--approval-period", 86400))
    shown = json.loads(_run_cli(capsys, "show", path))
    assert shown["claims"]["constraints"][-1]["period_seconds"] == 86400
    with pytest.raises(SystemExit) as exc:
        cli.main(["mandate", "create", *map(str, args), "--approval-period", "86400"])
    assert "--approval-above" in str(exc.value)
