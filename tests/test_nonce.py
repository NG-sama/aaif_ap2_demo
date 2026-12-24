from aaif_ap2_demo.nonce import NonceManager

TTL = 300


def _manager(monkeypatch, start: float = 1000.0) -> NonceManager:
    monkeypatch.setattr("aaif_ap2_demo.nonce.time.time", lambda: start)
    return NonceManager(ttl_seconds=TTL)


def test_previous_nonce_is_accepted_until_the_next_rotation(monkeypatch):
    nonces = _manager(monkeypatch)
    first = nonces.current(now=1000)
    second = nonces.current(now=1000 + TTL)

    assert second != first
    assert nonces.accepts(first, now=1000 + 2 * TTL - 1)
    assert not nonces.accepts(first, now=1000 + 2 * TTL)
    assert nonces.accepts(second, now=1000 + 2 * TTL)


def test_nonce_is_rejected_after_two_idle_ttls(monkeypatch):
    nonces = _manager(monkeypatch)
    first = nonces.current(now=1000)
    assert not nonces.accepts(first, now=1000 + 2 * TTL)


def test_late_rotation_does_not_extend_the_previous_nonce(monkeypatch):
    nonces = _manager(monkeypatch)
    first = nonces.current(now=1000)
    # The first request after the TTL arrives late in the second period.
    assert nonces.accepts(first, now=1000 + 2 * TTL - 10)
    assert not nonces.accepts(first, now=1000 + 2 * TTL)


def test_clock_step_back_does_not_rotate(monkeypatch):
    nonces = _manager(monkeypatch)
    first = nonces.current(now=1000)
    assert nonces.current(now=990) == first


def test_missing_unknown_and_non_string_nonces_are_rejected(monkeypatch):
    nonces = _manager(monkeypatch)
    for value in (None, "", "unknown", 7, ["unknown"]):
        assert not nonces.accepts(value, now=1000)
