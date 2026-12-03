"""Public smoke tests for the SRP verifier."""

from __future__ import annotations

import hashlib

import pytest

from srpverifier import (
    G,
    KEY_LEN,
    MAX_NAME,
    N,
    N_BYTES,
    SALT_LEN,
    STAGES,
    client_key,
    client_public,
    make_proof,
    make_verifier,
    open_login_session,
    parameters,
    server_key,
    server_public,
    verify_login,
)

SALT = bytes(range(SALT_LEN))
PASSWORD = b"correct horse"
A_SECRET = 0x1234567890ABCDEF
B_SECRET = 0x0FEDCBA987654321


def record(name="alice", password=PASSWORD, salt=SALT):
    return make_verifier(name, password, salt)


def pair(name="alice", password=PASSWORD, a=A_SECRET, b=B_SECRET):
    stored = record(name, password)
    public = client_public(a)
    server_public_value, u = server_public(stored["verifier"], b, public)
    return stored, public, server_public_value, u


def test_name_canonicalisation_and_length() -> None:
    with pytest.raises(ValueError):
        record("a" * (MAX_NAME + 1))
    assert record("Alice")["x"] == record("alice")["x"]
    assert record("alice")["username"] == "alice"
    with pytest.raises(ValueError):
        record("al ice")
    with pytest.raises(ValueError):
        record(".alice")
    with pytest.raises(ValueError):
        record("")


def test_salt_and_verifier_window() -> None:
    with pytest.raises(ValueError):
        record(salt=bytes(SALT_LEN - 1))
    with pytest.raises(ValueError):
        record(salt=bytes(SALT_LEN + 1))
    stored = record()
    assert 1 <= stored["verifier"] < N
    broken = dict(stored)
    broken["verifier"] = 0
    verdict = verify_login(client_public(A_SECRET), make_proof(1, 2, b"\x00" * KEY_LEN), broken, B_SECRET)
    assert (verdict["stage"], verdict["reason"]) == ("verifier", "bad_verifier")
    assert parameters()["salt_len"] == SALT_LEN == 16


def test_public_values_and_scramble() -> None:
    stored = record()
    refused = verify_login(N, b"\x00" * KEY_LEN, stored, B_SECRET)
    assert (refused["stage"], refused["reason"]) == ("ephemeral", "bad_ephemeral")
    assert open_login_session(N, b"\x00" * KEY_LEN, stored, B_SECRET)["stages"] == STAGES[:3]
    left = server_public(stored["verifier"], B_SECRET, client_public(A_SECRET))[1]
    right = server_public(stored["verifier"], B_SECRET, client_public(A_SECRET + 1))[1]
    assert left != right
    assert parameters()["n_bytes"] == N_BYTES and parameters()["g"] == G


def test_both_sides_land_on_the_same_key() -> None:
    stored, public, server_public_value, u = pair()
    server_secret, server_session = server_key(public, stored, B_SECRET, u)
    client_secret, client_session = client_key(server_public_value, stored, A_SECRET, u)
    assert server_secret == client_secret
    assert server_session == client_session and len(server_session) == KEY_LEN
    proof = make_proof(public, server_public_value, server_session)
    verdict = verify_login(public, proof, stored, B_SECRET)
    assert verdict["state"] == "authenticated" and verdict["stage"] == "verdict"
    assert verdict["digest"] is not None and len(verdict["digest"]) == 32


def test_group_key_and_proof_binding() -> None:
    expected = int.from_bytes(
        hashlib.sha256(N.to_bytes(N_BYTES, "big") + b"|" + G.to_bytes(1, "big")).digest(), "big"
    )
    assert parameters()["k"] == expected
    key = b"\x11" * KEY_LEN
    one = make_proof(11, 22, key)
    assert one != make_proof(11, 23, key)
    assert one != make_proof(12, 22, key)
    assert one != make_proof(11, 22, b"\x22" * KEY_LEN)
    assert one == make_proof(11, 22, key)
    session = open_login_session(*_login_args())
    assert session["stages"] == STAGES


def _login_args():
    stored, public, server_public_value, _u = pair()
    key = client_key(server_public_value, stored, A_SECRET, _u)[1]
    return (public, make_proof(public, server_public_value, key), stored, B_SECRET)