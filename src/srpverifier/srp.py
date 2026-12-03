"""SRP verifier enrolment and login check.

The tag team runs two flows.  Enrolment turns a user name, a password and a
sixteen byte salt into a stored verifier.  Login walks six ordered stages --
parse, verifier, ephemeral, key, proof, verdict -- and stops at the first
refusal.

Arithmetic follows SRP-6a over a fixed prime: k is the digest of the group
parameters, x is the digest of salt, user name and password, v is g to the x,
A and B are the two public ephemerals, u is the digest of both public values.
The server key is (A * v^u)^b and the client key is (B - k * g^x)^(a + u * x);
both sides must land on the same key before the client proof can match.  The
proof covers both public ephemerals, so changing either one changes the proof.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid srp exchange"

SALT_LEN = 16
KEY_LEN = 32
MAX_NAME = 64

N = int(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73",
    16,
)
G = 2
N_BYTES = 256

STAGES = ["parse", "verifier", "ephemeral", "key", "proof", "verdict"]

NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789._-"


def parameters():
    """Group, sizes and stage names."""
    return {
        "n": N,
        "g": G,
        "n_bytes": N_BYTES,
        "salt_len": SALT_LEN,
        "key_len": KEY_LEN,
        "max_name": MAX_NAME,
        "k": group_key(),
        "stages": list(STAGES),
    }


def _digest_int(*parts):
    blob = b"|".join(bytes(part) for part in parts)
    return int.from_bytes(hashlib.sha256(blob).digest(), "big")


def group_key():
    """k, the digest of the padded group parameters."""
    return _digest_int(N.to_bytes(N_BYTES, "big"), G.to_bytes(1, "big"))


def username(name):
    """Canonical user name, lower case and bounded."""
    if not isinstance(name, str):
        raise ValueError(ERROR)
    text = name.strip().lower()
    if not text:
        raise ValueError(ERROR)
    if len(text) > MAX_NAME:
        raise ValueError(ERROR)
    if text[0] == "." or text[-1] == ".":
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def make_verifier(name, password, salt):
    """Stored record for one user."""
    text = username(name)
    if not isinstance(password, (bytes, bytearray)) or not password:
        raise ValueError(ERROR)
    salt_bytes = bytes(salt)
    if len(salt_bytes) != SALT_LEN:
        raise ValueError(ERROR)
    x = _digest_int(salt_bytes, text.encode("ascii"), bytes(password))
    return {
        "username": text,
        "salt": salt_bytes,
        "x": x,
        "verifier": pow(G, x, N),
    }


def client_public(a):
    """A from the client secret."""
    if not isinstance(a, int) or a < 1:
        raise ValueError(ERROR)
    return pow(G, a, N)


def server_public(verifier, b, a_public):
    """B and the scramble u for one login."""
    if not isinstance(b, int) or b < 1:
        raise ValueError(ERROR)
    B = (group_key() * verifier + pow(G, b, N)) % N
    u = _digest_int(
        (a_public % N).to_bytes(N_BYTES, "big"),
        B.to_bytes(N_BYTES, "big"),
    )
    return B, u


def server_key(a_public, record, b, u):
    """Server side session key: (A * v^u)^b."""
    if not 1 <= record["verifier"] < N:
        raise ValueError(ERROR)
    inner = (a_public * pow(record["verifier"], u, N)) % N
    secret = pow(inner, b, N)
    if secret == 0:
        raise ValueError(ERROR)
    return secret, hashlib.sha256(secret.to_bytes(N_BYTES, "big")).digest()


def client_key(b_public, record, a, u):
    """Client side session key: (B - k * g^x)^(a + u * x)."""
    base = (b_public - group_key() * pow(G, record["x"], N)) % N
    secret = pow(base, a + u * record["x"], N)
    if secret == 0:
        raise ValueError(ERROR)
    return secret, hashlib.sha256(secret.to_bytes(N_BYTES, "big")).digest()


def make_proof(a_public, b_public, key):
    """Client proof over both public ephemerals and the key."""
    return hashlib.sha256(
        int(a_public).to_bytes(N_BYTES, "big")
        + int(b_public).to_bytes(N_BYTES, "big")
        + bytes(key)
    ).digest()


def verify_login(a_public, proof, record, b):
    """Verdict for one login, without the stage trace."""
    result = open_login_session(a_public, proof, record, b)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "b_public": result["b_public"],
        "session": result["session"],
        "digest": result["digest"],
    }


def open_login_session(a_public, proof, record, b):
    """Every stage in order; a refusal keeps only the stages it reached."""
    stages = list(STAGES)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "b_public": None,
        "session": None,
        "digest": None,
    }
    if not isinstance(record, dict):
        result["reason"] = "bad_record"
        return result
    try:
        username(record.get("username"))
        if len(bytes(record.get("salt", b""))) != SALT_LEN:
            raise ValueError(ERROR)
        if not isinstance(a_public, int) or isinstance(a_public, bool):
            raise ValueError(ERROR)
        if not isinstance(b, int) or isinstance(b, bool) or b < 1:
            raise ValueError(ERROR)
        if not isinstance(proof, (bytes, bytearray)):
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        result["reason"] = "bad_record"
        return result

    result["stage"] = "verifier"
    verifier = record.get("verifier")
    if (
        not isinstance(verifier, int)
        or isinstance(verifier, bool)
        or not 1 <= verifier < N
    ):
        result["stages"] = stages[:2]
        result["reason"] = "bad_verifier"
        return result

    result["stage"] = "ephemeral"
    a_public = a_public % N
    if a_public == 0:
        result["stages"] = stages[:3]
        result["reason"] = "bad_ephemeral"
        return result
    b_public, u = server_public(verifier, b, a_public)
    result["b_public"] = b_public
    if b_public % N == 0 or u == 0:
        result["stages"] = stages[:3]
        result["reason"] = "bad_ephemeral"
        return result

    result["stage"] = "key"
    try:
        secret, key = server_key(a_public, record, b, u)
    except ValueError:
        result["stages"] = stages[:4]
        result["reason"] = "bad_key"
        return result

    result["stage"] = "proof"
    expected = make_proof(a_public, b_public, key)
    if not hmac.compare_digest(bytes(proof), expected):
        result["stages"] = stages[:5]
        result["reason"] = "bad_proof"
        return result

    result["state"] = "authenticated"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["session"] = hashlib.sha256(key + record["salt"]).digest()
    result["digest"] = hashlib.sha256(
        expected + int(secret).to_bytes(N_BYTES, "big") + record["salt"]
    ).digest()
    return result