"""SASL mechanisms for the SMTP, POP3 and IMAP clients: PLAIN, LOGIN, CRAM-MD5 (RFC 2195), SCRAM-SHA-1 and
SCRAM-SHA-256 (RFC 5802, 7677), XOAUTH2 and OAUTHBEARER (RFC 7628).

A ``SaslSession`` holds one exchange: what the client sends first, what it answers to each challenge and whether the exchange may be
accepted. The clients own the lines (their continuations differ between the protocols). ``select_mechanism`` chooses the mechanism
that the server offers, and never one that would send the password in clear text over a connection that is not encrypted when
encryption is required.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import stringprep
import unicodedata
from collections.abc import Iterable
from enum import StrEnum

from drit_mail.errors import DritMailError

__all__ = [
    "SaslError",
    "SaslMechanism",
    "SaslSession",
    "cram_md5_response",
    "oauthbearer_response",
    "plain_response",
    "saslprep",
    "select_mechanism",
    "token_mechanism",
    "xoauth2_response",
]

#: a server that asks for more PBKDF2 rounds than this is not answered: it would only burn the client's time
MAX_SCRAM_ITERATIONS = 5_000_000


class SaslError(DritMailError, ValueError):
    """No mechanism can be used, or a challenge is not what the mechanism expects."""


class SaslMechanism(StrEnum):
    AUTO = "AUTO"
    PLAIN = "PLAIN"
    LOGIN = "LOGIN"
    CRAM_MD5 = "CRAM-MD5"
    SCRAM_SHA_1 = "SCRAM-SHA-1"
    SCRAM_SHA_256 = "SCRAM-SHA-256"
    XOAUTH2 = "XOAUTH2"
    OAUTHBEARER = "OAUTHBEARER"

    @classmethod
    def coerce(cls, value: SaslMechanism | str | None) -> SaslMechanism:
        if value is None:
            return cls.AUTO
        if isinstance(value, cls):
            return value
        text = str(value).strip().upper().replace("_", "-")
        if text == "CRAMMD5":
            text = "CRAM-MD5"
        try:
            return cls(text)
        except ValueError as exc:
            raise SaslError(f"unknown SASL mechanism {value!r}") from exc

    @property
    def uses_token(self) -> bool:
        return self in (SaslMechanism.XOAUTH2, SaslMechanism.OAUTHBEARER)

    @property
    def sends_password_in_clear(self) -> bool:
        """``True`` for the mechanisms whose password (or token) can be read by anyone who sees the connection."""
        return self in (SaslMechanism.PLAIN, SaslMechanism.LOGIN) or self.uses_token


#: what ``AUTO`` tries first (a token mechanism is only picked when a token was given)
_PREFERENCE = (
    SaslMechanism.XOAUTH2,
    SaslMechanism.OAUTHBEARER,
    SaslMechanism.SCRAM_SHA_256,
    SaslMechanism.SCRAM_SHA_1,
    SaslMechanism.CRAM_MD5,
    SaslMechanism.PLAIN,
    SaslMechanism.LOGIN,
)


def plain_response(user: str, password: str, authorization_id: str = "") -> bytes:
    """``[authzid] NUL authcid NUL passwd`` (RFC 4616)."""
    return f"{authorization_id}\0{user}\0{password}".encode()


def cram_md5_response(user: str, password: str, challenge: bytes) -> bytes:
    """``user SP hex(HMAC-MD5(password, challenge))`` (RFC 2195)."""
    digest = hmac.new(password.encode(), challenge, hashlib.md5).hexdigest()  # noqa: S324 - the mechanism's own digest
    return f"{user} {digest}".encode()


def xoauth2_response(user: str, token: str) -> bytes:
    """``user=<user> SOH auth=Bearer <token> SOH SOH``."""
    return f"user={user}\x01auth=Bearer {token}\x01\x01".encode()


def _gs2_name(name: str) -> str:
    return name.replace("=", "=3D").replace(",", "=2C")


def oauthbearer_response(user: str, token: str, host: str | None = None, port: int | None = None) -> bytes:
    """The GS2 header and the key/value pairs of RFC 7628 3.1."""
    pairs = []
    if host is not None:
        pairs.append(f"host={host}")
    if port is not None:
        pairs.append(f"port={port}")
    pairs.append(f"auth=Bearer {token}")
    return (f"n,a={_gs2_name(user)},\x01" + "".join(pair + "\x01" for pair in pairs) + "\x01").encode()


def saslprep(text: str) -> str:
    """The "stored string" form of a user name or password (RFC 4013), which SCRAM hashes."""
    mapped = "".join(" " if stringprep.in_table_c12(c) else c for c in text if not stringprep.in_table_b1(c))
    result = unicodedata.normalize("NFKC", mapped)
    prohibited = (
        stringprep.in_table_c12,
        stringprep.in_table_c21_c22,
        stringprep.in_table_c3,
        stringprep.in_table_c4,
        stringprep.in_table_c5,
        stringprep.in_table_c6,
        stringprep.in_table_c7,
        stringprep.in_table_c8,
        stringprep.in_table_c9,
    )
    if any(check(c) for c in result for check in prohibited):
        raise SaslError("the user name or password has a character that SASLprep does not allow")
    if any(stringprep.in_table_d1(c) for c in result) and (
        any(stringprep.in_table_d2(c) for c in result)
        or not (stringprep.in_table_d1(result[0]) and stringprep.in_table_d1(result[-1]))
    ):
        raise SaslError("the user name or password mixes writing directions in a way that SASLprep does not allow")
    return result


class _Scram:
    def __init__(self, user: str, password: str, digest: str, nonce: str | None) -> None:
        self._digest = digest
        self._password = saslprep(password).encode()
        self._nonce = nonce or base64.b64encode(secrets.token_bytes(18)).decode("ascii")
        self._first_bare = f"n={_gs2_name(saslprep(user))},r={self._nonce}"
        self._server_signature: bytes | None = None
        self.verified = False

    @property
    def first(self) -> bytes:
        return ("n,," + self._first_bare).encode()

    @staticmethod
    def _attributes(message: str) -> dict[str, str]:
        return {part[0]: part[2:] for part in message.split(",") if len(part) >= 2 and part[1] == "="}

    def final(self, server_first: bytes) -> bytes:
        try:
            text = server_first.decode("utf-8")
            attributes = self._attributes(text)
            nonce = attributes["r"]
            salt = base64.b64decode(attributes["s"], validate=True)
            iterations = int(attributes["i"])
        except (UnicodeDecodeError, KeyError, binascii.Error, ValueError) as exc:
            raise SaslError("the SCRAM challenge is malformed") from exc
        if "m" in attributes:
            raise SaslError("the server demands a SCRAM extension that this client does not know")
        if not nonce.startswith(self._nonce) or len(nonce) <= len(self._nonce):
            raise SaslError("the server's SCRAM nonce does not extend the client's")
        if not 1 <= iterations <= MAX_SCRAM_ITERATIONS:
            raise SaslError(f"the server asks for {iterations} SCRAM iterations")
        salted = hashlib.pbkdf2_hmac(self._digest, self._password, salt, iterations)
        client_key = hmac.digest(salted, b"Client Key", self._digest)
        stored_key = hashlib.new(self._digest, client_key).digest()
        without_proof = f"c=biws,r={nonce}"  # biws: base64 of "n,,", no channel binding
        auth_message = f"{self._first_bare},{text},{without_proof}".encode()
        signature = hmac.digest(stored_key, auth_message, self._digest)
        proof = bytes(a ^ b for a, b in zip(client_key, signature, strict=True))
        self._server_signature = hmac.digest(
            hmac.digest(salted, b"Server Key", self._digest), auth_message, self._digest
        )
        return f"{without_proof},p={base64.b64encode(proof).decode('ascii')}".encode()

    def verify(self, server_final: bytes) -> None:
        attributes = self._attributes(server_final.decode("utf-8", "replace"))
        if "e" in attributes:
            raise SaslError(f"the server refused the SCRAM proof: {attributes['e']}")
        try:
            signature = base64.b64decode(attributes["v"], validate=True)
        except (KeyError, binascii.Error, ValueError) as exc:
            raise SaslError("the server's last SCRAM message is malformed") from exc
        if self._server_signature is None or not hmac.compare_digest(signature, self._server_signature):
            raise SaslError("the server did not prove that it knows the password")
        self.verified = True


class SaslSession:
    """One authentication exchange. ``secret`` is the password, or the access token for XOAUTH2 and OAUTHBEARER.

    ``initial`` is what the client may send with the command; ``respond`` answers a challenge (already decoded from base64);
    ``complete`` is called when the server reports success and raises when it must not be believed. A token mechanism that is
    refused sends its reason as a challenge: it is in ``server_error`` and the answer is the acknowledgement that ends the exchange.
    """

    def __init__(
        self,
        mechanism: SaslMechanism | str,
        user: str,
        secret: str,
        *,
        host: str | None = None,
        port: int | None = None,
        nonce: str | None = None,
    ) -> None:
        self.mechanism = SaslMechanism.coerce(mechanism)
        if self.mechanism is SaslMechanism.AUTO:
            raise SaslError("a session needs one mechanism")
        self._user = user
        self._secret = secret
        self._host = host
        self._port = port
        self._challenges = 0
        self.server_error: str | None = None
        digest = {SaslMechanism.SCRAM_SHA_1: "sha1", SaslMechanism.SCRAM_SHA_256: "sha256"}.get(self.mechanism)
        self._scram = None if digest is None else _Scram(user, secret, digest, nonce)

    @property
    def initial(self) -> bytes | None:
        if self.mechanism is SaslMechanism.PLAIN:
            return plain_response(self._user, self._secret)
        if self.mechanism is SaslMechanism.XOAUTH2:
            return xoauth2_response(self._user, self._secret)
        if self.mechanism is SaslMechanism.OAUTHBEARER:
            return oauthbearer_response(self._user, self._secret, self._host, self._port)
        return None if self._scram is None else self._scram.first

    def respond(self, challenge: bytes) -> bytes:
        self._challenges += 1
        step = self._challenges
        if self.mechanism.uses_token and step == 1:
            self.server_error = challenge.decode("utf-8", "replace")
            return b"\x01" if self.mechanism is SaslMechanism.OAUTHBEARER else b""
        if self.mechanism is SaslMechanism.LOGIN and step <= 2:
            return (self._user if step == 1 else self._secret).encode()
        if self.mechanism is SaslMechanism.CRAM_MD5 and step == 1:
            return cram_md5_response(self._user, self._secret, challenge)
        if self._scram is not None and step == 1:
            return self._scram.final(challenge)
        if self._scram is not None and step == 2:
            self._scram.verify(challenge)
            return b""
        raise SaslError("the server asked for more than the mechanism has")

    def complete(self) -> None:
        if self.mechanism is SaslMechanism.LOGIN and self._challenges < 2:
            raise SaslError(f"the server did not ask for the {'user name' if not self._challenges else 'password'}")
        if self.mechanism is SaslMechanism.CRAM_MD5 and not self._challenges:
            raise SaslError("the server did not send a challenge")
        if self._scram is not None and not self._scram.verified:
            raise SaslError("the server reported success without proving that it knows the password")
        if self.server_error is not None:
            raise SaslError(f"{self.mechanism.value} failed: {self.server_error}")


def token_mechanism(advertised: Iterable[str]) -> SaslMechanism:
    """XOAUTH2, which more servers take, or OAUTHBEARER when the server offers only that."""
    offered = {str(item).strip().upper() for item in advertised}
    if "XOAUTH2" not in offered and "OAUTHBEARER" in offered:
        return SaslMechanism.OAUTHBEARER
    return SaslMechanism.XOAUTH2


def select_mechanism(
    advertised: Iterable[str],
    preferred: SaslMechanism | str | None = SaslMechanism.AUTO,
    *,
    encrypted: bool,
    require_encryption: bool = False,
    token_available: bool = True,
) -> SaslMechanism:
    """The mechanism to log in with, from what the server advertises.

    ``preferred`` is used when given (and offered); ``AUTO`` takes the first of XOAUTH2, OAUTHBEARER, SCRAM-SHA-256, SCRAM-SHA-1,
    CRAM-MD5, PLAIN, LOGIN that the server offers. With ``require_encryption`` and a connection that is not encrypted only SCRAM
    and CRAM-MD5 qualify. ``token_available=False`` leaves the token mechanisms out of ``AUTO``.
    """
    offered = {str(item).strip().upper() for item in advertised}
    wanted = SaslMechanism.coerce(preferred)
    blocked = require_encryption and not encrypted
    if wanted is not SaslMechanism.AUTO:
        if wanted.value not in offered:
            raise SaslError(f"the server does not offer {wanted.value}")
        if blocked and wanted.sends_password_in_clear:
            raise SaslError(f"{wanted.value} would send the credentials over a connection that is not encrypted")
        return wanted
    candidates = [m for m in _PREFERENCE if m.value in offered and (token_available or not m.uses_token)]
    if not candidates:
        raise SaslError("the server offers no authentication mechanism this client can use")
    for mechanism in candidates:
        if not (blocked and mechanism.sends_password_in_clear):
            return mechanism
    raise SaslError(
        "every mechanism the server offers would send the credentials over a connection that is not encrypted"
    )
