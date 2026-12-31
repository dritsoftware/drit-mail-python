"""Sign, verify, encrypt and decrypt a message with S/MIME, and sign it with DKIM.

The example makes its own throw-away key and certificate; use your own ones from a certificate authority.
"""

from __future__ import annotations

import base64
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from drit_mail import MimeMessage
from drit_mail.dkim import DkimSigner, DkimVerifier
from drit_mail.smime import decrypt, encrypt, sign_detached, verify


def throw_away_identity() -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice@example.com")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate, key


def main(out: Path) -> None:
    certificate, key = throw_away_identity()
    message = MimeMessage(
        subject="Contract",
        sender="alice@example.com",
        recipients=["bob@example.com"],
        text_body="The terms are agreed.",
    ).to_bytes()

    signed = sign_detached(message, certificate, key)
    (out / "signed.eml").write_bytes(signed)
    print("S/MIME signature valid:", verify(signed, [certificate]).has_valid_signature)

    encrypted = encrypt(message, [certificate])
    (out / "encrypted.eml").write_bytes(encrypted)
    print("decrypted:", b"The terms are agreed." in decrypt(encrypted, key, certificate))

    dkim_signed = DkimSigner.sign(message, domain="example.com", selector="mail", private_key=key)
    public_key = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # A real verifier asks DNS (drit_mail has a resolver for that); here the key record is given directly.
    record = "v=DKIM1; k=rsa; p=" + base64.b64encode(public_key).decode("ascii")
    result = DkimVerifier(lambda name: [record]).verify(dkim_signed)
    print("DKIM signature valid:", result.has_valid_signature)


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
