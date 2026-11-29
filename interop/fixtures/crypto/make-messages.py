#!/usr/bin/env python3
"""Builds the protected-message fixtures of interop/fixtures/crypto/messages
from the keys in this directory, with GnuPG and OpenSSL doing the signing
and encryption. Run once (python3 -I make-messages.py); the output is
committed. Every message is 7-bit with CRLF line ends, from
ana@example.test to bob@example.test.

  pgp-signed.eml       PGP/MIME signed, docs/crypto.md 4.4 (a), hp="clear"
  pgp-encrypted.eml    PGP/MIME encrypted, 4.4 (b), hp="cipher" payload
  pgp-inline.eml       inline PGP: gpg --clearsign of a text/plain body
  smime-signed.eml     S/MIME multipart/signed (openssl smime -sign)
  smime-opaque.eml     S/MIME signed-data (openssl smime -sign -nodetach)
  smime-enveloped.eml  S/MIME enveloped-data, AES-256-CBC (openssl smime -encrypt)
"""

import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "messages"
PASS = "fixture-passphrase"
DATE = "Sat, 28 Nov 2026 10:00:00 +0000"
FROM = "Ana Garcia <ana@example.test>"
TO = "Bob <bob@example.test>"


def crlf(text):
    """Every line end CRLF, however it came."""
    if isinstance(text, str):
        text = text.encode()
    return text.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def outer(subject, name, extra=b""):
    return crlf(
        f"From: {FROM}\nTo: {TO}\nSubject: {subject}\nDate: {DATE}\n"
        f"Message-ID: <fixture-{name}@example.test>\nMIME-Version: 1.0\n"
    ) + extra


def payload(hp, subject, name):
    """The Cryptographic Payload of 4.4: text and HTML alternatives plus an
    attachment, with the protected header fields."""
    hp_outer = ""
    if hp == "cipher":
        hp_outer = (
            f"HP-Outer: From: {FROM}\nHP-Outer: To: {TO}\nHP-Outer: Subject: [...]\n"
            f"HP-Outer: Date: {DATE}\nHP-Outer: Message-ID: <fixture-{name}@example.test>\n"
        )
    params = 'hp="cipher";\n protected-headers="v1"' if hp == "cipher" else 'hp="clear"'
    return crlf(
        f'Content-Type: multipart/mixed; boundary="rp-m-91ab0c1d2e3f4a5b"; {params}\n'
        f"From: {FROM}\nTo: {TO}\nSubject: {subject}\nDate: {DATE}\n"
        f"Message-ID: <fixture-{name}@example.test>\n{hp_outer}\n"
        "--rp-m-91ab0c1d2e3f4a5b\n"
        'Content-Type: multipart/alternative; boundary="rp-a-77d00a1b2c3d4e5f"\n\n'
        "--rp-a-77d00a1b2c3d4e5f\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "Content-Transfer-Encoding: quoted-printable\n\n"
        "Hola Bob, aqu=C3=AD va el borrador.\n"
        "--rp-a-77d00a1b2c3d4e5f\n"
        "Content-Type: text/html; charset=utf-8\n"
        "Content-Transfer-Encoding: quoted-printable\n\n"
        "<!DOCTYPE html><html><body><p>Hola Bob, aqu=C3=AD va el borrador.</p></body></html>\n"
        "--rp-a-77d00a1b2c3d4e5f--\n\n"
        "--rp-m-91ab0c1d2e3f4a5b\n"
        'Content-Type: application/pdf; name="contract.pdf"\n'
        'Content-Disposition: attachment; filename="contract.pdf"\n'
        "Content-Transfer-Encoding: base64\n\n"
        "JVBERi0xLjcKJeLjz9MKMSAwIG9iago8PCAvVHlwZSAvQ2F0YWxvZyA+PgplbmRvYmoKJSVFT0YK\n"
        "--rp-m-91ab0c1d2e3f4a5b--\n"
    )


def run(args, data=None):
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


def main():
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "GNUPGHOME": home}
        gpg = ["gpg", "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", PASS,
               "--trust-model", "always"]

        def g(args, data=None):
            return subprocess.run(gpg + args, input=data, capture_output=True, check=True,
                                  env=env).stdout

        g(["--import", str(HERE / "gpg-ed25519-secret.asc")])

        # (a) PGP/MIME signed: a detached binary signature over the first
        # part's bytes, up to the CRLF before the delimiter.
        part = payload("clear", "Contract draft", "pgp-signed")
        signature = crlf(g(["--armor", "--digest-algo", "SHA512", "--detach-sign",
                            "-u", "ana@example.test"], part))
        body = (
            crlf("\nThis is an OpenPGP/MIME signed message (RFC 3156 and RFC 9788).\n"
                 "--rp-s-5f2c0a1b2c3d4e5f\n")
            + part
            + crlf("\n--rp-s-5f2c0a1b2c3d4e5f\n"
                   'Content-Type: application/pgp-signature; name="OpenPGP_signature.asc"\n'
                   'Content-Disposition: attachment; filename="OpenPGP_signature.asc"\n'
                   "Content-Description: OpenPGP digital signature\n\n")
            + signature
            + crlf("\n--rp-s-5f2c0a1b2c3d4e5f--\n")
        )
        head = outer("Contract draft", "pgp-signed", crlf(
            'Content-Type: multipart/signed; boundary="rp-s-5f2c0a1b2c3d4e5f";\n'
            ' micalg="pgp-sha512"; protocol="application/pgp-signature"\n'))
        (OUT / "pgp-signed.eml").write_bytes(head + body)

        # (b) PGP/MIME encrypted to Ana's key.
        inner = payload("cipher", "Contract draft", "pgp-encrypted")
        armored = crlf(g(["--armor", "--encrypt", "-r", "ana@example.test",
                          "--compress-algo", "none"], inner))
        body = (
            crlf("\nThis is an OpenPGP/MIME encrypted message (RFC 3156 and RFC 9788).\n"
                 "--rp-e-0c4d1a2b3c4d5e6f\n"
                 "Content-Type: application/pgp-encrypted\n"
                 "Content-Description: PGP/MIME version identification\n\n"
                 "Version: 1\n\n"
                 "--rp-e-0c4d1a2b3c4d5e6f\n"
                 'Content-Type: application/octet-stream; name="encrypted.asc"\n'
                 'Content-Disposition: inline; filename="encrypted.asc"\n'
                 "Content-Description: OpenPGP encrypted message\n\n")
            + armored
            + crlf("\n--rp-e-0c4d1a2b3c4d5e6f--\n")
        )
        head = outer("[...]", "pgp-encrypted", crlf(
            'Content-Type: multipart/encrypted; boundary="rp-e-0c4d1a2b3c4d5e6f";\n'
            ' protocol="application/pgp-encrypted"\n'))
        (OUT / "pgp-encrypted.eml").write_bytes(head + body)

        # Inline PGP, cleartext-signed.
        text = crlf(g(["--clearsign", "-u", "ana@example.test"],
                      b"Hola Bob,\nthe contract is fine.\n-- \nAna\n"))
        head = outer("Inline signed", "pgp-inline",
                     crlf("Content-Type: text/plain; charset=us-ascii\n"
                          "Content-Transfer-Encoding: 7bit\n"))
        (OUT / "pgp-inline.eml").write_bytes(head + b"\r\n" + text)

    # S/MIME with OpenSSL.
    cert, key = str(HERE / "smime-ana.pem"), str(HERE / "smime-ana.key")
    entity = crlf("Content-Type: text/plain; charset=us-ascii\n"
                  "Content-Transfer-Encoding: 7bit\n\nHola Bob,\nthe contract is fine.\n")
    for name, args in [
        ("smime-signed", ["openssl", "smime", "-sign", "-signer", cert, "-inkey", key,
                          "-md", "sha256", "-crlfeol"]),
        ("smime-opaque", ["openssl", "smime", "-sign", "-nodetach", "-signer", cert,
                          "-inkey", key, "-md", "sha256", "-crlfeol"]),
        ("smime-enveloped", ["openssl", "smime", "-encrypt", "-aes256", "-crlfeol", cert]),
    ]:
        made = crlf(run(args, entity))
        # OpenSSL writes MIME-Version and Content-Type; ours come first.
        subject = {"smime-signed": "S/MIME signed", "smime-opaque": "S/MIME opaque",
                   "smime-enveloped": "S/MIME encrypted"}[name]
        head = crlf(f"From: {FROM}\nTo: {TO}\nSubject: {subject}\nDate: {DATE}\n"
                    f"Message-ID: <fixture-{name}@example.test>\n")
        (OUT / f"{name}.eml").write_bytes(head + made)

    for path in sorted(OUT.glob("*.eml")):
        data = path.read_bytes()
        assert all(b < 128 for b in data), f"{path.name} is not 7-bit"
        assert b"\n" not in data.replace(b"\r\n", b""), f"{path.name} has a bare LF"
    print("made in", OUT)


if __name__ == "__main__":
    main()
