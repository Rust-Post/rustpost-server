#!/bin/sh
# Makes the OpenPGP and S/MIME key fixtures of this directory with GnuPG
# and OpenSSL. Run once; the output is committed (see README.md).
# Usage: interop/fixtures/crypto/make-keys.sh   (from the repository root)
set -eu
out=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
pass=fixture-passphrase
# Creation times are frozen so the fixtures' dates are known to the tests.
gpg_at() { at=$1; shift; gpg --batch --quiet --faked-system-time "$at!" "$@"; }
fpr() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr/ {print $10; exit}'; }

# 1. v4 Ed25519 + Cv25519, two user IDs, a passphrase, 3 years.
gpg_at 20261101T000000 --pinentry-mode loopback --passphrase "$pass" \
    --quick-gen-key "Ana García <ana@example.test>" ed25519 cert,sign 3y
ana=$(fpr ana@example.test)
gpg_at 20261101T000000 --pinentry-mode loopback --passphrase "$pass" \
    --quick-add-key "$ana" cv25519 encr 3y
gpg_at 20261101T000100 --pinentry-mode loopback --passphrase "$pass" \
    --quick-add-uid "$ana" "Ana García <ana@other.test>"
gpg --batch --export "$ana" > "$out/gpg-ed25519.pgp"
gpg --batch --armor --export "$ana" > "$out/gpg-ed25519.asc"
gpg --batch --pinentry-mode loopback --passphrase "$pass" --armor \
    --export-secret-keys "$ana" > "$out/gpg-ed25519-secret.asc"

# 2. v4 RSA 3072, no expiry.
gpg_at 20261101T000000 --pinentry-mode loopback --passphrase "$pass" \
    --quick-gen-key "Bo Ek <bo@remote.test>" rsa3072 default never
gpg_at 20261101T000000 --pinentry-mode loopback --passphrase "$pass" \
    --quick-add-key "$(fpr bo@remote.test)" rsa3072 encr never
gpg --batch --armor --export bo@remote.test > "$out/gpg-rsa3072.asc"

# 3. Expired: made in 2020, valid for a day.
gpg_at 20200101T000000 --pinentry-mode loopback --passphrase "$pass" \
    --quick-gen-key "Cy <cy@remote.test>" future-default default 1d
gpg --batch --armor --export cy@remote.test > "$out/gpg-expired.asc"

# 4. Revoked: its revocation certificate imported.
gpg_at 20261101T000000 --pinentry-mode loopback --passphrase "$pass" \
    --quick-gen-key "Dee <dee@remote.test>" future-default default 3y
dee=$(fpr dee@remote.test)
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$dee.rev" > "$work/dee.rev"
gpg_at 20261102T000000 --import "$work/dee.rev"
gpg --batch --armor --export dee@remote.test > "$out/gpg-revoked.asc"

# 5. Its encryption subkey revoked.
gpg_at 20261101T000000 --pinentry-mode loopback --passphrase "$pass" \
    --quick-gen-key "Eva <eva@remote.test>" future-default default 3y
eva=$(fpr eva@remote.test)
printf 'key 1\nrevkey\ny\n0\n\ny\nsave\n' | gpg --batch --quiet --faked-system-time 20261102T000000! \
    --pinentry-mode loopback --passphrase "$pass" --command-fd 0 --status-fd 2 \
    --edit-key "$eva" 2>/dev/null
gpg --batch --armor --export eva@remote.test > "$out/gpg-subkey-revoked.asc"

# 6. No passphrase: its secret export is unprotected.
gpg_at 20261101T000000 --pinentry-mode loopback --passphrase '' \
    --quick-gen-key "Fay <fay@example.test>" future-default default 3y
gpg --batch --pinentry-mode loopback --passphrase '' --armor \
    --export-secret-keys fay@example.test > "$out/gpg-unprotected-secret.asc"

# 7. RSA 1024, below the minimum.
gpg_at 20261101T000000 --expert --pinentry-mode loopback --passphrase "$pass" \
    --quick-gen-key "Gil <gil@remote.test>" rsa1024 default never
gpg --batch --armor --export gil@remote.test > "$out/gpg-rsa1024.asc"

# S/MIME: a CA and certificates it issues, with OpenSSL.
cd "$work"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out "$out/smime-ca.pem" -days 3650 \
    -subj "/O=RustPost Fixtures/CN=Fixture CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
issue() { # name subject key-args extensions [dates]
    name=$1; subject=$2; keyspec=$3; ext=$4
    openssl req -new -newkey "$keyspec" -nodes -keyout "$name.key" -out "$name.csr" \
        -subj "$subject" 2>/dev/null
    printf '%b' "$ext" > "$name.ext"
    openssl x509 -req -in "$name.csr" -CA "$out/smime-ca.pem" -CAkey ca.key -set_serial "0x$(openssl rand -hex 8)" \
        -days 1095 -extfile "$name.ext" -out "$out/$name.pem" 2>/dev/null
}
issue smime-ana "/CN=Ana García" rsa:2048 \
    "subjectAltName=email:ana@example.test\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=emailProtection\n"
cp smime-ana.key "$out/smime-ana.key"
issue smime-ana-ec "/CN=Ana García" ec:<(openssl ecparam -name prime256v1) \
    "subjectAltName=email:Ana@Example.test\nkeyUsage=critical,digitalSignature,keyAgreement\nextendedKeyUsage=emailProtection,clientAuth\n" 2>/dev/null || {
    openssl ecparam -name prime256v1 > p256.param
    issue smime-ana-ec "/CN=Ana García" ec:p256.param \
        "subjectAltName=email:Ana@Example.test\nkeyUsage=critical,digitalSignature,keyAgreement\nextendedKeyUsage=emailProtection,clientAuth\n"
}
issue smime-subject-email "/CN=Bo Ek/emailAddress=bo@remote.test" rsa:2048 \
    "keyUsage=critical,digitalSignature,keyEncipherment\n"
issue smime-server-eku "/CN=Ana" rsa:2048 \
    "subjectAltName=email:ana@example.test\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
issue smime-sign-only "/CN=Ana" rsa:2048 \
    "subjectAltName=email:ana@example.test\nkeyUsage=critical,digitalSignature\n"
# PKCS #12 as OpenSSL 3 writes it by default (PBES2, AES-256-CBC), and one
# whose key bag is not encrypted at all.
openssl pkcs12 -export -in "$out/smime-ana.pem" -inkey smime-ana.key -certfile "$out/smime-ca.pem" \
    -passout "pass:$pass" -out "$out/smime-ana.p12"
openssl pkcs12 -export -in "$out/smime-ana.pem" -inkey smime-ana.key -keypbe NONE -certpbe NONE \
    -nomac -passout pass: -out "$out/smime-plain-keybag.p12"
# The TLS certificate of a server, for the DNS check.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout tls.key \
    -out "$out/tls-server.pem" -days 3650 -subj "/CN=mail.example.test" \
    -addext "subjectAltName=DNS:mail.example.test,DNS:openpgpkey.example.test,DNS:*.wild.test" 2>/dev/null
echo "made in $out"
