"""Writes the binary fixtures of the attachment scanner's tests.

Run from this directory with python3 (3.9 or later): `python3 make.py`.
The LZMA streams come from Python's lzma module, which is liblzma, so the
decoder is tested against a real encoder. The 7z archives are built by
the 7z format description (7-Zip's DOC/7zFormat.txt); the packed file
data is random bytes, which the scanner never decrypts. The ZIP is made
by Info-ZIP `zip -P` when it is installed.
"""

import lzma
import os
import random
import shutil
import struct
import subprocess
import tempfile
import zlib

rng = random.Random(7)


def write(name, data):
    with open(name, "wb") as f:
        f.write(data)


# --- LZMA test vectors -----------------------------------------------------

words = [b"attachment", b"policy", b"refused", b"zip", b"rar", b"7z", b" ", b"\n"]
plain = bytearray()
while len(plain) < 6000:
    if rng.random() < 0.15:
        plain += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 12)))
    else:
        plain += rng.choice(words)
# A long repeat far back, for long distances and lengths.
plain += plain[100:2100]
plain = bytes(plain)
LZMA1 = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}]
LZMA1_PROPS = bytes([(2 * 5 + 0) * 9 + 3]) + struct.pack("<I", 1 << 16)
LZMA2 = [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}]
write("text.bin", plain)
write("text.lzma", lzma.compress(plain, format=lzma.FORMAT_RAW, filters=LZMA1))
write("text.lzma2", lzma.compress(plain, format=lzma.FORMAT_RAW, filters=LZMA2))


# --- 7z ----------------------------------------------------------------------


def number(n):
    """7z NUMBER."""
    for extra in range(0, 8):
        if n < 1 << (7 - extra + 8 * extra):
            first = ((0xFF00 >> extra) & 0xFF) | (n >> (8 * extra))
            return bytes([first]) + (n & ((1 << (8 * extra)) - 1)).to_bytes(extra, "little")
    return b"\xff" + n.to_bytes(8, "little")


def coder(codec, props=None):
    flags = len(codec) | (0x20 if props is not None else 0)
    out = bytes([flags]) + codec
    if props is not None:
        out += number(len(props)) + props
    return out


def folder(coders, bind_pairs=()):
    return (
        number(len(coders))
        + b"".join(coders)
        + b"".join(number(i) + number(o) for i, o in bind_pairs)
    )


def streams(pack_pos, pack_sizes, folders, unpack_sizes):
    out = b"\x06" + number(pack_pos) + number(len(pack_sizes))
    out += b"\x09" + b"".join(number(s) for s in pack_sizes) + b"\x00"
    out += b"\x07\x0b" + number(len(folders)) + b"\x00" + b"".join(folders)
    out += b"\x0c" + b"".join(number(s) for s in unpack_sizes)
    out += b"\x00\x00"
    return out


AES = b"\x06\xf1\x07\x01"
AES_PROPS = bytes([0x53, 0x0F]) + bytes(rng.randrange(256) for _ in range(16))
LZMA = b"\x03\x01\x01"
CODEC_LZMA2 = b"\x21"


def files_info(name):
    encoded = name.encode("utf-16-le") + b"\x00\x00"
    prop = b"\x00" + encoded  # external = 0
    return b"\x05" + number(1) + b"\x11" + number(len(prop)) + prop + b"\x00"


def main_header(encrypted, size, packed):
    if encrypted:
        # Output of LZMA2 is the file; its input is AES's output.
        f = folder([coder(CODEC_LZMA2, b"\x10"), coder(AES, AES_PROPS)], [(0, 1)])
        sizes = [size, packed]
    else:
        f = folder([coder(CODEC_LZMA2, b"\x10")])
        sizes = [size]
    return (
        b"\x01\x04"
        + streams(0, [packed], [f], sizes)
        + files_info("secret.txt")
        + b"\x00"
    )


def archive(after_data, next_header):
    data = bytes(rng.randrange(256) for _ in range(48))
    body = data + after_data
    start = struct.pack("<QQI", len(body), len(next_header), zlib.crc32(next_header))
    signature = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start
    return signature + body + next_header


def plain_header(encrypted):
    return archive(b"", main_header(encrypted, 20, 48))


def encoded_header(encrypted, method):
    header = main_header(encrypted, 20, 48)
    if method == "lzma":
        packed = lzma.compress(header, format=lzma.FORMAT_RAW, filters=LZMA1)
        f = folder([coder(LZMA, LZMA1_PROPS)])
    else:
        packed = lzma.compress(header, format=lzma.FORMAT_RAW, filters=LZMA2)
        f = folder([coder(CODEC_LZMA2, b"\x10")])
    encoded = b"\x17" + streams(48, [len(packed)], [f], [len(header)])
    return archive(packed, encoded)


def encrypted_header():
    """-mhe: the encoded header's own folder is AES then LZMA."""
    packed = bytes(rng.randrange(256) for _ in range(80))
    f = folder([coder(LZMA, LZMA1_PROPS), coder(AES, AES_PROPS)], [(0, 1)])
    encoded = b"\x17" + streams(48, [len(packed)], [f], [120, len(packed)])
    return archive(packed, encoded)


write("plain-header-aes.7z", plain_header(True))
write("plain-header.7z", plain_header(False))
write("lzma-header-aes.7z", encoded_header(True, "lzma"))
write("lzma-header.7z", encoded_header(False, "lzma"))
write("lzma2-header-aes.7z", encoded_header(True, "lzma2"))
write("encrypted-header.7z", encrypted_header())

# --- ZIP made by Info-ZIP with a password ------------------------------------

if shutil.which("zip"):
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "notes.txt"), "w") as f:
            f.write("hello\n")
        target = os.path.join(tmp, "out.zip")
        subprocess.run(
            ["zip", "-q", "-X", "-P", "secret", target, "notes.txt"], cwd=tmp, check=True
        )
        with open(target, "rb") as f:
            write("info-zip-password.zip", f.read())
