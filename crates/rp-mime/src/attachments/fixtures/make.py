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


# --- ZIP layouts that some extractors read and others do not ---------------
# (from the review of the scanner; each must be refused by the scan)


def zlocal(name, data, flags=0, method=0, extra=b""):
    crc = zlib.crc32(data)
    return (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 20, flags, method, 0, 0, crc, len(data), len(data), len(name), len(extra))
        + name
        + extra
        + data
    )


def zcentral(name, data, off, extra=b""):
    crc = zlib.crc32(data)
    return (
        b"PK\x01\x02"
        + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0, 0, 0, 0, crc, len(data), len(data), len(name), len(extra), 0, 0, 0, 0, off)
        + name
        + extra
    )


def zeocd(n, size, off, comment=b""):
    return b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, n, n, size, off, len(comment)) + comment


def zbuild(entries, cd_size=None, comment=b"", with_cd=True, extra_locals=b""):
    body = b""
    cd = b""
    for e in entries:
        off = len(body)
        body += zlocal(e.get("lname", e["name"]), e["data"], extra=e.get("lextra", b""))
        cd += zcentral(e["name"], e["data"], off, extra=e.get("cextra", b""))
    body += extra_locals
    if not with_cd:
        return body
    return body + cd + zeocd(len(entries), len(cd) if cd_size is None else cd_size, len(body), comment)


write("nul.zip", zbuild([{"name": b"run.exe\x00.txt", "data": b"MZ"}]))
upath = struct.pack("<BI", 1, zlib.crc32(b"notes.txt")) + b"run.exe"
write(
    "local-upath.zip",
    zbuild([{"name": b"notes.txt", "data": b"MZ", "lextra": struct.pack("<HH", 0x7075, len(upath)) + upath}]),
)
write("no-cd.zip", zbuild([{"name": b"run.exe", "data": b"MZ"}], with_cd=False))
write("cdsize0.zip", zbuild([{"name": b"run.exe", "data": b"MZ"}], cd_size=0))
write(
    "fake-eocd-comment.zip",
    zbuild([{"name": b"run.exe", "data": b"MZ"}], comment=b"xxPK\x05\x06" + b"\xff" * 18),
)
write(
    "extra-local.zip",
    zbuild([{"name": b"notes.txt", "data": b"hi"}], extra_locals=zlocal(b"run.exe", b"MZ")),
)


# --- 7z with a plain or a Deflate-packed header ------------------------------


def seven(mode, header_coder, size_delta=0):
    """mode: copy or aes; header_coder: plain, deflate or bzip2 (which the
    scan cannot unpack)."""
    content = b"hello world\n"
    data = content if mode == "copy" else bytes(16)
    if mode == "copy":
        c = bytes([0x01, 0x00])
    else:
        props = bytes([0x13 | 0x40, 0x0F]) + bytes(16)
        c = bytes([0x24, 0x06, 0xF1, 0x07, 0x01]) + number(len(props)) + props
    main = b"\x04"
    main += b"\x06" + number(0) + number(1) + b"\x09" + number(len(data)) + b"\x00"
    main += b"\x07\x0b" + number(1) + b"\x00" + number(1) + c + b"\x0c" + number(len(content)) + b"\x00"
    main += b"\x08" + b"\x0a\x01" + struct.pack("<I", zlib.crc32(content)) + b"\x00"
    main += b"\x00"
    fname = "notes.txt".encode("utf-16-le") + b"\x00\x00"
    files = b"\x05" + number(1) + b"\x11" + number(len(fname) + 1) + b"\x00" + fname + b"\x00"
    header = b"\x01" + main + files + b"\x00"
    if header_coder == "plain":
        body, nh = data, header
    else:
        if header_coder == "deflate":
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            packed_header = co.compress(header) + co.flush()
            hid = bytes([0x03, 0x04, 0x01, 0x08])
        else:
            packed_header = bytes(rng.randrange(256) for _ in range(40))
            hid = bytes([0x03, 0x04, 0x02, 0x02])
        nh = b"\x17\x06" + number(len(data)) + number(1) + b"\x09" + number(len(packed_header)) + b"\x00"
        nh += b"\x07\x0b" + number(1) + b"\x00" + number(1) + hid + b"\x0c" + number(len(header) + size_delta)
        nh += b"\x0a\x01" + struct.pack("<I", zlib.crc32(header)) + b"\x00\x00"
        body = data + packed_header
    start = struct.pack("<QQI", len(body), len(nh), zlib.crc32(nh))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + body + nh


write("aes-plain.7z", seven("aes", "plain"))
write("copy-plain.7z", seven("copy", "plain"))
write("aes-deflate.7z", seven("aes", "deflate"))
write("copy-deflate.7z", seven("copy", "deflate"))
write("aes-bzip2.7z", seven("aes", "bzip2"))
write("aes-deflate-short.7z", seven("aes", "deflate", size_delta=1))


# --- LZMA2 chunks that reset state and properties ---------------------------


def lzma1(data, lc, lp, pb):
    return lzma.compress(
        data,
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": lc, "lp": lp, "pb": pb}],
    )


def chunk(control, unpacked, packed, props=None):
    u, c = len(unpacked) - 1, len(packed) - 1
    out = bytes([control | (u >> 16), (u >> 8) & 0xFF, u & 0xFF, c >> 8, c & 0xFF])
    return out + (bytes([props]) if props is not None else b"") + packed


# Each chunk is encoded on its own, so it refers to nothing before it. The
# first ends in a byte whose literal context is 0 and is a multiple of 4
# long, so that a decoder that keeps position and the previous byte, as
# LZMA2 does, sees what the encoder saw.
a = b"attachment policy refused zip rar 7z\n" * 20
a = a[: len(a) - len(a) % 4 - 1] + b"\n"
assert len(a) % 4 == 0
b = b"the second chunk resets the state only " * 15
c = b"the third resets the properties too " * 15
stream = (
    chunk(0xE0, a, lzma1(a, 3, 0, 2), (2 * 5 + 0) * 9 + 3)
    + chunk(0xA0, b, lzma1(b, 3, 0, 2))
    + chunk(0xC0, c, lzma1(c, 0, 0, 0), 0)
    + b"\x00"
)
write("chunks.bin", a + b + c)
write("chunks.lzma2", stream)
# lc + lp = 5, which LZMA2 forbids, so a decoder must refuse it; liblzma
# will not encode it. A run of one byte is one literal at position 0 and
# one match, which decode the same under any lc and lp: encoded with
# lc 3, lp 0, it is labelled lc 4, lp 1.
d = b"a" * 200
write("lc4lp1.lzma2", chunk(0xE0, d, lzma1(d, 3, 0, 0), (0 * 5 + 1) * 9 + 4) + b"\x00")
write("lc4lp1.bin", d)

# Kept as the third review of the scanner crafted them (not generated here):
# descriptor-over-local.zip (bit 3 with a local size that runs over a local
# header no central header lists), directory-size-short.zip (an end record
# whose directory size is too small), dup_disp.eml, dup_type.eml and
# dup_boundary.eml (fields and parameters given twice).
