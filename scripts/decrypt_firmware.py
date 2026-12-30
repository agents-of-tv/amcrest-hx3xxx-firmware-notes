#!/usr/bin/env python3
"""Unpack and decrypt an Amcrest/Dahua IPC-HX3XXX ("Taurus") firmware .bin.

Tested against Amcrest_IPC-HX3XXX-Taurus_Eng_NP_Stream3_V3.000.00AC008.0.R.250225.bin
(V3.000.00AC008.0.R, 2025-02-25).

The container is a ZIP whose local-header magic is "DH\x03\x04" instead of
"PK\x03\x04". Each .squashfs.img / kernel .img then consists of a plaintext
64-byte header followed by AES-256-CBC ciphertext, in 0x200-byte chunks, with a
16-byte IV that is a 4-byte little-endian counter (starting at 0) followed by
12 zero bytes.

Keys are derived from the bootloader (dhboot.bin.img, unencrypted):
  firmware_key  = fold16(SHA-256(seed[0x100] with bytes 0..5 = "xs7320"))
  slot n key    = firmware_key || key_factor(n)          (n = 0,1,2)
  key_factor(n) = produced by U-Boot routine 0x120231c0 (see derive_keys.py)

Verified: kernel images use slot 0 (first 0x200 of every 0x400 is encrypted,
the second 0x200 is left in the clear); filesystem images use slot 1 (every
0x200 block after the header is encrypted, counter runs 0,1,2,...).
After decryption the uImage header/data CRCs (kernel) and the squashfs
superblock (filesystems) all validate.

Usage:  python3 decrypt_firmware.py <firmware.bin> <outdir>
Requires: cryptography
"""
import os
import struct
import sys
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CHUNK = 0x200


def _is_local_header(data: bytes, pos: int) -> bool:
    # local file header magic: "PK\x03\x04" or "DH\x03\x04"
    return data[pos:pos + 2] in (b"PK", b"DH") and data[pos + 2:pos + 4] == b"\x03\x04"


def _unzip_dh(data: bytes):
    """Yield (name, inflated_bytes) for a DH-magic zip."""
    pos = 0
    while True:
        if not _is_local_header(data, pos):
            break
        (ver, flag, method, mt, md, crc, csz, usz, fnl, exl) = \
            struct.unpack("<HHHHHIIIHH", data[pos + 4:pos + 30])
        name = data[pos + 30:pos + 30 + fnl].decode()
        start = pos + 30 + fnl + exl
        comp = data[start:start + csz]
        if method == 0:
            raw = comp
        else:
            raw = zlib.decompress(comp, -15)
        if (zlib.crc32(raw) & 0xffffffff) != crc:
            raise ValueError("CRC mismatch for " + name)
        yield name, raw
        pos = start + csz


def _dec_block(key, ctr, block):
    iv = bytearray(16)
    iv[0:4] = ctr.to_bytes(4, "little")
    dec = Cipher(algorithms.AES(key), modes.CBC(bytes(iv))).decryptor()
    return dec.update(block) + dec.finalize()


def decrypt_fs(key: bytes, data: bytes) -> bytes:
    """Filesystem image: 64-byte header, then every 0x200 block encrypted."""
    out = bytearray(data[:64])
    ctr = 0
    i = 64
    n = len(data)
    while i + CHUNK <= n:
        out += _dec_block(key, ctr, data[i:i + CHUNK])
        ctr += 1
        i += CHUNK
    out += data[i:]
    return bytes(out)


def decrypt_kernel(key: bytes, data: bytes) -> bytes:
    """Kernel image: a plaintext outer uImage header (64 bytes) wraps the
    ciphertext; the decrypted payload is itself a uImage (header + XZ data).
    Within the ciphertext, each 0x400-byte group has its first 0x200 block
    encrypted (IV counter = group index) and its second 0x200 block in the
    clear."""
    body = data[64:]
    out = bytearray()
    g = 0
    i = 0
    n = len(body)
    while i + 0x400 <= n:
        out += _dec_block(key, g, body[i:i + CHUNK])
        out += body[i + CHUNK:i + 0x400]
        g += 1
        i += 0x400
    out += body[i:]
    return bytes(out)


def check_uimage(img: bytes) -> bool:
    if img[:4] != b"\x27\x05\x19\x56":
        return False
    size = struct.unpack(">I", img[12:16])[0]
    dcrc = struct.unpack(">I", img[24:28])[0]
    hdr = bytearray(img[:64])
    hcrc = struct.unpack(">I", hdr[4:8])[0]
    hdr[4:8] = b"\0\0\0\0"
    ok_h = (zlib.crc32(hdr) & 0xffffffff) == hcrc
    ok_d = (zlib.crc32(img[64:64 + size]) & 0xffffffff) == dcrc
    return ok_h and ok_d


def main():
    src, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)

    # keys: derive with the bootloader-derived values passed via environment
    # (kept out of the source; see derive_keys.py)
    fk_hex = os.environ.get("FKEY")
    slots_hex = os.environ.get("SLOTS")  # "k0:k1:k2" hex, 32 bytes each
    if not fk_hex or not slots_hex:
        sys.exit("set FKEY (16-byte hex) and SLOTS (three 32-byte hex keys, colon-separated)")
    slots = [bytes.fromhex(x) for x in slots_hex.split(":")]

    data = open(src, "rb").read()
    entries = dict(_unzip_dh(data))
    for name, raw in entries.items():
        open(os.path.join(outdir, name), "wb").write(raw)

    for name, raw in entries.items():
        if name.startswith("kernel"):
            img = decrypt_kernel(slots[0], raw)
            ok = check_uimage(img)
            print("%-28s kernel  uImage CRCs %s" % (name, "OK" if ok else "FAIL"))
        elif name.endswith(".squashfs.img"):
            img = decrypt_fs(slots[1], raw)
            ok = img[64:68] == b"hsqs"
            print("%-28s fs      squashfs  %s" % (name, "OK" if ok else "FAIL"))
        else:
            continue
        open(os.path.join(outdir, name + ".dec"), "wb").write(img)

    print("done ->", outdir)


if __name__ == "__main__":
    main()
