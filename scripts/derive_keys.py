#!/usr/bin/env python3
"""Derive the Amcrest/IPC-HX3XXX firmware decryption keys from dhboot.bin.img.

The bootloader is not encrypted. This script:

1. carves the U-Boot payload out of dhboot.bin.img (second uImage, at 0x40,
   payload starts at 0x80, load address 0x12000000);
2. computes the 16-byte firmware key in pure Python:
       seed = payload[0x2b3cc : 0x2b3cc + 0x100]
       seed[0:6] = b"xs7320"            # CPU name, at 0x120330b0
       h = sha256(seed)
       fk[i] = h[i] ^ h[31 - i]         # i = 0..15
3. runs the bootloader's key-factor generator (U-Boot routine 0x120231c0)
   under Unicorn for indices 0, 1, 2 to obtain the 16-byte factors;
4. prints the three 32-byte slot keys  fk || factor(n).

Usage:
    python3 derive_keys.py dhboot.bin.img
Prints FKEY=... and SLOTS=k0:k1:k2 (export them for decrypt_firmware.py).

Requires: unicorn
"""
import hashlib
import struct
import sys

LOAD = 0x12000000
STACK = 0x13000000
STACKSZ = 0x100000
SENT = 0x14F00000
SLOT = 0x12038c78          # key slot table (3 x 32 bytes in U-Boot data)
KEYGEN = 0x120231c0        # key-factor generator: r0=slot, r1=0x20, r2=index
SEED = 0x2b3cc             # offset in the U-Boot payload
CPUNAME = b"xs7320"


def carve_uboot(dhboot: bytes) -> bytes:
    if dhboot[0x40:0x44] != b"\x56\x19\x05\x27":
        raise ValueError("no uImage header at 0x40")
    size = struct.unpack(">I", dhboot[0x4c:0x50])[0]
    return dhboot[0x80:0x80 + size]


def firmware_key(payload: bytes) -> bytes:
    seed = bytearray(payload[SEED:SEED + 0x100])
    seed[0:6] = CPUNAME
    h = hashlib.sha256(bytes(seed)).digest()
    return bytes(h[i] ^ h[31 - i] for i in range(16))


def key_factor(payload: bytes, idx: int) -> bytes:
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR)

    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(LOAD, 0x40000)
    mu.mem_write(LOAD, payload)
    mu.mem_map(STACK, STACKSZ)
    mu.mem_map(SENT, 0x1000)
    mu.reg_write(UC_ARM_REG_SP, STACK + STACKSZ - 0x1000)
    mu.reg_write(UC_ARM_REG_LR, SENT)
    mu.reg_write(UC_ARM_REG_R0, SLOT)
    mu.reg_write(UC_ARM_REG_R1, 0x20)
    mu.reg_write(UC_ARM_REG_R2, idx)
    mu.emu_start(KEYGEN, SENT, count=20000000)
    return bytes(mu.mem_read(SLOT, 32))[16:]


def main():
    payload = carve_uboot(open(sys.argv[1], "rb").read())
    fk = firmware_key(payload)
    factors = [key_factor(payload, i) for i in (0, 1, 2)]
    slots = [fk + f for f in factors]
    print("FKEY=%s" % fk.hex())
    print("SLOTS=%s" % ":".join(s.hex() for s in slots))
    print("# slot 0 = kernel, slot 1 = filesystems, slot 2 = unused in this image",
          file=sys.stderr)


if __name__ == "__main__":
    main()
