# Amcrest IP8M-2779EW-AI (Dahua IPC-HX3XXX "Taurus") firmware analysis

Static analysis of `Amcrest_IPC-HX3XXX-Taurus_Eng_NP_Stream3_V3.000.00AC008.0.R.250225.bin`
(V3.000.00AC008.0.R, released 2025-02-25, 101,519,361 bytes).

MD5    `0bf9be0a719223528d6b81196a8e984c`
SHA256 `8d7bb638a7fe9eb97fcef0f087a7e9b20cf8b239c8132524ee891030bd2954ae`

Only analysis notes and scripts are published here. The vendor firmware
image and the extracted partition images are **not** included.

## Container

The .bin is a ZIP with `DH` in place of `PK` in the local header magic
(`44 48 03 04`). The central directory is a normal ZIP central directory.
Python's `zipfile` refuses it; walking the local headers and raw-inflating
each entry works (all zlib CRCs verify).

14 entries:

| Entry | Size | Notes |
|---|---|---|
| `dhboot.bin.img`, `dhboot-min.bin.img` | 222 KB / 295 KB | U-Boot, **not encrypted** |
| `kernel.img`, `kernel-aol.img` | 4.2 MB | uImage header says gzip; payload is ciphertext |
| `firmware-x.squashfs.img` | 32 MB | main rootfs, encrypted (entropy 8.0) |
| `romfs-x.squashfs.img`, `romfs-x-aol.squashfs.img` | 25 / 26 MB | second rootfs + A/B copy, encrypted |
| `web-x.squashfs.img` | 7.8 MB | web UI, encrypted |
| `pd-x.squashfs.img` | 1.4 MB | "pd" partition, encrypted |
| `dhdtb.bin.img`, `dhdtb-bak.bin.img` | 77 KB | device tree, plaintext |
| `check.img` | 5.9 KB | plaintext JSON: 61 hwid strings |
| `Install` | 560 B | plaintext JSON: `"Devices": [["IPC-HX3XXX","1.00"]], "Vendor": "Amcrest"` |
| `sign.img` | 256 B | RSA-2048 signature |

## Encryption scheme (recovered from dhboot)

`dhboot.bin.img` is two nested uImages; the U-Boot payload starts at file
offset 0x80 with load address `0x12000000`.

| Address | Role |
|---|---|
| `0x1201ed5c` | `firmware_get_key`: SHA-256 over the 0x100-byte seed at `0x1202b3cc` with its first 6 bytes replaced by the CPU name `xs7320` (at `0x120330b0`); folded to 16 bytes `k[i] = h[i] ^ h[31-i]` |
| `0x12022ee4` | installs the key into the 32-byte slot at `0x12038c78` |
| `0x120231c0` | key-factor generator, 3 indices → 16-byte factors |
| `0x12022f44` | crypt driver: flags byte, per-0x200-byte chunk, IV = 4-byte LE counter + 12 zero bytes |
| `0x120242a4` | key expansion (AES-256) |
| `0x1202389c`, `0x12024500`, `0x12024670` | block / CBC passes |
| `0x1202f26c`, `0x1202fe6c` | AES T-tables |
| `0x1203026c` | AES inverse S-box |

Verified:

- firmware key = `e02fadf0f3585dcc48dc794861c78d05` (Python reproduces it
  byte-for-byte from `SHA256(seed-with-xs7320)` folded as above)
- slot 0 = 32-byte key `e02fadf0...c78d05 | e676ecf9...9da0eeb` (r1=0x100
  at the expansion call → AES-256)
- flags byte: low nibble = key slot index (0/1/2), high nibble = direction

Not yet solved: the image is not a flat encrypted blob. The top-level
walker at `0x1201ef7c` steps through records, checks uImage magic at each
offset and calls a predicate (`0x1201f370`) to decide whether a region is
encrypted, and a length helper (`0x1201f3a8`) to skip. Parts of the
"encrypted" file are left in the clear (consistent with the partial
decryption described in the DEF CON 33 talk by Alexandru Lazar, *"Never
enough about cameras: the firmware encryption keys hidden under the rug"*).

## Status

- [x] container format
- [x] cipher + key schedule, verified in emulation and reproduced in Python
- [ ] record walker / per-partition slot selection → filesystem
- [ ] `unsquashfs` the decrypted rootfs and check for endpoints, cron, keys

## Scripts

`scripts/decrypt_via_uboot.py` — Unicorn harness that loads the carved
U-Boot payload at 0x12000000 and calls `0x1201eeb4` on a buffer, letting
the vendor's own code do the key setup and decryption.

Requires: `python3-unicorn`, `python3-capstone`, `radare2`.

## Sources

- dhboot strings and disassembly (radare2)
- DEF CON 33 IoT Village: "The firmware encryption keys hidden under the rug"
- https://dahua.randomcpu.com/firmware/amcrest-ipc-hx3xxx-taurus-eng-np-stream3-v3.000.00ac008.0.r.250225.bin/
