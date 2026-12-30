# Amcrest IP8M-2779EW-AI (Dahua IPC-HX3XXX "Taurus") firmware analysis

Static analysis of `Amcrest_IPC-HX3XXX-Taurus_Eng_NP_Stream3_V3.000.00AC008.0.R.250225.bin`
(V3.000.00AC008.0.R, released 2025-02-25, 101,519,361 bytes).

MD5    `0bf9be0a719223528d6b81196a8e984c`
SHA256 `8d7bb638a7fe9eb97fcef0f087a7e9b20cf8b239c8132524ee891030bd2954ae`

Only analysis notes and scripts are published here. The vendor firmware
image and the extracted partition images are **not** included.

## Container

The .bin is a ZIP with `DH` in place of `PK` in the first local header magic
(`44 48 03 04`). The remaining local headers and the central directory are
normal ZIP. Python's `zipfile` refuses it; walking the local headers and
raw-inflating each entry works (all zlib CRCs verify).

14 entries:

| Entry | Size | Notes |
|---|---|---|
| `dhboot.bin.img`, `dhboot-min.bin.img` | 222 KB / 295 KB | U-Boot, **not encrypted** |
| `kernel.img`, `kernel-aol.img` | 4.2 MB | plaintext outer uImage header; payload encrypted |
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
offset 0x80 with load address `0x12000000` and is **not** encrypted, so it
provides the key material.

| Address | Role |
|---|---|
| `0x1201ed5c` | `firmware_get_key`: SHA-256 over the 0x100-byte seed at `0x1202b3cc` with its first 6 bytes replaced by the CPU name `xs7320` (at `0x120330b0`); folded to 16 bytes `k[i] = h[i] ^ h[31-i]` |
| `0x12022ee4` | installs the key into the 32-byte slot at `0x12038c78` |
| `0x120231c0` | key-factor generator: slot, 0x20, index 0/1/2 → 16-byte factor |
| `0x12022f44` | crypt driver: flags byte, per-0x200-byte chunk, IV = 4-byte LE counter + 12 zero bytes |
| `0x120242a4` | key expansion (AES-256) |
| `0x1202389c`, `0x12024500`, `0x12024670` | block / CBC passes |
| `0x1202f26c`, `0x1202fe6c` | AES T-tables |
| `0x1203026c` | AES inverse S-box |

Verified:

- **firmware key** = `fold16(SHA-256(seed[0x100] with bytes 0..5 = "xs7320"))`,
  16 bytes (scripted in `derive_keys.py`; the value is not printed here)
- **slot key** = firmware key ‖ key factor(n), 32 bytes → AES-256
- **slot 0 → kernel images; slot 1 → all filesystems** (slot 2 unused)
- **filesystem images**: 64-byte plaintext header, then *every* 0x200-byte
  block encrypted; IV counter runs 0, 1, 2, … across blocks
- **kernel images**: 64-byte plaintext outer uImage header, then per 0x400-byte
  group the first 0x200 block is encrypted (counter = group index) and the
  second 0x200 block is left in the clear; the decrypted payload is itself a
  uImage (header + XZ-compressed kernel)
- the image is **not** a flat encrypted blob: the top-level walker at
  `0x1201ef7c` steps through records, checks uImage magic and calls
  `0x1201f370`/`0x1201f3a8` to decide what is encrypted — consistent with the
  partial-encryption / skipped-block behaviour described in the DEF CON 33
  talk by Alexandru Lazar, *"Never enough about cameras: the firmware
  encryption keys hidden under the rug"*

After decryption the uImage header and data CRCs (kernel) and the squashfs
superblock + XZ blocks (filesystems) all validate; the filesystems extract
cleanly with `unsquashfs`:

| Image | Inodes | Files extracted |
|---|---|---|
| `romfs-x` | 660 | 401 |
| `web-x` | 826 | 801 |
| `firmware-x` | 76 | 48 |
| `pd-x` | 18 | 15 |
| `romfs-x-aol` | 677 | 416 |

## Status

- [x] container format
- [x] cipher + key schedule, verified in emulation and reproduced in Python
- [x] kernel + filesystem decryption (all seven images validate)
- [x] `unsquashfs` the decrypted filesystems
- [ ] deep dive of `sonia` (cloud protocol, P2P registration, p2p library)

## Scripts

- `scripts/derive_keys.py <dhboot.bin.img>` — carves the U-Boot payload,
  computes the firmware key in Python, runs the bootloader's key-factor
  generator (0x120231c0) under Unicorn for indices 0/1/2, prints
  `FKEY=...` and `SLOTS=k0:k1:k2`.
- `scripts/decrypt_firmware.py <firmware.bin> <outdir>` — walks the DH-magic
  ZIP, decrypts all kernels (slot 0) and filesystems (slot 1), validates
  CRC/squashfs magic. Reads `FKEY` and `SLOTS` from the environment so the
  key values are not in the repo.
- `scripts/decrypt_via_uboot.py` — Unicorn harness that calls the vendor's
  own `0x1201eeb4` on a buffer (used to reverse the scheme; not needed for
  normal use).

Typical run:

```
python3 derive_keys.py dhboot.bin.img > /tmp/keys.sh
. /tmp/keys.sh
python3 decrypt_firmware.py AC008.bin out/          # out/*.dec
unsquashfs -d fs out/romfs-x.squashfs.img.dec
```

Requires: `python3-unicorn`, `cryptography`, `unsquashfs`.

## Sources

- dhboot strings and disassembly (radare2)
- DEF CON 33 IoT Village: "The firmware encryption keys hidden under the rug"
- https://dahua.randomcpu.com/firmware/amcrest-ipc-hx3xxx-taurus-eng-np-stream3-v3.000.00ac008.0.r.250225.bin/
