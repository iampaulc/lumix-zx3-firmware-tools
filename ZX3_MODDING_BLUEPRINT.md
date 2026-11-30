# Panasonic Lumix DMC-ZX3 / DMC-ZR3 - Reverse Engineering & Modding Blueprint

## 1. Hardware & Encryption Summary

- **Camera**: Panasonic Lumix DMC-ZX3 / DMC-ZR3
- **SoC / CPU**: Venus Engine HD II (MN103S / AM33) (`mn10300:LE:32:default`)
- **RTOS**: uITRON
- **Firmware**: `ZX3__V11.bin` (v1.10, `10825216` bytes / `0xa52e00`)
- **UPD Mode 2 Integrity**:
  - MD5 (`@0x040..0x04F`): `346df0c0f551f0a85ff451066c63c3bf` (100% verified)
  - Bit-for-bit roundtrip SHA-256: `3f3d4b2a9b84f0144a6615251c0956ca978a905540b2912c0473ccff16469546`
- **SDRAM Load Address (VMA)**: `0x77880000`
- **Ghidra 12.2 C Decompilation**: **12 462 functions** (**99.81% clean**, 532 343 lines, 12.90 MB) in `decompiled/zx3_program_all.c`

---

## 2. Partition Table (15 Partitions)

| # | Name | File Offset | Size | Flash Address |
| :--- | :--- | :--- | :--- | :--- |
| `00` | `boot` | `0x600` | `0x4000` (16 KB) | `0x00000000` |
| `01` | `program` | `0x4600` | `0x4d8000` (4960 KB) | `0x00010000` |
| `02` | `storage` | `0x4dc600` | `0x0` (0 KB) | `0x00600000` |
| `03` | `eep_ow_a` | `0x4dc600` | `0x2000` (8 KB) | `0x00600000` |
| `04` | `eep_ow_b` | `0x4de600` | `0x2000` (8 KB) | `0x00604000` |
| `05` | `eep_adj` | `0x4e0600` | `0x3000` (12 KB) | `0x00608000` |
| `06` | `eep_fix` | `0x4e3600` | `0x5000` (20 KB) | `0x0060b000` |
| `07` | `history` | `0x4e8600` | `0x10000` (64 KB) | `0x00610000` |
| `08` | `opedata` | `0x4f8600` | `0x28000` (160 KB) | `0x00620000` |
| `09` | `osdover` | `0x520600` | `0x240000` (2304 KB) | `0x00648000` |
| `10` | `osddata` | `0x760600` | `0x280000` (2560 KB) | `0x00888000` |
| `11` | `ninsho_fc1` | `0x9e0600` | `0x4000` (16 KB) | `0x01234000` |
| `12` | `ninsho_fc2` | `0x9e4600` | `0x1c000` (112 KB) | `0x01238000` |
| `13` | `frame_pack` | `0xa00600` | `0x50000` (320 KB) | `0x01254000` |
| `14` | `avchd_info` | `0xa50600` | `0x2800` (10 KB) | `0x012a4000` |

---

## 3. Automated Firmware X-Ray (`lumix_fw_tool.mjs scan`)

```text
=== LUMIX FIRMWARE X-RAY: ZX3 v1.10 ===
Partitions: 15
Program VMA (detected): 0x77880000
Free Code Cave (0xFF) : 0x4c7488..0x4d7fff (66.9 KB)
  DMC-          -> 0xff10:"DMC-ZX3", 0x35753c:"DMC-GF1"
  .upd          -> 0x3913af:"A:\\ZX3e.upd", 0x3913ba:"A:\\ZX3.upd"
  .AHX          -> 0x3913c3:"\\ZX3.AHX", 0x3913cd:"\\ZX3E.AHX"
  FIRMWARE.BIN  -> 0x3679e1:"B:\\FIRMWARE.BIN", 0x3679f1:"A:\\FIRMWARE.BIN"
  ROMDATA.BIN   -> 0x3679c3:"wB:\\ROMDATA.BIN", 0x3679d2:"A:\\ROMDATA.BIN"
  SETUP.ADJ     -> 0x33ba1f:"wB:\\SETUP.ADJ", 0x33ba2d:"A:\\SETUP.ADJ"
  .RW2          -> 0x36c27e:".RW2", 0x3914d0:".RW2"
  .RAW          -> 0x36c284:".RAW", 0x3914ca:".RAW"
  AVCHD         -> 0x329720:"wAVCHD_ROOT", 0x329e05:"w\\PRIVATE\\AVCHD", 0x329e0c:"\\AVCHD"
OSD Magic / Battery   : 0x12345678 / lockout @ 0xf1b02
```
