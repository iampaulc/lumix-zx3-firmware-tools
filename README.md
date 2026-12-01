# Panasonic Lumix DMC-ZX3 / DMC-ZR3 - Full Firmware Reverse Engineering, Decompilation & Modding Toolkit

Complete reverse engineering, decryption, re-signing, and full **Ghidra MN103S C decompilation (12 462 functions / 532 343 lines of C)** for the **Panasonic Lumix DMC-ZX3 / DMC-ZR3** (Venus Engine HD II (MN103S / AM33), uITRON RTOS), powered by our universal **[open-camera-firmware](https://github.com/iampaulc/open-camera-firmware)** (`lumix_fw_tool.mjs`).

## Highlights

- **UPD Mode 2 Encryption Verified Bit-for-Bit**:
  - Stream cipher: **MT19937** + plaintext bit-parity index skip (same master key across 18 verified Lumix models).
  - MD5 verified (`@0x040`): `346df0c0f551f0a85ff451066c63c3bf`.
  - Roundtrip verified: `SHA-256 = 3f3d4b2a9b84f0144a6615251c0956ca978a905540b2912c0473ccff16469546`.
- **Full C Decompilation Included (`decompiled/zx3_program_all.c`)**:
  - `01_program.bin` mapped at exact SDRAM execution base **`0x77880000`** (`mn10300:LE:32:default`).
  - **12 462 functions** decompiled (**99.81% clean**, **532 343 lines of C**, ~12.90 MB) + searchable index (`decompiled/functions_index.txt`).
- **All 15 Partitions Extracted (`decrypted_partitions/`)**.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `lumix_fw_tool.mjs` | Universal zero-dependency CLI ([open-camera-firmware](https://github.com/iampaulc/open-camera-firmware)) |
| `decompiled/zx3_program_all.c` | Full Ghidra 12.2 C decompilation of `01_program.bin` (`@0x77880000`) |
| `decompiled/functions_index.txt` | Address, size, and name index of all discovered functions |
| `decrypted_partitions/` | All 15 extracted partitions + `partitions.json` |
| `ZX3__V11.bin` / `ZX3__V11_DECRYPTED.bin` | Official & decrypted v1.10 firmware images |
| `ZX3_MODDING_BLUEPRINT.md` | Partition table, SDRAM base, service files, RAW/AVCHD & OSD targets |
| `HANDOFF.md` | Quick-start guide to resume modding on any PC |
| `ghidra_scripts/ExportAllC.java` | Headless Ghidra 12.x C export script |

---

## Quick Usage

```bash
node lumix_fw_tool.mjs info ZX3__V11.bin
node lumix_fw_tool.mjs decrypt ZX3__V11.bin ZX3__V11_DECRYPTED.bin
node lumix_fw_tool.mjs scan ZX3__V11_DECRYPTED.bin
node lumix_fw_tool.mjs unpack ZX3__V11_DECRYPTED.bin decrypted_partitions
node lumix_fw_tool.mjs repack ZX3__V11_DECRYPTED.bin decrypted_partitions ZX3_MOD_DEC.bin
node lumix_fw_tool.mjs encrypt ZX3_MOD_DEC.bin ZX3_CUSTOM.bin --version 9.99
node lumix_fw_tool.mjs wrap-elf decrypted_partitions/01_program.bin zx3_program.elf auto
```
