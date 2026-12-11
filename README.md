# sandy-bridge-ep-rebar

ReBAR / large 64-bit MMIO and NVMe UEFI boot-driver insertion for compatible
**Supermicro X9, Intel C600, Sandy Bridge-EP / Ivy Bridge-EP Aptio IV** firmware.

The default build applies **all four changes in one command**:

1. **MMIOH:** 4 TiB **per CPU**, with a two-CPU address-space budget.
2. **ECAM exclusion:** keep PCI configuration space out of the published 32-bit aperture.
3. **POST logo:** install the bundled logo, stored uncompressed.
4. **NVMe:** insert the pinned Win-Raid `NvmExpressDxe_5.ffs` driver.

No proprietary build tools, interactive questions, or separate NVMe opt-in.

## Build

```bash
pip install -r requirements.txt
python patch_bios.py your-board-bios.rom -o patched.rom
```

Requires **Python 3.10+**. The NVMe driver downloads automatically if missing and
must match the pinned SHA-256. For an offline build, supply the reviewed local
copy with `--nvme-driver NvmExpressDxe_5.ffs`.

The input is read-only. All stages run in a temporary directory; the final image
is published only after verification passes. Existing output files are refused.
**Building does not flash anything.**

Options:

```bash
python patch_bios.py input.rom --logo mine.bmp -o patched.rom  # 640x480, 8-bit BMP
python patch_bios.py input.rom --nologo -o patched.rom        # explicit logo opt-out; NVMe remains
python patch_bios.py input.rom --recompress -o patched.rom    # experimental compressed root bridge
```

The root bridge and logo are stored **uncompressed by default**, matching the
reference board's hardware-tested storage form. `--logo-recompress` explicitly
selects a compressed logo. Recompressed root-bridge firmware has not been
hardware-confirmed.

## BIOS-family compatibility

The scripts discover firmware volumes, modules, file counts, MRC size sites and
MMIOH bases from the image. They do not require a motherboard filename or fixed
flash offsets. Raw SPI and supported extracted BIOS-region images are accepted;
image length is preserved.

Complete builds and verification have been tested offline on:

| BIOS | Result |
|---|---|
| X9DRG-QF 3.3, `X9DRGQF8.921` | all four changes; full SPI and extracted BIOS region |
| X9DRi-F 3.4, `X9DRi0.630` | all four changes; different volume layout and MRC instruction form |

This is **signature-based compatibility, not a promise that every X9 BIOS will
boot**. Unknown MRC/section forms, ambiguous sites, corrupt checksums and
insufficient erased space are refusals. The ECAM patch targets the compatible
C600 configuration with ECAM at `0x80000000`, length `0x10000000`, and a 32-bit
aperture ending at `0xFBFFFFFF`; do not use it with a different hardware map.
The second fixture is the vendor package `X9DRi0_630.zip`, checked against
[Supermicro's listing](https://www.supermicro.com/en/support/resources/downloadcenter/firmware/MBD-X9DRi-F/BIOS):
SHA-256 `5f944601ee121f77d4d4d76370424450208a8d1b2c4cd3e969cbd0f765ad3462`.

## MMIOH sizing

Firmware allocates the requested size to **each active CPU consecutively**.
Every declared window must satisfy:

```
base + maximum_installed_cpus * size <= 2^46
```

At the reference base of 56 TiB, the default produces:

```
CPU1  0x380000000000 .. 0x3bffffffffff   [56,60) TiB
CPU2  0x3c0000000000 .. 0x3fffffffffff   [60,64) TiB
```

`--size` is in GiB **per CPU**. `--sockets` declares the CPU budget; it does not
detect or disable hardware. The image-derived base and every declared CPU window
are checked.

## Verify

```bash
python verify_image.py original.rom patched.rom
python verify_image.py --structure-only patched.rom
python -m unittest discover -s tests -v
```

The verifier re-reads the images, strictly walks every discovered volume, checks
all FFS checksums, decompresses modules, disassembles the patch instructions and
recomputes the address arithmetic. It compares original modules and rejects
unexpected changes. File counts are derived, not fixed to one board.

Tests do not flash hardware or download fixtures. Firmware-dependent tests skip
without local vendor images and the reviewed driver; `X9_STOCK`, `NVME_FFS` and
`X9_OTHER_BIOS` override their paths.

## NVMe boot support

The unchanged community driver is appended to erased DXE tail space. The
**insertion itself** does not relocate existing modules or alter pad files;
the preceding root-bridge/logo rebuilds may repack their volume. An already
present valid driver with the recognized NVMe GUID is preserved, not duplicated.

For an NVMe-only addition to an existing working image:

```bash
python patch_nvme.py working.rom --fetch-driver -o with-nvme.rom
python verify_image.py --nvme-only working.rom with-nvme.rom
```

This adds UEFI boot support, not legacy boot, bifurcation, or OS drivers.
**NVMe boot works on the reference board.** Driver
provenance and verification: [docs/NVME.md](docs/NVME.md).

## Hardware status and flashing

On **X9DRG-QF**, the 4 TiB-per-CPU build boots with
**2x E5-2620 v2**, all installed memory detected, **Above 4G Decoding ON**, and
**MI210 visible in Linux**, and **working NVMe boot**. Other-board offline
validation is not a hardware boot test.

Read [docs/FLASHING.md](docs/FLASHING.md) before writing anything. The supplied
`flash.sh` and its measured region layout are **X9DRG-QF-specific**, not a generic
family flasher. It checks the full chip image, validates structure, takes two
matching backups and verifies the BIOS-region read-back. Do not transfer its
region addresses to another board.

Have a **SPI programmer and a known-good dump** before flashing. MRC patching
can prevent memory training and POST. Preserve descriptor/ME, never overwrite
your only stock image, and use the correct flashing procedure for your board.

## Files

| File | Purpose |
|---|---|
| `patch_bios.py` | all-patches build and final verification |
| `firmware_family.py` | read-only volume/module/MRC discovery |
| `patch_mmioh.py` | per-CPU MMIOH size patch |
| `patch_aperture.py` | published root-bridge aperture patch and repack |
| `patch_logo.py` | logo replacement/extraction |
| `patch_nvme.py` | hash-pinned NVMe driver insertion |
| `verify_image.py` | byte-derived structural and change verification |
| `flash.sh` | gated reference-board Linux flasher |
| `tools/mmtool_run.py` | optional MMTool CLI console wrapper |
| `AGENTS.md` | technical reference and firmware-editing rules |
