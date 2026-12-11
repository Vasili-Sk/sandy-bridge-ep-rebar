# NVMe UEFI boot driver

`patch_bios.py` includes NVMe insertion **by default**, together with MMIOH,
ECAM and the POST logo. No separate opt-in or interactive prompt is required.

**NVMe boot works on the reference X9DRG-QF.** Other boards
still require their own hardware validation.

This adds a pre-OS UEFI storage driver. It does not add legacy INT 13h boot,
a setup menu, PCIe bifurcation or OS NVMe drivers. Boot an EFI loader from an EFI
system partition; reinstalling an existing OS is not inherently required.

## Driver and provenance

The [Win-Raid AMI UEFI guide](https://winraid.level1techs.com/t/howto-get-full-nvme-support-for-all-systems-with-an-ami-uefi-bios/30901)
recommends `NvmExpressDxe_5.ffs` and preserving existing pad files. A
[same-generation X9DRi-LN4F+ report](https://winraid.level1techs.com/t/request-nvme-support-for-supermicro-x9dri-ln4f/35718)
describes successful testing, but is not a test of this project's image.

The guide's [original archive](https://mega.nz/file/FoInlQTR#tQrRIjjA7aNCdU9SduDfUaYfzsOhMQlJrwNKf6QRJ-o)
was extracted locally and its FFS checked byte-identical to the
[pinned mirror](https://raw.githubusercontent.com/tyami94/x10drh-rebar-nvme/67d3b6cbe6e3f456b1bcc4baf004c50aaed737d4/NvmExpressDxe_5.ffs).
Only the driver is used from that different-board project, never its ROM or
ReBAR patch. The binary is downloaded, not committed here.

| Field | Value |
|---|---|
| File | `NvmExpressDxe_5.ffs`, 17,984 bytes |
| FFS SHA-256 | `33454439907bc0cd2e9a57fe716c41a3e492481ead63279d95f44fffc2a8bc8e` |
| Original archive SHA-256 | `15aae93e5fe2f134c6b644b9509f3a059abbc0705902610f226aec21cee8d3ff` |
| GUID | `5BE3BDF4-53CF-46A3-A6A9-73C34A6E5EE3` |
| Type / attributes / state | DXE `0x07` / `0x40` / `0xF8` |
| Sections | PE32 + UI; no explicit DEPEx |
| Executable | x86-64 PE32+, EFI boot-service driver, subsystem 11 |

The hash pins the reviewed artifact, not a vendor signature or a guarantee of
bug-free code. The FFS is inserted unchanged, including checksums. Do not add a
homemade dependency section or repackage it.

## Build

```bash
# Complete firmware build; downloads the reviewed driver only if missing:
python patch_bios.py input.rom -o patched.rom
python verify_image.py input.rom patched.rom

# Offline complete build:
python patch_bios.py input.rom --nvme-driver NvmExpressDxe_5.ffs -o patched.rom

# NVMe-only addition to a working image:
python patch_nvme.py working.rom --fetch-driver -o with-nvme.rom
python verify_image.py --nvme-only working.rom with-nvme.rom
```

The standalone command accesses the network only with `--fetch-driver` and only
when the selected driver file is missing. `--driver FILE` selects a local copy.
Inputs are read-only; existing outputs and input aliases are refused.

Standalone insertion refuses a duplicate recognized GUID. The main build uses
`--if-missing` to preserve an already-present valid driver with that GUID.
Do not assume an unrelated OEM NVMe driver is interchangeable merely because
its name resembles this driver.

## Placement and checks

The script discovers the DXE volume containing `PciRootBridge`, validates the
complete FFS walk and appends into its **actually erased tail**. It does not
move existing files, shrink pad files or trust MMTool's aggregate free-space
number. Dirty tails, malformed files, bad checksums and insufficient room are
refusals. The preceding logo/root-bridge stages of a complete build can repack
the volume; the NVMe insertion stage itself does not.

For reference `X9DRGQF8.921`, inserting the driver alone starts at `0xD010B8`.
Raw FFS counts change from **1 / 142 / 28** to **1 / 143 / 28**; MMTool reports
**1 / 140 / 26** to **1 / 141 / 26** and extracts the new module byte-for-byte.
These are reference measurements, not fixed offsets or required family counts.

`--nvme-only` proves that only the appended footprint changed. The normal
baseline/final comparison also verifies the ReBAR sites and original modules.
The new driver must match its pinned hash, and every FFS checksum must close.
Structural/tool validation alone is not a hardware boot test.

Tests run without network or hardware access:

```bash
python -m unittest discover -s tests -v
```

Firmware-dependent tests need local vendor images and the driver; they skip if
absent. `X9_STOCK`, `NVME_FFS` and `X9_OTHER_BIOS` override fixture paths.

Before flashing, read [FLASHING.md](FLASHING.md), keep a known-good dump and
have a SPI programmer recovery path. Boot the NVMe disk's EFI loader directly.
A missing boot entry may require adding its path; a new NVMe setup menu is not
expected.
