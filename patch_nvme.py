#!/usr/bin/env python3
"""Add Win-Raid's NvmExpressDxe_5 to a discovered C600-family DXE volume.

    python patch_nvme.py bin/X9DRGQF8.rebar-dual4t.bin --fetch-driver -o nvme.bin

The pinned FFS is the community BIOS-insertion build, NOT Clover itself.
Only erased space after the last DXE file is consumed. Existing files, pad
files, FV headers, PEI, descriptor and ME remain at their original addresses.
This is an experimental image, not a claim of successful hardware boot.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import sys
from urllib.request import urlopen
import uuid

from patch_aperture import find_fvs, walk_fv, ffs_checksums
from patch_mmioh import mmioh_windows
from firmware_family import scan, locate, mrc_profile, pe32, ROOT_GUID

HERE = Path(__file__).resolve().parent
DRIVER = HERE / "drivers" / "NvmExpressDxe_5.ffs"
GUID = uuid.UUID("5BE3BDF4-53CF-46A3-A6A9-73C34A6E5EE3")
SHA256 = "33454439907bc0cd2e9a57fe716c41a3e492481ead63279d95f44fffc2a8bc8e"
URL = ("https://raw.githubusercontent.com/tyami94/x10drh-rebar-nvme/"
       "67d3b6cbe6e3f456b1bcc4baf004c50aaed737d4/NvmExpressDxe_5.ffs")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_driver(raw):
    """Accept only the exact, reviewed community FFS; never repair unknown input."""
    require(hashlib.sha256(raw).hexdigest() == SHA256,
            "driver SHA-256 differs from the reviewed Win-Raid NvmExpressDxe_5")
    require(len(raw) == 17984 and raw[:16] == GUID.bytes_le,
            "unexpected NVMe FFS GUID/length")
    require(int.from_bytes(raw[0x14:0x17], "little") == len(raw), "bad FFS size")
    require(raw[0x12:0x14] == b"\x07\x40" and raw[0x17] == 0xF8,
            "expected a checksummed DXE driver with erase-polarity-1 state")
    require(all(ffs_checksums(raw, 0, len(raw))), "NVMe FFS checksums do not close")
    # The reviewed module has PE32 + UI, and no explicit DEPEx section.
    # UEFI defines the implicit dependency on the architectural protocols;
    # do not invent a TRUE dependency or alter the community FFS.
    require(raw[24:28] == bytes.fromhex("04460010"), "unexpected PE32 section")
    pe = raw[28:0x461C]
    ph = struct.unpack_from("<I", pe, 0x3C)[0]
    require(pe[:2] == b"MZ" and pe[ph:ph + 4] == b"PE\0\0", "bad PE signature")
    require(struct.unpack_from("<H", pe, ph + 4)[0] == 0x8664,
            "driver must target x86-64")
    require(struct.unpack_from("<H", pe, ph + 24)[0] == 0x20B,
            "driver must be PE32+")
    require(struct.unpack_from("<H", pe, ph + 24 + 68)[0] == 11,
            "driver must be EFI boot-service driver (subsystem 11)")
    require(raw[0x461C:0x4620] == bytes.fromhex("24000015")
            and raw[0x4620:].decode("utf-16-le") == "NvmExpressDxe_5\0",
            "unexpected UI section")


def inventory(image, added=False, sockets=2):
    """Discover and strictly validate the image; no fixed addresses/counts."""
    volumes = scan(image)
    profile = mrc_profile(image, volumes)
    _, root = locate(volumes, ROOT_GUID)
    require(root.ftype == 7, "PciRootBridge is not a DXE driver")
    if profile.patched:
        mmioh_windows(profile.size_gib, sockets, profile.base_u4g)
    if added:
        locate(volumes, GUID)
    return [[(f.offset, f.guid, f.size) for f in v.files] for v in volumes]


def insert(image, driver, sockets=2, if_missing=False):
    volumes = scan(image)
    present = [(v,f) for v in volumes for f in v.files if f.guid == GUID]
    if present:
        require(len(present) == 1 and if_missing, "NVMe driver already present; refusing duplicate insertion")
        _, existing = present[0]
        pe, _ = pe32(existing.raw)
        ph = struct.unpack_from('<I', pe, 0x3C)[0]
        require(existing.ftype == 7 and pe[ph:ph+4] == b'PE\0\0'
                and struct.unpack_from('<H',pe,ph+4)[0] == 0x8664,
                'existing NVMe GUID is not an x86-64 DXE driver')
        inventory(image, sockets=sockets)
        return bytes(image), None, 0
    validate_driver(driver)
    before = inventory(image, sockets=sockets)
    target, _ = locate(volumes, ROOT_GUID)
    start = target.free_start
    footprint = (len(driver) + 7) & ~7
    fv_end = target.end
    require(start + footprint <= fv_end, "insufficient erased tail space in the discovered DXE volume")
    require(not image[start:start + footprint].strip(b"\xff"),
            "insertion region is not entirely erased")
    out = image[:start] + driver + b"\xff" * (footprint - len(driver)) + image[start + footprint:]
    after = inventory(out, added=True, sockets=sockets)
    require(len(out) == len(image) and out[:start] == image[:start]
            and out[start + footprint:] == image[start + footprint:],
            "changes escaped the insertion range")
    for old, new in zip(before, after):
        require(old == [entry for entry in new if entry[1] != GUID],
                "an existing FFS file moved or its GUID/size changed")
        for offset, _, length in old:
            require(out[offset:offset + length] == image[offset:offset + length],
                    "an existing FFS file changed")
    require(out[start:start + len(driver)] == driver, "inserted FFS differs")
    return out, start, fv_end - start - footprint


def fetch_driver(path):
    require(not path.exists(), f"refusing to overwrite {path}")
    with urlopen(URL, timeout=30) as response:
        raw = response.read(17985)  # reject oversized replies as well as truncation
    validate_driver(raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    print(f"downloaded {path}\n  sha256 {SHA256}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", type=Path, help="compatible raw C600-family SPI or BIOS-region image")
    ap.add_argument("-o", "--out", type=Path, required=True, help="NEW output file; never overwritten")
    ap.add_argument("--driver", type=Path, default=DRIVER, help="reviewed NvmExpressDxe_5.ffs")
    ap.add_argument("--fetch-driver", action="store_true",
                    help="if missing, download the pinned, hash-checked driver (see docs/NVME.md)")
    ap.add_argument("--if-missing", action="store_true",
                    help="preserve an already-present valid NVMe driver instead of duplicating it")
    ap.add_argument("--sockets", type=int, choices=(1, 2, 3, 4), default=2,
                    help="maximum installed CPUs; reject overflowing MMIOH windows (default 2)")
    args = ap.parse_args()
    try:
        require(args.image.resolve() != args.out.resolve(), "never overwrite the input image")
        require(not args.out.exists(), f"refusing to overwrite {args.out}")
        if not args.driver.exists() and args.fetch_driver:
            fetch_driver(args.driver)
        require(args.driver.is_file(), "driver missing: use --fetch-driver or --driver FILE")
        image, driver = args.image.read_bytes(), args.driver.read_bytes()
        out, offset, free = insert(image, driver, sockets=args.sockets, if_missing=args.if_missing)
        # Exclusive creation prevents overwriting either stock or previous builds.
        with args.out.open("xb") as stream:
            stream.write(out)
        require(args.out.read_bytes() == out, "output read-back mismatch")
        print(f"input  {args.image}\n  sha256 {hashlib.sha256(image).hexdigest()}")
        print(f"output {args.out}\n  sha256 {hashlib.sha256(out).hexdigest()}")
        if offset is None:
            print('Existing NVMe driver preserved; no duplicate inserted')
        else:
            print(f"NvmExpressDxe_5: {len(driver):,} bytes at {offset:#x}; {free:,} erased tail bytes left")
        volumes = scan(out)
        print('FFS counts: ' + ' / '.join(str(len(v.files)) for v in volumes)
              + '; all header/data checksums close')
        print('Every pre-existing FFS file and offset unchanged; no volume headers, PEI, descriptor or ME edited')
        print("STRUCTURALLY VERIFIED: native NVMe boot still requires a direct, USB-free boot test")
        return 0
    except (ValueError, OSError) as exc:
        print(f"ABORT: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
