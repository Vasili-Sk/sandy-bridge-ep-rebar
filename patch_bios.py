#!/usr/bin/env python3
"""Apply ALL patches to a Supermicro X9 image, without interactive prompts.

    python patch_bios.py input.rom -o patched.rom

writes a compatible C600-family image with MMIOH, ECAM, logo AND NVMe applied.
The pinned community NVMe driver is downloaded automatically if missing and
hash-checked. All stages and verification must succeed before final publication.
No optional flag or interactive answer is needed to get the complete image.

What it applies:

  1. MMIOH (64-bit) aperture 1 TiB -> 4 TiB PER CPU (two CPUs by default),
     so a 64 GiB GPU BAR lands inside
     the window the chipset decodes.  7 code bytes in the PEIM IvtQpiandMrcInit
     (FV02) + its FFS file-data checksum byte.
  2. the root-bridge 32-bit aperture published in the DSDT, 0x80000000/0x7C000000
     -> 0x90000000/0x6C000000, so the window the OS allocates PCI BARs from no
     longer contains ECAM (PCI config space).  14 code bytes in PciRootBridge
     (FV01), which is Tiano-compressed, so the module is expanded, patched,
     stored uncompressed and the volume repacked; both FFS checksums recomputed.
  3. the bundled POST logo (uncompressed, the hardware-proven storage shape).
  4. the exact Win-Raid NvmExpressDxe_5 FFS, appended to erased DXE tail space
     without moving or changing existing modules or pad files.

4 TiB-per-CPU boot works on 2x E5-2620 v2, Above 4G enabled, and
MI210 visible in Linux. NVMe boot also works. Other
compatible boards require their own hardware validation.

Everything is done by byte pattern with an occurrence-count assert; the input
image is opened read-only and never modified.  The step scripts remain usable on
their own (patch_mmioh.py, patch_aperture.py, verify_image.py) and take the
options this wrapper deliberately hides.

Requires: Python 3.10+ and `pip install -r requirements.txt`
(uefi-firmware for the Tiano codec, capstone for the verifier's disassembly).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

from patch_mmioh import mmioh_windows
from firmware_family import mrc_profile, scan

HERE = os.path.dirname(os.path.abspath(__file__))


def run(script, argv, must_succeed):
    """Run one of the step scripts in this directory, streaming its output."""
    exe = [sys.executable, os.path.join(HERE, script)]
    print("\n\x1b[1m==> %s %s\x1b[0m" % (script, " ".join(argv)) if _color()
          else "\n==> %s %s" % (script, " ".join(argv)), flush=True)
    rc = subprocess.run(exe + argv).returncode
    if must_succeed and rc != 0:
        sys.exit("%s failed (exit %d); %s was not written"
                % (script, rc, argv[argv.index("-o") + 1] if "-o" in argv else "output"))
    return rc


def _color():
    return sys.stdout.isatty() and os.name != "nt" or os.environ.get("WT_SESSION")


_FIRMWARE_EXT = re.compile(r"\.(bin|rom|cap|img|fd)$", re.I)


def stem(path):
    """Basename with a *firmware* extension removed.

    X9 images are named `X9DRGQF8.921`: the trailing `.921` is the BIOS version,
    not an extension. os.path.splitext() would drop it and name every artefact
    `X9DRGQF8.*`, losing the version from the file the user has to keep straight.
    """
    return _FIRMWARE_EXT.sub("", os.path.basename(path))


def main():
    ap = argparse.ArgumentParser(
        prog="patch_bios.py",
        description="Apply MMIOH, ECAM, POST logo and NVMe in one non-interactive build.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="example:  python patch_bios.py X9DRGQF8.921")
    ap.add_argument("image", help="the BIOS flash image (e.g. X9DRGQF8.921)")
    ap.add_argument("-o", "--out",
                    help="output image (default: <image>.rebar.bin, alongside it)")
    ap.add_argument("--logo", metavar="FILE", nargs="?", const="", default=None,
                    help="install a POST logo: a 640x480 8-bit BMP. With no value, "
                         "install the required bundled logo/logo.dat. Enabled by default.")
    ap.add_argument("--nologo", action="store_true",
                    help="explicit opt-out: leave the POST logo as shipped; NVMe is still applied")
    ap.add_argument("--logo-uncompressed", action="store_true",
                    help="store logo raw (already the default, kept for compatibility)")
    ap.add_argument("--logo-recompress", action="store_true",
                    help="opt into a compressed logo instead of the default hardware-proven raw shape")
    ap.add_argument("--nvme-driver", metavar="FILE",
                    help="local copy of the pinned NVMe FFS; default drivers/NvmExpressDxe_5.ffs. "
                         "Downloaded and hash-checked automatically if missing.")
    ap.add_argument("--recompress", action="store_true",
                    help="re-compress the patched DXE module instead of storing it "
                         "uncompressed (moves 16 bytes of the volume instead of "
                         "~45 KB). Off by default: the uncompressed shape is the one "
                         "proven on hardware.")
    ap.add_argument("--size", type=lambda s: int(s, 0), default=0x1000,
                    help="MMIOH size PER CPU in GiB (default 0x1000 = 4 TiB)")
    ap.add_argument("--sockets", type=int, choices=(1, 2, 3, 4), default=2,
                    help="maximum installed CPUs; default 2, checks every declared window")
    a = ap.parse_args()
    if a.nologo and a.logo is not None:
        ap.error("--nologo and --logo contradict each other")
    if a.logo_uncompressed and a.logo_recompress:
        ap.error("--logo-uncompressed and --logo-recompress contradict each other")

    src = os.path.abspath(a.image)
    if not os.path.isfile(src):
        sys.exit("no such file: %s" % a.image)
    if os.path.getsize(src) == 0:
        sys.exit("empty file: %s" % a.image)
    dst = os.path.abspath(a.out) if a.out else \
        os.path.join(os.path.dirname(src), stem(src) + ".rebar.bin")
    if dst == src or (os.path.exists(dst) and os.path.samefile(dst, src)):
        sys.exit("refusing to write over the input image")
    if os.path.exists(dst):
        sys.exit("refusing to overwrite existing output: %s" % dst)
    try:
        with open(src, "rb") as stream:
            original = stream.read()
        profile = mrc_profile(original, scan(original))
        mmioh_windows(a.size, a.sockets, profile.base_u4g)
    except (ValueError, OSError, ImportError) as exc:
        sys.exit("ABORT: incompatible or invalid family image: %s" % exc)

    here = os.path.dirname(os.path.abspath(__file__))
    stock_logo = os.path.join(here, "logo", "logo.dat")
    logo = None if a.nologo else (a.logo or stock_logo)
    if logo and not os.path.isfile(logo):
        sys.exit("required POST logo is missing: %s" % logo)
    driver = os.path.abspath(a.nvme_driver) if a.nvme_driver else \
        os.path.join(here, "drivers", "NvmExpressDxe_5.ffs")

    extra = ["--recompress"] if a.recompress else []
    msize = ["--size", hex(a.size), "--sockets", str(a.sockets)]

    print("input   %s  (%d bytes)" % (os.path.basename(src), os.path.getsize(src)))
    print("output  %s" % os.path.basename(dst))
    print("logo    %s" % ("left as shipped (--nologo)" if not logo
                          else os.path.basename(logo)))
    print("nvme    %s (automatic pinned download if missing)" % driver)

    with tempfile.TemporaryDirectory(prefix=".x9-build-", dir=os.path.dirname(dst)) as tmp:
        s1 = os.path.join(tmp, "1-mmioh.bin")
        run("patch_mmioh.py", [src] + msize + ["-o", s1], True)

        s2 = os.path.join(tmp, "2-aperture.bin")
        run("patch_aperture.py", [s1] + extra + ["-o", s2], True)

        s3 = os.path.join(tmp, "3-logo.bin")
        if logo:
            run("patch_logo.py", [s2, logo, "-o", s3]
                + ([] if a.logo_recompress else ["--store-uncompressed"]), True)
        else:
            shutil.copyfile(s2, s3)

        s4 = os.path.join(tmp, "4-nvme.bin")
        run("patch_nvme.py", [s3, "--driver", driver, "--fetch-driver", "--if-missing",
                              "--sockets", str(a.sockets), "-o", s4], True)

        rc = run("verify_image.py", ["--sockets", str(a.sockets), src, s4], False)
        if rc != 0:
            sys.exit("\nVERIFICATION FAILED - final output was not published")

        # Exclusive creation never overwrites an existing file. No final image
        # is published if any patch or the independent verification fails.
        with open(s4, "rb") as source, open(dst, "xb") as target:
            shutil.copyfileobj(source, target)

    print("\n%s\n  %-24s %s; hardware validation required\n%s"
          % ("=" * 66, os.path.basename(dst),
             "verified", "=" * 66))
    print("  patches: MMIOH %g TiB PER CPU (%d CPU budget), published aperture ECAM-excluded"
          % (a.size / 1024, a.sockets))
    print("  logo   : %s" % ("replaced" if logo else "unchanged (--nologo)"))
    print("  NVMe   : present (existing driver preserved or pinned NvmExpressDxe_5 inserted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
