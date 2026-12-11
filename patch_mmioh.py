#!/usr/bin/env python3
"""Patch compatible C600 Sandy/Ivy Bridge-EP MRC images by structure/signature.

    python patch_mmioh.py input.rom -o output.rom

Default: 4 TiB PER CPU, two-CPU budget. The original allocator repeats the full
size for each active CPU. Every declared CPU window must fit physical space.
No board filename, volume address, file count or patch offset is assumed.
Known MRC arithmetic helpers and allocation recurrence must match; otherwise
nothing is written. Raw SPI and extracted BIOS-region images are accepted.

Working on X9DRG-QF, 2x E5-2620 v2, Above 4G ON, MI210 in Linux.
Other structurally compatible BIOS builds still need their own hardware test.
"""
import argparse
import os
import re
import sys

from firmware_family import MRC_GUID, checksums, fix_ffs, mrc_profile, scan

GUID = str(MRC_GUID).upper()
PHYS = 46
BASE = 0x3800  # compatibility default for callers; CLI reads actual image base
DEFAULT_SIZE = 0x1000


def mmioh_windows(size_gib, sockets=2, base_u4g=BASE):
    """Inclusive windows from the image-derived per-CPU allocation recurrence."""
    if sockets not in (1, 2, 3, 4):
        raise ValueError('socket count must be between 1 and 4')
    if size_gib <= 0 or size_gib & (size_gib-1):
        raise ValueError(f'size {size_gib:#x} is not a positive power of two')
    if size_gib > 0xFFFF:
        raise ValueError(f'size {size_gib:#x} exceeds the 16-bit field')
    if not 0 < base_u4g <= 0xFFFF:
        raise ValueError('invalid MMIOH base')
    base, size = base_u4g << 32, size_gib << 30
    if base + sockets*size > 1 << PHYS:
        maximum = max(0, ((1 << PHYS)-base)//sockets >> 30)
        raise ValueError(f'{sockets} CPU windows exceed 2^{PHYS}; maximum per CPU is {maximum:#x} GiB')
    return [(base+i*size, base+(i+1)*size-1) for i in range(sockets)]


def stem(path):
    return re.sub(r'\.(bin|rom|cap|img|fd)$', '', os.path.basename(path), flags=re.I)


def patch(image, size_gib=DEFAULT_SIZE, sockets=2, retune=False):
    vs = scan(image)
    profile = mrc_profile(image, vs)
    windows = mmioh_windows(size_gib, sockets, profile.base_u4g)
    if profile.patched and not retune:
        raise ValueError('MMIOH already patched; use --retune to resize it explicitly')
    if profile.patched and (not 0 < profile.size_gib <= 0xFFFF or
                            profile.size_gib & (profile.size_gib-1)):
        raise ValueError('existing immediate is not a valid MMIOH size')
    off = profile.image_site
    out = bytearray(image)
    out[off:off+7] = b'\xba'+size_gib.to_bytes(4,'little')+b'\x66\x90'
    f = profile.file
    out[f.offset:f.offset+f.size] = fix_ffs(out[f.offset:f.offset+f.size])
    final = bytes(out)
    after = mrc_profile(final, scan(final))
    if after.size_gib != size_gib:
        raise ValueError('rebuilt MRC does not contain the requested size')
    allowed = set(range(off, off+7)) | {f.offset+17}
    if any(a != b and i not in allowed for i,(a,b) in enumerate(zip(image,final))):
        raise ValueError('changes escaped the size instruction and file-data checksum')
    if not all(checksums(final[f.offset:f.offset+f.size])):
        raise ValueError('output MRC checksums invalid')
    return final, profile, windows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('image', help='raw C600-family SPI or BIOS-region image')
    ap.add_argument('-o','--out')
    ap.add_argument('--size', type=lambda s:int(s,0), default=DEFAULT_SIZE,
                    help='MMIOH size PER CPU in GiB (default 0x1000 = 4 TiB)')
    ap.add_argument('--sockets', type=int, choices=(1,2,3,4), default=2,
                    help='maximum installed CPUs; default 2, all windows checked')
    ap.add_argument('--retune', action='store_true', help='resize an existing valid immediate patch')
    a = ap.parse_args()
    dst = a.out or stem(a.image)+f'.mmioh-{a.size:#x}.bin'
    try:
        if os.path.realpath(dst) == os.path.realpath(a.image) or (
                os.path.exists(dst) and os.path.samefile(dst,a.image)):
            raise ValueError('refusing to overwrite the input image')
        if os.path.exists(dst):
            raise ValueError(f'refusing to overwrite existing output {dst}')
        with open(a.image,'rb') as stream:
            image = stream.read()
        out, profile, windows = patch(image,a.size,a.sockets,a.retune)
        with open(dst,'xb') as stream:
            stream.write(out)
        print(f'MRC {profile.file.guid} @ {profile.file.offset:#x}; discovered size site {profile.image_site:#x}')
        print(f'MMIOH base {profile.base_u4g << 32:#014x}; size {a.size:#x} GiB PER CPU')
        for cpu,(lo,hi) in enumerate(windows,1):
            print(f'CPU{cpu} MMIOH window {lo:#014x} .. {hi:#014x}')
        diff = [i for i,(x,y) in enumerate(zip(image,out)) if x != y]
        print(f'{len(diff)} bytes changed: '+', '.join(hex(x) for x in diff))
        print(f'wrote {dst}; image length/volume geometry unchanged; all FFS checksums close')
        print('Structural verification is not a hardware boot test for an untested board.')
        return 0
    except (ValueError,OSError,ImportError) as exc:
        print(f'ABORT: {exc}',file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
