#!/usr/bin/env python3
"""Patcher 1/2 - the 64-bit MMIO aperture. This is what actually enables ReBAR.

Target: Supermicro X9DRG-QF (X9 / C602 "Patsburg", AMI Aptio IV), BIOS 3.3
file `X9DRGQF8.921`. Pure Python, no dependencies, no external tools: it reads
the raw 16 MiB SPI image and writes a raw 16 MiB image. 7 code bytes plus one
FFS checksum byte change; nothing moves, no section or volume is resized.

WHAT IT DOES
-----------
The C600 uncore decodes 64-bit MMIO through a base + power-of-two mask. The
aperture size comes from a variable that is **not wired to any setup question**
on X9, so firmware hard-codes it to 1 TiB. A GPU asking for a large BAR (MI210:
64 GiB; RTX 3090 at 32 GiB; any card above the aperture) is then placed one
aperture-width past the end of the decoded window and never responds.

This patch replaces the load of that variable with an immediate. The firmware
allocates that size PER CPU, consecutively from 56 TiB. Default: 4 TiB per CPU,
so two windows end at 64 TiB, inside the 46-bit physical address space.
The old 8 TiB value was proven only with one CPU and overflows with two.
Use --sockets 1 --size 0x2000 ONLY for a machine that remains single-socket.
Corrected dual-socket boot is user-confirmed on 2x E5-2620 v2 with Above 4G
Decoding enabled and an MI210 visible in Linux. This is not a new ROCm/BAR-size
measurement; validate each new configuration and keep a recovery path.

The FFS file-data checksum of the patched module is recomputed, because on this
image those checksums are live (see AGENTS.md "FFS checksums"): they close on
167/167 header checksums and 161/167 file-data checksums on stock. Leaving the
byte stale does not stop the firmware booting FV02, but it truncates MMTool's
volume walk (FV02 reports 4 files instead of 26), which is the tripwire that
tells you an image is structurally off.

MEASURED SEMANTICS (IvtQpiandMrcInit, FFS file at 0xe26000)

  0xe30189  mov  dword [ebp-0x28], 0x3800        ; MMIOH base default
  0xe30190  test ax, ax  / je 0xe3019e           ; base var == 0 -> keep default
  0xe30198  shl  eax, 6                          ; else base = var << 6
  0xe3019e  movzx edx, word [esi+0x2c0]          ; MMIOH size var (16-bit)  <== SITE
  0xe301a5  test dx, dx
  0xe301a8  jne  0xe301d7                        ; non-zero -> use it
  0xe301b5  mov  dword [ebp+8], 2                ; zero -> fallback 2
  0xe301d1  mov  edx, dword [ebp+8]
  0xe301d7  movzx edx, dx                        ; 16-bit truncate
  0xe301da  push edx                             ; arg3 = size
  0xe301dd  mov  eax, 0x40000000                 ; arg1:arg2 = 1 GiB
  0xe301e4  call 0xe6dc16                        ; 64-bit mul -> size_bytes
  0xe301ed  call 0xe6dd06                        ; -> size_bytes - 1  (a MASK)

  unit  = GiB (callee multiplies 0x40000000 by the raw value)
  width = 16 bits (movzx edx,dx truncates)          -> size <= 0xFFFF GiB
  mask  = size_bytes - 1, base/mask decoder         -> size MUST be power of two
  base  = 0x3800 in units of 4 GiB = 56 TiB         -> matches Supermicro's
                                                      "MMIOHBase to 56TB" exactly
  CPU i window = base + i*size*GiB .. base + (i+1)*size*GiB - 1
  E5 v2 physical address space = 2^46 = 64 TiB
  base + sockets*size*GiB must be <= 2^46 (not merely base + size).
  See docs/DUAL_SOCKET.md for the measured allocation loop at 0xe30474.

The MMIOH size variable is unwired to any setup question (MNL-1309 ch.4 has no
MMIOH Base / MMIO High Granularity Size on X9 - that FAQ applies to X10/X11).
`IvtQpiandMrcInit` writes 0x400 (1 TiB) to it unconditionally at 0x0e26972, so
the `size == 0` fallback path is dead code on a normal boot and the aperture is
always 1 TiB. A MI210 asks for a 64 GiB framebuffer BAR. That is the failure.
"""
import argparse, os, re, sys, uuid

GUID = "5C08C7C8-24C2-4400-9627-CF2869421E06"          # IvtQpiandMrcInit
PAT  = re.escape(bytes.fromhex("0fb796c00200006685d2"))  # movzx edx,[esi+0x2c0]; test dx,dx
PHYS = 46                                              # E5 v2: 46-bit physical addresses
BASE = 0x3800                                          # default base, units of 4 GiB
DEFAULT_SIZE = 0x1000                                  # 4 TiB PER CPU, two sockets


def mmioh_windows(size_gib, sockets=2):
    """Measured per-CPU recurrence; return inclusive ranges, refuse overflow."""
    if sockets not in (1, 2):
        raise ValueError("socket count must be 1 or 2")
    if size_gib <= 0 or size_gib & (size_gib - 1):
        raise ValueError(f"size {size_gib:#x} is not a positive power of two")
    if size_gib > 0xFFFF:
        raise ValueError(f"size {size_gib:#x} exceeds the 16-bit field")
    base, size = BASE << 32, size_gib << 30
    top = base + sockets * size
    if top > 1 << PHYS:
        maximum = ((1 << PHYS) - base) // sockets >> 30
        raise ValueError(f"{sockets} CPU windows end at {top:#x}, above 2^{PHYS}; "
                         f"maximum per CPU is {maximum:#x} GiB")
    return [(base + cpu * size, base + (cpu + 1) * size - 1) for cpu in range(sockets)]


_FIRMWARE_EXT = re.compile(r"\.(bin|rom|cap|img|fd)$", re.I)


def stem(path):
    r"""Basename with a *firmware* extension removed.  `X9DRGQF8.921` carries its
    version in the trailing `.921`, which a generic `\.[^.]+$` strip would eat."""
    return _FIRMWARE_EXT.sub("", os.path.basename(path))


def main():
    ap = argparse.ArgumentParser(
        description="Raise the C600-series MMIOH 64-bit MMIO aperture (the ReBAR enabler).",
        epilog="example:  python patch_mmioh.py X9DRGQF8.921 -o patched.bin")
    ap.add_argument("image", help="raw SPI image as downloaded from Supermicro (16 MiB)")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--size", type=lambda s: int(s, 0), default=DEFAULT_SIZE,
                    help="MMIOH size PER CPU in GiB (default 0x1000 = 4 TiB)")
    ap.add_argument("--sockets", type=int, choices=(1, 2), default=2,
                    help="maximum installed CPUs; default 2, checks BOTH windows")
    ap.add_argument("--retune", action="store_true",
                    help="also accept an existing valid MMIOH immediate patch; "
                         "resize only that instruction and its file-data checksum")
    a = ap.parse_args()
    a.src = a.image

    def TiB(n): return f"{n/1024:g} TiB"
    def hb(n):
        # divided by 1024, so these are BINARY units and must be labelled so:
        # 0x380000000000 is 56 TiB = 61.6 TB. Labelling it "TB" is a 10% lie.
        u = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']
        i = 0
        while n >= 1024 and i < 5: n /= 1024; i += 1
        return f"{n:g} {u[i]}"

    # The same size is allocated to EVERY active CPU, not divided between them.
    try:
        windows = mmioh_windows(a.size, a.sockets)
    except ValueError as exc:
        sys.exit(f"ABORT: {exc}")
    base_addr, top = windows[0][0], windows[-1][1] + 1
    size_bytes = a.size << 30

    if not os.path.isfile(a.src):
        sys.exit(f"ABORT: no such file: {a.src}\n"
                 f"       Pass the raw SPI image you downloaded from Supermicro "
                 f"(e.g. X9DRGQF8.921), unpacked from the .zip.")
    dst = a.out or (stem(a.src) + f".mmioh-{a.size:#x}.bin")
    if os.path.realpath(dst) == os.path.realpath(a.src) or \
            (os.path.exists(dst) and os.path.samefile(dst, a.src)):
        sys.exit("ABORT: refusing to overwrite the input image")
    if os.path.exists(dst):
        sys.exit(f"ABORT: refusing to overwrite existing output {dst}")
    d = bytearray(open(a.src, "rb").read()); orig = bytes(d)
    if len(d) != 0x1000000:
        sys.exit("ABORT: expected a full 16 MiB image")
    g = d.find(uuid.UUID(GUID).bytes_le)
    if g < 0:
        sys.exit("ABORT: FFS file IvtQpiandMrcInit not found.\n"
                 "       This patcher is specific to Supermicro X9 (C602/Patsburg, Aptio IV) "
                 "images. Do not run it on other vendors' firmware.")
    fsize = int.from_bytes(d[g+20:g+23], "little")
    if not (0 < fsize <= len(d) - g): sys.exit("ABORT: implausible FFS size")
    hits = [m.start() for m in re.finditer(PAT, orig)]
    retuned = False
    if not hits and a.retune:
        existing = re.compile(b"\xba[\\s\\S]{4}\x66\x90\x66\x85\xd2")
        hits = [m.start() for m in existing.finditer(orig)]
        retuned = True
    if len(hits) != 1: sys.exit(f"ABORT: pattern occurs {len(hits)}x in the image, expected exactly 1")
    off = hits[0]
    if not (g + 24 <= off and off + 10 <= g + fsize):
        sys.exit("ABORT: unique match is not inside this FFS file")
    if orig[off - 0x15:off - 0xE] != bytes.fromhex("c745d800380000"):
        sys.exit("ABORT: expected 56 TiB base initializer not found before MMIOH site")
    h = bytearray(d[g:g + 24]); h[0x10] = h[0x11] = h[0x17] = 0
    if (sum(h) + d[g + 0x10]) & 255 or not d[g + 0x13] & 0x40 or \
            (sum(d[g + 24:g + fsize]) + d[g + 0x11]) & 255:
        sys.exit("ABORT: input MRC FFS checksums/attributes invalid")
    if retuned:
        old_size = int.from_bytes(orig[off + 1:off + 5], "little")
        if not 0 < old_size <= 0xFFFF or old_size & (old_size - 1):
            sys.exit("ABORT: existing immediate is not a valid MMIOH size")
        print(f"Retuning existing MMIOH patch: {old_size:#x} -> {a.size:#x} GiB PER CPU")

    repl = b"\xba" + a.size.to_bytes(4, "little") + b"\x66\x90" + b"\x66\x85\xd2"
    assert len(repl) == 10
    d[off:off+10] = repl

    # ---- FFS integrity of the file we just edited -------------------------
    # Layout as this image stores it (ZeroVector present in the FV, so `g` is
    # the GUID offset and the 24-byte checksummed header is d[g:g+0x18]):
    #   g+0x00 16  Name (GUID)
    #   g+0x10  1   IntegrityCheck.Header
    #   g+0x11  1   IntegrityCheck.File
    #   g+0x12  1   Type
    #   g+0x13  1   Attributes      (bit 0x40 = FFS_ATTRIB_CHECKSUM)
    #   g+0x14  3   Size (LE, measured from the GUID)
    #   g+0x17  1   State
    #   g+0x18 --   file data
    attrs = d[g+0x13]
    if attrs & 0x40:
        want = (-sum(d[g+0x18:g+fsize])) & 0xFF
        print(f"\nFFS file-data checksum: {d[g+0x11]:#04x} -> {want:#04x}")
        d[g+0x11] = want
    assert (sum(d[g+0x18:g+fsize]) + d[g+0x11]) & 0xFF == 0, "file checksum does not close"
    h = bytearray(d[g:g+0x18]); h[0x10] = h[0x11] = h[0x17] = 0
    assert (sum(h) + d[g+0x10]) & 0xFF == 0, "header checksum does not close"
    print(f"FFS header checksum   : {d[g+0x10]:#04x} (unchanged, verified closes)")

    with open(dst, "xb") as stream:
        stream.write(d)

    diff = [i for i in range(len(orig)) if orig[i] != d[i]]
    print("=" * 72)
    print(f"IvtQpiandMrcInit   @0x{g:07x}  size 0x{fsize:x}  ends 0x{g+fsize:07x}")
    print(f"patch site         @0x{off:07x}")
    print(f"  before  {orig[off:off+10].hex(' ')}   " +
          ("existing immediate patch" if retuned else "movzx edx,word [esi+0x2c0] ; test dx,dx"))
    print(f"  after   {d[off:off+10].hex(' ')}   mov edx,{a.size:#x} ; xchg ax,ax ; test dx,dx")
    print(f"control flow       test dx,dx -> dx={a.size:#x} nonzero -> jne taken -> "
          f"fallback (2 GiB) skipped -> push edx -> 64-bit mul -> mask")
    print()
    print(f"MMIOH base         {base_addr:#014x}  ({hb(base_addr)})   [default 0x{BASE:x} x 4 GiB]")
    print(f"MMIOH size per CPU {size_bytes:#014x}  ({hb(size_bytes)})   [{a.size:#x} GiB]")
    print(f"MMIOH mask         {size_bytes-1:#014x}   (= size-1, base/mask decoder)")
    for cpu, (lo, hi) in enumerate(windows, 1):
        print(f"CPU{cpu} MMIOH window  {lo:#014x} .. {hi:#014x}  ({hb(lo)} .. {hb(hi+1)}, exclusive)")
    print(f"top of 46-bit space  {((1<<PHYS)-1):#014x}   -> window ends "
          f"{'EXACTLY at' if top == 1<<PHYS else ('above' if top > 1<<PHYS else 'below')} 2^{PHYS}")
    print()
    print(f"bytes changed      {len(diff)}: {[hex(x) for x in diff]}")
    print(f"IntegrityCheck.Header {orig[g+0x10]:#04x} -> {d[g+0x10]:#04x}   (unchanged; verified closes)")
    print(f"IntegrityCheck.File   {orig[g+0x11]:#04x} -> {d[g+0x11]:#04x}   (recomputed)")
    print(f"file length        unchanged ({fsize:#x}); no section/FV resize")
    print(f"MI210 boot BAR     64 GiB -> {'FITS' if size_bytes >= 64 << 30 else 'DOES NOT FIT'}")
    print(f"wrote {dst}")
    print("Checksums/bounds verified. Dual-CPU boot reported on 2x E5-2620 v2; validate your hardware.")


if __name__ == "__main__":
    main()
