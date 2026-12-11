"""Read-only structural discovery for compatible X9/C600 Aptio IV BIOS images.

No board-name whitelist, fixed SPI offsets, volume addresses or file counts.
Supported MRC instruction forms are identified and their arithmetic helpers
checked from the bytes. Unknown encodings/layouts are errors, not guesses.
"""
from dataclasses import dataclass
import re
import struct
import uuid

FFS2 = uuid.UUID('8C8CE578-8A3D-4F1C-9935-896185C32DD3').bytes_le
MRC_GUID = uuid.UUID('5C08C7C8-24C2-4400-9627-CF2869421E06')
ROOT_GUID = uuid.UUID('80E66E0A-CCD1-43FA-A7B1-2D5EE0F13910')
LOGO_GUID = uuid.UUID('7BB28B99-61BB-11D5-9A5D-0090273FC14D')
NVME_GUID = uuid.UUID('5BE3BDF4-53CF-46A3-A6A9-73C34A6E5EE3')


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class File:
    offset: int
    guid: uuid.UUID
    size: int
    raw: bytes

    @property
    def ftype(self):
        return self.raw[18]


@dataclass(frozen=True)
class Volume:
    base: int
    size: int
    header: int
    files: tuple
    free_start: int

    @property
    def end(self):
        return self.base + self.size


def checksums(raw):
    require(len(raw) >= 24, 'short FFS header')
    h = bytearray(raw[:24]); h[16] = h[17] = h[23] = 0
    header = (sum(h) + raw[16]) & 255 == 0
    data = ((sum(raw[24:]) + raw[17]) & 255 == 0) if raw[19] & 0x40 else raw[17] == 0xAA
    return header, data


def fix_ffs(raw):
    out = bytearray(raw)
    require(int.from_bytes(out[20:23], 'little') == len(out), 'FFS size mismatch')
    out[17] = -sum(out[24:]) & 255 if out[19] & 0x40 else 0xAA
    h = bytearray(out[:24]); h[16] = h[17] = h[23] = 0
    out[16] = -sum(h) & 255
    require(all(checksums(out)), 'rebuilt FFS checksum failure')
    return bytes(out)


def scan(image):
    """Strict FFS2 inventory of raw SPI or extracted BIOS-region images."""
    require(len(image) >= 0x1000, 'image too small for firmware volumes')
    out = []
    for base in range(0, len(image) - 0x48 + 1, 16):
        if image[base+16:base+32] != FFS2 or image[base+40:base+44] != b'_FVH':
            continue
        size = struct.unpack_from('<Q', image, base+32)[0]
        header = struct.unpack_from('<H', image, base+48)[0]
        require(0x48 <= header <= 0x1000 and header % 8 == 0,
                f'unsupported FV header at {base:#x}')
        require(header <= size <= len(image)-base, f'invalid FV size at {base:#x}')
        require(not out or base >= out[-1].end, 'overlapping/nested volumes unsupported')
        require(struct.unpack_from('<I', image, base+44)[0] & 0x800,
                'only erase-polarity-1 X9 volumes are supported')
        block_total, terminated = 0, False
        for p in range(base+56, base+header-7, 8):
            count, block = struct.unpack_from('<II', image, p)
            if count == block == 0:
                terminated = True; break
            require(count > 0 and block > 0 and block & (block-1) == 0, 'invalid FV block map')
            block_total += count * block
        require(terminated and block_total == size, 'FV block map does not describe its size')
        p, end, files = base+header, base+size, []
        while p+24 <= end and image[p:p+24] != b'\xff'*24:
            n = int.from_bytes(image[p+20:p+23], 'little')
            require(24 <= n <= end-p, f'invalid FFS files/layout at {p:#x}')
            require(not image[p+19] & 1, 'extended FFS headers unsupported')
            raw = bytes(image[p:p+n]); guid = uuid.UUID(bytes_le=raw[:16])
            require(all(checksums(raw)), f'FFS checksum failure at {p:#x} ({guid})')
            next_p = (p+n+7) & ~7
            require(next_p <= end and not image[p+n:next_p].strip(b'\xff'),
                    f'non-erased FFS alignment at {p:#x}')
            files.append(File(p, guid, n, raw)); p = next_p
        require(not image[p:end].strip(b'\xff'),
                f'non-erased bytes or malformed FFS files after walk in FV {base:#x}')
        out.append(Volume(base, size, header, tuple(files), p))
    require(out, 'no supported FFS2 firmware volumes found')
    return tuple(out)


def locate(volumes, guid):
    guid = uuid.UUID(str(guid))
    found = [(v, f) for v in volumes for f in v.files if f.guid == guid]
    require(len(found) == 1, f'expected one module {guid}, found {len(found)}')
    return found[0]


def sections(blob):
    p = 0
    while p < len(blob):
        require(p+4 <= len(blob), 'short section header')
        n, kind = int.from_bytes(blob[p:p+3], 'little'), blob[p+3]
        require(4 <= n <= len(blob)-p, 'invalid section size')
        yield kind, blob[p+4:p+n], p+4
        p = (p+n+3) & ~3


def pe32(raw):
    for kind, body, offset in sections(raw[24:]):
        if kind == 0x10:
            require(body[:2] == b'MZ', 'invalid PE32 executable')
            return body, 24+offset
        if kind == 1:
            require(len(body) >= 13 and body[4] == 1, 'unsupported compression section')
            from uefi_firmware import efi_compressor as ec
            dest = struct.unpack_from('<I', body)[0]
            expanded = ec.TianoDecompress(body[5:], dest+(1<<20))
            require(len(expanded) == dest, 'decompression size mismatch')
            for subkind, subbody, _ in sections(expanded):
                if subkind == 0x10:
                    require(subbody[:2] == b'MZ', 'invalid compressed PE32')
                    return subbody, None
    raise ValueError('module has no supported PE32 section')


# Two observed C600 MRC forms: adjacent load/test (X9DRG-QF), or an intervening
# pair of MMCFG loads (X9DRi-F). Branch target and helpers distinguish MMIOH
# from unrelated word loads. Constants/locations are read, not hard-coded.
_LOAD = rb'(?:\x0f\xb7\x96(?P<field>.{4})|\xba(?P<size>.{4})\x66\x90)'
_BETWEEN = rb'(?:\x8b\x9e.{4}\x03\x9e.{4}\x83\xc4\x1c)?'
_TAIL = rb'\x0f\xb7\xd2\x52\x33\xc9\xb8\x00\x00\x00\x40\x51\x50\xe8.{4}\x6a\x01\x52\x50\xe8.{4}'
_MRC = re.compile(_LOAD+_BETWEEN+rb'(?P<test>\x66\x85\xd2\x75.)(?P<fallback>.{0,80}?)(?P<tail>'+_TAIL+rb')', re.S)
_LOOP = re.compile(rb'\xff\x75.\x8b\x4d.\xff\x75.\x8b\x45.\x51\x50\x89\x43.\x89\x4b.(?P<add>\xe8.{4})\x6a\x01\x52\x50\x89\x43.\x89\x53.(?P<inc>\xe8.{4})', re.S)
_MUL = bytes.fromhex('558bec51518b4508f7651050528b450cf765105a03d0588945f88955fc8b45f88b55fcc9c3')
_SUB = bytes.fromhex('558bec5151538b45088b5d0c8b4d102bc183db008945f8895dfc8b45f88b55fc5bc9c3')
_ADD = bytes.fromhex('558bec5151538b45088b5d0c8b4d108b551403c113da8945f8895dfc8b45f88b55fc5bc9c3')
_INC = bytes.fromhex('558bec5151538b45088b5d0c8b4d1003c183d3008945f8895dfc8b45f88b55fc5bc9c3')


@dataclass(frozen=True)
class MrcProfile:
    file: File
    pe: bytes
    pe_offset: int
    site: int  # PE32-relative start of 7-byte load/immediate instruction
    base_u4g: int
    patched: bool
    size_gib: int | None

    @property
    def image_site(self):
        return self.file.offset + self.pe_offset + self.site


def mrc_profile(image, volumes=None):
    volumes = scan(image) if volumes is None else volumes
    _, f = locate(volumes, MRC_GUID)
    require(f.ftype == 6, 'MRC module is not a PEIM')
    pe, poff = pe32(f.raw)
    require(poff is not None, 'compressed MRC PEIM unsupported; no raw-byte patch attempted')
    require(len(pe) >= 0x40, 'short MRC PE32 header')
    ph = struct.unpack_from('<I',pe,0x3C)[0]
    require(ph+26 <= len(pe) and pe[ph:ph+4] == b'PE\0\0'
            and struct.unpack_from('<H',pe,ph+4)[0] == 0x14C
            and struct.unpack_from('<H',pe,ph+24)[0] == 0x10B,
            'MRC must be a supported IA32 PE32 image')
    hits = list(_MRC.finditer(pe))
    require(len(hits) == 1, f'unsupported/ambiguous C600 MMIOH instruction form ({len(hits)} matches)')
    m = hits[0]; tail = m.start('tail'); test = m.start('test')
    require(test+5+int.from_bytes(pe[test+4:test+5], 'little', signed=True) == tail,
            'MMIOH nonzero branch does not target the expected conversion')
    def call(at, expected):
        require(pe[at] == 0xE8, 'missing arithmetic call')
        target = at+5+struct.unpack_from('<i', pe, at+1)[0]
        require(0 <= target <= len(pe)-len(expected) and pe[target:target+len(expected)] == expected,
                'unrecognized MRC arithmetic helper')
    call(tail+13, _MUL); call(tail+22, _SUB)
    # Variant with an optional setup-variable base override immediately before load.
    bases = []
    prefix = re.compile(rb'\xc7\x45(?P<s>.)(?P<b>.{4})\x66\x85\xc0\x74\x09\x0f\xb7\xc0\xc1\xe0\x06\x89\x45(?P=s)', re.S)
    for x in prefix.finditer(pe, max(0,m.start()-64), m.start()):
        if x.end() == m.start(): bases.append(int.from_bytes(x['b'],'little'))
    # Variant with a fixed high dword in the primary CPU base assignment.
    fixed = re.compile(rb'\xba(?P<b>.{4})\x33\xc9\x52\x89\x8c\x30(?P<lo>.{4})\x51\x89\x94\x30(?P<hi>.{4})\xe8', re.S)
    for x in fixed.finditer(pe, tail+27, min(len(pe),tail+512)):
        if int.from_bytes(x['hi'],'little') == int.from_bytes(x['lo'],'little')+4:
            bases.append(int.from_bytes(x['b'],'little'))
    require(len(bases) == 1 and 0 < bases[0] <= 0xFFFF, 'cannot uniquely establish MMIOH default base')
    loops = list(_LOOP.finditer(pe, tail+27, min(len(pe),tail+2048)))
    require(len(loops) == 1, 'cannot establish per-CPU MMIOH allocation recurrence')
    call(loops[0].start('add'), _ADD); call(loops[0].start('inc'), _INC)
    size = int.from_bytes(m['size'],'little') if m['size'] is not None else None
    return MrcProfile(f, pe, poff, m.start(), bases[0], size is not None, size)
