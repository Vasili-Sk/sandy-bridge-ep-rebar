#!/usr/bin/env python3
"""Verify compatible C600-family firmware from its bytes, not patcher reports.

    python verify_image.py stock.rom patched.rom
    python verify_image.py --structure-only image.rom
    python verify_image.py --nvme-only working-base.rom with-nvme.rom

Volumes, module locations, file counts, MRC encoding/base and image length are
discovered. No motherboard filename, 16 MiB requirement or fixed flash offset.
Unknown MRC/FFS forms fail closed. Shared read-only parsers describe the format;
allowed changes and expected instructions are checked independently here.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

from firmware_family import (scan, locate, pe32, sections, mrc_profile, require,
                             MRC_GUID, ROOT_GUID, LOGO_GUID, NVME_GUID)

PHYS = 46
NVME_SHA256 = '33454439907bc0cd2e9a57fe716c41a3e492481ead63279d95f44fffc2a8bc8e'
ROOT_SITES = ((bytes.fromhex('4c8b8f68010000'),bytes.fromhex('41b90000009090'),'MBB'),
              (bytes.fromhex('4c8b8f70010000'),bytes.fromhex('41b90000006c90'),'MBL'))
ok = True


def chk(condition, message):
    global ok
    print(f"  [{'PASS' if condition else 'FAIL'}] {message}")
    ok = ok and bool(condition)


def flat_sections(raw):
    def unpack(blob):
        out = []
        for kind,body,_ in sections(blob):
            if kind == 1:
                require(len(body)>=13 and body[4]==1, 'unsupported compression')
                from uefi_firmware import efi_compressor as ec
                n = struct.unpack_from('<I',body)[0]
                expanded = ec.TianoDecompress(body[5:],n+(1<<20))
                require(len(expanded)==n,'decompression size mismatch')
                out.extend(unpack(expanded))
            else:
                out.append((kind,body))
        return out
    return unpack(raw[24:])


def decode(code, address, bits):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_32 if bits == 32 else CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(code, address))
    for ins in instructions:
        print(f'    {ins.address:#x}: {ins.mnemonic} {ins.op_str}')
    return instructions


def mmioh_topology(image, sockets, volumes):
    p = mrc_profile(image, volumes)
    print(f'  [info] discovered MRC {p.file.guid} @ {p.file.offset:#x}; size site {p.image_site:#x}')
    if not p.patched:
        print('  [info] stock MMIOH size load; no forced immediate')
        return p
    instructions = decode(p.pe[p.site:p.site+7],p.image_site,32)
    require(len(instructions)==2 and instructions[0].mnemonic=='mov'
            and instructions[0].reg_name(instructions[0].operands[0].reg)=='edx'
            and instructions[1].mnemonic=='nop','MMIOH instruction disassembly differs')
    size = instructions[0].operands[1].imm
    chk(size==p.size_gib,'disassembled MMIOH immediate agrees with encoded field')
    valid = 0 < size <= 0xFFFF and size & (size-1)==0
    chk(valid, f'MMIOH size {size:#x} GiB is a positive power of two fitting 16 bits')
    if valid:
        base = p.base_u4g << 32
        for cpu in range(sockets):
            lo, hi = base+cpu*(size<<30),base+(cpu+1)*(size<<30)-1
            chk(hi < 1<<PHYS,
                f'CPU{cpu+1} MMIOH {lo:#014x}..{hi:#014x} stays inside {PHYS}-bit physical space')
        chk(size>=64, f'{size} GiB per CPU covers a 64 GiB MI210 BAR')
    return p


def check_root(volumes):
    _, f = locate(volumes, ROOT_GUID)
    pe,_ = pe32(f.raw)
    stock = all(pe.count(a)==1 and pe.count(b)==0 for a,b,_ in ROOT_SITES)
    patched = all(pe.count(a)==0 and pe.count(b)==1 for a,b,_ in ROOT_SITES)
    chk(stock or patched,'PciRootBridge has one complete stock or ECAM-excluding instruction pair')
    if patched:
        values=[]
        for _,replacement,name in ROOT_SITES:
            at=pe.index(replacement)
            instructions=decode(pe[at:at+7],at,64)
            require(len(instructions)==2 and instructions[0].mnemonic=='mov'
                    and instructions[0].reg_name(instructions[0].operands[0].reg)=='r9d'
                    and instructions[1].mnemonic=='nop',f'{name} disassembly differs')
            values.append(instructions[0].operands[1].imm)
        base,length=values
        chk(base==0x90000000 and base+length-1==0xFBFFFFFF,
            'disassembled MBB/MBL exclude default ECAM and preserve the 32-bit aperture limit')
    return f


def nvme(volumes):
    hits = [(v,f) for v in volumes for f in v.files if f.guid==NVME_GUID]
    chk(len(hits)<=1,'at most one NVMe driver (no duplicate GUID)')
    if not hits:
        return None
    v,f = hits[0]
    root_v,_ = locate(volumes,ROOT_GUID)
    chk(v.base==root_v.base,'NVMe driver is in the discovered DXE volume')
    pe,_ = pe32(f.raw)
    ph = struct.unpack_from('<I',pe,0x3C)[0]
    valid = len(pe)>=ph+94
    chk(valid,'NVMe PE header within executable section')
    if valid:
        chk(f.ftype==7 and pe[ph:ph+4]==b'PE\0\0'
            and struct.unpack_from('<H',pe,ph+4)[0]==0x8664
            and struct.unpack_from('<H',pe,ph+92)[0]==11,
            'NVMe executable is an x86-64 EFI boot-service DXE driver')
    return f


def description(path, data):
    print(f'{path}: {len(data):,} B, sha256 {hashlib.sha256(data).hexdigest()}')


def metadata(f):
    return f.raw[:16]+f.raw[18:20]+f.raw[23:24]


def verify_pair(a,b,va,vb,sockets,insertion_only=False):
    chk(len(a)==len(b),'image length unchanged')
    chk([(v.base,v.size,v.header) for v in va]==[(v.base,v.size,v.header) for v in vb],
        'all discovered firmware volume geometries unchanged')
    if len(a)!=len(b) or len(va)!=len(vb):
        return
    m_a=mrc_profile(a,va);m_b=mmioh_topology(b,sockets,vb)
    check_root(vb)
    n_a,n_b=nvme(va),nvme(vb)
    if n_b and not n_a:
        digest=hashlib.sha256(n_b.raw).hexdigest()
        chk(digest==NVME_SHA256,f'NVMe FFS is the reviewed Win-Raid NvmExpressDxe_5: {digest}')
    if n_a:
        chk(n_b is not None and n_a.raw==n_b.raw,'existing NVMe driver preserved unchanged')
    if insertion_only:
        chk(n_b is not None,'final image contains NVMe FFS')
        if n_b and not n_a:
            start,end=n_b.offset,(n_b.offset+n_b.size+7)&~7
            chk(not a[start:end].strip(b'\xff'),'NVMe insertion consumes only erased bytes')
            chk(a[:start]==b[:start] and a[end:]==b[end:],
                'ONLY the NVMe FFS footprint changed; existing bytes/offsets intact')
        elif n_a and n_b:
            chk(a==b,'already-present NVMe driver: image unchanged')
    cursor=0
    for old,new in zip(va,vb):
        chk((old.base,old.size,old.header)==(new.base,new.size,new.header),
            f'FV {old.base:#x}: geometry preserved')
        chk(a[cursor:old.base]==b[cursor:old.base],
            f'outside-volume bytes before {old.base:#x} unchanged (descriptor/ME/gaps)')
        chk(a[old.base:old.base+old.header]==b[new.base:new.base+new.header],
            f'FV {old.base:#x}: complete header unchanged')
        cursor=old.end
        originals=list(old.files)
        finals=[f for f in new.files if not (not n_a and f.guid==NVME_GUID)]
        chk([f.guid for f in originals]==[f.guid for f in finals],
            f'FV {old.base:#x}: original file GUID order, including duplicate PAD GUIDs, preserved')
        if len(originals)!=len(finals):
            continue
        for fa,fb in zip(originals,finals):
            if fa.guid!=fb.guid:
                continue
            if fa.raw==fb.raw:
                continue
            chk(metadata(fa)==metadata(fb),f'{fa.guid}: file type/attributes/state preserved')
            if fa.guid==MRC_GUID:
                expected=bytearray(fa.raw)
                site=m_a.pe_offset+m_a.site
                if m_b.patched:
                    expected[site:site+7]=b'\xba'+m_b.size_gib.to_bytes(4,'little')+b'\x66\x90'
                expected[17]=fb.raw[17]  # independently closed by the strict FFS scan
                chk(fa.offset==fb.offset and bytes(expected)==fb.raw,
                    'MRC changes ONLY the discovered size instruction and its data checksum')
            elif fa.guid==ROOT_GUID:
                sa,sb=flat_sections(fa.raw),flat_sections(fb.raw)
                wanted=[]
                for kind,body in sa:
                    if kind==0x10:
                        for stock,replacement,_ in ROOT_SITES:
                            if body.count(stock)==1:
                                body=body.replace(stock,replacement,1)
                    wanted.append((kind,body))
                chk(wanted==sb,'PciRootBridge changes ONLY the two ECAM-exclusion code sites')
            elif fa.guid==LOGO_GUID:
                payload=flat_sections(fb.raw)
                pics=[body for kind,body in payload if kind==0x19]
                valid=len(pics)==1 and pics[0][:2]==b'BM' and len(pics[0])>=54
                if valid:
                    bmp=pics[0]
                    valid=(struct.unpack_from('<ii',bmp,18)==(640,480)
                           and struct.unpack_from('<H',bmp,28)[0]==8
                           and struct.unpack_from('<I',bmp,30)[0]==0)
                chk(valid,'replacement logo is a 640x480 8-bit uncompressed BMP section')
            else:
                chk(False,f'unexpected modification of original module {fa.guid}')
    chk(a[cursor:]==b[cursor:],'outside-volume bytes after last FV unchanged (boot/descriptor/ME gaps)')


def main():
    ap=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    modes=ap.add_mutually_exclusive_group()
    modes.add_argument('--structure-only',action='store_true')
    modes.add_argument('--nvme-only',action='store_true')
    ap.add_argument('--sockets',type=int,choices=(1,2,3,4),default=2)
    ap.add_argument('images',nargs='+')
    args=ap.parse_args()
    if len(args.images) not in (1,2) or args.structure_only and len(args.images)!=1 or args.nvme_only and len(args.images)!=2:
        ap.error('provide one image for structure-only, or a baseline and final image')
    try:
        data=[Path(p).read_bytes() for p in args.images]
        for p,d in zip(args.images,data):description(p,d)
        inventories=[scan(d) for d in data]
        for vs in inventories:
            count=sum(len(v.files) for v in vs)
            print('  [PASS] complete FV/FFS walks; per-volume file counts: '+
                  ' / '.join(str(len(v.files)) for v in vs))
            print(f'  FFS headers    : {count}/{count} close')
            print(f'  FFS file data  : {count}/{count} close')
        if len(data)==1:
            mmioh_topology(data[0],args.sockets,inventories[0])
            check_root(inventories[0]);nvme(inventories[0])
        else:
            verify_pair(*data,*inventories,args.sockets,args.nvme_only)
        print('\n'+('ALL CHECKS PASSED' if ok else 'STRUCTURE/SEMANTICS INVALID - do not flash'))
        return 0 if ok else 1
    except (ValueError,OSError,ImportError,struct.error) as exc:
        print(f'INVALID: {exc}',file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main())
