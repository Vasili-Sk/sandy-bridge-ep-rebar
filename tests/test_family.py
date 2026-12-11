"""Whole-build tests on local vendor fixtures. No downloads or hardware access.

X9_STOCK/NVME_FFS override reference paths. X9_OTHER_BIOS optionally supplies a
second C600-family image; default bin/family/X9DRi0.630. Fixtures are not shipped.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import io

import firmware_family as family
import patch_nvme as nvme
from patch_mmioh import mmioh_windows

ROOT = Path(__file__).resolve().parents[1]


class FamilyArithmetic(unittest.TestCase):
    def test_base_and_socket_budget_not_assumed(self):
        self.assertEqual(mmioh_windows(0x800,4)[-1][1], (1<<46)-1)
        self.assertEqual(mmioh_windows(0x2000,2,0x3000)[-1][1], (1<<46)-1)
        with self.assertRaises(ValueError):
            mmioh_windows(0x1000,2,0x3C00)


class AllPatches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock_path=Path(os.environ.get('X9_STOCK',ROOT/'bin'/'X9DRGQF8.921'))
        cls.driver_path=Path(os.environ.get('NVME_FFS',nvme.DRIVER))
        if not cls.stock_path.is_file() or not cls.driver_path.is_file():
            raise unittest.SkipTest('local vendor image and reviewed NVMe driver required')
        cls.stock=cls.stock_path.read_bytes()
        cls.driver=cls.driver_path.read_bytes()

    def build(self,source,output,*options):
        return subprocess.run([sys.executable,str(ROOT/'patch_bios.py'),str(source),
                               '--nvme-driver',str(self.driver_path),'-o',str(output),*options],
                              input='',capture_output=True,text=True)

    def assert_all(self,before,after):
        va,vb=family.scan(before),family.scan(after)
        m=family.mrc_profile(after,vb)
        self.assertTrue(m.patched)
        self.assertEqual(m.size_gib,0x1000)
        _,driver=family.locate(vb,family.NVME_GUID)
        self.assertEqual(hashlib.sha256(driver.raw).hexdigest(),nvme.SHA256)
        _,oldlogo=family.locate(va,family.LOGO_GUID)
        _,newlogo=family.locate(vb,family.LOGO_GUID)
        self.assertNotEqual(oldlogo.raw,newlogo.raw)
        _,root=family.locate(vb,family.ROOT_GUID)
        pe,_=family.pe32(root.raw)
        for pattern in ('41b90000009090','41b90000006c90'):
            self.assertEqual(pe.count(bytes.fromhex(pattern)),1)
        self.assertEqual(len(before),len(after))

    def test_default_command_applies_all_four_patches(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'all.bin'
            result=self.build(self.stock_path,out)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assert_all(self.stock,out.read_bytes())
            self.assertIn('NVMe   :',result.stdout)
            self.assertFalse(list(Path(tmp).glob('.x9-build-*')))

    def test_other_vendor_board_layout_and_mrc_encoding(self):
        source=Path(os.environ.get('X9_OTHER_BIOS',ROOT/'bin'/'family'/'X9DRi0.630'))
        if not source.is_file():
            self.skipTest('second vendor BIOS fixture required')
        data=source.read_bytes()
        self.assertNotEqual(family.mrc_profile(data).image_site,
                            family.mrc_profile(self.stock).image_site)
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'different-model.bin'
            result=self.build(source,out)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assert_all(data,out.read_bytes())

    def test_bios_region_and_arbitrary_filename(self):
        volumes=family.scan(self.stock)
        start=volumes[0].base
        region=self.stock[start:]
        with tempfile.TemporaryDirectory() as tmp:
            source,out=Path(tmp)/'not-a-motherboard-name.rom',Path(tmp)/'all.rom'
            source.write_bytes(region)
            result=self.build(source,out)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assert_all(region,out.read_bytes())

    def test_invalid_driver_does_not_publish_partial_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            out,driver=Path(tmp)/'bad-output.bin',Path(tmp)/'wrong.ffs'
            driver.write_bytes(b'not the reviewed driver')
            result=self.build(self.stock_path,out,'--nvme-driver',str(driver))
            self.assertNotEqual(result.returncode,0)
            self.assertFalse(out.exists())
            self.assertFalse(list(Path(tmp).glob('.x9-build-*')))

    def test_unknown_mrc_helper_fails_before_output(self):
        data=bytearray(self.stock)
        p=family.mrc_profile(data)
        # Corrupt the multiply helper while keeping all FFS checksums valid.
        loc=p.pe.find(family._MUL)
        self.assertGreaterEqual(loc,0)
        data[p.file.offset+p.pe_offset+loc+10] ^= 1
        data[p.file.offset:p.file.offset+p.file.size]=family.fix_ffs(
            data[p.file.offset:p.file.offset+p.file.size])
        with tempfile.TemporaryDirectory() as tmp:
            source,out=Path(tmp)/'unknown.rom',Path(tmp)/'must-not-exist.bin'
            source.write_bytes(data)
            result=self.build(source,out)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('arithmetic helper',result.stdout+result.stderr)
            self.assertFalse(out.exists())

    def test_driver_fetch_pinned_hash_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'driver.ffs'
            with patch.object(nvme,'urlopen',return_value=io.BytesIO(self.driver)) as network:
                nvme.fetch_driver(target)
                network.assert_called_once()
            self.assertEqual(target.read_bytes(),self.driver)
            with self.assertRaisesRegex(ValueError,'overwrite'):
                nvme.fetch_driver(target)
            wrong=Path(tmp)/'wrong.ffs'
            with patch.object(nvme,'urlopen',return_value=io.BytesIO(b'wrong')):
                with self.assertRaisesRegex(ValueError,'SHA-256'):
                    nvme.fetch_driver(wrong)
            self.assertFalse(wrong.exists())

    def test_existing_nvme_is_preserved_without_duplicate(self):
        before,_,_=nvme.insert(self.stock,self.driver)
        with tempfile.TemporaryDirectory() as tmp:
            source,out=Path(tmp)/'already-nvme.rom',Path(tmp)/'all.bin'
            source.write_bytes(before)
            result=self.build(source,out)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assert_all(before,out.read_bytes())
            self.assertEqual(sum(f.guid==family.NVME_GUID for v in family.scan(out.read_bytes())
                                 for f in v.files),1)


if __name__=='__main__':
    unittest.main()
