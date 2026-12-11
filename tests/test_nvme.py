"""NVMe insertion regression and refusal tests.

python -m unittest discover -s tests -v

Firmware-dependent tests are skipped unless bin/X9DRGQF8.921 and the reviewed
FFS exist. Override paths with X9_STOCK and NVME_FFS. No network or flash access.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import patch_nvme as nvme

ROOT = Path(__file__).resolve().parents[1]


def repair_file(image, offset):
    size = int.from_bytes(image[offset + 0x14:offset + 0x17], "little")
    if image[offset + 0x13] & 0x40:
        image[offset + 0x11] = -sum(image[offset + 24:offset + size]) & 255
    else:
        image[offset + 0x11] = 0xAA
    head = bytearray(image[offset:offset + 24])
    head[0x10] = head[0x11] = head[0x17] = 0
    image[offset + 0x10] = -sum(head) & 255


class DriverRefusals(unittest.TestCase):
    def test_unknown_driver(self):
        for data in (b"", b"MZ" + bytes(18000), bytes(17984)):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                nvme.validate_driver(data)

    def test_invalid_image(self):
        for data in (b"", bytes(4096), bytes(0x1000000)):
            with self.assertRaises(ValueError):
                nvme.inventory(data)


class FirmwareInsertion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stock = Path(os.environ.get("X9_STOCK", ROOT / "bin" / "X9DRGQF8.921"))
        driver = Path(os.environ.get("NVME_FFS", nvme.DRIVER))
        if not stock.is_file() or not driver.is_file():
            raise unittest.SkipTest("local stock firmware and reviewed driver required")
        cls.stock_path = stock
        cls.stock, cls.driver = stock.read_bytes(), driver.read_bytes()
        cls.output, cls.offset, cls.free = nvme.insert(cls.stock, cls.driver)

    def command(self, script, *args):
        return subprocess.run([sys.executable, str(ROOT / script), *map(str, args)],
                              capture_output=True, text=True)

    def verify(self, base, output, mode="--nvme-only"):
        with tempfile.TemporaryDirectory() as directory:
            a, b = Path(directory) / "base.bin", Path(directory) / "final.bin"
            a.write_bytes(base)
            b.write_bytes(output)
            return subprocess.run([sys.executable, str(ROOT / "verify_image.py"),
                                   mode, str(a), str(b)] if mode else
                                  [sys.executable, str(ROOT / "verify_image.py"), str(a), str(b)],
                                  capture_output=True, text=True)

    def test_insert_only_erased_tail(self):
        self.assertEqual(self.offset, 0xD010B8)
        self.assertEqual(self.free, 829704)
        end = self.offset + len(self.driver)
        self.assertEqual(self.output[:self.offset], self.stock[:self.offset])
        self.assertEqual(self.output[end:], self.stock[end:])
        self.assertEqual(self.output[self.offset:end], self.driver)
        self.assertEqual(len(self.output), 0x1000000)

    def test_driver_profile(self):
        nvme.validate_driver(self.driver)
        self.assertEqual(hashlib.sha256(self.driver).hexdigest(), nvme.SHA256)

    def test_driver_corruption_even_with_repaired_checksums(self):
        bad = bytearray(self.driver)
        bad[100] ^= 1
        repair_file(bad, 0)
        self.assertTrue(all(nvme.ffs_checksums(bad, 0, len(bad))))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            nvme.insert(self.stock, bad)

    def test_duplicate_insertion(self):
        with self.assertRaisesRegex(ValueError, "already present"):
            nvme.insert(self.output, self.driver)

    def test_broken_existing_header(self):
        bad = bytearray(self.stock)
        bad[0xE26010] ^= 1
        with self.assertRaisesRegex(ValueError, "checksum failure"):
            nvme.insert(bad, self.driver)

    def test_dirty_tail(self):
        bad = bytearray(self.stock)
        bad[self.offset + 20000] = 0
        with self.assertRaisesRegex(ValueError, "non-erased bytes"):
            nvme.insert(bad, self.driver)

    def test_malformed_last_file(self):
        bad = bytearray(self.stock)
        last, _, _ = nvme.inventory(self.stock)[1][-1]
        bad[last + 0x14:last + 0x17] = bytes(3)
        with self.assertRaisesRegex(ValueError, "FFS files"):
            nvme.insert(bad, self.driver)

    def test_no_tail_space(self):
        bad = bytearray(self.stock)
        last, _, _ = nvme.inventory(self.stock)[1][-1]
        bad[last + 0x14:last + 0x17] = (0xDD0000 - last).to_bytes(3, "little")
        repair_file(bad, last)
        nvme.inventory(bad)  # valid existing file consumes all remaining space
        with self.assertRaisesRegex(ValueError, "insufficient"):
            nvme.insert(bad, self.driver)

    def test_independent_insertion_verifier(self):
        result = self.verify(self.stock, self.output)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_original_full_verifier_and_new_nvme_image(self):
        for output in (self.stock, self.output):
            result = self.verify(self.stock, output, mode=None)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_independent_verifier_rejects_extra_change(self):
        bad = bytearray(self.output)
        bad[0x300] ^= 1
        result = self.verify(self.stock, bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("[FAIL] ONLY", result.stdout)

    def test_independent_verifier_rejects_forged_driver(self):
        bad = bytearray(self.output)
        bad[self.offset + 100] ^= 1
        repair_file(bad, self.offset)
        result = self.verify(self.stock, bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("[FAIL] NVMe FFS is the reviewed", result.stdout)

    def test_independent_verifier_rejects_hidden_tail_data(self):
        bad = bytearray(self.output)
        bad[0xDCFFFF] = 0
        result = self.verify(self.stock, bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("non-erased bytes", result.stdout + result.stderr)

    def test_nvme_insertion_rejects_old_dual_8t_base(self):
        base = ROOT / "bin" / "X9DRGQF8.rebar.bin"
        if not base.is_file():
            self.skipTest("local original ReBAR image required")
        with self.assertRaisesRegex(ValueError, "maximum per CPU is 0x1000"):
            nvme.insert(base.read_bytes(), self.driver)
        output, _, _ = nvme.insert(base.read_bytes(), self.driver, sockets=1)
        self.assertEqual(output[0xE3019F:0xE301A3], bytes.fromhex("00200000"))

    def test_retune_preserves_existing_nvme_logo_and_aperture(self):
        base = ROOT / "bin" / "X9DRGQF8.rebar-nvme.bin"
        if not base.is_file():
            self.skipTest("local original NVMe candidate required")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "dual.bin"
            r = self.command("patch_mmioh.py", base, "--retune", "-o", output)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            a, b = base.read_bytes(), output.read_bytes()
            self.assertEqual([i for i, (x, y) in enumerate(zip(a, b)) if x != y],
                             [0xE26011, 0xE301A0])
            r = self.command("verify_image.py", self.stock_path, output)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("[PASS] CPU2 MMIOH", r.stdout)
            self.assertIn("[PASS] NVMe FFS is the reviewed", r.stdout)

    def test_cli_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b, driver = (Path(directory) / x for x in ("input.bin", "output.bin", "driver.ffs"))
            a.write_bytes(self.stock)
            b.write_bytes(b"do not overwrite")
            driver.write_bytes(self.driver)
            for target in (a, b):
                result = subprocess.run([sys.executable, str(ROOT / "patch_nvme.py"), str(a),
                                         "--driver", str(driver), "-o", str(target)],
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
            self.assertEqual(a.read_bytes(), self.stock)
            self.assertEqual(b.read_bytes(), b"do not overwrite")


if __name__ == "__main__":
    unittest.main()
