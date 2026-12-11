"""Per-CPU MMIOH bounds and resizing regression tests; no hardware access."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from patch_mmioh import mmioh_windows

ROOT = Path(__file__).resolve().parents[1]


class WindowArithmetic(unittest.TestCase):
    def test_dual_4t(self):
        self.assertEqual(mmioh_windows(0x1000, 2), [
            (0x380000000000, 0x3BFFFFFFFFFF),
            (0x3C0000000000, 0x3FFFFFFFFFFF)])

    def test_single_8t(self):
        self.assertEqual(mmioh_windows(0x2000, 1),
                         [(0x380000000000, 0x3FFFFFFFFFFF)])

    def test_dual_8t_is_the_original_bug(self):
        with self.assertRaisesRegex(ValueError, "maximum per CPU is 0x1000"):
            mmioh_windows(0x2000, 2)

    def test_smaller_size_does_not_have_to_end_at_limit(self):
        self.assertEqual(mmioh_windows(0x400, 2)[-1][1], 0x39FFFFFFFFFF)

    def test_invalid_size_or_topology(self):
        for size, cpus in [(0, 2), (-1, 2), (3, 2), (0x10000, 1),
                           (0x4000, 1), (0x1000, 0), (0x1000, 3)]:
            with self.subTest(size=size, cpus=cpus), self.assertRaises(ValueError):
                mmioh_windows(size, cpus)


class FirmwareLimits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock_path = Path(os.environ.get("X9_STOCK", ROOT / "bin" / "X9DRGQF8.921"))
        if not cls.stock_path.is_file():
            raise unittest.SkipTest("local stock firmware required")
        cls.stock = cls.stock_path.read_bytes()

    def command(self, script, *args):
        return subprocess.run([sys.executable, str(ROOT / script), *map(str, args)],
                              capture_output=True, text=True)

    def test_default_and_retune_change_only_intended_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            new, old, fixed = (Path(directory) / x for x in ("new.bin", "old.bin", "fixed.bin"))
            r = self.command("patch_mmioh.py", self.stock_path, "-o", new)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(new.read_bytes()[0xE3019E:0xE301A8],
                             bytes.fromhex("ba0010000066906685d2"))
            r = self.command("patch_mmioh.py", self.stock_path, "--sockets", 1,
                             "--size", "0x2000", "-o", old)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            r = self.command("patch_mmioh.py", old, "--retune", "-o", fixed)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(fixed.read_bytes(), new.read_bytes())
            self.assertEqual([i for i, (a, b) in enumerate(zip(old.read_bytes(), fixed.read_bytes()))
                              if a != b], [0xE26011, 0xE301A0])
            for mode in ((), ("--structure-only",)):
                args = (self.stock_path, fixed) if not mode else (*mode, fixed)
                r = self.command("verify_image.py", *args)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("[PASS] CPU2 MMIOH", r.stdout)

    def test_old_8t_rejected_by_both_verifier_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory) / "old.bin"
            r = self.command("patch_mmioh.py", self.stock_path, "--sockets", 1,
                             "--size", "0x2000", "-o", old)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            for args in ((self.stock_path, old), ("--structure-only", old)):
                r = self.command("verify_image.py", *args)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("[FAIL] CPU2 MMIOH", r.stdout)
                r = self.command("verify_image.py", "--sockets", 1, *args)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_patcher_rejects_dual_8t_before_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "bad.bin"
            for script in ("patch_mmioh.py", "patch_bios.py"):
                r = self.command(script, self.stock_path, "--size", "0x2000", "-o", output)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(output.exists())
                self.assertIn("maximum per CPU is 0x1000", r.stdout + r.stderr)

    def test_wrapper_default_and_explicit_single_socket(self):
        driver = Path(os.environ.get('NVME_FFS', ROOT / 'drivers' / 'NvmExpressDxe_5.ffs'))
        if not driver.is_file():
            self.skipTest('reviewed NVMe driver required for the all-patches wrapper')
        with tempfile.TemporaryDirectory() as directory:
            for name, options, immediate in (("dual", (), b"\x00\x10\x00\x00"),
                    ("single", ("--sockets", "1", "--size", "0x2000"), b"\x00\x20\x00\x00")):
                output = Path(directory) / (name + ".bin")
                r = self.command("patch_bios.py", self.stock_path, "--nologo", '--nvme-driver', driver,
                                 *options, "-o", output)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(output.read_bytes()[0xE3019F:0xE301A3], immediate)
                self.assertNotIn("ready to flash", r.stdout)

    def test_retune_requires_opt_in_and_valid_checksums(self):
        with tempfile.TemporaryDirectory() as directory:
            old, output = (Path(directory) / x for x in ("old.bin", "new.bin"))
            r = self.command("patch_mmioh.py", self.stock_path, "--sockets", 1,
                             "--size", "0x2000", "-o", old)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            r = self.command("patch_mmioh.py", old, "-o", output)
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(output.exists())
            bad = bytearray(old.read_bytes()); bad[0xE26011] ^= 1; old.write_bytes(bad)
            r = self.command("patch_mmioh.py", old, "--retune", "-o", output)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("checksum failure", r.stdout + r.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
