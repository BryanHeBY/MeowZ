"""Android assembly contracts with synthetic ELF headers. No native code is loaded."""

import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZipFile

SCRIPT = Path(__file__).resolve().parents[1] / 'package-android-ffi.py'
ROOT = SCRIPT.parents[2]
SHA = 'a' * 40
STAMP = b'meowz v1.0.0+aaaaaaa\0'
ABIS = {'arm64-v8a': (64, 183), 'armeabi-v7a': (32, 40), 'x86_64': (64, 62), 'x86': (32, 3)}


def library(bits, machine):
    ident = b'\x7fELF' + bytes([2 if bits == 64 else 1, 1, 1])
    fmt = '<16sHHI' + ('QQQ' if bits == 64 else 'III') + 'IHHHHHH'
    return struct.pack(fmt, ident, 3, machine, 1, 0, 0, 0, 0, struct.calcsize(fmt), 0, 0, 0, 0, 0) + STAMP


class AndroidPackage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        incoming = Path(temp.name) / 'incoming'
        self.output = Path(temp.name) / 'output'
        self.asset = self.output / 'meowz-android-ffi-preview-aaaaaaa-full.zip'
        self.args = [str(SCRIPT), str(incoming), str(self.output), 'preview-aaaaaaa', '1.0.0', SHA]
        self.sources = {}
        for abi, spec in ABIS.items():
            source = incoming / f'android-ffi-{abi}/jniLibs/{abi}/libmeowz_ffi.so'
            source.parent.mkdir(parents=True)
            source.write_bytes(library(*spec))
            source.chmod(0o755)
            self.sources[abi] = source

    def package(self):
        with patch.object(sys, 'argv', self.args), patch.object(Path, 'cwd', return_value=ROOT):
            runpy.run_path(str(SCRIPT), run_name='__main__')

    def test_four_abis_match_manifest_and_archive(self):
        result = subprocess.run([sys.executable, *self.args], cwd=ROOT, text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        with ZipFile(self.asset) as archive:
            manifest = json.loads(archive.read('manifest.json'))
            self.assertEqual(manifest['abis'], list(ABIS))
            self.assertEqual(manifest['kernel_commit'], SHA)
            for abi, source in self.sources.items():
                entry = archive.getinfo(f'jniLibs/{abi}/libmeowz_ffi.so')
                data = archive.read(entry)
                self.assertEqual(data, source.read_bytes())
                self.assertEqual(entry.external_attr >> 16 & 0o777, source.stat().st_mode & 0o777)
                self.assertEqual(entry.compress_type, ZIP_DEFLATED)
                self.assertEqual(manifest['libraries'][abi], hashlib.sha256(data).hexdigest())
        digest = hashlib.sha256(self.asset.read_bytes()).hexdigest()
        self.assertEqual(self.asset.with_suffix('.zip.sha256').read_text(), f'{digest}  {self.asset.name}\n')

    def test_wrong_slot_or_invalid_header_stops_before_output(self):
        for abi, (bits, _) in ABIS.items():
            source = self.sources[abi]
            payload = source.read_bytes()
            other = next(name for name, spec in ABIS.items() if spec[0] == bits and name != abi)
            for case, bad in [
                ('machine', library(*ABIS[other])),
                ('truncated', payload[:24] + STAMP),
                ('stamp only', STAMP),
            ]:
                with self.subTest(abi=abi, case=case):
                    self.reject(source, bad)
            source.write_bytes(payload)
        for field, offset, value in [('magic', 0, 0), ('class', 4, 2), ('endian', 5, 2),
                                     ('ident version', 6, 0), ('type', 16, 2), ('version', 20, 0),
                                     ('header size', 40, 64)]:
            with self.subTest(field=field):
                bad = bytearray(library(*ABIS['x86']))
                bad[offset] = value
                self.reject(self.sources['x86'], bad)

    def reject(self, source, payload):
        source.write_bytes(payload)
        with self.assertRaisesRegex(SystemExit, 'ELF') as error:
            self.package()
        self.assertIn(str(source), str(error.exception))
        self.assertFalse(self.asset.exists())
        self.assertFalse(self.asset.with_suffix('.zip.sha256').exists())

    def test_replaced_source_cannot_change_the_verified_bytes(self):
        source = self.sources['arm64-v8a']
        original = source.read_bytes()
        read = Path.read_bytes

        def replace_after_read(path):
            payload = read(path)
            if path == source:
                source.write_bytes(library(*ABIS['x86_64']))
            return payload

        with patch.object(Path, 'read_bytes', replace_after_read):
            self.package()
        self.assertNotEqual(source.read_bytes(), original)
        with ZipFile(self.asset) as archive:
            self.assertEqual(archive.read('jniLibs/arm64-v8a/libmeowz_ffi.so'), original)


if __name__ == '__main__':
    unittest.main()
