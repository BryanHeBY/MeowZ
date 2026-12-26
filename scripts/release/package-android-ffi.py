"""Assemble the Full Android FFI ZIP from the four verified NDK jobs."""

import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

# EI_CLASS, e_machine for the four slots from build-android-ffi.sh.
ANDROID_ELF = {
    'arm64-v8a': (2, 183),
    'armeabi-v7a': (1, 40),
    'x86_64': (2, 62),
    'x86': (1, 3),
}


def verify_library(source, abi, payload, stamp):
    # Recheck the downloaded artifact's slot. The producer's NDK checks
    # (API, exports, dependencies and segment alignment) still apply.
    elf_class, machine = ANDROID_ELF[abi]
    header_size, size_offset = (64, 52) if elf_class == 2 else (52, 40)
    ident = b'\x7fELF' + bytes([elf_class, 1, 1])  # Little-endian, current version
    if len(payload) < header_size or not payload.startswith(ident):
        raise SystemExit(f'{source}: invalid or truncated ELF header for {abi}')
    kind, actual_machine, version = struct.unpack_from('<HHI', payload, 16)
    declared_size, = struct.unpack_from('<H', payload, size_offset)
    if (kind, actual_machine, version) != (3, machine, 1) or declared_size != header_size:
        raise SystemExit(f'{source}: expected an ELF shared object (ET_DYN) for {abi}')
    if payload.find(stamp, header_size) < 0:
        raise SystemExit(f'{source}: native version does not match the release source')


def main():
    incoming, output, label, version, sha = sys.argv[1:]
    root = Path.cwd()
    package = root / 'crates/meowz-ffi'
    incoming = Path(incoming)
    output = Path(output)
    abis = tuple(ANDROID_ELF)
    libraries = {abi: Path('jniLibs') / abi / 'libmeowz_ffi.so' for abi in abis}
    native = package / 'native/zerotier'
    pinned = re.search(r'^set\(zt_commit ([0-9a-f]{40})\)$', (native / 'CMakeLists.txt').read_text(), re.M)
    if not pinned:
        raise SystemExit('Missing the ZeroTier source revision')
    manifest = {
        'kernel_version': version,
        'kernel_commit': sha,
        'adapter_origin_commit': 'aff6dce71b97097a9350ebb1d1a3b0e3b605974a',
        'zerotier_source': f'https://github.com/zerotier/ZeroTierOne/tree/{pinned[1]}',
        'c_abi': '1.0',
        'zerotier_adapter_abi': '1.0',
        'scoped_dns_abi': '1.0',
        'variant': 'full',
        'minimum_android_api': 24,
        'abis': abis,
        'features': ['zerotier', 'scoped-dns-ffi'],
        'libraries': {},
    }
    stamp = f'meowz v{version}+{sha[:7]}\0'.encode()
    verified = []
    for abi, path in libraries.items():
        source = incoming / f'android-ffi-{abi}' / path
        entry = ZipInfo.from_file(source, path)
        payload = source.read_bytes()
        verify_library(source, abi, payload, stamp)
        manifest['libraries'][abi] = hashlib.sha256(payload).hexdigest()
        verified.append((entry, payload))
    output.mkdir(parents=True, exist_ok=True)
    asset = output / f'meowz-android-ffi-{label}-full.zip'
    with ZipFile(asset, 'w', ZIP_DEFLATED, compresslevel=6) as archive:
        # Keep the producer's file mode, but never reopen a verified library.
        for entry, payload in verified:
            archive.writestr(entry, payload, compress_type=ZIP_DEFLATED, compresslevel=6)
        for header in ('meowz_ffi.h', 'meowz_zerotier.h', 'meowz_scoped_dns_ffi.h'):
            archive.write(package / 'include' / header, 'include/' + header)
        archive.write(root / 'LICENSE', 'licenses/MeowZ.txt')
        archive.write(package / 'LICENSE.android', 'licenses/Android-adapter.txt')
        for license_file in sorted(native.glob('LICENSE*')):
            archive.write(license_file, 'licenses/' + license_file.name)
        archive.writestr('manifest.json', json.dumps(manifest, indent=2) + '\n')
    (asset.with_suffix('.zip.sha256')).write_text(f'{hashlib.sha256(asset.read_bytes()).hexdigest()}  {asset.name}\n')


if __name__ == '__main__':
    main()
