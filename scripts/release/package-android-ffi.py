"""Assemble the Full Android FFI ZIP from the four verified NDK jobs."""

import hashlib
import json
from pathlib import Path
import re
import sys
from zipfile import ZIP_DEFLATED, ZipFile


def main():
    incoming, output, label, version, sha = sys.argv[1:]
    root = Path.cwd()
    package = root / 'crates/meowz-ffi'
    incoming = Path(incoming)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    abis = ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86')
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
    sources = {}
    for abi, path in libraries.items():
        source = incoming / f'android-ffi-{abi}' / path
        payload = source.read_bytes()
        if stamp not in payload:
            raise SystemExit(f'{source}: native version does not match the release source')
        manifest['libraries'][abi] = hashlib.sha256(payload).hexdigest()
        sources[abi] = source
    asset = output / f'meowz-android-ffi-{label}-full.zip'
    with ZipFile(asset, 'w', ZIP_DEFLATED, compresslevel=6) as archive:
        for abi, path in libraries.items():
            archive.write(sources[abi], path)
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
