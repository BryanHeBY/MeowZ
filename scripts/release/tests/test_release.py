import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
JOBS = (
    'luci dashboard reality-vector-oracle lint test features msrv windows '
    'macos tproxy openwrt openwrt-apk size'
).split() + ['android-native / Android Full x86_64']


class ReleaseScripts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / 'source'
        self.repo.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.output = self.root / 'output'
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}',
                        GITHUB_REPOSITORY='test/meowz', GITHUB_OUTPUT=str(self.output),
                        GITHUB_STEP_SUMMARY=str(self.root / 'summary'),
                        GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REF='refs/heads/dev',
                        RELEASE_TAG='', PUBLISH_CRATES='false')

    def write_tool(self, name, body):
        tool = self.bin / name
        tool.write_text('#!/usr/bin/env python3\n' + body)
        tool.chmod(0o755)

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.repo, text=True,
                                       stderr=subprocess.PIPE).strip()

    def make_tag(self, notes='## [1.0.0]\n\nInitial release.\n'):
        self.git('init', '-b', 'main')
        self.git('config', 'user.email', 'ci@example.invalid')
        self.git('config', 'user.name', 'Release Tests')
        (self.repo / 'Cargo.toml').write_text('[workspace.package]\nversion = "1.0.0"\n')
        (self.repo / 'CHANGELOG.md').write_text(notes)
        self.git('add', 'Cargo.toml', 'CHANGELOG.md')
        self.git('commit', '-m', 'Release candidate')
        self.sha = self.git('rev-parse', 'HEAD')
        self.git('update-ref', 'refs/remotes/origin/main', self.sha)
        self.git('tag', '-am', 'fixture', 'v1.0.0')
        self.env['TEST_RUNS'] = json.dumps({'workflow_runs': [dict(
            id=10, run_attempt=2, html_url='https://example.invalid/run/10',
            head_sha=self.sha, head_branch='dev', event='push', conclusion='success')]})
        self.env['TEST_JOBS'] = json.dumps({'jobs': [dict(name=job, conclusion='success')
                                                    for job in JOBS]})
        self.write_tool('gh', '''import os, sys
if sys.argv[1:4] != ['api', '--method', 'GET']:
    sys.exit('unexpected gh command')
path = sys.argv[4]
if path.endswith('/workflows/test.yml/runs'):
    print(os.environ['TEST_RUNS'])
elif path.endswith('/runs/10/attempts/2/jobs'):
    print(os.environ['TEST_JOBS'])
else:
    sys.exit('unexpected API path: ' + path)
''')

    def run_script(self, name, *args, error=None):
        result = subprocess.run(['bash', str(SCRIPTS / name), *map(str, args)],
                                cwd=self.repo, env=self.env, capture_output=True,
                                text=True, timeout=10)
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr + result.stdout)
        return result

    def test_preview_uses_selected_commit_and_tag_rebuild_uses_tag(self):
        self.make_tag()
        self.git('commit', '--allow-empty', '-m', 'New development commit')
        preview_sha = self.git('rev-parse', 'HEAD')
        self.run_script('verify-release.sh')
        self.assertIn(f'source_sha={preview_sha}\n', self.output.read_text())
        self.assertIn('publish=false\n', self.output.read_text())
        self.output.unlink()
        self.git('update-ref', '-d', 'refs/remotes/origin/main')
        self.write_tool('gh', 'raise SystemExit("a preview should not query Test runs")\n')
        self.env['RELEASE_TAG'] = 'v1.0.0'
        self.run_script('verify-release.sh')
        self.assertIn(f'source_sha={self.sha}\n', self.output.read_text())
        self.assertIn('label=v1.0.0\n', self.output.read_text())
        self.assertIn('publish=false\n', self.output.read_text())

    def test_manual_publication_requires_matching_ref_and_green_main_history(self):
        self.make_tag()
        self.env.update(RELEASE_TAG='v1.0.0', PUBLISH_CRATES='true')
        self.run_script('verify-release.sh', error='must run from the selected tag')
        self.env['GITHUB_REF'] = 'refs/tags/v1.0.0'
        self.run_script('verify-release.sh')
        self.assertIn('publish=true\n', self.output.read_text())
        self.git('update-ref', '-d', 'refs/remotes/origin/main')
        self.run_script('verify-release.sh', error='outside main history')

    def test_tag_publish_rejects_skipped_ci_and_mismatched_version(self):
        self.make_tag()
        self.env.update(GITHUB_EVENT_NAME='push', GITHUB_REF='refs/tags/v1.0.0')
        jobs = json.loads(self.env['TEST_JOBS'])
        jobs['jobs'][-1]['conclusion'] = 'skipped'
        self.env['TEST_JOBS'] = json.dumps(jobs)
        self.run_script('verify-release.sh', error='No full Test run succeeded')
        self.git('tag', 'v1.0.1')
        self.env['GITHUB_REF'] = 'refs/tags/v1.0.1'
        self.run_script('verify-release.sh', error='does not match workspace version')

    def test_apple_runner_cancellation_only_is_admissible(self):
        self.make_tag()
        self.env.update(GITHUB_EVENT_NAME='push', GITHUB_REF='refs/tags/v1.0.0')
        runs = json.loads(self.env['TEST_RUNS'])
        runs['workflow_runs'][0]['conclusion'] = 'failure'
        self.env['TEST_RUNS'] = json.dumps(runs)
        jobs = json.loads(self.env['TEST_JOBS'])['jobs']
        jobs.append(dict(name='ios', conclusion='success'))
        for name in ('macos', 'ios'):
            with self.subTest(cancelled=name):
                job = next(job for job in jobs if job['name'] == name)
                job['conclusion'] = 'cancelled'
                self.env['TEST_JOBS'] = json.dumps({'jobs': jobs})
                self.run_script('verify-release.sh')
                job['conclusion'] = 'success'
        for name, conclusion in [('macos', 'failure'), ('ios', 'failure'),
                                 ('lint', 'cancelled'), ('android-native / Android Full x86_64', 'skipped'),
                                 ('tproxy', 'timed_out')]:
            with self.subTest(name=name, conclusion=conclusion):
                macos = next(job for job in jobs if job['name'] == 'macos')
                macos['conclusion'] = 'cancelled'
                job = next(job for job in jobs if job['name'] == name)
                job['conclusion'] = conclusion
                self.env['TEST_JOBS'] = json.dumps({'jobs': jobs})
                self.run_script('verify-release.sh', error='No full Test run succeeded')
                job['conclusion'] = 'success'
                macos['conclusion'] = 'success'

    def test_tag_push_selects_stable_publication(self):
        self.make_tag()
        self.env.update(GITHUB_EVENT_NAME='push', GITHUB_REF='refs/tags/v1.0.0')
        self.run_script('verify-release.sh')
        self.assertIn(f'source_sha={self.sha}\n', self.output.read_text())
        self.assertIn('publish=true\n', self.output.read_text())

    def test_publication_requires_notes_in_the_tagged_commit(self):
        self.make_tag(notes='## [Unreleased]\n\nPending changes.\n')
        self.env.update(GITHUB_EVENT_NAME='push', GITHUB_REF='refs/tags/v1.0.0')
        (self.repo / 'CHANGELOG.md').write_text('## [1.0.0]\n\nUncommitted notes.\n')
        self.run_script('verify-release.sh', error='has no non-empty [1.0.0] section')
        self.assertFalse(self.output.exists())

    def test_asset_manifest_covers_nested_archives_and_detects_tampering(self):
        incoming = self.root / 'incoming'
        incoming.mkdir()
        tag = 'v1.0.1'
        linux = f'meowz-{tag}-x86_64-unknown-linux-gnu.tar.gz'
        windows = f'meowz-{tag}-x86_64-pc-windows-msvc.zip'
        for index, name in enumerate([linux, windows, f'meowz-android-ffi-{tag}-full.zip',
                                      'meowz_1.0.1_x86_64.ipk', 'luci-app-meowz_1.0.1_all.apk']):
            nested = incoming / str(index)
            nested.mkdir()
            payload = name.encode()
            (nested / name).write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            line = f'{digest} *{name}\r\n' if name == windows else f'{digest}  {name}\n'
            (nested / (name + '.sha256')).write_bytes(line.encode())
        dist = self.root / 'dist'
        self.run_script('stage-assets.sh', incoming, dist, tag, '1.0.1')
        subprocess.run(['sha256sum', '-c', 'SHA256SUMS'], cwd=dist,
                       check=True, capture_output=True)
        checksum = (dist / (windows + '.sha256')).read_bytes()
        self.assertEqual(checksum, f'{hashlib.sha256(windows.encode()).hexdigest()}  {windows}\n'.encode())
        self.assertEqual((dist / 'version.txt').read_bytes(), b'1.0.1\n')
        rebuild = self.root / 'rebuild'
        self.run_script('stage-assets.sh', incoming, rebuild, tag)
        self.assertFalse((rebuild / 'version.txt').exists())
        (incoming / '0' / linux).write_bytes(b'modified')
        self.run_script('stage-assets.sh', incoming, self.root / 'bad', tag, error='incorrect')

    def test_asset_staging_rejects_inconsistent_archive_names_and_versions(self):
        incoming = self.root / 'incoming'
        incoming.mkdir()
        for index, name in enumerate([
            'meowz-v1.0.0-x86_64-unknown-linux-gnu.tar.gz',
            'meowz-v1.0.1-x86_64-unknown-linux-gnu.zip',
            'meowz-v1.0.1-x86_64-pc-windows-msvc.tar.gz',
        ]):
            with self.subTest(name=name):
                archive = incoming / name
                archive.touch()
                self.run_script('stage-assets.sh', incoming, self.root / f'bad-{index}',
                                'v1.0.1', '1.0.1', error=f'Unexpected release asset: {archive}')
                archive.unlink()
        self.run_script('stage-assets.sh', incoming, self.root / 'bad-version',
                        'v1.0.1', '1.0.2', error='does not match published version')

    def test_asset_matrix_rejects_a_missing_pair_and_unknown_assets(self):
        incoming = self.root / 'incoming'
        incoming.mkdir()
        label = 'preview-abcdef0'
        version = '1.4.2'
        workflow = SCRIPTS.parents[1] / '.github/workflows/build.yml'
        targets = re.findall(r'^          - target: (\S+)$', workflow.read_text(), re.MULTILINE)
        self.assertEqual(len(targets), 12)
        names = [
            f'meowz-{label}-{target}.' + ('zip' if 'windows' in target else 'tar.gz')
            for target in targets
        ]
        arches = ['x86_64', 'aarch64_generic', 'aarch64_cortex-a53',
                  'aarch64_cortex-a72', 'aarch64_cortex-a76']
        for suffix, release in [('ipk', '1'), ('apk', 'r1')]:
            names += [f'meowz_{version}-{release}_{arch}.{suffix}' for arch in arches]
            names += [f'luci-app-meowz_{version}-{release}_all.{suffix}']
        android = f'meowz-android-ffi-{label}-full.zip'
        names.append(android)

        def write_pair(directory, name):
            payload = name.encode()
            (directory / name).write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            (directory / f'{name}.sha256').write_text(f'{digest}  {name}\n')

        for name in names:
            write_pair(incoming, name)
        dist = self.root / 'complete'
        self.run_script('stage-assets.sh', incoming, dist, label, '', version, 'true')
        self.assertEqual(len((dist / 'SHA256SUMS').read_text().splitlines()), 25)
        self.assertFalse((dist / 'version.txt').exists())

        missing = f'meowz-{label}-x86_64-unknown-linux-gnu.tar.gz'
        (incoming / missing).unlink()
        (incoming / f'{missing}.sha256').unlink()
        output = self.root / 'missing'
        self.run_script('stage-assets.sh', incoming, output, label, '', version, 'true',
                        error=f'Missing release asset: {missing}')
        self.assertFalse(output.exists())
        write_pair(incoming, missing)

        alternate = incoming / 'alternate'
        alternate.mkdir()
        write_pair(alternate, missing)
        self.run_script('stage-assets.sh', incoming, self.root / 'duplicate', label, '',
                        version, 'true', error='Duplicate release asset:')
        for file in alternate.iterdir():
            file.unlink()

        extra = f'meowz-{label}-s390x-unknown-linux-gnu.tar.gz'
        write_pair(incoming, extra)
        self.run_script('stage-assets.sh', incoming, self.root / 'unexpected', label, '',
                        version, 'true', error='outside the release asset matrix')
        (incoming / extra).unlink()
        (incoming / f'{extra}.sha256').unlink()

        (incoming / android).unlink()
        (incoming / f'{android}.sha256').unlink()
        dist = self.root / 'without-android'
        self.run_script('stage-assets.sh', incoming, dist, label, '', version, 'false')
        self.assertEqual(len((dist / 'SHA256SUMS').read_text().splitlines()), 24)

    def test_asset_staging_rejects_old_openwrt_package_names(self):
        incoming = self.root / 'incoming'
        incoming.mkdir()
        (incoming / 'luci-app-meow_1.0.1_all.ipk').touch()
        self.run_script('stage-assets.sh', incoming, self.root / 'dist', 'v1.0.1',
                        error='Unexpected OpenWrt package name')

    def test_publish_skips_registry_versions_and_uses_locked_publish(self):
        self.make_tag()
        self.env['PUBLISH_LOG'] = str(self.root / 'published')
        order = ('meowz-common meowz-trie meowz-anytls meowz-lwip meowz-wireguard '
                 'meowz-wgstack meowz-transport meowz-rules meowz-module meowz-quickjs meowz-http meowz-dns meowz-proxy '
                 'meowz-config meowz-tunnel meowz-listener meowz-api meowz').split()
        self.write_tool('cargo', '''import os, sys
assert sys.argv[2] == '--locked'
if sys.argv[1] == 'pkgid':
    print('path+file:///workspace/crates/meowz#1.0.0')
elif sys.argv[1] == 'publish':
    with open(os.environ['PUBLISH_LOG'], 'a') as log:
        print(sys.argv[-1], file=log)
else:
    sys.exit(1)
''')
        self.write_tool('curl', '''import json, os, sys
from pathlib import Path
crate = sys.argv[-1].rsplit('/', 1)[-1]
if os.environ.get('FAIL_INDEX'):
    print(503)
    sys.exit(0)
log = Path(os.environ['PUBLISH_LOG'])
if crate == 'meowz-common' or (log.is_file() and crate in log.read_text().splitlines()):
    Path(sys.argv[sys.argv.index('--output') + 1]).write_text(json.dumps({'vers': '1.0.0', 'yanked': False}))
    print(200)
else:
    print(404)
''')
        log = Path(self.env['PUBLISH_LOG'])
        self.env['FAIL_INDEX'] = 'true'
        self.run_script('publish-crates.sh', 'v1.0.0', error='HTTP 503')
        self.assertFalse(log.exists())
        del self.env['FAIL_INDEX']
        self.run_script('publish-crates.sh', 'v1.0.0', '--check')
        self.assertEqual(self.output.read_text(), 'needs_publish=true\n')
        self.assertFalse(log.exists())
        self.run_script('publish-crates.sh', 'v1.0.0')
        self.run_script('publish-crates.sh', 'v1.0.0')
        self.assertEqual(log.read_text().splitlines(), order[1:])
        self.output.unlink()
        self.run_script('publish-crates.sh', 'v1.0.0', '--check')
        self.assertEqual(self.output.read_text(), 'needs_publish=false\n')

    def test_publish_needs_a_clean_checkout_of_the_tag(self):
        self.make_tag()
        (self.repo / 'new-file').write_text('local change')
        self.run_script('publish-crates.sh', 'v1.0.0', error='clean worktree')
        (self.repo / 'new-file').unlink()
        self.git('commit', '--allow-empty', '-m', 'Ahead of release')
        self.run_script('publish-crates.sh', 'v1.0.0', error='clean worktree')


if __name__ == '__main__':
    # The preflight job invokes this file directly, without test discovery.
    from test_package_android_ffi import AndroidPackage

    unittest.main()
