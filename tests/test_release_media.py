import hashlib
import importlib.util
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'verify_release_media', Path(__file__).resolve().parents[1] / 'scripts/verify_release_media.py')
media = importlib.util.module_from_spec(spec)
spec.loader.exec_module(media)


class ReleaseMediaTests(unittest.TestCase):
    def test_checksums_accept_only_both_requested_basenames_once(self):
        package = f"{'a'*64}  runtime.deb\n"
        image = f"{'b'*64} *image.iso\n"
        expected = {'runtime.deb', 'image.iso'}
        self.assertEqual(media.checksums((package + image).encode(), expected),
                         {'runtime.deb': 'a'*64, 'image.iso': 'b'*64})
        for manifest in (package, package + image + package,
                         package + image.replace('image.iso', '../image.iso'),
                         package + image.replace('image.iso', 'old.iso')):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                media.checksums(manifest.encode(), expected)

    @unittest.skipUnless(shutil.which('gpg') and shutil.which('gpgv'), 'GnuPG tools required')
    def test_authentic_media_and_rejects_bad_key_payload_and_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root/'gpg'
            home.mkdir(mode=0o700)
            command = ['gpg', '--batch', '--homedir', str(home)]

            def gpg(*args):
                return subprocess.run(command + list(args), capture_output=True, check=True,
                                      timeout=20).stdout

            gpg('--pinentry-mode', 'loopback', '--passphrase', '', '--quick-generate-key',
                'mano CI release test', 'ed25519', 'sign', '1d')
            lines = gpg('--with-colons', '--list-keys').decode().splitlines()
            fingerprint = next(line.split(':')[9] for line in lines if line.startswith('fpr:'))
            keyring = root/'trusted.gpg'
            keyring.write_bytes(gpg('--export', fingerprint))
            manifest, signature = root/'SHA256SUMS', root/'SHA256SUMS.sig'
            package, image = root/'runtime.deb', root/'image.iso'
            package.write_bytes(b'fixture package')
            image.write_bytes(b'fixture image')
            entries = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (package, image)}
            data = ''.join(f'{digest}  {name}\n' for name, digest in entries.items()).encode()
            manifest.write_bytes(data)
            gpg('--pinentry-mode', 'loopback', '--passphrase', '', '--digest-algo', 'SHA256',
                '--output', str(signature), '--detach-sign', str(manifest))
            options = dict(manifest=manifest, signature=signature, keyring=keyring,
                           fingerprint=fingerprint, package=package, image=image)
            self.assertEqual(media.verify(**options), entries)
            with self.assertRaisesRegex(ValueError, 'release key'):
                media.verify(**(options | dict(fingerprint='0'*len(fingerprint))))
            manifest.write_bytes(data.replace(b'image.iso', b'other.iso'))
            with self.assertRaisesRegex(ValueError, 'release key'):
                media.verify(**options)
            manifest.write_bytes(data)
            image.write_bytes(b'damaged image')
            with self.assertRaisesRegex(ValueError, 'Checksum mismatch'):
                media.verify(**options)
            image.unlink()
            image.symlink_to(package)
            with self.assertRaises(OSError):
                media.verify(**options)
