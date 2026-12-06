#!/usr/bin/env python3
"""Verify the signed checksums of an explicitly selected runtime package and image."""

import argparse
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path


def regular_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, 'rb')
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise ValueError('Expected a regular file')
    return stream


def verify_signature(data, *, signature, keyring, fingerprint):
    if re.fullmatch(r'(?:[0-9A-F]{40}|[0-9A-F]{64})', fingerprint) is None:
        raise ValueError('Expected the full uppercase primary key fingerprint')
    with regular_file(signature) as stream:
        detached = stream.read(65537)
    if not 0 < len(detached) <= 65536:
        raise ValueError('Invalid detached signature size')
    with tempfile.TemporaryDirectory() as home:
        signature_copy = Path(home) / 'SHA256SUMS.sig'
        signature_copy.write_bytes(detached)
        check = subprocess.run(
            ['gpgv', '--homedir', home, '--keyring', str(keyring.resolve()),
             '--status-fd', '1', str(signature_copy), '-'],
            input=data, capture_output=True, timeout=30, check=False,
        )
    statuses = [line.split() for line in check.stdout.splitlines() if line.startswith(b'[GNUPG:] ')]
    valid = [args[2:] for args in statuses if args[1] == b'VALIDSIG']
    rejected = {b'EXPSIG', b'EXPKEYSIG', b'REVKEYSIG', b'BADSIG', b'ERRSIG', b'NO_PUBKEY'}
    if (check.returncode or len(valid) != 1 or any(args[1] in rejected for args in statuses)
            or len(valid[0]) != 10 or valid[0][-1] != fingerprint.encode()
            or valid[0][7] not in {b'8', b'9', b'10'}):
        raise ValueError('Checksum signature did not match the expected release key')


def checksums(data, expected):
    entries = {}
    for line in data.decode('ascii').splitlines():
        item = re.fullmatch(r'([0-9a-f]{64}) [ *]([a-zA-Z0-9_.~+-]{1,180})', line)
        if item is None or item[2] not in expected or item[2] in entries:
            raise ValueError('Unexpected checksum entry')
        entries[item[2]] = item[1]
    if set(entries) != expected:
        raise ValueError('Signed checksums must cover the selected package and image')
    return entries


def verify(*, manifest, signature, keyring, fingerprint, package, image):
    if package.suffix != '.deb' or image.suffix != '.iso':
        raise ValueError('Expected a Debian package and ISO image')
    with regular_file(manifest) as stream:
        data = stream.read(4097)
    if not 0 < len(data) <= 4096:
        raise ValueError('Invalid signed checksum file size')
    verify_signature(data, signature=signature, keyring=keyring, fingerprint=fingerprint)
    expected = checksums(data, {package.name, image.name})
    for artifact in (package, image):
        with regular_file(artifact) as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if digest != expected[artifact.name]:
            raise ValueError(f'Checksum mismatch for {artifact.name}')
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('manifest', 'signature', 'keyring', 'package', 'image'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--fingerprint', required=True)
    try:
        expected = verify(**vars(parser.parse_args()))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Release verification failed. {error}\n')
    for name in expected:
        print(f'Verified {name}')


if __name__ == '__main__':
    main()
