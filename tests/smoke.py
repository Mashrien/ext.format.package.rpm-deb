#!/usr/bin/env python3
"""Focused native-ABI smoke test. Uses isolated temporary files; no desktop or installed host changes."""
import ctypes
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

PLUGIN = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / 'MNX_Builds/ext.format.package.rpm-deb/linux-x64/ext.format.package.rpm-deb.mnxp')
lib = ctypes.CDLL(str(PLUGIN))
P = ctypes.c_void_p
I = ctypes.c_int
L = ctypes.c_int64
CANCEL = ctypes.CFUNCTYPE(I, P)
lib.mnx_plugin_abi_version.restype = ctypes.c_uint
lib.mnx_plugin_request.argtypes = [P, I, P, P, ctypes.POINTER(P), ctypes.POINTER(I)]
lib.mnx_plugin_read_entry.argtypes = [P, I, P, P, P, I, ctypes.POINTER(P), ctypes.POINTER(I)]
lib.mnx_plugin_open_entry_stream.argtypes = [P, I, P, P, ctypes.POINTER(P), ctypes.POINTER(P), ctypes.POINTER(I)]
lib.mnx_plugin_read_entry_at.argtypes = [P, L, P, I, P, P, ctypes.POINTER(I)]
lib.mnx_plugin_close_entry_stream.argtypes = [P]
lib.mnx_plugin_release.argtypes = [P]
checks = 0


def payload(operation, **kwargs):
    request = dict(operation=operation, hostVersion='3.0.0', minPluginVersion='1.0.0', maxPluginVersion='2.0.999')
    request.update(kwargs)
    return json.dumps(request).encode()


def decode(status, ptr, size):
    assert status == 0, f'Native status {status}'
    try:
        return json.loads(ctypes.string_at(ptr, size.value))
    finally:
        lib.mnx_plugin_release(ptr)


def invoke(operation, cancel=None, **kwargs):
    raw = payload(operation, **kwargs)
    response, size = P(), I()
    return decode(lib.mnx_plugin_request(raw, len(raw), cancel, None, ctypes.byref(response), ctypes.byref(size)), response, size)


def ok(operation, **kwargs):
    global checks
    result = invoke(operation, **kwargs)
    assert not result.get('error') and not result.get('cancelled'), result
    checks += 1
    return result


def bad(operation, **kwargs):
    global checks
    result = invoke(operation, **kwargs)
    assert result.get('error'), result
    checks += 1
    return result


def listing(archive):
    return {e['path']: e for e in ok('open', archivePath=str(archive))['entries']}


def preview(archive, name, content):
    global checks
    raw = payload('read', archivePath=str(archive), entryPath=name, entrySize=len(content))
    response, size = P(), I()
    wanted = min(len(content), 997)
    buffer = ctypes.create_string_buffer(wanted)
    result = decode(lib.mnx_plugin_read_entry(raw, len(raw), None, None, buffer, wanted, ctypes.byref(response), ctypes.byref(size)), response, size)
    assert not result.get('error'), result
    assert result['bytesRead'] == wanted and buffer.raw == content[:wanted]
    raw = payload('openEntryStream', archivePath=str(archive), entryPath=name, entrySize=len(content))
    stream = P()
    result = decode(lib.mnx_plugin_open_entry_stream(raw, len(raw), None, None, ctypes.byref(stream), ctypes.byref(response), ctypes.byref(size)), response, size)
    assert not result.get('error') and stream.value, result
    try:
        for offset in [0, max(0, len(content) - 123), 13, 0, len(content), len(content) + 100]:
            count = I()
            buffer = ctypes.create_string_buffer(197)
            status = lib.mnx_plugin_read_entry_at(stream, offset, buffer, 197, None, None, ctypes.byref(count))
            assert status == 0
            assert buffer.raw[:count.value] == content[offset:offset + 197]
        cancelled = CANCEL(lambda state: 1)
        count = I()
        assert lib.mnx_plugin_read_entry_at(stream, 0, buffer, 197, cancelled, None, ctypes.byref(count)) == 2
        assert count.value == 0
    finally:
        lib.mnx_plugin_close_entry_stream(stream)
    checks += 1


def native_stream_error(archive, name, wrong_size):
    global checks
    raw = payload('openEntryStream', archivePath=str(archive), entryPath=name, entrySize=wrong_size)
    response, size, stream = P(), I(), P()
    result = decode(lib.mnx_plugin_open_entry_stream(raw, len(raw), None, None, ctypes.byref(stream), ctypes.byref(response), ctypes.byref(size)), response, size)
    assert result.get('error') and not stream.value, result
    checks += 1


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


assert lib.mnx_plugin_abi_version() == 1
assert ok('describe')['format']['id'] == 'package.rpm-deb'
ok('negotiate')
with tempfile.TemporaryDirectory(prefix='mnx-package-smoke-') as temporary:
    root = Path(temporary)
    tree = root / 'tree'
    (tree / 'DEBIAN').mkdir(parents=True)
    (tree / 'usr/share/mnx').mkdir(parents=True)
    content = ('Unicode λ payload\n' * 2000).encode()
    source = tree / 'usr/share/mnx/hello space.txt'
    source.write_bytes(content)
    control = 'Package: mnx-smoke\nVersion: 1.2-3\nArchitecture: all\nMaintainer: MNX Test <test@example.invalid>\nDescription: Isolated package smoke\n'
    (tree / 'DEBIAN/control').write_text(control)
    script = tree / 'DEBIAN/postinst'
    script.write_text('#!/bin/sh\nexit 0\n')
    script.chmod(0o755)
    added = root / 'new.txt'
    added.write_bytes(b'new package file')
    replacement = root / 'replacement.txt'
    replacement.write_bytes(b'replacement package content')
    for extension in ['deb', 'rpm']:
        archive = root / ('created.' + extension)
        sources = [str(tree / 'usr')]
        if extension == 'deb':
            sources.append(str(tree / 'DEBIAN'))
        ok('create', archivePath=str(archive), sources=sources)
        assert listing(archive)['usr/share/mnx/hello space.txt']['size'] == len(content)
        preview(archive, 'usr/share/mnx/hello space.txt', content)
        native_stream_error(archive, 'usr/share/mnx/hello space.txt', len(content) + 1)
        destination = root / ('extracted-' + extension)
        ok('extract', archivePath=str(archive), outputs=[dict(entryPath='usr/share/mnx/hello space.txt', destination=str(destination))])
        assert destination.read_bytes() == content
        ok('add', archivePath=str(archive), folder='usr/share/mnx', sources=[str(added)])
        ok('replace', archivePath=str(archive), entryPath='usr/share/mnx/hello space.txt', sources=[str(replacement)])
        ok('delete', archivePath=str(archive), entryPaths=['usr/share/mnx/new.txt'])
        preview(archive, 'usr/share/mnx/hello space.txt', replacement.read_bytes())
        if extension == 'deb':
            assert b'mnx-smoke' in run('dpkg-deb', '-f', str(archive), 'Package')
            extracted = root / 'deb-oracle'
            run('dpkg-deb', '-R', str(archive), str(extracted))
            assert (extracted / 'usr/share/mnx/hello space.txt').read_bytes() == replacement.read_bytes()
            assert (extracted / 'DEBIAN/postinst').read_bytes() == script.read_bytes()
            assert (extracted / 'DEBIAN/postinst').stat().st_mode & 0o111
            sums = (extracted / 'DEBIAN/md5sums').read_text()
            assert hashlib.md5(replacement.read_bytes()).hexdigest() in sums
        else:
            assert b'mnx-package' in run('rpm', '-qp', '--queryformat', '%{NAME}', str(archive))
            assert b'hello space.txt' in run('rpm', '-qpl', str(archive))
            assert b'OK' in run('rpm', '-K', '--nosignature', str(archive))
        before = archive.read_bytes()
        cancelled = CANCEL(lambda state: 1)
        result = invoke('delete', archivePath=str(archive), entryPaths=['usr/share/mnx/hello space.txt'], cancel=cancelled)
        assert result.get('cancelled') and archive.read_bytes() == before
        bad('extract', archivePath=str(archive), outputs=[dict(entryPath='usr/share/mnx/hello space.txt', destination=str(archive))], overwrite=True)
        assert archive.read_bytes() == before

    # One independent dpkg-generated XZ fixture verifies the non-BCL codec path.
    (tree / 'usr/share/mnx/safe-link').symlink_to('hello space.txt')
    standard = root / 'system.deb'
    run('dpkg-deb', '-Zxz', '--build', str(tree), str(standard))
    preview(standard, 'usr/share/mnx/hello space.txt', content)
    preview(standard, 'usr/share/mnx/safe-link', b'hello space.txt')
    ok('add', archivePath=str(standard), sources=[str(added)], folder='usr/share/mnx')
    copied = root / 'system-deb-unpack'
    run('dpkg-deb', '-x', str(standard), str(copied))
    assert (copied / 'usr/share/mnx/safe-link').is_symlink()
    assert (copied / 'usr/share/mnx/safe-link').read_bytes() == content

    # Independent RPM metadata fixture, including a retained post-install script.
    rpmdir = root / 'rpmbuild'
    for directory in ['BUILD', 'BUILDROOT', 'RPMS', 'SOURCES', 'SPECS', 'SRPMS']:
        (rpmdir / directory).mkdir(parents=True)
    spec = rpmdir / 'SPECS/smoke.spec'
    spec.write_text('''Name: mnx-oracle
Version: 1.0
Release: 1
Summary: Isolated MNX package fixture
License: MIT
BuildArch: noarch
%description
Isolated native package fixture.
%install
mkdir -p %{buildroot}/usr/share/mnx-oracle
printf 'external rpm payload' > %{buildroot}/usr/share/mnx-oracle/data.txt
ln -s data.txt %{buildroot}/usr/share/mnx-oracle/link
%post
exit 0
%files
/usr/share/mnx-oracle
''')
    run('rpmbuild', '-bb', '--define', '_topdir ' + str(rpmdir), '--define', '_rpmformat 4', '--define', '_binary_payload w9.gzdio', str(spec))
    external_rpm = next((rpmdir / 'RPMS').rglob('*.rpm'))
    assert listing(external_rpm)
    preview(external_rpm, 'usr/share/mnx-oracle/data.txt', b'external rpm payload')
    ok('add', archivePath=str(external_rpm), folder='usr/share/mnx-oracle', sources=[str(added)])
    assert b'exit 0' in run('rpm', '-qp', '--scripts', str(external_rpm))
    assert b'OK' in run('rpm', '-K', '--nosignature', str(external_rpm))

    damaged = root / 'damaged.deb'
    damaged.write_bytes(standard.read_bytes()[:-30])
    bad('open', archivePath=str(damaged))
    outside = root / 'outside'
    outside.mkdir()
    symlink = root / 'redirect'
    symlink.symlink_to(outside, target_is_directory=True)
    bad('extract', archivePath=str(standard), outputs=[dict(entryPath='usr/share/mnx/hello space.txt', destination=str(symlink / 'escape'))])
    assert not (outside / 'escape').exists()
    assert not list(root.glob('.mnx-package-*.tmp'))
print(f'PASS: one overall package smoke, {checks} native groups; dpkg-deb/rpm digest and metadata oracles.')
