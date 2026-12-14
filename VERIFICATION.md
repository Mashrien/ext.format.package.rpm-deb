# Verification — Linux x64, 2026-12-14

The package implementation was completed, then checked in one consolidated native run.

- `./build.sh`: Release NativeAOT compilation succeeded with no compiler warnings/errors.
- `python3 tests/smoke.py`: **PASS: one overall package smoke, 30 native groups**.
- Both `.deb` and `.rpm`: create, list, extract, add, replace, delete, buffered reads,
  forward/backward positional stream reads, stale-size rejection, cancellation and
  original-package overwrite rejection.
- `dpkg-deb` read and unpacked generated/edited packages; file contents, postinst script,
  executable mode and regenerated MD5 records matched. A dpkg-created XZ package with
  a symbolic link was read and edited; the rewritten package retained the link.
- `rpm` queried generated filenames/identity and `rpm -K --nosignature` accepted the
  integrity digests. An independent `rpmbuild` v4 fixture retained its `%post` script and
  passed the same digest check after editing.
- Truncated package input and a symlink extraction ancestor were rejected.
- Fixtures stayed in isolated temporary directories. No package was installed, no
  maintainer script was run, no desktop GUI was launched and no installed host changed.

Output: `../MNX_Builds/ext.format.package.rpm-deb/linux-x64/ext.format.package.rpm-deb.mnxp`.
Windows build script supplied; Windows compilation/runtime behavior remains untested.

The smoke checks gzip and XZ paths. BZip2, standalone LZMA and Zstandard decoding are
implemented through the pinned managed codec dependency but were not runtime-tested in
this single consolidated check. Format limits are documented in `README.md`.
