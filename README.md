# MNX RPM and Debian package plugin

Native MNXP ABI 1 plugin, release **1.0.0**, for MNX GUI/CLI **3.0.0–3.0.999**.
This is a package archive editor. It does not install packages, execute maintainer
scripts, resolve dependencies, or sign packages.

## Operations and layout

RPM v4 binary packages and Debian version-2 `.deb` packages support listing, browsing,
create, add, replace, delete, extraction, buffered preview and positional streaming.
Payload filenames appear relative to the package filesystem root. Debian control files,
maintainer scripts and metadata appear under `DEBIAN/`; for example `DEBIAN/control`,
`DEBIAN/postinst`, and `usr/share/example/data.txt`.

Creating a Debian package accepts a `DEBIAN` source directory containing normal control
metadata. If none is supplied, it creates a minimal `mnx-package`, version `1.0`,
architecture `all` control record. RPM creation similarly makes an unsigned
`mnx-package-1.0-1.noarch` package. Existing package identity, dependency declarations,
scriptlets and other non-file-indexed RPM header tags are retained. RPM header metadata
is preserved internally, not exposed as synthetic files for editing.

File contents, directories, Unix permission bits, numeric ownership IDs, owner names,
and modification times to whole seconds are retained. Archive symbolic links and TAR
hard links are preserved during rewrites. Because the host ABI has no link type, links
are displayed/read as their UTF-8 target text and are **extracted as ordinary text
files**, never as filesystem links. Replacing a displayed link changes it into a regular
file. RPM CPIO hard-link groups expose the real content at every path and are flattened
into separate regular files on rewrite. Source filesystem links and special files are
rejected. No package scripts are executed by any operation.

## Rewrites and integrity

- Debian output uses standard ar with `debian-binary`, `control.tar.gz`, `data.tar.gz`.
  The internal TAR writer uses GNU headers for compatibility with `dpkg-deb`, including
  long names. Control scripts and permissions survive. `DEBIAN/md5sums` and control
  `Installed-Size` are refreshed; the required control file cannot be deleted.
- RPM output uses v4 tagged headers and gzip-compressed newc CPIO. File name/directory
  arrays, sizes, modes, timestamps, links, owner names, file flags, verification flags,
  language/capability attributes and digests are rebuilt or mapped by pathname.
  Retained SELinux file contexts are mapped by pathname. File digests use SHA256.
  Payload SHA256, header SHA256/SHA1 and header-plus-payload MD5 are refreshed.
- Every RPM rewrite is **unsigned**. OpenPGP, per-file/verity signature data and stale
  payload digests are not copied to the rebuilt package. The signature header contains
  integrity digests only. Source signatures are not cryptographically authenticated.
- Containers, CPIO and TAR parsing are internal C#. TAR header checksums, CPIO CRC
  records, declared lengths, RPM header/payload SHA256 when present, and file digests
  are checked. Gzip validates CRC32 and size independently, detecting missing trailers.
- Edits use a same-directory, exclusively created staging file, flush it, reopen it
  for structural/content validation, then atomically rename it. Failure or cancellation
  before commit leaves the original untouched. Source size/time snapshots and the
  original package size/time are checked; other MNX writers coordinate through a mutex.
- Extraction stages each file before committing it. Existing files survive cancellation
  during their decode; earlier outputs in a multi-file extraction can already have
  committed. Created directories may remain after cancellation. Archive paths and every
  existing output ancestor are checked against traversal and symbolic links; output
  aliases to the source package are rejected. These checks assume another process is
  not maliciously replacing directory components concurrently.

Package semantics still belong to the package author: dependencies, provides, conffiles,
triggers and scripts are retained rather than inferred from replacement executable bytes.
Review those declarations before distributing or installing an edited package.

## Streaming and dependencies

Preview/list operations **do not extract to temporary files**. They index metadata and
retain a bounded replay decoder. Forward reads reuse decoder state; backward reads
reopen/replay the compressed payload. Member factories share a synchronized decoder,
so sequential reading/rebuilding avoids decompressing from the beginning for every file.
Metadata, codec dictionary state and a 64–128 KiB copy buffer are kept in memory, not whole payloads. Compressed
preview startup validates the payload first and can therefore be expensive on large files.

The BCL supplies gzip and TAR writing. The sole package dependency, **SharpCompress
1.0.0**, provides managed XZ, LZMA, BZip2 and Zstandard decoding, which the .NET BCL does
not provide. It is used only for those codecs; container/editing logic remains internal.
NativeAOT embeds the needed code, so no external compression command or codec DLL is
needed. Writes deliberately use BCL gzip. SharpCompress's MIT license is included in
`THIRD-PARTY.txt` and embedded in the binary. This project's adapted archive scaffolding
is GPL-3.0-only; see `LICENSE`.

## Deliberate format limits

- RPM v4/newc or CRC CPIO; RPM v6/`07070X`, large-file payload entries over 4 GiB minus
  one byte, devices/FIFOs/sockets and unsupported digest algorithms are rejected.
- Source RPMs, RPM ghost entries/catalogues not represented fully in CPIO, and unusual
  indexed xattr layouts can be browsed but are marked read-only. Header/script metadata
  is retained without promising a new package's dependencies match changed payloads.
- Debian normal ar only. Unknown extra ar members make the archive read-only so edits
  cannot silently discard them. A real payload path named `DEBIAN` conflicts with the
  reserved metadata namespace and is rejected.
- TAR V7/USTAR/GNU/PAX headers can be read; sparse/ACL/xattr extensions and special files
  are rejected. Arbitrary PAX attributes and subsecond timestamps are not preserved.
- Gzip payloads must be single-member streams. Unsupported codec/layout combinations
  return errors before committing an edit.
- Host limits: 250,000 entries including inferred folders; 4,096 path characters;
  128 levels; 255 characters per component; 64 MiB JSON responses; 512 MiB buffered
  previews. Streaming is not limited to 512 MiB. TAR metadata is limited to 1 MiB per
  extended header and retained globals; RPM tagged headers to 64 MiB of data; Debian
  control text to 8 MiB. Input path encodings must be UTF-8.

## Build and check

```sh
./build.sh
python3 tests/smoke.py
```

Default output: `../MNX_Builds/ext.format.package.rpm-deb/linux-x64/ext.format.package.rpm-deb.mnxp`.
Build intermediates are inside that plugin's `.build/` output subtree. Linux requires
.NET 10 and its NativeAOT C toolchain. The NativeAOT compiler pack minimum is 10.0.14.
The existing x64 template's explicit `x86-64-v3` ISA is retained.

`build.ps1` builds `win-x64` on Windows with its NativeAOT prerequisites. Both scripts
accept runtime, output-directory and working-directory overrides. Windows has not been
built or runtime-tested here.

The smoke script is one consolidated native-ABI check, using isolated temporary packages
and `dpkg-deb`/`rpm`/`rpmbuild` only as independent oracles. It covers both formats' edits,
Unicode/spaces, previews, extraction, digest consistency, retained scripts/links/modes,
one XZ input, cancellation and unsafe destination rejection. It never installs a package
or starts a desktop GUI.

Format references: [Debian deb(5)](https://manpages.debian.org/unstable/dpkg-dev/deb.5.en.html),
[RPM tag definitions](https://github.com/rpm-software-management/rpm/blob/master/include/rpm/rpmtag.h),
[RPM format generations](https://rpm-software-management.github.io/rpm/manual/format_v6.html),
[.NET TAR checksum version boundary](https://learn.microsoft.com/en-us/dotnet/core/compatibility/core-libraries/11/tar-checksum-validation).

## Host compatibility and build numbering

This revision targets MNXArchiver **3.1** and `mnx` **1.4** (host contract 3.1). `mnxi` does not load archive modules. Release 1.1.0 uses an automatically incremented fourth version component from `BuildNumber.txt`; the native descriptor reports that exact assembly version. A normal project build or publish reserves a new counter. Set `PluginBuildNumber` explicitly only when reproducing an already reserved release across platforms.
