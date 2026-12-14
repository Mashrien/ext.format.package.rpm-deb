using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Mnx.Packages;

internal static class DebFormat {
    private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

    internal static ArchiveView Open(ArchiveSession session, Action check) {
        FileStream file = session.File;
        file.Position = 8;
        int state = 0;
        bool rewrite = true;
        List<Member> members = new List<Member>();
        while (file.Position < file.Length) {
            check();
            byte[] header = new byte[60];
            file.ReadExactly(header);
            if (!header.AsSpan(58, 2).SequenceEqual("`\n"u8)) {
                throw new InvalidDataException("Invalid Debian ar header terminator.");
                }
            string name = Encoding.ASCII.GetString(header, 0, 16).TrimEnd(' ', '/');
            if (!long.TryParse(Encoding.ASCII.GetString(header, 48, 10).Trim(), NumberStyles.None,
                CultureInfo.InvariantCulture, out long length) || length > file.Length - file.Position) {
                throw new InvalidDataException("A Debian ar member exceeds the file.");
                }
            long offset = file.Position;
            if (state == 0) {
                if (name != "debian-binary" || length is < 4 or > 1024) {
                    throw new InvalidDataException("The first Debian member must be debian-binary.");
                    }
                byte[] version = new byte[(int)length];
                file.ReadExactly(version);
                if (!Encoding.ASCII.GetString(version).StartsWith("2.", StringComparison.Ordinal)) {
                    throw new NotSupportedException("Only Debian binary package version 2 is supported.");
                    }
                state = 1;
                }
            else if (state == 1 && (name == "control.tar" || name.StartsWith("control.tar.", StringComparison.Ordinal))) {
                ReadTar("control.tar", "DEBIAN/");
                state = 2;
                }
            else if (state == 2 && (name == "data.tar" || name.StartsWith("data.tar.", StringComparison.Ordinal))) {
                ReadTar("data.tar", "");
                state = 3;
                }
            else if (state == 3 || name.StartsWith('_')) {
                // Unknown ar members can be read safely but must not disappear during edits.
                rewrite = false;
                }
            else {
                throw new NotSupportedException("Unsupported Debian ar member ordering or name: " + name);
                }
            file.Position = offset + length;
            if ((length & 1) != 0 && file.ReadByte() != '\n') {
                throw new InvalidDataException("Invalid Debian ar padding.");
                }

            void ReadTar(string stem, string prefix) {
                string codec = name.Length == stem.Length ? "none" : name[(stem.Length + 1)..];
                Func<Stream> open = () => PackageStreams.Decode(new SliceStream(file, offset, length), codec);
                ReplaySource replay = new ReplaySource(open, check);
                session.Resources.Add(replay);
                List<Member> parsed = TarPayload.Read(open, replay, prefix, check);
                if (prefix.Length == 0 && parsed.Any(member => member.Path == "DEBIAN" || member.Path.StartsWith("DEBIAN/", StringComparison.Ordinal))) {
                    throw new NotSupportedException("The Debian payload collides with the reserved DEBIAN metadata directory.");
                    }
                members.AddRange(parsed);
                }
            }
        if (state != 3 || !members.Any(member => member.Path == "DEBIAN/control" && !member.IsDirectory && member.LinkTarget is null)) {
            throw new InvalidDataException("The Debian package lacks its control file or payload.");
            }
        members.Add(new Member("DEBIAN", 0, () => Stream.Null, true, 493));
        return new ArchiveView(members, rewrite);
        }

    internal static List<Member> Prepare(IReadOnlyList<Member> members, bool creating, Action check) {
        List<Member> result = members.Where(member => member.Path != "DEBIAN/md5sums" && member.Path != "DEBIAN/control").ToList();
        Member? control = members.FirstOrDefault(member => member.Path == "DEBIAN/control");
        if (control is null && !creating) {
            throw new InvalidDataException("DEBIAN/control is required and cannot be deleted.");
            }
        string text = control is null
            ? "Package: mnx-package\nVersion: 1.0\nArchitecture: all\nMaintainer: MNX package author\nDescription: Package created with MNX\n"
            : ReadText(control);
        Dictionary<string, string> fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in text.Split('\n')) {
            int colon = line.IndexOf(':');
            if (colon > 0 && !char.IsWhiteSpace(line[0])) {
                if (!fields.TryAdd(line[..colon], line[(colon + 1)..].Trim())) {
                    throw new InvalidDataException("Duplicate Debian control field.");
                    }
                }
            }
        foreach (string required in new[] { "Package", "Version", "Architecture", "Maintainer", "Description" }) {
            if (!fields.TryGetValue(required, out string? value) || value.Length == 0) {
                throw new InvalidDataException("Missing Debian control field: " + required);
                }
            }
        long installed = result.Where(member => !member.Path.StartsWith("DEBIAN/", StringComparison.Ordinal))
            .Sum(member => member.IsDirectory ? 1024 : checked((member.Length + 1023) / 1024 * 1024));
        List<string> lines = text.TrimEnd('\r', '\n').Split('\n').Where(line => !line.StartsWith("Installed-Size:", StringComparison.OrdinalIgnoreCase)).ToList();
        lines.Add("Installed-Size: " + (installed / 1024).ToString(CultureInfo.InvariantCulture));
        result.Add(Bytes("DEBIAN/control", Utf8.GetBytes(string.Join('\n', lines) + "\n"), control));
        StringBuilder checksums = new StringBuilder();
        foreach (Member member in result.Where(member => !member.IsDirectory && member.LinkTarget is null
            && !member.Path.StartsWith("DEBIAN/", StringComparison.Ordinal)).OrderBy(member => member.Path, StringComparer.Ordinal)) {
            check();
            checksums.Append(PackageHash.File(member, HashAlgorithmName.MD5, check)).Append("  ").Append(member.Path).Append('\n');
            }
        result.Add(Bytes("DEBIAN/md5sums", Utf8.GetBytes(checksums.ToString())));
        if (!result.Any(member => member.Path == "DEBIAN")) {
            result.Add(new Member("DEBIAN", 0, () => Stream.Null, true, 493));
            }
        return result.OrderBy(member => member.Path, StringComparer.Ordinal).ToList();
        }

    private static string ReadText(Member member) {
        if (member.IsDirectory || member.LinkTarget is not null || member.Length > 8 * 1024 * 1024) {
            throw new InvalidDataException("The Debian control file must be an ordinary bounded text file.");
            }
        using Stream stream = member.OpenRead();
        byte[] bytes = new byte[(int)member.Length];
        stream.ReadExactly(bytes);
        return Utf8.GetString(bytes).Replace("\r\n", "\n", StringComparison.Ordinal);
        }

    private static Member Bytes(string name, byte[] bytes, Member? original = null) {
        Member member = original ?? new Member(name, bytes.Length, () => Stream.Null);
        return member with { Length = bytes.Length, OpenRead = () => new MemoryStream(bytes, writable: false) };
        }

    internal static void Write(Stream output, IReadOnlyList<Member> members, Action check) {
        output.Write("!<arch>\n"u8);
        WriteAr(output, "debian-binary", stream => stream.Write("2.0\n"u8), check);
        WriteAr(output, "control.tar.gz", stream => {
            using GZipStream gzip = new GZipStream(stream, CompressionLevel.Optimal, leaveOpen: true);
            TarPayload.Write(gzip, members.Where(member => member.Path.StartsWith("DEBIAN/", StringComparison.Ordinal)), "DEBIAN/", check);
            }, check);
        WriteAr(output, "data.tar.gz", stream => {
            using GZipStream gzip = new GZipStream(stream, CompressionLevel.Optimal, leaveOpen: true);
            TarPayload.Write(gzip, members.Where(member => member.Path != "DEBIAN" && !member.Path.StartsWith("DEBIAN/", StringComparison.Ordinal)), "", check);
            }, check);
        }

    private static void WriteAr(Stream output, string name, Action<Stream> write, Action check) {
        check();
        long header = output.Position;
        output.Write(new byte[60]);
        long data = output.Position;
        write(output);
        long end = output.Position;
        long length = end - data;
        if (length > 9_999_999_999) {
            throw new NotSupportedException("A Debian ar member exceeds the decimal size field.");
            }
        string text = name.PadRight(16) + "0".PadRight(12) + "0".PadRight(6) + "0".PadRight(6)
            + "100644".PadRight(8) + length.ToString(CultureInfo.InvariantCulture).PadRight(10) + "`\n";
        output.Position = header;
        output.Write(Encoding.ASCII.GetBytes(text));
        output.Position = end;
        if ((length & 1) != 0) {
            output.WriteByte((byte)'\n');
            }
        }
    }
