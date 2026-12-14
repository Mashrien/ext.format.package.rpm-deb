using System.Formats.Tar;
using System.Globalization;
using System.Text;

namespace Mnx.Packages;

/// <summary>Checks TAR checksums and framing independently of the .NET 10 TAR reader.</summary>
internal static class TarPayload {
    private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    private const int MetadataLimit = 1024 * 1024;

    internal static List<Member> Read(Func<Stream> open, ReplaySource replay, string prefix, Action check) {
        using Stream stream = open();
        PayloadInput input = new PayloadInput(stream, check);
        List<Member> entries = new List<Member>();
        Dictionary<string, string> global = new Dictionary<string, string>(StringComparer.Ordinal);
        Dictionary<string, string>? local = null;
        string? longName = null;
        string? longLink = null;
        byte[] header = new byte[512];
        int headers = 0;
        while (true) {
            check();
            input.ReadExactly(header);
            if (++headers > PluginProtocol.MaxEntries * 4) {
                throw new InvalidDataException("Too many TAR headers.");
                }
            if (!header.AsSpan().ContainsAnyExcept((byte)0)) {
                input.ReadExactly(header);
                if (header.AsSpan().ContainsAnyExcept((byte)0) || local is not null || longName is not null || longLink is not null) {
                    throw new InvalidDataException("The TAR end marker is incomplete.");
                    }
                input.ZeroTail();
                return entries;
                }
            ValidateHeader(header);
            long size = Number(header.AsSpan(124, 12));
            byte type = header[156];
            if (type is (byte)'x' or (byte)'g' or (byte)'L' or (byte)'K') {
                if (size > MetadataLimit) {
                    throw new InvalidDataException("A TAR extension exceeds the metadata limit.");
                    }
                byte[] bytes = new byte[(int)size];
                input.ReadExactly(bytes);
                input.Align(512);
                if (type == (byte)'g') {
                    Merge(global, ParsePax(bytes));
                    if (global.Sum(item => (long)item.Key.Length + item.Value.Length) > MetadataLimit) {
                        throw new InvalidDataException("Global PAX metadata exceeds the limit.");
                        }
                    }
                else if (type == (byte)'x') {
                    if (local is not null) {
                        throw new InvalidDataException("Consecutive PAX records are unsupported.");
                        }
                    local = ParsePax(bytes);
                    }
                else if (type == (byte)'L') {
                    longName = Text(bytes).TrimEnd('\n');
                    }
                else {
                    longLink = Text(bytes).TrimEnd('\n');
                    }
                continue;
                }
            Dictionary<string, string> attributes = new Dictionary<string, string>(global, StringComparer.Ordinal);
            if (local is not null) {
                Merge(attributes, local);
                }
            if (attributes.Keys.Any(key => key.StartsWith("GNU.sparse", StringComparison.Ordinal)
                || key.StartsWith("SCHILY.", StringComparison.Ordinal) || key.StartsWith("LIBARCHIVE.", StringComparison.Ordinal))) {
                throw new NotSupportedException("Sparse files, ACLs, and xattrs in package TAR payloads are unsupported.");
                }
            string? extended = attributes.GetValueOrDefault("path") ?? longName;
            string name = extended ?? Text(header.AsSpan(0, 100));
            if (extended is null && header.AsSpan(257, 6).SequenceEqual("ustar\0"u8)) {
                string parent = Text(header.AsSpan(345, 155));
                if (parent.Length > 0) {
                    name = parent + "/" + name;
                    }
                }
            name = PackageStreams.MemberName(name);
            bool directory = type == (byte)'5';
            bool link = type is (byte)'1' or (byte)'2';
            if (!directory && !link && type is not 0 and not (byte)'0') {
                throw new NotSupportedException("Only regular files, directories and links are supported in package TAR payloads.");
                }
            if (attributes.TryGetValue("size", out string? sizeText)) {
                size = DecimalNumber(sizeText);
                }
            if ((directory || link) && size != 0) {
                throw new InvalidDataException("A TAR directory or link has an unexpected data payload.");
                }
            if (name.Length == 0 && !directory) {
                throw new InvalidDataException("A TAR file has an empty name.");
                }
            if (name.Length > 0) {
                long modified = Number(header.AsSpan(136, 12), signed: true);
                if (attributes.TryGetValue("mtime", out string? timeText)) {
                    modified = checked((long)decimal.Truncate(decimal.Parse(timeText, CultureInfo.InvariantCulture)));
                    }
                int mode = checked((int)Number(header.AsSpan(100, 8)) & 4095);
                uint uid = checked((uint)(attributes.TryGetValue("uid", out string? uidText) ? DecimalNumber(uidText) : Number(header.AsSpan(108, 8))));
                uint gid = checked((uint)(attributes.TryGetValue("gid", out string? gidText) ? DecimalNumber(gidText) : Number(header.AsSpan(116, 8))));
                string user = attributes.GetValueOrDefault("uname") ?? Text(header.AsSpan(265, 32));
                string group = attributes.GetValueOrDefault("gname") ?? Text(header.AsSpan(297, 32));
                long offset = input.Position;
                long length = size;
                Func<Stream> factory = () => new ReplaySlice(replay, offset, length);
                string? target = null;
                if (link) {
                    target = attributes.GetValueOrDefault("linkpath") ?? longLink ?? Text(header.AsSpan(157, 100));
                    if (target.Length == 0 || target.Length > PluginProtocol.MaxPathCharacters || target.Any(char.IsControl)) {
                        throw new InvalidDataException("A TAR link target is invalid.");
                        }
                    byte[] text = Utf8.GetBytes(target);
                    length = text.Length;
                    factory = () => new MemoryStream(text, writable: false);
                    }
                entries.Add(new Member(prefix + name, length, factory, directory, mode, modified, uid, gid,
                    user, group, target, type == (byte)'1'));
                if (entries.Count > PluginProtocol.MaxEntries) {
                    throw new InvalidDataException("Too many package entries.");
                    }
                }
            input.Skip(size);
            input.Align(512);
            local = null;
            longName = null;
            longLink = null;
            }
        }

    internal static void Write(Stream output, IEnumerable<Member> members, string prefix, Action check) {
        using CheckedOutput checkedOutput = new CheckedOutput(output, check);
        using TarWriter writer = new TarWriter(checkedOutput, TarEntryFormat.Gnu, leaveOpen: true);
        foreach (Member member in members) {
            check();
            string path = member.Path[prefix.Length..];
            if (path.Length == 0) {
                continue;
                }
            TarEntryType type = member.IsDirectory ? TarEntryType.Directory
                : member.LinkTarget is null ? TarEntryType.RegularFile
                : member.HardLink ? TarEntryType.HardLink : TarEntryType.SymbolicLink;
            GnuTarEntry entry = new GnuTarEntry(type, "./" + path) {
                Mode = (UnixFileMode)member.Permissions,
                ModificationTime = DateTimeOffset.FromUnixTimeSeconds(member.Modified),
                Uid = checked((int)member.Uid),
                Gid = checked((int)member.Gid),
                UserName = member.UserName,
                GroupName = member.GroupName,
                };
            if (member.LinkTarget is not null) {
                entry.LinkName = member.LinkTarget;
                }
            if (!member.IsDirectory && member.LinkTarget is null) {
                using Stream data = member.OpenRead();
                entry.DataStream = data;
                writer.WriteEntry(entry);
                }
            else {
                writer.WriteEntry(entry);
                }
            }
        }

    private static void ValidateHeader(ReadOnlySpan<byte> header) {
        long expected = Number(header.Slice(148, 8));
        long unsigned = 0;
        long signed = 0;
        for (int index = 0; index < header.Length; index++) {
            byte value = index is >= 148 and < 156 ? (byte)32 : header[index];
            unsigned += value;
            signed += unchecked((sbyte)value);
            }
        if (expected != unsigned && expected != signed) {
            throw new InvalidDataException("Invalid package TAR header checksum.");
            }
        }

    private static long Number(ReadOnlySpan<byte> bytes, bool signed = false) {
        long result = 0;
        if ((bytes[0] & 128) != 0) {
            bool negative = (bytes[0] & 64) != 0;
            if (negative && !signed) {
                throw new InvalidDataException("Negative TAR size or identifier.");
                }
            result = (bytes[0] & 127) - (negative ? 128 : 0);
            foreach (byte digit in bytes[1..]) {
                result = checked(result * 256 + digit);
                }
            return result;
            }
        bool ended = false;
        bool started = false;
        foreach (byte digit in bytes) {
            if (digit is 0 or 32) {
                ended |= started;
                continue;
                }
            if (ended || digit < '0' || digit > '7') {
                throw new InvalidDataException("Invalid TAR octal number.");
                }
            started = true;
            result = checked(result * 8 + digit - '0');
            }
        return result;
        }

    private static long DecimalNumber(string value) {
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long number)) {
            throw new InvalidDataException("Invalid PAX size or identifier.");
            }
        return number;
        }

    private static string Text(ReadOnlySpan<byte> bytes) {
        int end = bytes.IndexOf((byte)0);
        return Utf8.GetString(end < 0 ? bytes : bytes[..end]);
        }

    private static Dictionary<string, string> ParsePax(ReadOnlySpan<byte> bytes) {
        Dictionary<string, string> result = new Dictionary<string, string>(StringComparer.Ordinal);
        while (!bytes.IsEmpty) {
            int space = bytes.IndexOf((byte)' ');
            if (space <= 0 || space > 10
                || !int.TryParse(Utf8.GetString(bytes[..space]), NumberStyles.None, CultureInfo.InvariantCulture, out int length)
                || length <= space + 3 || length > bytes.Length || bytes[length - 1] != '\n') {
                throw new InvalidDataException("Invalid PAX extended record.");
                }
            ReadOnlySpan<byte> record = bytes.Slice(space + 1, length - space - 2);
            int equals = record.IndexOf((byte)'=');
            if (equals <= 0 || record.Contains((byte)0)) {
                throw new InvalidDataException("Invalid PAX attribute.");
                }
            result[Utf8.GetString(record[..equals])] = Utf8.GetString(record[(equals + 1)..]);
            bytes = bytes[length..];
            }
        return result;
        }

    private static void Merge(Dictionary<string, string> target, Dictionary<string, string> source) {
        foreach (KeyValuePair<string, string> pair in source) {
            if (pair.Value.Length == 0) {
                target.Remove(pair.Key);
                }
            else {
                target[pair.Key] = pair.Value;
                }
            }
        }
    }
