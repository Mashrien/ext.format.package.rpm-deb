using System.Globalization;
using System.Text;

namespace Mnx.Packages;

internal static class CpioPayload {
    private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

    internal static List<Member> Read(Func<Stream> open, ReplaySource replay, Action check) {
        using Stream stream = open();
        PayloadInput input = new PayloadInput(stream, check);
        List<Member> members = new List<Member>();
        Dictionary<(uint Major, uint Minor, uint Inode), List<int>> groups = new Dictionary<(uint, uint, uint), List<int>>();
        byte[] header = new byte[110];
        while (true) {
            check();
            input.ReadExactly(header);
            bool crc = header.AsSpan(0, 6).SequenceEqual("070702"u8);
            if (!crc && !header.AsSpan(0, 6).SequenceEqual("070701"u8)) {
                throw new NotSupportedException("Only newc/CRC CPIO payloads are supported; RPM v6/large-file 07070X is unsupported.");
                }
            uint inode = Hex(header, 6);
            uint mode = Hex(header, 14);
            uint uid = Hex(header, 22);
            uint gid = Hex(header, 30);
            uint links = Hex(header, 38);
            uint modified = Hex(header, 46);
            long size = Hex(header, 54);
            uint major = Hex(header, 62);
            uint minor = Hex(header, 70);
            uint nameSize = Hex(header, 94);
            uint expected = Hex(header, 102);
            if (nameSize is < 1 or > 16384) {
                throw new InvalidDataException("Invalid CPIO pathname size.");
                }
            byte[] nameBytes = new byte[nameSize];
            input.ReadExactly(nameBytes);
            if (nameBytes[^1] != 0 || nameBytes.AsSpan(0, nameBytes.Length - 1).Contains((byte)0)) {
                throw new InvalidDataException("Invalid CPIO pathname termination.");
                }
            string name = Utf8.GetString(nameBytes, 0, nameBytes.Length - 1);
            input.Align(4);
            if (name == "TRAILER!!!") {
                if (size != 0) {
                    throw new InvalidDataException("Invalid CPIO trailer size.");
                    }
                input.ZeroTail();
                break;
                }
            name = PackageStreams.MemberName(name);
            uint type = mode & 0xf000;
            bool directory = type == 0x4000;
            bool symbolic = type == 0xa000;
            if (!directory && !symbolic && type != 0x8000) {
                throw new NotSupportedException("Devices, sockets and FIFOs in CPIO payloads are unsupported.");
                }
            if (directory && size != 0) {
                throw new InvalidDataException("A CPIO directory has a nonzero payload.");
                }
            long offset = input.Position;
            long length = size;
            Func<Stream> factory = () => new ReplaySlice(replay, offset, length);
            string? target = null;
            uint sum;
            if (symbolic) {
                if (size == 0 || size > 16384) {
                    throw new InvalidDataException("Invalid CPIO symbolic link target size.");
                    }
                byte[] bytes = new byte[(int)size];
                input.ReadExactly(bytes);
                target = Utf8.GetString(bytes);
                if (target.Any(char.IsControl)) {
                    throw new InvalidDataException("Invalid CPIO symbolic link target.");
                    }
                sum = bytes.Aggregate(0U, (value, item) => unchecked(value + item));
                factory = () => new MemoryStream(bytes, writable: false);
                }
            else {
                sum = input.Skip(size, checksum: crc);
                }
            if (crc && sum != expected) {
                throw new InvalidDataException("The CPIO payload checksum is invalid.");
                }
            input.Align(4);
            if (name.Length == 0 && directory) {
                continue;
                }
            ArchivePaths.Entry(name);
            if (members.Count >= PluginProtocol.MaxEntries) {
                throw new InvalidDataException("Too many CPIO entries.");
                }
            int index = members.Count;
            members.Add(new Member(name, length, factory, directory, (int)(mode & 4095), modified, uid, gid, LinkTarget: target));
            if (links > 1 && type == 0x8000) {
                (uint, uint, uint) key = (major, minor, inode);
                if (!groups.TryGetValue(key, out List<int>? group)) {
                    group = new List<int>();
                    groups.Add(key, group);
                    }
                group.Add(index);
                }
            }
        // newc hard links carry data in one group member, often the last one.
        // Expose every path's actual content; rewrites deliberately flatten the group.
        foreach (List<int> group in groups.Values) {
            Member data = group.Select(index => members[index]).FirstOrDefault(member => member.Length > 0) ?? members[group[0]];
            foreach (int index in group) {
                Member member = members[index];
                if (member.Length != 0 && member.Length != data.Length) {
                    throw new InvalidDataException("Inconsistent CPIO hard-link sizes.");
                    }
                members[index] = member with { Length = data.Length, OpenRead = data.OpenRead };
                }
            }
        return members;
        }

    private static uint Hex(byte[] header, int offset) {
        if (!uint.TryParse(Encoding.ASCII.GetString(header, offset, 8), NumberStyles.AllowHexSpecifier,
            CultureInfo.InvariantCulture, out uint value)) {
            throw new InvalidDataException("Invalid hexadecimal CPIO header field.");
            }
        return value;
        }

    internal static long Write(Stream output, IReadOnlyList<Member> members, Action check) {
        using CheckedOutput destination = new CheckedOutput(output, check);
        uint inode = 1;
        foreach (Member member in members) {
            check();
            if (member.HardLink || member.Length > uint.MaxValue || member.Modified < 0 || member.Modified > uint.MaxValue) {
                throw new NotSupportedException("This member cannot be represented in an RPM newc payload.");
                }
            byte[] name = Utf8.GetBytes("./" + member.Path + "\0");
            uint length = member.IsDirectory ? 0 : checked((uint)member.Length);
            WriteHeader(destination, inode++, member.UnixMode, member.Uid, member.Gid, (uint)member.Modified, length, name);
            if (!member.IsDirectory) {
                using Stream data = member.OpenRead();
                Streams.CopyExactly(data, destination, length, check);
                if (data.ReadByte() != -1) {
                    throw new InvalidDataException("A package input grew during writing.");
                    }
                }
            Pad(destination, 4);
            }
        WriteHeader(destination, 0, 0, 0, 0, 0, 0, "TRAILER!!!\0"u8.ToArray());
        Pad(destination, 512);
        return destination.Written;
        }

    private static void WriteHeader(CheckedOutput output, uint inode, uint mode, uint uid, uint gid, uint modified,
        uint length, byte[] name) {
        uint[] fields = [inode, mode, uid, gid, 1, modified, length, 0, 0, 0, 0, (uint)name.Length, 0];
        string header = "070701" + string.Concat(fields.Select(value => value.ToString("x8", CultureInfo.InvariantCulture)));
        output.Write(Encoding.ASCII.GetBytes(header));
        output.Write(name);
        Pad(output, 4);
        }

    private static void Pad(CheckedOutput output, int alignment) {
        int count = (int)((alignment - output.Written % alignment) % alignment);
        output.Write(new byte[count]);
        }
    }
