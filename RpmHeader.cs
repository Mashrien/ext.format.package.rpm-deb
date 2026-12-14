using System.Buffers.Binary;
using System.Text;

namespace Mnx.Packages;

internal sealed record RpmValue(uint Type, uint Count, byte[] Bytes);

/// <summary>Bounded RPM tagged headers; offsets and numeric values are big-endian.</summary>
internal sealed class RpmHeader {
    internal Dictionary<uint, RpmValue> Values { get; } = new Dictionary<uint, RpmValue>();
    private static readonly byte[] Magic = [0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
    internal static RpmHeader Read(Stream input) {
        byte[] intro = new byte[16];
        input.ReadExactly(intro);
        if (!intro.AsSpan(0, 8).SequenceEqual(Magic)) {
            throw new InvalidDataException("The RPM tagged header magic is invalid.");
            }
        uint count = BinaryPrimitives.ReadUInt32BigEndian(intro.AsSpan(8));
        uint size = BinaryPrimitives.ReadUInt32BigEndian(intro.AsSpan(12));
        if (count > 65536 || size > 64 * 1024 * 1024) {
            throw new InvalidDataException("The RPM header exceeds its metadata limit.");
            }
        byte[] index = new byte[checked((int)count * 16)];
        byte[] data = new byte[(int)size];
        input.ReadExactly(index);
        input.ReadExactly(data);
        RpmHeader result = new RpmHeader();
        long copiedBytes = 0;
        for (int position = 0; position < index.Length; position += 16) {
            uint tag = BinaryPrimitives.ReadUInt32BigEndian(index.AsSpan(position));
            uint type = BinaryPrimitives.ReadUInt32BigEndian(index.AsSpan(position + 4));
            uint offset = BinaryPrimitives.ReadUInt32BigEndian(index.AsSpan(position + 8));
            uint elements = BinaryPrimitives.ReadUInt32BigEndian(index.AsSpan(position + 12));
            if (offset > data.Length || elements > 4 * 1024 * 1024) {
                throw new InvalidDataException("An RPM tag points outside its metadata.");
                }
            ReadOnlySpan<byte> available = data.AsSpan((int)offset);
            int length;
            if (type is 6 or 8 or 9) {
                if (type == 6 && elements != 1) {
                    throw new InvalidDataException("Invalid RPM scalar string count.");
                    }
                length = 0;
                for (uint item = 0; item < elements; item++) {
                    int end = available.Slice(length).IndexOf((byte)0);
                    if (end < 0) {
                        throw new InvalidDataException("Unterminated RPM string.");
                        }
                    length = checked(length + end + 1);
                    }
                }
            else {
                int width = type switch { 1 or 2 or 7 => 1, 3 => 2, 4 => 4, 5 => 8, _ => 0 };
                if (width == 0 || elements > available.Length / width) {
                    throw new InvalidDataException("Invalid RPM tag type or length.");
                    }
                length = checked((int)elements * width);
                }
            copiedBytes = checked(copiedBytes + length);
            if (copiedBytes > 128 * 1024 * 1024) {
                throw new InvalidDataException("Overlapping RPM tag data exceeds the metadata limit.");
                }
            if (!result.Values.TryAdd(tag, new RpmValue(type, elements, available.Slice(0, length).ToArray()))) {
                throw new InvalidDataException("Duplicate RPM tag.");
                }
            }
        return result;
        }

    internal string Text(uint tag, string fallback = "") {
        if (!Values.TryGetValue(tag, out RpmValue? value) || value.Type is not (6 or 8 or 9)) {
            return fallback;
            }
        int end = Array.IndexOf(value.Bytes, (byte)0);
        return end < 0 ? fallback : Encoding.UTF8.GetString(value.Bytes, 0, end);
        }

    internal string[] Strings(uint tag) {
        if (!Values.TryGetValue(tag, out RpmValue? value) || value.Type is not (6 or 8 or 9)) {
            return [];
            }
        if (value.Count == 0) {
            return [];
            }
        return Encoding.UTF8.GetString(value.Bytes, 0, value.Bytes.Length - 1).Split('\0');
        }

    internal ulong[] Numbers(uint tag) {
        if (!Values.TryGetValue(tag, out RpmValue? value) || value.Type is < 2 or > 5) {
            return [];
            }
        int width = 1 << ((int)value.Type - 2);
        ulong[] numbers = new ulong[value.Count];
        for (int index = 0; index < numbers.Length; index++) {
            ReadOnlySpan<byte> bytes = value.Bytes.AsSpan(index * width, width);
            numbers[index] = width switch {
                1 => bytes[0], 2 => BinaryPrimitives.ReadUInt16BigEndian(bytes),
                4 => BinaryPrimitives.ReadUInt32BigEndian(bytes), _ => BinaryPrimitives.ReadUInt64BigEndian(bytes)
                };
            }
        return numbers;
        }

    internal void SetText(uint tag, string text, uint type = 6) {
        Values[tag] = new RpmValue(type, 1, Encoding.UTF8.GetBytes(text + "\0"));
        }

    internal void SetStrings(uint tag, IEnumerable<string> strings) {
        string[] values = strings.ToArray();
        if (values.Length == 0) {
            Values.Remove(tag);
            return;
            }
        Values[tag] = new RpmValue(8, (uint)values.Length, Encoding.UTF8.GetBytes(string.Join('\0', values) + (values.Length == 0 ? "" : "\0")));
        }

    internal void SetNumbers(uint tag, IEnumerable<ulong> numbers, uint type = 4) {
        ulong[] values = numbers.ToArray();
        if (values.Length == 0) {
            Values.Remove(tag);
            return;
            }
        int width = 1 << ((int)type - 2);
        byte[] bytes = new byte[checked(values.Length * width)];
        for (int index = 0; index < values.Length; index++) {
            Span<byte> destination = bytes.AsSpan(index * width);
            switch (width) {
                case 1: destination[0] = checked((byte)values[index]); break;
                case 2: BinaryPrimitives.WriteUInt16BigEndian(destination, checked((ushort)values[index])); break;
                case 4: BinaryPrimitives.WriteUInt32BigEndian(destination, checked((uint)values[index])); break;
                case 8: BinaryPrimitives.WriteUInt64BigEndian(destination, values[index]); break;
                }
            }
        Values[tag] = new RpmValue(type, (uint)values.Length, bytes);
        }

    internal byte[] Serialize(uint region) {
        KeyValuePair<uint, RpmValue>[] entries = Values.Where(pair => pair.Key > 99).OrderBy(pair => pair.Key).ToArray();
        using MemoryStream data = new MemoryStream();
        byte[] index = new byte[checked((entries.Length + 1) * 16)];
        int slot = 1;
        foreach (KeyValuePair<uint, RpmValue> pair in entries) {
            int alignment = pair.Value.Type switch { 3 => 2, 4 => 4, 5 => 8, _ => 1 };
            while (data.Position % alignment != 0) {
                data.WriteByte(0);
                }
            WriteIndex(index.AsSpan(slot * 16), pair.Key, pair.Value.Type, checked((int)data.Position), pair.Value.Count);
            data.Write(pair.Value.Bytes);
            slot++;
            }
        // Immutable region trailer uses a negative INDEX byte count, not an RVA.
        WriteIndex(index, region, 7, checked((int)data.Position), 16);
        byte[] trailer = new byte[16];
        WriteIndex(trailer, region, 7, -index.Length, 16);
        data.Write(trailer);
        using MemoryStream output = new MemoryStream();
        output.Write(Magic);
        byte[] lengths = new byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(lengths, (uint)(entries.Length + 1));
        BinaryPrimitives.WriteUInt32BigEndian(lengths.AsSpan(4), checked((uint)data.Length));
        output.Write(lengths);
        output.Write(index);
        data.Position = 0;
        data.CopyTo(output);
        return output.ToArray();
        }

    private static void WriteIndex(Span<byte> output, uint tag, uint type, int offset, uint count) {
        BinaryPrimitives.WriteUInt32BigEndian(output, tag);
        BinaryPrimitives.WriteUInt32BigEndian(output.Slice(4), type);
        BinaryPrimitives.WriteInt32BigEndian(output.Slice(8), offset);
        BinaryPrimitives.WriteUInt32BigEndian(output.Slice(12), count);
        }
    }
