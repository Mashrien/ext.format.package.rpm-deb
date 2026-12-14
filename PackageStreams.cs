using System.Buffers.Binary;
using System.IO.Compression;
using SharpCompress.Compressors.BZip2;
using SharpCompress.Compressors.LZMA;
using SharpCompress.Compressors.Xz;
using SharpCompress.Compressors.ZStandard;

namespace Mnx.Packages;

internal static class PackageStreams {
    // The BCL supplies gzip. The other common package codecs are managed code
    // from SharpCompress; NativeAOT embeds them, with no external codec process.
    internal static Stream Decode(Stream input, string compression) {
        try {
            switch (compression) {
                case "":
                case "none":
                    return input;
                case "gz":
                case "gzip":
                    return new GzipInput(input);
                case "xz":
                    return new XZStream(input);
                case "bz2":
                case "bzip2":
                    return new BZip2Stream(input, SharpCompress.Compressors.CompressionMode.Decompress, false);
                case "zst":
                case "zstd":
                    return new DecompressionStream(input);
                case "lzma":
                    byte[] header = new byte[13];
                    input.ReadExactly(header);
                    long size = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(5));
                    return new LzmaStream(header.AsSpan(0, 5).ToArray(), input, -1, size);
                default:
                    throw new NotSupportedException("Unsupported package compression: " + compression);
                }
            }
        catch {
            input.Dispose();
            throw;
            }
        }

    internal static string MemberName(string raw) {
        string name = raw;
        while (name.StartsWith("./", StringComparison.Ordinal)) {
            name = name.Substring(2);
            }
        if (name.StartsWith("/", StringComparison.Ordinal)) {
            throw new InvalidDataException("Absolute package payload paths are unsupported.");
            }
        name = name.TrimEnd('/');
        if (name.Length == 0 || name == ".") {
            return "";
            }
        return ArchivePaths.Entry(name);
        }

    internal static void Drain(Stream source, Action check) {
        byte[] buffer = new byte[65536];
        while (true) {
            check();
            if (source.Read(buffer, 0, buffer.Length) == 0) {
                return;
                }
            }
        }
    }
