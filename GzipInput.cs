using System.Buffers.Binary;
using System.IO.Compression;

namespace Mnx.Packages;

/// <summary>Checks the terminal gzip trailer even where GZipStream accepts truncation.</summary>
internal sealed class GzipInput : Stream {
    private readonly Stream source;
    private readonly GZipStream decoder;
    private uint crc = uint.MaxValue;
    private long count;
    private bool verified;

    internal GzipInput(Stream source) {
        if (!source.CanSeek || source.Length < 18) {
            throw new InvalidDataException("Truncated gzip package member.");
            }
        this.source = source;
        decoder = new GZipStream(source, CompressionMode.Decompress, leaveOpen: true);
        }
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position {
        get => count;
        set => throw new NotSupportedException();
        }
    public override int Read(byte[] bytes, int offset, int length) => Read(bytes.AsSpan(offset, length));
    public override int Read(Span<byte> buffer) {
        int read = decoder.Read(buffer[..Math.Min(buffer.Length, 65536)]);
        if (read > 0) {
            crc = Crc32.Update(crc, buffer[..read]);
            count = checked(count + read);
            }
        else if (!buffer.IsEmpty && !verified) {
            source.Position = source.Length - 8;
            Span<byte> trailer = stackalloc byte[8];
            source.ReadExactly(trailer);
            if (BinaryPrimitives.ReadUInt32LittleEndian(trailer) != ~crc
                || BinaryPrimitives.ReadUInt32LittleEndian(trailer[4..]) != unchecked((uint)count)) {
                throw new InvalidDataException("Invalid or truncated gzip trailer; multi-member gzip is unsupported.");
                }
            verified = true;
            }
        return read;
        }
    protected override void Dispose(bool disposing) {
        if (disposing) {
            decoder.Dispose();
            source.Dispose();
            }
        base.Dispose(disposing);
        }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] bytes, int offset, int length) => throw new NotSupportedException();
    }

internal static class Crc32 {
    private static readonly uint[] Table = CreateTable();

    private static uint[] CreateTable() {
        uint[] table = new uint[256];
        for (int index = 0; index < table.Length; index++) {
            uint value = (uint)index;
            for (int bit = 0; bit < 8; bit++) {
                value = (value & 1) == 0 ? value >> 1 : (value >> 1) ^ 0xedb88320U;
                }
            table[index] = value;
            }
        return table;
        }

    internal static uint Update(uint crc, ReadOnlySpan<byte> bytes) {
        foreach (byte value in bytes) {
            crc = Table[(byte)(crc ^ value)] ^ (crc >> 8);
            }
        return crc;
        }
    }
