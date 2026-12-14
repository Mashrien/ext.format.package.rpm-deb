using System.Security.Cryptography;

namespace Mnx.Packages;

/// <summary>One bounded decoder reused across member reads; backward seeks replay the payload.</summary>
internal sealed class ReplaySource(Func<Stream> open, Action check) : IDisposable {
    private Stream? input;
    private long position;
    private readonly object gate = new object();

    internal int ReadAt(long offset, Span<byte> buffer) {
        lock (gate) {
            check();
            if (input is null || offset < position) {
                input?.Dispose();
                input = open();
                position = 0;
                }
            Streams.CopyExactly(input, Stream.Null, offset - position, check);
            position = offset;
            int count = input.Read(buffer[..Math.Min(buffer.Length, 65536)]);
            position += count;
            return count;
            }
        }

    public void Dispose() {
        lock (gate) {
            input?.Dispose();
            input = null;
            }
        }
    }

internal sealed class ReplaySlice(ReplaySource source, long offset, long length) : Stream {
    private long position;
    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override long Length => length;
    public override long Position {
        get => position;
        set {
            if (value < 0) {
                throw new ArgumentOutOfRangeException(nameof(value));
                }
            position = value;
            }
        }
    public override int Read(byte[] buffer, int start, int count) => Read(buffer.AsSpan(start, count));
    public override int Read(Span<byte> buffer) {
        if (position >= length || buffer.IsEmpty) {
            return 0;
            }
        int count = source.ReadAt(checked(offset + position), buffer[..(int)Math.Min(buffer.Length, length - position)]);
        if (count == 0) {
            throw new EndOfStreamException("Truncated package payload.");
            }
        position += count;
        return count;
        }
    public override long Seek(long offset, SeekOrigin origin) {
        Position = origin switch {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => checked(position + offset),
            SeekOrigin.End => checked(length + offset),
            _ => throw new ArgumentOutOfRangeException(nameof(origin)),
            };
        return position;
        }
    public override void Flush() { }
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int start, int count) => throw new NotSupportedException();
    }

internal sealed class PayloadInput(Stream stream, Action check) {
    private readonly byte[] buffer = new byte[65536];
    internal long Position { get; private set; }

    internal void ReadExactly(Span<byte> destination) {
        while (!destination.IsEmpty) {
            check();
            int count = stream.Read(destination[..Math.Min(destination.Length, buffer.Length)]);
            if (count == 0) {
                throw new EndOfStreamException("Truncated package payload.");
                }
            Position = checked(Position + count);
            destination = destination[count..];
            }
        }

    internal uint Skip(long length, bool checksum = false) {
        uint sum = 0;
        while (length > 0) {
            int count = (int)Math.Min(length, buffer.Length);
            ReadExactly(buffer.AsSpan(0, count));
            if (checksum) {
                for (int index = 0; index < count; index++) {
                    sum = unchecked(sum + buffer[index]);
                    }
                }
            length -= count;
            }
        return sum;
        }

    internal void Align(int alignment) {
        Skip((alignment - Position % alignment) % alignment);
        }

    internal void ZeroTail() {
        while (true) {
            check();
            int count = stream.Read(buffer);
            if (count == 0) {
                return;
                }
            Position = checked(Position + count);
            if (buffer.AsSpan(0, count).ContainsAnyExcept((byte)0)) {
                throw new InvalidDataException("Unexpected data after the payload end marker.");
                }
            }
        }
    }

internal static class PackageHash {
    internal static string File(Member member, HashAlgorithmName algorithm, Action check) {
        using Stream input = member.OpenRead();
        using IncrementalHash hash = IncrementalHash.CreateHash(algorithm);
        byte[] buffer = new byte[65536];
        long remaining = member.Length;
        while (remaining > 0) {
            check();
            int count = input.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
            if (count == 0) {
                throw new EndOfStreamException("A package member ended prematurely.");
                }
            hash.AppendData(buffer, 0, count);
            remaining -= count;
            }
        if (input.ReadByte() != -1) {
            throw new InvalidDataException("A source grew during the package operation.");
            }
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }

    internal static string Range(Stream input, long offset, long length, HashAlgorithmName algorithm, Action check) {
        using SliceStream source = new SliceStream(input, offset, length);
        return File(new Member("range", length, () => source), algorithm, check);
        }
    }

/// <summary>Adds cancellation and byte counting to BCL writers without owning their destination.</summary>
internal sealed class CheckedOutput(Stream output, Action check) : Stream {
    internal long Written { get; private set; }
    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => Written;
    public override long Position {
        get => Written;
        set => throw new NotSupportedException();
        }
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
    public override void Write(ReadOnlySpan<byte> buffer) {
        while (!buffer.IsEmpty) {
            check();
            int count = Math.Min(buffer.Length, 65536);
            output.Write(buffer[..count]);
            Written = checked(Written + count);
            buffer = buffer[count..];
            }
        }
    public override void Flush() => output.Flush();
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    }
