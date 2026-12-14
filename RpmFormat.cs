using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Mnx.Packages;

internal static class RpmFormat {
    internal static ArchiveView Open(ArchiveSession session, Action check) {
        FileStream file = session.File;
        byte[] lead = new byte[96];
        file.ReadExactly(lead);
        if (lead[4] != 3 || BinaryPrimitives.ReadUInt16BigEndian(lead.AsSpan(78)) != 5) {
            throw new NotSupportedException("Only RPM v4 packages with a modern tagged signature header are supported.");
            }
        RpmHeader signature = RpmHeader.Read(file);
        file.Position = checked((file.Position + 7) & ~7L);
        long headerStart = file.Position;
        RpmHeader header = RpmHeader.Read(file);
        session.Header = header;
        if (header.Text(1124, "cpio") != "cpio" || header.Numbers(5114).Any(value => value != 4)) {
            throw new NotSupportedException("Only RPM v4 CPIO payloads are supported.");
            }
        long offset = file.Position;
        long length = file.Length - offset;
        if (length <= 0) {
            throw new InvalidDataException("The RPM payload is missing.");
            }
        string expectedHeader = signature.Text(273);
        if (expectedHeader.Length > 0 && !expectedHeader.Equals(
            PackageHash.Range(file, headerStart, offset - headerStart, HashAlgorithmName.SHA256, check), StringComparison.OrdinalIgnoreCase)) {
            throw new InvalidDataException("The RPM header SHA256 digest is invalid.");
            }
        string[] expectedPayload = header.Strings(5092);
        if (expectedPayload.Length > 0 && !expectedPayload[0].Equals(
            PackageHash.Range(file, offset, length, HashAlgorithmName.SHA256, check), StringComparison.OrdinalIgnoreCase)) {
            throw new InvalidDataException("The RPM payload SHA256 digest is invalid.");
            }
        Func<Stream> open = () => PackageStreams.Decode(new SliceStream(file, offset, length), header.Text(1125, "gzip"));
        ReplaySource replay = new ReplaySource(open, check);
        session.Resources.Add(replay);
        List<Member> members = CpioPayload.Read(open, replay, check);
        string[] names = Names(header);
        Dictionary<string, int> positions = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int index = 0; index < names.Length; index++) {
            if (!positions.TryAdd(names[index], index)) {
                throw new InvalidDataException("Duplicate RPM file metadata path.");
                }
            }
        string[] users = header.Strings(1039);
        string[] groups = header.Strings(1040);
        ulong[] sizes = header.Numbers(5008);
        if (sizes.Length == 0) {
            sizes = header.Numbers(1028);
            }
        string[] digests = header.Strings(1035);
        ulong[] modes = header.Numbers(1030);
        if (sizes.Length != names.Length || modes.Length != names.Length || users.Length != names.Length
            || groups.Length != names.Length || digests.Length != names.Length) {
            throw new InvalidDataException("The RPM per-file metadata arrays have inconsistent lengths.");
            }
        ulong algorithm = header.Numbers(5011).FirstOrDefault(1UL);
        HashAlgorithmName digest = algorithm switch {
            1 => HashAlgorithmName.MD5,
            2 => HashAlgorithmName.SHA1,
            8 => HashAlgorithmName.SHA256,
            10 => HashAlgorithmName.SHA512,
            _ => throw new NotSupportedException("Unsupported RPM file digest algorithm."),
            };
        for (int index = 0; index < members.Count; index++) {
            check();
            Member member = members[index];
            if (!positions.TryGetValue(member.Path, out int position)) {
                throw new InvalidDataException("A CPIO file is missing from the RPM file catalogue.");
                }
            if (modes[position] != member.UnixMode) {
                throw new InvalidDataException("The CPIO and RPM file types or permissions disagree.");
                }
            if (!member.IsDirectory && member.LinkTarget is null && sizes.Length > position && sizes[position] != (ulong)member.Length) {
                throw new InvalidDataException("The CPIO and RPM entry sizes disagree.");
                }
            if (!member.IsDirectory && member.LinkTarget is null && digests.Length > position && digests[position].Length > 0
                && !digests[position].Equals(PackageHash.File(member, digest, check), StringComparison.OrdinalIgnoreCase)) {
                throw new InvalidDataException("The RPM file digest is invalid: " + member.Path);
                }
            members[index] = member with {
                UserName = users.Length > position ? users[position] : "root",
                GroupName = groups.Length > position ? groups[position] : "root",
                };
            }
        // Ghost entries and unusual per-file metadata remain readable, but edits
        // are refused when the full catalogue cannot be faithfully reconstructed.
        bool rewrite = names.Length == members.Count && !header.Values.ContainsKey(1187)
            && BinaryPrimitives.ReadUInt16BigEndian(lead.AsSpan(6)) == 0;
        return new ArchiveView(members, rewrite);
        }

    private static string[] Names(RpmHeader header) {
        string[] bases = header.Strings(1117);
        string[] directories = header.Strings(1118);
        ulong[] indexes = header.Numbers(1116);
        if (bases.Length == 0 && header.Strings(1027) is { Length: > 0 } legacy) {
            return legacy.Select(NormalizeHeaderPath).ToArray();
            }
        if (bases.Length != indexes.Length || bases.Length > PluginProtocol.MaxEntries) {
            throw new InvalidDataException("The RPM filename arrays are inconsistent.");
            }
        string[] names = new string[bases.Length];
        for (int index = 0; index < names.Length; index++) {
            if (indexes[index] >= (ulong)directories.Length) {
                throw new InvalidDataException("An RPM directory index is out of range.");
                }
            names[index] = NormalizeHeaderPath(directories[(int)indexes[index]] + bases[index]);
            }
        return names;
        }

    private static string NormalizeHeaderPath(string value) {
        // RPM's metadata file list is conventionally absolute. Its CPIO payload
        // and the MNX tree use paths relative to the package filesystem root.
        return PackageStreams.MemberName(value.TrimStart('/'));
        }

    internal static void Write(Stream output, IReadOnlyList<Member> members, RpmHeader? original, Action check) {
        RpmHeader header = original is null ? NewHeader() : Clone(original);
        string[] oldNames = original is null ? [] : Names(original);
        Dictionary<string, int> previous = oldNames.Select((name, index) => new KeyValuePair<string, int>(name, index))
            .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        // Never retain signatures or obsolete file-indexed arrays after changing payload bytes.
        foreach (uint tag in header.Values.Keys.Where(tag => tag is >= 256 and <= 999).ToArray()) {
            header.Values.Remove(tag);
            }
        uint[] removed = [1027, 1029, 1031, 1032, 1095, 1096, 1119, 1120, 1121, 1140, 1141, 1142, 1143, 1144, 1145,
            1177, 1186, 1187, 5008, 5090, 5091, 5097, 5115, 5116, 5117, 5118, 5119, 5121, 5122, 5123, 5124];
        foreach (uint tag in removed) {
            header.Values.Remove(tag);
            }
        List<string> directories = new List<string>();
        Dictionary<string, int> directoryIndexes = new Dictionary<string, int>(StringComparer.Ordinal);
        List<ulong> indexes = new List<ulong>();
        List<string> basenames = new List<string>();
        List<string> hashes = new List<string>();
        ulong installed = 0;
        foreach (Member member in members) {
            check();
            if (member.Length > uint.MaxValue) {
                throw new NotSupportedException("RPM newc members are limited to 4 GiB minus one byte.");
                }
            int slash = member.Path.LastIndexOf('/');
            string parent = slash < 0 ? "/" : "/" + member.Path[..(slash + 1)];
            if (!directoryIndexes.TryGetValue(parent, out int directory)) {
                directory = directories.Count;
                directoryIndexes.Add(parent, directory);
                directories.Add(parent);
                }
            indexes.Add((ulong)directory);
            basenames.Add(member.Path[(slash + 1)..]);
            hashes.Add(member.IsDirectory || member.LinkTarget is not null ? "" : PackageHash.File(member, HashAlgorithmName.SHA256, check));
            installed = checked(installed + (ulong)member.Length);
            }
        header.SetStrings(1117, basenames);
        header.SetStrings(1118, directories);
        header.SetNumbers(1116, indexes);
        header.SetNumbers(1028, members.Select(member => member.IsDirectory ? 0UL : (ulong)member.Length));
        header.SetNumbers(1030, members.Select(member => (ulong)member.UnixMode), 3);
        header.SetNumbers(1033, members.Select(member => 0UL), 3);
        header.SetNumbers(1034, members.Select(member => checked((ulong)member.Modified)));
        header.SetStrings(1035, hashes);
        header.SetStrings(1036, members.Select(member => member.LinkTarget ?? ""));
        header.SetStrings(1039, members.Select(member => member.UserName));
        header.SetStrings(1040, members.Select(member => member.GroupName));
        header.SetNumbers(1095, members.Select(member => 1UL));
        header.SetNumbers(1096, members.Select((member, index) => (ulong)index + 1));
        PreserveNumbers(1037, 0);
        PreserveNumbers(1045, 0xffffffff);
        PreserveStrings(1097);
        PreserveStrings(5010);
        if (original?.Values.ContainsKey(1147) == true) {
            PreserveStrings(1147);
            }
        header.SetNumbers(5011, [8]);
        header.SetNumbers(5009, [installed], 5);
        if (installed <= uint.MaxValue) {
            header.SetNumbers(1009, [installed]);
            }
        else {
            header.Values.Remove(1009);
            }
        header.SetText(1124, "cpio");
        header.SetText(1125, "gzip");
        header.SetText(1126, "6");
        header.SetNumbers(5114, [4]);
        header.SetStrings(5092, [new string('0', 64)]);
        header.SetNumbers(5093, [8]);
        header.SetNumbers(5112, [0], 5);
        header.SetNumbers(5113, [0], 5);
        header.Values.Remove(1046);
        byte[] main = header.Serialize(63);
        RpmHeader signature = new RpmHeader();
        signature.SetText(269, new string('0', 40));
        signature.SetText(273, new string('0', 64));
        signature.SetNumbers(270, [0], 5);
        signature.SetNumbers(271, [0], 5);
        signature.Values[1004] = new RpmValue(7, 16, new byte[16]);
        byte[] sig = signature.Serialize(62);
        WriteLead(output, header);
        long signatureStart = output.Position;
        output.Write(sig);
        while (output.Position % 8 != 0) {
            output.WriteByte(0);
            }
        long mainStart = output.Position;
        output.Write(main);
        long payloadStart = output.Position;
        long rawLength;
        using (GZipStream gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true)) {
            rawLength = CpioPayload.Write(gzip, members, check);
            }
        long end = output.Position;
        string payloadDigest = PackageHash.Range(output, payloadStart, end - payloadStart, HashAlgorithmName.SHA256, check);
        header.SetStrings(5092, [payloadDigest]);
        header.SetNumbers(5112, [(ulong)(end - payloadStart)], 5);
        header.SetNumbers(5113, [(ulong)rawLength], 5);
        byte[] updated = header.Serialize(63);
        if (updated.Length != main.Length) {
            throw new InvalidDataException("The RPM header changed length while finalizing its digests.");
            }
        output.Position = mainStart;
        output.Write(updated);
        signature.SetText(269, Convert.ToHexString(SHA1.HashData(updated)).ToLowerInvariant());
        signature.SetText(273, Convert.ToHexString(SHA256.HashData(updated)).ToLowerInvariant());
        signature.SetNumbers(270, [(ulong)(end - mainStart)], 5);
        signature.SetNumbers(271, [(ulong)rawLength], 5);
        signature.Values[1004] = new RpmValue(7, 16, Convert.FromHexString(
            PackageHash.Range(output, mainStart, end - mainStart, HashAlgorithmName.MD5, check)));
        byte[] finalSignature = signature.Serialize(62);
        if (finalSignature.Length != sig.Length) {
            throw new InvalidDataException("The RPM signature header changed length during finalization.");
            }
        output.Position = signatureStart;
        output.Write(finalSignature);
        output.Position = end;
        check();

        void PreserveNumbers(uint tag, ulong fallback) {
            ulong[] old = original?.Numbers(tag) ?? [];
            header.SetNumbers(tag, members.Select(member => previous.TryGetValue(member.Path, out int index) && index < old.Length ? old[index] : fallback));
            }
        void PreserveStrings(uint tag) {
            string[] old = original?.Strings(tag) ?? [];
            header.SetStrings(tag, members.Select(member => previous.TryGetValue(member.Path, out int index) && index < old.Length ? old[index] : ""));
            }
        }

    private static RpmHeader Clone(RpmHeader original) {
        RpmHeader copy = new RpmHeader();
        foreach (KeyValuePair<uint, RpmValue> pair in original.Values) {
            copy.Values.Add(pair.Key, pair.Value);
            }
        return copy;
        }

    private static RpmHeader NewHeader() {
        RpmHeader header = new RpmHeader();
        header.SetStrings(100, ["C"]);
        header.SetText(1000, "mnx-package");
        header.SetText(1001, "1.0");
        header.SetText(1002, "1");
        header.SetText(1004, "Package created with MNX", 9);
        header.SetText(1005, "Package created with MNX", 9);
        header.SetText(1016, "Unspecified", 9);
        header.SetText(1014, "Unspecified");
        header.SetText(1021, "linux");
        header.SetText(1022, "noarch");
        header.SetText(1064, "MNX 1.0.0");
        header.SetNumbers(1006, [(ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()]);
        return header;
        }

    private static void WriteLead(Stream output, RpmHeader header) {
        byte[] lead = new byte[96];
        new byte[] { 0xed, 0xab, 0xee, 0xdb, 3, 0 }.CopyTo(lead, 0);
        BinaryPrimitives.WriteUInt16BigEndian(lead.AsSpan(8), 1);
        byte[] name = Encoding.ASCII.GetBytes(header.Text(1000) + "-" + header.Text(1001) + "-" + header.Text(1002));
        name.AsSpan(0, Math.Min(name.Length, 65)).CopyTo(lead.AsSpan(10));
        BinaryPrimitives.WriteUInt16BigEndian(lead.AsSpan(76), 1);
        BinaryPrimitives.WriteUInt16BigEndian(lead.AsSpan(78), 5);
        output.Write(lead);
        }
    }
