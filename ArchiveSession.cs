namespace Mnx.Packages;

internal enum ArchiveKind { Rpm, Deb }

/// <summary>Keeps the package metadata and its bounded member factories together.</summary>
internal sealed class ArchiveSession : IDisposable {
    internal FileStream File { get; }
    internal string Path { get; }
    internal ArchiveKind Kind { get; }
    internal ArchiveView View { get; }
    internal RpmHeader? Header { get; set; }
    internal List<IDisposable> Resources { get; } = new List<IDisposable>();
    internal Dictionary<string, Member> Index { get; } = new Dictionary<string, Member>(StringComparer.Ordinal);

    internal ArchiveSession(string path, Action check) {
        ArchivePaths.CheckFile(path);
        Path = path;
        File = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        try {
            byte[] signature = new byte[8];
            File.ReadExactly(signature);
            File.Position = 0;
            if (signature.AsSpan(0, 4).SequenceEqual(new byte[] { 0xed, 0xab, 0xee, 0xdb })) {
                Kind = ArchiveKind.Rpm;
                View = RpmFormat.Open(this, check);
                }
            else if (signature.AsSpan().SequenceEqual("!<arch>\n"u8)) {
                Kind = ArchiveKind.Deb;
                View = DebFormat.Open(this, check);
                }
            else {
                throw new InvalidDataException("No RPM or Debian package header was found.");
                }
            foreach (Member member in View.Members) {
                check();
                string name = ArchivePaths.Entry(member.Path);
                if (name != member.Path || member.Length < 0 || (member.IsDirectory && member.Length != 0)) {
                    throw new InvalidDataException("The package contains an invalid member.");
                    }
                if (Index.Count >= PluginProtocol.MaxEntries || !Index.TryAdd(name, member)) {
                    throw new InvalidDataException("Too many package members or duplicate paths.");
                    }
                }
            foreach (Member member in Index.Values.ToArray()) {
                string name = member.Path;
                int slash;
                while ((slash = name.LastIndexOf('/')) >= 0) {
                    name = name[..slash];
                    if (Index.TryGetValue(name, out Member? parent)) {
                        if (!parent.IsDirectory) {
                            throw new InvalidDataException("A package file is also used as a directory: " + name);
                            }
                        }
                    else {
                        if (Index.Count >= PluginProtocol.MaxEntries) {
                            throw new InvalidDataException("The package directory tree exceeds the entry limit.");
                            }
                        Index.Add(name, new Member(name, 0, () => Stream.Null, true, 493));
                        }
                    }
                }
            }
        catch {
            Dispose();
            throw;
            }
        }

    internal Member Find(string? path) {
        string name = ArchivePaths.Entry(path);
        if (!Index.TryGetValue(name, out Member? member)) {
            throw new FileNotFoundException("Package member does not exist: " + name);
            }
        return member;
        }

    internal PluginResponse Listing() {
        return new PluginResponse {
            ArchiveVersion = Kind == ArchiveKind.Rpm ? "4.0" : "2.0",
            AvailableActions = View.CanRewrite ? NativeExports.AllActions : NativeExports.ReadActions,
            Entries = Index.Values.Select(member => new PluginEntry(member.Path, member.Length, member.IsDirectory)).ToArray()
            };
        }

    public void Dispose() {
        foreach (IDisposable resource in Resources) {
            resource.Dispose();
            }
        File.Dispose();
        }
    }

internal static class PackageFormat {
    internal static void Write(Stream output, IReadOnlyList<Member> members, ArchiveKind kind, ArchiveSession? original, Action check) {
        if (kind == ArchiveKind.Deb) {
            DebFormat.Write(output, members, check);
            }
        else {
            RpmFormat.Write(output, members, original?.Header, check);
            }
        }
    }
