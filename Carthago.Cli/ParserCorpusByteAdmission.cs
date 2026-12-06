// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Carthago.Services;

namespace Carthago.Cli;

// A byte receipt is descriptive, not an authorization token. No evaluator is called.
internal sealed class ParserCorpusByteAdmission
{
    internal const int MaximumJsonBytes = 8 * 1024 * 1024;
    private const long MaximumArtifactBytes = 256L * 1024 * 1024;
    private const long MaximumTotalBytes = 2L * 1024 * 1024 * 1024;
    private const int BufferSize = 64 * 1024;
    private const string Policy = "M10.4-core-fault-screen-v1";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly string[] Roles = { "Corpus", "Trace", "CaptureConfiguration", "LabelEvidence", "CompletionEvents", "WindowMapping", "CollectionRecord" };
    private static readonly string[] ReferenceNames = { "traceArtifactId", "captureConfigurationArtifactId", "labelEvidenceArtifactId", "completionEventsArtifactId", "windowMappingArtifactId", "collectionRecordArtifactId" };

    internal sealed record Receipt(string Status, string? ReasonCode, string? ManifestSha256,
        string? CorpusSha256, int CaseCount, int ArtifactCount, long VerifiedBytes)
    {
        internal byte[] Serialize() => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "carthago.parser-rate-byte-admission-receipt.v1",
            status = Status, reasonCode = ReasonCode, manifestSha256 = ManifestSha256,
            corpusSha256 = CorpusSha256, caseCount = CaseCount, artifactCount = ArtifactCount,
            verifiedBytes = VerifiedBytes, lineageReviewed = false, labelReviewed = false,
            holdoutFrozen = false, provenanceVerified = false, calibrationEstablished = false,
            detectionAuthority = false, evaluationRecorded = false
        });
    }

    private sealed class Denied(string code, bool blocked = false) : Exception
    {
        internal string Code { get; } = code;
        internal bool Blocked { get; } = blocked;
    }
    private sealed record Artifact(string Id, string Role, string Path, long Bytes, string Hash);
    private sealed record Case(string Id, string Group, Guid Session, string Partition, string Label, string Revision);
    private sealed record Binding(Case Case, Artifact[] Artifacts);
    private readonly CancellationToken _token;
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private string? _manifestHash, _corpusHash;
    private int _caseCount, _artifactCount;
    private long _verifiedBytes;
    private string _root = "";
    private ParserCorpusByteAdmission(CancellationToken token) => _token = token;

    internal static Receipt Verify(string root, string manifestPath, string? expectedManifest,
        string? expectedCorpus, IReadOnlyCollection<string>? allowedRevisions,
        string? receiptPath = null, CancellationToken token = default)
    {
        var operation = new ParserCorpusByteAdmission(token);
        try
        {
            operation.Run(root, manifestPath, expectedManifest, expectedCorpus, allowedRevisions, receiptPath);
            return operation.Result("BytesVerified", null);
        }
        catch (Denied e) { return operation.Result(e.Blocked ? "Blocked" : "Rejected", e.Code); }
        catch (JsonException) { return operation.Result("Rejected", "JSON_INVALID"); }
        catch (DecoderFallbackException) { return operation.Result("Rejected", "JSON_INVALID"); }
        catch (FileNotFoundException) { return operation.Result("Blocked", "ARTIFACT_MISSING"); }
        catch (DirectoryNotFoundException) { return operation.Result("Blocked", "ARTIFACT_MISSING"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        { return operation.Result("Blocked", "IO_UNAVAILABLE"); }
        catch (ArgumentException) { return operation.Result("Rejected", "PATH_UNSAFE"); }
        catch (InvalidOperationException) { return operation.Result("Rejected", "JSON_INVALID"); }
    }
    private Receipt Result(string status, string? code) => new(status, code, _manifestHash, _corpusHash, _caseCount, _artifactCount, _verifiedBytes);
    private void Check()
    {
        if (_token.IsCancellationRequested) throw new Denied("CANCELLED", true);
        if (_clock.Elapsed >= TimeSpan.FromSeconds(120)) throw new Denied("LIMIT_EXCEEDED");
    }
    private static void Require(bool condition, string code = "SCHEMA_INVALID")
    { if (!condition) throw new Denied(code); }
    private static bool Hex(string? value, int size) => value is not null && value.Length == size && value.All(Uri.IsHexDigit) && value.Any(c => c != '0');
    private static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static string Pin(string? value)
    {
        if (string.IsNullOrEmpty(value)) throw new Denied("PIN_REQUIRED", true);
        Require(Hex(value, 64), "PIN_MISMATCH");
        return value.ToUpperInvariant();
    }
    private static string Text(JsonElement value)
    { Require(value.ValueKind == JsonValueKind.String); return value.GetString()!; }
    private static string Id(JsonElement value)
    {
        string s = Text(value);
        Require(s.Length is >= 1 and <= 128 && s is not ("." or "..") && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'));
        return s;
    }
    private static long Number(JsonElement value)
    {
        Require(value.ValueKind == JsonValueKind.Number);
        string s = value.GetRawText();
        Require(!s.Contains('.') && !s.Contains('e') && !s.Contains('E'));
        if (!value.TryGetInt64(out long n)) throw new Denied("SCHEMA_INVALID");
        return n;
    }
    private static Dictionary<string, JsonElement> Fields(JsonElement value, params string[] names)
    {
        Require(value.ValueKind == JsonValueKind.Object);
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var p in value.EnumerateObject()) Require(names.Contains(p.Name, StringComparer.Ordinal) && result.TryAdd(p.Name, p.Value));
        Require(result.Count == names.Length);
        return result;
    }
    private static JsonElement ArrayOf(JsonElement value, int max)
    {
        Require(value.ValueKind == JsonValueKind.Array && value.GetArrayLength() > 0);
        Require(value.GetArrayLength() <= max, "LIMIT_EXCEEDED");
        return value;
    }
    private JsonDocument Parse(byte[] bytes)
    {
        if (bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) throw new Denied("JSON_INVALID");
        _ = StrictUtf8.GetCharCount(bytes);
        // Preflight depth separately so exceeding the frozen bound gets LIMIT_EXCEEDED.
        var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = 17 });
        int tokens = 0;
        while (reader.Read())
        {
            if ((++tokens & 1023) == 0) Check();
            if (reader.CurrentDepth >= 16 && (reader.TokenType is JsonTokenType.StartArray or JsonTokenType.StartObject)) throw new Denied("LIMIT_EXCEEDED");
        }
        return JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
    }
    private static string HashField(JsonElement value, bool canonical)
    {
        string s = Text(value);
        Require(Hex(s, 64) && (!canonical || s == s.ToUpperInvariant()));
        return s.ToUpperInvariant();
    }
    private static string Revision(JsonElement value, bool canonical)
    {
        string s = Text(value);
        Require(Hex(s, 40) && (!canonical || s == s.ToLowerInvariant()));
        return s.ToLowerInvariant();
    }
    private static string Origin(JsonElement value)
    { string s = Text(value); Require(s is "Synthetic" or "ControlledCapture"); return s; }
    private static Case ReadCase(Dictionary<string, JsonElement> f, bool canonical)
    {
        string session = Text(f["sessionId"]);
        Require(Guid.TryParseExact(session, "D", out Guid guid) && guid != Guid.Empty && (!canonical || session == guid.ToString("D")));
        string partition = Text(f["partition"]), label = Text(f["label"]);
        Require(partition is "Development" or "Holdout"); Require(label is "Elevation" or "NoElevation");
        return new(Id(f["caseId"]), Id(f["independenceGroup"]), guid, partition, label, Revision(f["sourceRevision"], canonical));
    }
    private static void ValidateCounts<T>(JsonElement element) where T : struct, Enum
    {
        Require(element.ValueKind == JsonValueKind.Object);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in element.EnumerateObject())
        {
            Require(seen.Add(p.Name) && Enum.TryParse<T>(p.Name, out var kind) && Enum.IsDefined(kind) && kind.ToString() == p.Name);
            _ = Number(p.Value);
        }
    }
    private void ValidateWindows(JsonElement value)
    {
        Require(value.ValueKind == JsonValueKind.Array && value.GetArrayLength() == 7);
        long previous = -1;
        foreach (var w in value.EnumerateArray())
        {
            Check();
            var f = Fields(w, "index", "closed", "completedObservations", "adapterOutcomes", "coreOutcomes", "withoutCoreDisposition", "incompleteIpRecords");
            long index = Number(f["index"]);
            Require(index > previous, "CASE_MISMATCH"); previous = index;
            Require(f["closed"].ValueKind is JsonValueKind.True or JsonValueKind.False);
            _ = Number(f["completedObservations"]); _ = Number(f["withoutCoreDisposition"]); _ = Number(f["incompleteIpRecords"]);
            ValidateCounts<NpcapParseOutcomeKind>(f["adapterOutcomes"]); ValidateCounts<PortableFrameOutcomeKind>(f["coreOutcomes"]);
        }
    }
    private static void Relative(string path)
    {
        Require(path.Length is >= 1 and <= 240, "PATH_UNSAFE");
        string[] parts = path.Split('/');
        Require(parts.Length <= 8, "PATH_UNSAFE");
        foreach (string part in parts)
        {
            Require(part.Length > 0 && (char.IsAsciiDigit(part[0]) || part[0] is >= 'a' and <= 'z') &&
                !part.EndsWith('.') && part.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'z' || c is '.' or '_' or '-'), "PATH_UNSAFE");
            string stem = part.Split('.')[0];
            Require(stem is not ("con" or "prn" or "aux" or "nul") && !(stem.Length == 4 && (stem.StartsWith("com", StringComparison.Ordinal) || stem.StartsWith("lpt", StringComparison.Ordinal)) && stem[3] is >= '1' and <= '9'), "PATH_UNSAFE");
        }
    }
    private static void Attributes(string path, bool directory)
    {
        var attr = File.GetAttributes(path);
        Require((attr & (FileAttributes.ReparsePoint | FileAttributes.Device)) == 0, "PATH_UNSAFE");
        Require(((attr & FileAttributes.Directory) != 0) == directory, "PATH_UNSAFE");
    }
    private void AdmitRoot(string root)
    {
        // Initial native scope only. Other host semantics require separate qualification.
        if (!OperatingSystem.IsWindows()) throw new Denied("IO_UNAVAILABLE", true);
        Require(Path.IsPathFullyQualified(root) && !root.StartsWith("\\\\", StringComparison.Ordinal), "PATH_UNSAFE");
        _root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string drive = Path.GetPathRoot(_root)!;
        Require(drive.Length == 3 && drive[1] == ':', "PATH_UNSAFE");
        var info = new DriveInfo(drive);
        if (info.DriveType is not (DriveType.Fixed or DriveType.Removable) || !string.Equals(info.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase)) throw new Denied("IO_UNAVAILABLE", true);
        for (DirectoryInfo? dir = new(_root); dir is not null; dir = dir.Parent) { Check(); Attributes(dir.FullName, true); }
    }
    private string Resolve(string relative, bool destination = false)
    {
        Relative(relative);
        string path = _root;
        string[] parts = relative.Split('/');
        for (int i = 0; i < parts.Length; ++i)
        {
            Check(); path = Path.Combine(path, parts[i]);
            if (destination && i == parts.Length - 1) break;
            Attributes(path, i != parts.Length - 1);
        }
        string full = Path.GetFullPath(path);
        string prefix = Path.EndsInDirectorySeparator(_root) ? _root : _root + Path.DirectorySeparatorChar;
        Require(full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase), "PATH_UNSAFE");
        return full;
    }
    private (string Hash, byte[]? Retained, long Count) Read(string relative, long maximum, long? expected, bool retain)
    {
        Check(); string path = Resolve(relative);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, FileOptions.SequentialScan);
        long length = stream.Length;
        Require(length <= maximum, "LIMIT_EXCEEDED");
        if (expected is long exact) Require(length == exact, "ARTIFACT_MISMATCH");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var memory = retain ? new MemoryStream() : null;
        byte[] buffer = new byte[BufferSize]; long count = 0;
        while (true)
        {
            Check();
            int wanted = (int)Math.Min(buffer.Length, maximum - count + 1);
            int n = stream.Read(buffer, 0, wanted);
            Check(); if (n == 0) break;
            count += n; Require(count <= maximum, "LIMIT_EXCEEDED");
            if (expected is long size) Require(count <= size, "ARTIFACT_MISMATCH");
            hash.AppendData(buffer, 0, n); memory?.Write(buffer, 0, n);
        }
        Require(count == length && (expected is null || count == expected), "ARTIFACT_MISMATCH");
        return (Convert.ToHexString(hash.GetHashAndReset()), memory?.ToArray(), count);
    }
    private void Run(string root, string manifestPath, string? expectedManifest, string? expectedCorpus, IReadOnlyCollection<string>? allowedRevisions, string? receiptPath)
    {
        Check(); string mp = Pin(expectedManifest), cp = Pin(expectedCorpus);
        if (allowedRevisions is null || allowedRevisions.Count == 0) throw new Denied("PIN_REQUIRED", true);
        var revisions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in allowedRevisions) { Check(); Require(Hex(r, 40), "PIN_MISMATCH"); revisions.Add(r); }
        AdmitRoot(root);
        var m = Read(manifestPath, MaximumJsonBytes, null, true);
        Require(m.Hash == mp, "PIN_MISMATCH"); _manifestHash = m.Hash;
        using var md = Parse(m.Retained!); Check();
        var mf = Fields(md.RootElement, "schema", "campaignId", "datasetId", "declaredOrigin", "policy", "corpusArtifactId", "artifacts", "cases");
        Require(Text(mf["schema"]) == "carthago.parser-rate-admission.v1" && Text(mf["policy"]) == Policy);
        _ = Id(mf["campaignId"]); string dataset = Id(mf["datasetId"]), origin = Origin(mf["declaredOrigin"]);
        string corpusId = Id(mf["corpusArtifactId"]);
        var artifacts = new Dictionary<string, Artifact>(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { manifestPath };
        var hashes = new HashSet<string>(StringComparer.Ordinal);
        long total = 0;
        foreach (var entry in ArrayOf(mf["artifacts"], 40000).EnumerateArray())
        {
            Check(); var f = Fields(entry, "artifactId", "role", "relativePath", "bytes", "sha256");
            string id = Id(f["artifactId"]), role = Text(f["role"]), path = Text(f["relativePath"]), digest = HashField(f["sha256"], true);
            Require(Roles.Contains(role, StringComparer.Ordinal), "ROLE_MISMATCH"); Relative(path);
            Require(ids.Add(id), "ROLE_MISMATCH"); Require(paths.Add(path), "PATH_UNSAFE");
            // Sharing uses the same artifact reference, never a second alias entry.
            Require(hashes.Add(digest), "LINEAGE_CONFLICT");
            long bytes = Number(f["bytes"]); Require(bytes > 0); Require(bytes <= (role == "Corpus" ? MaximumJsonBytes : MaximumArtifactBytes), "LIMIT_EXCEEDED");
            Require(bytes <= MaximumTotalBytes - total, "LIMIT_EXCEEDED"); total += bytes;
            artifacts.Add(id, new(id, role, path, bytes, digest));
        }
        Artifact Find(string id, string role)
        {
            if (!artifacts.TryGetValue(id, out var a) || a.Role != role) throw new Denied("ROLE_MISMATCH"); return a;
        }
        Artifact corpus = Find(corpusId, "Corpus");
        Require(artifacts.Values.Count(a => a.Role == "Corpus") == 1, "ROLE_MISMATCH");
        Require(corpus.Hash == cp, "PIN_MISMATCH");
        var used = new HashSet<string>(StringComparer.Ordinal) { corpusId };
        var bindings = new Dictionary<string, Binding>(StringComparer.Ordinal);
        var caseIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var collectionGroups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sessions = new HashSet<Guid>();
        foreach (var entry in ArrayOf(mf["cases"], 10000).EnumerateArray())
        {
            Check(); var f = Fields(entry, "caseId", "independenceGroup", "sessionId", "partition", "label", "sourceRevision", "collectionGroupId", "traceArtifactId", "captureConfigurationArtifactId", "labelEvidenceArtifactId", "completionEventsArtifactId", "windowMappingArtifactId", "collectionRecordArtifactId");
            Case c = ReadCase(f, true);
            Require(caseIds.Add(c.Id), "CASE_MISMATCH");
            Require(groups.Add(c.Group) && sessions.Add(c.Session) && collectionGroups.Add(Id(f["collectionGroupId"])), "LINEAGE_CONFLICT");
            Require(revisions.Contains(c.Revision), "SOURCE_NOT_ALLOWED");
            var refs = new Artifact[ReferenceNames.Length];
            for (int i = 0; i < refs.Length; i++)
            {
                refs[i] = Find(Id(f[ReferenceNames[i]]), Roles[i + 1]);
                bool added = used.Add(refs[i].Id);
                Require(added || i is 1 or 2, "LINEAGE_CONFLICT");
            }
            bindings.Add(c.Id, new(c, refs));
        }
        Require(used.Count == artifacts.Count, "ROLE_MISMATCH");
        // Corpus bytes are read once and the exact matched buffer is parsed.
        var cb = Read(corpus.Path, MaximumJsonBytes, corpus.Bytes, true);
        Require(cb.Hash == cp, "PIN_MISMATCH"); _corpusHash = cb.Hash; _verifiedBytes += cb.Count;
        using var cd = Parse(cb.Retained!); Check();
        var cf = Fields(cd.RootElement, "schema", "policy", "windowDurationSeconds", "datasetId", "declaredOrigin", "cases");
        Require(Text(cf["schema"]) == "carthago.parser-rate-corpus.v1" && Text(cf["policy"]) == Policy && Number(cf["windowDurationSeconds"]) == 300);
        Require(Id(cf["datasetId"]) == dataset && Origin(cf["declaredOrigin"]) == origin, "CASE_MISMATCH");
        var corpusCases = ArrayOf(cf["cases"], 10000);
        Require(corpusCases.GetArrayLength() == bindings.Count, "CASE_MISMATCH");
        caseIds.Clear();
        foreach (var entry in corpusCases.EnumerateArray())
        {
            Check(); var f = Fields(entry, "caseId", "independenceGroup", "partition", "label", "sessionId", "sourceRevision", "traceSha256", "labelEvidenceSha256", "captureConfigurationSha256", "windows");
            Case c = ReadCase(f, false);
            Require(caseIds.Add(c.Id), "CASE_MISMATCH");
            Require(revisions.Contains(c.Revision), "SOURCE_NOT_ALLOWED");
            if (!bindings.TryGetValue(c.Id, out var b) || b.Case != c) throw new Denied("CASE_MISMATCH");
            Require(HashField(f["traceSha256"], false) == b.Artifacts[0].Hash && HashField(f["captureConfigurationSha256"], false) == b.Artifacts[1].Hash && HashField(f["labelEvidenceSha256"], false) == b.Artifacts[2].Hash, "CASE_MISMATCH");
            ValidateWindows(f["windows"]);
        }
        _caseCount = bindings.Count; _artifactCount = artifacts.Count;
        foreach (var a in artifacts.Values)
        {
            Check(); if (a.Id == corpus.Id) continue;
            var payload = Read(a.Path, MaximumArtifactBytes, a.Bytes, false);
            Require(payload.Hash == a.Hash, "ARTIFACT_MISMATCH");
            Require(payload.Count <= MaximumTotalBytes - _verifiedBytes, "LIMIT_EXCEEDED"); _verifiedBytes += payload.Count;
        }
        Require(_verifiedBytes == total, "ARTIFACT_MISMATCH"); Check();
        if (receiptPath is not null) Publish(receiptPath, Result("BytesVerified", null).Serialize());
    }
    private void Publish(string relative, byte[] bytes)
    {
        Check(); string path = Resolve(relative, true);
        // GetAttributes detects directories and dangling reparse points as conflicts.
        bool Exists()
        {
            try { _ = File.GetAttributes(path); return true; }
            catch (FileNotFoundException) { return false; }
        }
        Require(!Exists(), "PUBLICATION_CONFLICT");
        string temp = Path.Combine(Path.GetDirectoryName(path)!, ".carthago-admission-" + Guid.NewGuid().ToString("N") + ".tmp");
        bool owned = false;
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { owned = true; Check(); stream.Write(bytes); stream.Flush(true); }
            Check();
            try { File.Move(temp, path, false); }
            catch (IOException) { if (Exists()) throw new Denied("PUBLICATION_CONFLICT"); throw; }
            owned = false;
        }
        finally
        {
            if (owned) { try { File.Delete(temp); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
        }
    }
}
