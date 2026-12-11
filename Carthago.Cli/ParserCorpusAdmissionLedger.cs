// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Carthago.Cli;

// Synthetic-only, cooperative local NTFS ledger. No evaluator or operational authority.
internal static class ParserCorpusAdmissionLedger
{
    private const int MiB = 1024 * 1024;
    private const int MaxEntries = 32;
    private const int MaxDigests = 20000;
    private const int MaxState = 2 * MiB;
    internal sealed record Head(int Sequence, string? Sha256);
    internal sealed record Result(string Status, string? ReasonCode, Head? CommittedHead, int ReviewedCases)
    {
        internal bool LineageReviewed => false;
        internal bool LabelReviewed => false;
        internal bool HoldoutFrozen => false;
        internal bool ProvenanceVerified => false;
        internal bool CalibrationEstablished => false;
        internal bool DetectionAuthority => false;
        internal bool EvaluationRecorded => false;
    }
    private sealed record State(string Schema, int Sequence, string? PreviousSha256, string[] History,
        string[] RetainedDigests, string ManifestSha256, string CorpusSha256, string FreezeSha256,
        string LineageSha256, string InputRegistrySha256, string TrustHistorySha256, int ReviewedCases);
    private sealed class Denied(string code, bool blocked = false) : Exception
    { internal string Code { get; } = code; internal bool Blocked { get; } = blocked; }
    private static void Need(bool condition, string code, bool blocked = false)
    { if (!condition) throw new Denied(code, blocked); }
    private static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static bool IsHash(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F') && value.Any(c => c != '0');
    private static string FileName(int sequence) => "entry-" + sequence.ToString("D4", CultureInfo.InvariantCulture) + ".json";
    private static byte[] Registry(IEnumerable<string> digests) => JsonSerializer.SerializeToUtf8Bytes(new { schema = "carthago.synthetic-lineage-registry.v1", retainedDigests = digests });
    private static void Ordinary(string path, bool directory)
    {
        var a = File.GetAttributes(path);
        Need((a & (FileAttributes.ReparsePoint | FileAttributes.Device)) == 0 && ((a & FileAttributes.Directory) != 0) == directory, "PATH_UNSAFE");
    }
    private static bool Exists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }
    private static string AdmitRoot(string root)
    {
        Need(OperatingSystem.IsWindows(), "IO_UNAVAILABLE", true);
        Need(Path.IsPathFullyQualified(root) && !root.StartsWith("\\\\", StringComparison.Ordinal), "PATH_UNSAFE");
        root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        var drive = new DriveInfo(Path.GetPathRoot(root)!);
        Need((drive.DriveType is DriveType.Fixed or DriveType.Removable) && drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase), "IO_UNAVAILABLE", true);
        for (DirectoryInfo? d = new(root); d is not null; d = d.Parent) Ordinary(d.FullName, true);
        return root;
    }
    private static FileStream Lock(string root)
    {
        string path = Path.Combine(root, "writer.lock");
        if (Exists(path)) Ordinary(path, false);
        try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { throw new Denied("WRITER_UNAVAILABLE", true); }
    }
    private static byte[] Read(string path)
    {
        Ordinary(path, false);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Need(stream.Length is > 0 and <= MaxState, "STATE_LIMIT");
        var bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes);
        Need(stream.ReadByte() == -1, "STATE_CHANGED"); return bytes;
    }
    private static bool SortedUnique(string[]? values, int maximum) => values is not null && values.Length <= maximum && values.All(IsHash) && values.SequenceEqual(values.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal));
    private static bool Prefix(string[] previous, string[] next) => previous.Length <= next.Length && previous.SequenceEqual(next.Take(previous.Length));
    private static (Head Head, State? State) Load(string root, Head expected, Action check)
    {
        Need(expected.Sequence is >= 0 and <= MaxEntries && (expected.Sequence == 0 ? expected.Sha256 is null : IsHash(expected.Sha256)), "HEAD_PIN_REQUIRED", true);
        var names = new HashSet<string>(StringComparer.Ordinal); int count = 0;
        foreach (string path in Directory.EnumerateFileSystemEntries(root))
        {
            check(); Need(++count <= 128, "STATE_LIMIT"); string name = Path.GetFileName(path);
            Ordinary(path, false);
            if (name == "writer.lock") continue;
            if (name.StartsWith("pending-", StringComparison.Ordinal) && name.EndsWith(".tmp", StringComparison.Ordinal) && Guid.TryParseExact(name[8..^4], "N", out _)) continue;
            Need(name.Length == 15 && name.StartsWith("entry-", StringComparison.Ordinal) && name.EndsWith(".json", StringComparison.Ordinal) && names.Add(name), "STATE_LAYOUT");
        }
        Need(names.Count <= MaxEntries, "STATE_LIMIT");
        string? previous = null; State? prior = null;
        for (int i = 1; i <= names.Count; i++)
        {
            check(); string name = FileName(i); Need(names.Contains(name), "STATE_GAP");
            byte[] raw = Read(Path.Combine(root, name));
            State? state = JsonSerializer.Deserialize<State>(raw, new JsonSerializerOptions { MaxDepth = 8 });
            Need(state is not null, "STATE_INVALID");
            if (state is null) throw new Denied("STATE_INVALID");
            Need(JsonSerializer.SerializeToUtf8Bytes(state).SequenceEqual(raw), "STATE_INVALID");
            Need(state.Schema == "carthago.synthetic-admission-ledger.v1" && state.Sequence == i && state.PreviousSha256 == previous && state.History is { Length: > 0 and <= 16 } && state.History.All(IsHash) && state.History.Distinct(StringComparer.Ordinal).Count() == state.History.Length && SortedUnique(state.RetainedDigests, MaxDigests) && state.ReviewedCases is > 0 and <= 10000, "STATE_INVALID");
            Need(new[] { state.ManifestSha256, state.CorpusSha256, state.FreezeSha256, state.LineageSha256, state.InputRegistrySha256, state.TrustHistorySha256 }.All(IsHash), "STATE_INVALID");
            Need(state.TrustHistorySha256 == ParserCorpusGovernanceContinuity.HistoryDigest(state.History), "STATE_INVALID");
            Need(state.InputRegistrySha256 == Hash(Registry(prior?.RetainedDigests ?? Array.Empty<string>())), "STATE_INVALID");
            if (prior is not null)
                Need(Prefix(prior.History, state.History) && prior.RetainedDigests.All(new HashSet<string>(state.RetainedDigests, StringComparer.Ordinal).Contains) && state.RetainedDigests.Length > prior.RetainedDigests.Length, "STATE_INVALID");
            previous = Hash(raw); prior = state;
        }
        var head = new Head(names.Count, previous);
        Need(head == expected, "HEAD_MISMATCH", true); return (head, prior);
    }
    internal static Result Recover(string root, Head expected, CancellationToken token = default)
    {
        try
        {
            var timer = Stopwatch.StartNew();
            void Check() { token.ThrowIfCancellationRequested(); Need(timer.Elapsed < TimeSpan.FromSeconds(120), "LIMIT_EXCEEDED"); }
            Check(); root = AdmitRoot(root);
            using var owner = Lock(root);
            var head = Load(root, expected, Check).Head; Check();
            return new("SyntheticHeadVerified", null, head, 0);
        }
        catch (Denied e) { return Failure(e.Code, e.Blocked); }
        catch (OperationCanceledException) { return Failure("CANCELLED", true); }
        catch (JsonException) { return Failure("STATE_INVALID"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException) { return Failure("IO_UNAVAILABLE", true); }
    }
    private static Result Failure(string code, bool blocked = false) => new(blocked ? "Blocked" : "Rejected", code, null, 0);
    internal static Result Commit(string root, Head expected, ParserCorpusByteAdmission.Receipt receipt,
        byte[] manifest, byte[] corpus, IReadOnlyList<ParserCorpusGovernanceContinuity.TrustVersion> history,
        string? historyPin, string? trustHeadPin, byte[] freeze, string? freezePin,
        IReadOnlyList<ParserCorpusReviewGovernance.SignedReview> reviews, byte[] lineage, string? lineagePin,
        string? registryPin, long trustedUnixSeconds, CancellationToken token = default)
    {
        var timer = Stopwatch.StartNew();
        void Check() { token.ThrowIfCancellationRequested(); Need(timer.Elapsed < TimeSpan.FromSeconds(120), "LIMIT_EXCEEDED"); }
        try
        {
            Check(); root = AdmitRoot(root); using var owner = Lock(root);
            var (head, prior) = Load(root, expected, Check); Need(head.Sequence < MaxEntries, "STATE_LIMIT");
            Need(manifest.Length <= 8 * MiB && corpus.Length <= 8 * MiB && freeze.Length <= 8 * MiB && lineage.Length <= 8 * MiB && history.Count is > 0 and <= 16 && reviews.Count <= 10000, "LIMIT_EXCEEDED");
            // Caller collections must remain quiescent during bounded intake; never use caller buffers again.
            manifest = (byte[])manifest.Clone(); corpus = (byte[])corpus.Clone(); freeze = (byte[])freeze.Clone(); lineage = (byte[])lineage.Clone();
            var versions = new List<ParserCorpusGovernanceContinuity.TrustVersion>();
            foreach (var v in history) { Check(); Need(v.Statement.Length <= 256 * 1024, "LIMIT_EXCEEDED"); versions.Add(new((byte[])v.Statement.Clone(), v.ExpectedSha256)); }
            var signed = new List<ParserCorpusReviewGovernance.SignedReview>(); long signedBytes = 0;
            foreach (var r in reviews) { Check(); Need(r.Statement.Length <= 4096 && r.Signature.Length == 64, "LIMIT_EXCEEDED"); signedBytes += r.Statement.Length + r.Signature.Length; Need(signedBytes <= 32 * MiB, "LIMIT_EXCEEDED"); signed.Add(new((byte[])r.Statement.Clone(), (byte[])r.Signature.Clone())); }
            Need(IsHash(receipt.CorpusSha256) && Hash(corpus) == receipt.CorpusSha256, "CORPUS_BINDING");
            var pins = versions.Select(v => Hash(v.Statement)).ToArray();
            Need(prior is null || Prefix(prior.History, pins), "TRUST_HISTORY_ROLLBACK");
            var retained = prior?.RetainedDigests ?? Array.Empty<string>(); var registry = Registry(retained);
            Need(IsHash(registryPin) && Hash(registry) == registryPin, "REGISTRY_PIN_MISMATCH", true);
            var verified = ParserCorpusGovernanceContinuity.Verify(receipt, manifest, versions, historyPin, trustHeadPin, freeze, freezePin, signed, lineage, lineagePin, registry, registryPin, trustedUnixSeconds, token);
            Check(); if (verified.Status != "SyntheticContinuityVerified") return Failure(verified.ReasonCode ?? "GOVERNANCE_DENIED", verified.Status == "Blocked");
            // D2B validated exact fields and roles on these same private bytes.
            using var doc = JsonDocument.Parse(lineage, new JsonDocumentOptions { MaxDepth = 16 });
            var nextDigests = new HashSet<string>(retained, StringComparer.Ordinal);
            foreach (var row in doc.RootElement.GetProperty("cases").EnumerateArray())
            {
                Check(); foreach (string field in new[] { "rootSha256", "traceSha256", "completionEventsSha256", "windowMappingSha256", "collectionRecordSha256" })
                    nextDigests.Add(row.GetProperty(field).GetString()!);
                Need(nextDigests.Count <= MaxDigests, "STATE_LIMIT");
            }
            var state = new State("carthago.synthetic-admission-ledger.v1", head.Sequence + 1, head.Sha256, pins, nextDigests.OrderBy(x => x, StringComparer.Ordinal).ToArray(), Hash(manifest), Hash(corpus), Hash(freeze), Hash(lineage), Hash(registry), ParserCorpusGovernanceContinuity.HistoryDigest(pins), verified.ReviewedCases);
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(state); Need(bytes.Length <= MaxState, "STATE_LIMIT");
            var next = new Head(state.Sequence, Hash(bytes));
            var success = new Result("SyntheticAdmissionCommitted", null, next, verified.ReviewedCases);
            string pending = Path.Combine(root, "pending-" + Guid.NewGuid().ToString("N") + ".tmp");
            using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { stream.Write(bytes); stream.Flush(flushToDisk: true); }
            Check(); File.Move(pending, Path.Combine(root, FileName(state.Sequence)), overwrite: false);
            return success; // no cancellable operation after commit point
        }
        catch (Denied e) { return Failure(e.Code, e.Blocked); }
        catch (OperationCanceledException) { return Failure("CANCELLED", true); }
        catch (JsonException) { return Failure("STATE_INVALID"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException) { return Failure("IO_UNAVAILABLE", true); }
    }
}
