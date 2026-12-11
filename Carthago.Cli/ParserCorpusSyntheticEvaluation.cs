// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Carthago.Services;

namespace Carthago.Cli;

// Internal synthetic evidence bridge. No live capture, rule promotion or public CLI entry point.
// Independent pins and trusted, cooperative local roots are caller obligations.
internal static class ParserCorpusSyntheticEvaluation
{
    private const int MiB = 1024 * 1024;
    internal sealed record Result(string Status, string? ReasonCode, string? BundleSha256)
    {
        internal bool LineageReviewed => false;
        internal bool LabelReviewed => false;
        internal bool HoldoutFrozen => false;
        internal bool ProvenanceVerified => false;
        internal bool CalibrationEstablished => false;
        internal bool DetectionAuthority => false;
        internal bool EvaluationRecorded => false;
    }
    private sealed class Denied(string code, bool blocked = false) : Exception
    { internal string Code { get; } = code; internal bool Blocked { get; } = blocked; }
    private static void Need(bool condition, string code, bool blocked = false)
    { if (!condition) throw new Denied(code, blocked); }
    private static string Hash(byte[] value) => Convert.ToHexString(SHA256.HashData(value));
    private static bool Pin(string? value) => value is { Length: 64 } && value.Any(c => c != '0') && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static void Ordinary(string path, bool directory)
    {
        var a = File.GetAttributes(path);
        Need((a & (FileAttributes.ReparsePoint | FileAttributes.Device)) == 0 && ((a & FileAttributes.Directory) != 0) == directory, "PATH_UNSAFE");
    }
    private static string Root(string path)
    {
        Need(OperatingSystem.IsWindows(), "IO_UNAVAILABLE", true);
        Need(Path.IsPathFullyQualified(path) && !path.StartsWith("\\\\", StringComparison.Ordinal), "PATH_UNSAFE");
        path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var drive = new DriveInfo(Path.GetPathRoot(path)!);
        Need(drive.DriveType == DriveType.Fixed && drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase), "IO_UNAVAILABLE", true);
        for (DirectoryInfo? d = new(path); d is not null; d = d.Parent) Ordinary(d.FullName, true);
        return path;
    }
    private static bool Overlap(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase) ||
        a.StartsWith(Path.TrimEndingDirectorySeparator(b) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
        b.StartsWith(Path.TrimEndingDirectorySeparator(a) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    private static byte[] Read(string path, int maximum)
    {
        Ordinary(path, false);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Need(stream.Length > 0 && stream.Length <= maximum, "LIMIT_EXCEEDED");
        var bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes);
        Need(stream.ReadByte() == -1, "INPUT_CHANGED"); return bytes;
    }
    private static string EvaluatorDiskHash()
    {
        string path = typeof(ParserRateCorpus).Assembly.Location;
        Need(!string.IsNullOrEmpty(path), "EVALUATOR_IDENTITY_UNAVAILABLE", true);
        Ordinary(path, false);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Need(stream.Length is > 0 and <= 128 * MiB, "LIMIT_EXCEEDED");
        return Convert.ToHexString(SHA256.HashData(stream));
    }
    internal static Result Execute(string sourceRoot, string manifestPath, string ledgerRoot,
        ParserCorpusAdmissionLedger.Head expectedHead, string outputRoot, byte[] corpus,
        string? manifestPin, string? corpusPin, IReadOnlyCollection<string> allowedSourceRevisions,
        string? evaluatorDiskPin, CancellationToken token = default)
    {
        var timer = Stopwatch.StartNew();
        void Check() { token.ThrowIfCancellationRequested(); Need(timer.Elapsed < TimeSpan.FromSeconds(120), "LIMIT_EXCEEDED"); }
        try
        {
            Check();
            Need(Pin(manifestPin) && Pin(corpusPin) && Pin(evaluatorDiskPin) && expectedHead.Sequence is > 0 and <= 32 && Pin(expectedHead.Sha256), "PIN_REQUIRED", true);
            Need(corpus.Length is > 0 and <= 8 * MiB && allowedSourceRevisions.Count is > 0 and <= 128, "LIMIT_EXCEEDED");
            // Caller must keep collection and buffer quiescent during intake. Use private bytes thereafter.
            byte[] snapshot = (byte[])corpus.Clone();
            string[] revisions = allowedSourceRevisions.ToArray();
            Need(revisions.Length is > 0 and <= 128 && revisions.All(r => r is { Length: 40 } && r.All(Uri.IsHexDigit)), "SOURCE_PIN_INVALID");
            Need(Hash(snapshot) == corpusPin, "CORPUS_BINDING");
            sourceRoot = Root(sourceRoot); ledgerRoot = Root(ledgerRoot); outputRoot = Root(outputRoot);
            Need(!Overlap(sourceRoot, ledgerRoot) && !Overlap(sourceRoot, outputRoot) && !Overlap(ledgerRoot, outputRoot), "ROOT_OVERLAP");
            var admitted = ParserCorpusByteAdmission.Verify(sourceRoot, manifestPath, manifestPin, corpusPin, revisions, token: token);
            Check();
            Need(admitted.Status == "BytesVerified", "BYTE_ADMISSION_REQUIRED", admitted.Status == "Blocked");
            Need(admitted.ManifestSha256 == manifestPin && admitted.CorpusSha256 == corpusPin, "ADMISSION_BINDING");
            var recovered = ParserCorpusAdmissionLedger.Recover(ledgerRoot, expectedHead, token);
            Check(); Need(recovered.Status == "SyntheticHeadVerified" && recovered.CommittedHead == expectedHead, "LEDGER_ADMISSION_REQUIRED", recovered.Status == "Blocked");
            // Recover establishes the chain at that instant. Re-read only the independently pinned entry.
            // A newer cooperative append does not alter this historical immutable identity.
            string entryName = "entry-" + expectedHead.Sequence.ToString("D4", CultureInfo.InvariantCulture) + ".json";
            byte[] entry = Read(Path.Combine(ledgerRoot, entryName), 2 * MiB);
            Need(Hash(entry) == expectedHead.Sha256, "LEDGER_ENTRY_BINDING");
            using (var doc = JsonDocument.Parse(entry, new JsonDocumentOptions { MaxDepth = 8 }))
            {
                var state = doc.RootElement;
                Need(state.GetProperty("Schema").GetString() == "carthago.synthetic-admission-ledger.v1" &&
                    state.GetProperty("Sequence").GetInt32() == expectedHead.Sequence &&
                    state.GetProperty("ManifestSha256").GetString() == manifestPin &&
                    state.GetProperty("CorpusSha256").GetString() == corpusPin &&
                    state.GetProperty("ReviewedCases").GetInt32() == admitted.CaseCount, "LEDGER_CORPUS_BINDING");
            }
            // Reject non-synthetic origin before invoking the canonical evaluator.
            using (var doc = JsonDocument.Parse(snapshot, new JsonDocumentOptions { MaxDepth = 16 }))
                Need(doc.RootElement.GetProperty("declaredOrigin").GetString() == "Synthetic", "SYNTHETIC_ONLY");
            Check(); string diskHash = EvaluatorDiskHash(); Need(diskHash == evaluatorDiskPin, "EVALUATOR_PIN_MISMATCH");
            using var input = new MemoryStream(snapshot, writable: false);
            var evaluated = ParserRateCorpus.ReadAndEvaluate(input, corpusPin!);
            Check(); Need(evaluated.DeclaredOrigin == "Synthetic" && evaluated.CorpusSha256 == corpusPin && evaluated.CaseCount == admitted.CaseCount, "EVALUATOR_BINDING");
            byte[] report = ParserRateCorpus.SerializeReceipt(evaluated);
            Need(report.Length is > 0 and <= 64 * 1024, "LIMIT_EXCEEDED");
            Need(EvaluatorDiskHash() == diskHash, "EVALUATOR_PIN_MISMATCH");
            // MVID describes the executing module; disk hash does not attest mapped executable pages.
            byte[] bundle = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = "carthago.synthetic-evaluation-bundle.v1", scope = "SyntheticOnly",
                manifestSha256 = manifestPin, corpusSha256 = corpusPin,
                ledgerSequence = expectedHead.Sequence, ledgerHeadSha256 = expectedHead.Sha256,
                evaluatorModuleVersionId = typeof(ParserRateCorpus).Module.ModuleVersionId,
                evaluatorAssemblyDiskSha256 = diskHash,
                caseCount = admitted.CaseCount, reportSha256 = Hash(report), reportBase64 = Convert.ToBase64String(report),
                syntheticEvaluationRecorded = true, lineageReviewed = false, labelReviewed = false, holdoutFrozen = false,
                provenanceVerified = false, calibrationEstablished = false, detectionAuthority = false, evaluationRecorded = false
            });
            Need(bundle.Length <= 128 * 1024, "LIMIT_EXCEEDED");
            string destination = Path.Combine(outputRoot, "evaluation-" + expectedHead.Sha256 + ".json");
            Need(!File.Exists(destination) && !Directory.Exists(destination), "PUBLICATION_CONFLICT");
            string pending = Path.Combine(outputRoot, "pending-" + Guid.NewGuid().ToString("N") + ".tmp");
            var success = new Result("SyntheticEvaluationPublished", null, Hash(bundle));
            using (var writer = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { writer.Write(bundle); writer.Flush(flushToDisk: true); }
            Check();
            var finalHead = ParserCorpusAdmissionLedger.Recover(ledgerRoot, expectedHead, token);
            Check(); Need(finalHead.Status == "SyntheticHeadVerified" && finalHead.CommittedHead == expectedHead, "LEDGER_ADMISSION_REQUIRED", true);
            try { File.Move(pending, destination, overwrite: false); }
            catch (IOException) when (File.Exists(destination) || Directory.Exists(destination)) { throw new Denied("PUBLICATION_CONFLICT"); }
            return success; // no cancellable operation after commit point
        }
        catch (Denied e) { return new(e.Blocked ? "Blocked" : "Rejected", e.Code, null); }
        catch (OperationCanceledException) { return new("Blocked", "CANCELLED", null); }
        catch (Exception e) when (e is JsonException or InvalidDataException or KeyNotFoundException or InvalidOperationException or FormatException or OverflowException)
        { return new("Rejected", "EVIDENCE_INVALID", null); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException)
        { return new("Blocked", "IO_UNAVAILABLE", null); }
    }
}
