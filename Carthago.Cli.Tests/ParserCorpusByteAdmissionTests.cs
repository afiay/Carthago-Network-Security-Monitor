// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Carthago.Cli;
using Xunit;

namespace Carthago.Cli.Tests;

public sealed class ParserCorpusByteAdmissionTests
{
    private const string Revision = "a3b0e7330fde65935cdd680025d22d857b21e2ce";
    private const string OtherRevision = "bae295b5ae3ccce4fbc4001cd2148c83eb72bed2";
    private static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static string HashFile(string path) => Hash(File.ReadAllBytes(path));
    private static JsonObject Object(object value) => JsonSerializer.SerializeToNode(value)!.AsObject();
    private sealed class Fixture : IDisposable
    {
        internal string Root { get; } = Path.Combine(Path.GetTempPath(), "Carthago-admission-" + Guid.NewGuid().ToString("N"));
        internal JsonObject Manifest { get; }
        internal JsonObject Corpus { get; }
        internal JsonArray Artifacts => Manifest["artifacts"]!.AsArray();
        internal JsonArray Cases => Manifest["cases"]!.AsArray();
        internal JsonArray CorpusCases => Corpus["cases"]!.AsArray();
        internal string ManifestPin => HashFile(PathFor("manifest.json"));
        internal string CorpusPin => HashFile(PathFor("corpus.json"));
        internal string PathFor(string file) => Path.Combine(Root, file);
        internal Fixture(int count = 1, string origin = "Synthetic")
        {
            Directory.CreateDirectory(Root);
            Manifest = Object(new { schema = "carthago.parser-rate-admission.v1", campaignId = "synthetic-only", datasetId = "private-dataset", declaredOrigin = origin, policy = "M10.4-core-fault-screen-v1", corpusArtifactId = "corpus", artifacts = Array.Empty<object>(), cases = Array.Empty<object>() });
            Corpus = Object(new { schema = "carthago.parser-rate-corpus.v1", policy = "M10.4-core-fault-screen-v1", windowDurationSeconds = 300, datasetId = "private-dataset", declaredOrigin = origin, cases = Array.Empty<object>() });
            Artifact("config", "CaptureConfiguration"); Artifact("label", "LabelEvidence");
            for (int i = 1; i <= count; i++)
            {
                string trace = "trace-" + i, events = "events-" + i, map = "map-" + i, collect = "collect-" + i;
                Artifact(trace, "Trace"); Artifact(events, "CompletionEvents"); Artifact(map, "WindowMapping"); Artifact(collect, "CollectionRecord");
                string session = $"10000000-0000-0000-0000-{i:000000000000}", group = "group-" + i;
                string partition = i == 1 ? "Development" : "Holdout";
                Cases.Add(Object(new { caseId = "private-case-" + i, independenceGroup = group, sessionId = session, partition, label = "NoElevation", sourceRevision = Revision, collectionGroupId = "collection-" + i, traceArtifactId = trace, captureConfigurationArtifactId = "config", labelEvidenceArtifactId = "label", completionEventsArtifactId = events, windowMappingArtifactId = map, collectionRecordArtifactId = collect }));
                CorpusCases.Add(Object(new { caseId = "private-case-" + i, independenceGroup = group, sessionId = session, partition, label = "NoElevation", sourceRevision = Revision, traceSha256 = HashFile(PathFor(trace + ".bin")), labelEvidenceSha256 = HashFile(PathFor("label.bin")), captureConfigurationSha256 = HashFile(PathFor("config.bin")), windows = Enumerable.Range(0, 7).Select(index => new { index, closed = true, completedObservations = 100, adapterOutcomes = new { Parsed = 100 }, coreOutcomes = new { RecordProduced = 100 }, withoutCoreDisposition = 0, incompleteIpRecords = 0 }).ToArray() }));
            }
            Artifacts.Add(Object(new { artifactId = "corpus", role = "Corpus", relativePath = "corpus.json", bytes = 1, sha256 = new string('A', 64) }));
            Save();
        }
        internal JsonObject Entry(string id) => Artifacts.Select(n => n!.AsObject()).Single(n => n["artifactId"]!.GetValue<string>() == id);
        private void Artifact(string id, string role)
        {
            byte[] data = Encoding.UTF8.GetBytes("private-payload-" + id);
            File.WriteAllBytes(PathFor(id + ".bin"), data);
            Artifacts.Add(Object(new { artifactId = id, role, relativePath = id + ".bin", bytes = data.Length, sha256 = Hash(data) }));
        }
        internal void SaveManifest() => File.WriteAllText(PathFor("manifest.json"), Manifest.ToJsonString(), new UTF8Encoding(false));
        internal void SaveCorpusRaw(byte[] bytes)
        {
            File.WriteAllBytes(PathFor("corpus.json"), bytes);
            Entry("corpus")["bytes"] = bytes.Length; Entry("corpus")["sha256"] = Hash(bytes); SaveManifest();
        }
        internal void Save() => SaveCorpusRaw(Encoding.UTF8.GetBytes(Corpus.ToJsonString()));
        internal ParserCorpusByteAdmission.Receipt Verify(string? output = null, CancellationToken token = default) => ParserCorpusByteAdmission.Verify(Root, "manifest.json", ManifestPin, CorpusPin, new[] { Revision }, output, token);
        internal ParserCorpusByteAdmission.Receipt VerifyWith(string? manifest, string? corpus, IReadOnlyCollection<string>? revisions) => ParserCorpusByteAdmission.Verify(Root, "manifest.json", manifest, corpus, revisions);
        public void Dispose() => Directory.Delete(Root, true);
    }
    private static void Failure(ParserCorpusByteAdmission.Receipt r, string code, string status = "Rejected")
    { Assert.Equal(status, r.Status); Assert.Equal(code, r.ReasonCode); NonAuthority(r); }
    private static void NonAuthority(ParserCorpusByteAdmission.Receipt r)
    {
        using var doc = JsonDocument.Parse(r.Serialize());
        foreach (string flag in new[] { "lineageReviewed", "labelReviewed", "holdoutFrozen", "provenanceVerified", "calibrationEstablished", "detectionAuthority", "evaluationRecorded" }) Assert.False(doc.RootElement.GetProperty(flag).GetBoolean());
    }
    private static void NoSuccess(Fixture f)
    { Assert.False(File.Exists(f.PathFor("receipt.json"))); Assert.Empty(Directory.GetFiles(f.Root, ".carthago-admission-*.tmp")); }

    [Fact]
    public void PinnedManifestBindsExactCorpusBytes()
    {
        using var f = new Fixture(); var r = f.Verify();
        Assert.Equal("BytesVerified", r.Status); Assert.Null(r.ReasonCode); Assert.Equal(f.ManifestPin, r.ManifestSha256); Assert.Equal(f.CorpusPin, r.CorpusSha256);
        Assert.Equal(1, r.CaseCount); Assert.Equal(7, r.ArtifactCount); Assert.Equal(f.Artifacts.Sum(a => new FileInfo(f.PathFor(a!["relativePath"]!.GetValue<string>())).Length), r.VerifiedBytes); NonAuthority(r);
        var corpus = f.CorpusCases[0]!.AsObject(); corpus["traceSha256"] = new string('A', 64); f.Save(); Failure(f.Verify(), "CASE_MISMATCH");
    }
    [Fact]
    public void MissingOrWrongManifestPinRejects()
    {
        using var f = new Fixture();
        Failure(f.VerifyWith(null, f.CorpusPin, new[] { Revision }), "PIN_REQUIRED", "Blocked");
        Failure(f.VerifyWith("not-a-pin", f.CorpusPin, new[] { Revision }), "PIN_MISMATCH");
        Failure(f.VerifyWith(new string('F', 64), f.CorpusPin, new[] { Revision }), "PIN_MISMATCH");
        Failure(f.VerifyWith(f.ManifestPin, null, new[] { Revision }), "PIN_REQUIRED", "Blocked");
        Failure(f.VerifyWith(f.ManifestPin, f.CorpusPin, Array.Empty<string>()), "PIN_REQUIRED", "Blocked");
    }
    [Fact]
    public void CaseMappingsMustBeExactAndUnique()
    {
        using var f = new Fixture(2); f.CorpusCases[1]!["label"] = "Elevation"; f.Save(); Failure(f.Verify(), "CASE_MISMATCH");
        f.CorpusCases[1]!["label"] = "NoElevation"; f.Cases[1]!["caseId"] = "PRIVATE-CASE-1"; f.Save(); Failure(f.Verify(), "CASE_MISMATCH");
        f.Cases[1]!["caseId"] = "private-case-2"; f.CorpusCases.RemoveAt(1); f.Save(); Failure(f.Verify(), "CASE_MISMATCH");
    }
    [Fact]
    public void StrictJsonRejectsAmbiguousOrUnknownFields()
    {
        using var f = new Fixture(); string valid = f.Manifest.ToJsonString();
        File.WriteAllText(f.PathFor("manifest.json"), valid.Insert(1, "\"schema\":\"carthago.parser-rate-admission.v1\",")); Failure(f.Verify(), "SCHEMA_INVALID");
        File.WriteAllText(f.PathFor("manifest.json"), valid.Insert(1, "\"unexpected\":true,")); Failure(f.Verify(), "SCHEMA_INVALID");
        File.WriteAllBytes(f.PathFor("manifest.json"), new byte[] { 0xff }); Failure(f.Verify(), "JSON_INVALID");
        File.WriteAllBytes(f.PathFor("manifest.json"), new byte[] { 0xef, 0xbb, 0xbf }.Concat(Encoding.UTF8.GetBytes(valid)).ToArray()); Failure(f.Verify(), "JSON_INVALID");
        f.SaveCorpusRaw(Encoding.UTF8.GetBytes(f.Corpus.ToJsonString().Replace("\"Parsed\":100", "\"Parsed\":100,\"Parsed\":100", StringComparison.Ordinal))); Failure(f.Verify(), "SCHEMA_INVALID");
        f.SaveCorpusRaw(Encoding.UTF8.GetBytes(f.Corpus.ToJsonString().Replace("\"index\":0", "\"index\":0e0", StringComparison.Ordinal))); Failure(f.Verify(), "SCHEMA_INVALID");
    }
    [Fact]
    public void ResourceLimitsRejectWithoutUnboundedReads()
    {
        using var f = new Fixture(); string pin = f.ManifestPin, corpus = f.CorpusPin;
        using (var stream = File.OpenWrite(f.PathFor("manifest.json"))) stream.SetLength(ParserCorpusByteAdmission.MaximumJsonBytes + 1L);
        // Supply the previous valid pin; length must reject before digest or JSON processing.
        var r = f.VerifyWith(pin, corpus, new[] { Revision }); Failure(r, "LIMIT_EXCEEDED"); Assert.Null(r.ManifestSha256); Assert.Equal(0L, r.VerifiedBytes);
        f.Save(); f.Entry("trace-1")["bytes"] = 268435457L; f.SaveManifest(); Failure(f.Verify(), "LIMIT_EXCEEDED");
        f.Save(); f.Entry("trace-1")["bytes"] = new FileInfo(f.PathFor("trace-1.bin")).Length; f.SaveManifest();
        File.WriteAllText(f.PathFor("manifest.json"), new string('[', 17) + "0" + new string(']', 17)); Failure(f.Verify(), "LIMIT_EXCEEDED");
        using var aggregate = new Fixture(2);
        foreach (var a in aggregate.Artifacts.Where(a => a!["role"]!.GetValue<string>() != "Corpus")) a!["bytes"] = 268435456L;
        aggregate.SaveManifest(); var exceeded = aggregate.Verify(); Failure(exceeded, "LIMIT_EXCEEDED"); Assert.Equal(0L, exceeded.VerifiedBytes);
    }
    [Fact]
    public void UnsafePathsAndReparsePointsReject()
    {
        using var f = new Fixture();
        foreach (string path in new[] { "../trace-1.bin", "a//b", "con.bin", "a.", "a:b", "A.bin", "a/b/c/d/e/f/g/h/i", "a\\b", "c:/a" })
        { f.Entry("trace-1")["relativePath"] = path; f.SaveManifest(); Failure(f.Verify(), "PATH_UNSAFE"); }
        // A genuine Windows NTFS junction is required; inability to create it fails the Fact.
        Assert.True(OperatingSystem.IsWindows()); string target = f.PathFor("target"), junction = f.PathFor("junction"); Directory.CreateDirectory(target);
        File.Copy(f.PathFor("trace-1.bin"), Path.Combine(target, "trace.bin"));
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/d /c mklink /J \"{junction}\" \"{target}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        try
        {
            using var process = Process.Start(info) ?? throw new InvalidOperationException("Junction process unavailable.");
            if (!process.WaitForExit(10000)) { process.Kill(); throw new InvalidOperationException("Junction creation timeout."); }
            Assert.Equal(0, process.ExitCode); Assert.True((File.GetAttributes(junction) & FileAttributes.ReparsePoint) != 0);
            f.Entry("trace-1")["relativePath"] = "junction/trace.bin"; f.SaveManifest(); Failure(f.Verify(), "PATH_UNSAFE");
        }
        finally { if (Directory.Exists(junction)) Directory.Delete(junction, false); }
    }
    [Fact]
    public void ArtifactRoleLengthDigestAndCoverageMustMatch()
    {
        using var f = new Fixture(); var trace = f.Entry("trace-1");
        trace["role"] = "WindowMapping"; f.SaveManifest(); Failure(f.Verify(), "ROLE_MISMATCH"); trace["role"] = "Trace";
        trace["bytes"] = 1; f.SaveManifest(); Failure(f.Verify(), "ARTIFACT_MISMATCH"); trace["bytes"] = new FileInfo(f.PathFor("trace-1.bin")).Length;
        f.SaveManifest(); byte[] old = File.ReadAllBytes(f.PathFor("trace-1.bin")); byte[] changed = (byte[])old.Clone(); changed[0] ^= 1; File.WriteAllBytes(f.PathFor("trace-1.bin"), changed); Failure(f.Verify(), "ARTIFACT_MISMATCH"); File.WriteAllBytes(f.PathFor("trace-1.bin"), old);
        f.Artifacts.Add(Object(new { artifactId = "unused", role = "Trace", relativePath = "unused.bin", bytes = 1, sha256 = new string('F', 64) })); f.SaveManifest(); Failure(f.Verify(), "ROLE_MISMATCH");
    }
    [Fact]
    public void SourceRevisionMustBeExternallyAllowedAndMatchCorpus()
    {
        using var f = new Fixture(); f.Cases[0]!["sourceRevision"] = OtherRevision; f.SaveManifest(); Failure(f.Verify(), "SOURCE_NOT_ALLOWED");
        Failure(f.VerifyWith(f.ManifestPin, f.CorpusPin, new[] { Revision, OtherRevision }), "CASE_MISMATCH");
        f.CorpusCases[0]!["sourceRevision"] = OtherRevision.ToUpperInvariant(); f.Save(); Assert.Equal("BytesVerified", f.VerifyWith(f.ManifestPin, f.CorpusPin, new[] { OtherRevision }).Status);
    }
    [Fact]
    public void MutationOrReopenCannotPromoteByteReceiptToEvaluation()
    {
        using var f = new Fixture(); var old = f.Verify("receipt.json"); Assert.Equal("BytesVerified", old.Status); byte[] receipt = File.ReadAllBytes(f.PathFor("receipt.json"));
        string m = f.ManifestPin, c = f.CorpusPin; byte[] bytes = File.ReadAllBytes(f.PathFor("corpus.json")); bytes[0] = (byte)'['; File.WriteAllBytes(f.PathFor("corpus.json"), bytes);
        Failure(f.VerifyWith(m, c, new[] { Revision }), "PIN_MISMATCH"); Assert.Equal(receipt, File.ReadAllBytes(f.PathFor("receipt.json"))); NonAuthority(old);
    }
    [Fact]
    public void DuplicateDeclaredLineageAndCrossPartitionGroupReject()
    {
        using var f = new Fixture(2);
        foreach (string key in new[] { "independenceGroup", "collectionGroupId", "sessionId", "traceArtifactId", "completionEventsArtifactId", "windowMappingArtifactId", "collectionRecordArtifactId" })
        {
            JsonNode saved = f.Cases[1]![key]!.DeepClone(); f.Cases[1]![key] = f.Cases[0]![key]!.DeepClone(); f.SaveManifest(); Failure(f.Verify(), "LINEAGE_CONFLICT"); f.Cases[1]![key] = saved;
        }
        f.Entry("trace-2")["sha256"] = f.Entry("trace-1")["sha256"]!.DeepClone(); f.SaveManifest(); Failure(f.Verify(), "LINEAGE_CONFLICT");
    }
    [Fact]
    public void SharedConfigurationAndLabelEvidenceAreAllowed()
    {
        using var f = new Fixture(2); var r = f.Verify(); Assert.Equal("BytesVerified", r.Status); Assert.Equal(2, r.CaseCount); Assert.Equal(11, r.ArtifactCount); NonAuthority(r);
    }
    [Fact]
    public void DeclaredLabelsCannotGrantReview()
    {
        using var f = new Fixture(1, "ControlledCapture"); f.Cases[0]!["label"] = "Elevation"; f.CorpusCases[0]!["label"] = "Elevation"; f.Save(); var r = f.Verify(); Assert.Equal("BytesVerified", r.Status); NonAuthority(r);
        f.Cases[0]!["labelReviewed"] = true; f.SaveManifest(); Failure(f.Verify(), "SCHEMA_INVALID");
    }
    [Fact]
    public void SyntheticWitnessCannotGrantAuthority()
    {
        using var f = new Fixture(); var r = f.Verify(); Assert.Equal("BytesVerified", r.Status); NonAuthority(r); f.Manifest["detectionAuthority"] = true; f.SaveManifest(); Failure(f.Verify(), "SCHEMA_INVALID");
    }
    [Fact]
    public void PrivatePayloadAndPathsAreNotLogged()
    {
        using var f = new Fixture(); var r = f.Verify(); Assert.Equal("BytesVerified", r.Status);
        string text = Encoding.UTF8.GetString(r.Serialize()); foreach (string secret in new[] { "private-case", "private-dataset", "private-payload", "trace-1.bin", "NoElevation", f.Root }) Assert.DoesNotContain(secret, text);
        File.Delete(f.PathFor("trace-1.bin")); r = f.Verify(); Failure(r, "ARTIFACT_MISSING", "Blocked"); Assert.DoesNotContain("trace-1.bin", Encoding.UTF8.GetString(r.Serialize()));
    }
    [Fact]
    public void MissingEvidenceIsBlockedNotQualified()
    {
        using var f = new Fixture(); File.Delete(f.PathFor("events-1.bin")); Failure(f.Verify("receipt.json"), "ARTIFACT_MISSING", "Blocked"); NoSuccess(f);
    }
    [Fact]
    public async Task ExistingEvaluatorContractRemainsUnchanged()
    {
        using var f = new Fixture(); Assert.Equal("BytesVerified", f.Verify().Status);
        using var output = new StringWriter(); using var error = new StringWriter(); string report = f.PathFor("legacy.json");
        int code = await CliApplication.RunAsync(new[] { "parser", "evaluate", "--corpus", f.PathFor("corpus.json"), "--sha256", f.CorpusPin, "--output", report, "--json" }, output, error, default);
        Assert.Equal(CliApplication.Success, code); Assert.Empty(error.ToString()); using var doc = JsonDocument.Parse(File.ReadAllBytes(report));
        Assert.Equal("carthago.parser-rate-report.v1", doc.RootElement.GetProperty("schema").GetString()); Assert.False(doc.RootElement.GetProperty("detectionAuthority").GetBoolean()); Assert.Equal(1, doc.RootElement.GetProperty("development").GetProperty("trueNegative").GetInt64());
        // The byte gate preserves gaps and negative accounting rather than repairing them.
        f.CorpusCases[0]!["windows"]![6]!["index"] = 8; f.CorpusCases[0]!["windows"]![6]!["completedObservations"] = -1; f.Save(); Assert.Equal("BytesVerified", f.Verify().Status);
    }
    [Fact]
    public void CancellationAndFailurePublishNoSuccessReceipt()
    {
        using var f = new Fixture(); using var c = new CancellationTokenSource(); c.Cancel(); Failure(f.Verify("receipt.json", c.Token), "CANCELLED", "Blocked"); NoSuccess(f);
        File.Delete(f.PathFor("map-1.bin")); Failure(f.Verify("receipt.json"), "ARTIFACT_MISSING", "Blocked"); NoSuccess(f);
    }
    [Fact]
    public void ReceiptIsExclusiveAndNonAuthoritative()
    {
        using var f = new Fixture(); var first = f.Verify("receipt.json"); Assert.Equal("BytesVerified", first.Status); var second = f.Verify("second.json"); Assert.Equal("BytesVerified", second.Status);
        byte[] bytes = File.ReadAllBytes(f.PathFor("receipt.json")); Assert.Equal(bytes, File.ReadAllBytes(f.PathFor("second.json"))); Assert.Equal(bytes, first.Serialize()); NonAuthority(first);
        Failure(f.Verify("receipt.json"), "PUBLICATION_CONFLICT"); Assert.Equal(bytes, File.ReadAllBytes(f.PathFor("receipt.json"))); Assert.Empty(Directory.GetFiles(f.Root, ".carthago-admission-*.tmp"));
    }
}
