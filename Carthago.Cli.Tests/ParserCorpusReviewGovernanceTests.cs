// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Carthago.Cli;
using Xunit;

namespace Carthago.Cli.Tests;

public sealed class ParserCorpusReviewGovernanceTests
{
    private const long Now = 1_800_000_100;
    private const string Revision = "6172bbdfee87ed0a1200a5a6fbfd74baf44f17db";
    private static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static byte[] Bytes(JsonNode node) => Encoding.UTF8.GetBytes(node.ToJsonString());
    private static JsonObject Object(object value) => JsonSerializer.SerializeToNode(value)!.AsObject();
    private sealed class Fixture : IDisposable
    {
        internal readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        internal readonly JsonObject Manifest;
        internal readonly JsonObject Trust;
        internal readonly JsonObject Freeze;
        internal readonly JsonObject[] Statements;
        internal readonly ParserCorpusReviewGovernance.SignedReview[] Reviews = new ParserCorpusReviewGovernance.SignedReview[2];
        internal readonly Dictionary<string, byte[]> Files = new(StringComparer.Ordinal);
        internal readonly JsonArray Artifacts = new();
        internal readonly JsonArray Cases = new();
        internal readonly JsonArray CorpusCases = new();
        internal readonly byte[] Corpus;
        internal string? TrustPin, FreezePin;
        internal Fixture()
        {
            Add("config", "CaptureConfiguration"); Add("label", "LabelEvidence");
            for (int i = 1; i <= 2; i++)
            {
                string trace = "trace-" + i, events = "events-" + i, map = "map-" + i, collect = "collect-" + i;
                Add(trace, "Trace"); Add(events, "CompletionEvents"); Add(map, "WindowMapping"); Add(collect, "CollectionRecord");
                string id = "case-" + i, session = $"10000000-0000-0000-0000-{i:000000000000}", group = "group-" + i;
                string partition = i == 1 ? "Development" : "Holdout", label = i == 1 ? "NoElevation" : "Elevation";
                Cases.Add(Object(new { caseId = id, independenceGroup = group, sessionId = session, partition, label, sourceRevision = Revision, collectionGroupId = "collection-" + i, traceArtifactId = trace, captureConfigurationArtifactId = "config", labelEvidenceArtifactId = "label", completionEventsArtifactId = events, windowMappingArtifactId = map, collectionRecordArtifactId = collect }));
                CorpusCases.Add(Object(new { caseId = id, independenceGroup = group, sessionId = session, partition, label, sourceRevision = Revision, traceSha256 = Hash(Files[trace + ".bin"]), labelEvidenceSha256 = Hash(Files["label.bin"]), captureConfigurationSha256 = Hash(Files["config.bin"]), windows = Enumerable.Range(0, 7).Select(index => new { index, closed = true, completedObservations = 100, adapterOutcomes = new { Parsed = 100 }, coreOutcomes = new { RecordProduced = 100 }, withoutCoreDisposition = 0, incompleteIpRecords = 0 }).ToArray() }));
            }
            var corpus = Object(new { schema = "carthago.parser-rate-corpus.v1", policy = "M10.4-core-fault-screen-v1", windowDurationSeconds = 300, datasetId = "synthetic-dataset", declaredOrigin = "Synthetic" });
            corpus["cases"] = CorpusCases; Corpus = Bytes(corpus);
            Add("corpus", "Corpus", Corpus, "corpus.json");
            Manifest = Object(new { schema = "carthago.parser-rate-admission.v1", campaignId = "synthetic-d2", datasetId = "synthetic-dataset", declaredOrigin = "Synthetic", policy = "M10.4-core-fault-screen-v1", corpusArtifactId = "corpus" });
            Manifest["artifacts"] = Artifacts; Manifest["cases"] = Cases;
            Trust = Object(new { schema = "carthago.synthetic-review-trust.v1", campaignId = "synthetic-d2", protocolId = "reference-v1", issuedAt = Now - 90, expiresAt = Now + 300, reviewers = new[] { new { reviewerId = "reviewer-a", publicKey = Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo()), validFrom = Now - 100, validUntil = Now + 300, revoked = false } } });
            Statements = Enumerable.Range(0, 2).Select(i => Object(new { schema = "carthago.synthetic-label-review.v1", campaignId = "synthetic-d2", manifestSha256 = Hash(Bytes(Manifest)), corpusSha256 = Hash(Corpus), trustSha256 = Hash(Bytes(Trust)), protocolId = "reference-v1", caseId = "case-" + (i + 1), reviewerId = "reviewer-a", label = i == 0 ? "NoElevation" : "Elevation", labelEvidenceSha256 = Hash(Files["label.bin"]), reviewedAt = Now - 30, decision = "Approved", rightsConfirmed = true, independentReference = true })).ToArray();
            Freeze = Object(new { schema = "carthago.synthetic-review-freeze.v1", campaignId = "synthetic-d2", manifestSha256 = Hash(Bytes(Manifest)), corpusSha256 = Hash(Corpus), trustSha256 = Hash(Bytes(Trust)), protocolId = "reference-v1", frozenAt = Now - 10, cases = Enumerable.Range(0, 2).Select(i => new { caseId = "case-" + (i + 1), partition = i == 0 ? "Development" : "Holdout", label = i == 0 ? "NoElevation" : "Elevation", collectorId = "collector-a", lineageGroupId = "lineage-" + (i + 1), reviewSha256 = new string('A', 64) }).ToArray() });
            Rebind();
        }
        private void Add(string id, string role, byte[]? bytes = null, string? path = null)
        {
            bytes ??= Encoding.UTF8.GetBytes("synthetic-" + id); path ??= id + ".bin";
            Files.Add(path, bytes); Artifacts.Add(Object(new { artifactId = id, role, relativePath = path, bytes = bytes.Length, sha256 = Hash(bytes) }));
        }
        internal void Rebind()
        {
            TrustPin = Hash(Bytes(Trust));
            for (int i = 0; i < Statements.Length; i++)
            {
                Statements[i]["manifestSha256"] = Hash(Bytes(Manifest)); Statements[i]["trustSha256"] = TrustPin;
                byte[] raw = Bytes(Statements[i]);
                Reviews[i] = new(raw, Key.SignData(raw, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
                Freeze["cases"]![i]!["reviewSha256"] = ParserCorpusReviewGovernance.ReviewDigest(Reviews[i]);
            }
            Freeze["manifestSha256"] = Hash(Bytes(Manifest)); Freeze["trustSha256"] = TrustPin; SealFreeze();
        }
        internal void SealFreeze() => FreezePin = Hash(Bytes(Freeze));
        // Unit-level fixture receipt; integration test below uses actual byte admission.
        internal ParserCorpusByteAdmission.Receipt UnitReceipt() => new("BytesVerified", null, Hash(Bytes(Manifest)), Hash(Corpus), 2, Artifacts.Count, Files.Values.Sum(x => (long)x.Length));
        internal ParserCorpusReviewGovernance.Result Run(ParserCorpusByteAdmission.Receipt? receipt = null, CancellationToken token = default, byte[]? manifest = null, byte[]? trust = null, byte[]? freeze = null, IReadOnlyList<ParserCorpusReviewGovernance.SignedReview>? reviews = null)
            => ParserCorpusReviewGovernance.Verify(receipt ?? UnitReceipt(), manifest ?? Bytes(Manifest), trust ?? Bytes(Trust), TrustPin, freeze ?? Bytes(Freeze), FreezePin, reviews ?? Reviews, Now, token);
        public void Dispose() => Key.Dispose();
    }
    private static void NoAuthority(ParserCorpusReviewGovernance.Result r)
    {
        Assert.False(r.LineageReviewed); Assert.False(r.LabelReviewed); Assert.False(r.HoldoutFrozen); Assert.False(r.ProvenanceVerified); Assert.False(r.CalibrationEstablished); Assert.False(r.DetectionAuthority); Assert.False(r.EvaluationRecorded);
    }
    private static void Denied(ParserCorpusReviewGovernance.Result r, string code, string status = "Rejected")
    { Assert.Equal(status, r.Status); Assert.Equal(code, r.ReasonCode); Assert.Equal(0, r.ReviewedCases); NoAuthority(r); }
    [Fact]
    public void SyntheticReviewAndFreezeRemainNonAuthoritative()
    {
        using var f = new Fixture(); var r = f.Run(); Assert.Equal("SyntheticGovernanceVerified", r.Status); Assert.Null(r.ReasonCode); Assert.Equal(2, r.ReviewedCases); NoAuthority(r);
    }
    [Fact]
    public void ExistingByteAdmissionFeedsGovernance()
    {
        using var f = new Fixture(); string root = Path.Combine(Path.GetTempPath(), "Carthago-d2-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(root);
        try
        {
            foreach (var item in f.Files) File.WriteAllBytes(Path.Combine(root, item.Key), item.Value);
            File.WriteAllBytes(Path.Combine(root, "manifest.json"), Bytes(f.Manifest));
            var receipt = ParserCorpusByteAdmission.Verify(root, "manifest.json", Hash(Bytes(f.Manifest)), Hash(f.Corpus), new[] { Revision });
            Assert.Equal("BytesVerified", receipt.Status); var r = f.Run(receipt); Assert.Equal("SyntheticGovernanceVerified", r.Status); Assert.Equal(2, r.ReviewedCases); NoAuthority(r);
        }
        finally { Directory.Delete(root, true); }
    }
    [Fact]
    public void MissingByteAdmissionCannotProceed()
    {
        using var f = new Fixture(); Denied(f.Run(f.UnitReceipt() with { Status = "Blocked" }), "BYTE_ADMISSION_REQUIRED", "Blocked");
        Denied(f.Run(f.UnitReceipt() with { ArtifactCount = 1 }), "BYTE_BINDING_MISMATCH");
    }
    [Fact]
    public void IndependentPinsAreMandatory()
    {
        using var f = new Fixture(); f.TrustPin = null; Denied(f.Run(), "PIN_REQUIRED", "Blocked"); f.Rebind(); f.FreezePin = null; Denied(f.Run(), "PIN_REQUIRED", "Blocked");
    }
    [Fact]
    public void ChangedBytesCannotReusePins()
    {
        using var f = new Fixture(); var changed = Bytes(f.Manifest).Concat(new byte[] { 32 }).ToArray(); Denied(f.Run(manifest: changed), "PIN_MISMATCH");
        f.Trust["protocolId"] = "other"; Denied(f.Run(), "PIN_MISMATCH"); f.Rebind(); f.Freeze["frozenAt"] = Now; Denied(f.Run(), "PIN_MISMATCH");
    }
    [Fact]
    public void RevokedReviewerIsBlockedEvenWithValidSignature()
    {
        using var f = new Fixture(); f.Trust["reviewers"]![0]!["revoked"] = true; f.Rebind(); Denied(f.Run(), "REVIEWER_REVOKED", "Blocked");
    }
    [Fact]
    public void StaleTrustAndExpiredReviewerAreBlocked()
    {
        using var f = new Fixture(); f.Trust["expiresAt"] = Now; f.Rebind(); Denied(f.Run(), "TRUST_STALE", "Blocked");
        f.Trust["expiresAt"] = Now + 300; f.Trust["reviewers"]![0]!["validUntil"] = Now; f.Rebind(); Denied(f.Run(), "REVIEW_TIME", "Blocked");
    }
    [Fact]
    public void ReviewerMustBeKnownAndDifferentFromCollector()
    {
        using var f = new Fixture(); f.Statements[0]["reviewerId"] = "unknown"; f.Rebind(); Denied(f.Run(), "REVIEWER_UNKNOWN", "Blocked");
        f.Statements[0]["reviewerId"] = "reviewer-a"; f.Freeze["cases"]![0]!["collectorId"] = "Reviewer-A"; f.Rebind(); Denied(f.Run(), "REVIEW_NOT_INDEPENDENT", "Blocked");
    }
    [Fact]
    public void IndependentFreezeRejectsRelatedCasesAcrossPartitions()
    {
        using var f = new Fixture(); f.Freeze["cases"]![1]!["lineageGroupId"] = "Lineage-1"; f.SealFreeze(); Denied(f.Run(), "LINEAGE_CONFLICT");
    }
    [Fact]
    public void FreezeBindsExactLabelAndPartition()
    {
        using var f = new Fixture(); f.Freeze["cases"]![1]!["partition"] = "Development"; f.SealFreeze(); Denied(f.Run(), "FREEZE_BINDING");
        f.Freeze["cases"]![1]!["partition"] = "Holdout"; f.Freeze["cases"]![1]!["label"] = "NoElevation"; f.SealFreeze(); Denied(f.Run(), "FREEZE_BINDING");
    }
    [Fact]
    public void FreezeAndReviewsRequireExactCaseCoverage()
    {
        using var f = new Fixture(); Denied(f.Run(reviews: new[] { f.Reviews[0] }), "CASE_COVERAGE");
        Denied(f.Run(reviews: new[] { f.Reviews[0], f.Reviews[0] }), "CASE_COVERAGE");
        f.Freeze["cases"]!.AsArray().RemoveAt(1); f.SealFreeze(); Denied(f.Run(), "CASE_COVERAGE");
    }
    [Fact]
    public void SignatureAndLabelEvidenceAreBound()
    {
        using var f = new Fixture(); var bad = new byte[64]; f.Reviews[0] = f.Reviews[0] with { Signature = bad };
        Denied(f.Run(), "REVIEW_BINDING");
        f.Freeze["cases"]![0]!["reviewSha256"] = ParserCorpusReviewGovernance.ReviewDigest(f.Reviews[0]); f.SealFreeze(); Denied(f.Run(), "SIGNATURE_INVALID");
        f.Statements[0]["labelEvidenceSha256"] = new string('F', 64); f.Rebind(); Denied(f.Run(), "REVIEW_BINDING");
    }
    [Fact]
    public void MissingRightsOrConflictedReviewStaysBlocked()
    {
        using var f = new Fixture(); f.Statements[0]["rightsConfirmed"] = false; f.Rebind(); Denied(f.Run(), "REVIEW_PENDING", "Blocked");
        f.Statements[0]["rightsConfirmed"] = true; f.Statements[0]["decision"] = "Conflicted"; f.Rebind(); Denied(f.Run(), "REVIEW_PENDING", "Blocked");
        f.Statements[0]["decision"] = "Approved"; f.Statements[0]["independentReference"] = false; f.Rebind(); Denied(f.Run(), "REVIEW_PENDING", "Blocked");
    }
    [Fact]
    public void ReviewMustPrecedeFreeze()
    {
        using var f = new Fixture(); f.Statements[0]["reviewedAt"] = Now; f.Rebind(); Denied(f.Run(), "REVIEW_TIME", "Blocked");
    }
    [Fact]
    public void AmbiguousKeysAndJsonAreRejected()
    {
        using var f = new Fixture(); var reviewers = f.Trust["reviewers"]!.AsArray(); var duplicate = reviewers[0]!.DeepClone(); duplicate["reviewerId"] = "reviewer-b"; reviewers.Add(duplicate); f.Rebind(); Denied(f.Run(), "TRUST_AMBIGUOUS");
        reviewers.RemoveAt(1); f.Rebind(); byte[] raw = Encoding.UTF8.GetBytes(f.Trust.ToJsonString().Insert(1, "\"schema\":\"carthago.synthetic-review-trust.v1\",")); f.TrustPin = Hash(raw); Denied(f.Run(trust: raw), "SCHEMA_INVALID");
    }
    [Fact]
    public void OperationalOriginCannotPassSyntheticGovernance()
    {
        using var f = new Fixture(); f.Manifest["declaredOrigin"] = "ControlledCapture"; f.Rebind(); Denied(f.Run(), "OPERATIONAL_SCOPE_BLOCKED", "Blocked");
    }
    [Fact]
    public void ResourceCeilingAndCancellationAreFailClosed()
    {
        using var f = new Fixture(); Denied(f.Run(trust: new byte[256 * 1024 + 1]), "LIMIT_EXCEEDED");
        using var c = new CancellationTokenSource(); c.Cancel(); Denied(f.Run(token: c.Token), "CANCELLED", "Blocked");
    }
}
