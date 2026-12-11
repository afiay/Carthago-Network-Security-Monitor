// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Carthago.Cli;
using Xunit;

namespace Carthago.Cli.Tests;

public sealed class ParserCorpusGovernanceContinuityTests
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
        public void Dispose() => Key.Dispose();
    }
    private sealed class Scenario : IDisposable
    {
        internal readonly Fixture F = new();
        internal readonly JsonObject Prior;
        internal readonly JsonObject Registry = Object(new { schema = "carthago.synthetic-lineage-registry.v1", retainedDigests = Array.Empty<string>() });
        internal readonly JsonObject Lineage;
        internal readonly string Root1 = Hash(Encoding.ASCII.GetBytes("synthetic-root-1"));
        internal readonly string Root2 = Hash(Encoding.ASCII.GetBytes("synthetic-root-2"));
        internal Scenario()
        {
            Prior = F.Trust.DeepClone().AsObject(); Prior["issuedAt"] = Now - 200; Prior["expiresAt"] = Now - 40;
            Lineage = Object(new { schema = "carthago.synthetic-lineage-bindings.v1", campaignId = "synthetic-d2", manifestSha256 = Hash(Bytes(F.Manifest)), corpusSha256 = Hash(F.Corpus), freezeSha256 = Hash(Bytes(F.Freeze)), registrySha256 = Hash(Bytes(Registry)), cases = Array.Empty<object>() });
            var cases = Lineage["cases"]!.AsArray();
            for (int i = 0; i < 2; i++)
            {
                var c = F.Cases[i]!; string suffix = (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
                cases.Add(Object(new { caseId = c["caseId"]!.GetValue<string>(), partition = c["partition"]!.GetValue<string>(), sessionId = c["sessionId"]!.GetValue<string>(), sourceRevision = c["sourceRevision"]!.GetValue<string>(), collectionGroupId = c["collectionGroupId"]!.GetValue<string>(), lineageGroupId = "lineage-" + suffix, rootSha256 = i == 0 ? Root1 : Root2, traceSha256 = Hash(F.Files["trace-" + suffix + ".bin"]), completionEventsSha256 = Hash(F.Files["events-" + suffix + ".bin"]), windowMappingSha256 = Hash(F.Files["map-" + suffix + ".bin"]), collectionRecordSha256 = Hash(F.Files["collect-" + suffix + ".bin"]) }));
            }
        }
        internal JsonNode OldReviewer => Prior["reviewers"]![0]!;
        internal JsonNode CurrentReviewer => F.Trust["reviewers"]![0]!;
        internal void Rebind()
        {
            F.Rebind(); Lineage["manifestSha256"] = Hash(Bytes(F.Manifest)); Lineage["freezeSha256"] = Hash(Bytes(F.Freeze)); Lineage["registrySha256"] = Hash(Bytes(Registry));
        }
        internal ParserCorpusGovernanceContinuity.TrustVersion[] History() => new[] { Version(Prior), Version(F.Trust) };
        internal static ParserCorpusGovernanceContinuity.TrustVersion Version(JsonObject obj) { var raw = Bytes(obj); return new(raw, Hash(raw)); }
        internal static string Chain(IEnumerable<ParserCorpusGovernanceContinuity.TrustVersion> history) => ParserCorpusGovernanceContinuity.HistoryDigest(history.Select(x => x.ExpectedSha256!));
        internal ParserCorpusGovernanceContinuity.Result Run(ParserCorpusByteAdmission.Receipt? receipt = null,
            ParserCorpusGovernanceContinuity.TrustVersion[]? history = null, string? chain = null, string? head = null,
            string? lineagePin = null, string? registryPin = null, CancellationToken token = default)
        {
            var original = History(); history ??= original;
            return ParserCorpusGovernanceContinuity.Verify(receipt ?? F.UnitReceipt(), Bytes(F.Manifest), history, chain ?? Chain(original), head ?? original[^1].ExpectedSha256,
                Bytes(F.Freeze), F.FreezePin, F.Reviews, Bytes(Lineage), lineagePin ?? Hash(Bytes(Lineage)), Bytes(Registry), registryPin ?? Hash(Bytes(Registry)), Now, token);
        }
        public void Dispose() => F.Dispose();
    }
    private static void NoAuthority(ParserCorpusGovernanceContinuity.Result r)
    {
        Assert.False(r.LineageReviewed); Assert.False(r.LabelReviewed); Assert.False(r.HoldoutFrozen); Assert.False(r.ProvenanceVerified); Assert.False(r.CalibrationEstablished); Assert.False(r.DetectionAuthority); Assert.False(r.EvaluationRecorded);
    }
    private static void Pass(ParserCorpusGovernanceContinuity.Result r)
    { Assert.Equal("SyntheticContinuityVerified", r.Status); Assert.Null(r.ReasonCode); Assert.Equal(2, r.ReviewedCases); NoAuthority(r); }
    private static void Denied(ParserCorpusGovernanceContinuity.Result r, string code, string status = "Rejected")
    { Assert.Equal(status, r.Status); Assert.Equal(code, r.ReasonCode); Assert.Equal(0, r.ReviewedCases); NoAuthority(r); }

    [Fact]
    public void PinnedHistoryAndExactLineageRemainSynthetic()
    {
        using var s = new Scenario(); Pass(s.Run());
        s.Registry["retainedDigests"]!.AsArray().Add(Hash(Encoding.ASCII.GetBytes("unrelated-retained-root")));
        s.Lineage["cases"]![0]!["rootSha256"] = Hash(s.F.Files["trace-1.bin"]);
        s.Rebind(); Pass(s.Run());
    }
    [Fact]
    public void RealByteVerifierAndD2AFeedContinuity()
    {
        using var s = new Scenario(); string root = Path.Combine(Path.GetTempPath(), "Carthago-d2b-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(root);
        try
        {
            foreach (var item in s.F.Files) File.WriteAllBytes(Path.Combine(root, item.Key), item.Value);
            var manifest = Bytes(s.F.Manifest); File.WriteAllBytes(Path.Combine(root, "manifest.json"), manifest);
            var receipt = ParserCorpusByteAdmission.Verify(root, "manifest.json", Hash(manifest), Hash(s.F.Corpus), new[] { Revision });
            Assert.Equal("BytesVerified", receipt.Status); Pass(s.Run(receipt));
        }
        finally { Directory.Delete(root, true); }
    }
    [Fact]
    public void IndependentHistoryAndHeadPinsRejectTruncationOrRollback()
    {
        using var s = new Scenario(); var h = s.History();
        Denied(s.Run(history: new[] { h[1] }), "TRUST_HISTORY_PIN_MISMATCH");
        Denied(s.Run(history: new[] { h[0] }, chain: Scenario.Chain(new[] { h[0] })), "TRUST_HISTORY_PIN_MISMATCH");
        Denied(s.Run(history: h.Reverse().ToArray()), "TRUST_HISTORY_PIN_MISMATCH");
        Denied(s.Run(chain: ""), "PIN_REQUIRED", "Blocked");
        Denied(s.Run(head: ""), "PIN_REQUIRED", "Blocked");
    }
    [Fact]
    public void SnapshotBytesCannotChangeUnderRetainedPins()
    {
        using var s = new Scenario(); var h = s.History(); h[0].Statement[0] = 0;
        Denied(s.Run(history: h), "PIN_MISMATCH");
    }
    [Fact]
    public void TrustHistoryMustBeChronologicalAndSameCampaign()
    {
        using var s = new Scenario(); s.Prior["issuedAt"] = Now - 90;
        Denied(s.Run(), "TRUST_HISTORY_TIME"); s.Prior["issuedAt"] = Now - 200;
        s.Prior["campaignId"] = "other"; Denied(s.Run(), "TRUST_BINDING");
    }
    [Fact]
    public void RevocationIsStickyAcrossSnapshots()
    {
        using var s = new Scenario(); s.OldReviewer["revoked"] = true;
        Denied(s.Run(), "REVOCATION_ROLLBACK");
        s.CurrentReviewer["revoked"] = true; s.Rebind(); Denied(s.Run(), "REVIEWER_REVOKED", "Blocked");
    }
    [Fact]
    public void ReviewerTombstonesCannotBeDroppedOrRenamed()
    {
        using var s = new Scenario(); s.OldReviewer["reviewerId"] = "retired";
        Denied(s.Run(), "REVIEWER_REMOVED");
        s.OldReviewer["reviewerId"] = "Reviewer-A"; Denied(s.Run(), "REVIEWER_REMOVED");
    }
    [Fact]
    public void SameKeyWindowCannotBeExtended()
    {
        using var s = new Scenario(); s.CurrentReviewer["validUntil"] = Now + 400; s.Rebind();
        Denied(s.Run(), "KEY_WINDOW_CHANGED");
    }
    [Fact]
    public void ExpiredKeyCanRotateWithoutOverlap()
    {
        using var s = new Scenario(); using var old = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        s.OldReviewer["publicKey"] = Convert.ToBase64String(old.ExportSubjectPublicKeyInfo());
        s.OldReviewer["validFrom"] = Now - 300; s.OldReviewer["validUntil"] = Now - 90;
        s.CurrentReviewer["validFrom"] = Now - 90; s.Rebind(); Pass(s.Run());
        s.OldReviewer["validUntil"] = Now - 89; Denied(s.Run(), "KEY_ROTATION_OVERLAP");
    }
    [Fact]
    public void RetiredKeyCannotReturnAfterRotation()
    {
        using var s = new Scenario(); using var old = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var first = s.Prior.DeepClone().AsObject(); first["issuedAt"] = Now - 300; first["expiresAt"] = Now - 190;
        first["reviewers"]![0]!["validFrom"] = Now - 400; first["reviewers"]![0]!["validUntil"] = Now - 200;
        s.OldReviewer["publicKey"] = Convert.ToBase64String(old.ExportSubjectPublicKeyInfo());
        s.OldReviewer["validFrom"] = Now - 200; s.OldReviewer["validUntil"] = Now - 90;
        s.CurrentReviewer["validFrom"] = Now - 90; s.Rebind();
        var h = new[] { Scenario.Version(first), Scenario.Version(s.Prior), Scenario.Version(s.F.Trust) };
        Denied(s.Run(history: h, chain: Scenario.Chain(h)), "KEY_REUSED");
    }
    [Fact]
    public void NewReviewerActivationCannotBeBackdated()
    {
        using var s = new Scenario(); using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        s.F.Trust["reviewers"]!.AsArray().Add(Object(new { reviewerId = "new-reviewer", publicKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()), validFrom = Now - 91, validUntil = Now + 300, revoked = false }));
        s.Rebind(); Denied(s.Run(), "KEY_BACKDATED");
    }
    [Fact]
    public void LineageAndRegistryPinsAreIndependentAndExact()
    {
        using var s = new Scenario(); Denied(s.Run(lineagePin: ""), "PIN_REQUIRED", "Blocked");
        Denied(s.Run(registryPin: ""), "PIN_REQUIRED", "Blocked");
        Denied(s.Run(lineagePin: new string('F', 64)), "PIN_MISMATCH");
        Denied(s.Run(registryPin: new string('F', 64)), "PIN_MISMATCH");
        s.Registry["retainedDigests"]!.AsArray().Add(s.Root1); Denied(s.Run(), "LINEAGE_BINDING");
    }
    [Fact]
    public void RelatedRootOrArtifactCannotCrossIndependentCases()
    {
        using var s = new Scenario(); s.Lineage["cases"]![1]!["rootSha256"] = s.Root1; Denied(s.Run(), "LINEAGE_CONFLICT");
        s.Lineage["cases"]![1]!["rootSha256"] = Hash(s.F.Files["trace-1.bin"]); Denied(s.Run(), "LINEAGE_CONFLICT");
    }
    [Fact]
    public void RetainedDatasetRootsAndArtifactsCannotBeReused()
    {
        using var s = new Scenario(); var retained = s.Registry["retainedDigests"]!.AsArray(); retained.Add(s.Root1); s.Rebind(); Denied(s.Run(), "LINEAGE_CONFLICT");
        retained.Clear(); retained.Add(Hash(s.F.Files["events-2.bin"])); s.Rebind(); Denied(s.Run(), "LINEAGE_CONFLICT");
    }
    [Fact]
    public void LineageBindsArtifactRolesAndCaseMetadata()
    {
        using var s = new Scenario(); var row = s.Lineage["cases"]![0]!;
        row["traceSha256"] = Hash(s.F.Files["events-1.bin"]); Denied(s.Run(), "LINEAGE_BINDING");
        row["traceSha256"] = Hash(s.F.Files["trace-1.bin"]); row["sourceRevision"] = new string('a', 40); Denied(s.Run(), "LINEAGE_BINDING");
        row["sourceRevision"] = Revision; row["lineageGroupId"] = "other"; Denied(s.Run(), "LINEAGE_BINDING");
    }
    [Fact]
    public void EveryCaseRequiresExactlyOneLineageBinding()
    {
        using var s = new Scenario(); var cases = s.Lineage["cases"]!.AsArray(); cases.Add(cases[0]!.DeepClone()); Denied(s.Run(), "CASE_COVERAGE");
        cases.RemoveAt(2); cases.RemoveAt(1); Denied(s.Run(), "CASE_COVERAGE");
    }
    [Fact]
    public void ExistingGovernanceRejectionAndOperationalBlockArePreserved()
    {
        using var s = new Scenario(); Denied(s.Run(s.F.UnitReceipt() with { Status = "Blocked" }), "BYTE_ADMISSION_REQUIRED", "Blocked");
        var signature = s.F.Reviews[0]; s.F.Reviews[0] = signature with { Signature = new byte[64] };
        Denied(s.Run(), "REVIEW_BINDING"); s.F.Reviews[0] = signature;
        s.F.Manifest["declaredOrigin"] = "ControlledCapture"; s.Rebind(); Denied(s.Run(), "OPERATIONAL_SCOPE_BLOCKED", "Blocked");
    }
    [Fact]
    public void BoundsAndCancellationPreventSuccessfulContinuity()
    {
        using var s = new Scenario(); using var c = new CancellationTokenSource(); c.Cancel(); Denied(s.Run(token: c.Token), "CANCELLED", "Blocked");
        Denied(s.Run(history: Enumerable.Repeat(s.History()[0], 17).ToArray()), "LIMIT_EXCEEDED");
        var h = s.History(); h[0] = new(new byte[256 * 1024 + 1], h[0].ExpectedSha256); Denied(s.Run(history: h), "LIMIT_EXCEEDED");
    }
}
