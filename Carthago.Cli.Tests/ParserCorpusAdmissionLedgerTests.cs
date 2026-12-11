// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Carthago.Cli;
using Xunit;

namespace Carthago.Cli.Tests;

public sealed class ParserCorpusAdmissionLedgerTests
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
        internal byte[] Corpus;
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
        internal void NewDataset()
        {
            Manifest["datasetId"] = "synthetic-dataset-2";
            for (int i = 1; i <= 2; i++)
            {
                var c = Cases[i - 1]!; var cc = CorpusCases[i - 1]!;
                string session = $"20000000-0000-0000-0000-{i:000000000000}";
                c["sessionId"] = session; cc["sessionId"] = session;
                c["collectionGroupId"] = "second-collection-" + i;
                c["independenceGroup"] = "second-group-" + i; cc["independenceGroup"] = "second-group-" + i;
                foreach (string role in new[] { "trace", "events", "map", "collect" })
                {
                    string id = role + "-" + i, path = id + ".bin";
                    Files[path] = Encoding.UTF8.GetBytes("second-dataset-" + id);
                    var a = Artifacts.Single(n => n!["artifactId"]!.GetValue<string>() == id)!;
                    a["sha256"] = Hash(Files[path]); a["bytes"] = Files[path].Length;
                }
                cc["traceSha256"] = Hash(Files["trace-" + i + ".bin"]);
            }
            var corpus = JsonNode.Parse(Corpus)!.AsObject(); corpus["datasetId"] = "synthetic-dataset-2";
            corpus["cases"] = CorpusCases.DeepClone(); Corpus = Bytes(corpus); Files["corpus.json"] = Corpus;
            var entry = Artifacts.Single(n => n!["artifactId"]!.GetValue<string>() == "corpus")!;
            entry["sha256"] = Hash(Corpus); entry["bytes"] = Corpus.Length;
            foreach (var st in Statements) st["corpusSha256"] = Hash(Corpus);
            Freeze["corpusSha256"] = Hash(Corpus); Rebind();
        }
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
        internal void LoadRegistry(string entry)
        {
            var state = JsonNode.Parse(File.ReadAllBytes(entry))!;
            Registry["retainedDigests"] = state["RetainedDigests"]!.DeepClone(); Rebind();
        }
        internal void NextDataset(string entry)
        {
            LoadRegistry(entry); F.NewDataset();
            Lineage["corpusSha256"] = Hash(F.Corpus);
            for (int i = 0; i < 2; i++)
            {
                var row = Lineage["cases"]![i]!; var c = F.Cases[i]!; string suffix = (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
                row["sessionId"] = c["sessionId"]!.GetValue<string>(); row["collectionGroupId"] = c["collectionGroupId"]!.GetValue<string>();
                row["rootSha256"] = Hash(Encoding.ASCII.GetBytes("second-root-" + suffix));
                foreach (var (field, stem) in new[] { ("traceSha256", "trace"), ("completionEventsSha256", "events"), ("windowMappingSha256", "map"), ("collectionRecordSha256", "collect") })
                    row[field] = Hash(F.Files[stem + "-" + suffix + ".bin"]);
            }
            Rebind();
        }
        internal ParserCorpusAdmissionLedger.Result Run(string root, ParserCorpusAdmissionLedger.Head? expected = null,
            ParserCorpusByteAdmission.Receipt? receipt = null, byte[]? corpus = null,
            ParserCorpusGovernanceContinuity.TrustVersion[]? history = null, string? registryPin = null,
            string? lineagePin = null, CancellationToken token = default)
        {
            history ??= History();
            return ParserCorpusAdmissionLedger.Commit(root, expected ?? new(0, null), receipt ?? F.UnitReceipt(), Bytes(F.Manifest), corpus ?? F.Corpus,
                history, Chain(history), history[^1].ExpectedSha256, Bytes(F.Freeze), F.FreezePin, F.Reviews,
                Bytes(Lineage), lineagePin ?? Hash(Bytes(Lineage)), registryPin ?? Hash(Bytes(Registry)), Now, token);
        }
        public void Dispose() => F.Dispose();
    }
    private sealed class Workspace : IDisposable
    {
        internal string Root { get; } = Path.Combine(Path.GetTempPath(), "Carthago-ledger-" + Guid.NewGuid().ToString("N"));
        internal Workspace() => Directory.CreateDirectory(Root);
        internal string Entry(int n = 1) => Path.Combine(Root, "entry-" + n.ToString("D4", System.Globalization.CultureInfo.InvariantCulture) + ".json");
        internal int Entries => Directory.GetFiles(Root, "entry-*.json").Length;
        public void Dispose() => Directory.Delete(Root, true);
    }
    private static void NoAuthority(ParserCorpusAdmissionLedger.Result r)
    {
        Assert.False(r.LineageReviewed); Assert.False(r.LabelReviewed); Assert.False(r.HoldoutFrozen); Assert.False(r.ProvenanceVerified); Assert.False(r.CalibrationEstablished); Assert.False(r.DetectionAuthority); Assert.False(r.EvaluationRecorded);
    }
    private static ParserCorpusAdmissionLedger.Head Pass(ParserCorpusAdmissionLedger.Result r, int sequence = 1)
    {
        Assert.Equal("SyntheticAdmissionCommitted", r.Status); Assert.Null(r.ReasonCode); Assert.Equal(2, r.ReviewedCases);
        var head = Assert.IsType<ParserCorpusAdmissionLedger.Head>(r.CommittedHead); Assert.Equal(sequence, head.Sequence); NoAuthority(r); return head;
    }
    private static void Denied(ParserCorpusAdmissionLedger.Result r, string code, string status = "Rejected")
    { Assert.Equal(status, r.Status); Assert.Equal(code, r.ReasonCode); Assert.Null(r.CommittedHead); Assert.Equal(0, r.ReviewedCases); NoAuthority(r); }
    [Fact]
    public void FirstCommitAndPinnedRecovery()
    {
        using var s = new Scenario(); using var w = new Workspace();
        var head = Pass(s.Run(w.Root)); Assert.Equal(Hash(File.ReadAllBytes(w.Entry())), head.Sha256); Assert.Equal(1, w.Entries);
        var r = ParserCorpusAdmissionLedger.Recover(w.Root, head); Assert.Equal("SyntheticHeadVerified", r.Status); Assert.Equal(head, r.CommittedHead); NoAuthority(r);
    }
    [Fact]
    public void RealByteAdmissionAndGovernanceCommit()
    {
        using var s = new Scenario(); using var w = new Workspace(); using var source = new Workspace();
        foreach (var file in s.F.Files) File.WriteAllBytes(Path.Combine(source.Root, file.Key), file.Value);
        var manifest = Bytes(s.F.Manifest); File.WriteAllBytes(Path.Combine(source.Root, "manifest.json"), manifest);
        var r = ParserCorpusByteAdmission.Verify(source.Root, "manifest.json", Hash(manifest), Hash(s.F.Corpus), new[] { Revision });
        Assert.Equal("BytesVerified", r.Status); Pass(s.Run(w.Root, receipt: r));
    }
    [Fact]
    public void ChangedCorpusCannotBeCommitted()
    {
        using var s = new Scenario(); using var w = new Workspace();
        Denied(s.Run(w.Root, corpus: s.F.Corpus.Concat(new byte[] { 32 }).ToArray()), "CORPUS_BINDING"); Assert.Equal(0, w.Entries);
    }
    [Fact]
    public void MissingByteAdmissionCannotCommit()
    {
        using var s = new Scenario(); using var w = new Workspace();
        Denied(s.Run(w.Root, receipt: s.F.UnitReceipt() with { Status = "Blocked" }), "BYTE_ADMISSION_REQUIRED", "Blocked"); Assert.Equal(0, w.Entries);
    }
    [Fact]
    public void InvalidIndependentRegistryPinCannotCommit()
    {
        using var s = new Scenario(); using var w = new Workspace();
        Denied(s.Run(w.Root, registryPin: new string('A', 64)), "REGISTRY_PIN_MISMATCH", "Blocked"); Assert.Equal(0, w.Entries);
    }
    [Fact]
    public void InvalidLineagePinCannotCommit()
    {
        using var s = new Scenario(); using var w = new Workspace();
        Denied(s.Run(w.Root, lineagePin: new string('A', 64)), "PIN_MISMATCH"); Assert.Equal(0, w.Entries);
    }
    [Fact]
    public void StaleExpectedHeadCannotOverwrite()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root));
        Denied(s.Run(w.Root), "HEAD_MISMATCH", "Blocked"); Assert.Equal(h.Sha256, Hash(File.ReadAllBytes(w.Entry()))); Assert.Equal(1, w.Entries);
    }
    [Fact]
    public void MissingHeadPinIsBlocked()
    {
        using var s = new Scenario(); using var w = new Workspace();
        Denied(s.Run(w.Root, new(1, null)), "HEAD_PIN_REQUIRED", "Blocked"); Assert.Equal(0, w.Entries);
    }
    [Fact]
    public void SecondDistinctDatasetAppendsWithoutChangingPredecessor()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root)); s.NextDataset(w.Entry());
        var second = Pass(s.Run(w.Root, h), 2); Assert.Equal(h.Sha256, Hash(File.ReadAllBytes(w.Entry())));
        var state = JsonNode.Parse(File.ReadAllBytes(w.Entry(2)))!; Assert.Equal(h.Sha256, state["PreviousSha256"]!.GetValue<string>()); Assert.Equal(20, state["RetainedDigests"]!.AsArray().Count);
        Assert.Equal(second, ParserCorpusAdmissionLedger.Recover(w.Root, second).CommittedHead);
    }
    [Fact]
    public void ReplayedLineageCannotAppend()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root)); s.LoadRegistry(w.Entry());
        Denied(s.Run(w.Root, h), "LINEAGE_CONFLICT"); Assert.Equal(1, w.Entries);
    }
    [Fact]
    public void RegistryCannotBeResetAfterCommit()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root));
        Denied(s.Run(w.Root, h), "REGISTRY_PIN_MISMATCH", "Blocked"); Assert.Equal(1, w.Entries);
    }
    [Fact]
    public void TrustHistoryCannotBeTruncatedAfterCommit()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root)); s.LoadRegistry(w.Entry());
        Denied(s.Run(w.Root, h, history: new[] { s.History()[1] }), "TRUST_HISTORY_ROLLBACK"); Assert.Equal(1, w.Entries);
    }
    [Fact]
    public void InterruptedPendingFileIsNotAdoptedOrDeleted()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root));
        string p = Path.Combine(w.Root, "pending-" + Guid.NewGuid().ToString("N") + ".tmp"); File.WriteAllText(p, "incomplete");
        var r = ParserCorpusAdmissionLedger.Recover(w.Root, h); Assert.Equal(h, r.CommittedHead); Assert.Equal("incomplete", File.ReadAllText(p)); Assert.Equal(1, w.Entries);
    }
    [Fact]
    public void MissingCommittedEntryCannotRollBackPinnedHead()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root)); File.Delete(w.Entry());
        Denied(ParserCorpusAdmissionLedger.Recover(w.Root, h), "HEAD_MISMATCH", "Blocked");
    }
    [Fact]
    public void CorruptedEntryCannotRecover()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root)); File.AppendAllText(w.Entry(), " ");
        Denied(ParserCorpusAdmissionLedger.Recover(w.Root, h), "STATE_INVALID");
    }
    [Fact]
    public void GapAndUnexpectedFileAreRejected()
    {
        using var s = new Scenario(); using var w = new Workspace(); var h = Pass(s.Run(w.Root)); File.Move(w.Entry(), w.Entry(2));
        Denied(ParserCorpusAdmissionLedger.Recover(w.Root, h), "STATE_GAP"); File.Move(w.Entry(2), w.Entry());
        File.WriteAllText(Path.Combine(w.Root, "unexpected.txt"), "preserve"); Denied(ParserCorpusAdmissionLedger.Recover(w.Root, h), "STATE_LAYOUT");
    }
    [Fact]
    public void CompetingWriterCannotCommit()
    {
        using var s = new Scenario(); using var w = new Workspace();
        using (var held = new FileStream(Path.Combine(w.Root, "writer.lock"), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
        { var r = s.Run(w.Root); Assert.Equal("Blocked", r.Status); Assert.True(r.ReasonCode is "WRITER_UNAVAILABLE" or "IO_UNAVAILABLE"); NoAuthority(r); Assert.Equal(0, w.Entries); }
        Pass(s.Run(w.Root));
    }
    [Fact]
    public void CancelledAndOversizedInputCannotCommit()
    {
        using var s = new Scenario(); using var w = new Workspace(); using var c = new CancellationTokenSource(); c.Cancel();
        Denied(s.Run(w.Root, token: c.Token), "CANCELLED", "Blocked"); Denied(s.Run(w.Root, corpus: new byte[8 * 1024 * 1024 + 1]), "LIMIT_EXCEEDED"); Assert.Equal(0, w.Entries);
    }
}
