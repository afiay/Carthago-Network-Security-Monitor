// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests;

public sealed class ParserRateEvaluationTests
{
    private static ParserObservationInterval Window(long index, long faults = 0, long count = 100)
        => new(index, true, count,
            new Dictionary<string, long> { ["Parsed"] = count },
            new Dictionary<string, long> { ["RecordProduced"] = count - faults,
                ["RecordProducedWithApplicationFault"] = faults }, 0, 0);

    private static ParserEvaluationCase Case(string id, ParserEvaluationLabel label,
        long candidateFaults = 0, long candidateCount = 100,
        ParserEvaluationPartition partition = ParserEvaluationPartition.Holdout)
    {
        var windows = Enumerable.Range(0, 6).Select(i => Window(i)).ToList();
        windows.Add(Window(6, candidateFaults, candidateCount));
        return new(id, "group-" + id, partition, label, windows);
    }

    [Fact]
    public void ReportsAllFourConfusionMatrixCells()
    {
        var report = ParserRateEvaluation.Evaluate(new[]
        {
            Case("tp", ParserEvaluationLabel.Elevation, 20),
            Case("fp", ParserEvaluationLabel.NoElevation, 20),
            Case("tn", ParserEvaluationLabel.NoElevation),
            Case("fn", ParserEvaluationLabel.Elevation)
        });
        var m = report.Holdout;
        Assert.Equal(1L, m.TruePositive);
        Assert.Equal(1L, m.FalsePositive);
        Assert.Equal(1L, m.TrueNegative);
        Assert.Equal(1L, m.FalseNegative);
        Assert.Equal(4L, m.Total);
        Assert.Equal(1.0, m.Coverage!.Value);
        Assert.Equal(0.5, m.Precision!.Value);
        Assert.Equal(0.5, m.Sensitivity!.Value);
        Assert.Equal(0.5, m.FalsePositiveRate!.Value);
    }

    [Fact]
    public void AbstentionsAreSeparatedByGroundTruth()
    {
        var m = ParserRateEvaluation.Evaluate(new[]
        {
            Case("ap", ParserEvaluationLabel.Elevation, 0, 99),
            Case("an", ParserEvaluationLabel.NoElevation, 0, 99)
        }).Holdout;
        Assert.Equal(1L, m.AbstainedPositive);
        Assert.Equal(1L, m.AbstainedNegative);
        Assert.Equal(0L, m.Compared);
        Assert.Equal(0.0, m.Coverage!.Value);
        Assert.Equal(0.0, m.Sensitivity!.Value);
        Assert.Null(m.ComparedSensitivity);
        Assert.Null(m.Precision);
        Assert.Null(m.FalsePositiveRate);
        Assert.Equal(0.0, m.NegativeCoverage!.Value);
    }

    [Fact]
    public void AbstainedPositivesRemainMissesForEndToEndSensitivity()
    {
        var m = ParserRateEvaluation.Evaluate(new[]
        {
            Case("tp", ParserEvaluationLabel.Elevation, 20),
            Case("ap", ParserEvaluationLabel.Elevation, 0, 99)
        }).Holdout;
        Assert.Equal(0.5, m.Sensitivity!.Value);
        Assert.Equal(1.0, m.ComparedSensitivity!.Value);
    }

    [Fact]
    public void NegativeCoverageIsNotHiddenByConditionalFalsePositiveRate()
    {
        var m = ParserRateEvaluation.Evaluate(new[]
        {
            Case("tn", ParserEvaluationLabel.NoElevation),
            Case("an", ParserEvaluationLabel.NoElevation, 0, 99)
        }).Holdout;
        Assert.Equal(0.0, m.FalsePositiveRate!.Value);
        Assert.Equal(0.5, m.NegativeCoverage!.Value);
    }

    [Fact]
    public void DevelopmentAndHoldoutMetricsAreSeparate()
    {
        var report = ParserRateEvaluation.Evaluate(new[]
        {
            Case("dev", ParserEvaluationLabel.NoElevation, 20,
                partition: ParserEvaluationPartition.Development),
            Case("hold", ParserEvaluationLabel.Elevation, 20)
        });
        Assert.Equal(1L, report.Development.FalsePositive);
        Assert.Equal(0L, report.Development.TruePositive);
        Assert.Equal(1L, report.Holdout.TruePositive);
        Assert.Equal(0L, report.Holdout.FalsePositive);
    }

    [Fact]
    public void EmptyPartitionHasUndefinedRatios()
    {
        var m = ParserRateEvaluation.Evaluate(new[]
        { Case("hold", ParserEvaluationLabel.NoElevation) }).Development;
        Assert.Equal(0L, m.Total);
        Assert.Null(m.Coverage);
        Assert.Null(m.Precision);
        Assert.Null(m.Sensitivity);
        Assert.Null(m.FalsePositiveRate);
    }

    [Fact]
    public void DuplicateCaseIdRejectedEvenAcrossPartitions()
    {
        var first = Case("one", ParserEvaluationLabel.NoElevation);
        var second = Case("ONE", ParserEvaluationLabel.Elevation, 20,
            partition: ParserEvaluationPartition.Development) with { IndependenceGroup = "other" };
        Assert.Throws<ArgumentException>(() => ParserRateEvaluation.Evaluate(new[] { first, second }));
    }

    [Fact]
    public void RelatedGroupsCannotCrossPartitions()
    {
        var first = Case("a", ParserEvaluationLabel.NoElevation);
        var second = Case("b", ParserEvaluationLabel.NoElevation,
            partition: ParserEvaluationPartition.Development) with { IndependenceGroup = "GROUP-A" };
        Assert.Throws<ArgumentException>(() => ParserRateEvaluation.Evaluate(new[] { first, second }));
    }

    [Fact]
    public void RepeatedGroupWithinPartitionAlsoRejected()
    {
        var first = Case("a", ParserEvaluationLabel.NoElevation);
        var second = Case("b", ParserEvaluationLabel.NoElevation) with { IndependenceGroup = first.IndependenceGroup };
        Assert.Throws<ArgumentException>(() => ParserRateEvaluation.Evaluate(new[] { first, second }));
    }

    [Fact]
    public void EmptyCorpusRejected()
        => Assert.Throws<ArgumentOutOfRangeException>(() =>
            ParserRateEvaluation.Evaluate(Array.Empty<ParserEvaluationCase>()));

    [Fact]
    public void UnknownLabelAndPartitionRejected()
    {
        var item = Case("x", ParserEvaluationLabel.NoElevation);
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { Label = default } }));
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { Partition = default } }));
    }

    [Fact]
    public void EmptyOrNoncanonicalIdentifiersRejected()
    {
        var item = Case("x", ParserEvaluationLabel.NoElevation);
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { CaseId = " " } }));
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { IndependenceGroup = " group " } }));
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { CaseId = new string('x', 129) } }));
    }

    [Fact]
    public void MissingHistoryRejectedRatherThanChangingExperiment()
    {
        var item = Case("x", ParserEvaluationLabel.NoElevation);
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { Windows = item.Windows.Take(6).ToArray() } }));
    }

    [Fact]
    public void RepeatedOrReorderedIntervalsRejected()
    {
        var item = Case("x", ParserEvaluationLabel.NoElevation);
        var windows = item.Windows.ToArray();
        windows[6] = windows[5];
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { Windows = windows } }));
        windows[6] = Window(4);
        Assert.Throws<ArgumentException>(() =>
            ParserRateEvaluation.Evaluate(new[] { item with { Windows = windows } }));
    }

    [Fact]
    public void TemporalGapBecomesAbstentionNotFalseNegative()
    {
        var item = Case("x", ParserEvaluationLabel.Elevation, 20);
        var windows = item.Windows.ToArray();
        windows[6] = Window(8, 20);
        var m = ParserRateEvaluation.Evaluate(new[] { item with { Windows = windows } }).Holdout;
        Assert.Equal(1L, m.AbstainedPositive);
        Assert.Equal(0L, m.FalseNegative);
        Assert.Equal(0.0, m.Sensitivity!.Value);
    }

    [Fact]
    public void InvalidBaselineAccountingPreventsCandidateComparison()
    {
        var item = Case("x", ParserEvaluationLabel.Elevation, 20);
        var windows = item.Windows.ToArray();
        windows[2] = windows[2] with { CompletedObservations = 101 };
        var m = ParserRateEvaluation.Evaluate(new[] { item with { Windows = windows } }).Holdout;
        Assert.Equal(1L, m.AbstainedPositive);
        Assert.Equal(0L, m.Compared);
    }

    [Fact]
    public void IndependentUnitsDoNotShareTrainingState()
    {
        var first = Case("a", ParserEvaluationLabel.Elevation, 20);
        var second = Case("b", ParserEvaluationLabel.Elevation, 20);
        var m = ParserRateEvaluation.Evaluate(new[] { first, second }).Holdout;
        Assert.Equal(2L, m.TruePositive);
        Assert.Equal(0L, m.AbstainedPositive);
    }

    [Fact]
    public void CorpusOrderingDoesNotChangePartitionMetrics()
    {
        var a = Case("a", ParserEvaluationLabel.Elevation, 20);
        var b = Case("b", ParserEvaluationLabel.NoElevation, 0, 99);
        Assert.Equal(ParserRateEvaluation.Evaluate(new[] { a, b }),
            ParserRateEvaluation.Evaluate(new[] { b, a }));
    }

    private static JsonObject CorpusCase(int ordinal = 1, string partition = "Holdout",
        string label = "Elevation")
    {
        var windows = new JsonArray();
        for (int i = 0; i < 7; i++)
        {
            long faults = i == 6 ? 20 : 0;
            windows.Add(new JsonObject
            {
                ["index"] = i,
                ["closed"] = true,
                ["completedObservations"] = 100L,
                ["adapterOutcomes"] = new JsonObject { ["Parsed"] = 100L },
                ["coreOutcomes"] = new JsonObject
                {
                    ["RecordProduced"] = 100L - faults,
                    ["RecordProducedWithApplicationFault"] = faults
                },
                ["withoutCoreDisposition"] = 0L,
                ["incompleteIpRecords"] = 0L
            });
        }
        return new JsonObject
        {
            ["caseId"] = "case-" + ordinal,
            ["independenceGroup"] = "group-" + ordinal,
            ["partition"] = partition,
            ["label"] = label,
            ["sessionId"] = new Guid(ordinal, 0, 0, new byte[8]).ToString("D"),
            ["sourceRevision"] = new string('a', 40),
            ["traceSha256"] = Convert.ToHexString(SHA256.HashData(BitConverter.GetBytes(ordinal))),
            ["labelEvidenceSha256"] = new string('b', 64),
            ["captureConfigurationSha256"] = new string('c', 64),
            ["windows"] = windows
        };
    }

    private static JsonObject Corpus(params JsonObject[] cases)
    {
        var array = new JsonArray();
        foreach (var item in cases) array.Add(item);
        return new JsonObject
        {
            ["schema"] = ParserRateCorpus.Schema,
            ["policy"] = ParserRateCorpus.Policy,
            ["windowDurationSeconds"] = 300,
            ["datasetId"] = "synthetic-contract",
            ["declaredOrigin"] = "Synthetic",
            ["cases"] = array
        };
    }

    private static byte[] Bytes(JsonObject corpus) => Encoding.UTF8.GetBytes(corpus.ToJsonString());

    private static ParserRateCorpusReceipt ReadCorpus(byte[] bytes)
    {
        using var stream = new MemoryStream(bytes);
        return ParserRateCorpus.ReadAndEvaluate(stream, Convert.ToHexString(SHA256.HashData(bytes)));
    }

    private static ParserRateCorpusReceipt ReadCorpus(JsonObject corpus) => ReadCorpus(Bytes(corpus));

    [Fact]
    public void CorpusValidDigestProducesSeparatePartitionMetrics()
    {
        var bytes = Bytes(Corpus(CorpusCase(1), CorpusCase(2, "Development", "NoElevation")));
        using var stream = new MemoryStream(bytes);
        string digest = Convert.ToHexString(SHA256.HashData(bytes));
        var receipt = ParserRateCorpus.ReadAndEvaluate(stream, digest.ToLowerInvariant());
        Assert.Equal(digest, receipt.CorpusSha256);
        Assert.Equal("Synthetic", receipt.DeclaredOrigin);
        Assert.Equal(2, receipt.CaseCount);
        Assert.Equal(1L, receipt.Evaluation.Holdout.TruePositive);
        Assert.Equal(1L, receipt.Evaluation.Development.FalsePositive);
        Assert.True(stream.CanRead);
    }

    [Fact]
    public void CorpusDigestMismatchPreventsEvaluation()
    {
        using var stream = new MemoryStream(Bytes(Corpus(CorpusCase())));
        Assert.Throws<InvalidDataException>(() =>
            ParserRateCorpus.ReadAndEvaluate(stream, new string('0', 64)));
    }

    [Fact]
    public void CorpusRequiresWellFormedExpectedDigestBeforeReading()
    {
        using var stream = new MemoryStream(Bytes(Corpus(CorpusCase())));
        Assert.Throws<ArgumentException>(() => ParserRateCorpus.ReadAndEvaluate(stream, "wrong"));
        Assert.Equal(0L, stream.Position);
    }

    [Fact]
    public void CorpusByteLimitReadsAtMostOneExcessByte()
    {
        using var stream = new MemoryStream(new byte[ParserRateCorpus.MaximumBytes + 10]);
        Assert.Throws<InvalidDataException>(() =>
            ParserRateCorpus.ReadAndEvaluate(stream, new string('0', 64)));
        Assert.Equal((long)ParserRateCorpus.MaximumBytes + 1, stream.Position);
        Assert.True(stream.CanRead);
    }

    [Fact]
    public void CorpusMalformedJsonRejectedEvenWithMatchingDigest()
        => Assert.Throws<InvalidDataException>(() => ReadCorpus(Encoding.UTF8.GetBytes("{")));

    [Fact]
    public void CorpusDuplicateRootPropertyRejected()
    {
        string json = Corpus(CorpusCase()).ToJsonString();
        json = json.Insert(1, "\"schema\":\"carthago.parser-rate-corpus.v1\",");
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Encoding.UTF8.GetBytes(json)));
    }

    [Fact]
    public void CorpusDuplicateOutcomeKeyRejected()
    {
        string json = Corpus(CorpusCase()).ToJsonString()
            .Replace("\"Parsed\":100", "\"Parsed\":100,\"Parsed\":100", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Encoding.UTF8.GetBytes(json)));
    }

    [Fact]
    public void CorpusUnknownAndMissingFieldsRejected()
    {
        var unknown = Corpus(CorpusCase());
        unknown["unexpected"] = true;
        Assert.Throws<InvalidDataException>(() => ReadCorpus(unknown));
        var item = CorpusCase();
        item.Remove("labelEvidenceSha256");
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(item)));
    }

    [Fact]
    public void CorpusSchemaPolicyAndDurationArePinned()
    {
        foreach (string field in new[] { "schema", "policy", "windowDurationSeconds" })
        {
            var corpus = Corpus(CorpusCase());
            corpus[field] = "unknown";
            Assert.Throws<InvalidDataException>(() => ReadCorpus(corpus));
        }
        var wrongDuration = Corpus(CorpusCase());
        wrongDuration["windowDurationSeconds"] = 60;
        Assert.Throws<InvalidDataException>(() => ReadCorpus(wrongDuration));
    }

    [Fact]
    public void CorpusUnknownOriginAndUnsafeIdentifierRejected()
    {
        var corpus = Corpus(CorpusCase());
        corpus["declaredOrigin"] = "Unknown";
        Assert.Throws<InvalidDataException>(() => ReadCorpus(corpus));
        corpus["declaredOrigin"] = "Synthetic";
        corpus["datasetId"] = "../unsafe";
        // Slashes are outside the identifier grammar.
        Assert.Throws<InvalidDataException>(() => ReadCorpus(corpus));
    }

    [Fact]
    public void CorpusRepeatedSessionRejectedAcrossPartitions()
    {
        var first = CorpusCase(1);
        var second = CorpusCase(2, "Development");
        second["sessionId"] = first["sessionId"]!.GetValue<string>();
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(first, second)));
    }

    [Fact]
    public void CorpusRepeatedTraceRejectedEvenWithDistinctGroupsAndSessions()
    {
        var first = CorpusCase(1);
        var second = CorpusCase(2, "Development");
        second["traceSha256"] = first["traceSha256"]!.GetValue<string>().ToLowerInvariant();
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(first, second)));
    }

    [Fact]
    public void CorpusRepeatedIndependenceGroupRejected()
    {
        var first = CorpusCase(1);
        var second = CorpusCase(2, "Development");
        second["independenceGroup"] = "GROUP-1";
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(first, second)));
    }

    [Fact]
    public void CorpusAllProvenanceFieldsRequireHexadecimalValues()
    {
        foreach (string field in new[] { "sourceRevision", "traceSha256", "labelEvidenceSha256",
            "captureConfigurationSha256" })
        {
            var item = CorpusCase();
            item[field] = new string('g', field == "sourceRevision" ? 40 : 64);
            Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(item)));
        }
    }

    [Fact]
    public void CorpusNumericOrUnknownEnumLabelsRejected()
    {
        var item = CorpusCase();
        item["label"] = "1";
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(item)));
        var other = CorpusCase();
        other["partition"] = "holdout";
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(other)));
    }

    [Fact]
    public void CorpusUnknownOutcomeAndFractionalCountsRejected()
    {
        var item = CorpusCase();
        var window = item["windows"]!.AsArray()[0]!.AsObject();
        window["coreOutcomes"]!.AsObject()["Unknown"] = 1;
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(item)));
        var other = CorpusCase();
        other["windows"]!.AsArray()[0]!.AsObject()["completedObservations"] = 100.5;
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(other)));
    }

    [Fact]
    public void CorpusInvalidAccountingIsPreservedAsAbstention()
    {
        var item = CorpusCase();
        item["windows"]!.AsArray()[2]!.AsObject()["completedObservations"] = 101;
        var result = ReadCorpus(Corpus(item)).Evaluation.Holdout;
        Assert.Equal(1L, result.AbstainedPositive);
        Assert.Equal(0L, result.Compared);
    }

    [Fact]
    public void CorpusNegativeCountsAreNotRepaired()
    {
        var item = CorpusCase();
        item["windows"]!.AsArray()[6]!.AsObject()["coreOutcomes"]!.AsObject()["RecordProduced"] = -1;
        var result = ReadCorpus(Corpus(item)).Evaluation.Holdout;
        Assert.Equal(1L, result.AbstainedPositive);
        Assert.Equal(0L, result.Compared);
    }

    [Fact]
    public void CorpusGapIsNotSilentlyCollapsed()
    {
        var item = CorpusCase();
        item["windows"]!.AsArray()[6]!.AsObject()["index"] = 8;
        var result = ReadCorpus(Corpus(item)).Evaluation.Holdout;
        Assert.Equal(1L, result.AbstainedPositive);
    }

    [Fact]
    public void CorpusRejectsMissingWindowsAndEmptyPopulation()
    {
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus()));
        var item = CorpusCase();
        item["windows"]!.AsArray().RemoveAt(0);
        Assert.Throws<InvalidDataException>(() => ReadCorpus(Corpus(item)));
    }

    [Fact]
    public void CorpusReceiptSerializesNullMetricsAndNoAuthority()
    {
        var corpus = Corpus(CorpusCase());
        corpus["declaredOrigin"] = "ControlledCapture";
        var receipt = ReadCorpus(corpus);
        using var document = JsonDocument.Parse(ParserRateCorpus.SerializeReceipt(receipt));
        var root = document.RootElement;
        Assert.Equal("ControlledCapture", root.GetProperty("declaredOrigin").GetString());
        Assert.False(root.GetProperty("provenanceVerified").GetBoolean());
        Assert.False(root.GetProperty("calibrationEstablished").GetBoolean());
        Assert.False(root.GetProperty("detectionAuthority").GetBoolean());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("development").GetProperty("precision").ValueKind);
        Assert.Equal(1L, root.GetProperty("holdout").GetProperty("truePositive").GetInt64());
        Assert.Equal(1.0, root.GetProperty("holdout").GetProperty("sensitivity").GetDouble());
    }

    [Fact]
    public void CorpusReceiptIsDeterministicForIdenticalBytes()
    {
        var bytes = Bytes(Corpus(CorpusCase()));
        var first = ParserRateCorpus.SerializeReceipt(ReadCorpus(bytes));
        var second = ParserRateCorpus.SerializeReceipt(ReadCorpus(bytes));
        Assert.Equal(first, second);
    }
}
