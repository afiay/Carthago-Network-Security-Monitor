// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Linq;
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
}
