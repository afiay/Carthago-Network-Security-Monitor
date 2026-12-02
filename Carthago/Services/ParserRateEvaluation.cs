// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;

namespace Carthago.Services;

// Offline evaluation of the experimental broad core-fault screen only.
// Labels must be assigned externally from independent observations, never
// derived from the diagnostic result. This API does not authenticate labels.
internal enum ParserEvaluationPartition { Development = 1, Holdout }
internal enum ParserEvaluationLabel { NoElevation = 1, Elevation }

internal sealed record ParserEvaluationCase(
    string CaseId, string IndependenceGroup, ParserEvaluationPartition Partition,
    ParserEvaluationLabel Label, IReadOnlyList<ParserObservationInterval> Windows);

internal sealed record ParserEvaluationMetrics(long TruePositive, long FalsePositive,
    long TrueNegative, long FalseNegative, long AbstainedPositive, long AbstainedNegative)
{
    internal long Total => TruePositive + FalsePositive + TrueNegative + FalseNegative +
        AbstainedPositive + AbstainedNegative;
    internal long Compared => Total - AbstainedPositive - AbstainedNegative;
    internal double? Coverage => Ratio(Compared, Total);
    internal double? Precision => Ratio(TruePositive, TruePositive + FalsePositive);
    // Abstained positives remain missed positives for end-to-end sensitivity.
    internal double? Sensitivity => Ratio(TruePositive, TruePositive + FalseNegative + AbstainedPositive);
    internal double? ComparedSensitivity => Ratio(TruePositive, TruePositive + FalseNegative);
    internal double? FalsePositiveRate => Ratio(FalsePositive, FalsePositive + TrueNegative);
    internal double? NegativeCoverage => Ratio(FalsePositive + TrueNegative,
        FalsePositive + TrueNegative + AbstainedNegative);
    private static double? Ratio(long numerator, long denominator)
        => denominator == 0 ? null : (double)numerator / denominator;
}

internal sealed record ParserEvaluationReport(ParserEvaluationMetrics Development,
    ParserEvaluationMetrics Holdout);

// Each independent unit contains exactly six preceding windows and one labelled
// candidate. No fitting or tuning against holdout; fresh engine for every unit.
// Unique group IDs across both partitions prevent accidental group reuse, not
// actual proof of independence. This evaluator never creates trusted evidence.
internal static class ParserRateEvaluation
{
    internal const int MaximumCases = 10000;
    internal static ParserEvaluationReport Evaluate(IReadOnlyList<ParserEvaluationCase> cases)
    {
        ArgumentNullException.ThrowIfNull(cases);
        if (cases.Count == 0 || cases.Count > MaximumCases)
            throw new ArgumentOutOfRangeException(nameof(cases));
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var development = new long[6];
        var holdout = new long[6];

        foreach (var item in cases)
        {
            if (item is null || !ValidId(item.CaseId) || !ValidId(item.IndependenceGroup) ||
                !Enum.IsDefined(item.Partition) || !Enum.IsDefined(item.Label) ||
                item.Windows is null || item.Windows.Count != ParserRateDiagnostics.RequiredBaselineWindows + 1)
                throw new ArgumentException("Invalid evaluation unit.", nameof(cases));
            if (!ids.Add(item.CaseId) || !groups.Add(item.IndependenceGroup))
                throw new ArgumentException("Duplicate case or independence group.", nameof(cases));

            // Strict chronological input. A temporal gap is not silently
            // removed; the actual engine reports it as a reset/abstention.
            long previous = -1;
            var engine = new ParserRateDiagnostics();
            foreach (var interval in item.Windows)
            {
                if (interval is null || interval.Index < 0 || interval.Index <= previous)
                    throw new ArgumentException("Invalid evaluation interval ordering.", nameof(cases));
                previous = interval.Index;
                engine.ObserveClosed(interval);
            }

            var result = engine.Current;
            var target = item.Partition == ParserEvaluationPartition.Development ? development : holdout;
            bool positive = item.Label == ParserEvaluationLabel.Elevation;
            int index = result.Status != ParserRateDiagnosticStatus.Compared || result.ExperimentalElevation is null
                ? (positive ? 4 : 5)
                : result.ExperimentalElevation.Value ? (positive ? 0 : 1) : (positive ? 3 : 2);
            target[index]++;
        }

        return new(ToMetrics(development), ToMetrics(holdout));
    }

    private static bool ValidId(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 128 &&
        string.Equals(value, value.Trim(), StringComparison.Ordinal);

    private static ParserEvaluationMetrics ToMetrics(long[] counts) =>
        new(counts[0], counts[1], counts[2], counts[3], counts[4], counts[5]);
}
