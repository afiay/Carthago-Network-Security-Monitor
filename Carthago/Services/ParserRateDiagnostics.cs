// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;

namespace Carthago.Services;

public enum ParserRateDiagnosticStatus
{
    WarmingUp,
    Compared,
    InsufficientPopulation,
    IncompleteAttribution,
    InvalidAccounting,
    GapReset,
    InvalidStream
}

/// <summary>
/// Descriptive comparison of caught core faults per fully attributed core
/// observation. Not a protocol failure rate, hypothesis test or alert.
/// </summary>
public sealed record ParserRateDiagnostic(
    ParserRateDiagnosticStatus Status, long? IntervalIndex, int BaselineWindows,
    long? Observations = null, long? CaughtCoreFaults = null,
    decimal? BaselineObservations = null, decimal? BaselineCaughtCoreFaults = null,
    double? CurrentShare = null, double? BaselineShare = null,
    double? CurrentLower = null, double? BaselineUpper = null,
    bool? ExperimentalElevation = null);

// Called only when the owner closes a window, under its existing lock.
// Fixed memory, no retained packet or record data. These experimental
// constants are not a calibrated R536 policy or a significance guarantee.
internal sealed class ParserRateDiagnostics
{
    internal const int RequiredBaselineWindows = 6;
    internal const long MinimumObservations = 100;
    private const long MinimumCaughtFaults = 4;
    private const decimal MinimumShareIncrease = 0.02m;
    private const double Z = 1.959963984540054;

    private readonly Queue<Sample> _baseline = new(RequiredBaselineWindows);
    private long? _lastIndex;
    private readonly record struct Sample(long Count, long Faults);

    internal ParserRateDiagnostic Current { get; private set; } =
        new(ParserRateDiagnosticStatus.WarmingUp, null, 0);

    private ParserRateDiagnostic Reset(ParserRateDiagnosticStatus status, long? index)
    {
        _baseline.Clear();
        _lastIndex = index;
        return Current = new(status, index, 0);
    }

    internal void OnGap(long closedIndex)
    {
        if (Current.Status != ParserRateDiagnosticStatus.InvalidStream)
            Reset(ParserRateDiagnosticStatus.GapReset, closedIndex);
    }

    internal void Invalidate()
        => Reset(ParserRateDiagnosticStatus.InvalidStream, null);

    private static bool SumKnown<T>(IReadOnlyDictionary<string, long>? counts, out decimal total)
        where T : struct, Enum
    {
        total = 0;
        if (counts is null || counts.Count > Enum.GetValues<T>().Length) return false;
        foreach (var entry in counts)
        {
            if (entry.Value < 0 || !Enum.TryParse<T>(entry.Key, out var kind) ||
                !Enum.IsDefined(kind) || !string.Equals(kind.ToString(), entry.Key, StringComparison.Ordinal))
                return false;
            total += entry.Value;
        }
        return true;
    }

    private static long Count(IReadOnlyDictionary<string, long> counts, string key)
        => counts.TryGetValue(key, out var count) ? count : 0;

    private static ParserRateDiagnosticStatus? Validate(ParserObservationInterval interval, out Sample sample)
    {
        sample = default;
        if (!interval.Closed || interval.Index < 0 || interval.CompletedObservations < 0 ||
            interval.WithoutCoreDisposition < 0 || interval.IncompleteIpRecords < 0 ||
            !SumKnown<NpcapParseOutcomeKind>(interval.AdapterOutcomes, out var adapterTotal) ||
            !SumKnown<PortableFrameOutcomeKind>(interval.CoreOutcomes, out var coreTotal) ||
            adapterTotal != interval.CompletedObservations ||
            coreTotal + interval.WithoutCoreDisposition != interval.CompletedObservations)
            return ParserRateDiagnosticStatus.InvalidAccounting;

        long parsed = Count(interval.AdapterOutcomes, nameof(NpcapParseOutcomeKind.Parsed));
        long noRecord = Count(interval.AdapterOutcomes, nameof(NpcapParseOutcomeKind.ProcessorReturnedNoRecord));
        long produced = Count(interval.CoreOutcomes, nameof(PortableFrameOutcomeKind.RecordProduced));
        long appFault = Count(interval.CoreOutcomes, nameof(PortableFrameOutcomeKind.RecordProducedWithApplicationFault));
        long internalFault = Count(interval.CoreOutcomes, nameof(PortableFrameOutcomeKind.InternalProcessingException));
        decimal coreProduced = (decimal)produced + appFault;
        if (coreProduced > parsed || coreTotal - coreProduced > noRecord ||
            interval.IncompleteIpRecords > coreProduced)
            return ParserRateDiagnosticStatus.InvalidAccounting;
        if (interval.WithoutCoreDisposition != 0)
            return ParserRateDiagnosticStatus.IncompleteAttribution;
        if (coreProduced != parsed || coreTotal - coreProduced != noRecord)
            return ParserRateDiagnosticStatus.InvalidAccounting;
        if (interval.CompletedObservations < MinimumObservations)
            return ParserRateDiagnosticStatus.InsufficientPopulation;

        // Every core disposition, including unsupported traffic and header
        // rejection, is included in this broad denominator. Only caught
        // exception dispositions enter the numerator. Incomplete IP records
        // are not asserted to be successful complete decodes.
        sample = new(interval.CompletedObservations, checked(appFault + internalFault));
        return null;
    }

    internal ParserRateDiagnostic ObserveClosed(ParserObservationInterval interval)
    {
        ArgumentNullException.ThrowIfNull(interval);
        if (Current.Status == ParserRateDiagnosticStatus.InvalidStream)
            return Current;
        if (_lastIndex is { } previous &&
            (previous == long.MaxValue || interval.Index != previous + 1))
            return Reset(ParserRateDiagnosticStatus.GapReset, interval.Index);

        var invalid = Validate(interval, out var sample);
        if (invalid is { } status)
            return Reset(status, interval.Index);

        _lastIndex = interval.Index;
        if (_baseline.Count < RequiredBaselineWindows)
        {
            _baseline.Enqueue(sample);
            return Current = new(ParserRateDiagnosticStatus.WarmingUp, interval.Index, _baseline.Count,
                sample.Count, sample.Faults);
        }

        decimal total = 0, faults = 0;
        foreach (var prior in _baseline)
        {
            total += prior.Count;
            faults += prior.Faults;
        }
        decimal currentShareExact = (decimal)sample.Faults / sample.Count;
        decimal baselineShareExact = faults / total;
        double currentShare = (double)currentShareExact;
        double baselineShare = (double)baselineShareExact;
        var (lower, _) = Wilson(sample.Faults, sample.Count);
        var (_, upper) = Wilson((double)faults, (double)total);
        bool elevated = sample.Faults >= MinimumCaughtFaults &&
            currentShareExact - baselineShareExact >= MinimumShareIncrease && lower > upper;
        Current = new(ParserRateDiagnosticStatus.Compared, interval.Index, RequiredBaselineWindows,
            sample.Count, sample.Faults, total, faults, currentShare, baselineShare, lower, upper, elevated);

        // Do not immediately train on a flagged interval. Require a fresh
        // contiguous warm-up after it. This is diagnostic, not attack-proof
        // training or a protection against sustained contamination.
        if (elevated) _baseline.Clear();
        else
        {
            _baseline.Dequeue();
            _baseline.Enqueue(sample);
        }
        return Current;
    }

    private static (double Lower, double Upper) Wilson(double faults, double count)
    {
        double p = faults / count;
        double z2 = Z * Z;
        double denominator = 1 + z2 / count;
        double center = (p + z2 / (2 * count)) / denominator;
        double half = Z * Math.Sqrt(p * (1 - p) / count + z2 / (4 * count * count)) / denominator;
        return (Math.Clamp(center - half, 0, 1), Math.Clamp(center + half, 0, 1));
    }
}
