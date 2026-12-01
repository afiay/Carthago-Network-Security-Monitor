// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests;

public sealed class ParserRateDiagnosticsTests
{
    private static ParserObservationInterval Interval(long index, long count = 100, long faults = 0)
        => new(index, true, count,
            new Dictionary<string, long> { ["Parsed"] = count },
            new Dictionary<string, long> { ["RecordProduced"] = count - faults,
                ["RecordProducedWithApplicationFault"] = faults }, 0, 0);

    private static ParserRateDiagnostics Warm(long count = 100, long faults = 0)
    {
        var rate = new ParserRateDiagnostics();
        for (int i = 0; i < 6; i++)
            Assert.Equal(ParserRateDiagnosticStatus.WarmingUp, rate.ObserveClosed(Interval(i, count, faults)).Status);
        return rate;
    }

    [Fact]
    public void NoComparisonBeforeSixPriorWindows()
    {
        var rate = Warm();
        Assert.Equal(6, rate.Current.BaselineWindows);
        Assert.Null(rate.Current.ExperimentalElevation);
        Assert.Null(rate.Current.BaselineShare);
    }

    [Fact]
    public void CandidateIsExcludedFromItsOwnBaseline()
    {
        var result = Warm().ObserveClosed(Interval(6, 100, 20));
        Assert.Equal(ParserRateDiagnosticStatus.Compared, result.Status);
        Assert.Equal(600m, result.BaselineObservations!.Value);
        Assert.Equal(0m, result.BaselineCaughtCoreFaults!.Value);
        Assert.Equal(0.2, result.CurrentShare!.Value, 10);
        Assert.Equal(0.0, result.BaselineShare!.Value, 10);
        Assert.True(result.ExperimentalElevation == true);
    }

    [Fact]
    public void StableNonzeroShareIsNotElevated()
    {
        var result = Warm(100, 10).ObserveClosed(Interval(6, 100, 10));
        Assert.Equal(ParserRateDiagnosticStatus.Compared, result.Status);
        Assert.False(result.ExperimentalElevation == true);
        Assert.Equal(0.1, result.BaselineShare!.Value, 10);
    }

    [Fact]
    public void ZeroFaultsDoNotTriggerElevation()
    {
        var result = Warm().ObserveClosed(Interval(6));
        Assert.Equal(0L, result.CaughtCoreFaults!.Value);
        Assert.False(result.ExperimentalElevation == true);
        Assert.InRange(result.CurrentLower!.Value, 0.0, 1e-12);
    }

    [Fact]
    public void MinimumFaultCountIsRequired()
    {
        var result = Warm(100000).ObserveClosed(Interval(6, 100, 3));
        Assert.False(result.ExperimentalElevation == true);
        Assert.True(result.CurrentLower!.Value > result.BaselineUpper!.Value);
    }

    [Fact]
    public void MinimumAbsoluteIncreaseIsRequired()
    {
        var result = Warm(100000).ObserveClosed(Interval(6, 100000, 1000));
        Assert.False(result.ExperimentalElevation == true);
        Assert.True(result.CurrentLower!.Value > result.BaselineUpper!.Value);
    }

    [Fact]
    public void OverlappingWilsonBoundsSuppressElevation()
    {
        var result = Warm(100, 10).ObserveClosed(Interval(6, 100, 13));
        Assert.False(result.ExperimentalElevation == true);
        Assert.True(result.CurrentLower!.Value <= result.BaselineUpper!.Value);
    }

    [Fact]
    public void BaselineIsWeightedByObservationPopulation()
    {
        var rate = new ParserRateDiagnostics();
        for (int i = 0; i < 5; i++) rate.ObserveClosed(Interval(i, 100, 0));
        rate.ObserveClosed(Interval(5, 500, 100));
        var result = rate.ObserveClosed(Interval(6));
        Assert.Equal(1000m, result.BaselineObservations!.Value);
        Assert.Equal(100m, result.BaselineCaughtCoreFaults!.Value);
        Assert.Equal(0.1, result.BaselineShare!.Value, 10);
    }

    [Fact]
    public void OrdinaryComparisonRotatesBoundedBaseline()
    {
        var rate = new ParserRateDiagnostics();
        for (int i = 0; i < 6; i++) rate.ObserveClosed(Interval(i, 100 + i));
        rate.ObserveClosed(Interval(6, 200));
        var result = rate.ObserveClosed(Interval(7, 300));
        Assert.Equal(715m, result.BaselineObservations!.Value);
        Assert.Equal(6, result.BaselineWindows);
    }

    [Fact]
    public void ElevatedIntervalIsNotImmediatelyUsedForTraining()
    {
        var rate = Warm();
        Assert.True(rate.ObserveClosed(Interval(6, 100, 20)).ExperimentalElevation == true);
        var next = rate.ObserveClosed(Interval(7));
        Assert.Equal(ParserRateDiagnosticStatus.WarmingUp, next.Status);
        Assert.Equal(1, next.BaselineWindows);
        Assert.Null(next.ExperimentalElevation);
    }

    [Fact]
    public void LowExposureClearsBaseline()
    {
        var rate = Warm();
        Assert.Equal(ParserRateDiagnosticStatus.InsufficientPopulation,
            rate.ObserveClosed(Interval(6, 99)).Status);
        Assert.Equal(1, rate.ObserveClosed(Interval(7)).BaselineWindows);
    }

    [Fact]
    public void EmptyIntervalCannotBeCompared()
        => Assert.Equal(ParserRateDiagnosticStatus.InsufficientPopulation,
            Warm().ObserveClosed(Interval(6, 0)).Status);

    [Fact]
    public void MissingCoreAttributionClearsBaseline()
    {
        var interval = new ParserObservationInterval(6, true, 100,
            new Dictionary<string, long> { ["Parsed"] = 99, ["MissingFrameData"] = 1 },
            new Dictionary<string, long> { ["RecordProduced"] = 99 }, 1, 0);
        var result = Warm().ObserveClosed(interval);
        Assert.Equal(ParserRateDiagnosticStatus.IncompleteAttribution, result.Status);
        Assert.Null(result.CurrentShare);
    }

    [Fact]
    public void RejectedHeadersAndUnsupportedTrafficAreNotCaughtFaults()
    {
        var interval = new ParserObservationInterval(6, true, 100,
            new Dictionary<string, long> { ["Parsed"] = 10, ["ProcessorReturnedNoRecord"] = 90 },
            new Dictionary<string, long> { ["RecordProduced"] = 8,
                ["RecordProducedWithApplicationFault"] = 2,
                ["InternalProcessingException"] = 3, ["FragmentExcluded"] = 40,
                ["TransportHeaderRejected"] = 20, ["UnsupportedNetworkProtocol"] = 27 },
            0, 1);
        var result = Warm().ObserveClosed(interval);
        Assert.Equal(100L, result.Observations!.Value);
        Assert.Equal(5L, result.CaughtCoreFaults!.Value);
        Assert.Equal(0.05, result.CurrentShare!.Value, 10);
    }

    [Fact]
    public void UnknownOutcomeCannotEnterBaseline()
    {
        var interval = Interval(6) with
        { CoreOutcomes = new Dictionary<string, long> { ["FutureUnknown"] = 100 } };
        Assert.Equal(ParserRateDiagnosticStatus.InvalidAccounting, Warm().ObserveClosed(interval).Status);
    }

    [Fact]
    public void NumericEnumAliasCannotEnterBaseline()
    {
        var interval = Interval(6) with
        { CoreOutcomes = new Dictionary<string, long> { ["1"] = 100 } };
        Assert.Equal(ParserRateDiagnosticStatus.InvalidAccounting, Warm().ObserveClosed(interval).Status);
    }

    [Fact]
    public void NegativeCountCannotBeBalancedAway()
    {
        var interval = Interval(6) with
        { CoreOutcomes = new Dictionary<string, long> { ["RecordProduced"] = 101,
            ["InternalProcessingException"] = -1 } };
        Assert.Equal(ParserRateDiagnosticStatus.InvalidAccounting, Warm().ObserveClosed(interval).Status);
    }

    [Fact]
    public void CounterPopulationMismatchRejected()
        => Assert.Equal(ParserRateDiagnosticStatus.InvalidAccounting,
            Warm().ObserveClosed(Interval(6) with { CompletedObservations = 101 }).Status);

    [Fact]
    public void CoreAndAdapterAccountingMustAgree()
    {
        var interval = Interval(6) with
        { AdapterOutcomes = new Dictionary<string, long> { ["ProcessorReturnedNoRecord"] = 100 } };
        Assert.Equal(ParserRateDiagnosticStatus.InvalidAccounting, Warm().ObserveClosed(interval).Status);
    }

    [Fact]
    public void IncompleteRecordCountCannotExceedProducedRecords()
        => Assert.Equal(ParserRateDiagnosticStatus.InvalidAccounting,
            Warm().ObserveClosed(Interval(6) with { IncompleteIpRecords = 101 }).Status);

    [Fact]
    public void OpenIntervalIsNotEligible()
        => Assert.Equal(ParserRateDiagnosticStatus.InvalidAccounting,
            Warm().ObserveClosed(Interval(6) with { Closed = false }).Status);

    [Fact]
    public void GapDiscardsOldBaselineAndCandidate()
    {
        var rate = Warm();
        Assert.Equal(ParserRateDiagnosticStatus.GapReset, rate.ObserveClosed(Interval(8)).Status);
        Assert.Equal(1, rate.ObserveClosed(Interval(9)).BaselineWindows);
    }

    [Fact]
    public void DuplicateIntervalCannotCreateExtraBaselineSample()
    {
        var rate = Warm();
        Assert.Equal(ParserRateDiagnosticStatus.GapReset, rate.ObserveClosed(Interval(5)).Status);
        Assert.Equal(1, rate.ObserveClosed(Interval(6)).BaselineWindows);
    }

    [Fact]
    public void ExplicitGapResetsToFreshWarmup()
    {
        var rate = Warm();
        rate.OnGap(10);
        Assert.Equal(ParserRateDiagnosticStatus.GapReset, rate.Current.Status);
        Assert.Equal(1, rate.ObserveClosed(Interval(11)).BaselineWindows);
    }

    [Fact]
    public void InvalidStreamCannotResumeComparison()
    {
        var rate = Warm();
        rate.Invalidate();
        Assert.Equal(ParserRateDiagnosticStatus.InvalidStream, rate.ObserveClosed(Interval(6)).Status);
        Assert.Null(rate.Current.ExperimentalElevation);
    }

    [Fact]
    public void WidenedBaselineAccountingHandlesLongMaxValuePopulations()
    {
        var result = Warm(long.MaxValue, long.MaxValue).ObserveClosed(Interval(6, long.MaxValue, long.MaxValue));
        Assert.Equal(6m * long.MaxValue, result.BaselineObservations!.Value);
        Assert.Equal(6m * long.MaxValue, result.BaselineCaughtCoreFaults!.Value);
        Assert.Equal(1.0, result.BaselineShare!.Value);
        Assert.False(result.ExperimentalElevation == true);
    }

    [Fact]
    public void ExactTwoPercentagePointIncreasePassesShareGate()
    {
        var result = Warm(100000, 10000).ObserveClosed(Interval(6, 100000, 12000));
        Assert.True(result.ExperimentalElevation == true);
    }

    [Fact]
    public void IncreaseJustBelowTwoPercentagePointsDoesNotPass()
    {
        var result = Warm(100000, 10000).ObserveClosed(Interval(6, 100000, 11999));
        Assert.True(result.CurrentLower!.Value > result.BaselineUpper!.Value);
        Assert.False(result.ExperimentalElevation == true);
    }

    [Fact]
    public void GapCannotReactivateInvalidStream()
    {
        var rate = Warm();
        rate.Invalidate();
        rate.OnGap(10);
        Assert.Equal(ParserRateDiagnosticStatus.InvalidStream, rate.ObserveClosed(Interval(11)).Status);
    }

    private sealed class ManualClock : TimeProvider
    {
        internal long Timestamp;
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => Timestamp;
    }

    [Fact]
    public void WindowRotationRunsComparisonOnlyOncePerClosedInterval()
    {
        var clock = new ManualClock();
        var session = Guid.NewGuid();
        var windows = new ParserObservationWindows(session, TimeSpan.FromSeconds(1), clock);
        long sequence = 0;
        for (int i = 0; i < 7; i++)
        {
            for (int j = 0; j < 100; j++)
                Assert.True(windows.TryRecord(session, ++sequence, NpcapParseOutcomeKind.Parsed,
                    i == 6 && j < 20 ? PortableFrameOutcomeKind.RecordProducedWithApplicationFault :
                        PortableFrameOutcomeKind.RecordProduced));
            clock.Timestamp += 1000;
            windows.Snapshot();
        }
        var first = windows.Snapshot().RateDiagnostic!;
        Assert.Equal(ParserRateDiagnosticStatus.Compared, first.Status);
        Assert.True(first.ExperimentalElevation == true);
        Assert.Equal(first, windows.Snapshot().RateDiagnostic);
    }

    [Fact]
    public void ActualWindowGapAndClockInvalidationAreVisible()
    {
        var clock = new ManualClock();
        var windows = new ParserObservationWindows(Guid.NewGuid(), TimeSpan.FromSeconds(1), clock);
        clock.Timestamp = 3000;
        Assert.Equal(ParserRateDiagnosticStatus.GapReset, windows.Snapshot().RateDiagnostic!.Status);
        clock.Timestamp = 2999;
        Assert.Equal(ParserRateDiagnosticStatus.InvalidStream, windows.Snapshot().RateDiagnostic!.Status);
    }
}
