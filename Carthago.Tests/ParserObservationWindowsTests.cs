// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Carthago.Models;
using Carthago.Services;
using PacketDotNet;
using Xunit;

namespace Carthago.Tests;

public sealed class ParserObservationWindowsTests
{
    private sealed class ManualClock : TimeProvider
    {
        internal long Timestamp;
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => Timestamp;
    }

    private static ParserObservationWindows Create(Guid session, ManualClock clock)
        => new(session, TimeSpan.FromSeconds(10), clock);

    private static bool Parsed(ParserObservationWindows windows, Guid session, long sequence)
        => windows.TryRecord(session, sequence, NpcapParseOutcomeKind.Parsed,
            PortableFrameOutcomeKind.RecordProduced);

    [Fact]
    public void InitialIntervalIsOpenAndEmpty()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        var s = windows.Snapshot();
        Assert.Equal(session, s.SessionId);
        Assert.Equal(TimeSpan.FromSeconds(10), s.Duration);
        Assert.Equal(0L, s.Current.Index);
        Assert.False(s.Current.Closed);
        Assert.Equal(0L, s.Current.CompletedObservations);
        Assert.Null(s.LatestClosed);
        Assert.True(s.SequenceAndClockConsistent);
    }

    [Fact]
    public void ExactBoundaryBelongsToNextHalfOpenInterval()
    {
        var clock = new ManualClock { Timestamp = 123 };
        var session = Guid.NewGuid();
        var windows = Create(session, clock);
        clock.Timestamp += 9999;
        Assert.True(Parsed(windows, session, 1));
        clock.Timestamp++;
        Assert.True(Parsed(windows, session, 2));
        var s = windows.Snapshot();
        Assert.NotNull(s.LatestClosed);
        Assert.True(s.LatestClosed!.Closed);
        Assert.Equal(0L, s.LatestClosed!.Index);
        Assert.Equal(1L, s.LatestClosed!.CompletedObservations);
        Assert.Equal(1L, s.Current.Index);
        Assert.Equal(1L, s.Current.CompletedObservations);
    }

    [Fact]
    public void SnapshotClosesElapsedIntervalWithoutNewPacket()
    {
        var clock = new ManualClock();
        var session = Guid.NewGuid();
        var windows = Create(session, clock);
        Assert.True(Parsed(windows, session, 1));
        clock.Timestamp = 10000;
        var s = windows.Snapshot();
        Assert.Equal(1L, s.LatestClosed!.CompletedObservations);
        Assert.Equal(0L, s.Current.CompletedObservations);
        Assert.Equal(0L, s.SkippedIntervals);
    }

    [Fact]
    public void LongGapIsReportedWithoutFabricatingIntervals()
    {
        var clock = new ManualClock();
        var session = Guid.NewGuid();
        var windows = Create(session, clock);
        Assert.True(Parsed(windows, session, 1));
        clock.Timestamp = 50000;
        var s = windows.Snapshot();
        Assert.Equal(5L, s.Current.Index);
        Assert.Equal(0L, s.LatestClosed!.Index);
        Assert.Equal(4L, s.SkippedIntervals);
        Assert.Equal(0L, s.Current.CompletedObservations);
        Assert.True(s.SequenceAndClockConsistent);
    }

    [Fact]
    public void OldClosedSnapshotRemainsImmutableAcrossRotation()
    {
        var clock = new ManualClock();
        var session = Guid.NewGuid();
        var windows = Create(session, clock);
        Assert.True(Parsed(windows, session, 1));
        clock.Timestamp = 10000;
        var before = windows.Snapshot();
        Assert.True(Parsed(windows, session, 2));
        Assert.True(Parsed(windows, session, 3));
        clock.Timestamp = 20000;
        var after = windows.Snapshot();
        Assert.Equal(1L, before.LatestClosed!.CompletedObservations);
        Assert.Equal(2L, after.LatestClosed!.CompletedObservations);
        Assert.Equal(1L, after.LatestClosed!.Index);
        Assert.Equal(0L, before.Current.CompletedObservations);
        Assert.Throws<NotSupportedException>(() =>
            ((IDictionary<string, long>)before.LatestClosed!.AdapterOutcomes).Add("fake", 1));
    }

    [Fact]
    public void DuplicateSequenceRejectedWithoutCountingTwice()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        Assert.True(Parsed(windows, session, 1));
        Assert.False(Parsed(windows, session, 1));
        var s = windows.Snapshot();
        Assert.Equal(1L, s.Current.CompletedObservations);
        Assert.Equal(1L, s.RejectedObservations);
        Assert.False(s.SequenceAndClockConsistent);
    }

    [Fact]
    public void SequenceGapPoisonsStreamUntilSessionReplacement()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        Assert.False(Parsed(windows, session, 2));
        Assert.False(Parsed(windows, session, 1));
        var s = windows.Snapshot();
        Assert.Equal(0L, s.LastAcceptedSequence);
        Assert.Equal(2L, s.RejectedObservations);
        Assert.False(s.SequenceAndClockConsistent);
    }

    [Fact]
    public void WrongSessionCannotEnterWindow()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        Assert.False(Parsed(windows, Guid.NewGuid(), 1));
        Assert.Equal(0L, windows.Snapshot().Current.CompletedObservations);
        Assert.False(windows.Snapshot().SequenceAndClockConsistent);
    }

    [Fact]
    public void ReversedClockAtAdmissionRejectsObservation()
    {
        var clock = new ManualClock { Timestamp = 100 };
        var session = Guid.NewGuid();
        var windows = Create(session, clock);
        clock.Timestamp = 99;
        Assert.False(Parsed(windows, session, 1));
        Assert.Equal(1L, windows.Snapshot().RejectedObservations);
        Assert.False(windows.Snapshot().SequenceAndClockConsistent);
    }

    [Fact]
    public void ReversedClockAtSnapshotCannotRecoverSilently()
    {
        var clock = new ManualClock();
        var session = Guid.NewGuid();
        var windows = Create(session, clock);
        clock.Timestamp = 5000;
        Assert.True(Parsed(windows, session, 1));
        clock.Timestamp = 4999;
        Assert.False(windows.Snapshot().SequenceAndClockConsistent);
        clock.Timestamp = 20000;
        Assert.False(Parsed(windows, session, 2));
        Assert.Equal(1L, windows.Snapshot().Current.CompletedObservations);
        Assert.Null(windows.Snapshot().LatestClosed);
    }

    [Fact]
    public void ExtremeTimestampDifferenceDoesNotOverflow()
    {
        var clock = new ManualClock { Timestamp = long.MinValue };
        var session = Guid.NewGuid();
        var windows = Create(session, clock);
        clock.Timestamp = long.MaxValue;
        Assert.True(Parsed(windows, session, 1));
        Assert.Equal(1844674407370955L, windows.Snapshot().Current.Index);
        Assert.Equal(1844674407370954L, windows.Snapshot().SkippedIntervals);
    }

    [Fact]
    public void InvalidAdapterDispositionIsRejected()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        Assert.False(windows.TryRecord(session, 1, default));
        Assert.Equal(0L, windows.Snapshot().Current.CompletedObservations);
    }

    [Fact]
    public void CoreAndAdapterDisagreementIsRejected()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        Assert.False(windows.TryRecord(session, 1, NpcapParseOutcomeKind.Parsed,
            PortableFrameOutcomeKind.FragmentExcluded));
        Assert.False(windows.Snapshot().SequenceAndClockConsistent);
    }

    [Fact]
    public void IncompleteFlagRequiresReturnedCoreRecord()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        Assert.False(windows.TryRecord(session, 1, NpcapParseOutcomeKind.Parsed,
            incompleteIp: true));
        Assert.Equal(0L, windows.Snapshot().Current.IncompleteIpRecords);
    }

    [Fact]
    public void CoreAndAdapterCountsReconcileWithoutDoubleCounting()
    {
        var session = Guid.NewGuid();
        var windows = Create(session, new ManualClock());
        Assert.True(windows.TryRecord(session, 1, NpcapParseOutcomeKind.Parsed,
            PortableFrameOutcomeKind.RecordProducedWithApplicationFault, true));
        Assert.True(windows.TryRecord(session, 2, NpcapParseOutcomeKind.ProcessorReturnedNoRecord,
            PortableFrameOutcomeKind.FragmentExcluded));
        Assert.True(windows.TryRecord(session, 3, NpcapParseOutcomeKind.AcquisitionException));
        var interval = windows.Snapshot().Current;
        Assert.Equal(3L, interval.CompletedObservations);
        Assert.Equal(3L, interval.AdapterOutcomes.Values.Sum());
        Assert.Equal(2L, interval.CoreOutcomes.Values.Sum());
        Assert.Equal(1L, interval.WithoutCoreDisposition);
        Assert.Equal(1L, interval.IncompleteIpRecords);
    }

    [Fact]
    public void SessionReplacementHasIndependentOriginAndSequence()
    {
        var clock = new ManualClock();
        var oldSession = Guid.NewGuid();
        var old = Create(oldSession, clock);
        Assert.True(Parsed(old, oldSession, 1));
        clock.Timestamp = 20000;
        var nextSession = Guid.NewGuid();
        var next = Create(nextSession, clock);
        Assert.True(Parsed(old, oldSession, 2));
        Assert.True(Parsed(next, nextSession, 1));
        Assert.Equal(0L, next.Snapshot().Current.Index);
        Assert.Equal(1L, next.Snapshot().LastAcceptedSequence);
        Assert.Equal(2L, old.Snapshot().LastAcceptedSequence);
    }

    [Fact]
    public void DiagnosticOwnerSerializesConcurrentWindowAdmissions()
    {
        var owner = new NpcapParserDiagnostics(Guid.NewGuid(), new ManualClock());
        Parallel.For(0, 1000, _ => owner.RecordObservation(
            NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
                (_, _) => new(PortableFrameOutcomeKind.RecordProduced, new TrafficRecord()))));
        owner.RecordPostParseException();
        var s = owner.Snapshot();
        var w = s.ObservationWindows!;
        Assert.Equal(1000m, s.CompletedObservations);
        Assert.Equal(1000L, w.Current.CompletedObservations);
        Assert.Equal(1000L, w.LastAcceptedSequence);
        Assert.Equal(1000L, w.Current.CoreOutcomes["RecordProduced"]);
        Assert.Equal(1L, s.PostParseExceptions);
        Assert.True(w.SequenceAndClockConsistent);
    }

    [Fact]
    public void DiagnosticOwnerPreservesLegacyCountsAfterWindowInvalidation()
    {
        var clock = new ManualClock { Timestamp = 100 };
        var owner = new NpcapParserDiagnostics(Guid.NewGuid(), clock);
        owner.Record(NpcapParseOutcomeKind.Parsed);
        clock.Timestamp = 99;
        owner.Record(NpcapParseOutcomeKind.ProcessorReturnedNoRecord);
        var s = owner.Snapshot();
        Assert.Equal(2m, s.CompletedObservations);
        Assert.Equal(1L, s.Parsed);
        Assert.Equal(1L, s.ProcessorReturnedNoRecord);
        var w = s.ObservationWindows!;
        Assert.False(w.SequenceAndClockConsistent);
        Assert.Equal(1L, w.Current.CompletedObservations);
        Assert.Equal(1L, w.RejectedObservations);
    }

    [Fact]
    public void DurationAndSessionAreValidated()
    {
        var clock = new ManualClock();
        Assert.Throws<ArgumentException>(() => Create(Guid.Empty, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new ParserObservationWindows(Guid.NewGuid(), TimeSpan.Zero, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new ParserObservationWindows(Guid.NewGuid(), TimeSpan.FromHours(2), clock));
    }

    [Fact]
    public void OwnerUsesFiveMinuteDiagnosticWindow()
    {
        var clock = new ManualClock();
        var owner = new NpcapParserDiagnostics(Guid.NewGuid(), clock);
        owner.Record(NpcapParseOutcomeKind.MissingFrameData);
        clock.Timestamp = 300000;
        var w = owner.Snapshot().ObservationWindows!;
        Assert.Equal(TimeSpan.FromMinutes(5), w.Duration);
        Assert.Equal(1L, w.Current.Index);
        Assert.Equal(1L, w.LatestClosed!.WithoutCoreDisposition);
        Assert.Equal(1L, w.LatestClosed!.AdapterOutcomes["MissingFrameData"]);
    }
}
