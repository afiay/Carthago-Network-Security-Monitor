// SPDX-License-Identifier: MIT
using System;
using System.Linq;
using System.Threading.Tasks;
using Carthago.Models;
using Carthago.Services;
using PacketDotNet;
using Xunit;

namespace Carthago.Tests;

public sealed class ParserCompletionProvenanceIntegrationTests
{
    private static readonly Guid Session = new("7e375957-b5bd-4878-a19e-d726e6a970a9");
    private static ParserSyntheticProvenanceOptions Options(int operations = 1024, int windows = 8)
        => new(new string('A', 64), operations, windows);
    private sealed class ManualClock : TimeProvider
    {
        internal long Timestamp;
        internal long Frequency = 1000;
        internal int Reads;
        public override long TimestampFrequency => Frequency;
        public override long GetTimestamp() { Reads++; return Timestamp; }
    }
    private static NpcapParserDiagnostics Owner(ManualClock clock, int operations = 1024, int windows = 8)
        => NpcapParserDiagnostics.CreateSyntheticProvenance(Session, clock, Options(operations, windows));
    private static ParserProvenanceSnapshot Read(NpcapParserDiagnostics owner)
        => Assert.IsType<ParserProvenanceSnapshot>(owner.ReadSyntheticProvenance());
    private static void Parsed(NpcapParserDiagnostics owner, bool incomplete = false)
        => owner.RecordObservation(NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => new(PortableFrameOutcomeKind.RecordProduced, new TrafficRecord(), incomplete)));
    private static void EqualInterval(ParserObservationInterval expected, ParserObservationInterval actual)
    {
        Assert.Equal(expected.Index, actual.Index);
        Assert.Equal(expected.Closed, actual.Closed);
        Assert.Equal(expected.CompletedObservations, actual.CompletedObservations);
        Assert.Equal(expected.WithoutCoreDisposition, actual.WithoutCoreDisposition);
        Assert.Equal(expected.IncompleteIpRecords, actual.IncompleteIpRecords);
        Assert.Equal(expected.AdapterOutcomes.OrderBy(x => x.Key).ToArray(), actual.AdapterOutcomes.OrderBy(x => x.Key).ToArray());
        Assert.Equal(expected.CoreOutcomes.OrderBy(x => x.Key).ToArray(), actual.CoreOutcomes.OrderBy(x => x.Key).ToArray());
    }

    [Fact]
    public void DefaultOwnerHasNoProvenance()
    {
        var clock = new ManualClock(); var owner = new NpcapParserDiagnostics(Session, clock);
        Parsed(owner); var snapshot = owner.Snapshot();
        Assert.Null(owner.ReadSyntheticProvenance());
        Assert.Equal(3, clock.Reads); Assert.Equal(1L, snapshot.ObservationWindows!.LastAcceptedSequence);
    }
    [Fact]
    public void CanonicalOriginAndSingleClockSample()
    {
        var clock = new ManualClock { Timestamp = 42 }; var owner = Owner(clock);
        Assert.Equal(1, clock.Reads); clock.Timestamp = 55; Parsed(owner);
        var p = Read(owner); Assert.Equal(2, clock.Reads); Assert.Equal(42L, p.Config.Origin);
        Assert.Equal(1000L, p.Config.Frequency); Assert.Equal(TimeSpan.FromMinutes(5).Ticks, p.Config.DurationTicks);
        var op = Assert.Single(p.Operations); Assert.Equal(55L, op.Timestamp);
        Assert.Equal(1L, op.Completion!.Value.Sequence); Assert.Equal(Session, op.Completion.Value.SessionId);
    }
    [Fact]
    public void CompletionBoundaryMatchesCanonicalRotation()
    {
        var clock = new ManualClock { Timestamp = 100 }; var owner = Owner(clock);
        clock.Timestamp = 300099; Parsed(owner); clock.Timestamp++; Parsed(owner);
        var s = owner.Snapshot().ObservationWindows!; var p = Read(owner);
        EqualInterval(s.LatestClosed!, Assert.Single(p.ClosedWindows)); EqualInterval(s.Current, p.Current);
        Assert.Equal(1L, p.Current.Index); Assert.Equal(2L, p.LastSequence);
        Assert.Collection(p.Operations, _ => { }, _ => { }, _ => { }); Assert.Equal(4, clock.Reads);
    }
    [Fact]
    public void SnapshotRotationDoesNotInventCompletion()
    {
        var clock = new ManualClock(); var owner = Owner(clock); Parsed(owner);
        clock.Timestamp = 300000; var s = owner.Snapshot().ObservationWindows!; var p = Read(owner);
        EqualInterval(s.LatestClosed!, Assert.Single(p.ClosedWindows)); EqualInterval(s.Current, p.Current);
        Assert.Equal(1L, p.LastSequence); Assert.Equal(ParserProvenanceOperationKind.Advance, p.Operations[1].Kind);
        Assert.Null(p.Operations[1].Completion);
    }
    [Fact]
    public void GapPreservesMissingIntervals()
    {
        var clock = new ManualClock(); var owner = Owner(clock); Parsed(owner);
        clock.Timestamp = 1500000; var s = owner.Snapshot().ObservationWindows!; var p = Read(owner);
        Assert.Single(p.ClosedWindows); Assert.Equal(4L, p.SkippedIntervals);
        Assert.Equal(s.SkippedIntervals, p.SkippedIntervals); EqualInterval(s.Current, p.Current);
    }
    [Fact]
    public void CanonicalDispositionAccountingMatches()
    {
        var owner = Owner(new ManualClock()); Parsed(owner, true);
        owner.RecordObservation(NpcapParseOutcome.ObserveCoreFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => new(PortableFrameOutcomeKind.FragmentExcluded, null)));
        owner.Record(NpcapParseOutcomeKind.MissingFrameData);
        var s = owner.Snapshot().ObservationWindows!; var p = Read(owner);
        EqualInterval(s.Current, p.Current); Assert.Equal(3L, p.Current.CompletedObservations);
        Assert.Equal(1L, p.Current.IncompleteIpRecords); Assert.Equal(1L, p.Current.WithoutCoreDisposition);
    }
    [Fact]
    public void PostParseExceptionIsNotACompletion()
    {
        var owner = Owner(new ManualClock()); Parsed(owner); owner.RecordPostParseException();
        Assert.Single(Read(owner).Operations); var s = owner.Snapshot();
        Assert.Equal(1L, s.PostParseExceptions); Assert.Equal(1L, Read(owner).LastSequence);
    }
    [Fact]
    public void OperationCapacityFailureDoesNotAlterLegacyAccounting()
    {
        var clock = new ManualClock(); var owner = Owner(clock, 1); Parsed(owner); Parsed(owner);
        var p = Read(owner); Assert.Equal(ParserProvenanceState.Invalidated, p.State);
        Assert.Equal(ParserProvenanceReason.OperationCapacity, p.FirstFailure); Assert.Single(p.Operations);
        var s = owner.Snapshot(); Assert.Equal(2m, s.CompletedObservations);
        Assert.True(s.ObservationWindows!.SequenceAndClockConsistent); Assert.Equal(2L, s.ObservationWindows.LastAcceptedSequence);
        Assert.Equal(p.FirstFailure, Read(owner).FirstFailure);
    }
    [Fact]
    public void WindowCapacityFailureDoesNotAlterCanonicalRotation()
    {
        var clock = new ManualClock(); var owner = Owner(clock, windows: 1); Parsed(owner);
        clock.Timestamp = 300000; owner.Snapshot(); clock.Timestamp = 600000;
        var s = owner.Snapshot().ObservationWindows!; var p = Read(owner);
        Assert.Equal(ParserProvenanceReason.WindowCapacity, p.FirstFailure);
        Assert.Single(p.ClosedWindows); Assert.Equal(1L, p.Current.Index);
        Assert.Equal(2L, s.Current.Index); Assert.True(s.SequenceAndClockConsistent);
    }
    [Fact]
    public void CanonicalRejectionInvalidatesProvenance()
    {
        var w = new ParserObservationWindows(Session, TimeSpan.FromSeconds(10), new ManualClock(), Options());
        Assert.False(w.TryRecord(Session, 2, NpcapParseOutcomeKind.Parsed));
        var p = Assert.IsType<ParserProvenanceSnapshot>(w.ReadSyntheticProvenance());
        Assert.Equal(ParserProvenanceState.Invalidated, p.State); Assert.Empty(p.Operations);
        Assert.Equal(ParserProvenanceReason.ExplicitFailure, p.FirstFailure);
        Assert.False(w.Snapshot().SequenceAndClockConsistent);
    }
    [Fact]
    public void CanonicalClockRegressionPoisonsOnlyEvidenceAndWindowStream()
    {
        var clock = new ManualClock { Timestamp = 100 }; var owner = Owner(clock); Parsed(owner);
        clock.Timestamp = 99; Parsed(owner); var s = owner.Snapshot(); var p = Read(owner);
        Assert.Equal(ParserProvenanceReason.ExplicitFailure, p.FirstFailure);
        Assert.Equal(1L, p.LastSequence); Assert.Equal(2m, s.CompletedObservations);
        Assert.False(s.ObservationWindows!.SequenceAndClockConsistent);
    }
    [Fact]
    public void EvidenceReadIsPureAndDetached()
    {
        var clock = new ManualClock(); var owner = Owner(clock); Parsed(owner); var first = Read(owner);
        clock.Timestamp = 300000; var second = Read(owner); Assert.Equal(2, clock.Reads);
        Assert.Empty(second.ClosedWindows); owner.Snapshot();
        Assert.Empty(first.ClosedWindows); Assert.Single(first.Operations); Assert.Single(Read(owner).ClosedWindows);
    }
    [Fact]
    public void OwnerSerializesConcurrentSyntheticCompletions()
    {
        var owner = Owner(new ManualClock()); Parallel.For(0, 100, _ => Parsed(owner));
        var p = Read(owner); Assert.Equal(100L, p.LastSequence);
        Assert.Equal(Enumerable.Range(1, 100).Select(x => (long)x).ToArray(), p.Operations.Select(x => x.Completion!.Value.Sequence).ToArray());
        Assert.Equal(100L, p.Current.CompletedObservations);
    }
    [Fact]
    public void SeparateOwnersKeepIndependentSessions()
    {
        var clock = new ManualClock(); var first = Owner(clock); Parsed(first);
        clock.Timestamp = 10; var nextId = Guid.NewGuid();
        var second = NpcapParserDiagnostics.CreateSyntheticProvenance(nextId, clock, Options()); Parsed(second);
        Assert.Equal(Session, Read(first).Config.SessionId); Assert.Equal(nextId, Read(second).Config.SessionId);
        Assert.Equal(0L, Read(first).Config.Origin); Assert.Equal(10L, Read(second).Config.Origin);
        Assert.Equal(1L, Read(second).LastSequence);
    }
    [Fact]
    public void InvalidSyntheticConfigurationIsRejectedAtConstruction()
    {
        Assert.Throws<ArgumentException>(() => NpcapParserDiagnostics.CreateSyntheticProvenance(Session,
            new ManualClock(), new ParserSyntheticProvenanceOptions(new string('0', 64), 1, 1)));
    }
    [Fact]
    public void ExtremeSignedTimestampsRemainCoherent()
    {
        var clock = new ManualClock { Timestamp = long.MinValue }; var owner = Owner(clock);
        clock.Timestamp = long.MaxValue; Parsed(owner);
        var s = owner.Snapshot().ObservationWindows!; var p = Read(owner);
        Assert.Equal(ParserProvenanceState.Recording, p.State); EqualInterval(s.Current, p.Current);
        Assert.Equal(s.SkippedIntervals, p.SkippedIntervals); Assert.Single(p.ClosedWindows);
    }
}
