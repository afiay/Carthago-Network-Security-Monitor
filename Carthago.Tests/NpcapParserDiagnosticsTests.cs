// SPDX-License-Identifier: MIT
using System;
using System.Threading.Tasks;
using Carthago.Models;
using Carthago.Services;
using PacketDotNet;
using Xunit;

namespace Carthago.Tests;

public sealed class NpcapParserDiagnosticsTests
{
    [Fact]
    public void MissingFrameDataDoesNotInvokeProcessor()
    {
        var outcome = NpcapParseOutcome.ObserveFrame(null, LinkLayers.Ethernet,
            (_, _) => throw new InvalidOperationException("Must not be invoked"));
        Assert.Equal(NpcapParseOutcomeKind.MissingFrameData, outcome.Kind);
        Assert.Null(outcome.Record);
        Assert.Null(outcome.Error);
    }

    [Fact]
    public void ParsedRecordAndOriginalFrameArePreserved()
    {
        byte[] frame = { 1, 2, 3 };
        var expected = new TrafficRecord();
        var outcome = NpcapParseOutcome.ObserveFrame(frame, LinkLayers.Ethernet,
            (data, link) =>
            {
                Assert.Same(frame, data);
                Assert.Equal(LinkLayers.Ethernet, link);
                return expected;
            });
        Assert.Equal(NpcapParseOutcomeKind.Parsed, outcome.Kind);
        Assert.Same(expected, outcome.Record);
        Assert.Null(outcome.Error);
    }

    [Fact]
    public void NullProcessorResultIsNotClassifiedAsFailure()
    {
        var outcome = NpcapParseOutcome.ObserveFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => null);
        Assert.Equal(NpcapParseOutcomeKind.ProcessorReturnedNoRecord, outcome.Kind);
        Assert.Null(outcome.Record);
        Assert.Null(outcome.Error);
    }

    [Fact]
    public void EmptyFrameIsStillPassedToProcessor()
    {
        int calls = 0;
        var outcome = NpcapParseOutcome.ObserveFrame(Array.Empty<byte>(), LinkLayers.Ethernet,
            (data, _) => { calls++; Assert.Empty(data); return null; });
        Assert.Equal(1, calls);
        Assert.Equal(NpcapParseOutcomeKind.ProcessorReturnedNoRecord, outcome.Kind);
        Assert.Null(outcome.Error);
    }

    [Fact]
    public void EscapedProcessorExceptionHasSeparateOutcome()
    {
        var error = new InvalidOperationException("Synthetic processor fault");
        var outcome = NpcapParseOutcome.ObserveFrame(new byte[] { 1 }, LinkLayers.Ethernet,
            (_, _) => throw error);
        Assert.Equal(NpcapParseOutcomeKind.ProcessorException, outcome.Kind);
        Assert.Null(outcome.Record);
        Assert.Same(error, outcome.Error);
    }

    [Fact]
    public void AcquisitionFailureIsNotProcessorFailure()
    {
        var error = new InvalidOperationException("Synthetic extraction fault");
        var outcome = NpcapParseOutcome.AcquisitionFailure(error);
        Assert.Equal(NpcapParseOutcomeKind.AcquisitionException, outcome.Kind);
        Assert.Null(outcome.Record);
        Assert.Same(error, outcome.Error);
    }

    [Fact]
    public void AllCompletedOutcomesReconcileWithoutDoubleCountingPostParseFault()
    {
        var session = Guid.NewGuid();
        var counters = new NpcapParserDiagnostics(session);
        foreach (var kind in Enum.GetValues<NpcapParseOutcomeKind>())
            counters.Record(kind);
        counters.RecordPostParseException();
        var snapshot = counters.Snapshot();
        Assert.Equal(session, snapshot.SessionId);
        Assert.Equal(1L, snapshot.Parsed);
        Assert.Equal(1L, snapshot.MissingFrameData);
        Assert.Equal(1L, snapshot.ProcessorReturnedNoRecord);
        Assert.Equal(1L, snapshot.AcquisitionExceptions);
        Assert.Equal(1L, snapshot.ProcessorExceptions);
        Assert.Equal(1L, snapshot.PostParseExceptions);
        Assert.Equal(5m, snapshot.CompletedObservations);
    }

    [Fact]
    public void PreviousSnapshotDoesNotChangeWhenNewObservationsArrive()
    {
        var counters = new NpcapParserDiagnostics(Guid.NewGuid());
        var before = counters.Snapshot();
        counters.Record(NpcapParseOutcomeKind.ProcessorException);
        Assert.Equal(0m, before.CompletedObservations);
        Assert.Equal(1m, counters.Snapshot().CompletedObservations);
    }

    [Fact]
    public void LateCompletionOnPreviousOwnerCannotPolluteReplacementOwner()
    {
        var previous = new NpcapParserDiagnostics(Guid.NewGuid());
        var replacement = new NpcapParserDiagnostics(Guid.NewGuid());
        replacement.Record(NpcapParseOutcomeKind.Parsed);
        previous.Record(NpcapParseOutcomeKind.ProcessorException);
        Assert.NotEqual(previous.Snapshot().SessionId, replacement.Snapshot().SessionId);
        Assert.Equal(1L, previous.Snapshot().ProcessorExceptions);
        Assert.Equal(0L, replacement.Snapshot().ProcessorExceptions);
        Assert.Equal(1m, replacement.Snapshot().CompletedObservations);
    }

    [Fact]
    public void ConcurrentObservationsPreserveCoherentCounts()
    {
        var counters = new NpcapParserDiagnostics(Guid.NewGuid());
        Parallel.For(0, 1000, i =>
        {
            var kind = (NpcapParseOutcomeKind)(i % 5 + 1);
            counters.Record(kind);
            if (kind == NpcapParseOutcomeKind.Parsed)
                counters.RecordPostParseException();
        });
        var snapshot = counters.Snapshot();
        Assert.Equal(200L, snapshot.Parsed);
        Assert.Equal(200L, snapshot.MissingFrameData);
        Assert.Equal(200L, snapshot.ProcessorReturnedNoRecord);
        Assert.Equal(200L, snapshot.AcquisitionExceptions);
        Assert.Equal(200L, snapshot.ProcessorExceptions);
        Assert.Equal(200L, snapshot.PostParseExceptions);
        Assert.Equal(1000m, snapshot.CompletedObservations);
    }

    [Fact]
    public void InvalidOutcomeCannotEnterDiagnosticPopulation()
    {
        var counters = new NpcapParserDiagnostics(Guid.NewGuid());
        Assert.Throws<ArgumentOutOfRangeException>(() => counters.Record(default));
        Assert.Equal(0m, counters.Snapshot().CompletedObservations);
    }

    [Fact]
    public void IdleHeadlessServiceDoesNotManufactureNpcapParserSession()
    {
        using var service = new TrafficCaptureService(null,
            System.Windows.Threading.Dispatcher.CurrentDispatcher, headless: true);
        Assert.Null(service.GetStats().NpcapParserSession);
        service.ResetStats();
        Assert.Null(service.GetStats().NpcapParserSession);
    }
}
