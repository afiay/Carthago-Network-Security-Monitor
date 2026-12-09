// SPDX-License-Identifier: MIT
using System;
using System.Threading;
using System.Reflection;
using System.Threading.Tasks;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests;

public sealed class NpcapCallbackSessionTests
{
    private static readonly Guid Session = new("7e375957-b5bd-4878-a19e-d726e6a970a9");
    private static readonly TimeSpan TestBudget = TimeSpan.FromSeconds(15);
    private sealed class FixedClock : TimeProvider
    {
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => 0;
    }
    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    private static bool Enter(NpcapCallbackSession gate) => gate.TryEnterCurrent(gate);

    [Fact]
    public void EmptyIdentityRejected() => Assert.Throws<ArgumentException>(() => new NpcapCallbackSession(Guid.Empty));

    [Fact]
    public void ActiveEmptyIsNotQuiescent()
    {
        var gate = new NpcapCallbackSession(Session);
        var s = gate.Snapshot();
        Assert.Equal(Session, s.SessionId); Assert.False(s.AdmissionClosed);
        Assert.False(s.Quiescent); Assert.False(s.FinalizationEligible);
    }

    [Fact]
    public void ClosureIsIdempotentAndRejectsLateAdmission()
    {
        var gate = new NpcapCallbackSession(Session);
        gate.CloseAdmission(); gate.CloseAdmission();
        Assert.False(Enter(gate)); Assert.True(gate.WaitForDrain(TimeSpan.Zero));
        Assert.Equal(0L, gate.Snapshot().Admitted); Assert.True(gate.Snapshot().Quiescent);
    }

    [Fact]
    public void PriorSubscriptionCannotEnterReplacementEvenWithSameSessionIdentity()
    {
        var prior = new NpcapCallbackSession(Session); var next = new NpcapCallbackSession(Session);
        Assert.False(prior.TryEnterCurrent(next)); Assert.False(prior.TryEnterCurrent(null));
        Assert.True(Enter(next)); next.Release();
        Assert.Equal(0L, prior.Snapshot().Admitted); Assert.Equal(1L, next.Snapshot().Admitted);
    }

    [Fact]
    public void InFlightCountsRemainDistinctAfterClosure()
    {
        var gate = new NpcapCallbackSession(Session);
        Assert.True(Enter(gate)); Assert.True(Enter(gate)); gate.CloseAdmission();
        gate.Release(); var s = gate.Snapshot(); Assert.Equal(2L,s.Admitted); Assert.Equal(1L,s.Released);
        Assert.False(s.Quiescent); Assert.False(Enter(gate)); gate.Release();
        Assert.True(gate.WaitForDrain(TimeSpan.Zero)); Assert.True(gate.Snapshot().Quiescent);
    }

    [Fact]
    public void ExceptionPathReleasesInFinally()
    {
        var gate = new NpcapCallbackSession(Session);
        Assert.Throws<InvalidOperationException>((Action)(() =>
        {
            Assert.True(Enter(gate));
            try { throw new InvalidOperationException("synthetic callback"); }
            finally { gate.Release(); }
        }));
        gate.CloseAdmission(); Assert.True(gate.WaitForDrain(TimeSpan.Zero));
        Assert.Equal(1L,gate.Snapshot().Released);
    }

    [Fact]
    public void DrainTimeoutIsStickyEvenAfterLateRelease()
    {
        var gate = new NpcapCallbackSession(Session); Assert.True(Enter(gate));
        gate.CloseAdmission(); Assert.False(gate.WaitForDrain(TimeSpan.Zero));
        Assert.Equal(NpcapCallbackFailure.DrainTimeout,gate.Snapshot().Failure);
        gate.Release(); gate.ReportNativeCleanup(false);
        Assert.True(gate.Snapshot().Quiescent); Assert.False(gate.WaitForDrain(TimeSpan.Zero));
        Assert.False(gate.Snapshot().FinalizationEligible);
        Assert.Equal(NpcapCallbackFailure.DrainTimeout,gate.Snapshot().Failure);
    }

    [Fact]
    public void DrainBeforeClosureFailsClosed()
    {
        var gate = new NpcapCallbackSession(Session);
        Assert.False(gate.WaitForDrain(TimeSpan.Zero)); Assert.False(Enter(gate));
        Assert.Equal(NpcapCallbackFailure.InvalidTerminationReport,gate.Snapshot().Failure);
    }

    [Fact]
    public void DrainBudgetRejectsUnboundedAndNegativeWaits()
    {
        var gate = new NpcapCallbackSession(Session);
        Assert.Throws<ArgumentOutOfRangeException>(() => gate.WaitForDrain(Timeout.InfiniteTimeSpan));
        Assert.Throws<ArgumentOutOfRangeException>(() => gate.WaitForDrain(NpcapCallbackSession.DrainBudget + TimeSpan.FromTicks(1)));
        Assert.False(gate.Snapshot().AdmissionClosed);
    }

    [Fact]
    public void UnbalancedReleaseInvalidatesWithoutNegativeCount()
    {
        var gate = new NpcapCallbackSession(Session); gate.Release();
        Assert.Equal(NpcapCallbackFailure.UnbalancedRelease,gate.Snapshot().Failure);
        Assert.Equal(0L,gate.Snapshot().Released); Assert.False(Enter(gate));
    }

    [Fact]
    public void SuccessfulNativeCleanupDoesNotEstablishTermination()
    {
        var gate = new NpcapCallbackSession(Session); gate.CloseAdmission();
        Assert.True(gate.WaitForDrain(TimeSpan.Zero)); gate.ReportNativeCleanup(true);
        Assert.Equal(NpcapSourceTermination.Unverified,gate.Snapshot().SourceTermination);
        Assert.False(gate.Snapshot().FinalizationEligible);
    }

    [Fact]
    public void CleanupFailureCannotBeClearedBySuccessfulReport()
    {
        var gate = new NpcapCallbackSession(Session); gate.CloseAdmission();
        gate.ReportNativeCleanup(false); gate.ReportNativeCleanup(true);
        Assert.Equal(NpcapSourceTermination.Failed,gate.Snapshot().SourceTermination);
        Assert.Equal(NpcapCallbackFailure.CleanupFailed,gate.Snapshot().Failure);
    }

    [Fact]
    public void PrematureNativeCleanupReportFailsClosed()
    {
        var gate = new NpcapCallbackSession(Session); Assert.True(Enter(gate)); gate.CloseAdmission();
        gate.ReportNativeCleanup(true); gate.Release();
        Assert.Equal(NpcapCallbackFailure.InvalidTerminationReport,gate.Snapshot().Failure);
        Assert.False(gate.Snapshot().FinalizationEligible);
    }

    [Fact]
    public void ProductionGateCannotMintSyntheticTermination()
    {
        var gate = new NpcapCallbackSession(Session); gate.CloseAdmission();
        Assert.False(gate.ConfirmSyntheticTermination()); Assert.False(gate.Snapshot().FinalizationEligible);
    }

    [Fact]
    public void QuiescenceWithoutProducerCompletionIsInsufficient()
    {
        var producer = Signal(); var gate = NpcapCallbackSession.CreateSynthetic(Session,producer.Task);
        gate.CloseAdmission(); Assert.True(gate.WaitForDrain(TimeSpan.Zero));
        Assert.False(gate.ConfirmSyntheticTermination()); producer.SetResult();
        Assert.False(gate.ConfirmSyntheticTermination()); Assert.False(gate.Snapshot().FinalizationEligible);
    }

    [Fact]
    public void FaultedSyntheticProducerCannotAuthorizeFinalization()
    {
        var producer = Task.FromException(new InvalidOperationException("synthetic producer"));
        var gate = NpcapCallbackSession.CreateSynthetic(Session,producer); gate.CloseAdmission();
        Assert.False(gate.ConfirmSyntheticTermination()); Assert.False(gate.Snapshot().FinalizationEligible);
        Assert.NotNull(producer.Exception); // observe the intentional fault
    }

    [Fact]
    public async Task JoinedSyntheticProducerAndCanonicalOwnerEstablishEligibilityOnly()
    {
        var diagnostics = NpcapParserDiagnostics.CreateSyntheticProvenance(Session,new FixedClock(),
            new ParserSyntheticProvenanceOptions(new string('A',64),16,4));
        NpcapCallbackSession? gate = null;
        var entered = Signal(); var release = Signal(); var ready = Signal();
        var producer = Task.Run(async () =>
        {
            await ready.Task.WaitAsync(TestBudget);
            var current = gate!;
            if (!Enter(current)) throw new InvalidOperationException("admission");
            try
            {
                diagnostics.Record(NpcapParseOutcomeKind.MissingFrameData);
                entered.TrySetResult();
                await release.Task.WaitAsync(TestBudget);
            }
            finally { current.Release(); }
        });
        gate = NpcapCallbackSession.CreateSynthetic(Session,producer);
        ready.TrySetResult();
        try
        {
            await entered.Task.WaitAsync(TestBudget);
            gate.CloseAdmission(); Assert.False(gate.Snapshot().Quiescent);
            var drain = Task.Run(() => gate.WaitForDrain(NpcapCallbackSession.DrainBudget));
            release.TrySetResult(); await producer.WaitAsync(TestBudget);
            Assert.True(await drain.WaitAsync(TestBudget)); Assert.True(gate.ConfirmSyntheticTermination());
            Assert.True(gate.ConfirmSyntheticTermination()); Assert.True(gate.Snapshot().FinalizationEligible);
            var p = Assert.IsType<ParserProvenanceSnapshot>(diagnostics.ReadSyntheticProvenance());
            Assert.Equal(1L,p.LastSequence); Assert.Equal(ParserProvenanceState.Recording,p.State);
            Assert.Null(p.Finalization); // eligibility is not finalization or persistence
        }
        finally { release.TrySetResult(); await producer.WaitAsync(TestBudget); }
    }

    [Fact]
    public void LateArrivalAfterSyntheticProofRevokesEligibility()
    {
        var gate = NpcapCallbackSession.CreateSynthetic(Session,Task.CompletedTask);
        gate.CloseAdmission(); Assert.True(gate.ConfirmSyntheticTermination());
        Assert.False(Enter(gate)); Assert.Equal(NpcapCallbackFailure.CallbackAfterTermination,gate.Snapshot().Failure);
        Assert.False(gate.Snapshot().FinalizationEligible);
    }

    [Fact]
    public async Task ConcurrentAdmissionAndClosureReconcileExactly()
    {
        var gate = new NpcapCallbackSession(Session); var start = Signal(); var allEntered = Signal();
        var release = Signal(); long admitted = 0;
        var workers = new Task[8];
        for (int i=0;i<workers.Length;i++) workers[i] = Task.Run(async () =>
        {
            await start.Task.WaitAsync(TestBudget);
            if (!Enter(gate)) throw new InvalidOperationException("initial admission");
            try
            {
                if (Interlocked.Increment(ref admitted) == workers.Length) allEntered.TrySetResult();
                await release.Task.WaitAsync(TestBudget);
            }
            finally { gate.Release(); }
            for (int j=0;j<100;j++)
                if (Enter(gate)) { try { Interlocked.Increment(ref admitted); } finally { gate.Release(); } }
        });
        try
        {
            start.SetResult(); await allEntered.Task.WaitAsync(TestBudget);
            gate.CloseAdmission(); Assert.Equal(8L,gate.Snapshot().Admitted);
            Assert.False(gate.Snapshot().Quiescent);
        }
        finally { release.TrySetResult(); await Task.WhenAll(workers).WaitAsync(TestBudget); }
        Assert.True(gate.WaitForDrain(TimeSpan.Zero)); var s = gate.Snapshot();
        Assert.Equal(8L,admitted); Assert.Equal(admitted,s.Admitted); Assert.Equal(admitted,s.Released); Assert.False(Enter(gate));
    }

    [Fact]
    public void CounterExhaustionFailsWithoutWrap()
    {
        var gate = new NpcapCallbackSession(Session);
        // Test-only seeding of an otherwise unreachable arithmetic boundary.
        typeof(NpcapCallbackSession).GetField("_admitted",BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(gate,long.MaxValue);
        typeof(NpcapCallbackSession).GetField("_released",BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(gate,long.MaxValue);
        Assert.False(Enter(gate)); var s = gate.Snapshot();
        Assert.Equal(long.MaxValue,s.Admitted); Assert.Equal(long.MaxValue,s.Released);
        Assert.Equal(NpcapCallbackFailure.CounterExhausted,s.Failure); Assert.False(s.FinalizationEligible);
    }

    [Fact]
    public void CancelledSyntheticProducerCannotAuthorizeFinalization()
    {
        var producer = Task.FromCanceled(new CancellationToken(true));
        var gate = NpcapCallbackSession.CreateSynthetic(Session,producer); gate.CloseAdmission();
        Assert.False(gate.ConfirmSyntheticTermination()); Assert.False(gate.Snapshot().FinalizationEligible);
    }

    [Fact]
    public async Task ConcurrentDrainWaitersShareOneClosedBoundary()
    {
        var gate = new NpcapCallbackSession(Session); Assert.True(Enter(gate)); gate.CloseAdmission();
        var first = Signal(); var second = Signal();
        var a = Task.Run(() => { first.TrySetResult(); return gate.WaitForDrain(NpcapCallbackSession.DrainBudget); });
        var b = Task.Run(() => { second.TrySetResult(); return gate.WaitForDrain(NpcapCallbackSession.DrainBudget); });
        try { await Task.WhenAll(first.Task,second.Task).WaitAsync(TestBudget); }
        finally { gate.Release(); }
        var results = await Task.WhenAll(a,b).WaitAsync(TestBudget);
        Assert.All(results,value => Assert.True(value)); Assert.True(gate.Snapshot().Quiescent);
    }

}
