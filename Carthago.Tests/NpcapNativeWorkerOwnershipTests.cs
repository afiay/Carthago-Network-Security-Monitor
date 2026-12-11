// SPDX-License-Identifier: MIT
using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests;

// Managed witnesses for the exact release gate used by the production adapter.
// They do not open a native adapter or establish live capture qualification.
public sealed class NpcapNativeWorkerOwnershipTests
{
    private sealed class Fixture
    {
        internal readonly object Owner = new();
        internal readonly Guid Generation = Guid.NewGuid();
        internal readonly NpcapNativeWorkerOwnership Lease;
        internal Task? Current;
        internal int StopCalls, CloseCalls;
        internal bool Healthy = true;
        internal Fixture() => Lease = new(Owner, Generation);
        internal void Publish(Task task)
        {
            Lease.BeginStart(); Current = task; Lease.PublishWorker(task);
        }
        internal void Stop(TimeSpan budget) { StopCalls++; Current = null; }
        internal void Close() => CloseCalls++;
        internal NpcapNativeReleaseOutcome Release(TimeSpan? budget = null,
            Action<TimeSpan>? stop = null, Action? close = null,
            object? owner = null, Guid? generation = null)
            => Lease.StopAndClose(owner ?? Owner, generation ?? Generation,
                () => Current, stop ?? Stop, () => Healthy, close ?? Close,
                budget ?? TimeSpan.Zero);
    }

    [Fact]
    public void FreshPartialStartupClosesWithoutNativeStop()
    {
        var f = new Fixture();
        Assert.Equal(NpcapNativeReleaseOutcome.NotStartedClosed, f.Release());
        Assert.Equal(0, f.StopCalls); Assert.Equal(1, f.CloseCalls);
    }

    [Fact]
    public void MissingTaskAfterStartAttemptNeverCloses()
    {
        var f = new Fixture(); f.Lease.BeginStart(); f.Lease.PublishWorker(null);
        Assert.Equal(NpcapNativeReleaseOutcome.MissingWorker, f.Release());
        Assert.Equal(0, f.StopCalls); Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void PublicationPendingCannotAuthorizeRelease()
    {
        var f = new Fixture(); f.Lease.BeginStart();
        Assert.Equal(NpcapNativeReleaseOutcome.MissingWorker, f.Release());
        Assert.Throws<InvalidOperationException>(() => f.Lease.PublishWorker(Task.CompletedTask));
        Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void AlreadyCompletedWorkerStillUsesOwnedStopAndClose()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask);
        Assert.Equal(NpcapNativeReleaseOutcome.JoinedClosed, f.Release());
        Assert.Equal(1, f.StopCalls); Assert.Equal(1, f.CloseCalls);
    }

    [Fact]
    public void RetainedWorkerNotMutableLibraryFieldAuthorizesClose()
    {
        var f = new Fixture(); var worker = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Publish(worker.Task);
        Assert.Equal(NpcapNativeReleaseOutcome.JoinedClosed, f.Release(stop: budget =>
        {
            f.Stop(budget); Assert.False(worker.Task.IsCompleted);
            Assert.Equal(0, f.CloseCalls); worker.SetResult();
        }, close: () => { Assert.True(worker.Task.IsCompletedSuccessfully); f.Close(); }));
        Assert.Equal(1, f.CloseCalls);
    }

    [Fact]
    public void PrematureStopReturnWithHeldWorkerQuarantinesWithoutClose()
    {
        var f = new Fixture(); var worker = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Publish(worker.Task);
        try
        {
            Assert.Equal(NpcapNativeReleaseOutcome.JoinTimeout, f.Release());
            Assert.Null(f.Current); Assert.False(worker.Task.IsCompleted);
            Assert.Equal(1, f.StopCalls); Assert.Equal(0, f.CloseCalls);
        }
        finally { worker.TrySetResult(); }
        // Late termination does not silently promote or release a failed generation.
        Assert.Equal(NpcapNativeReleaseOutcome.JoinTimeout, f.Release());
        Assert.Equal(1, f.StopCalls); Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void CallbackDrainIsNotWorkerCompletion()
    {
        var f = new Fixture(); var worker = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Publish(worker.Task);
        var callbacks = new NpcapCallbackSession(f.Generation);
        Assert.True(callbacks.TryEnterCurrent(callbacks)); callbacks.Release(); callbacks.CloseAdmission();
        Assert.True(callbacks.WaitForDrain(TimeSpan.Zero));
        try { Assert.Equal(NpcapNativeReleaseOutcome.JoinTimeout, f.Release()); }
        finally { worker.TrySetResult(); }
        callbacks.ReportNativeCleanup(false);
        Assert.False(callbacks.Snapshot().FinalizationEligible); Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void StopNotificationWithoutTerminalTaskCannotAuthorizeClose()
    {
        var f = new Fixture(); var worker = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Publish(worker.Task); f.Healthy = true;
        try { Assert.Equal(NpcapNativeReleaseOutcome.JoinTimeout, f.Release()); }
        finally { worker.TrySetResult(); }
        Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void FaultedWorkerCannotAuthorizeRelease()
    {
        var f = new Fixture(); var worker = Task.FromException(new InvalidOperationException("synthetic worker fault"));
        f.Publish(worker);
        Assert.Equal(NpcapNativeReleaseOutcome.WorkerFaulted, f.Release());
        Assert.NotNull(worker.Exception); Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void CancelledWorkerCannotAuthorizeRelease()
    {
        var f = new Fixture(); f.Publish(Task.FromCanceled(new CancellationToken(true)));
        Assert.Equal(NpcapNativeReleaseOutcome.WorkerCancelled, f.Release());
        Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void SuccessfulTaskWithNativeErrorReportRemainsUnverified()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask); f.Healthy = false;
        Assert.Equal(NpcapNativeReleaseOutcome.NativeStatusUnverified, f.Release());
        Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void WrongOwnerOrGenerationCannotAuthorizeRelease()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask);
        Assert.Equal(NpcapNativeReleaseOutcome.IdentityMismatch, f.Release(owner: new object()));
        Assert.Equal(NpcapNativeReleaseOutcome.IdentityMismatch, f.Release(generation: Guid.NewGuid()));
        Assert.Equal(0, f.StopCalls); Assert.Equal(0, f.CloseCalls);
        Assert.Equal(NpcapNativeReleaseOutcome.JoinedClosed, f.Release());
    }

    [Fact]
    public void UnexpectedReplacementOfLibraryWorkerNeverStopsOrCloses()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask); f.Current = new TaskCompletionSource().Task;
        Assert.Equal(NpcapNativeReleaseOutcome.WorkerReferenceChanged, f.Release());
        Assert.Equal(0, f.StopCalls); Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void StopThatLeavesUnexpectedWorkerReferenceNeverCloses()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask);
        Assert.Equal(NpcapNativeReleaseOutcome.WorkerReferenceChanged, f.Release(stop: _ => f.StopCalls++));
        Assert.Equal(1, f.StopCalls); Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void NativeStopExceptionIsStickyAndPreventsClose()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask);
        Assert.Equal(NpcapNativeReleaseOutcome.StopFailed, f.Release(stop: _ => throw new InvalidOperationException()));
        Assert.Equal(NpcapNativeReleaseOutcome.StopFailed, f.Release());
        Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void CloseFailureIsStickyAndDoesNotRetry()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask);
        Assert.Equal(NpcapNativeReleaseOutcome.CloseFailed, f.Release(close: () => { f.Close(); throw new InvalidOperationException(); }));
        Assert.Equal(NpcapNativeReleaseOutcome.CloseFailed, f.Release());
        Assert.Equal(1, f.StopCalls); Assert.Equal(1, f.CloseCalls);
    }

    [Fact]
    public void DuplicateSuccessfulReleaseNeverRepeatsNativeCalls()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask);
        Assert.Equal(NpcapNativeReleaseOutcome.JoinedClosed, f.Release());
        Assert.Equal(NpcapNativeReleaseOutcome.JoinedClosed, f.Release());
        Assert.Equal(1, f.StopCalls); Assert.Equal(1, f.CloseCalls);
    }

    [Fact]
    public void WorkerContextRejectsSelfJoinAndClearsAfterReturn()
    {
        var f = new Fixture(); f.Publish(new TaskCompletionSource().Task);
        NpcapNativeWorkerOwnership.RunWorker(() =>
        {
            Assert.Throws<InvalidOperationException>(NpcapNativeWorkerOwnership.RejectWorkerTransition);
            Assert.Equal(NpcapNativeReleaseOutcome.SelfJoin, f.Release());
        });
        NpcapNativeWorkerOwnership.RejectWorkerTransition();
        Assert.Equal(0, f.StopCalls); Assert.Equal(0, f.CloseCalls);
    }

    [Fact]
    public void WorkerContextRejectsServiceDisposeBeforeTransitionLockOrPublication()
    {
        using var service = new TrafficCaptureService(null, Dispatcher.CurrentDispatcher, headless: true);
        NpcapNativeWorkerOwnership.RunWorker(() =>
        {
            Assert.Throws<InvalidOperationException>(service.Dispose);
            Assert.Throws<InvalidOperationException>(() => service.SetDefaultFilter("tcp"));
        });
        service.SetDefaultFilter("tcp");
    }

    [Fact]
    public async Task ConcurrentIdleDisposalCompletesThroughSharedTransition()
    {
        using var service = new TrafficCaptureService(null, Dispatcher.CurrentDispatcher, headless: true);
        await Task.WhenAll(Task.Run(service.Dispose), Task.Run(service.Dispose)).WaitAsync(TimeSpan.FromSeconds(15));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await service.StopHeadlessAsync(deadline.Token);
        Assert.Throws<ObjectDisposedException>(() => service.StartHeadlessNpcap(null!));
    }

    [Fact]
    public void JoinedNativeCleanupDoesNotMintSyntheticEvidenceAuthority()
    {
        var f = new Fixture(); f.Publish(Task.CompletedTask);
        var callbacks = new NpcapCallbackSession(f.Generation); callbacks.CloseAdmission();
        Assert.True(callbacks.WaitForDrain(TimeSpan.Zero));
        Assert.True(NpcapNativeWorkerOwnership.Released(f.Release()));
        callbacks.ReportNativeCleanup(true);
        Assert.Equal(NpcapSourceTermination.Unverified, callbacks.Snapshot().SourceTermination);
        Assert.False(callbacks.Snapshot().FinalizationEligible);
    }
}
