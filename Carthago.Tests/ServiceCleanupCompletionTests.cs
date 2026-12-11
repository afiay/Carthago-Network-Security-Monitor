// SPDX-License-Identifier: MIT
using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests;

public sealed class ServiceCleanupCompletionTests
{
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(15);
    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    [Fact]
    public async Task IdleHeadlessServiceCompletesActualManagedCleanup()
    {
        var service = new TrafficCaptureService(null, Dispatcher.CurrentDispatcher, headless: true);
        try
        {
            Assert.False(service.CleanupCompletion.IsCompleted);
            await service.StopHeadlessAsync(CancellationToken.None).WaitAsync(Budget);
            Assert.True(service.CleanupCompletion.IsCompletedSuccessfully);
        }
        finally { service.Dispose(); }
    }

    [Fact]
    public async Task ConcurrentDisposeSharesOneCompletion()
    {
        var service = new TrafficCaptureService(null, Dispatcher.CurrentDispatcher, headless: true);
        var original = service.CleanupCompletion;
        try
        {
            await Task.WhenAll(Task.Run(service.Dispose), Task.Run(service.Dispose)).WaitAsync(Budget);
            await original.WaitAsync(Budget);
            service.Dispose();
            Assert.Same(original, service.CleanupCompletion);
            Assert.True(original.IsCompletedSuccessfully);
        }
        finally { service.Dispose(); }
    }

    [Fact]
    public async Task HeldUserBlocksActualCleanupRoutine()
    {
        var user = Signal();
        int calls = 0;
        var cleanup = TrafficCaptureService.CompleteManagedCleanupAsync(new[] { user.Task },
            () => Task.CompletedTask, () => Interlocked.Increment(ref calls));
        try { Assert.False(cleanup.IsCompleted); Assert.Equal(0, calls); }
        finally { user.TrySetResult(); }
        await cleanup.WaitAsync(Budget);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task CancelledObserverDoesNotCancelCleanupRoutine()
    {
        var user = Signal();
        int calls = 0;
        var cleanup = TrafficCaptureService.CompleteManagedCleanupAsync(new[] { user.Task },
            () => Task.CompletedTask, () => Interlocked.Increment(ref calls));
        try
        {
            using var observer = new CancellationTokenSource();
            var wait = cleanup.WaitAsync(observer.Token);
            observer.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wait.WaitAsync(Budget));
            Assert.False(cleanup.IsCompleted);
            Assert.Equal(0, calls);
        }
        finally { user.TrySetResult(); }
        await cleanup.WaitAsync(Budget);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task CleanupFaultIsObservableAndIndependentDisposalsContinue()
    {
        int calls = 0;
        var cleanup = TrafficCaptureService.CompleteManagedCleanupAsync(Array.Empty<Task>(),
            () => Task.CompletedTask, () => throw new InvalidOperationException("fixture"),
            () => Interlocked.Increment(ref calls));
        var error = await Assert.ThrowsAsync<AggregateException>(() => cleanup.WaitAsync(Budget));
        Assert.IsType<InvalidOperationException>(Assert.Single(error.InnerExceptions));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task TimerCallbackCompletionPrecedesSharedDisposal()
    {
        var entered = Signal();
        using var release = new ManualResetEventSlim(false);
        var callbackReleased = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var timer = new Timer(_ => { entered.TrySetResult(); callbackReleased.TrySetResult(release.Wait(Budget)); }, null,
            Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        int calls = 0;
        Task? cleanup = null;
        try
        {
            timer.Change(TimeSpan.Zero, Timeout.InfiniteTimeSpan);
            await entered.Task.WaitAsync(Budget);
            cleanup = TrafficCaptureService.CompleteManagedCleanupAsync(new[] { timer.DisposeAsync().AsTask() },
                () => Task.CompletedTask, () => Interlocked.Increment(ref calls));
            Assert.False(cleanup.IsCompleted);
            Assert.Equal(0, calls);
        }
        finally { release.Set(); }
        await cleanup!.WaitAsync(Budget);
        Assert.True(await callbackReleased.Task.WaitAsync(Budget));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task FailedUserRetainsSharedResources()
    {
        int calls = 0;
        var cleanup = TrafficCaptureService.CompleteManagedCleanupAsync(new[] { Task.FromException(new InvalidOperationException("fixture")) },
            () => Task.CompletedTask, () => Interlocked.Increment(ref calls));
        await Assert.ThrowsAsync<InvalidOperationException>(() => cleanup.WaitAsync(Budget));
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task LateProviderRemainsTrackedAfterCallerCancellation()
    {
        var health = new EnrichmentProviderHealth();
        var started = Signal();
        var provider = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var observer = new CancellationTokenSource();
        var lookup = health.LookupAsync<string>("local-fixture", _ => { started.TrySetResult(); return provider.Task; }, Budget, observer.Token);
        Task? cleanup = null;
        int calls = 0;
        try
        {
            await started.Task.WaitAsync(Budget);
            observer.Cancel();
            var result = await lookup.WaitAsync(Budget);
            Assert.Equal(EnrichmentLookupStatus.Cancelled, result.Status);
            cleanup = TrafficCaptureService.CompleteManagedCleanupAsync(Array.Empty<Task>(),
                health.WaitForPendingAsync, () => Interlocked.Increment(ref calls));
            Assert.False(cleanup.IsCompleted);
            Assert.Equal(0, calls);
        }
        finally { provider.TrySetResult("fixture"); }
        await cleanup!.WaitAsync(Budget);
        Assert.Equal(1, calls);
    }
}
