// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Carthago.Contracts;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests;

public sealed class ActiveNpcapCoordinationTests
{
    private static string Name() => @"Global\Carthago.Test.Capture." + Guid.NewGuid().ToString("N");

    [Fact]
    public async Task ContentionPreventsOpenAndCleanupOfUnownedDevice()
    {
        string name = Name();
        using var owner = WindowsCaptureReservation.AcquireNamed(name);
        int operations = 0, cleanups = 0;
        await Assert.ThrowsAsync<CaptureReservationUnavailableException>(() => ReservedNpcapOperation.RunAsync(
            () => { operations++; return Task.CompletedTask; }, () => cleanups++, default,
            () => WindowsCaptureReservation.AcquireNamed(name)));
        Assert.Equal(0, operations);
        Assert.Equal(0, cleanups);
    }

    [Fact]
    public async Task ReservationHeldAcrossOperationAndCleanupThenReleased()
    {
        string name = Name();
        var sequence = new List<string>();
        await ReservedNpcapOperation.RunAsync(async () =>
        {
            sequence.Add("open");
            await Task.Yield();
            Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name));
        }, () =>
        {
            sequence.Add("close");
            Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name));
        }, default, () => WindowsCaptureReservation.AcquireNamed(name));
        Assert.Equal(new[] { "open", "close" }, sequence);
        using var next = WindowsCaptureReservation.AcquireNamed(name);
    }

    [Fact]
    public async Task CancellationAwaitsCleanupBeforeRelease()
    {
        string name = Name();
        using var cancel = new CancellationTokenSource();
        bool cleaned = false;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ReservedNpcapOperation.RunAsync(() =>
        {
            cancel.Cancel();
            cancel.Token.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }, () => { cleaned = true; Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name)); },
            cancel.Token, () => WindowsCaptureReservation.AcquireNamed(name)));
        Assert.True(cleaned);
        using var next = WindowsCaptureReservation.AcquireNamed(name);
    }

    [Fact]
    public async Task PartialOpenFailureStillCleansUpAndReleases()
    {
        string name = Name();
        bool cleaned = false;
        await Assert.ThrowsAsync<InvalidOperationException>(() => ReservedNpcapOperation.RunAsync(
            () => throw new InvalidOperationException("Injected open failure"),
            () => cleaned = true, default, () => WindowsCaptureReservation.AcquireNamed(name)));
        Assert.True(cleaned);
        using var next = WindowsCaptureReservation.AcquireNamed(name);
    }

    [Theory]
    [InlineData("stop")]
    [InlineData("join")]
    [InlineData("close")]
    public async Task UnverifiedNativeReleaseQuarantinesReservation(string failure)
    {
        string name = Name();
        var callbacks = new NpcapCallbackSession(Guid.NewGuid());
        var outcome = failure switch
        {
            "stop" => NpcapNativeReleaseOutcome.StopFailed,
            "join" => NpcapNativeReleaseOutcome.JoinTimeout,
            _ => NpcapNativeReleaseOutcome.CloseFailed
        };
        int releases = 0;
        await Assert.ThrowsAsync<InvalidOperationException>(() => ReservedNpcapOperation.RunAsync(
            () => Task.CompletedTask, () => ReservedNpcapOperation.Cleanup(callbacks, () =>
            {
                releases++;
                Assert.True(callbacks.Snapshot().Quiescent);
                Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name));
                return outcome;
            }), default, () => WindowsCaptureReservation.AcquireNamed(name)));
        Assert.Equal(1, releases);
        Assert.Equal(NpcapSourceTermination.Failed, callbacks.Snapshot().SourceTermination);
        Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name));
    }

    [Fact]
    public async Task SharedDrainFailureNeverInvokesNativeRelease()
    {
        string name = Name();
        var callbacks = new NpcapCallbackSession(Guid.NewGuid());
        Assert.True(callbacks.TryEnterCurrent(callbacks));
        int releases = 0;
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => ReservedNpcapOperation.RunAsync(
                () => Task.CompletedTask, () => ReservedNpcapOperation.Cleanup(callbacks, () =>
                {
                    releases++;
                    return NpcapNativeReleaseOutcome.JoinedClosed;
                }, TimeSpan.Zero), default, () => WindowsCaptureReservation.AcquireNamed(name)));
            Assert.Equal(0, releases);
            Assert.Equal(NpcapCallbackFailure.DrainTimeout, callbacks.Snapshot().Failure);
            Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name));
        }
        finally { callbacks.Release(); }
        Assert.False(callbacks.TryEnterCurrent(callbacks));
    }

    [Fact]
    public async Task SharedVerifiedReleaseClosesAdmissionAndReleasesReservation()
    {
        string name = Name();
        var callbacks = new NpcapCallbackSession(Guid.NewGuid());
        Assert.True(callbacks.TryEnterCurrent(callbacks));
        callbacks.Release();
        await ReservedNpcapOperation.RunAsync(() => Task.CompletedTask,
            () => ReservedNpcapOperation.Cleanup(callbacks, () =>
            {
                Assert.True(callbacks.Snapshot().Quiescent);
                Assert.False(callbacks.TryEnterCurrent(callbacks));
                Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name));
                return NpcapNativeReleaseOutcome.JoinedClosed;
            }), default, () => WindowsCaptureReservation.AcquireNamed(name));
        Assert.Equal(NpcapSourceTermination.Unverified, callbacks.Snapshot().SourceTermination);
        Assert.False(callbacks.Snapshot().FinalizationEligible);
        using var next = WindowsCaptureReservation.AcquireNamed(name);
    }

    [Fact]
    public async Task SharedReleaseExceptionQuarantinesReservation()
    {
        string name = Name();
        var callbacks = new NpcapCallbackSession(Guid.NewGuid());
        await Assert.ThrowsAsync<InvalidOperationException>(() => ReservedNpcapOperation.RunAsync(
            () => Task.CompletedTask, () => ReservedNpcapOperation.Cleanup(callbacks,
                () => throw new InvalidOperationException("Injected release exception")), default,
            () => WindowsCaptureReservation.AcquireNamed(name)));
        Assert.Equal(NpcapSourceTermination.Failed, callbacks.Snapshot().SourceTermination);
        Assert.Throws<InvalidOperationException>(() => WindowsCaptureReservation.AcquireNamed(name));
    }

    [Fact]
    public async Task SharedPreStartFailureReleasesOnlyAfterSafeCleanup()
    {
        string name = Name();
        var callbacks = new NpcapCallbackSession(Guid.NewGuid());
        await Assert.ThrowsAsync<InvalidOperationException>(() => ReservedNpcapOperation.RunAsync(
            () => throw new InvalidOperationException("Injected pre-start failure"),
            () => ReservedNpcapOperation.Cleanup(callbacks, () => NpcapNativeReleaseOutcome.NotStartedClosed),
            default, () => WindowsCaptureReservation.AcquireNamed(name)));
        Assert.True(callbacks.Snapshot().Quiescent);
        Assert.False(callbacks.Snapshot().FinalizationEligible);
        using var next = WindowsCaptureReservation.AcquireNamed(name);
    }

    [Fact]
    public async Task PreCancelledOperationDoesNotAcquire()
    {
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        int acquired = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ReservedNpcapOperation.RunAsync(
            () => Task.CompletedTask, () => { }, cancel.Token,
            () => { acquired++; throw new InvalidOperationException("Unexpected acquisition"); }));
        Assert.Equal(0, acquired);
    }
}
