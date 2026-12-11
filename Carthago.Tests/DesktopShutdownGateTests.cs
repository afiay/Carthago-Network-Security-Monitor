// SPDX-License-Identifier: MIT
using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using Xunit;

namespace Carthago.Tests;

public sealed class DesktopShutdownGateTests
{
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(10);
    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Run the production gate on a real STA dispatcher. No Window, App, network,
    // service startup, native device, or persisted preferences are involved.
    private static Task OnDispatcher(Func<Dispatcher, Task> test)
    {
        var done = Signal();
        var thread = new Thread(() =>
        {
            try
            {
                var dispatcher = Dispatcher.CurrentDispatcher;
                Exception? failure = null;
                dispatcher.BeginInvoke(new Action(async () =>
                {
                    try { await test(dispatcher); }
                    catch (Exception ex) { failure = ex; }
                    finally { dispatcher.BeginInvokeShutdown(DispatcherPriority.Background); }
                }));
                Dispatcher.Run();
                if (failure is null) done.TrySetResult();
                else done.TrySetException(failure);
            }
            catch (Exception ex) { done.TrySetException(ex); }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return done.Task.WaitAsync(Budget + Budget);
    }

    [Fact]
    public Task DispatcherRunsWhileCompletionIsPending() => OnDispatcher(async dispatcher =>
    {
        var gate = new DesktopShutdownGate(dispatcher);
        var held = Signal();
        Assert.True(gate.TryBegin());
        var observation = gate.ObserveAsync(() => held.Task, Budget);
        try
        {
            Assert.False(observation.IsCompleted);
            Assert.False(gate.CanClose);
            await dispatcher.InvokeAsync(() => Assert.True(gate.Pending));
        }
        finally { held.TrySetResult(); }
        Assert.Null(await observation);
        Assert.True(gate.Confirmed);
        Assert.True(gate.CanClose);
    });

    [Fact]
    public Task RepeatedCloseDoesNotAdmitSecondCleanup() => OnDispatcher(async dispatcher =>
    {
        var gate = new DesktopShutdownGate(dispatcher);
        var held = Signal();
        int calls = 0;
        Assert.True(gate.TryBegin());
        var observation = gate.ObserveAsync(() => { calls++; return held.Task; }, Budget);
        try
        {
            Assert.False(gate.TryBegin());
            await Assert.ThrowsAsync<InvalidOperationException>(() => gate.ObserveAsync(() => { calls++; return Task.CompletedTask; }, Budget));
            Assert.Equal(1, calls);
            Assert.False(gate.CanClose);
        }
        finally { held.TrySetResult(); }
        Assert.Null(await observation);
        Assert.False(gate.TryBegin());
        Assert.Equal(1, calls);
    });

    [Fact]
    public Task FaultRequiresExplicitUnconfirmedExit() => OnDispatcher(async dispatcher =>
    {
        var gate = new DesktopShutdownGate(dispatcher);
        Assert.True(gate.TryBegin());
        Assert.False(gate.AuthorizeUnconfirmedExit());
        Assert.IsType<InvalidOperationException>(await gate.ObserveAsync(() => Task.FromException(new InvalidOperationException("fixture")), Budget));
        Assert.True(gate.Unconfirmed);
        Assert.False(gate.CanClose);
        Assert.True(gate.AuthorizeUnconfirmedExit());
        Assert.True(gate.CanClose);
        Assert.False(gate.Confirmed);
        Assert.False(gate.TryBegin());
    });

    [Fact]
    public Task TimeoutDoesNotCancelOrPromoteLateCompletion() => OnDispatcher(async dispatcher =>
    {
        var gate = new DesktopShutdownGate(dispatcher);
        var held = Signal();
        Assert.True(gate.TryBegin());
        Assert.IsType<TimeoutException>(await gate.ObserveAsync(() => held.Task, TimeSpan.Zero));
        Assert.False(held.Task.IsCompleted);
        held.TrySetResult();
        await dispatcher.InvokeAsync(() => Assert.True(gate.Unconfirmed));
        Assert.False(gate.CanClose);
        Assert.False(gate.TryBegin());
    });

    [Fact]
    public Task ForcedCloseCannotBePromotedByLateCompletion() => OnDispatcher(async dispatcher =>
    {
        var gate = new DesktopShutdownGate(dispatcher);
        var held = Signal();
        Assert.True(gate.TryBegin());
        var observation = gate.ObserveAsync(() => held.Task, Budget);
        gate.MarkClosed();
        held.TrySetResult();
        Assert.Null(await observation);
        Assert.True(gate.Closed);
        Assert.False(gate.Confirmed);
        Assert.False(gate.CanClose);
    });

    [Fact]
    public Task SynchronousInitiationFailureIsUnconfirmed() => OnDispatcher(async dispatcher =>
    {
        var gate = new DesktopShutdownGate(dispatcher);
        Assert.True(gate.TryBegin());
        Assert.IsType<InvalidOperationException>(await gate.ObserveAsync(() => throw new InvalidOperationException("fixture"), Budget));
        Assert.True(gate.Unconfirmed);
        Assert.False(gate.CanClose);
        Assert.False(gate.TryBegin());
    });
}
