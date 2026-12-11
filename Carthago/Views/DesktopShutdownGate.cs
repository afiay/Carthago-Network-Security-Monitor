// SPDX-License-Identifier: MIT
using System;
using System.Threading.Tasks;
using System.Windows.Threading;

namespace Carthago;

// One normal window-close admission, owned by its dispatcher. A failed or
// timed-out observation is not a release claim and never initiates a retry.
internal sealed class DesktopShutdownGate
{
    private enum Phase { Open, Pending, Confirmed, Unconfirmed, ExitAuthorized, Closed }
    private readonly Dispatcher _dispatcher;
    private Phase _phase;
    private bool _observing;

    internal DesktopShutdownGate(Dispatcher dispatcher) => _dispatcher = dispatcher;
    internal bool Started => _phase != Phase.Open;
    internal bool Pending => _phase == Phase.Pending;
    internal bool Unconfirmed => _phase == Phase.Unconfirmed;
    internal bool Closed => _phase == Phase.Closed;
    internal bool Confirmed => _phase == Phase.Confirmed;
    internal bool CanClose => _phase is Phase.Confirmed or Phase.ExitAuthorized;

    internal bool TryBegin()
    {
        _dispatcher.VerifyAccess();
        if (_phase != Phase.Open) return false;
        _phase = Phase.Pending;
        return true;
    }

    internal async Task<Exception?> ObserveAsync(Func<Task> initiate, TimeSpan budget)
    {
        _dispatcher.VerifyAccess();
        if (!Pending || _observing) throw new InvalidOperationException("Shutdown observation already admitted or unavailable.");
        _observing = true;
        try
        {
            // Initiation retains the existing caller thread. Only the asynchronous
            // completion wait is bounded here; the dispatcher must remain alive.
            var completion = initiate();
            // A timeout may leave the original task running. Observe a late fault
            // without retrying cleanup or promoting the gate to success.
            _ = completion.ContinueWith(t => { _ = t.Exception; },
                default, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            await completion.WaitAsync(budget);
            _dispatcher.VerifyAccess();
            if (Pending) _phase = Phase.Confirmed;
            return null;
        }
        catch (Exception ex)
        {
            _dispatcher.VerifyAccess();
            if (Pending) _phase = Phase.Unconfirmed;
            return ex;
        }
    }

    internal bool AuthorizeUnconfirmedExit()
    {
        _dispatcher.VerifyAccess();
        if (!Unconfirmed) return false;
        _phase = Phase.ExitAuthorized;
        return true;
    }

    internal void MarkClosed()
    {
        _dispatcher.VerifyAccess();
        _phase = Phase.Closed;
    }
}
