// SPDX-License-Identifier: MIT
using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

namespace Carthago.Services;

internal enum NpcapCallbackFailure { None, DrainTimeout, CounterExhausted, UnbalancedRelease, CleanupFailed, InvalidTerminationReport, CallbackAfterTermination }
internal enum NpcapSourceTermination { NotReported, Unverified, SyntheticConfirmed, Failed }
internal readonly record struct NpcapCallbackSnapshot(Guid SessionId, bool AdmissionClosed,
    long Admitted, long Released, NpcapSourceTermination SourceTermination, NpcapCallbackFailure Failure)
{
    internal bool Quiescent => AdmissionClosed && Admitted == Released;
    internal bool FinalizationEligible => Quiescent && Failure == NpcapCallbackFailure.None &&
        SourceTermination == NpcapSourceTermination.SyntheticConfirmed;
}

// One instance per event subscription, not per device. No packet data, second
// completion sequence, provenance clock, I/O, or externally supplied callback under this gate.
internal sealed class NpcapCallbackSession
{
    internal static readonly TimeSpan DrainBudget = TimeSpan.FromSeconds(5);
    private readonly object _gate = new();
    private readonly Guid _sessionId;
    private readonly Task? _syntheticProducer;
    private bool _closed;
    private bool _writerClaimed;
    private long _admitted, _released;
    private NpcapSourceTermination _termination;
    private NpcapCallbackFailure _failure;

    internal NpcapCallbackSession(Guid sessionId) : this(sessionId, null) { }
    private NpcapCallbackSession(Guid sessionId, Task? syntheticProducer)
    {
        if (sessionId == Guid.Empty) throw new ArgumentException("Session required.", nameof(sessionId));
        _sessionId = sessionId;
        _syntheticProducer = syntheticProducer;
    }
    internal static NpcapCallbackSession CreateSynthetic(Guid sessionId, Task producer)
        => new(sessionId, producer ?? throw new ArgumentNullException(nameof(producer)));

    // A synthetic callback gate can bind at most one diagnostics/writer owner.
    // This is object ownership, not a process-wide GUID registry.
    internal bool TryClaimSyntheticWriter(Guid sessionId)
    {
        lock (_gate)
        {
            if (_syntheticProducer is null || sessionId != _sessionId || _closed || _writerClaimed || _admitted != 0)
                return false;
            _writerClaimed = true;
            return true;
        }
    }

    private void Fail(NpcapCallbackFailure reason)
    {
        if (_failure == NpcapCallbackFailure.None) _failure = reason;
        _closed = true;
        Monitor.PulseAll(_gate);
    }

    internal bool TryEnterCurrent(NpcapCallbackSession? current)
        => ReferenceEquals(this, current) && TryEnter();

    private bool TryEnter()
    {
        lock (_gate)
        {
            if (_termination == NpcapSourceTermination.SyntheticConfirmed)
                Fail(NpcapCallbackFailure.CallbackAfterTermination);
            if (_closed) return false;
            if (_admitted == long.MaxValue) { Fail(NpcapCallbackFailure.CounterExhausted); return false; }
            _admitted++;
            return true;
        }
    }

    // Only the lexical finally of a successful admission may release it.
    internal void Release()
    {
        lock (_gate)
        {
            if (_released == _admitted) { Fail(NpcapCallbackFailure.UnbalancedRelease); return; }
            _released++;
            if (_released == _admitted) Monitor.PulseAll(_gate);
        }
    }

    internal void CloseAdmission()
    {
        lock (_gate) { _closed = true; Monitor.PulseAll(_gate); }
    }

    // Caller must not hold the lifecycle or diagnostics lock. The timeout is
    // a local callback-drain budget, not a bound on native stop or OS scheduling.
    internal bool WaitForDrain(TimeSpan budget)
    {
        if (budget < TimeSpan.Zero || budget > DrainBudget)
            throw new ArgumentOutOfRangeException(nameof(budget));
        lock (_gate)
        {
            if (!_closed) { Fail(NpcapCallbackFailure.InvalidTerminationReport); return false; }
            var start = Stopwatch.GetTimestamp();
            while (_released != _admitted && _failure == NpcapCallbackFailure.None)
            {
                var remaining = budget - Stopwatch.GetElapsedTime(start);
                if (remaining <= TimeSpan.Zero) { Fail(NpcapCallbackFailure.DrainTimeout); break; }
                Monitor.Wait(_gate, remaining);
            }
            return _released == _admitted && _failure == NpcapCallbackFailure.None;
        }
    }

    // Native call success alone is not proof of callback-source termination.
    internal void ReportNativeCleanup(bool success)
    {
        lock (_gate)
        {
            if (!success) { _termination = NpcapSourceTermination.Failed; Fail(NpcapCallbackFailure.CleanupFailed); return; }
            if (!_closed || _released != _admitted || _termination == NpcapSourceTermination.SyntheticConfirmed)
            { Fail(NpcapCallbackFailure.InvalidTerminationReport); return; }
            if (_failure == NpcapCallbackFailure.None) _termination = NpcapSourceTermination.Unverified;
        }
    }

    // Only a controlled synthetic producer whose worker has actually joined may
    // use this entry. No native service path can mint this proof.
    internal bool ConfirmSyntheticTermination()
    {
        lock (_gate)
        {
            if (_syntheticProducer is not { IsCompletedSuccessfully: true } || !_closed || _released != _admitted ||
                _failure != NpcapCallbackFailure.None ||
                _termination is NpcapSourceTermination.Failed or NpcapSourceTermination.Unverified)
            { Fail(NpcapCallbackFailure.InvalidTerminationReport); return false; }
            _termination = NpcapSourceTermination.SyntheticConfirmed;
            return true;
        }
    }

    internal NpcapCallbackSnapshot Snapshot()
    {
        lock (_gate) return new(_sessionId, _closed, _admitted, _released, _termination, _failure);
    }
}
