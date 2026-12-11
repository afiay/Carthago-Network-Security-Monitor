// SPDX-License-Identifier: MIT
using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using SharpPcap;
using SharpPcap.LibPcap;

namespace Carthago.Services;

internal enum NpcapNativeReleaseOutcome
{
    NotStartedClosed, JoinedClosed, IdentityMismatch, MissingWorker,
    WorkerReferenceChanged, SelfJoin, StopFailed, JoinTimeout,
    WorkerFaulted, WorkerCancelled, NativeStatusUnverified, CloseFailed, DrainFailed
}

// One lease per fresh live device and session. The service transition gate is
// the sole writer; the worker's own terminal Task supplies completion ordering.
// This type never grants parser provenance or persistence authority.
internal sealed class NpcapNativeWorkerOwnership
{
    internal static readonly TimeSpan JoinBudget = TimeSpan.FromSeconds(5);
    private readonly object _owner;
    private readonly Guid _generation;
    private bool _startAttempted, _published;
    private Task? _worker;
    private NpcapNativeReleaseOutcome? _result;
    internal Exception? FailureException { get; private set; }
    [ThreadStatic] private static int _workerDepth;

    internal NpcapNativeWorkerOwnership(object owner, Guid generation)
    {
        _owner = owner ?? throw new ArgumentNullException(nameof(owner));
        if (generation == Guid.Empty) throw new ArgumentException("Generation required.", nameof(generation));
        _generation = generation;
    }

    internal static void RunWorker(Action body)
    {
        _workerDepth++;
        try { body(); }
        finally { _workerDepth--; }
    }

    // Must run before acquisition of any service transition gate, including
    // during the interval before StartCapture has published its Task.
    internal static void RejectWorkerTransition()
    {
        if (_workerDepth != 0)
            throw new InvalidOperationException("Capture worker cannot synchronously transition capture ownership.");
    }

    internal void BeginStart()
    {
        if (_startAttempted || _result is not null)
            throw new InvalidOperationException("Native ownership is one-shot.");
        _startAttempted = true;
    }

    internal void PublishWorker(Task? exact)
    {
        if (!_startAttempted || _published || _result is not null)
            throw new InvalidOperationException("Invalid native worker publication.");
        _worker = exact;
        _published = true;
    }

    internal static bool Released(NpcapNativeReleaseOutcome outcome)
        => outcome is NpcapNativeReleaseOutcome.NotStartedClosed or NpcapNativeReleaseOutcome.JoinedClosed;

    private NpcapNativeReleaseOutcome Finish(NpcapNativeReleaseOutcome result, Exception? error = null)
    {
        FailureException = error;
        _result = result;
        return result;
    }

    internal NpcapNativeReleaseOutcome StopAndClose(object owner, Guid generation,
        Func<Task?> readCurrent, Action<TimeSpan> requestStop,
        Func<bool> healthyTerminalReport, Action close, TimeSpan budget)
    {
        if (budget < TimeSpan.Zero || budget > JoinBudget)
            throw new ArgumentOutOfRangeException(nameof(budget));
        if (!ReferenceEquals(owner, _owner) || generation != _generation)
            return NpcapNativeReleaseOutcome.IdentityMismatch;
        if (_result is { } prior) return prior;
        if (_workerDepth != 0 || (_worker is not null && Task.CurrentId == _worker.Id))
            return Finish(NpcapNativeReleaseOutcome.SelfJoin);

        if (!_startAttempted)
        {
            // Fresh privately owned device, before any worker-start attempt.
            if (readCurrent() is not null) return Finish(NpcapNativeReleaseOutcome.WorkerReferenceChanged);
            try { close(); return Finish(NpcapNativeReleaseOutcome.NotStartedClosed); }
            catch (Exception ex) { return Finish(NpcapNativeReleaseOutcome.CloseFailed, ex); }
        }
        if (!_published || _worker is null) return Finish(NpcapNativeReleaseOutcome.MissingWorker);
        var worker = _worker;
        if (!ReferenceEquals(readCurrent(), worker)) return Finish(NpcapNativeReleaseOutcome.WorkerReferenceChanged);

        var start = Stopwatch.GetTimestamp();
        try { requestStop(budget); }
        catch (Exception ex) { return Finish(NpcapNativeReleaseOutcome.StopFailed, ex); }
        // In the pinned 6.3.1 implementation StopCapture clears its field.
        // Only this lease's own stop may make that transition acceptable.
        if (readCurrent() is not null) return Finish(NpcapNativeReleaseOutcome.WorkerReferenceChanged);
        var remaining = budget - Stopwatch.GetElapsedTime(start);
        if (!worker.IsCompleted && (remaining <= TimeSpan.Zero || Task.WaitAny(new[] { worker }, remaining) != 0))
            return Finish(NpcapNativeReleaseOutcome.JoinTimeout);
        if (worker.IsFaulted)
        {
            // Observe and retain one terminal exception for diagnostic reporting.
            return Finish(NpcapNativeReleaseOutcome.WorkerFaulted, worker.Exception);
        }
        if (worker.IsCanceled) return Finish(NpcapNativeReleaseOutcome.WorkerCancelled);
        if (!worker.IsCompletedSuccessfully || !healthyTerminalReport())
            return Finish(NpcapNativeReleaseOutcome.NativeStatusUnverified);
        try { close(); return Finish(NpcapNativeReleaseOutcome.JoinedClosed); }
        catch (Exception ex) { return Finish(NpcapNativeReleaseOutcome.CloseFailed, ex); }
    }
}

// The enumerated device is selection metadata only. The service owns this
// fresh device and never publishes it to the device list or external callers.
// Bound specifically to SharpPcap 6.3.1's protected worker publication contract.
internal sealed class NpcapOwnedLiveDevice : LibPcapLiveDevice
{
    private readonly NpcapNativeWorkerOwnership _ownership;
    private int _terminalReports;
    private CaptureStoppedEventStatus _terminalStatus;

    private NpcapOwnedLiveDevice(PcapInterface descriptor, Guid generation) : base(descriptor)
        => _ownership = new NpcapNativeWorkerOwnership(this, generation);

    internal static NpcapOwnedLiveDevice Create(ILiveDevice selected, Guid generation)
    {
        if (selected is not LibPcapLiveDevice live || live.GetType() != typeof(LibPcapLiveDevice) ||
            live.Interface is not { } descriptor || live.Opened || live.Started ||
            !string.Equals(live.Name, descriptor.Name, StringComparison.Ordinal))
            throw new InvalidOperationException("Capture selection is not an idle, supported SharpPcap live device.");
        return new NpcapOwnedLiveDevice(descriptor, generation);
    }

    internal void StartOwned()
    {
        if (captureThread is not null) throw new InvalidOperationException("Unexpected existing capture worker.");
        _ownership.BeginStart();
        try { base.StartCapture(); }
        finally { _ownership.PublishWorker(captureThread); }
        if (captureThread is null) throw new InvalidOperationException("Capture worker publication missing.");
    }

    protected override void CaptureThread(CancellationToken cancellationToken)
        => NpcapNativeWorkerOwnership.RunWorker(() => base.CaptureThread(cancellationToken));

    protected override void SendCaptureStoppedEvent(CaptureStoppedEventStatus status)
    {
        _terminalStatus = status;
        Interlocked.Increment(ref _terminalReports);
        base.SendCaptureStoppedEvent(status);
    }

    internal Exception? ReleaseFailure => _ownership.FailureException;

    internal NpcapNativeReleaseOutcome StopAndClose(Guid generation, PacketArrivalEventHandler handler)
        => _ownership.StopAndClose(this, generation, () => captureThread, budget =>
        {
            if (StopCaptureTimeout > budget || StopCaptureTimeout < TimeSpan.Zero)
                StopCaptureTimeout = budget;
            base.StopCapture();
        }, () => Volatile.Read(ref _terminalReports) == 1 &&
                 _terminalStatus == CaptureStoppedEventStatus.CompletedWithoutError,
        () =>
        {
            OnPacketArrival -= handler;
            base.Close();
            if (Opened || Started) throw new InvalidOperationException("Owned device close not acknowledged.");
        }, NpcapNativeWorkerOwnership.JoinBudget);
}
