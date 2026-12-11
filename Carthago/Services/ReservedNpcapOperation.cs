// SPDX-License-Identifier: MIT
using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using Carthago.Contracts;

namespace Carthago.Services;

/// <summary>Exclusive short-lived Npcap operation. If native cleanup is
/// uncertain, keep the machine-wide reservation until process exit.</summary>
internal sealed class CaptureReservationUnavailableException : InvalidOperationException
{
    internal CaptureReservationUnavailableException(Exception inner) : base("Machine-wide capture reservation unavailable.", inner) { }
}

internal static class ReservedNpcapOperation
{
    // Retain the cleanup closure (and its private native device) on unresolved release.
    // The reservation itself retains the OS handle; neither is retried or disposed.
    private static readonly ConcurrentBag<Action> QuarantinedCleanup = new();

    internal static async Task RunAsync(Func<Task> operation, Action cleanup,
        CancellationToken token, Func<WindowsCaptureReservation>? acquire = null)
    {
        NpcapNativeWorkerOwnership.RejectWorkerTransition();
        token.ThrowIfCancellationRequested();
        WindowsCaptureReservation lease;
        try { lease = (acquire ?? WindowsCaptureReservation.Acquire)(); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        { throw new CaptureReservationUnavailableException(ex); }
        using var reservation = lease;
        try
        {
            token.ThrowIfCancellationRequested();
            await operation().ConfigureAwait(false);
        }
        finally
        {
            try { cleanup(); }
            catch
            {
                reservation.Quarantine();
                QuarantinedCleanup.Add(cleanup);
                throw;
            }
        }
    }

    // A drained callback gate is necessary, but it does not prove worker termination.
    // Only the existing native ownership outcome can authorize reservation release.
    internal static void Cleanup(NpcapCallbackSession callbacks,
        Func<NpcapNativeReleaseOutcome> release, TimeSpan? drainBudget = null)
    {
        bool verified = false;
        callbacks.CloseAdmission();
        try
        {
            NpcapNativeWorkerOwnership.RejectWorkerTransition();
            if (!callbacks.WaitForDrain(drainBudget ?? NpcapCallbackSession.DrainBudget))
                throw new InvalidOperationException("Shared Npcap callback drain failed.");
            var outcome = release();
            if (!NpcapNativeWorkerOwnership.Released(outcome))
                throw new InvalidOperationException($"Shared Npcap native release blocked: {outcome}");
            verified = true;
        }
        finally { callbacks.ReportNativeCleanup(verified); }
    }
}
