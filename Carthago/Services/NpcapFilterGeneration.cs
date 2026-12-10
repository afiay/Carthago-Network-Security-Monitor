// SPDX-License-Identifier: MIT
using System;

namespace Carthago.Services;

internal enum NpcapFilterChangeDisposition
{
    StagedForNextStart, AlreadyAcknowledged, RestartRequired, UnsupportedEtw, CleanupBlocked
}

// One immutable record per managed capture session. A setter acknowledgement is
// not readback, native worker identity, or proof of packet-level enforcement.
internal sealed class NpcapFilterGeneration
{
    internal Guid SessionId { get; }
    internal string? RequestedExpression { get; }
    internal string? AcknowledgedExpression { get; }

    internal NpcapFilterGeneration(Guid sessionId, string? requestedExpression, bool setterAcknowledged)
    {
        if (sessionId == Guid.Empty) throw new ArgumentException("Session required.", nameof(sessionId));
        SessionId = sessionId;
        RequestedExpression = Normalize(requestedExpression);
        if (setterAcknowledged && RequestedExpression is null)
            throw new ArgumentException("No explicit filter setter to acknowledge.", nameof(setterAcknowledged));
        AcknowledgedExpression = setterAcknowledged ? RequestedExpression : null;
    }

    internal static string? Normalize(string? expression)
        => string.IsNullOrWhiteSpace(expression) ? null : expression.Trim();

    internal bool IsAcknowledgedMatch(string? expression)
        => AcknowledgedExpression is not null &&
            string.Equals(AcknowledgedExpression, Normalize(expression), StringComparison.Ordinal);
}
