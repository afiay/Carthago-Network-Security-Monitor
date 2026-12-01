// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;

namespace Carthago.Services;

// Completed processing observations, not captured-wire population or an
// eligible decoder-failure denominator. Windows are half-open intervals
// relative to the session's monotonic clock origin.
public sealed record ParserObservationInterval(long Index, bool Closed,
    long CompletedObservations, IReadOnlyDictionary<string, long> AdapterOutcomes,
    IReadOnlyDictionary<string, long> CoreOutcomes, long WithoutCoreDisposition,
    long IncompleteIpRecords);

public sealed record ParserObservationWindowSnapshot(Guid SessionId, TimeSpan Duration,
    ParserObservationInterval Current, ParserObservationInterval? LatestClosed,
    long LastAcceptedSequence, long SkippedIntervals, long RejectedObservations,
    bool SequenceAndClockConsistent)
{
    public ParserRateDiagnostic? RateDiagnostic { get; init; }
}

// Single-owner serialization: the Npcap diagnostics gate protects every call.
// Constant storage: active counters plus one immutable closed interval.
// Sequence identity refers to completion admission, not physical packets.
// No packet bytes, record references, exception text or per-packet history.
internal sealed class ParserObservationWindows
{
    private readonly Guid _session;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _duration;
    private readonly decimal _intervalTicks;
    private readonly long _origin;
    private long _lastTimestamp, _index, _lastSequence, _skipped, _rejected;
    private long _total, _withoutCore, _incomplete;
    private bool _consistent = true;
    private readonly long[] _adapter = new long[Enum.GetValues<NpcapParseOutcomeKind>().Length + 1];
    private readonly long[] _core = new long[Enum.GetValues<PortableFrameOutcomeKind>().Length + 1];
    private ParserObservationInterval? _latestClosed;
    private readonly ParserRateDiagnostics _rate = new();

    internal ParserObservationWindows(Guid session, TimeSpan duration, TimeProvider clock)
    {
        if (session == Guid.Empty) throw new ArgumentException("Session required.", nameof(session));
        if (duration < TimeSpan.FromSeconds(1) || duration > TimeSpan.FromHours(1))
            throw new ArgumentOutOfRangeException(nameof(duration));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        if (_clock.TimestampFrequency <= 0) throw new ArgumentException("Invalid clock frequency.", nameof(clock));
        _session = session;
        _duration = duration;
        _intervalTicks = (decimal)duration.Ticks / TimeSpan.TicksPerSecond * _clock.TimestampFrequency;
        _origin = _lastTimestamp = _clock.GetTimestamp();
    }

    private bool Advance()
    {
        if (!_consistent) return false;
        long now = _clock.GetTimestamp();
        if (now < _lastTimestamp)
        {
            _consistent = false;
            return false;
        }
        // Widen before subtraction; do not overflow at signed timestamp limits.
        decimal index = decimal.Floor(((decimal)now - _origin) / _intervalTicks);
        if (index > long.MaxValue || index < _index)
        {
            _consistent = false;
            return false;
        }
        _lastTimestamp = now;
        long next = (long)index;
        if (next != _index)
        {
            _latestClosed = CopyInterval(true);
            if (next - _index == 1) _rate.ObserveClosed(_latestClosed);
            else _rate.OnGap(next - 1);
            // Do not fabricate observed zero-count intervals after a long gap.
            _skipped += next - _index - 1;
            _index = next;
            _total = _withoutCore = _incomplete = 0;
            Array.Clear(_adapter);
            Array.Clear(_core);
        }
        return true;
    }

    internal bool TryRecord(Guid session, long sequence, NpcapParseOutcomeKind adapter,
        PortableFrameOutcomeKind? core = null, bool incompleteIp = false)
    {
        if (session != _session || !_consistent || _lastSequence == long.MaxValue ||
            sequence != _lastSequence + 1 || !Enum.IsDefined(adapter) ||
            (core is { } c && (!Enum.IsDefined(c) ||
                ((c is PortableFrameOutcomeKind.RecordProduced or
                    PortableFrameOutcomeKind.RecordProducedWithApplicationFault)
                    ? adapter != NpcapParseOutcomeKind.Parsed
                    : adapter != NpcapParseOutcomeKind.ProcessorReturnedNoRecord))) ||
            (incompleteIp && (adapter != NpcapParseOutcomeKind.Parsed || core is null)) ||
            !Advance() || _total == long.MaxValue)
        {
            // Sticky invalidation: never resume a seemingly complete diagnostic
            // stream after rejected admission or a clock regression.
            _consistent = false;
            if (_rejected < long.MaxValue) _rejected++;
            return false;
        }

        _lastSequence = sequence;
        _total++;
        _adapter[(int)adapter]++;
        if (core is { } kind) _core[(int)kind]++;
        else _withoutCore++;
        if (incompleteIp) _incomplete++;
        return true;
    }

    private static IReadOnlyDictionary<string, long> CopyCounts<T>(long[] counts)
        where T : struct, Enum
    {
        var copy = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var kind in Enum.GetValues<T>())
        {
            long count = counts[Convert.ToInt32(kind)];
            if (count != 0) copy.Add(kind.ToString(), count);
        }
        return new ReadOnlyDictionary<string, long>(copy);
    }

    private ParserObservationInterval CopyInterval(bool closed) =>
        new(_index, closed, _total, CopyCounts<NpcapParseOutcomeKind>(_adapter),
            CopyCounts<PortableFrameOutcomeKind>(_core), _withoutCore, _incomplete);

    internal ParserObservationWindowSnapshot Snapshot()
    {
        Advance();
        if (!_consistent) _rate.Invalidate();
        return new(_session, _duration, CopyInterval(false), _latestClosed,
            _lastSequence, _skipped, _rejected, _consistent)
        {
            RateDiagnostic = _rate.Current
        };
    }
}
