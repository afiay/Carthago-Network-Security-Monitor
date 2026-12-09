// SPDX-License-Identifier: MIT
using System.Collections.ObjectModel;

namespace Carthago.Services;

internal readonly record struct ParserProvenanceConfig(Guid SessionId, long Origin,
    long Frequency, long DurationTicks, string ConfigurationSha256, int MaxOperations, int MaxClosedWindows);
internal readonly record struct ParserProvenanceCompletion(Guid SessionId, long Sequence,
    long Timestamp, NpcapParseOutcomeKind Adapter, PortableFrameOutcomeKind? Core, bool IncompleteIp);
internal enum ParserProvenanceState { Recording, Completed, Invalidated }
internal enum ParserProvenanceReason { None, InvalidSession, InvalidFrequency, InvalidDuration,
    InvalidConfigurationBinding, InvalidCapacity, SessionMismatch, SequenceMismatch, TimestampRegression,
    IntervalOverflow, InvalidDisposition, OperationCapacity, WindowCapacity, Reconfigured, WriterFailure,
    CallbackNotQuiescent, FinalSequenceMismatch, ExplicitFailure, Terminal }
internal enum ParserProvenanceOperationKind { Completion, Advance }
internal readonly record struct ParserProvenanceOperation(ParserProvenanceOperationKind Kind,
    long Timestamp, ParserProvenanceCompletion? Completion);
internal readonly record struct ParserProvenanceFinalization(Guid SessionId, long Timestamp,
    long LastSequence, long AdmittedCallbacks, long ReleasedCallbacks);
internal sealed record ParserProvenanceSnapshot(ParserProvenanceConfig Config, ParserProvenanceState State,
    ParserProvenanceReason FirstFailure, long LastTimestamp, long LastSequence, long SkippedIntervals,
    IReadOnlyList<ParserProvenanceOperation> Operations, IReadOnlyList<ParserObservationInterval> ClosedWindows,
    ParserObservationInterval Current, ParserProvenanceFinalization? Finalization);

// Synthetic-only single-owner state machine. No source authenticity or operational authority.
internal sealed class ParserCompletionProvenance
{
    private readonly ParserProvenanceConfig _config;
    private ParserProvenanceState _state = ParserProvenanceState.Recording;
    private ParserProvenanceReason _failure;
    private long _timestamp, _sequence, _index, _skipped, _total, _withoutCore, _incomplete;
    private readonly List<ParserProvenanceOperation> _operations = new();
    private readonly List<ParserObservationInterval> _closed = new();
    private readonly Dictionary<NpcapParseOutcomeKind,long> _adapter = new();
    private readonly Dictionary<PortableFrameOutcomeKind,long> _core = new();
    private ParserProvenanceFinalization? _finalization;

    private ParserCompletionProvenance(ParserProvenanceConfig config)
    { _config = config; _timestamp = config.Origin; }

    internal static bool TryCreate(ParserProvenanceConfig config, out ParserCompletionProvenance? value,
        out ParserProvenanceReason reason)
    {
        value = null;
        reason = config.SessionId == Guid.Empty ? ParserProvenanceReason.InvalidSession :
            config.Frequency <= 0 ? ParserProvenanceReason.InvalidFrequency :
            config.DurationTicks < TimeSpan.TicksPerSecond || config.DurationTicks > TimeSpan.TicksPerHour ? ParserProvenanceReason.InvalidDuration :
            !ValidBinding(config.ConfigurationSha256) ? ParserProvenanceReason.InvalidConfigurationBinding :
            config.MaxOperations is < 1 or > 65536 || config.MaxClosedWindows is < 1 or > 128 ? ParserProvenanceReason.InvalidCapacity :
            ParserProvenanceReason.None;
        if (reason != ParserProvenanceReason.None) return false;
        value = new(config); return true;
    }

    private static bool ValidBinding(string? value)
    {
        if (value is null || value.Length != 64) return false;
        bool nonzero = false;
        foreach (char c in value)
        {
            if (!(c is >= '0' and <= '9' or >= 'A' and <= 'F')) return false;
            if (c != '0') nonzero = true;
        }
        return nonzero;
    }

    private bool Recording => _state == ParserProvenanceState.Recording;
    private ParserProvenanceReason Fail(ParserProvenanceReason reason)
    { _state = ParserProvenanceState.Invalidated; _failure = reason; return reason; }

    internal ParserProvenanceReason Invalidate(ParserProvenanceReason reason)
    {
        if (!Recording) return ParserProvenanceReason.Terminal;
        return Fail(reason is ParserProvenanceReason.Reconfigured or ParserProvenanceReason.WriterFailure
            ? reason : ParserProvenanceReason.ExplicitFailure);
    }

    private static bool ValidDisposition(ParserProvenanceCompletion c)
    {
        if (!Enum.IsDefined(c.Adapter)) return false;
        if (c.Core is { } core)
        {
            if (!Enum.IsDefined(core)) return false;
            bool produced = core is PortableFrameOutcomeKind.RecordProduced or PortableFrameOutcomeKind.RecordProducedWithApplicationFault;
            if (c.Adapter != (produced ? NpcapParseOutcomeKind.Parsed : NpcapParseOutcomeKind.ProcessorReturnedNoRecord)) return false;
        }
        return !c.IncompleteIp || (c.Adapter == NpcapParseOutcomeKind.Parsed && c.Core is not null);
    }

    private ParserProvenanceReason Plan(long timestamp, bool append, out long index)
    {
        index = _index;
        Int128 quotient = ((Int128)timestamp - _config.Origin) * TimeSpan.TicksPerSecond /
            ((Int128)_config.DurationTicks * _config.Frequency);
        if (quotient > long.MaxValue || quotient < _index) return ParserProvenanceReason.IntervalOverflow;
        index = (long)quotient;
        if (append && _operations.Count >= _config.MaxOperations) return ParserProvenanceReason.OperationCapacity;
        if (index > _index && _closed.Count >= _config.MaxClosedWindows) return ParserProvenanceReason.WindowCapacity;
        return ParserProvenanceReason.None;
    }

    private static IReadOnlyDictionary<string,long> CopyCounts<T>(Dictionary<T,long> counts) where T : struct, Enum
    {
        var copy = new Dictionary<string,long>(StringComparer.Ordinal);
        foreach (T kind in Enum.GetValues<T>())
            if (counts.TryGetValue(kind, out long count)) copy.Add(kind.ToString(), count);
        return new ReadOnlyDictionary<string,long>(copy);
    }
    private ParserObservationInterval Interval(bool closed) => new(_index, closed, _total,
        CopyCounts(_adapter), CopyCounts(_core), _withoutCore, _incomplete);

    private void CommitTime(long timestamp, long index)
    {
        if (index > _index)
        {
            _closed.Add(Interval(true));
            _skipped = checked(_skipped + (index - _index - 1));
            _index = index; _total = _withoutCore = _incomplete = 0;
            _adapter.Clear(); _core.Clear();
        }
        _timestamp = timestamp;
    }
    private static void Increment<T>(Dictionary<T,long> counts, T kind) where T : notnull
    { counts.TryGetValue(kind, out long count); counts[kind] = checked(count + 1); }

    internal ParserProvenanceReason Record(ParserProvenanceCompletion completion)
    {
        if (!Recording) return ParserProvenanceReason.Terminal;
        if (completion.SessionId != _config.SessionId) return Fail(ParserProvenanceReason.SessionMismatch);
        if (_sequence == long.MaxValue || completion.Sequence != _sequence + 1) return Fail(ParserProvenanceReason.SequenceMismatch);
        if (completion.Timestamp < _timestamp) return Fail(ParserProvenanceReason.TimestampRegression);
        if (!ValidDisposition(completion)) return Fail(ParserProvenanceReason.InvalidDisposition);
        var reason = Plan(completion.Timestamp, true, out long index);
        if (reason != ParserProvenanceReason.None) return Fail(reason);
        CommitTime(completion.Timestamp, index);
        _sequence = completion.Sequence; _total++;
        Increment(_adapter, completion.Adapter);
        if (completion.Core is { } core) Increment(_core, core); else _withoutCore++;
        if (completion.IncompleteIp) _incomplete++;
        _operations.Add(new(ParserProvenanceOperationKind.Completion, completion.Timestamp, completion));
        return ParserProvenanceReason.None;
    }

    internal ParserProvenanceReason Advance(Guid sessionId, long timestamp)
    {
        if (!Recording) return ParserProvenanceReason.Terminal;
        if (sessionId != _config.SessionId) return Fail(ParserProvenanceReason.SessionMismatch);
        if (timestamp < _timestamp) return Fail(ParserProvenanceReason.TimestampRegression);
        var reason = Plan(timestamp, true, out long index);
        if (reason != ParserProvenanceReason.None) return Fail(reason);
        CommitTime(timestamp, index);
        _operations.Add(new(ParserProvenanceOperationKind.Advance, timestamp, null));
        return ParserProvenanceReason.None;
    }

    internal ParserProvenanceReason Finish(ParserProvenanceFinalization finalization)
    {
        if (!Recording) return ParserProvenanceReason.Terminal;
        if (finalization.SessionId != _config.SessionId) return Fail(ParserProvenanceReason.SessionMismatch);
        if (finalization.Timestamp < _timestamp) return Fail(ParserProvenanceReason.TimestampRegression);
        if (finalization.LastSequence != _sequence) return Fail(ParserProvenanceReason.FinalSequenceMismatch);
        if (finalization.AdmittedCallbacks < 0 || finalization.ReleasedCallbacks < 0 ||
            finalization.AdmittedCallbacks != finalization.ReleasedCallbacks) return Fail(ParserProvenanceReason.CallbackNotQuiescent);
        bool append = finalization.Timestamp > _timestamp;
        var reason = Plan(finalization.Timestamp, append, out long index);
        if (reason != ParserProvenanceReason.None) return Fail(reason);
        CommitTime(finalization.Timestamp, index);
        if (append) _operations.Add(new(ParserProvenanceOperationKind.Advance, finalization.Timestamp, null));
        _finalization = finalization; _state = ParserProvenanceState.Completed;
        return ParserProvenanceReason.None;
    }

    internal ParserProvenanceSnapshot Snapshot() => new(_config, _state, _failure, _timestamp, _sequence,
        _skipped, Array.AsReadOnly(_operations.ToArray()), Array.AsReadOnly(_closed.ToArray()), Interval(false), _finalization);
}
