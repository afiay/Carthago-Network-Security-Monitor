// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Threading.Tasks;
using Carthago.Models;
using PacketDotNet;

namespace Carthago.Services
{


    internal readonly struct NpcapParseOutcome
    {
        private NpcapParseOutcome(NpcapParseOutcomeKind kind, TrafficRecord? record, Exception? error,
            PortableFrameOutcomeKind? coreKind = null, bool incompleteIpRecord = false)
        {
            Kind = kind;
            Record = record;
            Error = error;
            CoreKind = coreKind;
            IncompleteIpRecord = incompleteIpRecord;
        }

        internal NpcapParseOutcomeKind Kind { get; }
        internal TrafficRecord? Record { get; }
        internal PortableFrameOutcomeKind? CoreKind { get; }
        internal bool IncompleteIpRecord { get; }
        // Transient only, for the existing service logging path. The diagnostic
        // snapshot never retains the exception, message, frame or record.
        internal Exception? Error { get; }

        internal static NpcapParseOutcome AcquisitionFailure(Exception error)
        {
            ArgumentNullException.ThrowIfNull(error);
            return new(NpcapParseOutcomeKind.AcquisitionException, null, error);
        }

        internal static NpcapParseOutcome ObserveFrame(byte[]? data, LinkLayers linkType,
            Func<byte[], LinkLayers, TrafficRecord?> process)
        {
            ArgumentNullException.ThrowIfNull(process);
            if (data is null)
                return new(NpcapParseOutcomeKind.MissingFrameData, null, null);

            // Preserve the existing parser contract, including empty arrays.
            // Do not infer the meaning of a null result or classify input bytes.
            try
            {
                var record = process(data, linkType);
                return record is null
                    ? new(NpcapParseOutcomeKind.ProcessorReturnedNoRecord, null, null)
                    : new(NpcapParseOutcomeKind.Parsed, record, null);
            }
            catch (Exception error)
            {
                return new(NpcapParseOutcomeKind.ProcessorException, null, error);
            }
        }
        // The live adapter uses the core's actual disposition, not a second
        // parse or an inference from the record's text or protocol label.
        internal static NpcapParseOutcome ObserveCoreFrame(byte[]? data, LinkLayers linkType,
            Func<byte[], LinkLayers, PortableFrameOutcome> process)
        {
            ArgumentNullException.ThrowIfNull(process);
            if (data is null)
                return new(NpcapParseOutcomeKind.MissingFrameData, null, null);
            try
            {
                var core = process(data, linkType);
                bool hasRecord = core.Kind is PortableFrameOutcomeKind.RecordProduced
                    or PortableFrameOutcomeKind.RecordProducedWithApplicationFault;
                if (!Enum.IsDefined(core.Kind) || hasRecord != (core.Record is not null) ||
                    (!hasRecord && core.IncompleteIpRecord))
                    throw new InvalidOperationException("Inconsistent core parser disposition.");
                return new(hasRecord ? NpcapParseOutcomeKind.Parsed : NpcapParseOutcomeKind.ProcessorReturnedNoRecord,
                    core.Record, null, core.Kind, core.IncompleteIpRecord);
            }
            catch (Exception error)
            {
                return new(NpcapParseOutcomeKind.ProcessorException, null, error);
            }
        }
    }

    /// <summary>
    /// Coherent counts for completed observations belonging to one Npcap
    /// capture session, with a separate bounded completion-window snapshot.
    /// Neither is an eligible decoder population or trusted rule-evaluation payload.
    /// </summary>
    public sealed record NpcapParserSessionSnapshot(Guid SessionId, long Parsed,
        long MissingFrameData, long ProcessorReturnedNoRecord, long AcquisitionExceptions,
        long ProcessorExceptions, long PostParseExceptions)
    {
        // Post-parse failures are a secondary outcome of a successful parse,
        // never an additional parser observation or a parser failure.
        // Secondary core breakdown; do not add these counts to the coarse total.
        public IReadOnlyDictionary<string, long> CoreOutcomes { get; init; } =
            new ReadOnlyDictionary<string, long>(new Dictionary<string, long>());
        public long IncompleteIpRecords { get; init; }
        public ParserObservationWindowSnapshot? ObservationWindows { get; init; }
        public decimal CompletedObservations => (decimal)Parsed + MissingFrameData +
            ProcessorReturnedNoRecord + AcquisitionExceptions + ProcessorExceptions;
    }

    internal sealed class NpcapParserDiagnostics
    {
        private readonly object _gate = new();
        private readonly Guid _sessionId;
        private readonly ParserObservationWindows _windows;
        private NpcapCallbackSession? _syntheticWriterCallbacks;
        private string? _syntheticWriterDestination;
        private bool _syntheticWriterAttempted;
        private long _windowSequence;
        private long _parsed, _missing, _noRecord, _acquisition, _processor, _postParse, _incompleteIp;
        private readonly Dictionary<PortableFrameOutcomeKind, long> _core = new();

        internal NpcapParserDiagnostics(Guid sessionId, TimeProvider? clock = null)
            : this(sessionId, clock, null) { }

        private NpcapParserDiagnostics(Guid sessionId, TimeProvider? clock,
            ParserSyntheticProvenanceOptions? synthetic)
        {
            if (sessionId == Guid.Empty)
                throw new ArgumentException("Capture session identity is required.", nameof(sessionId));
            _sessionId = sessionId;
            _windows = new ParserObservationWindows(sessionId, TimeSpan.FromMinutes(5), clock ?? TimeProvider.System, synthetic);
        }

        // Synthetic fixture entry only. Production constructors remain disabled by default;
        // no capture-service configuration, stop, reconfiguration or writer is wired here.
        internal static NpcapParserDiagnostics CreateSyntheticProvenance(Guid sessionId, TimeProvider clock,
            ParserSyntheticProvenanceOptions options)
        {
            ArgumentNullException.ThrowIfNull(clock);
            return new(sessionId, clock, options);
        }

        // Controlled synthetic producer only. Production constructors and the
        // capture service have no writer binding. Claim before the first callback.
        internal static NpcapParserDiagnostics CreateSyntheticPersistence(Guid sessionId, TimeProvider clock,
            ParserSyntheticProvenanceOptions options, NpcapCallbackSession callbacks, string destination)
        {
            ArgumentNullException.ThrowIfNull(callbacks);
            ArgumentNullException.ThrowIfNull(clock);
            if (string.IsNullOrWhiteSpace(destination) || !Path.IsPathFullyQualified(destination))
                throw new ArgumentException("An absolute local destination is required.", nameof(destination));
            var owner = new NpcapParserDiagnostics(sessionId, clock, options);
            if (!callbacks.TryClaimSyntheticWriter(sessionId))
                throw new InvalidOperationException("Synthetic callback ownership unavailable.");
            owner._syntheticWriterCallbacks = callbacks;
            owner._syntheticWriterDestination = destination;
            return owner;
        }

        // Null means disabled or already attempted. A rejected first attempt is
        // terminal. Only the detached completed snapshot crosses the I/O boundary.
        internal Task<ParserProvenanceWriteReceipt>? TryPersistSynthetic()
        {
            ParserProvenanceSnapshot? snapshot;
            string destination;
            lock (_gate)
            {
                if (_syntheticWriterCallbacks is null || _syntheticWriterAttempted) return null;
                _syntheticWriterAttempted = true;
                destination = _syntheticWriterDestination!;
                // Callback gate never invokes diagnostics while holding its lock.
                snapshot = _windows.FinishSynthetic(_syntheticWriterCallbacks.Snapshot());
            }
            if (snapshot is null)
                return Task.FromResult(new ParserProvenanceWriteReceipt(ParserProvenanceWriteStatus.InvalidEvidence, 0, null));
            return PersistDetached(snapshot, destination);
        }

        private static async Task<ParserProvenanceWriteReceipt> PersistDetached(ParserProvenanceSnapshot snapshot, string destination)
        {
            try
            {
                var writer = new ParserProvenancePersistence();
                return await writer.TryStart(snapshot, destination)!.ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or NotSupportedException)
            {
                return new(ParserProvenanceWriteStatus.WriterFailure, 0, null);
            }
        }

        internal ParserProvenanceSnapshot? ReadSyntheticProvenance()
        {
            lock (_gate) return _windows.ReadSyntheticProvenance();
        }

        internal void Record(NpcapParseOutcomeKind kind)
        {
            lock (_gate)
            {
                RecordCoarse(kind);
                RecordWindow(kind, null, false);
            }
        }

        private void RecordCoarse(NpcapParseOutcomeKind kind)
        {
                switch (kind)
                {
                    case NpcapParseOutcomeKind.Parsed: _parsed++; break;
                    case NpcapParseOutcomeKind.MissingFrameData: _missing++; break;
                    case NpcapParseOutcomeKind.ProcessorReturnedNoRecord: _noRecord++; break;
                    case NpcapParseOutcomeKind.AcquisitionException: _acquisition++; break;
                    case NpcapParseOutcomeKind.ProcessorException: _processor++; break;
                    default: throw new ArgumentOutOfRangeException(nameof(kind));
                }
        }

        private void RecordWindow(NpcapParseOutcomeKind kind, PortableFrameOutcomeKind? core, bool incomplete)
        {
            if (_windowSequence < long.MaxValue) _windowSequence++;
            // Window consistency failure is diagnostic only; the legacy counts
            // and existing capture publication must continue.
            _windows.TryRecord(_sessionId, _windowSequence, kind, core, incomplete);
        }

        internal void RecordObservation(NpcapParseOutcome outcome)
        {
            lock (_gate)
            {
                RecordCoarse(outcome.Kind);
                RecordWindow(outcome.Kind, outcome.CoreKind, outcome.IncompleteIpRecord);
                if (outcome.CoreKind is { } coreKind)
                {
                    _core.TryGetValue(coreKind, out var count);
                    _core[coreKind] = count + 1;
                    if (outcome.IncompleteIpRecord) _incompleteIp++;
                }
            }
        }

        internal void RecordPostParseException()
        {
            lock (_gate) _postParse++;
        }

        internal NpcapParserSessionSnapshot Snapshot()
        {
            lock (_gate)
            {
                var core = new Dictionary<string, long>(StringComparer.Ordinal);
                foreach (var entry in _core) core.Add(entry.Key.ToString(), entry.Value);
                return new(_sessionId, _parsed, _missing, _noRecord, _acquisition,
                    _processor, _postParse)
                {
                    CoreOutcomes = new ReadOnlyDictionary<string, long>(core),
                    IncompleteIpRecords = _incompleteIp,
                    ObservationWindows = _windows.Snapshot()
                };
            }
        }
    }
}
