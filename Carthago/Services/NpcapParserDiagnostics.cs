// SPDX-License-Identifier: MIT
using System;
using Carthago.Models;
using PacketDotNet;

namespace Carthago.Services
{
    // Adapter outcomes are deliberately coarse: a processor null return can
    // represent an unsupported, skipped or internally rejected frame. Neither
    // it nor an escaped exception identifies a protocol-specific decoder error.
    internal enum NpcapParseOutcomeKind
    {
        Parsed = 1,
        MissingFrameData,
        ProcessorReturnedNoRecord,
        AcquisitionException,
        ProcessorException
    }

    internal readonly struct NpcapParseOutcome
    {
        private NpcapParseOutcome(NpcapParseOutcomeKind kind, TrafficRecord? record, Exception? error)
        {
            Kind = kind;
            Record = record;
            Error = error;
        }

        internal NpcapParseOutcomeKind Kind { get; }
        internal TrafficRecord? Record { get; }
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
    }

    /// <summary>
    /// Coherent counts for completed observations belonging to one Npcap
    /// capture session. Not a sampled time window, eligible population,
    /// protocol-decoder error rate or trusted rule-evaluation payload.
    /// </summary>
    public sealed record NpcapParserSessionSnapshot(Guid SessionId, long Parsed,
        long MissingFrameData, long ProcessorReturnedNoRecord, long AcquisitionExceptions,
        long ProcessorExceptions, long PostParseExceptions)
    {
        // Post-parse failures are a secondary outcome of a successful parse,
        // never an additional parser observation or a parser failure.
        public decimal CompletedObservations => (decimal)Parsed + MissingFrameData +
            ProcessorReturnedNoRecord + AcquisitionExceptions + ProcessorExceptions;
    }

    internal sealed class NpcapParserDiagnostics
    {
        private readonly object _gate = new();
        private readonly Guid _sessionId;
        private long _parsed, _missing, _noRecord, _acquisition, _processor, _postParse;

        internal NpcapParserDiagnostics(Guid sessionId)
        {
            if (sessionId == Guid.Empty)
                throw new ArgumentException("Capture session identity is required.", nameof(sessionId));
            _sessionId = sessionId;
        }

        internal void Record(NpcapParseOutcomeKind kind)
        {
            lock (_gate)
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
        }

        internal void RecordPostParseException()
        {
            lock (_gate) _postParse++;
        }

        internal NpcapParserSessionSnapshot Snapshot()
        {
            lock (_gate)
                return new(_sessionId, _parsed, _missing, _noRecord, _acquisition,
                    _processor, _postParse);
        }
    }
}
