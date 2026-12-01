// SPDX-License-Identifier: MIT
using Carthago.Models;

namespace Carthago.Services;

// Dispositions of the existing processor, not assertions of malicious input
// or a complete protocol decode. Header rejection can represent malformed,
// truncated or otherwise unaccepted input. None is trusted R536 evidence.
internal enum PortableFrameOutcomeKind
{
    RecordProduced = 1,
    RecordProducedWithApplicationFault,
    EmptyFrame,
    UnsupportedLinkType,
    LinkHeaderRejected,
    LinkInspectionLimit,
    UnsupportedNetworkProtocol,
    NetworkHeaderRejected,
    FragmentExcluded,
    NetworkInspectionLimit,
    ArpHeaderRejected,
    UnsupportedArpFormat,
    UnsupportedArpOperation,
    UnsupportedTransportProtocol,
    TransportHeaderRejected,
    InternalProcessingException
}

internal readonly record struct PortableFrameOutcome(
    PortableFrameOutcomeKind Kind, TrafficRecord? Record, bool IncompleteIpRecord = false);
