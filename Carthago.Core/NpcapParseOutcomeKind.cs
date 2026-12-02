// SPDX-License-Identifier: MIT

namespace Carthago.Services;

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
