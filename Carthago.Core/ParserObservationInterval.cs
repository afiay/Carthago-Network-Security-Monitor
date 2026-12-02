// SPDX-License-Identifier: MIT
using System.Collections.Generic;

namespace Carthago.Services;

// Completed processing observations, not captured-wire population or an
// eligible decoder-failure denominator. Windows are half-open intervals
// relative to the session's monotonic clock origin.
public sealed record ParserObservationInterval(long Index, bool Closed,
    long CompletedObservations, IReadOnlyDictionary<string, long> AdapterOutcomes,
    IReadOnlyDictionary<string, long> CoreOutcomes, long WithoutCoreDisposition,
    long IncompleteIpRecords);
