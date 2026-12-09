// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using System.Text.Json;

namespace Carthago.Services;

// Synthetic-only canonical encoding. Replay checks consistency, not authenticity.
internal static class ParserProvenanceEncoding
{
    internal const int MaximumBytes = 32 * 1024 * 1024;

    internal static byte[] Encode(ParserProvenanceSnapshot source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.State != ParserProvenanceState.Completed || source.FirstFailure != ParserProvenanceReason.None ||
            source.Finalization is not { } final ||
            !ParserCompletionProvenance.TryCreate(source.Config, out var recorder, out _) || recorder is null ||
            source.Operations.Count > source.Config.MaxOperations || source.ClosedWindows.Count > source.Config.MaxClosedWindows)
            throw new InvalidDataException("Completed bounded synthetic evidence required.");
        foreach (var op in source.Operations)
        {
            var reason = op.Kind switch
            {
                ParserProvenanceOperationKind.Completion when op.Completion is { } c && c.Timestamp == op.Timestamp => recorder.Record(c),
                ParserProvenanceOperationKind.Advance when op.Completion is null => recorder.Advance(source.Config.SessionId, op.Timestamp),
                _ => ParserProvenanceReason.ExplicitFailure
            };
            if (reason != ParserProvenanceReason.None) throw new InvalidDataException("Operation replay rejected.");
        }
        if (recorder.Finish(final) != ParserProvenanceReason.None) throw new InvalidDataException("Finalization replay rejected.");
        var canonical = recorder.Snapshot();
        if (source.LastSequence != canonical.LastSequence || source.LastTimestamp != canonical.LastTimestamp ||
            source.SkippedIntervals != canonical.SkippedIntervals || !source.Operations.SequenceEqual(canonical.Operations) ||
            source.ClosedWindows.Count != canonical.ClosedWindows.Count || !EqualInterval(source.Current, canonical.Current))
            throw new InvalidDataException("Snapshot replay mismatch.");
        for (int i = 0; i < canonical.ClosedWindows.Count; i++)
            if (!EqualInterval(source.ClosedWindows[i], canonical.ClosedWindows[i])) throw new InvalidDataException("Closed interval replay mismatch.");
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("schema", "carthago.synthetic-provenance.v1");
            json.WriteBoolean("operationalAuthority", false);
            json.WriteStartObject("config");
            var cfg = canonical.Config;
            json.WriteString("sessionId", cfg.SessionId);
            json.WriteNumber("origin", cfg.Origin);
            json.WriteNumber("frequency", cfg.Frequency);
            json.WriteNumber("durationTicks", cfg.DurationTicks);
            json.WriteString("configurationSha256", cfg.ConfigurationSha256);
            json.WriteNumber("maxOperations", cfg.MaxOperations);
            json.WriteNumber("maxClosedWindows", cfg.MaxClosedWindows);
            json.WriteEndObject();
            json.WriteString("state", "Completed");
            json.WriteString("firstFailure", "None");
            json.WriteNumber("lastTimestamp", canonical.LastTimestamp);
            json.WriteNumber("lastSequence", canonical.LastSequence);
            json.WriteNumber("skippedIntervals", canonical.SkippedIntervals);
            json.WriteStartArray("operations");
            foreach (var op in canonical.Operations)
            {
                json.WriteStartObject();
                json.WriteString("kind", op.Kind.ToString());
                json.WriteNumber("timestamp", op.Timestamp);
                if (op.Completion is { } c)
                {
                    json.WriteStartObject("completion");
                    json.WriteString("sessionId", c.SessionId);
                    json.WriteNumber("sequence", c.Sequence);
                    json.WriteNumber("timestamp", c.Timestamp);
                    json.WriteString("adapter", c.Adapter.ToString());
                    if (c.Core is { } core) json.WriteString("core", core.ToString()); else json.WriteNull("core");
                    json.WriteBoolean("incompleteIp", c.IncompleteIp);
                    json.WriteEndObject();
                }
                else json.WriteNull("completion");
                json.WriteEndObject();
            }
            json.WriteEndArray();
            json.WriteStartArray("closedWindows");
            foreach (var interval in canonical.ClosedWindows) WriteInterval(json, interval);
            json.WriteEndArray();
            json.WritePropertyName("current"); WriteInterval(json, canonical.Current);
            json.WriteStartObject("finalization");
            json.WriteString("sessionId", final.SessionId);
            json.WriteNumber("timestamp", final.Timestamp);
            json.WriteNumber("lastSequence", final.LastSequence);
            json.WriteNumber("admittedCallbacks", final.AdmittedCallbacks);
            json.WriteNumber("releasedCallbacks", final.ReleasedCallbacks);
            json.WriteEndObject();
            json.WriteEndObject();
        }
        if (buffer.Length > MaximumBytes) throw new InvalidDataException("Encoding limit exceeded.");
        return buffer.ToArray();
    }

    private static bool EqualCounts(IReadOnlyDictionary<string, long> a, IReadOnlyDictionary<string, long> b) =>
        a.Count == b.Count && a.All(x => b.TryGetValue(x.Key, out long count) && count == x.Value);

    private static bool EqualInterval(ParserObservationInterval a, ParserObservationInterval b) =>
        a.Index == b.Index && a.Closed == b.Closed && a.CompletedObservations == b.CompletedObservations &&
        a.WithoutCoreDisposition == b.WithoutCoreDisposition && a.IncompleteIpRecords == b.IncompleteIpRecords &&
        EqualCounts(a.AdapterOutcomes, b.AdapterOutcomes) && EqualCounts(a.CoreOutcomes, b.CoreOutcomes);

    private static void WriteCounts(Utf8JsonWriter json, string name, IReadOnlyDictionary<string, long> counts)
    {
        json.WriteStartObject(name);
        foreach (var x in counts.OrderBy(x => x.Key, StringComparer.Ordinal)) json.WriteNumber(x.Key, x.Value);
        json.WriteEndObject();
    }

    private static void WriteInterval(Utf8JsonWriter json, ParserObservationInterval interval)
    {
        json.WriteStartObject();
        json.WriteNumber("index", interval.Index);
        json.WriteBoolean("closed", interval.Closed);
        json.WriteNumber("completedObservations", interval.CompletedObservations);
        WriteCounts(json, "adapterOutcomes", interval.AdapterOutcomes);
        WriteCounts(json, "coreOutcomes", interval.CoreOutcomes);
        json.WriteNumber("withoutCoreDisposition", interval.WithoutCoreDisposition);
        json.WriteNumber("incompleteIpRecords", interval.IncompleteIpRecords);
        json.WriteEndObject();
    }
}

internal enum ParserProvenanceWriteStatus { Written, InvalidEvidence, WriterFailure }
internal sealed record ParserProvenanceWriteReceipt(ParserProvenanceWriteStatus Status, long Bytes, string? Sha256);

// One job per instance, no queue, no retries, no production call site. The caller
// supplies a detached immutable snapshot from the recorder and a local path.
internal sealed class ParserProvenancePersistence
{
    private readonly object _gate = new();
    private Task<ParserProvenanceWriteReceipt>? _job;

    internal Task<ParserProvenanceWriteReceipt>? TryStart(ParserProvenanceSnapshot snapshot, string destination)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (string.IsNullOrWhiteSpace(destination) || !Path.IsPathFullyQualified(destination))
            throw new ArgumentException("An absolute local destination is required.", nameof(destination));
        lock (_gate)
        {
            if (_job is not null) return null;
            _job = Task.Run(() => Persist(snapshot, destination));
            return _job;
        }
    }

    private static ParserProvenanceWriteReceipt Persist(ParserProvenanceSnapshot snapshot, string destination)
    {
        byte[] bytes;
        try { bytes = ParserProvenanceEncoding.Encode(snapshot); }
        catch (InvalidDataException) { return new(ParserProvenanceWriteStatus.InvalidEvidence, 0, null); }
        string? temporary = null;
        bool ownsTemporary = false;
        try
        {
            string full = Path.GetFullPath(destination);
            string directory = Path.GetDirectoryName(full) ?? throw new IOException("Destination directory required.");
            temporary = Path.Combine(directory, ".carthago-" + Guid.NewGuid().ToString("N") + ".tmp");
            string digest = Convert.ToHexString(SHA256.HashData(bytes));
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                ownsTemporary = true;
                file.Write(bytes);
                file.Flush(flushToDisk: true);
            }
            using (var file = new FileStream(temporary, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (file.Length != bytes.Length || Convert.ToHexString(SHA256.HashData(file)) != digest)
                    throw new IOException("Temporary readback mismatch.");
            }
            File.Move(temporary, full, overwrite: false);
            ownsTemporary = false;
            return new(ParserProvenanceWriteStatus.Written, bytes.Length, digest);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new(ParserProvenanceWriteStatus.WriterFailure, 0, null);
        }
        finally
        {
            if (ownsTemporary && temporary is not null)
            {
                try { File.Delete(temporary); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* orphan is not accepted evidence */ }
            }
        }
    }
}
