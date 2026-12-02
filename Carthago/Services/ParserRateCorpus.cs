// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace Carthago.Services;

// Offline interchange only. A matching corpus hash establishes byte identity,
// not the accuracy of its declared provenance or labels. No detector authority.
internal sealed record ParserRateCorpusReceipt(string CorpusSha256, string DatasetId,
    string DeclaredOrigin, int CaseCount, ParserEvaluationReport Evaluation);

internal static class ParserRateCorpus
{
    internal const int MaximumBytes = 8 * 1024 * 1024;
    internal const string Schema = "carthago.parser-rate-corpus.v1";
    internal const string Policy = "M10.4-core-fault-screen-v1";

    // Consume a caller-owned stream without closing it, including nonseekable
    // streams. Read at most the configured limit plus one byte.
    internal static ParserRateCorpusReceipt ReadAndEvaluate(Stream input, string expectedSha256)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!IsHex(expectedSha256, 64))
            throw new ArgumentException("Expected SHA256 is required.", nameof(expectedSha256));
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            int remaining = MaximumBytes + 1 - (int)buffer.Length;
            int read = input.Read(chunk, 0, Math.Min(chunk.Length, remaining));
            if (read == 0) break;
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaximumBytes)
                throw new InvalidDataException("Corpus exceeds the byte limit.");
        }

        byte[] bytes = buffer.ToArray();
        string actual = Convert.ToHexString(SHA256.HashData(bytes));
        if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Corpus SHA256 mismatch.");

        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
            var root = Fields(document.RootElement, "schema", "policy", "windowDurationSeconds",
                "datasetId", "declaredOrigin", "cases");
            if (String(root["schema"]) != Schema || String(root["policy"]) != Policy ||
                Integer(root["windowDurationSeconds"]) != 300)
                throw new InvalidDataException("Unsupported corpus schema, policy or interval duration.");
            string dataset = Identifier(root["datasetId"]);
            string origin = String(root["declaredOrigin"]);
            if (origin is not ("Synthetic" or "ControlledCapture"))
                throw new InvalidDataException("Unknown declared corpus origin.");
            var items = root["cases"];
            if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() == 0 ||
                items.GetArrayLength() > ParserRateEvaluation.MaximumCases)
                throw new InvalidDataException("Invalid corpus case population.");

            var cases = new List<ParserEvaluationCase>(items.GetArrayLength());
            var sessions = new HashSet<Guid>();
            var traces = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in items.EnumerateArray())
            {
                var fields = Fields(item, "caseId", "independenceGroup", "partition", "label",
                    "sessionId", "sourceRevision", "traceSha256", "labelEvidenceSha256",
                    "captureConfigurationSha256", "windows");
                string session = String(fields["sessionId"]);
                if (!Guid.TryParseExact(session, "D", out var sessionId) || sessionId == Guid.Empty ||
                    !sessions.Add(sessionId))
                    throw new InvalidDataException("Invalid or repeated declared session identity.");
                RequireHex(fields["sourceRevision"], 40);
                string trace = RequireHex(fields["traceSha256"], 64);
                RequireHex(fields["labelEvidenceSha256"], 64);
                RequireHex(fields["captureConfigurationSha256"], 64);
                if (!traces.Add(trace))
                    throw new InvalidDataException("Repeated declared source trace digest.");

                var windows = fields["windows"];
                if (windows.ValueKind != JsonValueKind.Array ||
                    windows.GetArrayLength() != ParserRateDiagnostics.RequiredBaselineWindows + 1)
                    throw new InvalidDataException("Invalid evaluation window population.");
                var intervals = new List<ParserObservationInterval>(windows.GetArrayLength());
                foreach (var window in windows.EnumerateArray())
                {
                    var w = Fields(window, "index", "closed", "completedObservations",
                        "adapterOutcomes", "coreOutcomes", "withoutCoreDisposition", "incompleteIpRecords");
                    intervals.Add(new ParserObservationInterval(Integer(w["index"]), Boolean(w["closed"]),
                        Integer(w["completedObservations"]), Counts<NpcapParseOutcomeKind>(w["adapterOutcomes"]),
                        Counts<PortableFrameOutcomeKind>(w["coreOutcomes"]),
                        Integer(w["withoutCoreDisposition"]), Integer(w["incompleteIpRecords"])));
                }
                cases.Add(new ParserEvaluationCase(Identifier(fields["caseId"]),
                    Identifier(fields["independenceGroup"]),
                    NamedEnum<ParserEvaluationPartition>(fields["partition"]),
                    NamedEnum<ParserEvaluationLabel>(fields["label"]), intervals));
            }

            return new ParserRateCorpusReceipt(actual, dataset, origin, cases.Count,
                ParserRateEvaluation.Evaluate(cases));
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Malformed corpus JSON.", error);
        }
        catch (ArgumentException error)
        {
            throw new InvalidDataException("Invalid corpus evaluation units.", error);
        }
    }

    // Stable property ordering and explicit null metrics. No generated time,
    // paths, per-case labels, payloads or environment-specific fields.
    internal static byte[] SerializeReceipt(ParserRateCorpusReceipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "carthago.parser-rate-report.v1",
            policy = Policy,
            corpusSha256 = receipt.CorpusSha256,
            datasetId = receipt.DatasetId,
            declaredOrigin = receipt.DeclaredOrigin,
            caseCount = receipt.CaseCount,
            provenanceVerified = false,
            calibrationEstablished = false,
            detectionAuthority = false,
            development = Metrics(receipt.Evaluation.Development),
            holdout = Metrics(receipt.Evaluation.Holdout)
        });
    }

    private static object Metrics(ParserEvaluationMetrics value) => new
    {
        truePositive = value.TruePositive,
        falsePositive = value.FalsePositive,
        trueNegative = value.TrueNegative,
        falseNegative = value.FalseNegative,
        abstainedPositive = value.AbstainedPositive,
        abstainedNegative = value.AbstainedNegative,
        total = value.Total,
        compared = value.Compared,
        coverage = value.Coverage,
        precision = value.Precision,
        sensitivity = value.Sensitivity,
        comparedSensitivity = value.ComparedSensitivity,
        falsePositiveRate = value.FalsePositiveRate,
        negativeCoverage = value.NegativeCoverage
    };

    private static Dictionary<string, JsonElement> Fields(JsonElement element, params string[] expected)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Expected JSON object.");
        var allowed = new HashSet<string>(expected, StringComparer.Ordinal);
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var field in element.EnumerateObject())
        {
            if (!allowed.Contains(field.Name) || !result.TryAdd(field.Name, field.Value))
                throw new InvalidDataException("Unknown or duplicate corpus field.");
        }
        if (result.Count != allowed.Count)
            throw new InvalidDataException("Missing required corpus field.");
        return result;
    }

    private static IReadOnlyDictionary<string, long> Counts<T>(JsonElement element) where T : struct, Enum
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Expected outcome count object.");
        var result = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var field in element.EnumerateObject())
        {
            if (!Enum.TryParse<T>(field.Name, out var kind) || !Enum.IsDefined(kind) ||
                kind.ToString() != field.Name || !result.TryAdd(field.Name, Integer(field.Value)))
                throw new InvalidDataException("Unknown or duplicate outcome count.");
        }
        // Keep negative/inconsistent integer populations intact so the actual
        // engine can abstain; never repair or silently omit invalid accounting.
        return result;
    }

    private static T NamedEnum<T>(JsonElement element) where T : struct, Enum
    {
        string name = String(element);
        if (!Enum.TryParse<T>(name, out var value) || !Enum.IsDefined(value) || value.ToString() != name)
            throw new InvalidDataException("Unknown named enumeration.");
        return value;
    }

    private static string String(JsonElement element) => element.ValueKind == JsonValueKind.String
        ? element.GetString()! : throw new InvalidDataException("Expected JSON string.");

    private static long Integer(JsonElement element) =>
        element.ValueKind == JsonValueKind.Number && element.TryGetInt64(out long value)
            ? value : throw new InvalidDataException("Expected signed 64-bit integer.");

    private static bool Boolean(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => throw new InvalidDataException("Expected JSON boolean.")
    };

    private static string Identifier(JsonElement element)
    {
        string id = String(element);
        if (id.Length is < 1 or > 128)
            throw new InvalidDataException("Invalid identifier length.");
        foreach (char c in id)
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
                throw new InvalidDataException("Invalid identifier character.");
        return id;
    }

    private static bool IsHex(string? value, int length)
    {
        if (value is null || value.Length != length) return false;
        foreach (char c in value) if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    private static string RequireHex(JsonElement element, int length)
    {
        string value = String(element);
        if (!IsHex(value, length)) throw new InvalidDataException("Invalid declared digest or revision.");
        return value;
    }
}
