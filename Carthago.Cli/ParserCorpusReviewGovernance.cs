// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace Carthago.Cli;

// Synthetic-only governance candidate. No command, evaluator or authority integration.
internal static class ParserCorpusReviewGovernance
{
    internal sealed record SignedReview(byte[] Statement, byte[] Signature);
    internal sealed record Result(string Status, string? ReasonCode, int ReviewedCases)
    {
        internal bool LineageReviewed => false;
        internal bool LabelReviewed => false;
        internal bool HoldoutFrozen => false;
        internal bool ProvenanceVerified => false;
        internal bool CalibrationEstablished => false;
        internal bool DetectionAuthority => false;
        internal bool EvaluationRecorded => false;
    }
    private sealed class Denied(string code, bool blocked = false) : Exception
    { internal string Code { get; } = code; internal bool Blocked { get; } = blocked; }
    private sealed record Reviewer(byte[] Key, long From, long Until, bool Revoked);
    private sealed record Case(string Label, string Partition, string EvidenceHash);
    private sealed record Frozen(string Collector, string ReviewHash);
    private static void Need(bool condition, string code = "SCHEMA_INVALID", bool blocked = false)
    { if (!condition) throw new Denied(code, blocked); }
    private static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static string Digest(JsonElement v)
    {
        var s = Str(v); Need(IsDigest(s)); return s;
    }
    private static bool IsDigest(string? s) => s is { Length: 64 } && s.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F') && s.Any(c => c != '0');
    private static string Str(JsonElement v)
    { Need(v.ValueKind == JsonValueKind.String); return v.GetString()!; }
    private static string Id(JsonElement v)
    {
        string s = Str(v);
        Need(s.Length is >= 1 and <= 128 && s is not ("." or "..") && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'));
        return s;
    }
    private static long Number(JsonElement v)
    {
        Need(v.ValueKind == JsonValueKind.Number && v.GetRawText().All(char.IsAsciiDigit));
        Need(v.TryGetInt64(out long n)); return n;
    }
    private static bool Bool(JsonElement v)
    { Need(v.ValueKind is JsonValueKind.True or JsonValueKind.False); return v.GetBoolean(); }
    private static Dictionary<string, JsonElement> Fields(JsonElement v, params string[] names)
    {
        Need(v.ValueKind == JsonValueKind.Object);
        var d = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var p in v.EnumerateObject()) Need(names.Contains(p.Name, StringComparer.Ordinal) && d.TryAdd(p.Name, p.Value));
        Need(d.Count == names.Length); return d;
    }
    private static JsonElement.ArrayEnumerator Rows(JsonElement v, int maximum)
    {
        Need(v.ValueKind == JsonValueKind.Array); Need(v.GetArrayLength() > 0);
        Need(v.GetArrayLength() <= maximum, "LIMIT_EXCEEDED"); return v.EnumerateArray();
    }
    private static JsonDocument Parse(byte[] bytes, int limit)
    {
        Need(bytes.Length > 0); Need(bytes.Length <= limit, "LIMIT_EXCEEDED");
        // JsonDocument rejects malformed UTF-8/JSON; reject BOM explicitly.
        Need(!bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }), "JSON_INVALID");
        _ = new System.Text.UTF8Encoding(false, true).GetCharCount(bytes);
        return JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
    }
    private static string Pin(byte[] bytes, string? expected)
    {
        Need(!string.IsNullOrEmpty(expected), "PIN_REQUIRED", true);
        Need(IsDigest(expected) && Hash(bytes) == expected, "PIN_MISMATCH"); return expected!;
    }
    // Fixed 64-byte signature makes the statement/signature boundary unambiguous.
    internal static string ReviewDigest(SignedReview review)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(review.Statement); h.AppendData(review.Signature);
        return Convert.ToHexString(h.GetHashAndReset());
    }
    private static byte[] Key(JsonElement value)
    {
        string s = Str(value); Need(s.Length is > 0 and <= 256, "KEY_INVALID");
        byte[] bytes;
        try { bytes = Convert.FromBase64String(s); } catch (FormatException) { throw new Denied("KEY_INVALID"); }
        Need(Convert.ToBase64String(bytes) == s, "KEY_INVALID");
        try
        {
            using var k = ECDsa.Create(); k.ImportSubjectPublicKeyInfo(bytes, out int used);
            Need(used == bytes.Length && k.ExportParameters(false).Curve.Oid.Value == "1.2.840.10045.3.1.7" && k.KeySize == 256, "KEY_INVALID");
            Need(k.ExportSubjectPublicKeyInfo().SequenceEqual(bytes), "KEY_INVALID");
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException) { throw new Denied("KEY_INVALID"); }
        return bytes;
    }
    internal static Result Verify(ParserCorpusByteAdmission.Receipt receipt, byte[] manifest,
        byte[] trust, string? expectedTrust, byte[] freeze, string? expectedFreeze,
        IReadOnlyList<SignedReview> reviews, long trustedUnixSeconds, CancellationToken token = default)
    {
        var timer = Stopwatch.StartNew();
        void Check()
        {
            Need(!token.IsCancellationRequested, "CANCELLED", true);
            Need(timer.Elapsed < TimeSpan.FromSeconds(120), "LIMIT_EXCEEDED");
        }
        try
        {
            Check();
            Need(receipt.Status == "BytesVerified" && receipt.ReasonCode is null && receipt.CaseCount is > 0 and <= 10000 && IsDigest(receipt.ManifestSha256) && IsDigest(receipt.CorpusSha256), "BYTE_ADMISSION_REQUIRED", true);
            Need(manifest.Length <= 8 * 1024 * 1024 && trust.Length <= 256 * 1024 && freeze.Length <= 8 * 1024 * 1024 && reviews.Count <= 10000, "LIMIT_EXCEEDED");
            // Caller supplies quiescent owned buffers and current independent pins, not applicant authority.
            string manifestHash = Pin(manifest, receipt.ManifestSha256), corpusHash = receipt.CorpusSha256!;
            string trustHash = Pin(trust, expectedTrust); _ = Pin(freeze, expectedFreeze);
            using var md = Parse(manifest, 8 * 1024 * 1024);
            var m = Fields(md.RootElement, "schema", "campaignId", "datasetId", "declaredOrigin", "policy", "corpusArtifactId", "artifacts", "cases");
            Need(Str(m["schema"]) == "carthago.parser-rate-admission.v1" && Str(m["policy"]) == "M10.4-core-fault-screen-v1");
            Need(Str(m["declaredOrigin"]) == "Synthetic", "OPERATIONAL_SCOPE_BLOCKED", true);
            string campaign = Id(m["campaignId"]);
            var artifacts = new Dictionary<string, (string Role, string Digest)>(StringComparer.Ordinal);
            var artifactIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in Rows(m["artifacts"], 40000))
            {
                Check(); var a = Fields(row, "artifactId", "role", "relativePath", "bytes", "sha256");
                string id = Id(a["artifactId"]);
                Need(artifactIds.Add(id) && artifacts.TryAdd(id, (Str(a["role"]), Digest(a["sha256"]))));
            }
            Need(artifacts.Count == receipt.ArtifactCount && artifacts.TryGetValue(Id(m["corpusArtifactId"]), out var corp) && corp == ("Corpus", corpusHash), "BYTE_BINDING_MISMATCH");
            var cases = new Dictionary<string, Case>(StringComparer.Ordinal);
            var caseIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in Rows(m["cases"], 10000))
            {
                Check(); var c = Fields(row, "caseId", "independenceGroup", "sessionId", "partition", "label", "sourceRevision", "collectionGroupId", "traceArtifactId", "captureConfigurationArtifactId", "labelEvidenceArtifactId", "completionEventsArtifactId", "windowMappingArtifactId", "collectionRecordArtifactId");
                string id = Id(c["caseId"]), label = Str(c["label"]), partition = Str(c["partition"]);
                Need((label is "Elevation" or "NoElevation") && (partition is "Development" or "Holdout"));
                Need(artifacts.TryGetValue(Id(c["labelEvidenceArtifactId"]), out var ev) && ev.Role == "LabelEvidence", "BYTE_BINDING_MISMATCH");
                Need(caseIds.Add(id) && cases.TryAdd(id, new Case(label, partition, ev.Digest)));
            }
            Need(cases.Count == receipt.CaseCount, "CASE_COVERAGE");
            using var td = Parse(trust, 256 * 1024);
            var t = Fields(td.RootElement, "schema", "campaignId", "protocolId", "issuedAt", "expiresAt", "reviewers");
            Need(Str(t["schema"]) == "carthago.synthetic-review-trust.v1" && Id(t["campaignId"]) == campaign, "TRUST_BINDING");
            string protocol = Id(t["protocolId"]); long issued = Number(t["issuedAt"]), expires = Number(t["expiresAt"]);
            Need(issued <= trustedUnixSeconds && trustedUnixSeconds < expires && expires - issued <= 86400, "TRUST_STALE", true);
            var reviewers = new Dictionary<string, Reviewer>(StringComparer.Ordinal);
            var reviewerIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var row in Rows(t["reviewers"], 128))
            {
                Check(); var r = Fields(row, "reviewerId", "publicKey", "validFrom", "validUntil", "revoked");
                string id = Id(r["reviewerId"]); byte[] key = Key(r["publicKey"]); long from = Number(r["validFrom"]), until = Number(r["validUntil"]);
                Need(from < until && reviewerIds.Add(id) && keys.Add(Hash(key)), "TRUST_AMBIGUOUS");
                reviewers.Add(id, new Reviewer(key, from, until, Bool(r["revoked"])));
            }
            using var fd = Parse(freeze, 8 * 1024 * 1024);
            var f = Fields(fd.RootElement, "schema", "campaignId", "manifestSha256", "corpusSha256", "trustSha256", "protocolId", "frozenAt", "cases");
            Need(Str(f["schema"]) == "carthago.synthetic-review-freeze.v1" && Id(f["campaignId"]) == campaign && Digest(f["manifestSha256"]) == manifestHash && Digest(f["corpusSha256"]) == corpusHash && Digest(f["trustSha256"]) == trustHash && Id(f["protocolId"]) == protocol, "FREEZE_BINDING");
            long frozenAt = Number(f["frozenAt"]);
            Need(issued <= frozenAt && frozenAt <= trustedUnixSeconds, "FREEZE_TIME");
            var frozen = new Dictionary<string, Frozen>(StringComparer.Ordinal);
            var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in Rows(f["cases"], 10000))
            {
                Check(); var x = Fields(row, "caseId", "partition", "label", "collectorId", "lineageGroupId", "reviewSha256");
                string id = Id(x["caseId"]);
                if (!cases.TryGetValue(id, out var c)) throw new Denied("CASE_COVERAGE");
                Need(c.Partition == Str(x["partition"]) && c.Label == Str(x["label"]), "FREEZE_BINDING");
                Need(groups.Add(Id(x["lineageGroupId"])), "LINEAGE_CONFLICT");
                Need(frozen.TryAdd(id, new Frozen(Id(x["collectorId"]), Digest(x["reviewSha256"]))), "CASE_COVERAGE");
            }
            Need(frozen.Count == cases.Count && reviews.Count == cases.Count, "CASE_COVERAGE");
            long totalBytes = 0; var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var review in reviews)
            {
                Check(); Need(review.Statement.Length <= 4096 && review.Signature.Length == 64, "LIMIT_EXCEEDED");
                totalBytes += review.Statement.Length + review.Signature.Length;
                Need(totalBytes <= 32 * 1024 * 1024, "LIMIT_EXCEEDED");
                using var rd = Parse(review.Statement, 4096);
                var r = Fields(rd.RootElement, "schema", "campaignId", "manifestSha256", "corpusSha256", "trustSha256", "protocolId", "caseId", "reviewerId", "label", "labelEvidenceSha256", "reviewedAt", "decision", "rightsConfirmed", "independentReference");
                Need(Str(r["schema"]) == "carthago.synthetic-label-review.v1" && Id(r["campaignId"]) == campaign && Digest(r["manifestSha256"]) == manifestHash && Digest(r["corpusSha256"]) == corpusHash && Digest(r["trustSha256"]) == trustHash && Id(r["protocolId"]) == protocol, "REVIEW_BINDING");
                string id = Id(r["caseId"]), reviewerId = Id(r["reviewerId"]);
                if (!cases.TryGetValue(id, out var c) || !frozen.TryGetValue(id, out var x) || !seen.Add(id)) throw new Denied("CASE_COVERAGE");
                Need(ReviewDigest(review) == x.ReviewHash && Str(r["label"]) == c.Label && Digest(r["labelEvidenceSha256"]) == c.EvidenceHash, "REVIEW_BINDING");
                if (!reviewers.TryGetValue(reviewerId, out var reviewer)) throw new Denied("REVIEWER_UNKNOWN", true);
                Need(!reviewer.Revoked, "REVIEWER_REVOKED", true);
                long reviewedAt = Number(r["reviewedAt"]);
                Need(issued <= reviewedAt && reviewedAt <= frozenAt && reviewer.From <= reviewedAt && reviewedAt < reviewer.Until && trustedUnixSeconds < reviewer.Until, "REVIEW_TIME", true);
                Need(!StringComparer.OrdinalIgnoreCase.Equals(x.Collector, reviewerId), "REVIEW_NOT_INDEPENDENT", true);
                using var k = ECDsa.Create(); k.ImportSubjectPublicKeyInfo(reviewer.Key, out _);
                try { Need(k.VerifyData(review.Statement, review.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), "SIGNATURE_INVALID"); }
                catch (CryptographicException) { throw new Denied("SIGNATURE_INVALID"); }
                Need(Str(r["decision"]) == "Approved" && Bool(r["rightsConfirmed"]) && Bool(r["independentReference"]), "REVIEW_PENDING", true);
            }
            Check(); Need(seen.Count == cases.Count, "CASE_COVERAGE");
            return new Result("SyntheticGovernanceVerified", null, seen.Count);
        }
        catch (Denied e) { return new Result(e.Blocked ? "Blocked" : "Rejected", e.Code, 0); }
        catch (JsonException) { return new Result("Rejected", "JSON_INVALID", 0); }
        catch (System.Text.DecoderFallbackException) { return new Result("Rejected", "JSON_INVALID", 0); }
        catch (CryptographicException) { return new Result("Rejected", "KEY_OR_SIGNATURE_INVALID", 0); }
    }
}
