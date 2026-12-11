// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Carthago.Cli;

// Synthetic-only extension of D2A. No evaluator, filesystem or authority integration.
internal static class ParserCorpusGovernanceContinuity
{
    internal sealed record TrustVersion(byte[] Statement, string? ExpectedSha256);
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
    private sealed record KeyState(string KeyHash, long From, long Until, bool Revoked);
    private sealed record TrustState(string Campaign, string Protocol, long Issued, Dictionary<string, KeyState> Reviewers);
    private const int MiB = 1024 * 1024;
    private static void Need(bool condition, string code = "SCHEMA_INVALID", bool blocked = false)
    { if (!condition) throw new Denied(code, blocked); }
    private static string Hash(byte[] value) => Convert.ToHexString(SHA256.HashData(value));
    private static bool IsHash(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F') && value.Any(c => c != '0');
    private static string Pin(byte[] value, string? expected)
    {
        Need(!string.IsNullOrEmpty(expected), "PIN_REQUIRED", true);
        Need(IsHash(expected) && Hash(value) == expected, "PIN_MISMATCH"); return expected!;
    }
    private static string Str(JsonElement value)
    { Need(value.ValueKind == JsonValueKind.String); return value.GetString()!; }
    private static string Id(JsonElement value)
    {
        string s = Str(value);
        Need(s.Length is >= 1 and <= 128 && s is not ("." or "..") && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'));
        return s;
    }
    private static string Digest(JsonElement value)
    { string s = Str(value); Need(IsHash(s)); return s; }
    private static long Number(JsonElement value)
    { Need(value.ValueKind == JsonValueKind.Number && value.GetRawText().All(char.IsAsciiDigit)); Need(value.TryGetInt64(out long n)); return n; }
    private static bool Bool(JsonElement value)
    { Need(value.ValueKind is JsonValueKind.True or JsonValueKind.False); return value.GetBoolean(); }
    private static Dictionary<string, JsonElement> Fields(JsonElement value, params string[] names)
    {
        Need(value.ValueKind == JsonValueKind.Object);
        var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var p in value.EnumerateObject()) Need(names.Contains(p.Name, StringComparer.Ordinal) && fields.TryAdd(p.Name, p.Value));
        Need(fields.Count == names.Length); return fields;
    }
    private static JsonElement.ArrayEnumerator Rows(JsonElement value, int max, bool empty = false)
    {
        Need(value.ValueKind == JsonValueKind.Array && (empty || value.GetArrayLength() > 0));
        Need(value.GetArrayLength() <= max, "LIMIT_EXCEEDED"); return value.EnumerateArray();
    }
    private static JsonDocument Parse(byte[] value)
    {
        Need(value.Length > 0); Need(!value.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }), "JSON_INVALID");
        _ = new UTF8Encoding(false, true).GetCharCount(value);
        return JsonDocument.Parse(value, new JsonDocumentOptions { MaxDepth = 16 });
    }
    // The independently pinned history is the ASCII uppercase snapshot hashes in order,
    // each followed by LF, including the last. No self-authorizing chain.
    internal static string HistoryDigest(IEnumerable<string> pins) => Hash(Encoding.ASCII.GetBytes(string.Concat(pins.Select(p => p + "\n"))));
    private static string KeyIdentity(JsonElement value)
    {
        string text = Str(value); Need(text.Length is > 0 and <= 256, "KEY_INVALID");
        byte[] raw = Convert.FromBase64String(text);
        Need(Convert.ToBase64String(raw) == text, "KEY_INVALID");
        using var key = ECDsa.Create(); key.ImportSubjectPublicKeyInfo(raw, out int used);
        Need(used == raw.Length && key.KeySize == 256 && key.ExportParameters(false).Curve.Oid.Value == "1.2.840.10045.3.1.7" && key.ExportSubjectPublicKeyInfo().SequenceEqual(raw), "KEY_INVALID");
        return Hash(raw);
    }
    private static TrustState Trust(byte[] raw, long now, Action check)
    {
        using var doc = Parse(raw);
        var f = Fields(doc.RootElement, "schema", "campaignId", "protocolId", "issuedAt", "expiresAt", "reviewers");
        Need(Str(f["schema"]) == "carthago.synthetic-review-trust.v1", "TRUST_BINDING");
        long issued = Number(f["issuedAt"]), expires = Number(f["expiresAt"]);
        Need(issued <= now && issued < expires && expires - issued <= 86400, "TRUST_HISTORY_TIME");
        var states = new Dictionary<string, KeyState>(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in Rows(f["reviewers"], 128))
        {
            check(); var r = Fields(row, "reviewerId", "publicKey", "validFrom", "validUntil", "revoked");
            string id = Id(r["reviewerId"]), key = KeyIdentity(r["publicKey"]);
            long from = Number(r["validFrom"]), until = Number(r["validUntil"]);
            Need(from < until && ids.Add(id) && keys.Add(key), "TRUST_AMBIGUOUS");
            states.Add(id, new KeyState(key, from, until, Bool(r["revoked"])));
        }
        return new TrustState(Id(f["campaignId"]), Id(f["protocolId"]), issued, states);
    }
    private static void CheckHistory(TrustVersion[] versions, string? historyPin, string? headPin, long now, Action check)
    {
        var pins = new List<string>(versions.Length);
        foreach (var version in versions) { check(); pins.Add(Pin(version.Statement, version.ExpectedSha256)); }
        Need(!string.IsNullOrEmpty(historyPin) && !string.IsNullOrEmpty(headPin), "PIN_REQUIRED", true);
        Need(IsHash(historyPin) && HistoryDigest(pins) == historyPin && pins[^1] == headPin, "TRUST_HISTORY_PIN_MISMATCH");
        TrustState? prior = null;
        var everKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var version in versions)
        {
            check(); TrustState current = Trust(version.Statement, now, check);
            if (prior is not null)
            {
                Need(current.Campaign == prior.Campaign && current.Protocol == prior.Protocol, "TRUST_BINDING");
                Need(current.Issued > prior.Issued, "TRUST_HISTORY_TIME");
                // No dropping tombstones, renaming or re-enabling revoked reviewers.
                foreach (var old in prior.Reviewers)
                {
                    check();
                    if (!current.Reviewers.TryGetValue(old.Key, out var next)) throw new Denied("REVIEWER_REMOVED");
                    Need(!old.Value.Revoked || (next.Revoked && next.KeyHash == old.Value.KeyHash), "REVOCATION_ROLLBACK");
                    if (next.KeyHash == old.Value.KeyHash)
                        Need(next.From == old.Value.From && next.Until == old.Value.Until, "KEY_WINDOW_CHANGED");
                    else
                        Need(!old.Value.Revoked && !next.Revoked && old.Value.Until <= current.Issued && next.From >= current.Issued, "KEY_ROTATION_OVERLAP");
                }
            }
            foreach (var item in current.Reviewers)
            {
                check();
                if (prior is not null && prior.Reviewers.TryGetValue(item.Key, out var old) && old.KeyHash == item.Value.KeyHash) continue;
                if (prior is not null) Need(item.Value.From >= current.Issued, "KEY_BACKDATED");
                Need(everKeys.Add(item.Value.KeyHash), "KEY_REUSED");
            }
            prior = current;
        }
    }
    private static void CheckLineage(byte[] manifest, byte[] freeze, byte[] lineage, byte[] registry, string registryHash, string corpusHash, Action check)
    {
        using var md = Parse(manifest); using var fd = Parse(freeze); using var ld = Parse(lineage); using var rd = Parse(registry);
        var m = md.RootElement; var f = fd.RootElement;
        var h = Fields(rd.RootElement, "schema", "retainedDigests");
        Need(Str(h["schema"]) == "carthago.synthetic-lineage-registry.v1", "LINEAGE_BINDING");
        var used = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in Rows(h["retainedDigests"], 20000, empty: true))
        { check(); Need(used.Add(Digest(row)), "LINEAGE_CONFLICT"); }
        var l = Fields(ld.RootElement, "schema", "campaignId", "manifestSha256", "corpusSha256", "freezeSha256", "registrySha256", "cases");
        Need(Str(l["schema"]) == "carthago.synthetic-lineage-bindings.v1" && Id(l["campaignId"]) == Id(m.GetProperty("campaignId")) && Digest(l["manifestSha256"]) == Hash(manifest) && Digest(l["corpusSha256"]) == corpusHash && Digest(l["freezeSha256"]) == Hash(freeze) && Digest(l["registrySha256"]) == registryHash, "LINEAGE_BINDING");
        var artifacts = new Dictionary<string, (string Role, string Digest)>(StringComparer.Ordinal);
        foreach (var row in Rows(m.GetProperty("artifacts"), 40000))
        { check(); Need(artifacts.TryAdd(Id(row.GetProperty("artifactId")), (Str(row.GetProperty("role")), Digest(row.GetProperty("sha256")))), "LINEAGE_BINDING"); }
        var cases = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var row in Rows(m.GetProperty("cases"), 10000))
        { check(); Need(cases.TryAdd(Id(row.GetProperty("caseId")), row), "CASE_COVERAGE"); }
        var groups = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var row in Rows(f.GetProperty("cases"), 10000))
        { check(); Need(groups.TryAdd(Id(row.GetProperty("caseId")), Id(row.GetProperty("lineageGroupId"))), "CASE_COVERAGE"); }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in Rows(l["cases"], 10000))
        {
            check(); var x = Fields(row, "caseId", "partition", "sessionId", "sourceRevision", "collectionGroupId", "lineageGroupId", "rootSha256", "traceSha256", "completionEventsSha256", "windowMappingSha256", "collectionRecordSha256");
            string id = Id(x["caseId"]);
            if (!cases.TryGetValue(id, out var c) || !groups.TryGetValue(id, out var group) || !seen.Add(id)) throw new Denied("CASE_COVERAGE");
            foreach (string field in new[] { "partition", "sessionId", "sourceRevision", "collectionGroupId" })
                Need(Str(x[field]) == Str(c.GetProperty(field)), "LINEAGE_BINDING");
            Need(Id(x["lineageGroupId"]) == group, "LINEAGE_BINDING");
            string root = Digest(x["rootSha256"]);
            var local = new HashSet<string>(StringComparer.Ordinal);
            foreach (var (reference, role, field) in new[] { ("traceArtifactId", "Trace", "traceSha256"), ("completionEventsArtifactId", "CompletionEvents", "completionEventsSha256"), ("windowMappingArtifactId", "WindowMapping", "windowMappingSha256"), ("collectionRecordArtifactId", "CollectionRecord", "collectionRecordSha256") })
            {
                Need(artifacts.TryGetValue(Id(c.GetProperty(reference)), out var artifact) && artifact.Role == role && artifact.Digest == Digest(x[field]), "LINEAGE_BINDING");
                Need(local.Add(artifact.Digest), "LINEAGE_CONFLICT");
            }
            // Same-case root may equal its own artifact, but nothing crosses independent cases or retained datasets.
            local.Add(root);
            foreach (string digest in local) Need(used.Add(digest), "LINEAGE_CONFLICT");
        }
        Need(seen.Count == cases.Count && groups.Count == cases.Count, "CASE_COVERAGE");
    }
    internal static Result Verify(ParserCorpusByteAdmission.Receipt receipt, byte[] manifest,
        IReadOnlyList<TrustVersion> history, string? historyPin, string? headPin,
        byte[] freeze, string? freezePin, IReadOnlyList<ParserCorpusReviewGovernance.SignedReview> reviews,
        byte[] lineage, string? lineagePin, byte[] registry, string? registryPin,
        long trustedUnixSeconds, CancellationToken token = default)
    {
        var timer = Stopwatch.StartNew();
        void Check()
        { Need(!token.IsCancellationRequested, "CANCELLED", true); Need(timer.Elapsed < TimeSpan.FromSeconds(120), "LIMIT_EXCEEDED"); }
        try
        {
            Check();
            Need(history.Count > 0, "PIN_REQUIRED", true);
            Need(history.Count <= 16 && manifest.Length <= 8 * MiB && freeze.Length <= 8 * MiB && lineage.Length <= 8 * MiB && registry.Length <= 2 * MiB && reviews.Count <= 10000, "LIMIT_EXCEEDED");
            // Bounded private copies. Caller-owned collections must remain quiescent during intake.
            var snapshots = new List<TrustVersion>(history.Count);
            foreach (var version in history)
            { Check(); Need(version.Statement.Length <= 256 * 1024, "LIMIT_EXCEEDED"); snapshots.Add(new TrustVersion((byte[])version.Statement.Clone(), version.ExpectedSha256)); }
            long bytes = 0;
            var statements = new List<ParserCorpusReviewGovernance.SignedReview>(reviews.Count);
            foreach (var review in reviews)
            {
                Check(); Need(review.Statement.Length <= 4096 && review.Signature.Length == 64, "LIMIT_EXCEEDED");
                bytes += review.Statement.Length + review.Signature.Length; Need(bytes <= 32 * MiB, "LIMIT_EXCEEDED");
                statements.Add(new((byte[])review.Statement.Clone(), (byte[])review.Signature.Clone()));
            }
            manifest = (byte[])manifest.Clone(); freeze = (byte[])freeze.Clone(); lineage = (byte[])lineage.Clone(); registry = (byte[])registry.Clone();
            _ = Pin(lineage, lineagePin); string rp = Pin(registry, registryPin);
            var versions = snapshots.ToArray(); CheckHistory(versions, historyPin, headPin, trustedUnixSeconds, Check);
            Check();
            var result = ParserCorpusReviewGovernance.Verify(receipt, manifest, versions[^1].Statement, headPin, freeze, freezePin, statements, trustedUnixSeconds, token);
            Check();
            if (result.Status != "SyntheticGovernanceVerified") return new Result(result.Status, result.ReasonCode, 0);
            CheckLineage(manifest, freeze, lineage, registry, rp, receipt.CorpusSha256!, Check);
            Check(); return new Result("SyntheticContinuityVerified", null, result.ReviewedCases);
        }
        catch (Denied e) { return new Result(e.Blocked ? "Blocked" : "Rejected", e.Code, 0); }
        catch (JsonException) { return new Result("Rejected", "JSON_INVALID", 0); }
        catch (DecoderFallbackException) { return new Result("Rejected", "JSON_INVALID", 0); }
        catch (FormatException) { return new Result("Rejected", "KEY_INVALID", 0); }
        catch (CryptographicException) { return new Result("Rejected", "KEY_INVALID", 0); }
        catch (ArgumentException) { return new Result("Rejected", "KEY_INVALID", 0); }
    }
}
