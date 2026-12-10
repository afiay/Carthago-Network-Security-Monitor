// SPDX-License-Identifier: MIT
using System.Security.Cryptography;

namespace Carthago.Services;

internal enum ParserRecoveryStatus
{
    InvalidRequest, Missing, UnpinnedDestination, OrphanPreserved, InvalidReceipt,
    UnsupportedArtifact, LengthMismatch, DigestMismatch, ExactPinnedBytes, ReadFailure
}

// A read-only observation, never an acceptance or a recovered writer receipt.
internal static class ParserProvenanceRecovery
{
    // Controlled, quiescent private directory only. No directory discovery, no
    // rename/delete/retry, and no authority inferred from artifact bytes.
    internal static ParserRecoveryStatus Inspect(string root, string leaf,
        ParserProvenanceWriteReceipt? expected = null)
    {
        if (string.IsNullOrWhiteSpace(root) || !Path.IsPathFullyQualified(root) ||
            !ValidLeaf(leaf)) return ParserRecoveryStatus.InvalidRequest;
        bool orphan = IsOrphan(leaf);
        if (!orphan && !leaf.EndsWith(".json", StringComparison.Ordinal))
            return ParserRecoveryStatus.InvalidRequest;
        if (orphan && expected is not null) return ParserRecoveryStatus.InvalidRequest;
        string? digest = expected?.Sha256;
        if (expected is not null && (expected.Status != ParserProvenanceWriteStatus.Written ||
            expected.Bytes <= 0 || expected.Bytes > ParserProvenanceEncoding.MaximumBytes ||
            digest is null || digest.Length != 64 ||
            !digest.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F')))
            return ParserRecoveryStatus.InvalidReceipt;
        try
        {
            var rootAttributes = File.GetAttributes(root);
            if ((rootAttributes & FileAttributes.Directory) == 0 ||
                (rootAttributes & FileAttributes.ReparsePoint) != 0)
                return ParserRecoveryStatus.UnsupportedArtifact;
            string path = Path.Combine(root, leaf);
            FileAttributes attributes;
            try { attributes = File.GetAttributes(path); }
            catch (FileNotFoundException) { return ParserRecoveryStatus.Missing; }
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
                return ParserRecoveryStatus.UnsupportedArtifact;
            if (orphan) return ParserRecoveryStatus.OrphanPreserved;
            if (expected is null) return ParserRecoveryStatus.UnpinnedDestination;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length != expected.Bytes) return ParserRecoveryStatus.LengthMismatch;
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[65536];
            long remaining = expected.Bytes;
            while (remaining > 0)
            {
                int read = stream.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
                if (read == 0) return ParserRecoveryStatus.LengthMismatch;
                hash.AppendData(buffer, 0, read);
                remaining -= read;
            }
            if (stream.ReadByte() != -1 || stream.Length != expected.Bytes)
                return ParserRecoveryStatus.LengthMismatch;
            return Convert.ToHexString(hash.GetHashAndReset()) == expected.Sha256
                ? ParserRecoveryStatus.ExactPinnedBytes : ParserRecoveryStatus.DigestMismatch;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return ParserRecoveryStatus.ReadFailure;
        }
    }

    private static bool ValidLeaf(string leaf)
    {
        if (string.IsNullOrEmpty(leaf) || leaf.Length > 128 || leaf.EndsWith('.') ||
            !leaf.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '.' or '-' or '_'))
            return false;
        string stem = leaf.Split('.')[0].ToUpperInvariant();
        return stem is not ("CON" or "PRN" or "AUX" or "NUL") &&
            !(stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) ||
                stem.StartsWith("LPT", StringComparison.Ordinal)) && char.IsAsciiDigit(stem[3]));
    }

    private static bool IsOrphan(string leaf) => leaf.Length == 46 &&
        leaf.StartsWith(".carthago-", StringComparison.Ordinal) &&
        leaf.EndsWith(".tmp", StringComparison.Ordinal) &&
        leaf.AsSpan(10, 32).ToString().All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
