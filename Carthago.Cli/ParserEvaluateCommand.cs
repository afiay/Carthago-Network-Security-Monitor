// SPDX-License-Identifier: MIT
using Carthago.Services;

namespace Carthago.Cli;

// Offline, explicitly supplied corpus only. Never publishes a detection event.
internal static class ParserEvaluateCommand
{
    internal sealed record Options(string CorpusPath, string ExpectedSha256, string OutputPath);

    internal static bool TryParse(string[] command, out Options? options)
    {
        options = null;
        if (command is not ["parser", "evaluate", "--corpus", var corpus,
                "--sha256", var hash, "--output", var destination] ||
            !PathArgument(corpus) || !PathArgument(destination) ||
            hash.Length != 64 || !hash.All(Uri.IsHexDigit))
            return false;
        options = new(corpus, hash, destination);
        return true;
    }

    private static bool PathArgument(string value) =>
        !string.IsNullOrWhiteSpace(value) && !value.StartsWith("--", StringComparison.Ordinal);

    internal static void Evaluate(Options options, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        string input = Path.GetFullPath(options.CorpusPath);
        string destination = Path.GetFullPath(options.OutputPath);
        string directory = Path.GetDirectoryName(destination)
            ?? throw new IOException("Output directory is required.");
        if (!Directory.Exists(directory) || File.Exists(destination) || Directory.Exists(destination))
            throw new IOException("Output must be a new file in an existing directory.");

        // Reject direct directory/device/reparse-point inputs. The caller must
        // use ordinary local files in a trusted directory; this is not a sandbox.
        if ((File.GetAttributes(input) & (FileAttributes.Directory |
            FileAttributes.Device | FileAttributes.ReparsePoint)) != 0)
            throw new IOException("Expected an ordinary corpus file.");

        byte[] report;
        using (var stream = new FileStream(input, FileMode.Open, FileAccess.Read,
                   FileShare.Read, 8192, FileOptions.SequentialScan))
        {
            if (stream.Length > ParserRateCorpus.MaximumBytes)
                throw new InvalidDataException("Corpus exceeds the byte limit.");
            // Core also bounds actual bytes read and verifies the caller's digest.
            var receipt = ParserRateCorpus.ReadAndEvaluate(stream, options.ExpectedSha256);
            token.ThrowIfCancellationRequested();
            report = ParserRateCorpus.SerializeReceipt(receipt);
        }

        token.ThrowIfCancellationRequested();
        string temporary = Path.Combine(directory, ".carthago-parser-" + Guid.NewGuid().ToString("N") + ".tmp");
        bool ownsTemporary = false;
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                ownsTemporary = true;
                stream.Write(report);
                stream.Flush(flushToDisk: true);
            }
            token.ThrowIfCancellationRequested();
            // Publish only a complete receipt, never replace an existing target.
            // Cancellation after this commit point does not revoke publication.
            File.Move(temporary, destination, overwrite: false);
            ownsTemporary = false;
        }
        finally
        {
            if (ownsTemporary)
                File.Delete(temporary);
        }
    }
}
