// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using System.Text.Json;
using Carthago.Cli;
using Xunit;

namespace Carthago.Cli.Tests;

public sealed class ParserEvaluateCommandTests
{
    private sealed class Workspace : IDisposable
    {
        internal string DirectoryPath { get; } = Path.Combine(Path.GetTempPath(), "Carthago-parser-" + Guid.NewGuid().ToString("N"));
        internal string Corpus => Path.Combine(DirectoryPath, "corpus.json");
        internal string Report => Path.Combine(DirectoryPath, "report.json");
        internal Workspace() => Directory.CreateDirectory(DirectoryPath);
        public void Dispose() => Directory.Delete(DirectoryPath, recursive: true);
    }

    private static byte[] ValidCorpus() => JsonSerializer.SerializeToUtf8Bytes(new
    {
        schema = "carthago.parser-rate-corpus.v1",
        policy = "M10.4-core-fault-screen-v1",
        windowDurationSeconds = 300,
        datasetId = "cli-synthetic-fixture",
        declaredOrigin = "Synthetic",
        cases = new[] { new
        {
            caseId = "case-1", independenceGroup = "group-1", partition = "Development", label = "NoElevation",
            sessionId = "10000000-0000-0000-0000-000000000001",
            sourceRevision = new string('a', 40), traceSha256 = new string('b', 64),
            labelEvidenceSha256 = new string('c', 64), captureConfigurationSha256 = new string('d', 64),
            windows = Enumerable.Range(0, 7).Select(index => new
            {
                index, closed = true, completedObservations = 100,
                adapterOutcomes = new { Parsed = 100 }, coreOutcomes = new { RecordProduced = 100 },
                withoutCoreDisposition = 0, incompleteIpRecords = 0
            }).ToArray()
        }}
    });

    private static string WriteCorpus(Workspace workspace, byte[]? bytes = null)
    {
        bytes ??= ValidCorpus();
        File.WriteAllBytes(workspace.Corpus, bytes);
        return Convert.ToHexString(SHA256.HashData(bytes));
    }

    private static string[] Arguments(string input, string hash, string output) =>
        new[] { "parser", "evaluate", "--corpus", input, "--sha256", hash, "--output", output, "--json" };

    private static async Task<(int Code, string Out, string Error)> Run(string[] args, CancellationToken token = default)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        int code = await CliApplication.RunAsync(args, output, error, token);
        return (code, output.ToString(), error.ToString());
    }

    private static void AssertFailure((int Code, string Out, string Error) result, int expected, string errorCode)
    {
        Assert.Equal(expected, result.Code);
        Assert.Empty(result.Out);
        using var document = JsonDocument.Parse(result.Error);
        Assert.Equal(errorCode, document.RootElement.GetProperty("error").GetString());
    }

    private static void AssertNoReport(Workspace workspace)
    {
        Assert.False(File.Exists(workspace.Report));
        Assert.Empty(Directory.GetFiles(workspace.DirectoryPath, ".carthago-parser-*.tmp"));
    }

    [Fact]
    public async Task ValidCorpusProducesDeterministicNonAuthoritativeReceipt()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace);
        var result = await Run(Arguments(workspace.Corpus, hash, workspace.Report));
        Assert.Equal(CliApplication.Success, result.Code);
        Assert.Empty(result.Error);
        using (var status = JsonDocument.Parse(result.Out))
            Assert.True(status.RootElement.GetProperty("reportWritten").GetBoolean());
        byte[] first = File.ReadAllBytes(workspace.Report);
        using var receipt = JsonDocument.Parse(first);
        var root = receipt.RootElement;
        Assert.Equal("carthago.parser-rate-report.v1", root.GetProperty("schema").GetString());
        Assert.Equal(hash, root.GetProperty("corpusSha256").GetString());
        Assert.False(root.GetProperty("provenanceVerified").GetBoolean());
        Assert.False(root.GetProperty("calibrationEstablished").GetBoolean());
        Assert.False(root.GetProperty("detectionAuthority").GetBoolean());
        Assert.Equal(1, root.GetProperty("development").GetProperty("trueNegative").GetInt64());
        Assert.Equal(0, root.GetProperty("holdout").GetProperty("total").GetInt64());
        string second = Path.Combine(workspace.DirectoryPath, "second.json");
        Assert.Equal(CliApplication.Success, (await Run(Arguments(workspace.Corpus, hash.ToLowerInvariant(), second))).Code);
        Assert.Equal(first, File.ReadAllBytes(second));
        Assert.Empty(Directory.GetFiles(workspace.DirectoryPath, ".carthago-parser-*.tmp"));
    }

    [Fact]
    public async Task InvalidArgumentsFailBeforeFileAccess()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace);
        var valid = Arguments(workspace.Corpus, hash, workspace.Report);
        foreach (var args in new[]
        {
            new[] { "parser", "evaluate", "--json" },
            Arguments(workspace.Corpus, new string('g', 64), workspace.Report),
            Arguments(workspace.Corpus, "abc", workspace.Report),
            Arguments(workspace.Corpus, hash, "--output"),
            valid[..^1].Concat(new[] { "--output", workspace.Report, "--json" }).ToArray()
        })
            AssertFailure(await Run(args), CliApplication.UsageError, "invalid_usage");
        AssertNoReport(workspace);
    }

    [Fact]
    public async Task WrongDigestDoesNotPublish()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace);
        string wrong = (hash[0] == '0' ? "1" : "0") + hash[1..];
        AssertFailure(await Run(Arguments(workspace.Corpus, wrong, workspace.Report)), CliApplication.DataError, "data_or_runtime_error");
        AssertNoReport(workspace);
    }

    [Fact]
    public async Task MalformedCorpusWithMatchingDigestDoesNotPublish()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace, "{"u8.ToArray());
        AssertFailure(await Run(Arguments(workspace.Corpus, hash, workspace.Report)), CliApplication.DataError, "data_or_runtime_error");
        AssertNoReport(workspace);
    }

    [Fact]
    public async Task ExistingReportIsNeverReplaced()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace);
        File.WriteAllText(workspace.Report, "preserve me");
        AssertFailure(await Run(Arguments(workspace.Corpus, hash, workspace.Report)), CliApplication.DataError, "data_or_runtime_error");
        Assert.Equal("preserve me", File.ReadAllText(workspace.Report));
        Assert.Empty(Directory.GetFiles(workspace.DirectoryPath, ".carthago-parser-*.tmp"));
    }

    [Fact]
    public async Task InputCannotBeItsOwnOutput()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace);
        AssertFailure(await Run(Arguments(workspace.Corpus, hash, workspace.Corpus)), CliApplication.DataError, "data_or_runtime_error");
        Assert.Equal(hash, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(workspace.Corpus))));
        AssertNoReport(workspace);
    }

    [Fact]
    public async Task MissingInputDoesNotPublish()
    {
        using var workspace = new Workspace();
        AssertFailure(await Run(Arguments(workspace.Corpus, new string('a', 64), workspace.Report)), CliApplication.DataError, "data_or_runtime_error");
        AssertNoReport(workspace);
    }

    [Fact]
    public async Task MissingOutputDirectoryIsNotCreated()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace);
        string missing = Path.Combine(workspace.DirectoryPath, "missing");
        AssertFailure(await Run(Arguments(workspace.Corpus, hash, Path.Combine(missing, "report.json"))), CliApplication.DataError, "data_or_runtime_error");
        Assert.False(Directory.Exists(missing));
        AssertNoReport(workspace);
    }

    [Fact]
    public async Task CancelledCommandDoesNotPublish()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        AssertFailure(await Run(Arguments(workspace.Corpus, hash, workspace.Report), cancellation.Token), CliApplication.Cancelled, "cancelled");
        AssertNoReport(workspace);
    }

    [Fact]
    public async Task OversizedCorpusDoesNotPublish()
    {
        using var workspace = new Workspace();
        string hash = WriteCorpus(workspace, new byte[8 * 1024 * 1024 + 1]);
        AssertFailure(await Run(Arguments(workspace.Corpus, hash, workspace.Report)), CliApplication.DataError, "data_or_runtime_error");
        AssertNoReport(workspace);
    }
}
