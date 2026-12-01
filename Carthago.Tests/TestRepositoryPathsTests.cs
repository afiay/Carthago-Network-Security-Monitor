// SPDX-License-Identifier: MIT
using Carthago.Engine.ContentPacks;
using Xunit;

namespace Carthago.Tests;

public sealed class TestRepositoryPathsTests
{
    [Fact]
    public void BuildCheckoutContainsProjectAndReplayFixtures()
    {
        Assert.True(File.Exists(TestRepositoryPaths.Resolve("Carthago", "Carthago.csproj")));
        Assert.True(File.Exists(TestRepositoryPaths.Resolve("Tests", "RuleReplaySamples",
            "benign", "normal-browsing.json")));
    }

    [Fact]
    public void HarnessAndCheckoutResolverAgree()
    {
        Assert.Equal(TestRepositoryPaths.Resolve("docs", "DEVELOPMENT_VALIDATION_LEDGER.md"),
            ContentPackTestHarness.RepoPath("docs", "DEVELOPMENT_VALIDATION_LEDGER.md"));
    }

    [Fact]
    public void ParentEscapeRejected()
        => Assert.Throws<ArgumentException>(() => TestRepositoryPaths.Resolve("..", "unrelated.json"));

    [Fact]
    public void AbsolutePathRejected()
        => Assert.Throws<ArgumentException>(() => TestRepositoryPaths.Resolve(TestRepositoryPaths.Root));

    [Fact]
    public void ExplicitReplayRootRejectsRelativeDirectory()
        => Assert.Throws<ArgumentException>(() => new ContentPackBenchmarkRunner(null, "relative"));

    [Fact]
    public void ExplicitReplayRootRejectsMissingDirectory()
        => Assert.Throws<ArgumentException>(() => new ContentPackBenchmarkRunner(null,
            Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"))));
}
