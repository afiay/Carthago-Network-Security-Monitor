// SPDX-License-Identifier: MIT
using System;
using System.Linq;
using Carthago.Services;
using Xunit;

namespace Carthago.Cli.Tests;

public sealed class PortableParserDiagnosticArchitectureTests
{
    [Fact]
    public void SharedContractsBelongToPortableCore()
    {
        var core = typeof(ParserObservationInterval).Assembly;

        Assert.Equal("Carthago.Core", core.GetName().Name);
        Assert.Same(core, typeof(NpcapParseOutcomeKind).Assembly);
        Assert.Same(core, typeof(ParserRateDiagnostic).Assembly);
        Assert.Same(core, typeof(ParserRateDiagnosticStatus).Assembly);
    }

    [Fact]
    public void DiagnosticEngineBelongsToPortableCore()
    {
        var core = typeof(ParserObservationInterval).Assembly;

        Assert.Same(core, typeof(ParserRateDiagnostics).Assembly);
        Assert.Same(core, typeof(ParserRateEvaluation).Assembly);
        Assert.Same(core, typeof(ParserRateCorpus).Assembly);
        Assert.Same(core, typeof(ParserEvaluationCase).Assembly);
        Assert.Same(core, typeof(ParserEvaluationReport).Assembly);
        Assert.Same(core, typeof(ParserRateCorpusReceipt).Assembly);
    }

    [Fact]
    public void PortableCoreDoesNotReferenceWindowsHost()
    {
        var core = typeof(ParserObservationInterval).Assembly;
        var references = core.GetReferencedAssemblies();

        Assert.DoesNotContain(
            references,
            reference =>
                string.Equals(reference.Name, "Carthago",
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(reference.Name, "PresentationFramework",
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(reference.Name, "PresentationCore",
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(reference.Name, "WindowsBase",
                    StringComparison.OrdinalIgnoreCase));
    }
}
