// SPDX-License-Identifier: MIT
using System.Reflection;

namespace Carthago.Tests;

/// <summary>
/// Resolve fixtures against the checkout used to build this test assembly,
/// not the current working directory or the layout of build artifacts.
/// This is test-only metadata; moving the checkout requires a rebuild.
/// </summary>
internal static class TestRepositoryPaths
{
    internal static string Root { get; } = GetRoot();

    private static string GetRoot()
    {
        var values = typeof(TestRepositoryPaths).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(a => a.Key == "Carthago.TestProjectDirectory")
            .Select(a => a.Value)
            .ToArray();
        if (values.Length != 1 || string.IsNullOrWhiteSpace(values[0]) ||
            !Path.IsPathFullyQualified(values[0]!))
            throw new InvalidOperationException("Missing or ambiguous test checkout metadata. Rebuild the test project.");
        var project = Path.GetFullPath(values[0]!);
        var root = Path.GetFullPath(Path.Combine(project, ".."));
        if (!File.Exists(Path.Combine(project, "Carthago.Tests.csproj")) ||
            !File.Exists(Path.Combine(root, "Carthago", "Carthago.csproj")) ||
            !Directory.Exists(Path.Combine(root, "Tests", "RuleReplaySamples")))
            throw new DirectoryNotFoundException("The test checkout is unavailable or incomplete. Rebuild from a complete checkout.");
        return root;
    }

    internal static string Resolve(params string[] segments)
    {
        ArgumentNullException.ThrowIfNull(segments);
        if (segments.Any(s => string.IsNullOrWhiteSpace(s) || Path.IsPathRooted(s)))
            throw new ArgumentException("Fixture paths must be relative to the test checkout.", nameof(segments));
        var path = Path.GetFullPath(Path.Combine(new[] { Root }.Concat(segments).ToArray()));
        var relative = Path.GetRelativePath(Root, path);
        if (Path.IsPathRooted(relative) || relative == ".." ||
            relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
            relative.StartsWith(".." + Path.AltDirectorySeparatorChar, StringComparison.Ordinal))
            throw new ArgumentException("Fixture path escapes the test checkout.", nameof(segments));
        return path;
    }
}
