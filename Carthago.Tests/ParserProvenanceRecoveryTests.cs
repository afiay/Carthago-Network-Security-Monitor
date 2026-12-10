// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using Carthago.Services;
using Xunit;
using S = Carthago.Services.ParserRecoveryStatus;

namespace Carthago.Tests;

public sealed class ParserProvenanceRecoveryTests
{
    private const string Final = "evidence.json";
    private const string Orphan = ".carthago-0123456789abcdef0123456789abcdef.tmp";
    private static readonly byte[] Data = { 1, 2, 3, 4 };
    private sealed class Fixture : IDisposable
    {
        internal string Root { get; } = Directory.CreateTempSubdirectory("carthago-recovery-").FullName;
        internal string PathOf(string name) => Path.Combine(Root, name);
        internal void Write(string name, byte[] bytes) => File.WriteAllBytes(PathOf(name), bytes);
        public void Dispose() => Directory.Delete(Root, true);
    }
    private static ParserProvenanceWriteReceipt Pin(byte[] data) =>
        new(ParserProvenanceWriteStatus.Written, data.Length, Convert.ToHexString(SHA256.HashData(data)));

    [Fact] public void MissingDestination()
    { using var f = new Fixture(); Assert.Equal(S.Missing, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data))); }
    [Fact] public void UnpinnedDestinationNeverPromoted()
    { using var f = new Fixture(); f.Write(Final, Data); Assert.Equal(S.UnpinnedDestination, ParserProvenanceRecovery.Inspect(f.Root, Final)); }
    [Fact] public void MatchingPinnedBytesRemainUnchanged()
    {
        using var f = new Fixture(); f.Write(Final, Data);
        Assert.Equal(S.ExactPinnedBytes, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data)));
        Assert.Equal(Data, File.ReadAllBytes(f.PathOf(Final)));
    }
    [Fact] public void SameLengthMutationRejected()
    { using var f = new Fixture(); f.Write(Final, new byte[] { 1, 2, 3, 5 }); Assert.Equal(S.DigestMismatch, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data))); }
    [Fact] public void TruncatedDestinationRejected()
    { using var f = new Fixture(); f.Write(Final, new byte[] { 1 }); Assert.Equal(S.LengthMismatch, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data))); }
    [Fact] public void LongerDestinationRejected()
    { using var f = new Fixture(); f.Write(Final, new byte[] { 1, 2, 3, 4, 5 }); Assert.Equal(S.LengthMismatch, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data))); }
    [Fact] public void OrphanPreservedWithoutPromotion()
    {
        using var f = new Fixture(); f.Write(Orphan, Data);
        Assert.Equal(S.OrphanPreserved, ParserProvenanceRecovery.Inspect(f.Root, Orphan));
        Assert.Equal(Data, File.ReadAllBytes(f.PathOf(Orphan)));
        Assert.False(File.Exists(f.PathOf(Final)));
    }
    [Fact] public void OrphanCannotReceiveFinalPin()
    { using var f = new Fixture(); f.Write(Orphan, Data); Assert.Equal(S.InvalidRequest, ParserProvenanceRecovery.Inspect(f.Root, Orphan, Pin(Data))); }
    [Fact] public void MissingOrphan()
    { using var f = new Fixture(); Assert.Equal(S.Missing, ParserProvenanceRecovery.Inspect(f.Root, Orphan)); }
    [Fact] public void FailedReceiptRejected()
    { using var f = new Fixture(); f.Write(Final, Data); Assert.Equal(S.InvalidReceipt, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data) with { Status = ParserProvenanceWriteStatus.WriterFailure })); }
    [Fact] public void MalformedDigestRejected()
    { using var f = new Fixture(); Assert.Equal(S.InvalidReceipt, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data) with { Sha256 = new string('G', 64) })); }
    [Fact] public void OversizedPinRejected()
    { using var f = new Fixture(); Assert.Equal(S.InvalidReceipt, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data) with { Bytes = ParserProvenanceEncoding.MaximumBytes + 1L })); }
    [Fact] public void PathEscapeRejected()
    { using var f = new Fixture(); Assert.Equal(S.InvalidRequest, ParserProvenanceRecovery.Inspect(f.Root, "../evidence.json")); Assert.Equal(S.InvalidRequest, ParserProvenanceRecovery.Inspect(f.Root, "evidence.json:stream")); }
    [Fact] public void UnknownTemporaryNameRejected()
    { using var f = new Fixture(); Assert.Equal(S.InvalidRequest, ParserProvenanceRecovery.Inspect(f.Root, ".carthago-invalid.tmp")); }
    [Fact] public void DirectoryNotEvidence()
    { using var f = new Fixture(); Directory.CreateDirectory(f.PathOf(Final)); Assert.Equal(S.UnsupportedArtifact, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data))); }
    [Fact] public void RelativeRootRejected()
    { Assert.Equal(S.InvalidRequest, ParserProvenanceRecovery.Inspect("relative", Final)); }
    [Fact] public void ExclusiveWriterBlocksRead()
    {
        using var f = new Fixture(); f.Write(Final, Data);
        using var held = new FileStream(f.PathOf(Final), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        Assert.Equal(S.ReadFailure, ParserProvenanceRecovery.Inspect(f.Root, Final, Pin(Data)));
    }
    [Fact] public async Task ActualWriterReceiptReconciles()
    {
        using var f = new Fixture();
        var session = Guid.NewGuid();
        Assert.True(ParserCompletionProvenance.TryCreate(new(session, 0, 10, TimeSpan.TicksPerSecond, new string('A',64), 100, 10), out var recorder, out _));
        Assert.Equal(ParserProvenanceReason.None, recorder!.Finish(new(session, 1, 0, 0, 0)));
        var writer = new ParserProvenancePersistence();
        var receipt = await writer.TryStart(recorder!.Snapshot(), f.PathOf(Final))!;
        Assert.Equal(ParserProvenanceWriteStatus.Written, receipt.Status);
        Assert.Equal(S.ExactPinnedBytes, ParserProvenanceRecovery.Inspect(f.Root, Final, receipt));
    }
}
