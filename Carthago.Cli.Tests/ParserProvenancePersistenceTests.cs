// SPDX-License-Identifier: MIT
using System.Security.Cryptography;
using System.Text.Json;
using Carthago.Services;
using Xunit;
using R = Carthago.Services.ParserProvenanceReason;
using A = Carthago.Services.NpcapParseOutcomeKind;
using C = Carthago.Services.PortableFrameOutcomeKind;

namespace Carthago.Cli.Tests;

public sealed class ParserProvenancePersistenceTests
{
    private static readonly Guid Session = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static ParserCompletionProvenance Create()
    {
        Assert.True(ParserCompletionProvenance.TryCreate(new(Session, 0, 10, TimeSpan.TicksPerSecond, new string('A',64), 100, 10), out var p, out _));
        return p!;
    }
    private static ParserProvenanceSnapshot Completed()
    {
        var p = Create();
        Assert.Equal(R.None,p.Record(new(Session,1,1,A.Parsed,C.RecordProduced,false)));
        Assert.Equal(R.None,p.Advance(Session,30));
        Assert.Equal(R.None,p.Record(new(Session,2,31,A.MissingFrameData,null,false)));
        Assert.Equal(R.None,p.Finish(new(Session,32,2,2,2)));
        return p.Snapshot();
    }
    private sealed class DirectoryFixture : IDisposable
    {
        internal string Root { get; } = Directory.CreateTempSubdirectory("carthago-d1c-").FullName;
        internal string Destination => Path.Combine(Root,"evidence.json");
        public void Dispose() => Directory.Delete(Root,true);
    }
    [Fact] public void DeterministicEncoding()
    { Assert.Equal(ParserProvenanceEncoding.Encode(Completed()),ParserProvenanceEncoding.Encode(Completed())); }
    [Fact] public void SchemaAndAuthority()
    {
        using var doc=JsonDocument.Parse(ParserProvenanceEncoding.Encode(Completed()));
        Assert.Equal("carthago.synthetic-provenance.v1",doc.RootElement.GetProperty("schema").GetString());
        Assert.False(doc.RootElement.GetProperty("operationalAuthority").GetBoolean());
        Assert.Equal("Completed",doc.RootElement.GetProperty("state").GetString());
    }
    [Fact] public void GapsAndPartialWindowPreserved()
    {
        using var doc=JsonDocument.Parse(ParserProvenanceEncoding.Encode(Completed()));
        var root=doc.RootElement;
        Assert.Equal(2L,root.GetProperty("skippedIntervals").GetInt64());
        Assert.Equal(1,root.GetProperty("closedWindows").GetArrayLength());
        Assert.False(root.GetProperty("current").GetProperty("closed").GetBoolean());
        Assert.Equal(3L,root.GetProperty("current").GetProperty("index").GetInt64());
        Assert.Equal(4,root.GetProperty("operations").GetArrayLength());
    }
    [Fact] public void RejectRecordingSnapshot()
    { Assert.Throws<InvalidDataException>(()=>ParserProvenanceEncoding.Encode(Create().Snapshot())); }
    [Fact] public void RejectInvalidatedSnapshot()
    { var p=Create(); p.Invalidate(R.Reconfigured); Assert.Throws<InvalidDataException>(()=>ParserProvenanceEncoding.Encode(p.Snapshot())); }
    [Fact] public void RejectAlteredSequence()
    { Assert.Throws<InvalidDataException>(()=>ParserProvenanceEncoding.Encode(Completed() with {LastSequence=9})); }
    [Fact] public void RejectAlteredGapCount()
    { Assert.Throws<InvalidDataException>(()=>ParserProvenanceEncoding.Encode(Completed() with {SkippedIntervals=9})); }
    [Fact] public void RejectMissingOperations()
    { Assert.Throws<InvalidDataException>(()=>ParserProvenanceEncoding.Encode(Completed() with {Operations=Array.Empty<ParserProvenanceOperation>()})); }
    [Fact] public void RejectFalseQuiescence()
    {
        var s=Completed(); var final=s.Finalization!.Value with {ReleasedCallbacks=1};
        Assert.Throws<InvalidDataException>(()=>ParserProvenanceEncoding.Encode(s with {Finalization=final}));
    }
    [Fact] public async Task WrittenReceiptMatchesBytes()
    {
        using var d=new DirectoryFixture(); var s=Completed(); var writer=new ParserProvenancePersistence();
        var receipt=await writer.TryStart(s,d.Destination)!;
        var bytes=File.ReadAllBytes(d.Destination);
        Assert.Equal(ParserProvenanceWriteStatus.Written,receipt.Status);
        Assert.Equal((long)bytes.Length,receipt.Bytes);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)),receipt.Sha256);
        Assert.Equal(ParserProvenanceEncoding.Encode(s),bytes);
        Assert.Single(Directory.GetFiles(d.Root));
    }
    [Fact] public async Task ExistingDestinationNeverOverwritten()
    {
        using var d=new DirectoryFixture(); File.WriteAllText(d.Destination,"original");
        var receipt=await new ParserProvenancePersistence().TryStart(Completed(),d.Destination)!;
        Assert.Equal(ParserProvenanceWriteStatus.WriterFailure,receipt.Status);
        Assert.Null(receipt.Sha256); Assert.Equal(0L,receipt.Bytes);
        Assert.Equal("original",File.ReadAllText(d.Destination)); Assert.Single(Directory.GetFiles(d.Root));
    }
    [Fact] public async Task MissingDirectoryFailsWithoutCreatingIt()
    {
        using var d=new DirectoryFixture(); string absent=Path.Combine(d.Root,"absent");
        var receipt=await new ParserProvenancePersistence().TryStart(Completed(),Path.Combine(absent,"evidence.json"))!;
        Assert.Equal(ParserProvenanceWriteStatus.WriterFailure,receipt.Status); Assert.False(Directory.Exists(absent));
    }
    [Fact] public async Task InvalidEvidenceNeverWrites()
    {
        using var d=new DirectoryFixture(); var w=new ParserProvenancePersistence();
        var receipt=await w.TryStart(Create().Snapshot(),d.Destination)!;
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,receipt.Status); Assert.Null(receipt.Sha256);
        Assert.Empty(Directory.GetFiles(d.Root)); Assert.Null(w.TryStart(Completed(),d.Destination));
    }
    [Fact] public async Task OneShotAdmissionAndStickyFailure()
    {
        using var d=new DirectoryFixture(); var w=new ParserProvenancePersistence(); File.WriteAllText(d.Destination,"original");
        var job=w.TryStart(Completed(),d.Destination); Assert.NotNull(job);
        Assert.Null(w.TryStart(Completed(),Path.Combine(d.Root,"other.json")));
        Assert.Equal(ParserProvenanceWriteStatus.WriterFailure,(await job!).Status);
        Assert.Null(w.TryStart(Completed(),Path.Combine(d.Root,"retry.json"))); Assert.Single(Directory.GetFiles(d.Root));
    }
    [Fact] public void RelativeDestinationRejected()
    { Assert.Throws<ArgumentException>(()=>{ _ = new ParserProvenancePersistence().TryStart(Completed(),"evidence.json"); }); }
}
