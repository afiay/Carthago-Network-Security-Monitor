// SPDX-License-Identifier: MIT
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Carthago.Services;
using Xunit;

namespace Carthago.Tests;

public sealed class NpcapSyntheticPersistenceTests
{
    private static readonly Guid Session = new("7e375957-b5bd-4878-a19e-d726e6a970a9");
    private sealed class Clock : TimeProvider
    {
        internal long Now;
        internal int Reads;
        internal bool ThrowOnRead;
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() { Reads++; if (ThrowOnRead) throw new InvalidOperationException("synthetic clock"); return Now; }
    }
    private sealed class Fixture : IDisposable
    {
        internal readonly string Root = Directory.CreateTempSubdirectory("carthago-d1c4-").FullName;
        internal readonly Clock Time = new();
        internal readonly TaskCompletionSource<bool> Producer = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly NpcapCallbackSession Gate;
        internal readonly NpcapParserDiagnostics Owner;
        internal string PathName => Path.Combine(Root, "evidence.json");
        internal Fixture(int maxOperations = 32, bool missingDirectory = false)
        {
            Gate = NpcapCallbackSession.CreateSynthetic(Session, Producer.Task);
            Owner = NpcapParserDiagnostics.CreateSyntheticPersistence(Session, Time,
                Options(maxOperations), Gate, missingDirectory ? Path.Combine(Root,"missing","evidence.json") : PathName);
        }
        internal void CompleteCallback()
        {
            Assert.True(Gate.TryEnterCurrent(Gate));
            try { Owner.Record(NpcapParseOutcomeKind.MissingFrameData); }
            finally { Gate.Release(); }
        }
        internal void Join()
        {
            Gate.CloseAdmission();
            Assert.True(Gate.WaitForDrain(TimeSpan.Zero));
            Producer.SetResult(true);
            Assert.True(Gate.ConfirmSyntheticTermination());
        }
        internal ParserProvenanceSnapshot Read() => Assert.IsType<ParserProvenanceSnapshot>(Owner.ReadSyntheticProvenance());
        internal async Task<ParserProvenanceWriteReceipt> Persist()
        {
            var job = Owner.TryPersistSynthetic();
            Assert.NotNull(job);
            return await job!;
        }
        public void Dispose() => Directory.Delete(Root,true);
    }
    private static ParserSyntheticProvenanceOptions Options(int maxOperations = 32) => new(new string('A',64),maxOperations,8);

    [Fact]
    public void DefaultAndLegacySyntheticOwnersHaveNoWriter()
    {
        Assert.Null(new NpcapParserDiagnostics(Session,new Clock()).TryPersistSynthetic());
        Assert.Null(NpcapParserDiagnostics.CreateSyntheticProvenance(Session,new Clock(),Options()).TryPersistSynthetic());
    }
    [Fact]
    public void NativeGateCannotClaimWriter()
    {
        using var f = new Fixture();
        Assert.Throws<InvalidOperationException>((Action)(() =>
            NpcapParserDiagnostics.CreateSyntheticPersistence(Session,new Clock(),Options(),new NpcapCallbackSession(Session),f.PathName)));
    }
    [Fact]
    public void MismatchedSessionCannotClaimWriter()
    {
        using var f = new Fixture();
        var gate = NpcapCallbackSession.CreateSynthetic(Guid.NewGuid(),Task.CompletedTask);
        Assert.Throws<InvalidOperationException>((Action)(() =>
            NpcapParserDiagnostics.CreateSyntheticPersistence(Session,new Clock(),Options(),gate,f.PathName)));
    }
    [Fact]
    public void SecondOwnerCannotClaimSameGate()
    {
        using var f = new Fixture();
        Assert.Throws<InvalidOperationException>((Action)(() =>
            NpcapParserDiagnostics.CreateSyntheticPersistence(Session,new Clock(),Options(),f.Gate,f.PathName)));
    }
    [Fact]
    public void ClaimAfterCallbackAdmissionRejected()
    {
        using var f = new Fixture();
        var gate = NpcapCallbackSession.CreateSynthetic(Session,Task.CompletedTask);
        Assert.True(gate.TryEnterCurrent(gate)); gate.Release();
        Assert.Throws<InvalidOperationException>((Action)(() =>
            NpcapParserDiagnostics.CreateSyntheticPersistence(Session,new Clock(),Options(),gate,f.PathName)));
    }
    [Fact]
    public void RelativeDestinationRejectedBeforeClaim()
    {
        using var f = new Fixture();
        var gate = NpcapCallbackSession.CreateSynthetic(Session,Task.CompletedTask);
        Assert.Throws<ArgumentException>((Action)(() =>
            NpcapParserDiagnostics.CreateSyntheticPersistence(Session,new Clock(),Options(),gate,"relative.json")));
        Assert.NotNull(NpcapParserDiagnostics.CreateSyntheticPersistence(Session,new Clock(),Options(),gate,f.PathName));
    }
    [Fact]
    public async Task JoinedProducerWritesExactCanonicalEvidence()
    {
        using var f = new Fixture();
        f.Time.Now=10; f.CompleteCallback(); f.Join(); f.Time.Now=20;
        int before=f.Time.Reads;
        var receipt=await f.Persist(); var snapshot=f.Read();
        Assert.Equal(before+1,f.Time.Reads);
        Assert.Equal(ParserProvenanceState.Completed,snapshot.State);
        Assert.Equal(20L,snapshot.LastTimestamp); Assert.Equal(1L,snapshot.LastSequence);
        Assert.Equal(1L,snapshot.Finalization!.Value.AdmittedCallbacks);
        Assert.Equal(1L,snapshot.Finalization!.Value.ReleasedCallbacks);
        Assert.Equal(ParserProvenanceWriteStatus.Written,receipt.Status);
        byte[] bytes=File.ReadAllBytes(f.PathName);
        Assert.Equal(ParserProvenanceEncoding.Encode(snapshot),bytes);
        Assert.Equal((long)bytes.Length,receipt.Bytes);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)),receipt.Sha256);
        Assert.Null(f.Owner.TryPersistSynthetic()); Assert.Single(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task ActiveAdmissionFailsClosedAndCannotRetry()
    {
        using var f = new Fixture();
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status);
        Assert.Equal(ParserProvenanceState.Invalidated,f.Read().State);
        f.CompleteCallback(); f.Join(); Assert.Null(f.Owner.TryPersistSynthetic());
        Assert.Equal(1m,f.Owner.Snapshot().CompletedObservations); Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task DrainWithoutJoinedProducerCannotWrite()
    {
        using var f = new Fixture(); f.Gate.CloseAdmission(); Assert.True(f.Gate.WaitForDrain(TimeSpan.Zero));
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status);
        Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task OutstandingCallbackCannotWrite()
    {
        using var f = new Fixture(); Assert.True(f.Gate.TryEnterCurrent(f.Gate)); f.Gate.CloseAdmission();
        try { Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status); }
        finally { f.Gate.Release(); }
        Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task ContradictoryLateCallbackBeforeSubmissionCannotWrite()
    {
        using var f = new Fixture(); f.Join(); Assert.False(f.Gate.TryEnterCurrent(f.Gate));
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status);
        Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task CanonicalCompletionsCannotExceedAdmittedCallbacks()
    {
        using var f = new Fixture(); f.Owner.Record(NpcapParseOutcomeKind.MissingFrameData); f.Join();
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status);
        Assert.Equal(1m,f.Owner.Snapshot().CompletedObservations); Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task RegressedClockCannotWrite()
    {
        using var f = new Fixture(); f.Time.Now=20; f.CompleteCallback(); f.Join(); f.Time.Now=19;
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status);
        Assert.Equal(ParserProvenanceState.Invalidated,f.Read().State); Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task InvalidatedRecorderCannotWrite()
    {
        using var f = new Fixture(1); f.CompleteCallback(); f.CompleteCallback(); f.Join();
        Assert.Equal(ParserProvenanceReason.OperationCapacity,f.Read().FirstFailure);
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status);
        Assert.Equal(2m,f.Owner.Snapshot().CompletedObservations); Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task ExistingDestinationFailureIsStickyAndDiagnosticsSurvive()
    {
        using var f = new Fixture(); File.WriteAllText(f.PathName,"original"); f.CompleteCallback(); f.Join();
        var receipt=await f.Persist();
        Assert.Equal(ParserProvenanceWriteStatus.WriterFailure,receipt.Status); Assert.Null(receipt.Sha256);
        Assert.Equal(0L,receipt.Bytes); Assert.Equal("original",File.ReadAllText(f.PathName));
        Assert.Equal(1m,f.Owner.Snapshot().CompletedObservations); Assert.Null(f.Owner.TryPersistSynthetic());
    }
    [Fact]
    public async Task MissingDirectoryDoesNotCreateDirectoryOrRetry()
    {
        using var f = new Fixture(missingDirectory:true); f.Join();
        Assert.Equal(ParserProvenanceWriteStatus.WriterFailure,(await f.Persist()).Status);
        Assert.Empty(Directory.GetFileSystemEntries(f.Root)); Assert.Null(f.Owner.TryPersistSynthetic());
    }
    [Fact]
    public async Task ConcurrentSubmissionHasExactlyOneOwner()
    {
        using var f = new Fixture(); f.CompleteCallback(); f.Join();
        var results=await Task.WhenAll(Enumerable.Range(0,16).Select(_=>Task.Run(async ()=>
        {
            var job=f.Owner.TryPersistSynthetic(); return job is null ? null : await job;
        })));
        var receipt=Assert.Single(results.OfType<ParserProvenanceWriteReceipt>());
        Assert.Equal(ParserProvenanceWriteStatus.Written,receipt.Status); Assert.Single(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task FinalizationPreservesCanonicalGapAndPartialWindow()
    {
        using var f = new Fixture(); f.CompleteCallback(); f.Join(); f.Time.Now=900000;
        Assert.Equal(ParserProvenanceWriteStatus.Written,(await f.Persist()).Status);
        var s=f.Read(); Assert.Single(s.ClosedWindows); Assert.Equal(2L,s.SkippedIntervals);
        Assert.Equal(3L,s.Current.Index); Assert.False(s.Current.Closed);
        Assert.Equal(s.Current.Index,f.Owner.Snapshot().ObservationWindows!.Current.Index);
    }
    [Fact]
    public async Task FinalClockFailureIsolatedFromDiagnostics()
    {
        using var f = new Fixture(); f.CompleteCallback(); f.Join(); f.Time.ThrowOnRead=true;
        Assert.Equal(ParserProvenanceWriteStatus.InvalidEvidence,(await f.Persist()).Status);
        Assert.Equal(ParserProvenanceState.Invalidated,f.Read().State);
        f.Time.ThrowOnRead=false;
        Assert.Equal(1m,f.Owner.Snapshot().CompletedObservations); Assert.Empty(Directory.GetFiles(f.Root));
    }
    [Fact]
    public async Task ActualJoinedSyntheticTaskSupportsFinalization()
    {
        using var f = new Fixture();
        var start=new TaskCompletionSource<(NpcapCallbackSession Gate, NpcapParserDiagnostics Owner)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var producer=Task.Run(async ()=>
        {
            var bound=await start.Task;
            Assert.True(bound.Gate.TryEnterCurrent(bound.Gate));
            try { bound.Owner.Record(NpcapParseOutcomeKind.MissingFrameData); }
            finally { bound.Gate.Release(); }
        });
        var gate=NpcapCallbackSession.CreateSynthetic(Session,producer);
        var owner=NpcapParserDiagnostics.CreateSyntheticPersistence(Session,new Clock(),Options(),gate,f.PathName);
        start.SetResult((gate,owner)); await producer;
        gate.CloseAdmission(); Assert.True(gate.WaitForDrain(TimeSpan.Zero)); Assert.True(gate.ConfirmSyntheticTermination());
        var receipt=await owner.TryPersistSynthetic()!;
        Assert.Equal(ParserProvenanceWriteStatus.Written,receipt.Status);
    }
}
