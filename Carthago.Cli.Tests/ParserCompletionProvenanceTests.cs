// SPDX-License-Identifier: MIT
using Carthago.Services;
using Xunit;
using R = Carthago.Services.ParserProvenanceReason;
using A = Carthago.Services.NpcapParseOutcomeKind;
using C = Carthago.Services.PortableFrameOutcomeKind;
using S = Carthago.Services.ParserProvenanceState;

namespace Carthago.Cli.Tests;

public sealed class ParserCompletionProvenanceTests
{
    private static readonly Guid Session = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid Other = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    private static ParserProvenanceConfig Config => new(Session, 0, 10, TimeSpan.TicksPerSecond, new string('A',64), 100, 10);
    private static ParserCompletionProvenance Create(ParserProvenanceConfig? config = null)
    {
        Assert.True(ParserCompletionProvenance.TryCreate(config ?? Config, out var value, out var reason));
        Assert.Equal(R.None, reason); Assert.NotNull(value); return value!;
    }
    private static void Reject(ParserProvenanceConfig config, R expected)
    {
        Assert.False(ParserCompletionProvenance.TryCreate(config, out var value, out var reason));
        Assert.Null(value); Assert.Equal(expected, reason);
    }
    private static ParserProvenanceCompletion Event(long seq = 1, long time = 0,
        A adapter = A.Parsed, C? core = C.RecordProduced, bool incomplete = false) =>
        new(Session, seq, time, adapter, core, incomplete);
    private static ParserProvenanceFinalization Finish(long time = 0, long seq = 0, long admitted = 0, long released = 0) =>
        new(Session, time, seq, admitted, released);
    private static void EqualInterval(ParserObservationInterval a, ParserObservationInterval b)
    {
        Assert.Equal(a.Index,b.Index); Assert.Equal(a.Closed,b.Closed);
        Assert.Equal(a.CompletedObservations,b.CompletedObservations);
        Assert.Equal(a.WithoutCoreDisposition,b.WithoutCoreDisposition);
        Assert.Equal(a.IncompleteIpRecords,b.IncompleteIpRecords);
        Assert.Equal(a.AdapterOutcomes.OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray(), b.AdapterOutcomes.OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray());
        Assert.Equal(a.CoreOutcomes.OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray(), b.CoreOutcomes.OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray());
    }
    private static void EqualPrefix(ParserProvenanceSnapshot a, ParserProvenanceSnapshot b)
    {
        Assert.Equal(a.Config,b.Config); Assert.Equal(a.LastTimestamp,b.LastTimestamp); Assert.Equal(a.LastSequence,b.LastSequence);
        Assert.Equal(a.SkippedIntervals,b.SkippedIntervals); Assert.Equal(a.Operations.ToArray(),b.Operations.ToArray());
        Assert.Equal(a.ClosedWindows.Count,b.ClosedWindows.Count);
        for (int i=0;i<a.ClosedWindows.Count;i++) EqualInterval(a.ClosedWindows[i],b.ClosedWindows[i]);
        EqualInterval(a.Current,b.Current); Assert.Equal(a.Finalization,b.Finalization);
    }
    private static void EqualSnapshot(ParserProvenanceSnapshot a, ParserProvenanceSnapshot b)
    { EqualPrefix(a,b); Assert.Equal(a.State,b.State); Assert.Equal(a.FirstFailure,b.FirstFailure); }
    private static void Fails(ParserCompletionProvenance p, R expected, Func<R> action)
    {
        var before=p.Snapshot(); Assert.Equal(expected,action()); var after=p.Snapshot();
        Assert.Equal(S.Invalidated,after.State); Assert.Equal(expected,after.FirstFailure); EqualPrefix(before,after);
    }
    [Fact] public void CreateValid()
    {
        var s=Create().Snapshot(); Assert.Equal(Config,s.Config); Assert.Equal(S.Recording,s.State); Assert.Equal(R.None,s.FirstFailure);
        Assert.Equal(0L,s.LastTimestamp); Assert.Equal(0L,s.LastSequence); Assert.Equal(0L,s.SkippedIntervals);
        Assert.Empty(s.Operations); Assert.Empty(s.ClosedWindows); Assert.Equal(0L,s.Current.Index);
        Assert.Equal(0L,s.Current.CompletedObservations); Assert.False(s.Current.Closed); Assert.Null(s.Finalization);
        Assert.Empty(s.Current.AdapterOutcomes); Assert.Empty(s.Current.CoreOutcomes);
    }
    [Fact] public void RejectEmptySession() => Reject(Config with {SessionId=Guid.Empty},R.InvalidSession);
    [Fact] public void RejectInvalidFrequency()
    { foreach(long f in new long[]{0,-1}) Reject(Config with {Frequency=f},R.InvalidFrequency); }
    [Fact] public void RejectInvalidDuration()
    { foreach(long d in new[]{TimeSpan.TicksPerSecond-1,TimeSpan.TicksPerHour+1}) Reject(Config with {DurationTicks=d},R.InvalidDuration); }
    [Fact] public void RejectInvalidBinding()
    { foreach(string? b in new string?[]{null,"A",new string('a',64),new string('0',64),new string('G',64)}) Reject(Config with {ConfigurationSha256=b!},R.InvalidConfigurationBinding); }
    [Fact] public void RejectInvalidCapacity()
    { foreach(int c in new[]{0,65537}) Reject(Config with {MaxOperations=c},R.InvalidCapacity); foreach(int c in new[]{0,129}) Reject(Config with {MaxClosedWindows=c},R.InvalidCapacity); }
    [Fact] public void AdmitFirstCompletion()
    {
        var p=Create(); var e=Event(); Assert.Equal(R.None,p.Record(e)); var s=p.Snapshot();
        Assert.Equal(new ParserProvenanceOperation(ParserProvenanceOperationKind.Completion,0,e),Assert.Single(s.Operations));
        Assert.Equal(1L,s.LastSequence); Assert.Equal(1L,s.Current.CompletedObservations); Assert.Equal(1L,s.Current.AdapterOutcomes[nameof(A.Parsed)]); Assert.Equal(1L,s.Current.CoreOutcomes[nameof(C.RecordProduced)]);
    }
    [Fact] public void AdmitConsecutiveCompletions()
    {
        var p=Create(); var inputs=new[]{Event(1),Event(2),Event(3,1)}; foreach(var e in inputs) Assert.Equal(R.None,p.Record(e));
        var s=p.Snapshot(); Assert.Equal(inputs,s.Operations.Select(x=>x.Completion!.Value).ToArray()); Assert.Equal(3L,s.LastSequence); Assert.Equal(3L,s.Current.CompletedObservations);
        Assert.Equal(3L,s.Current.AdapterOutcomes[nameof(A.Parsed)]); Assert.Equal(3L,s.Current.CoreOutcomes[nameof(C.RecordProduced)]);
    }
    [Fact] public void RejectDuplicateSequence()
    { var p=Create(); Assert.Equal(R.None,p.Record(Event())); Fails(p,R.SequenceMismatch,()=>p.Record(Event())); }
    [Fact] public void RejectSequenceGap()
    { var p=Create(); Fails(p,R.SequenceMismatch,()=>p.Record(Event(2))); }
    [Fact] public void RejectSequenceRegression()
    { var p=Create(); Assert.Equal(R.None,p.Record(Event())); Assert.Equal(R.None,p.Record(Event(2))); Fails(p,R.SequenceMismatch,()=>p.Record(Event())); }
    [Fact] public void AdvanceWithoutCompletion()
    {
        var p=Create(); Assert.Equal(R.None,p.Record(Event())); Assert.Equal(R.None,p.Advance(Session,10)); var s=p.Snapshot();
        Assert.Equal(1L,s.LastSequence); Assert.Equal(new ParserProvenanceOperation(ParserProvenanceOperationKind.Advance,10,null),s.Operations[1]);
        Assert.True(Assert.Single(s.ClosedWindows).Closed); Assert.Equal(1L,s.ClosedWindows[0].CompletedObservations); Assert.Equal(0L,s.Current.CompletedObservations); EqualSnapshot(s,p.Snapshot());
    }
    [Fact] public void RejectWrongSession()
    { var p=Create(); Fails(p,R.SessionMismatch,()=>p.Record(Event() with {SessionId=Other})); var q=Create(); Fails(q,R.SessionMismatch,()=>q.Advance(Other,0)); }
    [Fact] public void OriginBoundary()
    { var p=Create(Config with {Origin=-30}); Assert.Equal(R.None,p.Record(Event(time:-30))); Assert.Equal(0L,p.Snapshot().Current.Index); Assert.Empty(p.Snapshot().ClosedWindows); }
    [Fact] public void BeforeBoundary()
    { var p=Create(); Assert.Equal(R.None,p.Record(Event(time:9))); Assert.Equal(0L,p.Snapshot().Current.Index); Assert.Empty(p.Snapshot().ClosedWindows); }
    [Fact] public void ExactBoundary()
    { var p=Create(); Assert.Equal(R.None,p.Record(Event())); Assert.Equal(R.None,p.Record(Event(2,10))); var s=p.Snapshot(); Assert.Equal(0L,Assert.Single(s.ClosedWindows).Index); Assert.Equal(1L,s.ClosedWindows[0].CompletedObservations); Assert.Equal(1L,s.Current.Index); Assert.Equal(1L,s.Current.CompletedObservations); }
    [Fact] public void RejectClockRegression()
    { var p=Create(); Assert.Equal(R.None,p.Record(Event(time:5))); Fails(p,R.TimestampRegression,()=>p.Record(Event(2,4))); Assert.Equal(R.Terminal,p.Advance(Session,6)); var q=Create(); Assert.Equal(R.None,q.Advance(Session,5)); Fails(q,R.TimestampRegression,()=>q.Advance(Session,4)); }
    [Fact] public void ExtremeClockArithmetic()
    {
        var p=Create(Config with {Origin=long.MinValue,Frequency=2}); Assert.Equal(R.None,p.Advance(Session,long.MaxValue)); Assert.Equal(long.MaxValue,p.Snapshot().Current.Index); Assert.Equal(long.MaxValue-1,p.Snapshot().SkippedIntervals);
        var q=Create(Config with {Origin=long.MinValue,Frequency=1}); Fails(q,R.IntervalOverflow,()=>q.Advance(Session,long.MaxValue));
        var r=Create(Config with {Origin=long.MinValue,Frequency=long.MaxValue,DurationTicks=TimeSpan.TicksPerHour}); Assert.Equal(R.None,r.Advance(Session,long.MaxValue)); Assert.Equal(0L,r.Snapshot().Current.Index);
    }
    [Fact] public void PreserveClosedWindows()
    {
        var p=Create(); Assert.Equal(R.None,p.Record(Event())); Assert.Equal(R.None,p.Advance(Session,10)); var prior=p.Snapshot();
        Assert.Equal(R.None,p.Record(Event(2,10))); Assert.Equal(R.None,p.Advance(Session,20)); var s=p.Snapshot(); Assert.Equal(new long[]{0,1},s.ClosedWindows.Select(x=>x.Index).ToArray());
        EqualInterval(Assert.Single(prior.ClosedWindows),s.ClosedWindows[0]); Assert.Equal(0L,prior.Current.CompletedObservations);
        Assert.Throws<NotSupportedException>(()=>((IList<ParserObservationInterval>)s.ClosedWindows).Clear());
        Assert.Throws<NotSupportedException>(()=>((IList<ParserProvenanceOperation>)s.Operations).Clear());
        Assert.Throws<NotSupportedException>(()=>((IDictionary<string,long>)s.ClosedWindows[0].AdapterOutcomes).Clear());
        Assert.Throws<NotSupportedException>(()=>((IDictionary<string,long>)s.ClosedWindows[0].CoreOutcomes).Clear());
    }
    [Fact] public void DistinguishSkippedWindows()
    { var p=Create(); Assert.Equal(R.None,p.Advance(Session,40)); var s=p.Snapshot(); Assert.Equal(0L,Assert.Single(s.ClosedWindows).Index); Assert.Equal(3L,s.SkippedIntervals); Assert.Equal(4L,s.Current.Index); }
    [Fact] public void ObserveEmptyWindow()
    { var p=Create(); Assert.Equal(R.None,p.Advance(Session,10)); var w=Assert.Single(p.Snapshot().ClosedWindows); Assert.True(w.Closed); Assert.Equal(0L,w.CompletedObservations); Assert.Empty(w.AdapterOutcomes); Assert.Empty(w.CoreOutcomes); Assert.Equal(0L,p.Snapshot().SkippedIntervals); }
    [Fact] public void AcceptCanonicalDispositions()
    {
        var p=Create(); long seq=0; var adapters=Enum.GetValues<A>(); var cores=Enum.GetValues<C>();
        var expected=adapters.ToDictionary(x=>x.ToString(),_=>1L);
        foreach(var a in adapters) Assert.Equal(R.None,p.Record(Event(++seq,adapter:a,core:null)));
        foreach(var c in cores) { var a=c is C.RecordProduced or C.RecordProducedWithApplicationFault?A.Parsed:A.ProcessorReturnedNoRecord; expected[a.ToString()]++; Assert.Equal(R.None,p.Record(Event(++seq,adapter:a,core:c))); }
        var w=p.Snapshot().Current; Assert.Equal(seq,w.CompletedObservations); Assert.Equal((long)adapters.Length,w.WithoutCoreDisposition);
        Assert.Equal(expected.OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray(),w.AdapterOutcomes.OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray());
        Assert.Equal(cores.ToDictionary(x=>x.ToString(),_=>1L).OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray(),w.CoreOutcomes.OrderBy(x=>x.Key,StringComparer.Ordinal).ToArray());
    }
    [Fact] public void RejectInvalidDisposition()
    { foreach(var e in new[]{Event(adapter:(A)int.MaxValue),Event(core:(C)int.MaxValue),Event(adapter:A.ProcessorReturnedNoRecord),Event(core:C.EmptyFrame)}) { var p=Create(); Fails(p,R.InvalidDisposition,()=>p.Record(e)); } }
    [Fact] public void RejectIncompleteIpMismatch()
    {
        foreach(var e in new[]{Event(core:null,incomplete:true),Event(adapter:A.ProcessorReturnedNoRecord,core:C.EmptyFrame,incomplete:true)}) { var p=Create(); Fails(p,R.InvalidDisposition,()=>p.Record(e)); }
        var q=Create(); Assert.Equal(R.None,q.Record(Event(incomplete:true))); Assert.Equal(1L,q.Snapshot().Current.IncompleteIpRecords);
    }
    [Fact] public void AcceptExactCapacity()
    { var p=Create(Config with {MaxOperations=2}); Assert.Equal(R.None,p.Record(Event())); Assert.Equal(R.None,p.Advance(Session,0)); Assert.Equal(new[]{ParserProvenanceOperationKind.Completion,ParserProvenanceOperationKind.Advance},p.Snapshot().Operations.Select(x=>x.Kind).ToArray()); var q=Create(Config with {MaxClosedWindows=1}); Assert.Equal(R.None,q.Advance(Session,10)); Assert.Single(q.Snapshot().ClosedWindows); Assert.Equal(R.None,q.Record(Event(time:10))); }
    [Fact] public void RejectExceededCapacity()
    { var p=Create(Config with {MaxOperations=1}); Assert.Equal(R.None,p.Record(Event())); Fails(p,R.OperationCapacity,()=>p.Advance(Session,10)); var q=Create(Config with {MaxClosedWindows=1}); Assert.Equal(R.None,q.Advance(Session,10)); Fails(q,R.WindowCapacity,()=>q.Record(Event(time:20))); }
    [Fact] public void FinishValidSyntheticSession()
    {
        foreach(long t in new long[]{0,5,10}) { var p=Create(); Assert.Equal(R.None,p.Record(Event())); var f=Finish(t,1,2,2); Assert.Equal(R.None,p.Finish(f)); var s=p.Snapshot(); Assert.Equal(S.Completed,s.State); Assert.Equal(f,s.Finalization!.Value); Assert.False(s.Current.Closed); Assert.Equal(t,s.LastTimestamp); Assert.Equal(t==0?1:2,s.Operations.Count); if(t==10) Assert.Single(s.ClosedWindows); else Assert.Empty(s.ClosedWindows); }
        var q=Create(Config with {MaxOperations=1}); Assert.Equal(R.None,q.Record(Event())); Assert.Equal(R.None,q.Finish(Finish(seq:1)));
    }
    [Fact] public void InvalidateIncompleteOrFailedSession()
    {
        foreach(var f in new[]{Finish(admitted:1),Finish(admitted:-1,released:-1),Finish(released:-1)}) { var p=Create(); Fails(p,R.CallbackNotQuiescent,()=>p.Finish(f)); }
        var q=Create(); Fails(q,R.FinalSequenceMismatch,()=>q.Finish(Finish(seq:1))); var r=Create(Config with {MaxOperations=1}); Assert.Equal(R.None,r.Record(Event())); Fails(r,R.OperationCapacity,()=>r.Finish(Finish(10,1)));
        foreach(var reason in new[]{R.Reconfigured,R.WriterFailure,R.ExplicitFailure,R.None}) { var p=Create(); Fails(p,reason==R.None?R.ExplicitFailure:reason,()=>p.Invalidate(reason)); Assert.Equal(R.Terminal,p.Invalidate(R.WriterFailure)); }
    }
    [Fact] public void RejectPostTerminalMutation()
    {
        foreach(bool complete in new[]{true,false}) { var p=Create(); if(complete) Assert.Equal(R.None,p.Finish(Finish())); else Assert.Equal(R.WriterFailure,p.Invalidate(R.WriterFailure)); var before=p.Snapshot();
            Assert.Equal(R.Terminal,p.Record(Event())); Assert.Equal(R.Terminal,p.Advance(Session,10)); Assert.Equal(R.Terminal,p.Finish(Finish())); Assert.Equal(R.Terminal,p.Invalidate(R.Reconfigured)); EqualSnapshot(before,p.Snapshot()); }
    }
    [Fact] public void ReplayDeterministically()
    {
        var a=Create(); var b=Create(); foreach(var p in new[]{a,b}) { Assert.Equal(R.None,p.Record(Event())); Assert.Equal(R.None,p.Advance(Session,10)); Assert.Equal(R.None,p.Record(Event(2,11,A.Parsed,C.RecordProducedWithApplicationFault,true))); Assert.Equal(R.None,p.Advance(Session,40)); Assert.Equal(R.None,p.Finish(Finish(41,2,3,3))); }
        EqualSnapshot(a.Snapshot(),b.Snapshot());
    }
}
