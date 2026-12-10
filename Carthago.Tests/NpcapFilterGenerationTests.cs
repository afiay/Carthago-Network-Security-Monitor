// SPDX-License-Identifier: MIT
using System;
using System.Net;
using System.Reflection;
using Carthago.Capture;
using Carthago.Services;
using System.Threading.Tasks;
using System.Windows.Threading;
using Xunit;

namespace Carthago.Tests;

public sealed class NpcapFilterGenerationTests
{
    private static readonly Guid Session = new("7e375957-b5bd-4878-a19e-d726e6a970b3");
    private static TrafficCaptureService Service() => new(null, Dispatcher.CurrentDispatcher, headless: true);
    private static FieldInfo Field(string name) => typeof(TrafficCaptureService).GetField(name,
        BindingFlags.Instance | BindingFlags.NonPublic)!;
    private static void Put(TrafficCaptureService s, string name, object? value) => Field(name).SetValue(s, value);
    private static string? Default(TrafficCaptureService s) => (string?)Field("_currentFilter").GetValue(s);

    // Controlled managed ownership fixture: no native provider or reservation.
    // Reflection only populates the service's accepted private lifecycle fields.
    private static void WithActive(NpcapFilterGeneration? generation, Action<TrafficCaptureService> body,
        IPAddress? host = null, NpcapCallbackSession? callbacks = null)
    {
        using var s = Service();
        var gate = callbacks ?? new NpcapCallbackSession(generation?.SessionId ?? Session);
        Put(s, "_npcapCallbacks", gate); Put(s, "_npcapFilterGeneration", generation); Put(s, "_activeLanHost", host);
        try { body(s); }
        finally { Put(s, "_npcapCallbacks", null); Put(s, "_npcapFilterGeneration", null); Put(s, "_activeLanHost", null); }
    }

    private sealed class RejectingSource : ICaptureSource
    {
        public string Name => throw new InvalidOperationException("Unexpected source call");
        public bool IsRunning => throw new InvalidOperationException("Unexpected source call");
        public event Action<Exception>? CaptureFaulted
        {
            add => throw new InvalidOperationException("Unexpected source call");
            remove => throw new InvalidOperationException("Unexpected source call");
        }
        public Task StartAsync() => throw new InvalidOperationException("Unexpected source call");
        public Task StopAsync() => throw new InvalidOperationException("Unexpected source call");
        public void Dispose() => throw new InvalidOperationException("Unexpected source call");
    }

    [Fact]
    public void EmptySessionRejected() => Assert.Throws<ArgumentException>(() => new NpcapFilterGeneration(Guid.Empty, "tcp", true));

    [Fact]
    public void AcknowledgementRequiresExplicitExpression()
    {
        Assert.Throws<ArgumentException>(() => new NpcapFilterGeneration(Session, null, true));
        Assert.Throws<ArgumentException>(() => new NpcapFilterGeneration(Session, "  ", true));
    }

    [Fact]
    public void NormalizationPreservesInternalBytesAndCase()
    {
        Assert.Null(NpcapFilterGeneration.Normalize(null));
        Assert.Null(NpcapFilterGeneration.Normalize(" \t"));
        Assert.Equal("Tcp  and ip", NpcapFilterGeneration.Normalize(" Tcp  and ip "));
    }

    [Fact]
    public void AcknowledgedExpressionMatchesOrdinally()
    {
        var generation = new NpcapFilterGeneration(Session, " tcp ", true);
        Assert.Equal(Session, generation.SessionId);
        Assert.Equal("tcp", generation.RequestedExpression);
        Assert.Equal("tcp", generation.AcknowledgedExpression);
        Assert.True(generation.IsAcknowledgedMatch(" tcp "));
        Assert.False(generation.IsAcknowledgedMatch("TCP"));
        Assert.False(generation.IsAcknowledgedMatch("udp"));
    }

    [Fact]
    public void UnacknowledgedRequestCannotEstablishEquality()
    {
        var generation = new NpcapFilterGeneration(Session, "tcp", false);
        Assert.Equal("tcp", generation.RequestedExpression);
        Assert.Null(generation.AcknowledgedExpression);
        Assert.False(generation.IsAcknowledgedMatch("tcp"));
    }

    [Fact]
    public void NoSetterDoesNotProveUnfilteredCapture()
    {
        var generation = new NpcapFilterGeneration(Session, null, false);
        Assert.Null(generation.RequestedExpression);
        Assert.Null(generation.AcknowledgedExpression);
        Assert.False(generation.IsAcknowledgedMatch(null));
    }

    [Fact]
    public void IdleStagesDefaultWithoutCreatingGeneration()
    {
        using var s = Service();
        Assert.Equal(NpcapFilterChangeDisposition.StagedForNextStart, s.StageFilterChange(" tcp "));
        Assert.Equal("tcp", Default(s)); Assert.Null(s.ActiveNpcapFilterGeneration);
        Assert.Equal(NpcapFilterChangeDisposition.StagedForNextStart, s.StageFilterChange(" "));
        Assert.Null(Default(s)); Assert.Null(s.ActiveNpcapFilterGeneration);
    }

    [Fact]
    public void ActiveDifferentRequestStagesWithoutGenerationMutation()
    {
        var generation = new NpcapFilterGeneration(Session, "tcp", true);
        WithActive(generation, s =>
        {
            Assert.Equal(NpcapFilterChangeDisposition.RestartRequired, s.StageFilterChange("udp"));
            Assert.Equal("udp", Default(s)); Assert.Same(generation, s.ActiveNpcapFilterGeneration);
            Assert.Equal("tcp", generation.AcknowledgedExpression);
        });
    }

    [Fact]
    public void ActiveAcknowledgedSameRequestIsNoOp()
    {
        var generation = new NpcapFilterGeneration(Session, "tcp", true);
        WithActive(generation, s =>
        {
            Assert.Equal(NpcapFilterChangeDisposition.AlreadyAcknowledged, s.StageFilterChange(" tcp "));
            Assert.Equal("tcp", Default(s)); Assert.Same(generation, s.ActiveNpcapFilterGeneration);
        });
    }

    [Fact]
    public void ActiveUnknownConfigurationCannotClaimNoOp()
    {
        WithActive(new NpcapFilterGeneration(Session, "tcp", false), s =>
            Assert.Equal(NpcapFilterChangeDisposition.RestartRequired, s.StageFilterChange("tcp")));
        WithActive(null, s =>
            Assert.Equal(NpcapFilterChangeDisposition.RestartRequired, s.StageFilterChange("tcp")));
    }

    [Fact]
    public void ClearingActiveFilterRequiresExplicitRestart()
    {
        var generation = new NpcapFilterGeneration(Session, "tcp", true);
        WithActive(generation, s =>
        {
            Assert.Equal(NpcapFilterChangeDisposition.RestartRequired, s.StageFilterChange(null));
            Assert.Null(Default(s)); Assert.Same(generation, s.ActiveNpcapFilterGeneration);
        });
    }

    [Fact]
    public void HostScopeUsesComposedExpressionRatherThanRawDefault()
    {
        var host = IPAddress.Parse("192.168.1.15");
        var composed = LanCaptureDiscovery.ComposeFilter("tcp", host);
        var generation = new NpcapFilterGeneration(Session, composed, true);
        WithActive(generation, s =>
        {
            Assert.Equal(NpcapFilterChangeDisposition.AlreadyAcknowledged, s.StageFilterChange("tcp"));
            Assert.Equal(NpcapFilterChangeDisposition.RestartRequired, s.StageFilterChange("udp"));
            Assert.Equal(composed, generation.AcknowledgedExpression);
        }, host);
    }

    [Fact]
    public void PreferenceChangeDoesNotMutateActiveGeneration()
    {
        var generation = new NpcapFilterGeneration(Session, "tcp", true);
        WithActive(generation, s =>
        {
            s.SetDefaultFilter("udp"); Assert.Equal("udp", Default(s));
            Assert.Same(generation, s.ActiveNpcapFilterGeneration);
            Assert.Equal("tcp", generation.RequestedExpression);
        });
    }

    [Fact]
    public void EtwStagesButNeverClaimsBpfApplied()
    {
        using var s = Service();
        var source = new RejectingSource();
        Put(s, "_captureSource", source);
        try
        {
            Assert.Equal(NpcapFilterChangeDisposition.UnsupportedEtw, s.StageFilterChange("tcp"));
            Assert.Equal("tcp", Default(s)); Assert.Null(s.ActiveNpcapFilterGeneration);
        }
        finally { Put(s, "_captureSource", null); }
    }

    [Fact]
    public void FailedCleanupDoesNotPermitConfigurationTransition()
    {
        using var s = Service();
        Put(s, "_captureCleanupFailed", true);
        try
        {
            Assert.Equal(NpcapFilterChangeDisposition.CleanupBlocked, s.StageFilterChange("tcp"));
            Assert.Equal("tcp", Default(s)); Assert.Null(s.ActiveNpcapFilterGeneration);
        }
        finally { Put(s, "_captureCleanupFailed", false); }
    }

    [Fact]
    public void ClosedAdmissionCannotClaimAcknowledgedNoOp()
    {
        var gate = new NpcapCallbackSession(Session); gate.CloseAdmission();
        WithActive(new NpcapFilterGeneration(Session, "tcp", true), s =>
            Assert.Equal(NpcapFilterChangeDisposition.RestartRequired, s.StageFilterChange("tcp")), callbacks: gate);
    }

    [Fact]
    public void MismatchedGenerationIdentityCannotClaimAcknowledgedNoOp()
    {
        var gate = new NpcapCallbackSession(Guid.NewGuid());
        WithActive(new NpcapFilterGeneration(Session, "tcp", true), s =>
            Assert.Equal(NpcapFilterChangeDisposition.RestartRequired, s.StageFilterChange("tcp")), callbacks: gate);
    }

    [Fact]
    public async Task ManagedStopClearsConfigurationAndClosesAdmission()
    {
        using var s = Service();
        var gate = new NpcapCallbackSession(Session);
        Put(s, "_npcapCallbacks", gate);
        Put(s, "_npcapFilterGeneration", new NpcapFilterGeneration(Session, "tcp", true));
        using var timeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(10));
        await s.StopHeadlessAsync(timeout.Token);
        Assert.Null(s.ActiveNpcapFilterGeneration);
        Assert.True(gate.Snapshot().AdmissionClosed);
        Assert.False(gate.Snapshot().FinalizationEligible);
    }

    [Fact]
    public void HeadlessActiveChangeIsExplicitlyReported()
    {
        WithActive(new NpcapFilterGeneration(Session, "tcp", true), s =>
        {
            var error = Assert.Throws<InvalidOperationException>(() => s.ApplyFilter("udp"));
            Assert.Contains("current capture and its filter are unchanged", error.Message);
            Assert.Equal("udp", Default(s));
        });
    }
}
